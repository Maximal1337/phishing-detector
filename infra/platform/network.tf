data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:Only the first three names in sorted order are used; a new zone sorts after them.
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

locals {
  azs = slice(sort(data.aws_availability_zones.available.names), 0, 3)

  # One block per tier, cut into three subnets: the network ACL then needs one rule per tier, not one per subnet.
  tier_cidr = {
    app  = cidrsubnet(var.vpc_cidr, 2, 0)
    data = cidrsubnet(var.vpc_cidr, 2, 1)
  }
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name_prefix }
}

# Terraform takes over the default group and empties it, so nothing can be started in it with open rules.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${var.name_prefix}-default-unused" }
}

# CloudFront VPC origins need an attached gateway to reach the VPC. No route table points at it, so nothing in the
# VPC can reach the internet through it, and there is no NAT gateway.
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${var.name_prefix}-no-routes" }
}

# The tasks, the load balancer and the interface endpoints.
resource "aws_subnet" "app" {
  count = 3

  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(local.tier_cidr.app, 2, count.index)
  availability_zone = local.azs[count.index]

  tags = { Name = "${var.name_prefix}-app-${local.azs[count.index]}" }
}

# RDS and Valkey.
resource "aws_subnet" "data" {
  count = 3

  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(local.tier_cidr.data, 2, count.index)
  availability_zone = local.azs[count.index]

  tags = { Name = "${var.name_prefix}-data-${local.azs[count.index]}" }
}

# One table per tier, with no routes of ours: only "local" and, for the app tier, the S3 endpoint's own route.
resource "aws_route_table" "tier" {
  for_each = local.tier_cidr

  vpc_id = aws_vpc.main.id

  tags = { Name = "${var.name_prefix}-${each.key}" }
}

resource "aws_route_table_association" "app" {
  count = 3

  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.tier["app"].id
}

resource "aws_route_table_association" "data" {
  count = 3

  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.tier["data"].id
}

# A second lock on the data tier, next to its security groups: only the app tier gets in, and only to the two ports.
# The app subnets keep the open default ACL: the load balancer's answers go to CloudFront's public ranges, and an ACL
# there would have to list them.
resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.data[*].id

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    from_port  = 5432
    to_port    = 5432
    cidr_block = local.tier_cidr.app
  }

  ingress {
    rule_no    = 110
    action     = "allow"
    protocol   = "tcp"
    from_port  = 6379
    to_port    = 6379
    cidr_block = local.tier_cidr.app
  }

  # Replies go to the port the task happened to connect from.
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    from_port  = 1024
    to_port    = 65535
    cidr_block = local.tier_cidr.app
  }

  # AWS doesn't say whether the copying between the nodes of one store passes this list, so the tier may talk to itself.
  ingress {
    rule_no    = 200
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = local.tier_cidr.data
  }

  egress {
    rule_no    = 200
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = local.tier_cidr.data
  }

  tags = { Name = "${var.name_prefix}-data" }
}
