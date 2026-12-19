# The only ways out of the VPC: four AWS APIs and one S3 bucket.

locals {
  interface_endpoints = toset(["ecr.api", "ecr.dkr", "logs", "secretsmanager"])

  # Only identities of this account. By default an endpoint takes anybody's AWS keys, and a taken-over container could
  # send data to the attacker's own account through it. Not tried with a real image pull.
  interface_endpoint_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyThisAccount"
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "aws:PrincipalAccount" = local.account_id } }
    }]
  }

  # ECR keeps image layers in a bucket that AWS owns. Nothing else in S3 can be read, and nothing can be written.
  s3_endpoint_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ReadEcrLayersOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::prod-${var.region}-starport-layer-bucket/*"
    }]
  }
}

# In every zone a task can run in, so losing a zone takes away only that zone's endpoints.
resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_endpoints

  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.main["endpoints"].id]
  private_dns_enabled = true
  policy              = jsonencode(local.interface_endpoint_policy)

  tags = { Name = "${var.name_prefix}-${each.key}" }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.tier["app"].id]
  policy            = jsonencode(local.s3_endpoint_policy)

  tags = { Name = "${var.name_prefix}-s3" }
}
