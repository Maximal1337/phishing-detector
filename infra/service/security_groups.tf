# The load balancer's group and the rules around it; the other groups are in infra/platform.

# CloudFront makes this group in our VPC together with the first VPC origin, so it can be looked up only after that.
# AWS calls the name a pattern, hence the star.
data "aws_security_group" "cloudfront" {
  vpc_id = local.platform.vpc_id

  filter {
    name   = "group-name"
    values = ["CloudFront-VPCOrigins-Service-SG*"]
  }

  depends_on = [aws_cloudfront_vpc_origin.alb]
}

resource "aws_security_group" "alb" {
  name        = "${var.name_prefix}-alb"
  description = "Internal load balancer"
  vpc_id      = local.platform.vpc_id

  tags = { Name = "${var.name_prefix}-alb" }
}

locals {
  # The whole way in: CloudFront, the load balancer, the api tasks.
  flows_in = {
    cloudfront_to_alb = { to = aws_security_group.alb.id, from = data.aws_security_group.cloudfront.id, port = 443 }
    alb_to_api        = { to = local.platform.security_group_ids.api, from = aws_security_group.alb.id, port = 8000 }
  }
}

resource "aws_vpc_security_group_ingress_rule" "in" {
  for_each = local.flows_in

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = each.key
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "alb_to_api" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = local.flows_in.alb_to_api.to
  description                  = "alb_to_api"
  ip_protocol                  = "tcp"
  from_port                    = local.flows_in.alb_to_api.port
  to_port                      = local.flows_in.alb_to_api.port
}
