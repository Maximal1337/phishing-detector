# The groups of the tasks, the data stores and the endpoints. The load balancer's group lives in infra/service.

locals {
  security_groups = {
    api         = "api tasks"
    migrate     = "The one-off migration task"
    first_admin = "The one-off first-admin task"
    detector    = "detector tasks"
    db          = "RDS PostgreSQL"
    cache       = "Valkey"
    endpoints   = "Interface endpoints of AWS services"
    cognito     = "Interface endpoint of Cognito"
  }

  # Who opens a connection to whom, and on which port. A line gives two rules: out of "from" and into "to".
  # db, cache, endpoints and cognito are never in "from", so they can't open a connection anywhere. The detector, which
  # reads hostile mail, can't reach Cognito.
  flows = {
    api_to_detector          = { from = "api", to = "detector", port = 8080 }
    api_to_db                = { from = "api", to = "db", port = 5432 }
    api_to_cache             = { from = "api", to = "cache", port = 6379 }
    api_to_endpoints         = { from = "api", to = "endpoints", port = 443 }
    api_to_cognito           = { from = "api", to = "cognito", port = 443 }
    migrate_to_db            = { from = "migrate", to = "db", port = 5432 }
    migrate_to_endpoints     = { from = "migrate", to = "endpoints", port = 443 }
    first_admin_to_endpoints = { from = "first_admin", to = "endpoints", port = 443 }
    first_admin_to_cognito   = { from = "first_admin", to = "cognito", port = 443 }
    detector_to_endpoints    = { from = "detector", to = "endpoints", port = 443 }
  }
}

resource "aws_security_group" "main" {
  #checkov:skip=CKV2_AWS_5:The task groups are attached in infra/service.
  for_each = local.security_groups

  name        = "${var.name_prefix}-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.name_prefix}-${each.key}" }
}

resource "aws_vpc_security_group_egress_rule" "flow" {
  for_each = local.flows

  security_group_id            = aws_security_group.main[each.value.from].id
  referenced_security_group_id = aws_security_group.main[each.value.to].id
  description                  = "To ${each.value.to}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "flow" {
  for_each = local.flows

  security_group_id            = aws_security_group.main[each.value.to].id
  referenced_security_group_id = aws_security_group.main[each.value.from].id
  description                  = "From ${each.value.from}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

# Image layers come from S3 through the gateway endpoint, which has addresses instead of a security group.
resource "aws_vpc_security_group_egress_rule" "s3" {
  for_each = toset(["api", "migrate", "first_admin", "detector"])

  security_group_id = aws_security_group.main[each.key].id
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  description       = "To S3, for image layers"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
