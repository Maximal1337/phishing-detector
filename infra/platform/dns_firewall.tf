# Security groups don't filter lookups sent to the VPC's own resolver, so data could leave inside DNS names. The
# detector parses hostile emails, so the resolver answers only for the names this stack uses.

locals {
  # infra/service creates this zone in Cloud Map; the name is fixed here because the firewall has to allow it.
  private_zone = "${var.name_prefix}.internal"

  # With the final dot, as AWS returns them: without it every plan would show a change.
  allowed_domains = [
    "*.${var.region}.amazonaws.com.",     # the AWS endpoints, the image registry and the layer bucket
    "*.${var.region}.rds.amazonaws.com.", # the database
    "*.cache.amazonaws.com.",             # Valkey
    "*.${local.private_zone}.",           # the detector
  ]
}

resource "aws_route53_resolver_firewall_domain_list" "main" {
  for_each = {
    allowed    = local.allowed_domains
    everything = ["*"] # as in AWS's guide; if AWS returns it with a dot, every plan will show a change
  }

  name    = "${var.name_prefix}-${each.key}"
  domains = each.value
}

resource "aws_route53_resolver_firewall_rule_group" "main" {
  name = var.name_prefix
}

resource "aws_route53_resolver_firewall_rule" "allow" {
  name                    = "allow-own-names"
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.main["allowed"].id
  priority                = 100
  action                  = "ALLOW"

  # An allowed name may be an alias of one that isn't on the list; only the name that was asked for is checked.
  firewall_domain_redirection_action = "TRUST_REDIRECTION_DOMAIN"
}

resource "aws_route53_resolver_firewall_rule" "block" {
  name                    = "block-the-rest"
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.main["everything"].id
  priority                = 200
  action                  = "BLOCK"
  block_response          = "NODATA"
}

resource "aws_route53_resolver_firewall_rule_group_association" "main" {
  name                   = var.name_prefix
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
  vpc_id                 = aws_vpc.main.id
  priority               = 101
}
