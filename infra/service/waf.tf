# The web firewall in front of CloudFront. The subject of this service is hostile email, so the rules that read request
# bodies only count: in block mode they would refuse every mail over 8 KB and every mail with a script in it.

locals {
  # The names are exact: AWS ignores an unknown one without an error. AWS updates these groups by itself: a new rule that
  # reads the body could block until it is listed here.
  waf_managed_groups = {
    AWSManagedRulesAmazonIpReputationList = { priority = 10, count = [] }
    AWSManagedRulesCommonRuleSet = {
      priority = 20
      count = [
        "SizeRestrictions_BODY", "EC2MetaDataSSRF_BODY", "GenericLFI_BODY", "GenericRFI_BODY", "CrossSiteScripting_BODY",
      ]
    }
    AWSManagedRulesKnownBadInputsRuleSet = {
      priority = 30
      count = [
        "JavaDeserializationRCE_BODY", "Log4JRCE_BODY", "ReactJSRCE_BODY", "Java4Shell_BODY",
        "Ruby2Shell_MethodOverride_BODY", "Ruby2Shell_MULTIPARTMETHOD",
      ]
    }
  }
}

resource "aws_wafv2_web_acl" "main" {
  #checkov:skip=CKV_AWS_192:The Log4j rules are on; only the one that reads the body counts instead of blocking.
  provider = aws.us_east_1

  name  = var.name_prefix
  scope = "CLOUDFRONT"

  default_action {
    allow {}
  }

  # On every path, because every path but /healthz checks the one shared password. Not tuned on real traffic.
  rule {
    name     = "requests-per-address"
    priority = 0

    action {
      block {}
    }

    statement {
      rate_based_statement {
        aggregate_key_type    = "IP"
        limit                 = 500
        evaluation_window_sec = 300
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "requests-per-address"
      sampled_requests_enabled   = false
    }
  }

  dynamic "rule" {
    for_each = local.waf_managed_groups

    content {
      name     = rule.key
      priority = rule.value.priority

      override_action {
        none {}
      }

      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key

          dynamic "rule_action_override" {
            for_each = rule.value.count

            content {
              name = rule_action_override.value

              action_to_use {
                count {}
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.key
        sampled_requests_enabled   = false
      }
    }
  }

  # A rule that counts still logs what it matched: pieces of somebody's mail, and the password header.
  data_protection_config {
    data_protection {
      action = "SUBSTITUTION"

      field {
        field_type = "BODY"
      }
    }

    data_protection {
      action = "SUBSTITUTION"

      field {
        field_type = "SINGLE_HEADER"
        field_keys = ["authorization"]
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name_prefix
    sampled_requests_enabled   = false
  }
}

# The WAF guide doesn't say whether this bucket may be in another Region than the firewall.
resource "aws_wafv2_web_acl_logging_configuration" "main" {
  provider = aws.us_east_1

  resource_arn            = aws_wafv2_web_acl.main.arn
  log_destination_configs = [aws_s3_bucket.logs["waf"].arn]

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }

  depends_on = [aws_s3_bucket_policy.logs]
}
