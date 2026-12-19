# A mail for the few events that should almost never happen, and for money. An apply changes roles and security groups
# too, so it rings as well: that message is expected, one at any other time is not.

locals {
  security_group_events = [
    "AuthorizeSecurityGroupEgress", "AuthorizeSecurityGroupIngress", "CreateSecurityGroup", "DeleteSecurityGroup",
    "ModifySecurityGroupRules", "RevokeSecurityGroupEgress", "RevokeSecurityGroupIngress",
  ]
  trail_events = ["CreateTrail", "DeleteTrail", "PutEventSelectors", "StartLogging", "StopLogging", "UpdateTrail"]

  audit_alarms = {
    root-used = {
      description = "Somebody used the account's root user."
      pattern     = "{ ($.userIdentity.type = \"Root\") && ($.userIdentity.invokedBy NOT EXISTS) && ($.eventType != \"AwsServiceEvent\") }"
    }
    iam-changed = {
      description = "A user, role, policy or sign-in provider was created, changed or deleted."
      # Every IAM call but the reading ones, so a kind of change that AWS adds later is covered.
      pattern = "{ ($.eventSource = \"iam.amazonaws.com\") && ($.eventName != \"Get*\") && ($.eventName != \"List*\") && ($.eventName != \"Generate*\") && ($.eventName != \"Simulate*\") }"
    }
    security-groups-changed = {
      description = "The rules of who may connect to whom were changed."
      pattern     = "{ ${join(" || ", [for event in local.security_group_events : "($.eventName = \"${event}\")"])} }"
    }
    trail-changed = {
      description = "The audit log itself was changed or stopped."
      pattern     = "{ ${join(" || ", [for event in local.trail_events : "($.eventName = \"${event}\")"])} }"
    }
  }

  alarms_topic_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AlarmsOfThisRoot"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alarms.arn
      Condition = { ArnLike = { "aws:SourceArn" = "arn:aws:cloudwatch:${var.region}:${local.account_id}:alarm:${local.name}-*" } }
    }]
  }
}

resource "aws_cloudwatch_log_metric_filter" "audit" {
  for_each = local.audit_alarms

  name           = "${local.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.key
    namespace = local.name
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "audit" {
  for_each = local.audit_alarms

  alarm_name          = "${local.name}-${each.key}"
  alarm_description   = each.value.description
  namespace           = local.name
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

resource "aws_sns_topic" "alarms" {
  name              = "${local.name}-alarms"
  kms_master_key_id = aws_kms_key.main.arn
}

resource "aws_sns_topic_policy" "alarms" {
  arn    = aws_sns_topic.alarms.arn
  policy = jsonencode(local.alarms_topic_policy)
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

# Straight to the mail address, not through the topic: AWS's pages disagree on whether budgets can use an encrypted one.
resource "aws_budgets_budget" "monthly" {
  name         = local.name
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Counts what is used, not what is billed: otherwise it would stay silent while credits pay for everything.
  cost_types {
    include_credit = false
  }

  dynamic "notification" {
    for_each = { ACTUAL = 80, FORECASTED = 100 }

    content {
      notification_type          = notification.key
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      comparison_operator        = "GREATER_THAN"
      subscriber_email_addresses = [var.alarm_email]
    }
  }
}
