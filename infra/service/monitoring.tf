# Alarms to an e-mail topic, and the metrics that come from the api's JSON log lines.

locals {
  metrics_namespace = var.name_prefix
  alb_dimensions    = { LoadBalancer = aws_lb.main.arn_suffix }
  target_dimensions = merge(local.alb_dimensions, { TargetGroup = aws_lb_target_group.api.arn_suffix })
  db_dimensions     = { DBInstanceIdentifier = local.platform.db.identifier }

  # A failed scan is a line in the api's log, also when the cause is in the detector.
  log_metrics = {
    ScanErrors    = ["detector_unavailable", "analysis_failed", "sha_mismatch", "unhandled_error"]
    HistoryErrors = ["history_read_failed", "history_write_failed"]
    CacheErrors   = ["cache_failed", "cache_decode_failed"]

    SignInServiceErrors = ["idp_unavailable", "jwks_unavailable", "session_tracking_off", "unexpected_challenge"]
  }

  log_patterns = merge(
    { for metric, events in local.log_metrics : metric => "{ ${join(" || ", [for event in events : "($.event = \"${event}\")"])} }" },
    # Only the sign-in itself: every open page of a person whose 8 hours are over gets a 401 too.
    { SignInFailures = "{ ($.event = \"request\") && ($.method = \"POST\") && ($.path = \"/api/session\") && ($.status = 401) }" },
  )

  # Whatever an alarm doesn't set: at or above the threshold once, and no data is fine. With "bad", that many of the last
  # "periods" must be bad; without it all of them. Roughly: when minutes have no data, CloudWatch also looks at a few older ones.
  alarm_defaults = {
    comparison = "GreaterThanOrEqualToThreshold"
    periods    = 1
    bad        = null
    missing    = "notBreaching"
  }

  alarms = merge({
    # The errors of requests count bad minutes, not single events: a burst of a few seconds is over before anybody could look,
    # a fault lasts. All these numbers are guesses until a load test.
    # Five in a minute is a bad one; a single 5xx can be one broken mail. With fewer requests than that, these stay silent
    # even if all of them fail.
    alb_5xx = {
      description = "The load balancer answered 5xx itself in two of three minutes: no healthy api task, or none answered."
      namespace   = "AWS/ApplicationELB", metric = "HTTPCode_ELB_5XX_Count", dimensions = local.alb_dimensions
      statistic   = "Sum", period = 60, periods = 3, bad = 2, threshold = 5
    }
    target_5xx = {
      description = "The api answered 5xx in two of three minutes."
      namespace   = "AWS/ApplicationELB", metric = "HTTPCode_Target_5XX_Count", dimensions = local.alb_dimensions
      statistic   = "Sum", period = 60, periods = 3, bad = 2, threshold = 5
    }
    # Three minutes in a row: replacing the detector's tasks fails some scans for a while, a broken one keeps failing.
    scan_errors = {
      description = "Scans fail: the detector doesn't answer, or an analysis ended in an error."
      namespace   = local.metrics_namespace, metric = "ScanErrors", dimensions = {}
      statistic   = "Sum", period = 60, periods = 3, threshold = 5
    }
    # One failure makes a bad minute here: without the history a verdict leaves out what is known about the sender.
    history_errors = {
      description = "In three of five minutes the scan history could not be read or written; verdicts are made without it."
      namespace   = local.metrics_namespace, metric = "HistoryErrors", dimensions = {}
      statistic   = "Sum", period = 60, periods = 5, bad = 3, threshold = 1
    }
    # The app goes on without its cache, so nothing else shows a wrong password or a refused command. Five: a failover
    # between the two nodes breaks a few requests and is no fault.
    cache_errors = {
      description = "Valkey refuses or fails requests; the app works on without its cache, only slower."
      namespace   = local.metrics_namespace, metric = "CacheErrors", dimensions = {}
      statistic   = "Sum", period = 300, threshold = 5
    }
    # People mistype, so a few are normal.
    sign_in_failures = {
      description = "Many sign-ins with a wrong name or password."
      namespace   = local.metrics_namespace, metric = "SignInFailures", dimensions = {}
      statistic   = "Sum", period = 300, threshold = 50
    }
    # Whoever is signed in keeps working for up to 5 minutes, so nothing else shows it at first. Few people sign in within ten
    # minutes, so one failure makes a bad minute.
    sign_in_service_errors = {
      description = "In three of ten minutes a call to Cognito, or for its public keys, failed, and not over a password. Either nobody can sign in: Cognito or its public keys can't be reached, session tracking is off (run first-admin without a name), or the pool asks for something the api doesn't know, such as a second factor. Or the api is overloaded and doesn't finish its calls to Cognito in time."
      namespace   = local.metrics_namespace, metric = "SignInServiceErrors", dimensions = {}
      statistic   = "Sum", period = 60, periods = 10, bad = 3, threshold = 1
    }
    # Java's heap ends at half of the task's memory, so this much means that something else grows: threads, or the buffers of
    # connections that nobody reads. At 100 % the container is killed.
    api_memory = {
      description = "An api task used 85 % of its memory in two of three minutes; at 100 % it is killed."
      namespace   = "AWS/ECS", metric = "MemoryUtilization", dimensions = { ClusterName = aws_ecs_cluster.main.name, ServiceName = "api" }
      statistic   = "Maximum", period = 60, periods = 3, bad = 2, threshold = 85
    }
    # Ten minutes, so that a maintenance job or one slow query doesn't ring.
    db_cpu = {
      description = "Database CPU above 80 % for ten minutes; a micro instance then uses up its CPU credits."
      namespace   = "AWS/RDS", metric = "CPUUtilization", dimensions = local.db_dimensions
      statistic   = "Average", period = 300, periods = 2, threshold = 80
    }
    # RDS starts to grow the volume at 10 % free, which is 2 GiB of the first 20; an alarm there would ring every time.
    db_storage = {
      description = "Less than 1 GiB free: the volume should have grown before this."
      namespace   = "AWS/RDS", metric = "FreeStorageSpace", dimensions = local.db_dimensions
      statistic   = "Minimum", period = 300, threshold = 1024 * 1024 * 1024
      comparison  = "LessThanThreshold", missing = "breaching" # no data at all means no database
    }
    # The limit is 110. Each api task opens its 8 connections at start: 24 for three tasks, 48 for six. In a rollout at full
    # scale old and new ones hold up to 96 for about two minutes (calculated, not tried): two good checks, 30 s for the old
    # targets to drain and up to 25 s for their stop. Five minutes mean that the rollout hangs.
    db_connections = {
      description = "80 of the database's 110 connections are in use."
      namespace   = "AWS/RDS", metric = "DatabaseConnections", dimensions = local.db_dimensions
      statistic   = "Maximum", period = 60, periods = 5, threshold = 80
    }
    }, {
    # Valkey runs commands on one core of two, so 50 % is already full; AWS suggests 90 / 2.
    for node in local.platform.cache_cluster_ids : "cache_cpu_${node}" => {
      description = "A Valkey node is busy for ten minutes."
      namespace   = "AWS/ElastiCache", metric = "CPUUtilization", dimensions = { CacheClusterId = node }
      statistic   = "Average", period = 300, periods = 2, threshold = 45
    }
    }, {
    # At 100 % it starts to drop entries; 90 leaves time to look.
    for node in local.platform.cache_cluster_ids : "cache_memory_${node}" => {
      description = "A Valkey node is nearly full; entries are then dropped before they expire."
      namespace   = "AWS/ElastiCache", metric = "DatabaseMemoryUsagePercentage", dimensions = { CacheClusterId = node }
      statistic   = "Maximum", period = 300, threshold = 90
    }
    }, {
    # Only with autoscaling: before the first release there are no tasks, and these would ring at once. ECS sends
    # nothing at all for a service without tasks, so missing data counts as too few.
    for service in keys(local.scaled_services) : "${service}_tasks" => {
      description = "Fewer than three ${service} tasks: a zone is without one."
      namespace   = "AWS/ECS", metric = "LiveTaskCount", dimensions = { ClusterName = aws_ecs_cluster.main.name, ServiceName = service }
      statistic   = "Minimum", period = 60, periods = 3, threshold = 3
      comparison  = "LessThanThreshold", missing = "breaching"
    }
    }, var.autoscaling_enabled ? {
    # With one healthy task left, the next failure takes the site down.
    api_healthy_targets = {
      description = "Fewer than two api tasks pass the load balancer's check."
      namespace   = "AWS/ApplicationELB", metric = "HealthyHostCount", dimensions = local.target_dimensions
      statistic   = "Minimum", period = 60, periods = 3, threshold = 2
      comparison  = "LessThanThreshold", missing = "breaching"
    }
  } : {})
}

resource "aws_cloudwatch_log_metric_filter" "api" {
  for_each = local.log_patterns

  name           = "${var.name_prefix}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.task["api"].name
  pattern        = each.value

  metric_transformation {
    name      = each.key
    namespace = local.metrics_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "main" {
  for_each = { for name, alarm in local.alarms : name => merge(local.alarm_defaults, alarm) }

  alarm_name          = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  dimensions          = each.value.dimensions
  statistic           = each.value.statistic
  period              = each.value.period
  evaluation_periods  = each.value.periods
  datapoints_to_alarm = each.value.bad
  threshold           = each.value.threshold
  comparison_operator = each.value.comparison
  treat_missing_data  = each.value.missing
  alarm_actions       = [aws_sns_topic.alarms.arn]
  ok_actions          = [aws_sns_topic.alarms.arn]
}

locals {
  alarms_topic_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AlarmsOfThisStack"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alarms.arn
      Condition = { ArnLike = { "aws:SourceArn" = "arn:aws:cloudwatch:${var.region}:${local.account_id}:alarm:${var.name_prefix}-*" } }
    }]
  }
}

resource "aws_sns_topic" "alarms" {
  name              = "${var.name_prefix}-alarms"
  kms_master_key_id = local.platform.kms_key_arns.logs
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
