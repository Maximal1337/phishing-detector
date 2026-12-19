# One dashboard: load, errors, latency, the tasks, the data stores, and the last failures from the logs.

locals {
  lb      = aws_lb.main.arn_suffix
  tg      = aws_lb_target_group.api.arn_suffix
  cluster = aws_ecs_cluster.main.name
  db      = local.platform.db.identifier

  widgets = [
    {
      title = "Healthy api tasks, live tasks"
      metrics = concat([["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", local.tg, "LoadBalancer", local.lb, { stat = "Minimum", label = "healthy api" }]],
      [for service in ["api", "detector"] : ["AWS/ECS", "LiveTaskCount", "ClusterName", local.cluster, "ServiceName", service, { stat = "Minimum", label = "live ${service}" }]])
    },
    {
      title = "Task CPU and memory, %"
      metrics = [for pair in setproduct(["api", "detector"], ["CPUUtilization", "MemoryUtilization"]) :
      ["AWS/ECS", pair[1], "ClusterName", local.cluster, "ServiceName", pair[0], { stat = "Average" }]]
    },
    {
      title = "Answers by status"
      metrics = [for metric in ["HTTPCode_Target_2XX_Count", "HTTPCode_Target_4XX_Count", "HTTPCode_Target_5XX_Count", "HTTPCode_ELB_5XX_Count"] :
      ["AWS/ApplicationELB", metric, "LoadBalancer", local.lb, { stat = "Sum" }]]
    },
    {
      title   = "Response time of the api, seconds"
      metrics = [for stat in ["p50", "p95", "p99"] : ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.lb, { stat = stat, label = stat }]]
    },
    {
      title = "Database"
      metrics = [["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", local.db, { stat = "Average", label = "CPU %" }],
      ["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", local.db, { stat = "Maximum", label = "connections", yAxis = "right" }]]
    },
    {
      title = "Valkey: CPU and hit rate, %"
      metrics = [for pair in setproduct(local.platform.cache_cluster_ids, ["CPUUtilization", "CacheHitRate"]) :
      ["AWS/ElastiCache", pair[1], "CacheClusterId", pair[0], { stat = "Average" }]]
    },
    {
      title   = "Failures and refused sign-ins, from the api's log"
      metrics = [for metric in keys(local.log_patterns) : [local.metrics_namespace, metric, { stat = "Sum" }]]
    },
  ]
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = var.name_prefix
  dashboard_body = jsonencode({
    widgets = concat(
      [for i, widget in local.widgets : {
        type       = "metric"
        x          = (i % 2) * 12
        y          = floor(i / 2) * 6
        width      = 12
        height     = 6
        properties = { title = widget.title, region = var.region, view = "timeSeries", period = 60, metrics = widget.metrics }
      }],
      [{
        type   = "log"
        x      = 12
        y      = floor(length(local.widgets) / 2) * 6
        width  = 12
        height = 6
        properties = {
          title  = "Last events other than successful requests"
          region = var.region
          view   = "table"
          query  = "SOURCE '${aws_cloudwatch_log_group.task["api"].name}' | fields @timestamp, event, path, status, error, request_id | filter event != \"request\" or status >= 400 | sort @timestamp desc | limit 50"
        }
      }],
    )
  })
}
