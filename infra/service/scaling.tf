# From 3 tasks, one per zone, to 6. Created only when autoscaling_enabled is set, after the first migration.

locals {
  scaled_services = var.autoscaling_enabled ? {
    api = {
      metric = "ALBRequestCountPerTarget"
      label  = "${aws_lb.main.arn_suffix}/${aws_lb_target_group.api.arn_suffix}"
      target = 600 # requests per task and minute; a guess until a load test
    }
    detector = {
      metric = "ECSServiceAverageCPUUtilization"
      label  = null
      target = 60 # percent; the analysis is plain CPU work
    }
  } : {}
}

resource "aws_appautoscaling_target" "main" {
  for_each = local.scaled_services

  service_namespace  = "ecs"
  resource_id        = "service/${aws_ecs_cluster.main.name}/${each.key}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = 3
  max_capacity       = 6

  depends_on = [aws_ecs_service.api, aws_ecs_service.detector]
}

resource "aws_appautoscaling_policy" "main" {
  for_each = local.scaled_services

  name               = "${var.name_prefix}-${each.key}"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.main[each.key].service_namespace
  resource_id        = aws_appautoscaling_target.main[each.key].resource_id
  scalable_dimension = aws_appautoscaling_target.main[each.key].scalable_dimension

  target_tracking_scaling_policy_configuration {
    target_value = each.value.target

    predefined_metric_specification {
      predefined_metric_type = each.value.metric
      resource_label         = each.value.label
    }
  }
}
