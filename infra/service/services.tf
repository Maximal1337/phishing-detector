# The cluster, the two services and the name under which the api finds the detector.
#
# Terraform registers task definitions but never rolls them out: both services ignore later changes of task_definition
# and desired_count, and start with no tasks. A release runs migrate first and then moves the services to the new
# revisions; the commands are in the release_commands output. On the first install the services still have no tasks after
# that: set autoscaling_enabled = true and apply, which starts three of each.

resource "aws_ecs_cluster" "main" {
  #checkov:skip=CKV_AWS_65:The alarms use the free per-service metrics; Container Insights is paid per metric.
  name = var.name_prefix
}

locals {
  subnet_ids = local.platform.app_subnet_ids

  # A failed deployment goes back by itself if one of these fires. No alarm on the number of tasks here: an alarm that
  # already rings when a deployment starts makes ECS ignore the whole list.
  rollback_alarms = {
    api      = [for key in ["alb_5xx", "target_5xx", "scan_errors"] : aws_cloudwatch_metric_alarm.main[key].alarm_name]
    detector = [aws_cloudwatch_metric_alarm.main["scan_errors"].alarm_name]
  }

  # How long ECS goes on watching them when the last old task is gone. By default less than 5 minutes: an alarm that needs
  # three bad minutes, and the metrics' own delay, would leave hardly any time for a fault that shows late.
  bake_minutes = 8
}

resource "aws_ecs_service" "api" {
  #checkov:skip=CKV_AWS_332:1.4.0 is the newest platform version, written down so that a new one is our decision.
  name                   = "api"
  cluster                = aws_ecs_cluster.main.id
  task_definition        = aws_ecs_task_definition.main["api"].arn
  launch_type            = "FARGATE"
  platform_version       = "1.4.0"
  desired_count          = 0
  enable_execute_command = false # a shell in a running task would need a writable disk and more rights

  # The api answered up to 91 s after its start with half a CPU (local runs). After that it may take 20 s to be ready, and
  # the load balancer 20 s for two checks. Too long only delays stopping a task that never gets healthy.
  health_check_grace_period_seconds = 180

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  availability_zone_rebalancing      = "ENABLED"

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  deployment_configuration {
    strategy             = "ROLLING" # the default, but without it the provider drops the next line silently
    bake_time_in_minutes = local.bake_minutes
  }

  alarms {
    enable      = true
    rollback    = true
    alarm_names = local.rollback_alarms.api
  }

  network_configuration {
    subnets          = local.subnet_ids
    security_groups  = [local.platform.security_group_ids.api]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "api"
    container_port   = 8000
  }

  lifecycle {
    ignore_changes = [task_definition, desired_count]
  }

  # ECS refuses a target group that no listener uses yet.
  depends_on = [aws_lb_listener.https]
}

resource "aws_ecs_service" "detector" {
  #checkov:skip=CKV_AWS_332:1.4.0 is the newest platform version, written down so that a new one is our decision.
  name                   = "detector"
  cluster                = aws_ecs_cluster.main.id
  task_definition        = aws_ecs_task_definition.main["detector"].arn
  launch_type            = "FARGATE"
  platform_version       = "1.4.0"
  desired_count          = 0
  enable_execute_command = false

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  availability_zone_rebalancing      = "ENABLED"

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  deployment_configuration {
    strategy             = "ROLLING" # the default, but without it the provider drops the next line silently
    bake_time_in_minutes = local.bake_minutes
  }

  alarms {
    enable      = true
    rollback    = true
    alarm_names = local.rollback_alarms.detector
  }

  network_configuration {
    subnets          = local.subnet_ids
    security_groups  = [local.platform.security_group_ids.detector]
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.detector.arn
  }

  lifecycle {
    ignore_changes = [task_definition, desired_count]
  }
}

# A private zone, visible only inside the VPC. ECS adds and removes the address of every detector task.
resource "aws_service_discovery_private_dns_namespace" "main" {
  name        = local.platform.private_zone
  description = "Names of the tasks inside the VPC"
  vpc         = local.platform.vpc_id
}

resource "aws_service_discovery_service" "detector" {
  name = "detector"

  dns_config {
    namespace_id   = aws_service_discovery_private_dns_namespace.main.id
    routing_policy = "MULTIVALUE"

    dns_records {
      type = "A"
      ttl  = 10 # only the VPC resolver's part: the JVM keeps an answer for 30 s more
    }
  }

  # ECS reports the container's own health check through this block. The provider calls it deprecated, but the block
  # that replaces it is for public names only. An empty block would be dropped without a word, hence the number.
  health_check_custom_config {
    failure_threshold = 1
  }
}
