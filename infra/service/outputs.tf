output "site_url" {
  value = "https://${var.domain_name}"
}

output "task_definition_arns" {
  description = "The newest revisions, which release_commands name."
  value       = { for name, task in aws_ecs_task_definition.main : name => task.arn }
}

# Never run. Terraform registers the revisions; these commands, in this order, put them to work.
output "release_commands" {
  description = "One release: migrate, whose exit code must be 0, then the detector, then the api. Each *_revision must show the new ARN and COMPLETED: the wait also ends well after ECS has rolled back."
  value = {
    "01_migrate"           = "aws ecs run-task --cluster ${local.cluster} --task-definition ${aws_ecs_task_definition.main["migrate"].arn} --launch-type FARGATE --platform-version 1.4.0 --network-configuration 'awsvpcConfiguration={subnets=[${join(",", local.subnet_ids)}],securityGroups=[${local.platform.security_group_ids.migrate}],assignPublicIp=DISABLED}' --query 'tasks[0].taskArn' --output text"
    "02_migrate_wait"      = "aws ecs wait tasks-stopped --cluster ${local.cluster} --tasks <task ARN>"
    "03_migrate_exit_code" = "aws ecs describe-tasks --cluster ${local.cluster} --tasks <task ARN> --query 'tasks[0].containers[0].exitCode'"
    "04_detector"          = "aws ecs update-service --cluster ${local.cluster} --service detector --task-definition ${aws_ecs_task_definition.main["detector"].arn}"
    "05_detector_wait"     = "aws ecs wait services-stable --cluster ${local.cluster} --services detector"
    "06_detector_revision" = "aws ecs describe-services --cluster ${local.cluster} --services detector --query 'services[0].deployments[0].[taskDefinition,rolloutState]' --output text"
    "07_api"               = "aws ecs update-service --cluster ${local.cluster} --service api --task-definition ${aws_ecs_task_definition.main["api"].arn}"
    "08_api_wait"          = "aws ecs wait services-stable --cluster ${local.cluster} --services api"
    "09_api_revision"      = "aws ecs describe-services --cluster ${local.cluster} --services api --query 'services[0].deployments[0].[taskDefinition,rolloutState]' --output text"
  }
}
