output "site_url" {
  value = "https://${var.domain_name}"
}

output "task_definition_arns" {
  description = "The newest revisions, which release_commands name."
  value       = { for name, task in aws_ecs_task_definition.main : name => task.arn }
}

# Never run. Terraform registers the revisions; these commands, in this order, put them to work.
output "release_commands" {
  description = "One release: run migrate, check that its exit code is 0, then move the detector, then the api."
  value = {
    "1_migrate"   = "aws ecs run-task --cluster ${aws_ecs_cluster.main.name} --task-definition ${aws_ecs_task_definition.main["migrate"].arn} --launch-type FARGATE --platform-version 1.4.0 --network-configuration 'awsvpcConfiguration={subnets=[${join(",", local.subnet_ids)}],securityGroups=[${local.platform.security_group_ids.migrate}],assignPublicIp=DISABLED}' --query 'tasks[0].taskArn' --output text"
    "2_wait"      = "aws ecs wait tasks-stopped --cluster ${aws_ecs_cluster.main.name} --tasks <task ARN>"
    "3_exit_code" = "aws ecs describe-tasks --cluster ${aws_ecs_cluster.main.name} --tasks <task ARN> --query 'tasks[0].containers[0].exitCode'"
    "4_detector"  = "aws ecs update-service --cluster ${aws_ecs_cluster.main.name} --service detector --task-definition ${aws_ecs_task_definition.main["detector"].arn}"
    "5_wait"      = "aws ecs wait services-stable --cluster ${aws_ecs_cluster.main.name} --services detector"
    "6_api"       = "aws ecs update-service --cluster ${aws_ecs_cluster.main.name} --service api --task-definition ${aws_ecs_task_definition.main["api"].arn}"
    "7_wait"      = "aws ecs wait services-stable --cluster ${aws_ecs_cluster.main.name} --services api"
  }
}
