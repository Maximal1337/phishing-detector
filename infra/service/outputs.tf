output "site_url" {
  value = "https://${var.domain_name}"
}

output "task_definition_arns" {
  description = "The newest revisions, which release_commands name."
  value       = { for name, task in aws_ecs_task_definition.main : name => task.arn }
}

locals {
  # The two tasks that run once and exit; the command prints the task's ARN for the wait after it.
  run_once = {
    for name, group in { migrate = "migrate", first-admin = "first_admin" } : name => join(" ", [
      "aws ecs run-task --cluster ${local.cluster} --task-definition ${aws_ecs_task_definition.main[name].arn}",
      "--launch-type FARGATE --platform-version 1.4.0",
      "--network-configuration 'awsvpcConfiguration={subnets=[${join(",", local.subnet_ids)}],securityGroups=[${local.platform.security_group_ids[group]}],assignPublicIp=DISABLED}'",
      "--query 'tasks[0].taskArn' --output text",
    ])
  }
}

# Not tried on AWS yet. Terraform registers the revisions; the numbered commands, in this order, put them to work.
output "release_commands" {
  description = "Run 0 first and write the ARNs down: a rollback needs them. After each wait run it again: the service must show the ARN named in its own command, and COMPLETED. Another ARN means that ECS rolled back, so stop there. After a change of secrets only, the ARN is the same either way: look at the service's events. Code 255 from a wait means that its ten minutes are over, not that the release failed: ECS watches the alarms for 8 minutes after the last old task (bake_minutes in services.tf), so repeat the wait until it ends with 0. The smoke test is part of the release: an api with a wrong database password still counts as healthy, and only the smoke test sees that nothing is saved. If it fails, go back to the ARNs from run 0. On the first install the services still have no tasks at the end: set autoscaling_enabled = true and apply, which starts three of each, and run the smoke test after the first sign-in. first_admin is not part of a release: run it, then 2 and 3, before the first sign-in and for each new organisation (docs/aws_target.md, \"The first day\")."
  value = {
    "0_revisions" = "aws ecs describe-services --cluster ${local.cluster} --services detector api --query 'services[].[serviceName,deployments[0].taskDefinition,deployments[0].rolloutState]' --output text"
    "1_migrate"   = local.run_once["migrate"]
    "2_wait"      = "aws ecs wait tasks-stopped --cluster ${local.cluster} --tasks <task ARN>"
    "3_exit_code" = "aws ecs describe-tasks --cluster ${local.cluster} --tasks <task ARN> --query 'tasks[0].[stoppedReason,containers[0].exitCode]'"
    "4_detector"  = "aws ecs update-service --cluster ${local.cluster} --service detector --task-definition ${aws_ecs_task_definition.main["detector"].arn}"
    "5_wait"      = "aws ecs wait services-stable --cluster ${local.cluster} --services detector"
    # Forced, because a changed secret alone makes no new revision.
    "6_api"  = "aws ecs update-service --cluster ${local.cluster} --service api --force-new-deployment --task-definition ${aws_ecs_task_definition.main["api"].arn}"
    "7_wait" = "aws ecs wait services-stable --cluster ${local.cluster} --services api"
    # Signs in as PHISHDET_NAME with PHISHDET_PASSWORD, from the environment (the head of the script says how to set them).
    "8_smoke_test" = "python scripts/smoke_test.py https://${var.domain_name}"

    # Fill in the two names. Left as they are, the task refuses them: "<" is in no valid name. No double quotes in any
    # command: "terraform output" prints them as \", and pasted like that they are wrong. So this is not JSON.
    "first_admin" = "${local.run_once["first-admin"]} --overrides 'containerOverrides=[{name=first-admin,environment=[{name=ORG_NAME,value=<organisation>},{name=ORG_ADMIN,value=<login>}]}]'"
  }
}
