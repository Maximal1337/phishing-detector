# One execution role per task. ECS uses it to pull the image, read the secrets and write the logs; the containers
# themselves get no AWS credentials, because no task has a task role.

locals {
  ecs_trust_policy = {
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
      # No aws:SourceArn condition: AWS documents it for task roles, not for execution roles.
    }]
  }

  execution_policies = {
    for name, task in local.tasks : name => {
      Version = "2012-10-17"
      Statement = concat([
        {
          Sid       = "PullOwnImage"
          Effect    = "Allow"
          Action    = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
          Resource  = [local.platform.repository_arns[task.repository]]
          Condition = { StringEquals = { "aws:SourceVpce" = [local.platform.endpoint_ids["ecr.api"], local.platform.endpoint_ids["ecr.dkr"]] } }
        },
        {
          Sid      = "SignInToRegistry" # this call has no resource and no endpoint condition
          Effect   = "Allow"
          Action   = ["ecr:GetAuthorizationToken"]
          Resource = ["*"]
        },
        {
          Sid      = "WriteOwnLogs"
          Effect   = "Allow"
          Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
          Resource = ["${aws_cloudwatch_log_group.task[name].arn}:*"]
        },
        # No secrets, no statements. A filter, because both sides of "? :" must have the same type.
        ], [for statement in [
          {
            Sid       = "ReadOwnSecrets"
            Effect    = "Allow"
            Action    = ["secretsmanager:GetSecretValue"]
            Resource  = distinct([for secret in task.secrets : local.platform.secret_arns[secret.name]])
            Condition = { StringEquals = { "aws:SourceVpce" = [local.platform.endpoint_ids["secretsmanager"]] } }
          },
          {
            # Secrets Manager makes this call for the role, from its own network: an endpoint condition would break it.
            Sid       = "DecryptOwnSecrets"
            Effect    = "Allow"
            Action    = ["kms:Decrypt"]
            Resource  = [local.platform.kms_key_arns.data]
            Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } }
          },
      ] : statement if length(task.secrets) > 0])
    }
  }
}

resource "aws_iam_role" "execution" {
  for_each = local.tasks

  name                 = "${var.name_prefix}-${each.key}-execution"
  assume_role_policy   = jsonencode(local.ecs_trust_policy)
  permissions_boundary = data.terraform_remote_state.account.outputs.permissions_boundary_arn
}

resource "aws_iam_role_policy" "execution" {
  for_each = local.tasks

  name   = "start-the-task"
  role   = aws_iam_role.execution[each.key].id
  policy = jsonencode(local.execution_policies[each.key])
}
