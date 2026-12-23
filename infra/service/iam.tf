# One execution role per task: ECS uses it to pull the image, read the secrets and write the logs. And two task roles,
# whose credentials the containers themselves get: the api and first-admin may make named calls to one user pool. The
# detector and migrate get no AWS credentials.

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

locals {
  # IAM can't tell one organisation from another inside a pool; the api's code keeps them apart. Not granted: anything
  # that reads the whole pool (ListUsers) or changes it, and reading one person (AdminGetUser).
  task_policies = {
    for name, actions in {
      api = [
        "cognito-idp:AdminAddUserToGroup", "cognito-idp:AdminCreateUser", "cognito-idp:AdminDisableUser",
        "cognito-idp:AdminEnableUser", "cognito-idp:AdminInitiateAuth", "cognito-idp:AdminListGroupsForUser",
        "cognito-idp:AdminRemoveUserFromGroup", "cognito-idp:AdminRespondToAuthChallenge",
        "cognito-idp:AdminRevokeUserSession", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminUserGlobalSignOut",
        "cognito-idp:ListUsersInGroup",
      ]
      first-admin = [
        "cognito-idp:AdminAddUserToGroup", "cognito-idp:AdminCreateUser", "cognito-idp:AdminListGroupsForUser",
        "cognito-idp:CreateGroup", "cognito-idp:SetUserPoolSessionConfiguration",
      ]
      } : name => {
      Version = "2012-10-17"
      Statement = [{
        Sid       = "PeopleOfOurPool"
        Effect    = "Allow"
        Action    = actions
        Resource  = [local.platform.cognito.user_pool_arn]
        Condition = { StringEquals = { "aws:SourceVpce" = [local.platform.endpoint_ids["cognito-idp"]] } }
      }]
    }
  }

  task_trust_policy = {
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  }
}

resource "aws_iam_role" "task" {
  for_each = local.task_policies

  name                 = "${var.name_prefix}-${each.key}-task"
  assume_role_policy   = jsonencode(local.task_trust_policy)
  permissions_boundary = data.terraform_remote_state.account.outputs.permissions_boundary_arn
}

resource "aws_iam_role_policy" "task" {
  for_each = local.task_policies

  name   = "call-cognito"
  role   = aws_iam_role.task[each.key].id
  policy = jsonencode(each.value)
}
