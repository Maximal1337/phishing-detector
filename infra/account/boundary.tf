# The most that a role made by platform or service can ever do, whatever its own policy says: pull this stack's images,
# read its secrets, write its logs, look after its people. Without it, the right to create roles would be the right to
# create an administrator.

locals {
  boundary_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SignInToRegistry" # this call has no resource
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = ["*"]
      },
      {
        Sid      = "PullImages"
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = ["arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.name_prefix}/*"]
      },
      {
        Sid    = "ReadSecrets"
        Effect = "Allow"
        Action = ["secretsmanager:GetSecretValue"]
        Resource = [
          "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:${var.name_prefix}/*",
          "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:rds!db-*", # the name RDS gives to the owner's password
        ]
      },
      {
        Sid      = "WriteLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents"]
        Resource = ["arn:aws:logs:${var.region}:${local.account_id}:log-group:/${var.name_prefix}/*"]
      },
      {
        Sid      = "KeysOnlyThroughThoseServices"
        Effect   = "Allow"
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource = ["arn:aws:kms:${var.region}:${local.account_id}:key/*"]
        Condition = {
          StringEquals = { "kms:ViaService" = ["secretsmanager.${var.region}.amazonaws.com", "logs.${var.region}.amazonaws.com"] }
        }
      },
      {
        # The calls of the api and of first-admin (the two task roles in infra/service). Which pool, only they say: its id
        # isn't known here.
        Sid    = "PeopleOfThisStack"
        Effect = "Allow"
        Action = [
          "cognito-idp:AdminAddUserToGroup", "cognito-idp:AdminCreateUser", "cognito-idp:AdminDisableUser",
          "cognito-idp:AdminEnableUser", "cognito-idp:AdminInitiateAuth", "cognito-idp:AdminListGroupsForUser",
          "cognito-idp:AdminRemoveUserFromGroup", "cognito-idp:AdminRespondToAuthChallenge",
          "cognito-idp:AdminRevokeUserSession", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminUserGlobalSignOut",
          "cognito-idp:CreateGroup", "cognito-idp:ListUsersInGroup", "cognito-idp:SetUserPoolSessionConfiguration",
        ]
        Resource = ["arn:aws:cognito-idp:${var.region}:${local.account_id}:userpool/*"]
      },
    ]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "${local.name}-boundary"
  description = "Upper limit of every role that platform and service create"
  policy      = jsonencode(local.boundary_policy)
}

output "permissions_boundary_arn" {
  description = "platform and service put it on each of their roles; CI can't create a role without it."
  value       = aws_iam_policy.boundary.arn
}
