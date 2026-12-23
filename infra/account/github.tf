# GitHub Actions signs in with short-lived tokens; there is no AWS key to store or to leak. Three roles for one repository,
# each for its own occasion: a pull request, or a job of one GitHub environment on the main branch.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  # The branch is checked here, in the "ref" claim. The reviewer of "prod" is set in GitHub, and both environments have to
  # exist before this root is applied: GitHub makes a missing one without any protection.
  ci_roles = {
    # Runs code from a pull request before anyone has read it, so it only reads.
    ci-plan = {
      claims = { sub = "${var.github_subject}:pull_request" }
      policy = local.ci_plan_policy
    }
    ci-apply = {
      claims = { sub = "${var.github_subject}:environment:prod", ref = "refs/heads/main" }
      policy = local.ci_apply_policy
    }
    # An environment of its own: an image build runs other people's code from Maven and npm, and in "prod" that code could
    # sign in as ci-apply too.
    ci-image-push = {
      claims = { sub = "${var.github_subject}:environment:images", ref = "refs/heads/main" }
      policy = local.ci_image_push_policy
    }
  }

  ci_trust_policies = {
    for name, role in local.ci_roles : name => {
      Version = "2012-10-17"
      Statement = [{
        Effect    = "Allow"
        Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            for claim, value in merge({ aud = "sts.amazonaws.com" }, role.claims) : "token.actions.githubusercontent.com:${claim}" => value
          }
        }
      }]
    }
  }

  state_arn = "arn:aws:s3:::${var.state_bucket}"

  # On top of AWS's ReadOnlyAccess. The plan runs with -lock=false, so it never writes to the state bucket.
  ci_plan_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "GenerateUnusedPasswords" # a plan opens the password generator too, and throws the result away
        Effect   = "Allow"
        Action   = ["secretsmanager:GetRandomPassword"]
        Resource = ["*"]
      },
      {
        Sid    = "NoSecretsNoLogsNoPeople"
        Effect = "Deny"
        Action = [
          "cloudtrail:LookupEvents",
          "cognito-idp:AdminGet*", "cognito-idp:AdminList*", "cognito-idp:ListUsers", "cognito-idp:ListUsersInGroup",
          "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue",
          "logs:FilterLogEvents", "logs:GetLogEvents", "logs:GetLogRecord", "logs:GetQueryResults", "logs:StartLiveTail",
          "logs:StartQuery", "rds:DownloadCompleteDBLogFile", "rds:DownloadDBLogFilePortion", "ssm:GetParameter*",
        ]
        Resource = ["*"]
      },
      {
        Sid         = "NoFilesButTheState"
        Effect      = "Deny"
        Action      = ["s3:GetObject", "s3:GetObjectVersion"]
        NotResource = ["${local.state_arn}/*"]
      },
    ]
  }

  ci_apply_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # Whole services, not single actions: a create, a change and a destroy of one resource already need a dozen
        # calls, a provider update adds more, and a missing one stops an apply halfway. Most of these resources get a
        # random ID from AWS, so a name pattern can't narrow them.
        Sid    = "ServicesOfPlatformAndService"
        Effect = "Allow"
        Action = [
          "acm:*", "application-autoscaling:*", "cloudfront:*", "cloudwatch:*", "cognito-idp:*", "ec2:*", "ecr:*", "ecs:*",
          "elasticache:*", "elasticloadbalancing:*", "kms:*", "logs:*", "rds:*", "route53:*", "route53resolver:*", "secretsmanager:*",
          "servicediscovery:*", "sns:*", "wafv2:*",
        ]
        Resource  = ["*"]
        Condition = { StringEquals = { "aws:RequestedRegion" = [var.region, "us-east-1"] } }
      },
      {
        Sid      = "LogBuckets"
        Effect   = "Allow"
        Action   = ["s3:*"]
        Resource = ["arn:aws:s3:::${var.name_prefix}-alb-logs-*", "arn:aws:s3:::${var.name_prefix}-cloudfront-logs-*", "arn:aws:s3:::aws-waf-logs-${var.name_prefix}-*"]
      },
      {
        Sid      = "ReadState"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetObject"]
        Resource = [local.state_arn, "${local.state_arn}/*"]
      },
      {
        Sid      = "WriteStateOfPlatformAndService"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${local.state_arn}/platform/*", "${local.state_arn}/service/*"]
      },
      {
        Sid      = "ReleaseStateLock"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject"]
        Resource = ["${local.state_arn}/platform/*.tflock", "${local.state_arn}/service/*.tflock"]
      },
      {
        Sid    = "RolesOnlyInsideTheBoundary"
        Effect = "Allow"
        Action = [
          "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy",
          "iam:DeleteRolePolicy", "iam:PutRolePermissionsBoundary",
        ]
        Resource  = ["arn:aws:iam::${local.account_id}:role/${var.name_prefix}-*"]
        Condition = { StringEquals = { "iam:PermissionsBoundary" = aws_iam_policy.boundary.arn } }
      },
      {
        Sid      = "ReadAndTagRoles" # these calls don't know the boundary condition
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:TagRole", "iam:UntagRole"]
        Resource = ["arn:aws:iam::${local.account_id}:role/${var.name_prefix}-*"]
      },
      {
        Sid       = "HandRolesToTheirServices"
        Effect    = "Allow"
        Action    = ["iam:PassRole"]
        Resource  = ["arn:aws:iam::${local.account_id}:role/${var.name_prefix}-*"]
        Condition = { StringEquals = { "iam:PassedToService" = ["ecs-tasks.amazonaws.com", "vpc-flow-logs.amazonaws.com"] } }
      },
      {
        Sid      = "RolesThatAwsServicesMakeForThemselves"
        Effect   = "Allow"
        Action   = ["iam:CreateServiceLinkedRole"]
        Resource = ["arn:aws:iam::${local.account_id}:role/aws-service-role/*"]
        Condition = {
          StringEquals = {
            "iam:AWSServiceName" = [
              "ecs.amazonaws.com", "ecs.application-autoscaling.amazonaws.com", "elasticache.amazonaws.com",
              "elasticloadbalancing.amazonaws.com", "rds.amazonaws.com", "vpcorigin.cloudfront.amazonaws.com", "wafv2.amazonaws.com",
            ]
          }
        }
      },
      {
        # What Terraform never needs: reading a secret back, pushing an image, people of the account or of the user pool,
        # keys, becoming another role, and rules for all logs at once, which no list of ARNs stops and which could hide
        # events from the audit alarms. A release could still hand the secrets to somebody through a task, a new role or a
        # secret's own policy, so the review before it has to look.
        Sid    = "NeverNeeded"
        Effect = "Deny"
        Action = [
          "cognito-idp:Admin*", "cognito-idp:ListUsers*", "ecr:PutImage", "iam:CreateAccessKey", "iam:CreateLoginProfile",
          "iam:CreateUser", "iam:DeleteRolePermissionsBoundary", "logs:DeleteAccountPolicy", "logs:PutAccountPolicy",
          "secretsmanager:BatchGetSecretValue", "secretsmanager:GetSecretValue", "sts:AssumeRole",
        ]
        Resource = ["*"]
      },
      {
        Sid    = "HandsOffThisRoot"
        Effect = "Deny"
        Action = ["*"]
        Resource = [
          aws_iam_policy.boundary.arn,
          aws_iam_openid_connect_provider.github.arn,
          "arn:aws:iam::${local.account_id}:role/${var.name_prefix}-ci-*",
          "arn:aws:iam::${local.account_id}:role/${local.name}-*",
          aws_kms_key.main.arn,
          aws_sns_topic.alarms.arn,
          aws_s3_bucket.trail.arn,
          "${aws_s3_bucket.trail.arn}/*",
          "arn:aws:logs:${var.region}:${local.account_id}:log-group:/${local.name}/*",
          "arn:aws:cloudwatch:${var.region}:${local.account_id}:alarm:${local.name}-*",
        ]
      },
    ]
  }

  ci_image_push_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SignInToRegistry" # this call has no resource
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = ["*"]
      },
      {
        Sid    = "PushTwoImages"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload",
          "ecr:PutImage", "ecr:UploadLayerPart",
        ]
        Resource = [for name in ["api", "detector"] : "arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.name_prefix}/${name}"]
      },
    ]
  }
}

resource "aws_iam_role" "ci" {
  for_each = local.ci_roles

  name                 = "${var.name_prefix}-${each.key}"
  assume_role_policy   = jsonencode(local.ci_trust_policies[each.key])
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "ci" {
  for_each = local.ci_roles

  name   = each.key
  role   = aws_iam_role.ci[each.key].id
  policy = jsonencode(each.value.policy)
}

resource "aws_iam_role_policy_attachment" "ci_plan_read_only" {
  role       = aws_iam_role.ci["ci-plan"].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

output "ci_role_arns" {
  description = "For the role-to-assume setting of the GitHub workflows."
  value       = { for name, role in aws_iam_role.ci : name => role.arn }
}
