mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }

  mock_resource "aws_kms_key" {
    defaults        = { arn = "arn:aws:kms:eu-north-1:111122223333:key/account" }
    override_during = plan
  }

  mock_resource "aws_s3_bucket" {
    defaults        = { arn = "arn:aws:s3:::triage-account-trail-test" }
    override_during = plan
  }

  mock_resource "aws_sns_topic" {
    defaults        = { arn = "arn:aws:sns:eu-north-1:111122223333:triage-account-alarms" }
    override_during = plan
  }

  mock_resource "aws_iam_policy" {
    defaults        = { arn = "arn:aws:iam::111122223333:policy/triage-account-boundary" }
    override_during = plan
  }

  mock_resource "aws_iam_openid_connect_provider" {
    defaults        = { arn = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
    override_during = plan
  }
}

variables {
  allowed_account_ids = ["111122223333"]
  state_bucket        = "triage-tfstate-test"
  github_subject      = "repo:example-owner@1/example-repo@2"
  alarm_email         = "alarms@example.com"
}

run "ci_roles_trust_one_repository" {
  command = plan

  assert {
    condition = { for name, policy in local.ci_trust_policies : name => policy.Statement[0].Condition.StringEquals } == {
      ci-plan = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:example-owner@1/example-repo@2:pull_request"
      }
      ci-apply = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:example-owner@1/example-repo@2:environment:prod"
        "token.actions.githubusercontent.com:ref" = "refs/heads/main"
      }
      ci-image-push = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:example-owner@1/example-repo@2:environment:images"
        "token.actions.githubusercontent.com:ref" = "refs/heads/main"
      }
    }
    error_message = "Exactly this repository: pull requests may plan, and only main may change things, each role from its own environment."
  }

  assert {
    condition     = alltrue([for policy in local.ci_trust_policies : length(policy.Statement) == 1 && keys(policy.Statement[0].Condition) == ["StringEquals"]])
    error_message = "One statement and an exact comparison: no second way in."
  }
}

run "the_plan_role_only_reads" {
  command = plan

  assert {
    condition     = flatten([for statement in local.ci_plan_policy.Statement : statement.Action if statement.Effect == "Allow"]) == ["secretsmanager:GetRandomPassword"]
    error_message = "Beyond ReadOnlyAccess a plan needs one call, the password generator."
  }

  assert {
    condition = length(setsubtract([
      "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "logs:FilterLogEvents", "logs:GetLogEvents", "logs:GetLogRecord",
      "logs:GetQueryResults", "logs:StartLiveTail", "logs:StartQuery", "rds:DownloadCompleteDBLogFile", "rds:DownloadDBLogFilePortion",
      "cloudtrail:LookupEvents", "ssm:GetParameter*",
      "cognito-idp:AdminGet*", "cognito-idp:AdminList*", "cognito-idp:ListUsers", "cognito-idp:ListUsersInGroup",
      ], flatten([
        for statement in local.ci_plan_policy.Statement : statement.Action if statement.Effect == "Deny" && try(statement.Resource, []) == ["*"]
    ]))) == 0
    error_message = "Code from a pull request must not read a secret, a log or the list of people, by any of the ways ReadOnlyAccess leaves open."
  }

  assert {
    condition = one([for statement in local.ci_plan_policy.Statement : statement if statement.Sid == "NoFilesButTheState"]) == {
      Sid         = "NoFilesButTheState"
      Effect      = "Deny"
      Action      = ["s3:GetObject", "s3:GetObjectVersion"]
      NotResource = ["arn:aws:s3:::triage-tfstate-test/*"]
    }
    error_message = "From S3 it reads the state and nothing else, so not the audit log either."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.ci_plan_read_only.policy_arn == "arn:aws:iam::aws:policy/ReadOnlyAccess"
    error_message = "The only attached policy is AWS's read-only one."
  }
}

run "the_apply_role_cannot_become_an_administrator" {
  command = plan

  # Every right it has, by what it reaches. A wider resource or a new statement has to be written here too.
  assert {
    condition = { for statement in local.ci_apply_policy.Statement : statement.Sid => statement.Resource if statement.Effect == "Allow" } == {
      ServicesOfPlatformAndService          = ["*"]
      LogBuckets                            = ["arn:aws:s3:::triage-alb-logs-*", "arn:aws:s3:::triage-cloudfront-logs-*", "arn:aws:s3:::aws-waf-logs-triage-*"]
      ReadState                             = ["arn:aws:s3:::triage-tfstate-test", "arn:aws:s3:::triage-tfstate-test/*"]
      WriteStateOfPlatformAndService        = ["arn:aws:s3:::triage-tfstate-test/platform/*", "arn:aws:s3:::triage-tfstate-test/service/*"]
      ReleaseStateLock                      = ["arn:aws:s3:::triage-tfstate-test/platform/*.tflock", "arn:aws:s3:::triage-tfstate-test/service/*.tflock"]
      RolesOnlyInsideTheBoundary            = ["arn:aws:iam::111122223333:role/triage-*"]
      ReadAndTagRoles                       = ["arn:aws:iam::111122223333:role/triage-*"]
      HandRolesToTheirServices              = ["arn:aws:iam::111122223333:role/triage-*"]
      RolesThatAwsServicesMakeForThemselves = ["arn:aws:iam::111122223333:role/aws-service-role/*"]
    }
    error_message = "What the role may reach changed."
  }

  assert {
    condition = alltrue([
      for statement in local.ci_apply_policy.Statement :
      toset(statement.Action) == toset([
        "acm:*", "application-autoscaling:*", "cloudfront:*", "cloudwatch:*", "cognito-idp:*", "ec2:*", "ecr:*", "ecs:*",
        "elasticache:*", "elasticloadbalancing:*", "kms:*", "logs:*", "rds:*", "route53:*", "route53resolver:*", "secretsmanager:*",
        "servicediscovery:*", "sns:*", "wafv2:*",
      ]) && statement.Condition == { StringEquals = { "aws:RequestedRegion" = ["eu-north-1", "us-east-1"] } }
      if statement.Sid == "ServicesOfPlatformAndService"
    ])
    error_message = "The list of services, or the two Regions they may be used in, changed."
  }

  # Every IAM action it has. A new one has to be added here too.
  assert {
    condition = toset(flatten([
      for statement in local.ci_apply_policy.Statement : [for action in statement.Action : action if startswith(action, "iam:")] if statement.Effect == "Allow"
      ])) == toset([
      "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
      "iam:PutRolePermissionsBoundary", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:TagRole", "iam:UntagRole", "iam:PassRole", "iam:CreateServiceLinkedRole",
    ])
    error_message = "The list of IAM rights changed."
  }

  assert {
    condition = alltrue([
      for statement in local.ci_apply_policy.Statement :
      statement.Resource == ["arn:aws:iam::111122223333:role/triage-*"] &&
      try(statement.Condition.StringEquals["iam:PermissionsBoundary"], "") == "arn:aws:iam::111122223333:policy/triage-account-boundary"
      if statement.Effect == "Allow" && length(setintersection(statement.Action, [
        "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
        "iam:PutRolePermissionsBoundary",
      ])) > 0
    ])
    error_message = "Every right to create or change a role holds only for our prefix and only inside the boundary."
  }

  assert {
    condition = one([
      for statement in local.ci_apply_policy.Statement : toset(statement.Condition.StringEquals["iam:PassedToService"])
      if statement.Effect == "Allow" && contains(statement.Action, "iam:PassRole")
    ]) == toset(["ecs-tasks.amazonaws.com", "vpc-flow-logs.amazonaws.com"])
    error_message = "A role may be handed only to the two services that use ours."
  }

  assert {
    condition     = !contains(flatten([for statement in local.ci_apply_policy.Statement : statement.Action if statement.Effect == "Allow"]), "*")
    error_message = "No administrator access."
  }

  assert {
    condition = alltrue([
      for action in [
        "iam:CreateUser", "iam:CreateAccessKey", "iam:DeleteRolePermissionsBoundary", "secretsmanager:GetSecretValue", "sts:AssumeRole",
        "ecr:PutImage", "logs:PutAccountPolicy", "logs:DeleteAccountPolicy", "cognito-idp:Admin*", "cognito-idp:ListUsers*",
      ] :
      contains(one([for statement in local.ci_apply_policy.Statement : statement.Action if statement.Sid == "NeverNeeded" && statement.Effect == "Deny"]), action)
    ])
    error_message = "No users, no keys, no way out of the boundary, no reading of secrets, no other role, no images, no rules for all logs at once, no people or roles in the user pool."
  }

  assert {
    condition = alltrue([
      for arn in [
        "arn:aws:iam::111122223333:policy/triage-account-boundary", "arn:aws:iam::111122223333:role/triage-ci-*",
        "arn:aws:s3:::triage-account-trail-test/*", "arn:aws:kms:eu-north-1:111122223333:key/account",
        "arn:aws:sns:eu-north-1:111122223333:triage-account-alarms", "arn:aws:logs:eu-north-1:111122223333:log-group:/triage-account/*",
        "arn:aws:cloudwatch:eu-north-1:111122223333:alarm:triage-account-*",
      ] :
      contains(one([for statement in local.ci_apply_policy.Statement : statement.Resource if statement.Effect == "Deny" && statement.Action == ["*"]]), arn)
    ])
    error_message = "CI must not change the boundary, its own roles or the audit log."
  }
}

run "the_push_role_knows_two_repositories" {
  command = plan

  assert {
    condition = toset(flatten([for statement in local.ci_image_push_policy.Statement : statement.Resource if statement.Action != ["ecr:GetAuthorizationToken"]])) == toset([
      "arn:aws:ecr:eu-north-1:111122223333:repository/triage/api", "arn:aws:ecr:eu-north-1:111122223333:repository/triage/detector",
    ])
    error_message = "Only the two image repositories."
  }

  assert {
    condition = toset(flatten([for statement in local.ci_image_push_policy.Statement : statement.Action if statement.Action != ["ecr:GetAuthorizationToken"]])) == toset([
      "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
    ])
    error_message = "The six calls of a push, so it can neither delete an image nor change a repository."
  }
}

run "the_boundary_has_no_iam_and_no_wildcard" {
  command = plan

  assert {
    condition = alltrue([
      for action in flatten(local.boundary_policy.Statement[*].Action) :
      contains(["ecr", "secretsmanager", "logs", "kms", "cognito-idp"], split(":", action)[0]) && !endswith(action, ":*")
    ])
    error_message = "A role of this stack never needs more than images, secrets, logs, keys and people."
  }

  assert {
    condition = { for statement in local.boundary_policy.Statement : statement.Sid => statement.Resource } == {
      SignInToRegistry = ["*"]
      PullImages       = ["arn:aws:ecr:eu-north-1:111122223333:repository/triage/*"]
      ReadSecrets = [
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:triage/*", "arn:aws:secretsmanager:eu-north-1:111122223333:secret:rds!db-*",
      ]
      WriteLogs                    = ["arn:aws:logs:eu-north-1:111122223333:log-group:/triage/*"]
      KeysOnlyThroughThoseServices = ["arn:aws:kms:eu-north-1:111122223333:key/*"]
      PeopleOfThisStack            = ["arn:aws:cognito-idp:eu-north-1:111122223333:userpool/*"]
    }
    error_message = "What a role of this stack may reach at most changed."
  }

  # Written out: the two task roles of infra/service together. ListUsers and AdminGetUser are not among them.
  assert {
    condition = toset(one([for statement in local.boundary_policy.Statement : statement.Action if statement.Sid == "PeopleOfThisStack"])) == toset([
      "cognito-idp:AdminInitiateAuth", "cognito-idp:AdminRespondToAuthChallenge", "cognito-idp:AdminUserGlobalSignOut",
      "cognito-idp:AdminRevokeUserSession", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminCreateUser",
      "cognito-idp:AdminAddUserToGroup", "cognito-idp:AdminRemoveUserFromGroup", "cognito-idp:AdminListGroupsForUser",
      "cognito-idp:AdminDisableUser", "cognito-idp:AdminEnableUser", "cognito-idp:ListUsersInGroup",
      "cognito-idp:CreateGroup", "cognito-idp:SetUserPoolSessionConfiguration",
    ])
    error_message = "The list of calls to Cognito that a role of this stack may ever make changed."
  }

  assert {
    condition = one([
      for statement in local.boundary_policy.Statement : statement.Condition.StringEquals["kms:ViaService"] if statement.Sid == "KeysOnlyThroughThoseServices"
    ]) == ["secretsmanager.eu-north-1.amazonaws.com", "logs.eu-north-1.amazonaws.com"]
    error_message = "The keys may be used only through Secrets Manager and CloudWatch Logs."
  }

  assert {
    condition     = output.permissions_boundary_arn == "arn:aws:iam::111122223333:policy/triage-account-boundary"
    error_message = "platform and service read this output."
  }
}

run "the_trail_covers_the_whole_account" {
  command = plan

  assert {
    condition     = aws_cloudtrail.main.is_multi_region_trail && aws_cloudtrail.main.include_global_service_events && aws_cloudtrail.main.enable_log_file_validation
    error_message = "All Regions, global services, and signed digests."
  }

  assert {
    condition     = aws_s3_bucket_versioning.trail.versioning_configuration[0].status == "Enabled" && aws_s3_bucket_lifecycle_configuration.trail.rule[0].expiration[0].days == 365
    error_message = "A year of log files, and a deleted one can be brought back."
  }

  assert {
    condition = alltrue([
      for statement in local.trail_bucket_policy.Statement :
      statement.Condition.StringEquals["aws:SourceArn"] == "arn:aws:cloudtrail:eu-north-1:111122223333:trail/triage-account" if statement.Effect == "Allow"
    ])
    error_message = "Only our own trail may write to the bucket."
  }

  assert {
    condition     = aws_cloudtrail.main.name == "triage-account"
    error_message = "The bucket and key policies name the trail by this name."
  }
}

run "four_events_ring" {
  command = plan

  assert {
    condition     = toset(keys(aws_cloudwatch_metric_alarm.audit)) == toset(["root-used", "iam-changed", "security-groups-changed", "trail-changed"])
    error_message = "Root, IAM, security groups and the trail itself."
  }

  assert {
    condition = alltrue([
      for alarm, text in {
        root-used               = "($.userIdentity.type = \"Root\")"
        iam-changed             = "($.eventSource = \"iam.amazonaws.com\")"
        security-groups-changed = "($.eventName = \"AuthorizeSecurityGroupIngress\")"
        trail-changed           = "($.eventName = \"StopLogging\")"
      } : strcontains(aws_cloudwatch_log_metric_filter.audit[alarm].pattern, text)
    ])
    error_message = "The patterns must name the events."
  }

  assert {
    condition     = toset([for notification in aws_budgets_budget.monthly.notification : notification.notification_type]) == toset(["ACTUAL", "FORECASTED"])
    error_message = "A warning for money spent and one for the forecast."
  }

  assert {
    condition     = aws_budgets_budget.monthly.cost_types[0].include_credit == false
    error_message = "A budget that counts credits as income stays silent until they are gone."
  }
}

run "a_wildcard_repository_is_refused" {
  command = plan

  variables {
    github_subject = "repo:example-owner/*"
  }

  expect_failures = [var.github_subject]
}

run "an_empty_account_list_is_refused" {
  command = plan

  variables {
    allowed_account_ids = []
  }

  expect_failures = [var.allowed_account_ids]
}
