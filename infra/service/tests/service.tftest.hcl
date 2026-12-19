mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }

  mock_resource "aws_cloudfront_origin_request_policy" {
    defaults        = { id = "all-headers" }
    override_during = plan
  }

  mock_resource "aws_lb" {
    defaults = {
      arn        = "arn:aws:elasticloadbalancing:eu-north-1:111122223333:loadbalancer/app/triage/0123456789abcdef"
      arn_suffix = "app/triage/0123456789abcdef"
    }
    override_during = plan
  }

  mock_resource "aws_lb_target_group" {
    defaults = {
      arn        = "arn:aws:elasticloadbalancing:eu-north-1:111122223333:targetgroup/triage-api/0123456789abcdef"
      arn_suffix = "targetgroup/triage-api/0123456789abcdef"
    }
    override_during = plan
  }
}

mock_provider "aws" {
  alias = "us_east_1"

  mock_resource "aws_wafv2_web_acl" {
    defaults        = { arn = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/triage/1" }
    override_during = plan
  }
}

override_data {
  target = data.terraform_remote_state.account
  values = {
    outputs = { permissions_boundary_arn = "arn:aws:iam::111122223333:policy/triage-boundary" }
  }
}

override_data {
  target = data.terraform_remote_state.platform
  values = {
    outputs = {
      vpc_id             = "vpc-1"
      app_subnet_ids     = ["subnet-a", "subnet-b", "subnet-c"]
      security_group_ids = { api = "sg-api", migrate = "sg-migrate", detector = "sg-detector" }
      endpoint_ids       = { "ecr.api" = "vpce-ecr-api", "ecr.dkr" = "vpce-ecr-dkr", logs = "vpce-logs", secretsmanager = "vpce-secrets" }
      private_zone       = "triage.internal"
      kms_key_arns = {
        data = "arn:aws:kms:eu-north-1:111122223333:key/data"
        logs = "arn:aws:kms:eu-north-1:111122223333:key/logs"
      }
      repository_urls = { api = "registry.example/triage/api", detector = "registry.example/triage/detector" }
      repository_arns = {
        api      = "arn:aws:ecr:eu-north-1:111122223333:repository/triage/api"
        detector = "arn:aws:ecr:eu-north-1:111122223333:repository/triage/detector"
      }
      secret_arns = {
        db_app     = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-app"
        cache_url  = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:cache-url"
        basic_auth = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:basic-auth"
        db_owner   = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-owner"
      }
      db                = { identifier = "triage-db", host = "db.example", port = 5432, name = "phishdet" }
      cache_cluster_ids = ["triage-cache-001", "triage-cache-002"]
    }
  }
}

variables {
  allowed_account_ids = ["111122223333"]
  state_bucket        = "triage-tfstate-test"
  domain_name         = "app.example.com"
  hosted_zone_name    = "example.com"
  alarm_email         = "alarms@example.com"
  image_digests = {
    api      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    detector = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }
}

# --- the tasks --------------------------------------------------------------------------------------------------------

run "every_container_is_locked_down" {
  command = plan

  assert {
    condition     = toset(keys(local.containers)) == toset(["api", "detector", "migrate"])
    error_message = "Three tasks."
  }

  assert {
    condition = alltrue([
      for container in local.containers :
      container.readonlyRootFilesystem && container.user == "10001" && container.linuxParameters.capabilities.drop == ["ALL"] &&
      container.linuxParameters.tmpfs[0].containerPath == "/tmp" && container.linuxParameters.tmpfs[0].size == 64 &&
      container.stopTimeout == 30
    ])
    error_message = "Read-only disk, a 64 MiB /tmp in memory, user 10001, no capabilities, 30 s to stop: in all three."
  }

  assert {
    condition = (
      endswith(local.containers.api.image, "api@sha256:${join("", [for i in range(64) : "a"])}") &&
      endswith(local.containers.detector.image, "detector@sha256:${join("", [for i in range(64) : "b"])}") &&
      local.containers.migrate.image == local.containers.api.image
    )
    error_message = "Images are named by digest, and migrate runs the api image."
  }

  assert {
    condition     = alltrue([for task in aws_ecs_task_definition.main : task.task_role_arn == null && task.skip_destroy])
    error_message = "No task may have AWS rights of its own, and old revisions stay for a rollback."
  }
}

run "health_checks_where_there_is_a_server" {
  command = plan

  assert {
    condition = (
      strcontains(local.containers.api.healthCheck.command[3], "/dev/tcp/127.0.0.1/8000") && local.containers.api.healthCheck.startPeriod == 40 &&
      strcontains(local.containers.detector.healthCheck.command[3], "127.0.0.1:8080/healthz") && local.containers.detector.healthCheck.startPeriod == 10
    )
    error_message = "ECS ignores the images' own checks, so the api and the detector need theirs here."
  }

  assert {
    condition     = !can(local.containers.migrate.healthCheck) && !can(local.containers.migrate.portMappings) && local.containers.migrate.command == ["--spring.profiles.active=migrate"]
    error_message = "migrate has no server; its result is the exit code."
  }
}

run "settings_the_app_reads" {
  command = plan

  assert {
    condition = local.tasks.api.environment == {
      DB_HOST = "db.example", DB_PORT = "5432", DB_NAME = "phishdet", DB_SSLMODE = "verify-full", DB_SSLROOTCERT = "/app/rds-ca.pem"
      DB_USER = "phishdet_app", DETECTOR_URL = "http://detector.triage.internal:8080"
    }
    error_message = "Plain settings of the api."
  }

  assert {
    condition = { for secret in local.containers.api.secrets : secret.name => secret.valueFrom } == {
      DB_PASSWORD         = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-app"
      CACHE_URL           = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:cache-url"
      BASIC_AUTH_USER     = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:basic-auth:username::"
      BASIC_AUTH_PASSWORD = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:basic-auth:password::"
    }
    error_message = "Secrets of the api."
  }

  assert {
    condition = { for secret in local.containers.migrate.secrets : secret.name => secret.valueFrom } == {
      DB_MIGRATION_USER     = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-owner:username::"
      DB_MIGRATION_PASSWORD = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-owner:password::"
      APP_DB_PASSWORD       = "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-app"
    }
    error_message = "Secrets of migrate."
  }

  assert {
    condition     = local.tasks.detector.environment == { DETECTOR_WORKERS = "4" } && length(local.containers.detector.secrets) == 0
    error_message = "The detector reads hostile mail, so it gets no secret at all."
  }
}

run "each_role_reads_only_its_own_secrets" {
  command = plan

  assert {
    condition = {
      for name, policy in local.execution_policies : name =>
      toset(flatten([for statement in policy.Statement : statement.Resource if contains(statement.Action, "secretsmanager:GetSecretValue")]))
      } == {
      api = toset([
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-app",
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:cache-url",
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:basic-auth",
      ])
      detector = toset([])
      migrate = toset([
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-owner",
        "arn:aws:secretsmanager:eu-north-1:111122223333:secret:db-app",
      ])
    }
    error_message = "A role may read exactly the secrets of its own task."
  }

  assert {
    condition = alltrue([
      for name in ["api", "migrate"] : one([
        for statement in local.execution_policies[name].Statement : statement if contains(statement.Action, "kms:Decrypt")
        ]) == {
        Sid       = "DecryptOwnSecrets"
        Effect    = "Allow"
        Action    = ["kms:Decrypt"]
        Resource  = ["arn:aws:kms:eu-north-1:111122223333:key/data"]
        Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.eu-north-1.amazonaws.com" } }
      }
    ])
    error_message = "Without the key no secret can be read, and the key may be used for secrets only."
  }

  assert {
    condition     = alltrue([for action in flatten(local.execution_policies.detector.Statement[*].Action) : contains(["ecr", "logs"], split(":", action)[0])])
    error_message = "The detector has no secrets, so its role gets neither the key nor the right to read one."
  }

  assert {
    condition = alltrue([
      for policy in local.execution_policies : one([
        for statement in policy.Statement : toset(statement.Condition.StringEquals["aws:SourceVpce"]) if contains(statement.Action, "ecr:BatchGetImage")
      ]) == toset(["vpce-ecr-api", "vpce-ecr-dkr"])
    ])
    error_message = "Images are pulled only through our two registry endpoints."
  }

  assert {
    condition = alltrue([
      for name in ["api", "migrate"] : one([
        for statement in local.execution_policies[name].Statement : statement.Condition.StringEquals["aws:SourceVpce"] if contains(statement.Action, "secretsmanager:GetSecretValue")
      ]) == ["vpce-secrets"]
    ])
    error_message = "Secrets are read only through our endpoint."
  }

  assert {
    condition     = alltrue([for role in aws_iam_role.execution : role.permissions_boundary == "arn:aws:iam::111122223333:policy/triage-boundary"])
    error_message = "Every role carries the account's permissions boundary."
  }
}

# --- the services -----------------------------------------------------------------------------------------------------

run "nothing_runs_before_the_first_migration" {
  command = plan

  assert {
    condition     = aws_ecs_service.api.desired_count == 0 && aws_ecs_service.detector.desired_count == 0
    error_message = "Both services start with no tasks."
  }

  assert {
    condition     = length(aws_appautoscaling_target.main) == 0 && length(aws_appautoscaling_policy.main) == 0
    error_message = "Autoscaling is off by default."
  }

  assert {
    condition     = length([for name in keys(aws_cloudwatch_metric_alarm.main) : name if endswith(name, "_tasks") || name == "api_healthy_targets"]) == 0
    error_message = "Alarms on the number of tasks would ring at once."
  }
}

run "autoscaling_brings_its_alarms" {
  command = plan

  variables {
    autoscaling_enabled = true
  }

  assert {
    condition     = alltrue([for target in aws_appautoscaling_target.main : target.min_capacity == 3 && target.max_capacity == 6]) && length(aws_appautoscaling_target.main) == 2
    error_message = "Both services run 3 to 6 tasks."
  }

  assert {
    condition = alltrue([
      for name in ["api_tasks", "detector_tasks"] :
      aws_cloudwatch_metric_alarm.main[name].metric_name == "LiveTaskCount" && aws_cloudwatch_metric_alarm.main[name].treat_missing_data == "breaching"
    ])
    error_message = "ECS sends no data for a service without tasks, so missing data must ring."
  }
}

run "a_bad_release_goes_back" {
  command = plan

  assert {
    condition = alltrue([
      for service in [aws_ecs_service.api, aws_ecs_service.detector] :
      service.deployment_minimum_healthy_percent == 100 &&
      service.deployment_circuit_breaker[0].enable && service.deployment_circuit_breaker[0].rollback &&
      service.alarms[0].enable && service.alarms[0].rollback && service.platform_version == "1.4.0" && !service.enable_execute_command
    ])
    error_message = "All tasks stay up during a rollout, and a failed one is rolled back."
  }

  assert {
    condition = (
      toset(aws_ecs_service.api.alarms[0].alarm_names) == toset(["triage-alb-5xx", "triage-target-5xx", "triage-scan-errors"]) &&
      toset(aws_ecs_service.detector.alarms[0].alarm_names) == toset(["triage-scan-errors"])
    )
    error_message = "Only error alarms may stop a rollout."
  }

  assert {
    condition     = aws_service_discovery_service.detector.health_check_custom_config[0].failure_threshold == 1
    error_message = "Without this block the api would be sent to detectors that aren't healthy."
  }
}

# --- the way in -------------------------------------------------------------------------------------------------------

run "https_only_behind_cloudfront" {
  command = plan

  assert {
    condition = (
      aws_lb.main.internal && aws_lb.main.desync_mitigation_mode == "strictest" && aws_lb.main.drop_invalid_header_fields &&
      aws_lb.main.preserve_host_header && aws_lb.main.enable_deletion_protection
    )
    error_message = "An internal load balancer that refuses doubtful requests."
  }

  assert {
    condition     = aws_lb_listener.https.protocol == "HTTPS" && aws_lb_listener.https.port == 443 && startswith(aws_lb_listener.https.ssl_policy, "ELBSecurityPolicy-TLS13-1-2-")
    error_message = "TLS 1.2 or newer on port 443."
  }

  assert {
    condition = (
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].origin_protocol_policy == "https-only" &&
      toset(aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].origin_ssl_protocols[0].items) == toset(["TLSv1.2"])
    )
    error_message = "CloudFront reaches the load balancer over HTTPS only, and TLS 1.2 is the oldest version allowed."
  }

  assert {
    condition = alltrue([
      for rule in concat(values(aws_vpc_security_group_ingress_rule.in), [aws_vpc_security_group_egress_rule.alb_to_api]) :
      rule.cidr_ipv4 == null && rule.cidr_ipv6 == null
    ])
    error_message = "Rules name a group, never an address range such as 0.0.0.0/0."
  }
}

run "the_site_answers_on_its_own_name" {
  command = plan

  assert {
    condition     = aws_cloudfront_distribution.main.aliases == toset(["app.example.com"]) && aws_cloudfront_distribution.main.is_ipv6_enabled
    error_message = "Without the alias CloudFront refuses the name."
  }

  assert {
    condition = (
      toset(keys(aws_route53_record.site)) == toset(["A", "AAAA"]) &&
      alltrue([for type, record in aws_route53_record.site : record.type == type && record.name == "app.example.com"])
    )
    error_message = "An address record for IPv4 and one for IPv6."
  }

  assert {
    condition     = aws_acm_certificate.cloudfront.domain_name == "app.example.com" && aws_acm_certificate.alb.domain_name == "app.example.com"
    error_message = "Both certificates carry the site's name."
  }

  assert {
    condition     = aws_cloudfront_distribution.main.viewer_certificate[0].minimum_protocol_version == "TLSv1.2_2021"
    error_message = "Browsers need TLS 1.2 or newer."
  }
}

run "cloudfront_passes_the_password_on_and_keeps_nothing" {
  command = plan

  assert {
    condition = (
      aws_cloudfront_origin_request_policy.all_headers.headers_config[0].header_behavior == "allViewerAndWhitelistCloudFront" &&
      one(aws_cloudfront_origin_request_policy.all_headers.headers_config[0].headers).items == toset(["CloudFront-Viewer-Address"]) &&
      alltrue([
        for behavior in concat(aws_cloudfront_distribution.main.ordered_cache_behavior, aws_cloudfront_distribution.main.default_cache_behavior) :
        behavior.origin_request_policy_id == aws_cloudfront_origin_request_policy.all_headers.id
      ])
    )
    error_message = "Otherwise CloudFront drops Authorization and no one can sign in."
  }

  assert {
    condition = (
      data.aws_cloudfront_cache_policy.disabled.name == "Managed-CachingDisabled" &&
      alltrue([
        for behavior in concat(aws_cloudfront_distribution.main.ordered_cache_behavior, aws_cloudfront_distribution.main.default_cache_behavior) :
        behavior.cache_policy_id == data.aws_cloudfront_cache_policy.disabled.id
      ])
    )
    error_message = "Nothing is cached."
  }

  assert {
    condition = (
      aws_cloudfront_distribution.main.ordered_cache_behavior[0].path_pattern == "/api/*" &&
      contains(aws_cloudfront_distribution.main.ordered_cache_behavior[0].allowed_methods, "POST") &&
      aws_cloudfront_distribution.main.ordered_cache_behavior[0].viewer_protocol_policy == "https-only" &&
      aws_cloudfront_distribution.main.default_cache_behavior[0].viewer_protocol_policy == "redirect-to-https"
    )
    error_message = "The API takes a POST and refuses plain HTTP, the pages redirect."
  }
}

# --- the web firewall -------------------------------------------------------------------------------------------------

# The names are written out here on purpose: AWS ignores a misspelled one, so the code can't check itself.
run "body_rules_only_count" {
  command = plan

  assert {
    condition = {
      for rule in aws_wafv2_web_acl.main.rule : rule.name => toset(flatten([
        for group in rule.statement[0].managed_rule_group_statement : [
          for override in group.rule_action_override : override.name if length(override.action_to_use[0].count) == 1
        ]
      ])) if length(rule.statement[0].managed_rule_group_statement) == 1
      } == {
      AWSManagedRulesAmazonIpReputationList = toset([])
      AWSManagedRulesCommonRuleSet = toset([
        "SizeRestrictions_BODY", "EC2MetaDataSSRF_BODY", "GenericLFI_BODY", "GenericRFI_BODY", "CrossSiteScripting_BODY",
      ])
      AWSManagedRulesKnownBadInputsRuleSet = toset([
        "JavaDeserializationRCE_BODY", "Log4JRCE_BODY", "ReactJSRCE_BODY",
        "Java4Shell_BODY", "Ruby2Shell_MethodOverride_BODY", "Ruby2Shell_MULTIPARTMETHOD",
      ])
    }
    error_message = "Every rule that reads the body counts, and no other rule does."
  }

  assert {
    condition = alltrue([
      for rule in aws_wafv2_web_acl.main.rule : length(rule.override_action[0].none) == 1 if length(rule.statement[0].managed_rule_group_statement) == 1
    ])
    error_message = "No managed group may be switched to counting as a whole."
  }
}

run "the_rate_limit_covers_every_path" {
  command = plan

  assert {
    condition = one([
      for rule in aws_wafv2_web_acl.main.rule :
      length(rule.action[0].block) == 1 &&
      rule.statement[0].rate_based_statement[0].aggregate_key_type == "IP" &&
      length(rule.statement[0].rate_based_statement[0].scope_down_statement) == 0
      if length(rule.statement[0].rate_based_statement) == 1
    ])
    error_message = "One limit per address, with no narrowing to some paths."
  }

  assert {
    condition     = aws_wafv2_web_acl.main.scope == "CLOUDFRONT" && aws_cloudfront_distribution.main.web_acl_id == aws_wafv2_web_acl.main.arn
    error_message = "The firewall must stand in front of our distribution."
  }
}

run "firewall_logs_hide_mail_and_password" {
  command = plan

  assert {
    condition = {
      for protection in aws_wafv2_web_acl.main.data_protection_config[0].data_protection :
      protection.field[0].field_type => protection.action
    } == { BODY = "SUBSTITUTION", SINGLE_HEADER = "SUBSTITUTION" }
    error_message = "Neither the mail nor the password may reach the firewall's log."
  }

  assert {
    condition = one([
      for protection in aws_wafv2_web_acl.main.data_protection_config[0].data_protection :
      protection.field[0].field_keys if protection.field[0].field_type == "SINGLE_HEADER"
    ]) == tolist(["authorization"])
    error_message = "The protected header must be the one that carries the password."
  }

  assert {
    condition     = aws_wafv2_web_acl_logging_configuration.main.redacted_fields[0].single_header[0].name == "authorization"
    error_message = "The log's own setting hides the same header."
  }
}

# --- the logs ---------------------------------------------------------------------------------------------------------

run "one_writer_per_log_bucket" {
  command = plan

  assert {
    condition = {
      for name, policy in local.log_bucket_policies : name => join(",", distinct([for statement in policy.Statement : statement.Principal.Service if statement.Effect == "Allow"]))
      } == {
      alb        = "logdelivery.elasticloadbalancing.amazonaws.com"
      cloudfront = "delivery.logs.amazonaws.com"
      waf        = "delivery.logs.amazonaws.com"
    }
    error_message = "Only the service whose logs a bucket keeps may write to it."
  }

  assert {
    condition = alltrue(flatten([
      for policy in local.log_bucket_policies : [
        for statement in policy.Statement :
        strcontains(jsonencode(statement.Condition), "111122223333") if statement.Effect == "Allow"
      ]
    ]))
    error_message = "And only on behalf of this account."
  }

  assert {
    condition     = startswith(aws_s3_bucket.logs["waf"].bucket_prefix, "aws-waf-logs-")
    error_message = "AWS takes firewall logs only into a bucket with this start of the name."
  }
}

run "failures_in_the_log_become_metrics" {
  command = plan

  assert {
    condition     = aws_cloudwatch_log_metric_filter.api["HistoryErrors"].pattern == "{ ($.event = \"history_read_failed\") || ($.event = \"history_write_failed\") }"
    error_message = "The filter must be valid CloudWatch syntax."
  }

  assert {
    condition     = aws_cloudwatch_log_metric_filter.api["SignInFailures"].pattern == "{ ($.event = \"request\") && ($.status = 401) }"
    error_message = "Refused sign-ins are counted from the request line."
  }

  assert {
    condition     = toset(local.log_metrics.ScanErrors) == toset(["detector_unavailable", "analysis_failed", "sha_mismatch", "unhandled_error"])
    error_message = "The four ways a scan fails."
  }
}

# --- the variables ----------------------------------------------------------------------------------------------------

run "a_name_outside_the_zone_is_refused" {
  command = plan

  variables {
    domain_name = "app.example.org"
  }

  expect_failures = [var.domain_name]
}

run "a_tag_is_not_a_digest" {
  command = plan

  variables {
    image_digests = { api = "latest", detector = "latest" }
  }

  expect_failures = [var.image_digests]
}

run "an_empty_account_list_is_refused" {
  command = plan

  variables {
    allowed_account_ids = []
  }

  expect_failures = [var.allowed_account_ids]
}

# --- who may connect --------------------------------------------------------------------------------------------------

# The last run, because it applies: CloudFront's group can be looked up only when its VPC origin exists. The providers
# are mocks, so nothing is created.
run "cloudfront_is_the_only_way_in" {
  command = apply

  plan_options {
    target = [aws_vpc_security_group_ingress_rule.in, aws_vpc_security_group_egress_rule.alb_to_api]
  }

  override_data {
    target = data.aws_security_group.cloudfront
    values = { id = "sg-cloudfront" }
  }

  override_resource {
    target = aws_security_group.alb
    values = { id = "sg-alb" }
  }

  # Not the mock at the top: values made up during the plan change again in an apply.
  override_resource {
    target          = aws_lb.main
    override_during = apply
    values          = { arn = "arn:aws:elasticloadbalancing:eu-north-1:111122223333:loadbalancer/app/triage/0123456789abcdef" }
  }

  assert {
    condition = local.flows_in == {
      cloudfront_to_alb = { to = "sg-alb", from = "sg-cloudfront", port = 443 }
      alb_to_api        = { to = "sg-api", from = "sg-alb", port = 8000 }
    }
    error_message = "CloudFront may reach the load balancer, the load balancer the api, and nobody else either of them."
  }

  assert {
    condition     = one(data.aws_security_group.cloudfront.filter).values == toset(["CloudFront-VPCOrigins-Service-SG*"])
    error_message = "The group that CloudFront makes for VPC origins, not any other."
  }

  assert {
    condition = (
      aws_vpc_security_group_egress_rule.alb_to_api.security_group_id == "sg-alb" &&
      aws_vpc_security_group_egress_rule.alb_to_api.referenced_security_group_id == "sg-api" &&
      aws_vpc_security_group_egress_rule.alb_to_api.from_port == 8000
    )
    error_message = "The load balancer may open connections only to the api."
  }
}
