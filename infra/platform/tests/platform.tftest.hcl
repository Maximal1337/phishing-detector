mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["eu-north-1c", "eu-north-1a", "eu-north-1b"] }
  }

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }

  # The mock's own value has 8 characters, and the Valkey user needs at least 16.
  mock_ephemeral "aws_secretsmanager_random_password" {
    defaults = { random_password = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  }
}

override_data {
  target = data.terraform_remote_state.account
  values = {
    outputs = { permissions_boundary_arn = "arn:aws:iam::111122223333:policy/triage-boundary" }
  }
}

override_resource {
  target          = aws_kms_key.main["data"]
  override_during = plan
  values          = { arn = "arn:aws:kms:eu-north-1:111122223333:key/data" }
}

override_resource {
  target          = aws_kms_key.main["logs"]
  override_during = plan
  values          = { arn = "arn:aws:kms:eu-north-1:111122223333:key/logs" }
}

variables {
  allowed_account_ids = ["111122223333"]
  state_bucket        = "triage-tfstate-test"
}

run "three_private_zones" {
  command = plan

  assert {
    condition = (
      aws_subnet.app[*].availability_zone == ["eu-north-1a", "eu-north-1b", "eu-north-1c"] &&
      aws_subnet.data[*].availability_zone == ["eu-north-1a", "eu-north-1b", "eu-north-1c"]
    )
    error_message = "Both tiers need a subnet in each of the three zones."
  }

  assert {
    condition     = length(distinct(concat(aws_subnet.app[*].cidr_block, aws_subnet.data[*].cidr_block))) == 6
    error_message = "The six subnets must not share an address range."
  }

  assert {
    condition     = alltrue([for subnet in concat(aws_subnet.app, aws_subnet.data) : subnet.map_public_ip_on_launch != true])
    error_message = "No subnet may hand out public addresses."
  }
}

run "endpoints_in_every_zone" {
  command = plan

  override_resource {
    target          = aws_subnet.app[0]
    override_during = plan
    values          = { id = "subnet-a" }
  }

  override_resource {
    target          = aws_subnet.app[1]
    override_during = plan
    values          = { id = "subnet-b" }
  }

  override_resource {
    target          = aws_subnet.app[2]
    override_during = plan
    values          = { id = "subnet-c" }
  }

  assert {
    condition     = alltrue([for endpoint in aws_vpc_endpoint.interface : endpoint.subnet_ids == toset(["subnet-a", "subnet-b", "subnet-c"])])
    error_message = "Each endpoint needs an address in every zone."
  }

  assert {
    condition     = toset(keys(aws_vpc_endpoint.interface)) == toset(["ecr.api", "ecr.dkr", "logs", "secretsmanager"])
    error_message = "The four interface endpoints the tasks need, and no other."
  }

  assert {
    condition     = alltrue([for endpoint in aws_vpc_endpoint.interface : endpoint.private_dns_enabled])
    error_message = "Without private DNS the tasks would look for the public addresses."
  }

  assert {
    condition = alltrue([
      for statement in local.interface_endpoint_policy.Statement :
      statement.Condition == { StringEquals = { "aws:PrincipalAccount" = "111122223333" } }
    ]) && alltrue([for endpoint in aws_vpc_endpoint.interface : jsondecode(endpoint.policy) == local.interface_endpoint_policy])
    error_message = "Every endpoint accepts only identities of this account."
  }

  assert {
    condition = (
      local.s3_endpoint_policy.Statement[*].Action == ["s3:GetObject"] &&
      local.s3_endpoint_policy.Statement[0].Resource == "arn:aws:s3:::prod-eu-north-1-starport-layer-bucket/*" &&
      jsondecode(aws_vpc_endpoint.s3.policy) == local.s3_endpoint_policy
    )
    error_message = "Through the S3 endpoint only ECR's layer bucket may be read."
  }
}

run "who_may_open_a_connection" {
  command = plan

  assert {
    condition = toset([for flow in local.flows : "${flow.from}>${flow.to}:${flow.port}"]) == toset([
      "api>detector:8080", "api>db:5432", "api>cache:6379", "api>endpoints:443",
      "migrate>db:5432", "migrate>endpoints:443",
      "detector>endpoints:443",
    ])
    error_message = "The list of allowed connections changed."
  }

  assert {
    condition     = toset(keys(aws_vpc_security_group_egress_rule.s3)) == toset(["api", "migrate", "detector"])
    error_message = "Only the tasks pull image layers from S3."
  }

  assert {
    condition = alltrue([
      for rule in concat(
        values(aws_vpc_security_group_egress_rule.flow), values(aws_vpc_security_group_ingress_rule.flow),
        values(aws_vpc_security_group_egress_rule.s3),
      ) : rule.cidr_ipv4 == null && rule.cidr_ipv6 == null
    ])
    error_message = "Rules name a group or a prefix list, never an address range such as 0.0.0.0/0."
  }
}

run "the_data_tier_is_closed_to_everything_else" {
  command = plan

  assert {
    condition = toset([for rule in aws_network_acl.data.ingress : "${rule.action} ${rule.cidr_block} ${rule.from_port}-${rule.to_port}"]) == toset([
      "allow 10.30.0.0/18 5432-5432", "allow 10.30.0.0/18 6379-6379", "allow 10.30.64.0/18 0-0",
    ])
    error_message = "Into the data subnets: the app tier on the two database ports, and the tier itself."
  }

  assert {
    condition = toset([for rule in aws_network_acl.data.egress : "${rule.action} ${rule.cidr_block} ${rule.from_port}-${rule.to_port}"]) == toset([
      "allow 10.30.0.0/18 1024-65535", "allow 10.30.64.0/18 0-0",
    ])
    error_message = "Out of the data subnets: replies to the app tier, and the tier itself."
  }
}

run "dns_only_for_our_names" {
  command = plan

  override_resource {
    target          = aws_route53_resolver_firewall_domain_list.main["allowed"]
    override_during = plan
    values          = { id = "allowed" }
  }

  override_resource {
    target          = aws_route53_resolver_firewall_domain_list.main["everything"]
    override_during = plan
    values          = { id = "everything" }
  }

  override_resource {
    target          = aws_vpc.main
    override_during = plan
    values          = { id = "vpc-1" }
  }

  assert {
    condition = (
      aws_route53_resolver_firewall_rule.allow.firewall_domain_list_id == "allowed" &&
      aws_route53_resolver_firewall_rule.block.firewall_domain_list_id == "everything" &&
      aws_route53_resolver_firewall_rule_group_association.main.vpc_id == "vpc-1"
    )
    error_message = "Each rule must use its own list, and the rules must be attached to our VPC."
  }

  assert {
    condition = toset(aws_route53_resolver_firewall_domain_list.main["allowed"].domains) == toset([
      "*.eu-north-1.amazonaws.com.", "*.eu-north-1.rds.amazonaws.com.", "*.cache.amazonaws.com.", "*.triage.internal.",
    ])
    error_message = "The list of allowed names changed."
  }

  assert {
    condition = (
      aws_route53_resolver_firewall_domain_list.main["everything"].domains == toset(["*"]) &&
      aws_route53_resolver_firewall_rule.block.action == "BLOCK" &&
      aws_route53_resolver_firewall_rule.block.block_response == "NODATA" &&
      aws_route53_resolver_firewall_rule.block.priority > aws_route53_resolver_firewall_rule.allow.priority
    )
    error_message = "The last rule must block every other name."
  }

  assert {
    condition     = aws_route53_resolver_firewall_rule.allow.action == "ALLOW" && aws_route53_resolver_firewall_rule.allow.firewall_domain_redirection_action == "TRUST_REDIRECTION_DOMAIN"
    error_message = "Our names must pass, without every alias in a chain being on the list."
  }
}

run "the_database_survives" {
  command = plan

  assert {
    condition = (
      aws_db_instance.main.multi_az && aws_db_instance.main.deletion_protection &&
      !aws_db_instance.main.skip_final_snapshot && aws_db_instance.main.backup_retention_period == 7
    )
    error_message = "Multi-AZ, deletion protection, a final snapshot and seven days of backups."
  }

  assert {
    condition = (
      aws_db_instance.main.storage_encrypted && !aws_db_instance.main.publicly_accessible &&
      aws_db_instance.main.kms_key_id == aws_kms_key.main["data"].arn &&
      aws_db_instance.main.master_user_secret_kms_key_id == aws_kms_key.main["data"].arn
    )
    error_message = "The database and the owner's password are encrypted with the data key, and the database isn't public."
  }

  assert {
    condition = {
      for parameter in aws_db_parameter_group.postgres.parameter : parameter.name => parameter.value
      } == {
      "rds.force_ssl"    = "1"
      max_connections    = "110"
      log_connections    = "receipt,authentication,authorization"
      log_disconnections = "1"

      log_min_duration_statement = "500"
    }
    error_message = "TLS only, room for a rollout's connections, sign-ins, sign-outs and slow statements logged."
  }
}

run "valkey_needs_a_password_and_tls" {
  command = plan

  assert {
    condition = (
      aws_elasticache_replication_group.main.num_cache_clusters == 2 &&
      aws_elasticache_replication_group.main.automatic_failover_enabled &&
      aws_elasticache_replication_group.main.multi_az_enabled &&
      aws_elasticache_replication_group.main.transit_encryption_mode == "required"
    )
    error_message = "Two nodes in different zones, TLS only."
  }

  assert {
    condition     = aws_elasticache_user.api.access_string == "on ~static:* ~flag:* -@all +@connection -@dangerous +get +set"
    error_message = "The api may only read and write its own two key families."
  }

  assert {
    condition     = aws_elasticache_replication_group.main.user_group_ids == toset([aws_elasticache_user_group.main.user_group_id])
    error_message = "Without the group anyone in the network could use the cache without a password."
  }
}

run "one_number_changes_both_copies_of_the_cache_password" {
  command = plan

  variables {
    secret_versions = { cache = 5 }
  }

  assert {
    condition = (
      aws_elasticache_user.api.passwords_wo_version == 5 &&
      aws_secretsmanager_secret_version.cache_url.secret_string_wo_version == 5 &&
      aws_secretsmanager_secret_version.db_app.secret_string_wo_version == 1
    )
    error_message = "The Valkey user and CACHE_URL must get a new password together, and nothing else."
  }
}

run "secrets_and_images_use_the_data_key" {
  command = plan

  assert {
    condition     = alltrue([for secret in aws_secretsmanager_secret.main : secret.kms_key_id == aws_kms_key.main["data"].arn && secret.recovery_window_in_days == 7])
    error_message = "Each secret uses the data key and can be restored for 7 days."
  }

  assert {
    condition = alltrue([
      for repository in aws_ecr_repository.main :
      repository.image_tag_mutability == "IMMUTABLE" &&
      repository.image_scanning_configuration[0].scan_on_push &&
      repository.encryption_configuration[0].encryption_type == "KMS" &&
      repository.encryption_configuration[0].kms_key == aws_kms_key.main["data"].arn
    ])
    error_message = "Image tags can't be overwritten, every image is scanned, and the images are encrypted with our key."
  }
}

run "keys_rotate_and_belong_to_the_account" {
  command = plan

  assert {
    condition     = alltrue([for key in aws_kms_key.main : key.enable_key_rotation])
    error_message = "Both keys must rotate."
  }

  assert {
    condition     = alltrue([for policy in local.key_policies : policy.Statement[0].Principal.AWS == "arn:aws:iam::111122223333:root"])
    error_message = "Without the account statement no IAM policy could allow the use of the key."
  }

  assert {
    condition = alltrue([
      for statement in local.key_policies.logs.Statement :
      !strcontains(jsonencode(statement.Principal), "\"*\"") || statement.Condition == {
        StringEquals = { "kms:CallerAccount" = "111122223333", "kms:ViaService" = "logs.eu-north-1.amazonaws.com" }
      }
    ])
    error_message = "The log key may be open to every role of this account only through CloudWatch Logs."
  }

  assert {
    condition     = aws_iam_role.flow_logs.permissions_boundary == "arn:aws:iam::111122223333:policy/triage-boundary"
    error_message = "Every role carries the account's permissions boundary."
  }
}

run "an_empty_account_list_is_refused" {
  command = plan

  variables {
    allowed_account_ids = []
  }

  expect_failures = [var.allowed_account_ids]
}
