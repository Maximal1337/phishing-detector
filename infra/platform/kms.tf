# Two keys: one for the data and the passwords, one for logs and alarm messages, so that a service that only writes
# logs has no rights on the key that protects the database.

locals {
  # Lets IAM policies of this account grant the use of a key. Without it only the key policy itself could, and it
  # would have to name every role, also the ones that infra/service creates later.
  key_account_statement = {
    Sid       = "IamPoliciesOfThisAccount"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
    Action    = "kms:*"
    Resource  = "*"
  }

  log_key_actions = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]

  key_policies = {
    # RDS, ElastiCache, ECR and Secrets Manager use this key on behalf of the role that calls them.
    data = {
      Version   = "2012-10-17"
      Statement = [local.key_account_statement]
    }

    logs = {
      Version = "2012-10-17"
      Statement = [
        local.key_account_statement,
        {
          Sid       = "CloudWatchLogs"
          Effect    = "Allow"
          Principal = { Service = "logs.${var.region}.amazonaws.com" }
          Action    = local.log_key_actions
          Resource  = "*"
          Condition = { ArnLike = { "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.region}:${local.account_id}:*" } }
        },
        {
          # A role that writes to an encrypted log group needs the key too. One statement covers every role of this
          # account, but only for calls that come through CloudWatch Logs.
          Sid       = "WritersAndReadersOfLogs"
          Effect    = "Allow"
          Principal = { AWS = "*" }
          Action    = local.log_key_actions
          Resource  = "*"
          Condition = {
            StringEquals = {
              "kms:CallerAccount" = local.account_id
              "kms:ViaService"    = "logs.${var.region}.amazonaws.com"
            }
          }
        },
        {
          Sid       = "AlarmsToEncryptedTopic"
          Effect    = "Allow"
          Principal = { Service = "cloudwatch.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
        },
      ]
    }
  }
}

# The last snapshot of the database can't be read without the data key: see the teardown steps in docs/aws_target.md.
resource "aws_kms_key" "main" {
  for_each = local.key_policies

  description             = "${var.name_prefix}: ${each.key}"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = jsonencode(each.value)
}

resource "aws_kms_alias" "main" {
  for_each = aws_kms_key.main

  name          = "alias/${var.name_prefix}-${each.key}"
  target_key_id = each.value.key_id
}
