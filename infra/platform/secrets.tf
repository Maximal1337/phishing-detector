# Four generated values. They go from Secrets Manager's generator straight into write-only arguments: no value is ever
# in the code, a plan or the state. Letters and digits only, so they need no escaping in CACHE_URL.

locals {
  generated_lengths = {
    db_app      = 40
    cache       = 40
    first_admin = 40
    cookie_key  = 64 # about 381 random bits; the api makes its 256-bit key from it
  }
}

ephemeral "aws_secretsmanager_random_password" "main" {
  for_each = local.generated_lengths

  password_length     = each.value
  exclude_punctuation = true
}

# The owner's password isn't here: RDS creates and rotates that secret itself (rds.tf).
resource "aws_secretsmanager_secret" "main" {
  #checkov:skip=CKV2_AWS_57:Rotation here means raising a number in secret_versions; an automatic one needs a Lambda.
  for_each = {
    db_app      = "Password of the database user phishdet_app"
    cache_url   = "CACHE_URL of the api, with the Valkey password"
    first_admin = "Temporary password of the next organisation's first admin. A new version changes no existing account: raise it before every new organisation, so that no two first admins share one"
    cookie_key  = "COOKIE_KEY of the api, which encrypts the sign-in cookies. A new version signs everybody out"
  }

  name                    = "${var.name_prefix}/${replace(each.key, "_", "-")}"
  description             = each.value
  kms_key_id              = aws_kms_key.main["data"].arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "db_app" {
  secret_id                = aws_secretsmanager_secret.main["db_app"].id
  secret_string_wo         = ephemeral.aws_secretsmanager_random_password.main["db_app"].random_password
  secret_string_wo_version = var.secret_versions.db_app
}

# The same version number as the Valkey user's password (cache.tf): both change in one apply.
resource "aws_secretsmanager_secret_version" "cache_url" {
  secret_id = aws_secretsmanager_secret.main["cache_url"].id
  secret_string_wo = format("rediss://%s:%s@%s:6379/0",
    local.cache_user,
    ephemeral.aws_secretsmanager_random_password.main["cache"].random_password,
    aws_elasticache_replication_group.main.primary_endpoint_address,
  )
  secret_string_wo_version = var.secret_versions.cache
}

resource "aws_secretsmanager_secret_version" "first_admin" {
  secret_id                = aws_secretsmanager_secret.main["first_admin"].id
  secret_string_wo         = ephemeral.aws_secretsmanager_random_password.main["first_admin"].random_password
  secret_string_wo_version = var.secret_versions.first_admin
}

resource "aws_secretsmanager_secret_version" "cookie_key" {
  secret_id                = aws_secretsmanager_secret.main["cookie_key"].id
  secret_string_wo         = ephemeral.aws_secretsmanager_random_password.main["cookie_key"].random_password
  secret_string_wo_version = var.secret_versions.cookie_key
}
