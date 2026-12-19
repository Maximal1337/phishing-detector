# Three generated passwords. They go from Secrets Manager's generator straight into write-only arguments: no value is
# ever in the code, a plan or the state. Letters and digits only, so they need no escaping in CACHE_URL.

ephemeral "aws_secretsmanager_random_password" "main" {
  for_each = toset(["db_app", "cache", "basic_auth"])

  password_length     = 40
  exclude_punctuation = true
}

# The owner's password isn't here: RDS creates and rotates that secret itself (rds.tf).
resource "aws_secretsmanager_secret" "main" {
  #checkov:skip=CKV2_AWS_57:Rotation here means raising a number in secret_versions; an automatic one needs a Lambda.
  for_each = {
    db_app     = "Password of the database user phishdet_app"
    cache_url  = "CACHE_URL of the api, with the Valkey password"
    basic_auth = "The shared sign-in: JSON with username and password"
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

resource "aws_secretsmanager_secret_version" "basic_auth" {
  secret_id = aws_secretsmanager_secret.main["basic_auth"].id
  secret_string_wo = jsonencode({
    username = var.basic_auth_user
    password = ephemeral.aws_secretsmanager_random_password.main["basic_auth"].random_password
  })
  secret_string_wo_version = var.secret_versions.basic_auth
}
