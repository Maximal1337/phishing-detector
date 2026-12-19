# The analysis of each email for an hour, and for 7 days which emails flagged a sender's domain. Both can be made again,
# from a new scan or from the database, so there are no snapshots. The second node keeps the cache when a zone is lost;
# the app also works without a cache.

locals {
  cache_user = "${var.name_prefix}-api"
}

resource "aws_elasticache_subnet_group" "main" {
  name       = "${var.name_prefix}-cache"
  subnet_ids = aws_subnet.data[*].id
}

# The api's two key families and its two commands, plus what a client needs to connect. Not checked against a live
# server: the app goes on as after a miss, so after a deploy look for cache_failed in the api log (the cache-errors
# alarm in infra/service counts it) and at the CommandAuthorizationFailures metric.
resource "aws_elasticache_user" "api" {
  user_id       = local.cache_user
  user_name     = local.cache_user
  engine        = "valkey"
  access_string = "on ~static:* ~flag:* -@all +@connection -@dangerous +get +set"

  passwords_wo         = ephemeral.aws_secretsmanager_random_password.main["cache"].random_password
  passwords_wo_version = var.secret_versions.cache
}

resource "aws_elasticache_user_group" "main" {
  user_group_id = var.name_prefix
  engine        = "valkey"
  user_ids      = [aws_elasticache_user.api.user_id]
}

resource "aws_elasticache_replication_group" "main" {
  replication_group_id = "${var.name_prefix}-cache"
  description          = "Email analyses and domain flags"

  engine         = "valkey"
  engine_version = "8.2"
  node_type      = "cache.t4g.micro"
  # No parameter is changed, so the default group is enough.
  # tflint-ignore: aws_elasticache_replication_group_default_parameter_group
  parameter_group_name = "default.valkey8"
  port                 = 6379

  num_cache_clusters         = 2
  multi_az_enabled           = true
  automatic_failover_enabled = true

  subnet_group_name  = aws_elasticache_subnet_group.main.name
  security_group_ids = [aws_security_group.main["cache"].id]
  user_group_ids     = [aws_elasticache_user_group.main.user_group_id]

  at_rest_encryption_enabled = true
  kms_key_id                 = aws_kms_key.main["data"].arn
  transit_encryption_enabled = true
  transit_encryption_mode    = "required"

  snapshot_retention_limit   = 0
  maintenance_window         = "sun:03:30-sun:04:30"
  auto_minor_version_upgrade = true
}
