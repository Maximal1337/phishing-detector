# Scan results and flag counts for an hour. Losing the cache costs a new scan, so there are no snapshots; the second
# node is there so that losing a zone doesn't send every request to the detector.

locals {
  cache_user = "${var.name_prefix}-api"
}

resource "aws_elasticache_subnet_group" "main" {
  name       = "${var.name_prefix}-cache"
  subnet_ids = aws_subnet.data[*].id
}

# The api's two key families and its two commands, plus what a client needs to connect. Not checked against a live
# server: a refused command looks like a cache miss to the app, so the cache-miss rate has to be looked at after a deploy.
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
  description          = "Scan results and flag counts"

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
