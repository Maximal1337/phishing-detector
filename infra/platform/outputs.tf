# What infra/service reads.

output "vpc_id" {
  value = aws_vpc.main.id
}

output "app_subnet_ids" {
  description = "Private subnets of the tasks and the load balancer, one per zone."
  value       = aws_subnet.app[*].id
}

output "security_group_ids" {
  description = "By name: api, migrate, first_admin, detector, db, cache, endpoints, cognito."
  value       = { for name, group in aws_security_group.main : name => group.id }
}

output "endpoint_ids" {
  description = "Interface endpoints by service; the roles may read secrets, pull images and call Cognito only through them."
  value = merge(
    { for name, endpoint in aws_vpc_endpoint.interface : name => endpoint.id },
    { cognito-idp = aws_vpc_endpoint.cognito.id },
  )
}

output "private_zone" {
  description = "Name of the zone that infra/service creates in Cloud Map; the DNS firewall already allows it."
  value       = local.private_zone
}

output "kms_key_arns" {
  description = "By purpose: data, logs."
  value       = { for name, key in aws_kms_key.main : name => key.arn }
}

output "repository_urls" {
  description = "Where the api and detector images are pushed."
  value       = { for name, repository in aws_ecr_repository.main : name => repository.repository_url }
}

output "repository_arns" {
  value = { for name, repository in aws_ecr_repository.main : name => repository.arn }
}

output "secret_arns" {
  description = "By name: db_app, cache_url, first_admin, cookie_key, and db_owner, which RDS manages."
  value = merge(
    { for name, secret in aws_secretsmanager_secret.main : name => secret.arn },
    { db_owner = one(aws_db_instance.main.master_user_secret).secret_arn },
  )
}

output "cognito" {
  description = "The user pool, as the api's settings need it."
  value = {
    user_pool_id  = aws_cognito_user_pool.main.id
    user_pool_arn = aws_cognito_user_pool.main.arn
    client_id     = aws_cognito_user_pool_client.api.id
    issuer        = local.cognito_issuer
    jwks_url      = "${local.cognito_issuer}/.well-known/jwks.json"
  }
}

output "db" {
  value = {
    identifier = aws_db_instance.main.identifier
    host       = aws_db_instance.main.address
    port       = aws_db_instance.main.port
    name       = aws_db_instance.main.db_name
  }
}

output "cache_cluster_ids" {
  description = "The two Valkey nodes, for the alarms."
  value       = aws_elasticache_replication_group.main.member_clusters
}
