# What infra/service reads.

output "vpc_id" {
  value = aws_vpc.main.id
}

output "app_subnet_ids" {
  description = "Private subnets of the tasks and the load balancer, one per zone."
  value       = aws_subnet.app[*].id
}

output "security_group_ids" {
  description = "By name: api, migrate, detector, db, cache, endpoints."
  value       = { for name, group in aws_security_group.main : name => group.id }
}

output "endpoint_ids" {
  description = "Interface endpoints by service; the execution roles may read secrets and pull images only through them."
  value       = { for name, endpoint in aws_vpc_endpoint.interface : name => endpoint.id }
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
  description = "By name: db_app, cache_url, basic_auth, and db_owner, which RDS manages."
  value = merge(
    { for name, secret in aws_secretsmanager_secret.main : name => secret.arn },
    { db_owner = one(aws_db_instance.main.master_user_secret).secret_arn },
  )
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
