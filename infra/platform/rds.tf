locals {
  db_identifier = "${var.name_prefix}-db"
}

resource "aws_db_subnet_group" "main" {
  name       = local.db_identifier
  subnet_ids = aws_subnet.data[*].id
}

resource "aws_db_parameter_group" "postgres" {
  name        = "${var.name_prefix}-postgres18"
  family      = "postgres18"
  description = "TLS only; log sign-ins, sign-outs and slow statements"

  # 1 is already the default. RDS reports it back as pending-reboot, so any other method here would show a change
  # in every plan.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  # RDS derives its own limit from the memory left over: below 112 here, but the number isn't published. Six api tasks
  # with 8 connections each, doubled during a rollout, need 96. So 110 may be more than RDS would choose; the memory for
  # that many sessions is not measured.
  parameter {
    name         = "max_connections"
    value        = "110"
    apply_method = "pending-reboot"
  }

  # A list since PostgreSQL 18; these three are what "on" meant before.
  parameter {
    name  = "log_connections"
    value = "receipt,authentication,authorization"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  # Log statements slower than 500 ms. Bind values are logged too (log_parameter_max_length is the default, -1): an
  # email's SHA-256, the sender domain and signal ids, never email content (the scans table holds nothing else).
  parameter {
    name  = "log_min_duration_statement"
    value = "500"
  }
}

# Created before the instance: RDS would make it without a key and keep its events forever.
resource "aws_cloudwatch_log_group" "rds" {
  name              = "/aws/rds/instance/${local.db_identifier}/postgresql"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main["logs"].arn
}

resource "aws_db_instance" "main" {
  #checkov:skip=CKV_AWS_161:The app signs in with passwords from Secrets Manager; an IAM token needs a task role, and no task has one.
  #checkov:skip=CKV_AWS_118:The alarms use the one-minute CloudWatch metrics; enhanced monitoring adds a role and a log group.
  #checkov:skip=CKV_AWS_353:Not needed to run the service; CloudWatch Database Insights is one way to find the cause of the ANALYZE stalls the submitted version showed under load (README.md).
  identifier     = local.db_identifier
  engine         = "postgres"
  engine_version = "18" # RDS picks a recent minor and installs later ones in the maintenance window
  instance_class = "db.t4g.micro"
  multi_az       = true # a standby in another zone takes over when the first one fails

  db_name  = "phishdet"
  username = "phishdet" # owns the schema; only the migrate task signs in with it

  # RDS makes this password and keeps it in Secrets Manager, so it never passes through Terraform.
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.main["data"].arn

  allocated_storage     = 20
  max_allocated_storage = 100
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.main["data"].arn

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.main["db"].id]
  parameter_group_name   = aws_db_parameter_group.postgres.name
  publicly_accessible    = false

  enabled_cloudwatch_logs_exports = ["postgresql"]

  # Automated backups also allow a restore to any second of the last seven days. UTC; both windows are at night.
  backup_retention_period    = 7
  backup_window              = "01:00-02:00"
  maintenance_window         = "sun:02:30-sun:03:30"
  auto_minor_version_upgrade = true
  copy_tags_to_snapshot      = true

  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.db_identifier}-final"

  depends_on = [aws_cloudwatch_log_group.rds]
}
