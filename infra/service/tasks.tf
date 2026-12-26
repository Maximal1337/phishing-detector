# The four task definitions. What differs is in local.tasks; everything that hardens a container is written once, in
# local.containers, and so holds for all four.

locals {
  # The public certificates of RDS in this Region, inside the api image (backend/rds-ca).
  rds_ca_file = "/app/rds-ca.pem"

  db_environment = {
    DB_HOST        = local.platform.db.host
    DB_PORT        = tostring(local.platform.db.port)
    DB_NAME        = local.platform.db.name
    DB_SSLMODE     = "verify-full" # TLS, and the certificate must carry the database's own name
    DB_SSLROOTCERT = local.rds_ca_file
  }

  cognito_environment = {
    COGNITO_REGION       = var.region
    COGNITO_USER_POOL_ID = local.platform.cognito.user_pool_id
    COGNITO_CLIENT_ID    = local.platform.cognito.client_id
    COGNITO_ISSUER       = local.platform.cognito.issuer
    COGNITO_JWKS_URL     = local.platform.cognito.jwks_url
  }

  tasks = {
    api = {
      repository = "api"
      memory     = 2048 # half is Java's heap; with 1024 clients that left thousands of answers unread got it killed
      command    = null
      port       = 8000
      environment = merge(local.db_environment, local.cognito_environment, {
        DB_USER      = "phishdet_app"
        DETECTOR_URL = "http://detector.${local.platform.private_zone}:8080"
      })
      secrets = {
        DB_PASSWORD = { name = "db_app", json_key = "" }
        CACHE_URL   = { name = "cache_url", json_key = "" }
        COOKIE_KEY  = { name = "cookie_key", json_key = "" }
      }
      # As in backend/Dockerfile: ECS ignores the image's own HEALTHCHECK. The image has no curl. On half a CPU the api
      # answered up to 91 s after its start (local runs).
      health_command = ["CMD", "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8000 && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"ok\"' <&3"]
      health_start   = 120
    }

    detector = {
      repository     = "detector"
      memory         = 1024
      command        = null
      port           = 8080
      environment    = { DETECTOR_WORKERS = "4" }
      secrets        = {}
      health_command = ["CMD", "python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status != 200)"]
      health_start   = 10
    }

    # Runs once per release and exits; its exit code is the result, so it has no port and no health check.
    migrate = {
      repository  = "api"
      memory      = 1024
      command     = ["--spring.profiles.active=migrate"]
      port        = null
      environment = local.db_environment
      secrets = {
        DB_MIGRATION_USER     = { name = "db_owner", json_key = "username" }
        DB_MIGRATION_PASSWORD = { name = "db_owner", json_key = "password" }
        APP_DB_PASSWORD       = { name = "db_app", json_key = "" } # for phishdet_app, the login that the api uses
      }
      health_command = null
      health_start   = null
    }

    # Run by hand, once before the first sign-in and once per new organisation (the first_admin command in outputs.tf).
    # The organisation and its admin are given with that command: a name written here could be locked by anybody who
    # reads this repository.
    first-admin = {
      repository  = "api"
      memory      = 1024
      command     = ["--spring.profiles.active=first-admin"]
      port        = null
      environment = local.cognito_environment
      secrets = {
        ORG_ADMIN_PASSWORD = { name = "first_admin", json_key = "" }
      }
      health_command = null
      health_start   = null
    }
  }

  containers = {
    for name, task in local.tasks : name => merge({
      name                   = name
      image                  = "${local.platform.repository_urls[task.repository]}@${var.image_digests[task.repository]}"
      essential              = true
      memory                 = task.memory # the container's own limit, from which Java takes its share for the heap
      user                   = "10001"
      readonlyRootFilesystem = true
      stopTimeout            = 30 # the api finishes its requests within 25 s of SIGTERM
      linuxParameters = {
        capabilities = { drop = ["ALL"] }
        # Fargate has had tmpfs since January 2026. The options are Docker's own defaults, the same as in compose.
        tmpfs = [{ containerPath = "/tmp", size = 64, mountOptions = ["noexec", "nosuid", "nodev"] }]
      }
      environment = [for key, value in task.environment : { name = key, value = value }]
      secrets = [
        for key, secret in task.secrets : {
          name      = key
          valueFrom = secret.json_key == "" ? local.platform.secret_arns[secret.name] : "${local.platform.secret_arns[secret.name]}:${secret.json_key}::"
        }
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.task[name].name
          awslogs-region        = var.region
          awslogs-stream-prefix = name
        }
      }
      },
      task.command == null ? {} : { command = task.command },
      task.port == null ? {} : { portMappings = [{ containerPort = task.port, hostPort = task.port, protocol = "tcp" }] },
      task.health_command == null ? {} : {
        healthCheck = { command = task.health_command, interval = 10, timeout = 3, retries = 3, startPeriod = task.health_start }
      },
    )
  }
}

resource "aws_cloudwatch_log_group" "task" {
  for_each = local.tasks

  name              = "/${var.name_prefix}/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = local.platform.kms_key_arns.logs
}

resource "aws_ecs_task_definition" "main" {
  for_each = local.tasks

  family                   = "${var.name_prefix}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  execution_role_arn       = aws_iam_role.execution[each.key].arn
  task_role_arn            = contains(keys(local.task_policies), each.key) ? aws_iam_role.task[each.key].arn : null
  container_definitions    = jsonencode([local.containers[each.key]])

  # The api's size is measured in local runs, the others' are a guess to start from.
  cpu    = 512
  memory = each.value.memory

  # A new revision leaves the old one active, so a rollback has something to go back to.
  skip_destroy = true
}
