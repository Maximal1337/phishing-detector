# Three buckets for the logs of the load balancer, CloudFront and the web firewall. Each lets in exactly one AWS
# service, for this account only. The load balancer can't turn its logs on without its statement; for the other two AWS
# would add the statements itself, and Terraform would see a change it didn't make.

locals {
  log_delivery_conditions = { "s3:x-amz-acl" = "bucket-owner-full-control", "aws:SourceAccount" = local.account_id }

  log_buckets = {
    alb = {
      prefix    = "${var.name_prefix}-alb-logs-"
      writer    = "logdelivery.elasticloadbalancing.amazonaws.com"
      condition = { ArnLike = { "aws:SourceArn" = "arn:aws:elasticloadbalancing:${var.region}:${local.account_id}:loadbalancer/*" } }
      reads_acl = null
    }
    cloudfront = {
      prefix = "${var.name_prefix}-cloudfront-logs-"
      writer = "delivery.logs.amazonaws.com"
      condition = {
        StringEquals = local.log_delivery_conditions
        ArnLike      = { "aws:SourceArn" = "arn:aws:logs:us-east-1:${local.account_id}:delivery-source:*" }
      }
      reads_acl = null
    }
    waf = {
      prefix = "aws-waf-logs-${var.name_prefix}-" # AWS requires this start
      writer = "delivery.logs.amazonaws.com"
      condition = {
        StringEquals = local.log_delivery_conditions
        ArnLike      = { "aws:SourceArn" = "arn:aws:logs:us-east-1:${local.account_id}:*" }
      }
      reads_acl = {
        StringEquals = { "aws:SourceAccount" = local.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:logs:us-east-1:${local.account_id}:*" }
      }
    }
  }

  log_bucket_policies = {
    for name, bucket in local.log_buckets : name => {
      Version = "2012-10-17"
      Statement = concat([
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [aws_s3_bucket.logs[name].arn, "${aws_s3_bucket.logs[name].arn}/*"]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid       = "AWSLogDeliveryWrite"
          Effect    = "Allow"
          Principal = { Service = bucket.writer }
          Action    = "s3:PutObject"
          Resource  = "${aws_s3_bucket.logs[name].arn}/AWSLogs/${local.account_id}/*"
          Condition = bucket.condition
        },
        ], [for statement in [
          {
            Sid       = "AWSLogDeliveryAclCheck"
            Effect    = "Allow"
            Principal = { Service = bucket.writer }
            Action    = "s3:GetBucketAcl"
            Resource  = aws_s3_bucket.logs[name].arn
            Condition = bucket.reads_acl
          },
      ] : statement if bucket.reads_acl != null])
    }
  }
}

resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_145:Load balancer logs support only S3-managed keys, not KMS; the other two follow the same rule.
  #checkov:skip=CKV_AWS_18:These are the log buckets; logging access to them would need one more bucket.
  #checkov:skip=CKV_AWS_21:Log files are written once and expire; versions would only keep deleted copies.
  #checkov:skip=CKV_AWS_144:One Region by design; the logs don't need a second copy.
  #checkov:skip=CKV2_AWS_62:Nothing consumes events from these buckets.
  for_each = local.log_buckets

  bucket_prefix = each.value.prefix
}

resource "aws_s3_bucket_public_access_block" "logs" {
  for_each = local.log_buckets

  bucket = aws_s3_bucket.logs[each.key].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  for_each = local.log_buckets

  bucket = aws_s3_bucket.logs[each.key].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  for_each = local.log_buckets

  bucket = aws_s3_bucket.logs[each.key].id

  rule {
    id     = "expire-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = var.log_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  for_each = local.log_buckets

  bucket = aws_s3_bucket.logs[each.key].id
  policy = jsonencode(local.log_bucket_policies[each.key])

  depends_on = [aws_s3_bucket_public_access_block.logs]
}

# CloudFront's access log: a source, a destination and the link between them. AWS takes all three only in us-east-1,
# also for a bucket in another Region.
resource "aws_cloudwatch_log_delivery_source" "cloudfront" {
  provider = aws.us_east_1

  name         = "${var.name_prefix}-cloudfront"
  log_type     = "ACCESS_LOGS"
  resource_arn = aws_cloudfront_distribution.main.arn
}

resource "aws_cloudwatch_log_delivery_destination" "cloudfront" {
  provider = aws.us_east_1

  name          = "${var.name_prefix}-cloudfront"
  output_format = "json"

  delivery_destination_configuration {
    destination_resource_arn = aws_s3_bucket.logs["cloudfront"].arn
  }
}

resource "aws_cloudwatch_log_delivery" "cloudfront" {
  provider = aws.us_east_1

  delivery_source_name     = aws_cloudwatch_log_delivery_source.cloudfront.name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.cloudfront.arn

  s3_delivery_configuration {
    suffix_path = "{DistributionId}/{yyyy}/{MM}/{dd}"
  }

  depends_on = [aws_s3_bucket_policy.logs]
}
