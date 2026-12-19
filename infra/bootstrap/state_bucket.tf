# The state bucket. State holds resource IDs and addresses but no secret values: the other roots write secrets through
# write-only arguments, which Terraform never stores.

resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV_AWS_18:Access logs would need one more bucket; the state holds no secret values.
  #checkov:skip=CKV_AWS_144:One Region by design; the versions below cover a lost or damaged state file.
  #checkov:skip=CKV2_AWS_62:Nothing consumes events from this bucket.
  bucket_prefix = "${var.name_prefix}-tfstate-"

  # Without the state Terraform no longer knows what it created, so a destroy here must fail.
  lifecycle {
    prevent_destroy = true
  }
}

# Every write keeps the previous version: the way back from a damaged state.
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

# The AWS-managed S3 key: a key of our own would have to exist, and stay alive, before every other root.
resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket = aws_s3_bucket.state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "expire-old-versions"
    status = "Enabled"

    filter {}

    # Old versions go after 90 days, but the ten newest of them stay however old they are.
    noncurrent_version_expiration {
      noncurrent_days           = 90
      newer_noncurrent_versions = 10
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

locals {
  # Refuses any request without TLS.
  state_bucket_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode(local.state_bucket_policy)

  depends_on = [aws_s3_bucket_public_access_block.state]
}

output "state_bucket" {
  description = "Goes into infra/backend.hcl and the state_bucket variable of the other roots."
  value       = aws_s3_bucket.state.id
}
