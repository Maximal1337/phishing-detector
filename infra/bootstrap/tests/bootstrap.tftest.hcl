mock_provider "aws" {
  mock_resource "aws_s3_bucket" {
    defaults        = { arn = "arn:aws:s3:::triage-tfstate-test" }
    override_during = plan
  }
}

variables {
  allowed_account_ids = ["111122223333"]
}

run "state_bucket_is_protected" {
  command = plan

  assert {
    condition     = aws_s3_bucket_versioning.state.versioning_configuration[0].status == "Enabled"
    error_message = "The state bucket must keep old versions."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.state.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "The state bucket must be encrypted with KMS."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.state.block_public_acls,
      aws_s3_bucket_public_access_block.state.block_public_policy,
      aws_s3_bucket_public_access_block.state.ignore_public_acls,
      aws_s3_bucket_public_access_block.state.restrict_public_buckets,
    ])
    error_message = "All four public access blocks must be on."
  }

  assert {
    condition     = aws_s3_bucket.state.force_destroy != true
    error_message = "Terraform must not empty the bucket in order to delete it."
  }
}

run "only_tls" {
  command = plan

  assert {
    condition = (
      local.state_bucket_policy.Statement[0].Effect == "Deny" &&
      local.state_bucket_policy.Statement[0].Action == "s3:*" &&
      local.state_bucket_policy.Statement[0].Condition.Bool["aws:SecureTransport"] == "false" &&
      toset(local.state_bucket_policy.Statement[0].Resource) == toset(["arn:aws:s3:::triage-tfstate-test", "arn:aws:s3:::triage-tfstate-test/*"])
    )
    error_message = "The bucket and its objects must refuse requests without TLS."
  }
}

run "an_empty_account_list_is_refused" {
  command = plan

  variables {
    allowed_account_ids = []
  }

  expect_failures = [var.allowed_account_ids]
}

run "an_account_id_with_letters_is_refused" {
  command = plan

  variables {
    allowed_account_ids = ["not-an-account"]
  }

  expect_failures = [var.allowed_account_ids]
}
