# Applied second, by a person, right after bootstrap: what watches and limits the rest. It reads no other root, and the
# roles it gives to CI can't change anything in it.
terraform {
  required_version = "~> 1.17"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.71.0"
    }
  }

  # The bucket and its Region come from ../backend.hcl.
  backend "s3" {
    key          = "account/terraform.tfstate"
    use_lockfile = true
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = {
      Project    = "phishing-detector"
      Stack      = "account"
      NamePrefix = var.name_prefix
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  # Everything here is named triage-account-...: a pattern that the CI roles are kept away from (github.tf).
  name = "${var.name_prefix}-account"
}
