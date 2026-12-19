# Applied third, after bootstrap and account: the network, the data stores, the image repositories and the secrets.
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
    key          = "platform/terraform.tfstate"
    use_lockfile = true
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = {
      Project    = "phishing-detector"
      Stack      = "platform"
      NamePrefix = var.name_prefix
    }
  }
}

data "aws_caller_identity" "current" {}

# Outputs of infra/account: here only the permissions boundary that every role must carry.
data "terraform_remote_state" "account" {
  backend = "s3"

  config = {
    bucket = var.state_bucket
    key    = "account/terraform.tfstate"
    region = var.region
  }
}

locals {
  account_id = data.aws_caller_identity.current.account_id
}
