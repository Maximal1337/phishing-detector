# Applied fourth, after platform and the first image push: the tasks, the load balancer and everything in front of it.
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
    key          = "service/terraform.tfstate"
    use_lockfile = true
  }
}

locals {
  default_tags = {
    Project    = "phishing-detector"
    Stack      = "service"
    NamePrefix = var.name_prefix
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = local.default_tags
  }
}

# CloudFront takes its certificate, its firewall and its log settings only from us-east-1. Nothing else is there.
provider "aws" {
  alias               = "us_east_1"
  region              = "us-east-1"
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = local.default_tags
  }
}

data "aws_caller_identity" "current" {}

data "terraform_remote_state" "account" {
  backend = "s3"

  config = {
    bucket = var.state_bucket
    key    = "account/terraform.tfstate"
    region = var.region
  }
}

data "terraform_remote_state" "platform" {
  backend = "s3"

  config = {
    bucket = var.state_bucket
    key    = "platform/terraform.tfstate"
    region = var.region
  }
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  platform   = data.terraform_remote_state.platform.outputs
}
