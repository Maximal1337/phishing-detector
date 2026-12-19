# Applied first, once per account, with local state: it creates the bucket that keeps the other roots' state.
terraform {
  required_version = "~> 1.17"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.71.0"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = {
      Project    = "phishing-detector"
      Stack      = "bootstrap"
      NamePrefix = var.name_prefix
    }
  }
}
