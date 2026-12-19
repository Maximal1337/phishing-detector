variable "region" {
  description = "AWS Region of everything in this root but the CloudFront parts."
  type        = string
  default     = "eu-north-1"
}

variable "name_prefix" {
  description = "Start of every resource name; the same in every root."
  type        = string
  default     = "triage"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,14}$", var.name_prefix))
    error_message = "name_prefix: 2-15 characters, lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "allowed_account_ids" {
  description = "The only AWS accounts Terraform may work in; required, so no root ever runs against another one."
  type        = list(string)

  validation {
    condition     = length(var.allowed_account_ids) > 0 && alltrue([for id in var.allowed_account_ids : can(regex("^[0-9]{12}$", id))])
    error_message = "allowed_account_ids: at least one account ID, each of 12 digits."
  }
}

variable "state_bucket" {
  description = "The bucket from infra/bootstrap; terraform_remote_state doesn't read backend.hcl, so it is given again."
  type        = string
}

variable "domain_name" {
  description = "The name the site answers on, for example app.example.com."
  type        = string

  validation {
    condition     = var.domain_name == var.hosted_zone_name || endswith(var.domain_name, ".${var.hosted_zone_name}")
    error_message = "domain_name must be hosted_zone_name or a name below it."
  }
}

variable "hosted_zone_name" {
  description = "The public Route 53 zone that domain_name belongs to, for example example.com. It must already exist."
  type        = string
}

variable "image_digests" {
  description = "Digests of the pushed images. A digest, not a tag, so a task can only run the image that was reviewed."
  type = object({
    api      = string
    detector = string
  })

  validation {
    condition     = alltrue([for digest in values(var.image_digests) : can(regex("^sha256:[0-9a-f]{64}$", digest))])
    error_message = "image_digests: each must look like sha256:<64 hex characters>."
  }
}

variable "autoscaling_enabled" {
  description = "Off until the first migration has run: scaling would start tasks before the tables exist."
  type        = bool
  default     = false
}

variable "alarm_email" {
  description = "Where the alarms go. AWS sends a confirmation to this address first."
  type        = string
}

variable "log_retention_days" {
  description = "How long the log groups and the log buckets keep events."
  type        = number
  default     = 365
}
