variable "region" {
  description = "AWS Region of everything in this root."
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

variable "vpc_cidr" {
  description = "Address range of the VPC."
  type        = string
  default     = "10.30.0.0/16"
}

variable "log_retention_days" {
  description = "How long the log groups keep events."
  type        = number
  default     = 365
}

variable "cognito_endpoint_allows_anonymous" {
  description = "Set to true only if the api logs jwks_unavailable: it fetches the pool's public keys without credentials, and AWS doesn't say whether the endpoint's policy stops such a request."
  type        = bool
  default     = false
}

variable "secret_versions" {
  description = "Raise a number to generate that password again: Terraform can't compare write-only values. After cache or cookie_key deploy the api again; after db_app run migrate first; after first_admin run first-admin for the new organisation."
  type = object({
    db_app      = optional(number, 1)
    cache       = optional(number, 1)
    first_admin = optional(number, 1)
    cookie_key  = optional(number, 1)
  })
  default = {}
}
