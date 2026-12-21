variable "region" {
  description = "AWS Region of the state bucket and of every other root."
  type        = string
  default     = "eu-north-1"
}

variable "name_prefix" {
  description = "Start of every resource name; differs from the submitted stacks' default, so both can live in one account."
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
