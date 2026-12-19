variable "region" {
  description = "AWS Region of the trail's home and of every other root."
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
  description = "The bucket from infra/bootstrap: the CI roles read and write state there."
  type        = string
}

variable "github_subject" {
  description = "How GitHub names the repository in its sign-in tokens: repo:OWNER@OWNER-ID/REPO@REPO-ID for a repository created after 15 July 2026, repo:OWNER/REPO for an older one."
  type        = string

  validation {
    condition     = can(regex("^repo:[^/:*?]+/[^/:*?]+$", var.github_subject))
    error_message = "github_subject: repo:<owner>/<repository>, one repository and no wildcards."
  }
}

variable "alarm_email" {
  description = "Where the account's alarms and budget notices go. AWS sends a confirmation to this address first."
  type        = string
}

variable "monthly_budget_usd" {
  description = "The budget warns at 80 % of this spent, and when the month is forecast to end above it."
  type        = number
  default     = 100
}
