# The people who sign in: one user pool and the one app client the api uses. standin/start.py makes the same pool and
# client for the local stack; keep the settings of the two equal.
#
# No domain, ever: AWS refuses every call through a VPC endpoint to a pool that has one, so nobody could sign in.
#
# Two things are not here, and the first-admin task (infra/service) makes them: the groups of each organisation, and
# session tracking, without which the api lets nobody in. The AWS provider has no argument for the tracking.

resource "aws_cognito_user_pool" "main" {
  name                = "${var.name_prefix}-people"
  user_pool_tier      = "ESSENTIALS" # LITE has no session tracking, and "Sign out" ends one browser's session with it
  deletion_protection = "ACTIVE"
  mfa_configuration   = "OFF"

  username_configuration {
    case_sensitive = false
  }

  # Nobody signs up: an admin makes the accounts of the own organisation.
  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  # Length and no character classes, as NIST SP 800-63B-4 asks for. The api checks the same length first, for a clear
  # message.
  password_policy {
    minimum_length                   = 15
    require_lowercase                = false
    require_numbers                  = false
    require_symbols                  = false
    require_uppercase                = false
    temporary_password_validity_days = 7
  }

  # A lost password is reset by an admin. Accounts have no address and no phone number that Cognito could write to.
  account_recovery_setting {
    recovery_mechanism {
      name     = "admin_only"
      priority = 1
    }
  }
}

resource "aws_cognito_user_pool_client" "api" {
  name         = "${var.name_prefix}-api"
  user_pool_id = aws_cognito_user_pool.main.id

  # No secret: the password flow works only for calls signed by the api's own role, and a refresh needs the refresh token,
  # which leaves the api only encrypted.
  generate_secret     = false
  explicit_auth_flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]

  prevent_user_existence_errors = "ENABLED"
  enable_token_revocation       = true
  auth_session_validity         = 3 # minutes

  # Every 5 minutes the api asks Cognito for new tokens, so a disabled person is out by then; after 8 hours everybody
  # signs in again. Without the units these numbers would mean hours and days.
  access_token_validity  = 5
  id_token_validity      = 5
  refresh_token_validity = 8

  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "hours"
  }

  # Two requests of one browser may refresh at the same time, so the refresh token must work more than once.
  refresh_token_rotation {
    feature = "DISABLED"
  }

  # Not the address or the phone number: whoever sets one could make Cognito send mail or messages there.
  write_attributes = ["name"]
}

locals {
  cognito_issuer = "https://cognito-idp.${var.region}.amazonaws.com/${aws_cognito_user_pool.main.id}"
}
