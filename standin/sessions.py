"""What moto 5.2.7 lacks of Cognito's session tracking, which "Sign out" of one browser needs (README, "The stand-in
for Cognito"). start.py imports it before moto's server starts.

- SetUserPoolSessionConfiguration and GetUserPoolSessionConfiguration: tracking is off with 20 sessions per person
  until set; a pool of the Lite tier gets FeatureUnavailableInTierException, as on AWS.
- While a pool tracks sessions, its access and ID tokens carry a session id `sid`: "tkn" and 25 hex characters of the
  SHA-256 of moto's own `origin_jti`, which one refresh token keeps for its whole life. So a refresh keeps the session
  and each sign-in starts a new one.
- AdminRevokeUserSession ends the refresh token of one session. Tracking off: OperationNotEnabledException; an unknown
  person: UserNotFoundException; an unknown or already revoked session, or another person's: ResourceNotFoundException.
  These answers are a guess: AWS doesn't document them.

Not built: the limit of sessions per person, AdminListUserSessions, SSO sessions. moto's own disable is left as it is
(it still refreshes a disabled person), so the API's global sign-out before a disable stays tested.
"""

import hashlib
from importlib.metadata import version

if version("moto") != "5.2.7":  # the code below patches moto's internals
    raise SystemExit(f"standin/sessions.py is written for moto 5.2.7, not {version('moto')}")

from moto.cognitoidp.exceptions import InvalidParameterException, ResourceNotFoundError
from moto.cognitoidp.models import CognitoIdpUserPool
from moto.cognitoidp.responses import CognitoIdpResponse
from moto.core.exceptions import JsonRESTError
from moto.core.responses import ActionResult, EmptyResult

OFF = {"UserSessionTracking": "DISABLED", "TokenSession": {"MaxPerUser": 20}}


def session_id(origin_jti: str) -> str:
    return "tkn" + hashlib.sha256(origin_jti.encode()).hexdigest()[:25]


def tracking(pool: CognitoIdpUserPool) -> dict:
    return getattr(pool, "session_configuration", OFF)


def set_user_pool_session_configuration(self: CognitoIdpResponse) -> ActionResult:
    pool = self.backend.describe_user_pool(self._get_param("UserPoolId"))
    if pool.extended_config.get("UserPoolTier", "ESSENTIALS") == "LITE":
        raise JsonRESTError("FeatureUnavailableInTierException", "Session tracking needs the Essentials or Plus tier.")
    on_off = self._get_param("UserSessionTracking")
    most = (self._get_param("TokenSession") or {}).get("MaxPerUser")
    if on_off not in ("ENABLED", "DISABLED") or not isinstance(most, int) or not 1 <= most <= 100:
        raise InvalidParameterException("UserSessionTracking must be ENABLED or DISABLED, MaxPerUser 1 to 100.")
    pool.session_configuration = {"UserSessionTracking": on_off, "TokenSession": {"MaxPerUser": most}}
    return ActionResult({"UserPoolId": pool.id, **pool.session_configuration})


def get_user_pool_session_configuration(self: CognitoIdpResponse) -> ActionResult:
    pool = self.backend.describe_user_pool(self._get_param("UserPoolId"))
    return ActionResult({"UserPoolId": pool.id, **tracking(pool)})


def admin_revoke_user_session(self: CognitoIdpResponse) -> EmptyResult:
    pool = self.backend.describe_user_pool(self._get_param("UserPoolId"))
    if tracking(pool)["UserSessionTracking"] != "ENABLED":
        raise JsonRESTError("OperationNotEnabledException", "Session tracking is off in this user pool.")
    username = self._get_param("Username")
    self.backend.admin_get_user(pool.id, username)  # UserNotFoundException
    wanted = self._get_param("SessionId")
    # A copy, as moto's own sign-out walks it: the server answers on many threads.
    for token, owner in list(pool.refresh_tokens.items()):
        if owner is not None and owner[1] == username and session_id(owner[2]) == wanted:
            pool.refresh_tokens[token] = None
            return EmptyResult()
    raise ResourceNotFoundError("The session was not found.")


moto_create_jwt = CognitoIdpUserPool.create_jwt


def create_jwt(self, client_id, username, token_use, expires_in=60 * 60, extra_data=None):
    if tracking(self)["UserSessionTracking"] == "ENABLED" and extra_data and "origin_jti" in extra_data:
        extra_data = {**extra_data, "sid": session_id(extra_data["origin_jti"])}
    return moto_create_jwt(self, client_id, username, token_use, expires_in, extra_data)


CognitoIdpUserPool.create_jwt = create_jwt
# moto's dispatch finds an operation's method by its name in snake case (moto/core/responses.py, call_action).
CognitoIdpResponse.set_user_pool_session_configuration = set_user_pool_session_configuration
CognitoIdpResponse.get_user_pool_session_configuration = get_user_pool_session_configuration
CognitoIdpResponse.admin_revoke_user_session = admin_revoke_user_session
