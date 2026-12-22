"""The local stand-in for Amazon Cognito (README, "The stand-in for Cognito"): moto's server on port 5000, with
sessions.py, and the user pool and app client that infra/platform/cognito.tf makes on AWS. Keep the two equal.

moto keeps everything in memory, so every start makes the pool and the client again; with moto's HASH id strategy
(the Dockerfile) their ids stay the same as long as their settings do. The ids must equal EXPECTED_POOL_ID and
EXPECTED_CLIENT_ID (compose), which the API and first-admin use; if they differ, this prints the new ones and exits 1.
Session tracking stays off here: first-admin turns it on, as on AWS. Ready: /tmp/ready (compose's health check).
"""

import os
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # python -I leaves this directory, which holds only this image's code, off the path
import sessions  # noqa: E402,F401  first: it patches moto before the server starts

import boto3  # noqa: E402
from moto.server import ThreadedMotoServer  # noqa: E402

REGION = "eu-north-1"

server = ThreadedMotoServer(ip_address="0.0.0.0", port=5000)
server.start()
cognito = boto3.client("cognito-idp", region_name=REGION, endpoint_url="http://127.0.0.1:5000",
                       aws_access_key_id="stand-in", aws_secret_access_key="stand-in")
pool = cognito.create_user_pool(
    PoolName="phishdet-people",
    UserPoolTier="ESSENTIALS",
    DeletionProtection="ACTIVE",
    UsernameConfiguration={"CaseSensitive": False},
    AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
    Policies={"PasswordPolicy": {"MinimumLength": 15, "RequireUppercase": False, "RequireLowercase": False,
                                 "RequireNumbers": False, "RequireSymbols": False,
                                 "TemporaryPasswordValidityDays": 7}},
    AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "admin_only", "Priority": 1}]},
    MfaConfiguration="OFF",
)["UserPool"]["Id"]
client = cognito.create_user_pool_client(
    UserPoolId=pool,
    ClientName="phishdet-api",
    GenerateSecret=False,
    ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    PreventUserExistenceErrors="ENABLED",
    EnableTokenRevocation=True,
    AccessTokenValidity=5, IdTokenValidity=5, RefreshTokenValidity=8,
    TokenValidityUnits={"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "hours"},
    AuthSessionValidity=3,
    WriteAttributes=["name"],
    RefreshTokenRotation={"Feature": "DISABLED"},
)["UserPoolClient"]["ClientId"]

if (pool, client) != (os.environ.get("EXPECTED_POOL_ID"), os.environ.get("EXPECTED_CLIENT_ID")):
    print(f"the stand-in's ids are EXPECTED_POOL_ID={pool} EXPECTED_CLIENT_ID={client}; put them in compose", flush=True)
    server.stop()
    sys.exit(1)

stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
Path("/tmp/ready").touch()
print(f"stand-in ready: user pool {pool}, app client {client}", flush=True)
stop.wait()
server.stop()
