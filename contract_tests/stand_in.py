"""Calls to the stand-in for Cognito itself (standin/), for what the API has no endpoint for: making and changing people.
Only tests use it; the fake credentials below open nothing else."""

from __future__ import annotations

import http.client
import json
import os
from urllib.parse import urlsplit

from accounts import new_password
from conftest import never_logged

ENDPOINT = urlsplit(os.environ.get("COGNITO_ENDPOINT", "http://cognito:5000"))
# The stand-in reads only the region and the service from it, and checks no signature.
SIGNED = "AWS4-HMAC-SHA256 Credential=stand-in/20260101/eu-north-1/cognito-idp/aws4_request, SignedHeaders=host, Signature=none"


def call(operation: str, **parameters) -> dict:
    connection = http.client.HTTPConnection(ENDPOINT.hostname, ENDPOINT.port, timeout=30)
    try:
        connection.request("POST", "/", json.dumps({"UserPoolId": os.environ["COGNITO_USER_POOL_ID"], **parameters}), {
            "Content-Type": "application/x-amz-json-1.1", "Authorization": SIGNED,
            "X-Amz-Target": f"AWSCognitoIdentityProviderService.{operation}"})  # fmt: skip
        response = connection.getresponse()
        answer = response.read()
        assert response.status == 200, (operation, response.status)
        return json.loads(answer or b"{}")
    finally:
        connection.close()


def make_person(name: str, role: str) -> str:
    """A person who has chosen a password already; returns it."""
    password = new_password()
    never_logged(name.split("@")[0], password)
    call("AdminCreateUser", Username=name, TemporaryPassword=new_password(), MessageAction="SUPPRESS")
    call("AdminSetUserPassword", Username=name, Password=password, Permanent=True)
    call("AdminAddUserToGroup", Username=name, GroupName=f"{name.split('@')[1]}:{role}")
    return password
