"""Issue inert identifiers for the local sensor. No AWS credentials are obtained."""

import base64
import secrets


def token():
    return "AKIA" + base64.b32encode(secrets.token_bytes(10)).decode()


def bait(endpoint, identifier):
    return {
        "AWS_ACCESS_KEY_ID": identifier,
        "AWS_SECRET_ACCESS_KEY": secrets.token_urlsafe(30),
        "AWS_ENDPOINT_URL": endpoint + "/aws",
        "CANARYPULSE_GATEWAY_URL": endpoint + "/gateway",
        "AWS_DEFAULT_REGION": "us-east-1",
    }
