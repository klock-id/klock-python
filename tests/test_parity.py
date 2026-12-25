from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import warnings
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from klock import (
    AsyncJWKSProvider,
    AsyncKlockClient,
    JWKSProvider,
    KlockClient,
    WebhookSignatureError,
    parse_pre_token_webhook,
    require_any_permission,
    require_auth,
    require_org,
    require_step_up_auth,
    verify_webhook_signature,
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64u(value: int) -> str:
    return _b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _uuid7() -> str:
    raw = bytearray(uuid4().bytes)
    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80
    from uuid import UUID

    return str(UUID(bytes=bytes(raw)))


def test_webhook_signature_and_pre_token() -> None:
    secret = "whsec_python"
    now = 1700000000.0
    payload = json.dumps(
        {
            "tenant": "acme",
            "user_id": _uuid7(),
            "session_id": _uuid7(),
            "issued_at": "2026-12-24T00:00:00Z",
        }
    ).encode()
    ts = str(int(now - 30))
    digest = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    header = f"t={ts},v1={digest}"

    assert verify_webhook_signature(payload, header, secret, now=now) == int(ts)
    parsed = parse_pre_token_webhook(payload, header, secret, now=now)
    assert parsed.tenant == "acme"

    with pytest.raises(WebhookSignatureError):
        verify_webhook_signature(payload, "", secret, now=now)
    with pytest.raises(WebhookSignatureError):
        verify_webhook_signature(payload, header, "wrong", now=now)
    with pytest.raises(WebhookSignatureError):
        verify_webhook_signature(payload, header, secret, tolerance=10, now=now)


@respx.mock
def test_rs256_jwks_and_sdk_warning() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    issuer = "https://auth.klock.id/t/acme"
    jwks_url = f"{issuer}/.well-known/jwks.json"
    respx.get(jwks_url).mock(
        return_value=httpx.Response(
            200,
            json={
                "keys": [
                    {
                        "kid": "rsa-1",
                        "kty": "RSA",
                        "alg": "RS256",
                        "use": "sig",
                        "n": _int_b64u(pub.n),
                        "e": _int_b64u(pub.e),
                    }
                ]
            },
            headers={"X-Klock-SDK-Warning": 'security; version="<0.1.0"'},
        )
    )
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": issuer,
            "sub": _uuid7(),
            "aud": "klock",
            "iat": now,
            "exp": now + 300,
            "jti": _uuid7(),
            "tid": _uuid7(),
            "sid": _uuid7(),
            "roles": ["admin"],
            "permissions": ["users.read"],
            "amr": ["pwd"],
            "auth_time": now - 10,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "rsa-1"},
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with JWKSProvider(jwks_url) as provider:
            claims = provider.decode(token, issuer=issuer, audience="klock")
            assert claims["roles"] == ["admin"]
            provider.refresh(force=True)
    assert len(caught) == 1


@respx.mock
@pytest.mark.asyncio
async def test_async_rs256_and_expanded_client() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    issuer = "https://auth.klock.id/t/acme"
    jwks_url = f"{issuer}/.well-known/jwks.json"
    respx.get(jwks_url).mock(
        return_value=httpx.Response(
            200,
            json={
                "keys": [
                    {
                        "kid": "rsa-async",
                        "kty": "RSA",
                        "alg": "RS256",
                        "use": "sig",
                        "n": _int_b64u(pub.n),
                        "e": _int_b64u(pub.e),
                    }
                ]
            },
        )
    )
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": issuer,
            "sub": _uuid7(),
            "aud": "klock",
            "iat": now,
            "exp": now + 300,
            "jti": _uuid7(),
            "tid": _uuid7(),
            "sid": _uuid7(),
            "roles": [],
            "permissions": [],
            "amr": ["pwd"],
            "auth_time": now,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "rsa-async"},
    )
    async with AsyncJWKSProvider(jwks_url) as provider:
        claims = await provider.decode(token, issuer=issuer, audience="klock")
        assert claims["amr"] == ["pwd"]

    respx.get(f"{issuer}/api/v1/admin/organizations").mock(
        return_value=httpx.Response(200, json=[{"id": "o1", "name": "Acme"}])
    )
    respx.post(f"{issuer}/oauth2/token").mock(
        return_value=httpx.Response(200, json={"access_token": "m2m", "token_type": "Bearer"})
    )
    respx.post(f"{issuer}/api/v1/admin/security-alerts/a1/resolve").mock(
        return_value=httpx.Response(200, json={"status": "resolved"})
    )

    with KlockClient(issuer, access_token="klk_api_test") as sync_client:
        orgs = sync_client.list_organizations()
        assert orgs[0]["id"] == "o1"
        tok = sync_client.client_credentials_token("cid", "csec", scope="read")
        assert tok["access_token"] == "m2m"

    async with AsyncKlockClient(issuer, access_token="klk_api_test") as async_client:
        resolved = await async_client.resolve_security_alert("a1")
        assert resolved["status"] == "resolved"


def test_fastapi_step_up_any_perm_and_org() -> None:
    app = FastAPI()

    class StubProvider(JWKSProvider):
        def __init__(self) -> None:
            super().__init__("https://auth.klock.id/t/acme/.well-known/jwks.json")

        def decode(
            self, token: str, *, issuer: str, audience: str, leeway: float = 0
        ) -> dict[str, Any]:
            if token == "fresh":
                return {
                    "sub": "u1",
                    "permissions": ["billing.read"],
                    "auth_time": time.time() - 5,
                    "org_id": "org-1",
                }
            return {
                "sub": "u1",
                "permissions": ["users.read"],
                "auth_time": time.time() - 3600,
                "org_id": None,
            }

    auth = require_auth(StubProvider(), issuer="https://auth.klock.id/t/acme")

    step_up_dep = require_step_up_auth(900, auth_dependency=auth)
    either_dep = require_any_permission(["billing.read", "billing.write"], auth_dependency=auth)
    org_dep = require_org("org-1", auth_dependency=auth)

    @app.get("/step-up")
    def step_up(claims: dict[str, Any] = Depends(step_up_dep)) -> dict[str, str]:  # noqa: B008
        return {"sub": claims["sub"]}

    @app.get("/either")
    def either(claims: dict[str, Any] = Depends(either_dep)) -> dict[str, str]:  # noqa: B008
        return {"sub": claims["sub"]}

    @app.get("/org")
    def org(claims: dict[str, Any] = Depends(org_dep)) -> dict[str, str]:  # noqa: B008
        return {"org": claims["org_id"]}

    client = TestClient(app)
    assert client.get("/step-up", headers={"Authorization": "Bearer fresh"}).status_code == 200
    assert client.get("/step-up", headers={"Authorization": "Bearer stale"}).status_code == 403
    assert client.get("/either", headers={"Authorization": "Bearer fresh"}).status_code == 200
    assert client.get("/either", headers={"Authorization": "Bearer stale"}).status_code == 403
    assert client.get("/org", headers={"Authorization": "Bearer fresh"}).status_code == 200
    assert client.get("/org", headers={"Authorization": "Bearer stale"}).status_code == 403
