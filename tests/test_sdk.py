from __future__ import annotations

import base64
import time
from contextlib import asynccontextmanager
from uuid import UUID

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jwt import encode

from klock import (
    AsyncJWKSProvider,
    AsyncKlockClient,
    JWKSProvider,
    KlockASGIMiddleware,
    KlockClient,
    TokenValidationError,
    require_auth,
    require_permission,
    require_role,
)

ISSUER = "https://issuer.example"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
PRIVATE = Ed25519PrivateKey.generate()
PUBLIC = PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
)


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def jwks(kid: str = "key-1", public: bytes = PUBLIC) -> dict[str, object]:
    return {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
                "x": b64(public),
            }
        ]
    }


def uuid7() -> str:
    now_ms = int(time.time() * 1000)
    raw = (now_ms << 80) | (7 << 76) | (0x2 << 62) | 1
    return str(UUID(int=raw))


def token(
    *,
    kid: str = "key-1",
    exp: int | None = None,
    nbf: int | None = None,
    extra: dict[str, object] | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": ISSUER,
        "sub": "018f0000-0000-7000-8000-000000000001",
        "aud": "klock",
        "exp": exp if exp is not None else now + 120,
        "iat": now,
        "jti": uuid7(),
        "tid": "018f0000-0000-7000-8000-000000000002",
        "sid": "018f0000-0000-7000-8000-000000000003",
        "roles": ["admin"],
        "permissions": ["users.read"],
        "amr": ["pwd"],
        "auth_time": now,
    }
    if nbf is not None:
        claims["nbf"] = nbf
    claims.update(extra or {})
    return encode(claims, PRIVATE, algorithm="EdDSA", headers={"kid": kid})


def test_sync_provider_revalidates_unknown_kid_and_accepts_rotation() -> None:
    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(
            side_effect=[
                httpx.Response(
                    200, json=jwks(), headers={"ETag": '"1"', "Cache-Control": "public, max-age=60"}
                ),
                httpx.Response(
                    200, json=jwks("key-2"), headers={"ETag": '"2"', "Cache-Control": "max-age=60"}
                ),
            ]
        )
        with JWKSProvider(JWKS_URL) as provider:
            assert provider.decode(token(), issuer=ISSUER, audience="klock")["roles"] == ["admin"]
            assert provider.decode(token(kid="key-2"), issuer=ISSUER, audience="klock")[
                "roles"
            ] == ["admin"]
        assert route.call_count == 2
        assert route.calls[1].request.headers["If-None-Match"] == '"1"'


def test_sync_provider_honors_304_and_rejects_invalid_tokens() -> None:
    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(
            side_effect=[
                httpx.Response(
                    200, json=jwks(), headers={"ETag": '"1"', "Cache-Control": "max-age=60"}
                ),
                httpx.Response(304, headers={"Cache-Control": "max-age=120"}),
            ]
        )
        with JWKSProvider(JWKS_URL) as provider:
            provider.get_key("key-1")
            provider._expires = 0
            assert provider.decode(token(), issuer=ISSUER, audience="klock")
            with pytest.raises(TokenValidationError):
                provider.decode(token(exp=int(time.time()) - 1), issuer=ISSUER, audience="klock")
            with pytest.raises(TokenValidationError):
                provider.decode(token(nbf=int(time.time()) + 300), issuer=ISSUER, audience="klock")
        assert route.call_count == 2


@pytest.mark.asyncio
async def test_async_provider_uses_conditional_revalidation() -> None:
    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(
            side_effect=[
                httpx.Response(
                    200, json=jwks(), headers={"ETag": '"1"', "Cache-Control": "max-age=30"}
                ),
                httpx.Response(304, headers={"Cache-Control": "max-age=60"}),
            ]
        )
        async with AsyncJWKSProvider(JWKS_URL) as provider:
            await provider.get_key("key-1")
            provider._expires = 0
            assert (await provider.decode(token(), issuer=ISSUER, audience="klock"))["sub"]
        assert route.call_count == 2
        assert route.calls[1].request.headers["If-None-Match"] == '"1"'


def test_fastapi_auth_dependency_injects_claims_and_enforces_role_permission() -> None:
    with respx.mock(assert_all_called=True) as router:
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks(), headers={"Cache-Control": "max-age=60"})
        )
        from klock import AsyncJWKSProvider

        provider = AsyncJWKSProvider(JWKS_URL)
        auth = require_auth(provider, issuer=ISSUER)

        @asynccontextmanager
        async def lifespan(_: FastAPI):
            yield
            await provider.close()

        app = FastAPI(lifespan=lifespan)
        app.get("/claims")(lambda claims=Depends(auth): {"id": claims["sub"]})

        app.get("/role")(
            lambda claims=Depends(require_role("admin", auth_dependency=auth)): claims["roles"]
        )
        app.get("/permission")(
            lambda claims=Depends(require_permission("users.write", auth_dependency=auth)): claims
        )
        with TestClient(app) as client:
            assert (
                client.get("/claims", headers={"Authorization": f"Bearer {token()}"})
                .json()["id"]
                .endswith("1")
            )
            assert (
                client.get("/role", headers={"Authorization": f"Bearer {token()}"}).status_code
                == 200
            )
            assert (
                client.get(
                    "/permission", headers={"Authorization": f"Bearer {token()}"}
                ).status_code
                == 403
            )
            assert client.get("/claims").status_code == 401
            assert app.openapi()["components"]["securitySchemes"]["HTTPBearer"]["type"] == "http"


@pytest.mark.asyncio
async def test_asgi_middleware_injects_verified_claims_and_rejects_missing_tokens() -> None:
    from klock import AsyncJWKSProvider

    with respx.mock(assert_all_called=True) as router:
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks(), headers={"Cache-Control": "max-age=60"})
        )
        response_events: list[dict[str, object]] = []

        async def app(scope, receive, send):
            claims = scope["klock_claims"]
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": claims["sub"].encode()})

        async with AsyncJWKSProvider(JWKS_URL) as provider:
            middleware = KlockASGIMiddleware(app, provider, issuer=ISSUER, require_auth=True)

            async def send(event: dict[str, object]) -> None:
                response_events.append(event)

            scope = {
                "type": "http",
                "headers": [(b"authorization", f"Bearer {token()}".encode())],
                "state": {},
            }
            await middleware(scope, None, send)
            assert scope["klock_claims"]["roles"] == ["admin"]
            assert response_events[0]["status"] == 200

            unauthorized: list[dict[str, object]] = []

            async def send_unauthorized(event: dict[str, object]) -> None:
                unauthorized.append(event)

            await middleware({"type": "http", "headers": []}, None, send_unauthorized)
            assert unauthorized[0]["status"] == 401

def test_sync_and_async_clients_propagate_tenant_sdk_auth_and_idempotency() -> None:
    url = "https://api.example/api/v1/admin/users/123"
    with respx.mock(assert_all_called=True) as router:
        route = router.patch(url).mock(return_value=httpx.Response(204))
        with KlockClient("https://api.example", tenant="acme", access_token="secret") as client:
            client.update_user("123", __import__("klock").UserPatch(banned=True))
        request = route.calls[0].request
        assert request.headers["X-Klock-Tenant"] == "acme"
        assert request.headers["X-Klock-SDK"] == "klock-python/0.1.0"
        assert request.headers["Authorization"] == "Bearer secret"
        assert request.headers["Idempotency-Key"]


@pytest.mark.asyncio
async def test_async_client_propagates_headers() -> None:
    url = "https://api.example/auth/session/refresh"
    with respx.mock(assert_all_called=True) as router:
        route = router.post(url).mock(
            return_value=httpx.Response(200, json={"accessToken": "access"})
        )
        async with AsyncKlockClient("https://api.example", tenant="acme") as client:
            await client.refresh_session("refresh")
        assert route.calls[0].request.headers["X-Klock-SDK"] == "klock-python/0.1.0"
        assert route.calls[0].request.headers["Idempotency-Key"]
