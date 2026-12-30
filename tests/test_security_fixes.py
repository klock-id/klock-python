from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any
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
    KlockWebhookError,
    TokenValidationError,
    UserPatch,
    WebhookSignatureError,
    parse_pre_token_webhook,
    require_auth,
    require_step_up_auth,
    verify_webhook_signature,
)
from klock.jwks import MAX_JWKS_BYTES

ISSUER = "https://issuer.example"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
PRIVATE = Ed25519PrivateKey.generate()
PUBLIC = PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _uuid7() -> str:
    now_ms = int(time.time() * 1000)
    raw = (now_ms << 80) | (7 << 76) | (0x2 << 62) | 1
    return str(UUID(int=raw))


def _token(*, kid: str = "key-1") -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": ISSUER,
        "sub": "018f0000-0000-7000-8000-000000000001",
        "aud": "klock",
        "exp": now + 120,
        "iat": now,
        "jti": _uuid7(),
        "tid": "018f0000-0000-7000-8000-000000000002",
        "sid": "018f0000-0000-7000-8000-000000000003",
        "roles": ["admin"],
        "permissions": ["users.read"],
        "amr": ["pwd"],
        "auth_time": now,
    }
    return encode(claims, PRIVATE, algorithm="EdDSA", headers={"kid": kid})


def _jwks(kid: str = "key-1", *, include_optional: bool = True) -> dict[str, object]:
    entry: dict[str, object] = {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "x": _b64(PUBLIC),
    }
    if include_optional:
        entry["use"] = "sig"
        entry["alg"] = "EdDSA"
    return {"keys": [entry]}


# --- P1-4, P2-30, P2-31: Header preservation & Idempotency-Key deduplication ---


def test_sync_client_preserves_caller_headers_and_deduplicates_idempotency() -> None:
    with respx.mock(assert_all_called=True) as router:
        userinfo_route = router.get("https://api.example/oauth2/userinfo").mock(
            return_value=httpx.Response(200, json={"sub": "u1"})
        )
        custom_route = router.post("https://api.example/custom").mock(
            return_value=httpx.Response(200, json={"ok": True})
        )
        signin_route = router.post("https://api.example/auth/signin").mock(
            return_value=httpx.Response(200, json={"accessToken": "tok"})
        )
        pwless_route = router.post("https://api.example/auth/passwordless/verify").mock(
            return_value=httpx.Response(200, json={"accessToken": "tok"})
        )
        sms_route = router.post("https://api.example/auth/passwordless/sms/verify").mock(
            return_value=httpx.Response(200, json={"accessToken": "tok"})
        )

        with KlockClient(
            "https://api.example",
            tenant="default-tenant",
            access_token="admin-token",
            headers={"idempotency-key": "stale-init-key"},
        ) as client:
            assert client.userinfo(access_token="user-token") == {"sub": "u1"}
            req_ui = userinfo_route.calls[0].request
            assert req_ui.headers.get_list("authorization") == ["Bearer user-token"]

            client.request(
                "POST",
                "/custom",
                headers={
                    "authorization": "Bearer custom-token",
                    "x-klock-tenant": "other-tenant",
                    "x-klock-sdk": "custom-sdk/9.9.9",
                    "idempotency-key": "caller-idem-1",
                },
            )
            req_custom = custom_route.calls[0].request
            assert req_custom.headers.get_list("authorization") == ["Bearer custom-token"]
            assert req_custom.headers.get_list("x-klock-tenant") == ["other-tenant"]
            assert req_custom.headers.get_list("x-klock-sdk") == ["custom-sdk/9.9.9"]
            assert req_custom.headers.get_list("idempotency-key") == ["caller-idem-1"]

            client.signin("a@b.com", "pw")
            client.verify_passwordless("c1", "123456")
            client.verify_sms_passwordless("c2", "654321")
            for route in (signin_route, pwless_route, sms_route):
                idem_values = route.calls[0].request.headers.get_list("idempotency-key")
                assert len(idem_values) == 1
                assert idem_values[0] != "stale-init-key"


@pytest.mark.asyncio
async def test_async_client_preserves_caller_headers_and_deduplicates_idempotency() -> None:
    with respx.mock(assert_all_called=True) as router:
        userinfo_route = router.get("https://api.example/oauth2/userinfo").mock(
            return_value=httpx.Response(200, json={"sub": "u1"})
        )
        custom_route = router.post("https://api.example/custom").mock(
            return_value=httpx.Response(200, json={"ok": True})
        )
        sms_route = router.post("https://api.example/auth/passwordless/sms/verify").mock(
            return_value=httpx.Response(200, json={"accessToken": "tok"})
        )

        async with AsyncKlockClient(
            "https://api.example",
            tenant="default-tenant",
            access_token="admin-token",
            headers={"idempotency-key": "stale-init-key"},
        ) as client:
            assert await client.userinfo(access_token="user-token") == {"sub": "u1"}
            assert userinfo_route.calls[0].request.headers.get_list("authorization") == [
                "Bearer user-token"
            ]

            await client.request(
                "POST",
                "/custom",
                headers={
                    "authorization": "Bearer override",
                    "x-klock-tenant": "override-t",
                    "x-klock-sdk": "my-app/1.0",
                    "idempotency-key": "from-header",
                },
                idempotency_key="explicit-wins",
            )
            req = custom_route.calls[0].request
            assert req.headers.get_list("authorization") == ["Bearer override"]
            assert req.headers.get_list("x-klock-tenant") == ["override-t"]
            assert req.headers.get_list("x-klock-sdk") == ["my-app/1.0"]
            assert req.headers.get_list("idempotency-key") == ["explicit-wins"]

            await client.verify_sms_passwordless("c2", "654321")
            idem = sms_route.calls[0].request.headers.get_list("idempotency-key")
            assert len(idem) == 1
            assert idem[0] != "stale-init-key"


# --- P1-5: Path parameter URL escaping ---


@pytest.mark.asyncio
async def test_path_parameters_are_url_escaped_sync_and_async() -> None:
    tricky = "../admin/other?x=1#frag"
    escaped = "..%2Fadmin%2Fother%3Fx%3D1%23frag"

    with respx.mock(assert_all_called=True) as router:
        r_user = router.patch(f"https://api.example/api/v1/admin/users/{escaped}").mock(
            return_value=httpx.Response(204)
        )
        r_unlink = router.delete(f"https://api.example/auth/account/link/{escaped}").mock(
            return_value=httpx.Response(204)
        )
        r_member = router.delete(
            f"https://api.example/api/v1/orgs/{escaped}/members/{escaped}"
        ).mock(return_value=httpx.Response(204))
        r_session = router.delete(f"https://api.example/api/v1/admin/sessions/{escaped}").mock(
            return_value=httpx.Response(204)
        )

        with KlockClient("https://api.example") as client:
            client.update_user(tricky, UserPatch(banned=True))
            client.unlink_account(tricky)
            client.remove_org_member(tricky, tricky)
            client.revoke_session(tricky)

        async with AsyncKlockClient("https://api.example") as aclient:
            await aclient.update_user(tricky, UserPatch(banned=True))
            await aclient.unlink_account(tricky)
            await aclient.remove_org_member(tricky, tricky)
            await aclient.revoke_session(tricky)

        for route in (r_user, r_unlink, r_member, r_session):
            assert route.call_count == 2
            assert escaped in route.calls[0].request.url.raw_path.decode("ascii")


# --- P1-6: Strict JWKS URL validation ---


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://issuer.example/.well-known/jwks.json",
        "ftp://issuer.example/.well-known/jwks.json",
        "https://user:pass@issuer.example/.well-known/jwks.json",
        "https://@issuer.example/.well-known/jwks.json",
        "https://issuer.example/.well-known/jwks.json#fragment",
        "https://issuer.example/.well-known/jwks.json#",
        "http://127.0.0.1.evil.com/.well-known/jwks.json",
        "",
        "not-a-url",
    ],
)
def test_jwks_rejects_invalid_urls(bad_url: str) -> None:
    with pytest.raises(TokenValidationError):
        JWKSProvider(bad_url)
    with pytest.raises(TokenValidationError):
        AsyncJWKSProvider(bad_url)


@pytest.mark.parametrize(
    "good_url",
    [
        "https://issuer.example/.well-known/jwks.json",
        "http://localhost:8080/.well-known/jwks.json",
        "http://127.0.0.1:8080/.well-known/jwks.json",
        "http://[::1]:8080/.well-known/jwks.json",
    ],
)
def test_jwks_accepts_https_and_loopback_http(good_url: str) -> None:
    with JWKSProvider(good_url) as p:
        assert p.url == good_url
    ap = AsyncJWKSProvider(good_url)
    assert ap.url == good_url


# --- P1-7: 1 MiB JWKS response body cap ---


@pytest.mark.asyncio
async def test_jwks_enforces_1mib_cap_content_length_and_stream() -> None:
    oversized = b" " * (MAX_JWKS_BYTES + 1)

    class ChunkedSyncStream(httpx.SyncByteStream):
        def __init__(self, data: bytes) -> None:
            self._data = data

        def __iter__(self) -> Any:
            yield self._data

    class ChunkedAsyncStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes) -> None:
            self._data = data

        async def __aiter__(self) -> Any:
            yield self._data

    sync_responses = iter(
        [
            httpx.Response(
                200,
                stream=ChunkedSyncStream(b"{}"),
                headers={"Content-Length": str(MAX_JWKS_BYTES + 10)},
            ),
            httpx.Response(200, stream=ChunkedSyncStream(oversized)),
        ]
    )
    with httpx.Client(transport=httpx.MockTransport(lambda _: next(sync_responses))) as client:
        with JWKSProvider(JWKS_URL, client=client) as provider:
            with pytest.raises(TokenValidationError, match="maximum size"):
                provider.refresh(force=True)
            with pytest.raises(TokenValidationError, match="maximum size"):
                provider.refresh(force=True)

    async_responses = iter(
        [
            httpx.Response(
                200,
                stream=ChunkedAsyncStream(b"{}"),
                headers={"Content-Length": str(MAX_JWKS_BYTES + 10)},
            ),
            httpx.Response(200, stream=ChunkedAsyncStream(oversized)),
        ]
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: next(async_responses))
    ) as aclient:
        async with AsyncJWKSProvider(JWKS_URL, client=aclient) as aprovider:
            with pytest.raises(TokenValidationError, match="maximum size"):
                await aprovider.refresh(force=True)
            with pytest.raises(TokenValidationError, match="maximum size"):
                await aprovider.refresh(force=True)


# --- P1-8: Cap server Cache-Control max-age at self.ttl ---


@pytest.mark.asyncio
async def test_jwks_caps_max_age_at_ttl() -> None:
    with respx.mock(assert_all_called=True) as router:
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(
                200,
                json=_jwks(),
                headers={"Cache-Control": "public, max-age=99999999"},
            )
        )
        before = time.monotonic()
        with JWKSProvider(JWKS_URL, ttl=60) as provider:
            provider.refresh(force=True)
            assert provider._expires <= before + 65

        before_async = time.monotonic()
        async with AsyncJWKSProvider(JWKS_URL, ttl=45) as aprovider:
            await aprovider.refresh(force=True)
            assert aprovider._expires <= before_async + 50


# --- P2-11 & P2-42: Unknown-kid & failure refresh cooldown ---


@pytest.mark.asyncio
async def test_jwks_throttles_failed_refreshes_and_unknown_kids() -> None:
    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(return_value=httpx.Response(500))
        with JWKSProvider(JWKS_URL) as provider:
            with pytest.raises(httpx.HTTPStatusError):
                provider.get_key("k1")
            # Subsequent attempts during cooldown must NOT hit the network
            for _ in range(5):
                with pytest.raises(TokenValidationError):
                    provider.get_key("k1")
        assert route.call_count == 1

    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(return_value=httpx.Response(500))
        async with AsyncJWKSProvider(JWKS_URL) as aprovider:
            with pytest.raises(httpx.HTTPStatusError):
                await aprovider.get_key("k1")
            for _ in range(5):
                with pytest.raises(TokenValidationError):
                    await aprovider.get_key("k1")
        assert route.call_count == 1

    # Unknown kid storm against warm cache should trigger at most 1 extra fetch
    with respx.mock(assert_all_called=True) as router:
        route = router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=_jwks("key-1")))
        with JWKSProvider(JWKS_URL) as provider:
            provider.get_key("key-1")
            for i in range(5):
                with pytest.raises(TokenValidationError):
                    provider.get_key(f"evil-{i}")
        assert route.call_count == 2


# --- P2-19 & P2-27: ASGI case-insensitive Bearer & duplicate Authorization rejection ---


@pytest.mark.asyncio
async def test_asgi_case_insensitive_bearer_and_duplicate_authorization_rejected() -> None:
    with respx.mock(assert_all_called=True) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=_jwks()))

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async with AsyncJWKSProvider(JWKS_URL) as provider:
            tok = _token()
            for scheme in ("bearer", "BEARER", "BeArEr"):
                events: list[dict[str, Any]] = []

                async def send(
                    event: dict[str, Any], bucket: list[dict[str, Any]] = events
                ) -> None:
                    bucket.append(event)

                mw = KlockASGIMiddleware(app, provider, issuer=ISSUER, require_auth=True)
                scope: dict[str, Any] = {
                    "type": "http",
                    "headers": [(b"authorization", f"{scheme} {tok}".encode())],
                    "state": {},
                }
                await mw(scope, None, send)
                assert events[0]["status"] == 200
                assert scope["klock_claims"]["roles"] == ["admin"]

            # Duplicate Authorization headers must be rejected with 401 even when optional
            for required in (True, False):
                dup_events: list[dict[str, Any]] = []

                async def send_dup(
                    event: dict[str, Any], bucket: list[dict[str, Any]] = dup_events
                ) -> None:
                    bucket.append(event)

                mw = KlockASGIMiddleware(app, provider, issuer=ISSUER, require_auth=required)
                scope_dup: dict[str, Any] = {
                    "type": "http",
                    "headers": [
                        (b"authorization", f"Bearer {tok}".encode()),
                        (b"authorization", f"Bearer {tok}".encode()),
                    ],
                    "state": {},
                }
                await mw(scope_dup, None, send_dup)
                assert dup_events[0]["status"] == 401


# --- P2-20: Optional JWK use and alg fields ---


def test_jwk_allows_omitted_use_and_alg() -> None:
    with respx.mock(assert_all_called=True) as router:
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=_jwks(include_optional=False))
        )
        with JWKSProvider(JWKS_URL) as provider:
            claims = provider.decode(_token(), issuer=ISSUER, audience="klock")
            assert claims["roles"] == ["admin"]


# --- P2-26: require_step_up_auth rejects future auth_time beyond clock skew ---


def test_require_step_up_auth_rejects_future_auth_time() -> None:
    app = FastAPI()

    class StubProvider(JWKSProvider):
        def __init__(self) -> None:
            super().__init__(JWKS_URL)

        def decode(
            self, token: str, *, issuer: str, audience: str, leeway: float = 0
        ) -> dict[str, Any]:
            now = time.time()
            offsets = {
                "recent": -10,
                "small-skew": 2,
                "far-future": 60,
                "stale": -1000,
            }
            return {"sub": "u1", "auth_time": now + offsets[token]}

    auth = require_auth(StubProvider(), issuer=ISSUER)
    step_up = require_step_up_auth(900, auth_dependency=auth)

    @app.get("/sensitive")
    def sensitive(claims: dict[str, Any] = Depends(step_up)) -> dict[str, str]:  # noqa: B008
        return {"sub": claims["sub"]}

    client = TestClient(app)
    assert client.get("/sensitive", headers={"Authorization": "Bearer recent"}).status_code == 200
    assert (
        client.get("/sensitive", headers={"Authorization": "Bearer small-skew"}).status_code == 200
    )
    assert (
        client.get("/sensitive", headers={"Authorization": "Bearer far-future"}).status_code == 403
    )
    assert client.get("/sensitive", headers={"Authorization": "Bearer stale"}).status_code == 403


# --- P2-29 & P3-48: Webhook tolerance <= 0 fails closed & clean KlockWebhookError ---


def test_webhook_tolerance_fail_closed_and_clean_error_wrapping() -> None:
    secret = "whsec_test"
    now = 1700000000.0
    ts = str(int(now))

    def sign(body: bytes) -> str:
        digest = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        return f"t={ts},v1={digest}"

    valid_payload = (
        b'{"tenant":"acme","user_id":"u1","session_id":"s1","issued_at":"2026-12-24T00:00:00Z"}'
    )
    sig = sign(valid_payload)

    for bad_tolerance in (0, -1, -300.0, float("nan"), float("inf")):
        with pytest.raises(WebhookSignatureError):
            verify_webhook_signature(
                valid_payload, sig, secret, tolerance=bad_tolerance, now=now
            )

    with pytest.raises(WebhookSignatureError):
        verify_webhook_signature(valid_payload, sig, "", now=now)

    # Raw JSON decode error wrapped cleanly without leaking internal parser detail
    bad_json = b"{not-json"
    with pytest.raises(KlockWebhookError) as json_err:
        parse_pre_token_webhook(bad_json, sign(bad_json), secret, now=now)
    assert str(json_err.value) == "invalid webhook JSON payload"

    # Raw Pydantic ValidationError wrapped cleanly without leaking internal model fields
    bad_schema = json.dumps({"tenant": "acme"}).encode()
    with pytest.raises(KlockWebhookError) as schema_err:
        parse_pre_token_webhook(bad_schema, sign(bad_schema), secret, now=now)
    assert str(schema_err.value) == "invalid pre-token webhook payload"
    assert "pydantic" not in str(schema_err.value).lower()
    assert "Field required" not in str(schema_err.value)


# --- P2-41: Org members / invites / setup links use GET /api/v1/orgs/{orgId} ---


@pytest.mark.asyncio
async def test_org_list_helpers_use_delegated_org_endpoint() -> None:
    org_id = "org-123"
    console_payload = {
        "id": org_id,
        "name": "Acme",
        "slug": "acme",
        "members": [{"userId": "u1"}],
        "invites": [{"id": "inv1"}],
        "setupLinks": [{"id": "lnk1"}],
    }
    with respx.mock(assert_all_called=True) as router:
        route = router.get(f"https://api.example/api/v1/orgs/{org_id}").mock(
            return_value=httpx.Response(200, json=console_payload)
        )
        with KlockClient("https://api.example") as client:
            assert client.list_org_members(org_id) == [{"userId": "u1"}]
            assert client.list_org_invites(org_id) == [{"id": "inv1"}]
            assert client.list_org_setup_links(org_id) == [{"id": "lnk1"}]

        async with AsyncKlockClient("https://api.example") as aclient:
            assert await aclient.list_org_members(org_id) == [{"userId": "u1"}]
            assert await aclient.list_org_invites(org_id) == [{"id": "inv1"}]
            assert await aclient.list_org_setup_links(org_id) == [{"id": "lnk1"}]

        assert route.call_count == 6
