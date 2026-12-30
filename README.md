# Klock Python SDK

Typed synchronous and asynchronous clients for Klock Core. The distribution is named **`klock-id`** (the unrelated PyPI project `klock` is not this SDK); the import package is `klock`.

```shell
python -m pip install klock-id
```

```python
from klock import KlockClient

with KlockClient("https://identity.example/t/acme", access_token="...") as client:
    session = client.get_session()
    print(session.permissions)
```

The tenant is resolved from the issuer URL's `/t/<tenant>` path. The optional `tenant` argument is only needed for a custom-domain root without a `/t/<tenant>` path, or when you explicitly want to send `X-Klock-Tenant`; it is not required when the issuer path already identifies the tenant.

The client always sends `X-Klock-SDK: klock-python/0.2.0`, and sends `Authorization: Bearer …` when an access token is configured (preserving explicit per-call `Authorization`, `X-Klock-Tenant`, and `X-Klock-SDK` headers). Mutating requests get a fresh `Idempotency-Key` unless a caller supplies one to `request()`. Inject your own `httpx.Client` / `httpx.AsyncClient` to customize transport and lifecycle.

```python
from klock import AsyncKlockClient

async with AsyncKlockClient("https://identity.example/t/acme") as client:
    config = await client.system_config()
```

`JWKSProvider` and `AsyncJWKSProvider` enforce HTTPS JWKS URLs (allowing HTTP only for loopback development), cap response body size (1 MiB) and cache TTL, honor `Cache-Control` / `ETag` (`304`), throttle unknown-`kid` refetches, and validate EdDSA/Ed25519 session JWTs locally:

```python
from klock import JWKSProvider

with JWKSProvider("https://acme.identity.example/.well-known/jwks.json") as keys:
    claims = keys.decode(token, issuer="https://acme.identity.example", audience="klock")
```

JWT checks require issuer, `aud=klock`, expiry, issued-at, key ID, and Klock's session claims (`sub`, `tid`, `sid`, `jti`, `roles`, `permissions`, `amr`, `auth_time`). Core emits `iat` and `exp` but does not currently emit `nbf`; if a token includes `nbf`, PyJWT validates it. `auth_time` is zero when no strong proof has occurred. This SDK validates signatures and claims but cannot detect server-side session revocation before token expiry.

Install optional framework support with `pip install 'klock-id[fastapi]'`. `require_auth`, `require_role`, `require_permission`, `require_any_permission`, `require_org`, and `require_step_up_auth` are FastAPI dependency factories; `KlockASGIMiddleware` provides framework-agnostic ASGI auth and stores verified claims at both `scope['klock_claims']` and `scope['state']['klock_claims']`. Optional FastAPI integration is imported only when a dependency factory is created; the package has no mandatory framework dependency.

Webhook helpers (`verify_webhook_signature` and `parse_pre_token_webhook`) verify Klock HMAC-SHA256 webhook signatures with a required positive timestamp tolerance (default `300` seconds).
