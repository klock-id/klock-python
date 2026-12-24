"""Cached Klock JWKS retrieval and strict Ed25519 session-token validation."""

from __future__ import annotations

import asyncio
import base64
import binascii
import re
import threading
import time
import warnings
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from .models import JWKS


class TokenValidationError(ValueError):
    """A token or its signing key is invalid for Klock session use."""


@dataclass(frozen=True)
class _Key:
    key: Ed25519PublicKey | RSAPublicKey
    algorithm: str


def _b64url(value: str) -> bytes:
    if not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise TokenValidationError("invalid base64url JWK coordinate")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise TokenValidationError("invalid base64url JWK coordinate") from exc


def _parse_keys(data: Any) -> dict[str, _Key]:
    try:
        jwks = JWKS.model_validate(data)
    except ValueError as exc:
        raise TokenValidationError("invalid JWKS document") from exc
    keys: dict[str, _Key] = {}
    for jwk in jwks.keys:
        if not jwk.kid or jwk.kid in keys:
            raise TokenValidationError("JWKS contains an empty or duplicate kid")
        if jwk.use not in (None, "sig") or (
            jwk.key_ops is not None and "verify" not in jwk.key_ops
        ):
            continue
        if jwk.kty == "OKP" and jwk.crv == "Ed25519" and jwk.alg in (None, "EdDSA"):
            try:
                raw = _b64url(jwk.x or "")
                if len(raw) != 32:
                    raise TokenValidationError("Ed25519 public key must be 32 bytes")
                keys[jwk.kid] = _Key(Ed25519PublicKey.from_public_bytes(raw), "EdDSA")
            except (ValueError, TypeError) as exc:
                if isinstance(exc, TokenValidationError):
                    raise
                raise TokenValidationError("invalid Ed25519 public key") from exc
        elif jwk.kty == "RSA" and jwk.alg in (None, "RS256"):
            try:
                n_bytes = _b64url(jwk.n or "")
                e_bytes = _b64url(jwk.e or "")
                modulus = int.from_bytes(n_bytes, "big")
                exponent = int.from_bytes(e_bytes, "big")
                if (
                    modulus.bit_length() < 2048
                    or modulus % 2 == 0
                    or exponent < 3
                    or exponent % 2 == 0
                ):
                    raise TokenValidationError("invalid RSA public key parameters")
                keys[jwk.kid] = _Key(
                    RSAPublicNumbers(e=exponent, n=modulus).public_key(),
                    "RS256",
                )
            except (ValueError, TypeError) as exc:
                if isinstance(exc, TokenValidationError):
                    raise
                raise TokenValidationError("invalid RSA public key") from exc
    return keys


def _max_age(value: str | None, fallback: float) -> float:
    if value:
        match = re.search(r"(?:^|,)\s*max-age\s*=\s*\"?(\d+)\"?", value, re.IGNORECASE)
        if match:
            return float(match.group(1))
    return fallback


class JWKSProvider:
    """Thread-safe JWKS cache with ETag validation and single-flight refresh."""

    def __init__(
        self,
        url: str,
        *,
        tenant: str | None = None,
        access_token: str | None = None,
        ttl: float = 3600,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url
        self.tenant, self.access_token = tenant, access_token
        self.ttl = ttl
        self._client = client or httpx.Client(timeout=timeout)
        self._owns_client = client is None
        self._lock = threading.Condition()
        self._keys: dict[str, _Key] = {}
        self._etag: str | None = None
        self._expires = 0.0
        self._loading = False
        self._next_refresh = 0.0
        self._warned_sdk = False

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> JWKSProvider:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_key(self, kid: str) -> _Key:
        if not kid:
            raise TokenValidationError("JWT header must contain kid")
        with self._lock:
            now = time.monotonic()
            fresh = now < self._expires
            if fresh and kid in self._keys:
                return self._keys[kid]
            if fresh and not self._loading:
                if now < self._next_refresh:
                    raise TokenValidationError(f"unknown signing key: {kid}")
                self._next_refresh = now + 10
        self.refresh(force=True)
        with self._lock:
            key = self._keys.get(kid)
        if key is None:
            raise TokenValidationError(f"unknown signing key: {kid}")
        return key

    def refresh(self, *, force: bool = False) -> None:
        with self._lock:
            if not force and time.monotonic() < self._expires:
                return
            if self._loading:
                while self._loading:
                    self._lock.wait()
                if time.monotonic() < self._expires:
                    return
            self._loading = True
            etag = self._etag
        try:
            headers = {"Cache-Control": "no-cache", "X-Klock-SDK": "klock-python/0.1.0"}
            if self.tenant:
                headers["X-Klock-Tenant"] = self.tenant
            if self.access_token:
                headers["Authorization"] = f"Bearer {self.access_token}"
            if etag:
                headers["If-None-Match"] = etag
            response = self._client.get(self.url, headers=headers)
            advisory = response.headers.get("X-Klock-SDK-Warning")
            if advisory and not self._warned_sdk:
                self._warned_sdk = True
                warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
            now = time.monotonic()
            if response.status_code == 304:
                with self._lock:
                    if self._etag is None or not self._keys:
                        raise TokenValidationError("received 304 without a cached JWKS")
                    self._expires = now + _max_age(response.headers.get("Cache-Control"), self.ttl)
            else:
                response.raise_for_status()
                try:
                    keys = _parse_keys(response.json())
                except (ValueError, TypeError) as exc:
                    if isinstance(exc, TokenValidationError):
                        raise
                    raise TokenValidationError("invalid JWKS document") from exc
                with self._lock:
                    self._keys = keys
                    self._etag = response.headers.get("ETag")
                    self._expires = now + _max_age(response.headers.get("Cache-Control"), self.ttl)
        finally:
            with self._lock:
                self._loading = False
                self._lock.notify_all()

    def decode(
        self, token: str, *, issuer: str, audience: str, leeway: float = 0
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
            if (
                header.get("alg") not in ("EdDSA", "RS256")
                or not isinstance(header.get("kid"), str)
                or "crit" in header
            ):
                raise TokenValidationError("unsupported JWT header")
            key = self.get_key(header["kid"])
            if key.algorithm != header.get("alg"):
                raise TokenValidationError("JWT alg does not match JWK key type")
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[key.algorithm],
                issuer=issuer,
                audience=audience,
                options={
                    "require": [
                        "iss",
                        "sub",
                        "aud",
                        "exp",
                        "iat",
                        "jti",
                        "tid",
                        "sid",
                        "roles",
                        "permissions",
                        "amr",
                        "auth_time",
                    ]
                },
                leeway=leeway,
            )
            self._validate_session_claims(claims)
            return claims
        except TokenValidationError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
            raise TokenValidationError("invalid Klock access token") from exc

    @staticmethod
    def _validate_session_claims(claims: dict[str, Any]) -> None:
        for name in ("sub", "tid", "sid", "jti"):
            try:
                parsed = UUID(claims[name])
            except (ValueError, TypeError, AttributeError) as exc:
                raise TokenValidationError(f"invalid {name} claim") from exc
            if parsed.int == 0:
                raise TokenValidationError(f"invalid {name} claim")
        if UUID(claims["jti"]).version != 7:
            raise TokenValidationError("invalid jti claim")
        for field in ("roles", "permissions", "amr"):
            values = claims.get(field)
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise TokenValidationError(f"{field} must be an array of strings")
        issued, expires = claims.get("iat"), claims.get("exp")
        if (
            isinstance(issued, bool)
            or not isinstance(issued, int)
            or isinstance(expires, bool)
            or not isinstance(expires, int)
            or expires <= issued
            or expires - issued > 600
        ):
            raise TokenValidationError("invalid session token lifetime")
        auth_time = claims.get("auth_time")
        if (
            isinstance(auth_time, bool)
            or not isinstance(auth_time, int)
            or auth_time < 0
            or auth_time > issued
        ):
            raise TokenValidationError("invalid auth_time claim")
        if "org_id" in claims and claims["org_id"] is not None:
            try:
                if UUID(claims["org_id"]).int == 0:
                    raise ValueError
            except (ValueError, TypeError, AttributeError) as exc:
                raise TokenValidationError("invalid org_id claim") from exc


class AsyncJWKSProvider:
    """Async equivalent of :class:`JWKSProvider` with coalesced fetches."""

    def __init__(
        self,
        url: str,
        *,
        tenant: str | None = None,
        access_token: str | None = None,
        ttl: float = 3600,
        timeout: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url, self.tenant, self.access_token, self.ttl = url, tenant, access_token, ttl
        self._client = client or httpx.AsyncClient(timeout=timeout)
        self._owns_client = client is None
        self._lock = asyncio.Lock()
        self._keys: dict[str, _Key] = {}
        self._etag: str | None = None
        self._expires = 0.0
        self._loading: asyncio.Task[None] | None = None
        self._next_refresh = 0.0
        self._warned_sdk = False

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncJWKSProvider:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def get_key(self, kid: str) -> _Key:
        if not kid:
            raise TokenValidationError("JWT header must contain kid")
        now = time.monotonic()
        if now < self._expires and kid in self._keys:
            return self._keys[kid]
        if now < self._expires and self._loading is None:
            if now < self._next_refresh:
                raise TokenValidationError(f"unknown signing key: {kid}")
            self._next_refresh = now + 10
        await self.refresh(force=True)
        if kid not in self._keys:
            raise TokenValidationError(f"unknown signing key: {kid}")
        return self._keys[kid]

    async def refresh(self, *, force: bool = False) -> None:
        async with self._lock:
            if not force and time.monotonic() < self._expires:
                return
            task = self._loading
            if task is None:
                task = asyncio.create_task(self._fetch())
                self._loading = task
        try:
            await asyncio.shield(task)
        finally:
            async with self._lock:
                if self._loading is task and task.done():
                    self._loading = None

    async def _fetch(self) -> None:
        headers = {"Cache-Control": "no-cache", "X-Klock-SDK": "klock-python/0.1.0"}
        if self.tenant:
            headers["X-Klock-Tenant"] = self.tenant
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        if self._etag:
            headers["If-None-Match"] = self._etag
        response = await self._client.get(self.url, headers=headers)
        advisory = response.headers.get("X-Klock-SDK-Warning")
        if advisory and not self._warned_sdk:
            self._warned_sdk = True
            warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
        now = time.monotonic()
        if response.status_code == 304:
            if self._etag is None or not self._keys:
                raise TokenValidationError("received 304 without a cached JWKS")
            self._expires = now + _max_age(response.headers.get("Cache-Control"), self.ttl)
            return
        response.raise_for_status()
        try:
            keys = _parse_keys(response.json())
        except (ValueError, TypeError) as exc:
            if isinstance(exc, TokenValidationError):
                raise
            raise TokenValidationError("invalid JWKS document") from exc
        self._keys = keys
        self._etag = response.headers.get("ETag")
        self._expires = now + _max_age(response.headers.get("Cache-Control"), self.ttl)

    async def decode(
        self, token: str, *, issuer: str, audience: str, leeway: float = 0
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
            if (
                header.get("alg") not in ("EdDSA", "RS256")
                or not isinstance(header.get("kid"), str)
                or "crit" in header
            ):
                raise TokenValidationError("unsupported JWT header")
            key = await self.get_key(header["kid"])
            if key.algorithm != header.get("alg"):
                raise TokenValidationError("JWT alg does not match JWK key type")
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[key.algorithm],
                issuer=issuer,
                audience=audience,
                options={
                    "require": [
                        "iss",
                        "sub",
                        "aud",
                        "exp",
                        "iat",
                        "jti",
                        "tid",
                        "sid",
                        "roles",
                        "permissions",
                        "amr",
                        "auth_time",
                    ]
                },
                leeway=leeway,
            )
            JWKSProvider._validate_session_claims(claims)
            return claims
        except TokenValidationError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
            raise TokenValidationError("invalid Klock access token") from exc
