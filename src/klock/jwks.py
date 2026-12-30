"""Cached Klock JWKS retrieval and strict Ed25519 session-token validation."""

from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import json
import re
import threading
import time
import warnings
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from .models import JWKS

MAX_JWKS_BYTES = 1 * 1024 * 1024
DEFAULT_REFRESH_COOLDOWN = 10.0


class TokenValidationError(ValueError):
    """A token or its signing key is invalid for Klock session use."""


def _is_loopback_host(hostname: str) -> bool:
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _validate_jwks_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise TokenValidationError("JWKS URL must be a non-empty string")
    if "#" in url:
        raise TokenValidationError("JWKS URL must not contain a fragment")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise TokenValidationError("JWKS URL must include a host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise TokenValidationError("JWKS URL must not contain userinfo")
    if parsed.fragment:
        raise TokenValidationError("JWKS URL must not contain a fragment")
    if scheme == "https":
        return url
    if scheme == "http" and _is_loopback_host(hostname):
        return url
    raise TokenValidationError("JWKS URL must use https (or http for loopback)")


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
            return min(float(match.group(1)), fallback)
    return fallback


def _check_content_length(response: httpx.Response) -> None:
    content_length = response.headers.get("Content-Length")
    if content_length is None:
        return
    try:
        length = int(content_length)
    except ValueError:
        return
    if length > MAX_JWKS_BYTES:
        raise TokenValidationError("JWKS response exceeds maximum size")


def _parse_jwks_bytes(raw: bytes) -> dict[str, _Key]:
    try:
        data = json.loads(raw)
        return _parse_keys(data)
    except (ValueError, TypeError) as exc:
        if isinstance(exc, TokenValidationError):
            raise
        raise TokenValidationError("invalid JWKS document") from exc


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
        self.url = _validate_jwks_url(url)
        self.tenant, self.access_token = tenant, access_token
        self.ttl = ttl
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=False)
        self._owns_client = client is None
        self._lock = threading.Condition()
        self._keys: dict[str, _Key] = {}
        self._etag: str | None = None
        self._expires = 0.0
        self._loading = False
        self._next_refresh = 0.0
        self._refresh_cooldown = DEFAULT_REFRESH_COOLDOWN
        self._refresh_gen = 0
        self._last_error: Exception | None = None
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
            if not self._loading and now < self._next_refresh:
                raise TokenValidationError(f"unknown signing key: {kid}")
        self._refresh(force=True, unknown_kid=fresh)
        with self._lock:
            now = time.monotonic()
            key = self._keys.get(kid) if now < self._expires else None
            if key is None:
                self._next_refresh = max(self._next_refresh, now + self._refresh_cooldown)
                raise TokenValidationError(f"unknown signing key: {kid}")
            return key

    def refresh(self, *, force: bool = False) -> None:
        self._refresh(force=force, unknown_kid=False)

    def _refresh(self, *, force: bool = False, unknown_kid: bool = False) -> None:
        _validate_jwks_url(self.url)
        with self._lock:
            now = time.monotonic()
            if not force and now < self._expires:
                return
            if self._loading:
                gen = self._refresh_gen
                while self._loading:
                    self._lock.wait()
                if self._refresh_gen != gen:
                    if self._last_error is not None:
                        raise self._last_error
                    return
                now = time.monotonic()
                if not force and now < self._expires:
                    return
            if (unknown_kid or not force) and now < self._next_refresh:
                raise TokenValidationError("JWKS refresh throttled")
            if unknown_kid:
                self._next_refresh = now + self._refresh_cooldown
            self._loading = True
            etag = self._etag
        err: Exception | None = None
        try:
            headers = {"Cache-Control": "no-cache", "X-Klock-SDK": "klock-python/0.2.0"}
            if self.tenant:
                headers["X-Klock-Tenant"] = self.tenant
            if self.access_token:
                headers["Authorization"] = f"Bearer {self.access_token}"
            if etag:
                headers["If-None-Match"] = etag
            with self._client.stream(
                "GET", self.url, headers=headers, follow_redirects=False
            ) as response:
                advisory = response.headers.get("X-Klock-SDK-Warning")
                if advisory and not self._warned_sdk:
                    self._warned_sdk = True
                    warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
                now = time.monotonic()
                if response.status_code == 304:
                    with self._lock:
                        if self._etag is None or not self._keys:
                            raise TokenValidationError("received 304 without a cached JWKS")
                        self._expires = now + _max_age(
                            response.headers.get("Cache-Control"), self.ttl
                        )
                else:
                    response.raise_for_status()
                    _check_content_length(response)
                    chunks = bytearray()
                    for chunk in response.iter_bytes():
                        chunks.extend(chunk)
                        if len(chunks) > MAX_JWKS_BYTES:
                            raise TokenValidationError("JWKS response exceeds maximum size")
                    keys = _parse_jwks_bytes(bytes(chunks))
                    with self._lock:
                        self._keys = keys
                        self._etag = response.headers.get("ETag")
                        self._expires = now + _max_age(
                            response.headers.get("Cache-Control"), self.ttl
                        )
        except Exception as exc:
            err = exc
            raise
        finally:
            with self._lock:
                self._last_error = err
                if err is not None:
                    self._next_refresh = max(
                        self._next_refresh, time.monotonic() + self._refresh_cooldown
                    )
                self._refresh_gen += 1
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
        self.url = _validate_jwks_url(url)
        self.tenant, self.access_token, self.ttl = tenant, access_token, ttl
        self._client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
        self._owns_client = client is None
        self._lock = asyncio.Lock()
        self._keys: dict[str, _Key] = {}
        self._etag: str | None = None
        self._expires = 0.0
        self._loading: asyncio.Task[None] | None = None
        self._next_refresh = 0.0
        self._refresh_cooldown = DEFAULT_REFRESH_COOLDOWN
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
        fresh = now < self._expires
        if fresh and kid in self._keys:
            return self._keys[kid]
        if self._loading is None and now < self._next_refresh:
            raise TokenValidationError(f"unknown signing key: {kid}")
        await self._refresh(force=True, unknown_kid=fresh)
        now = time.monotonic()
        key = self._keys.get(kid) if now < self._expires else None
        if key is None:
            self._next_refresh = max(self._next_refresh, now + self._refresh_cooldown)
            raise TokenValidationError(f"unknown signing key: {kid}")
        return key

    async def refresh(self, *, force: bool = False) -> None:
        await self._refresh(force=force, unknown_kid=False)

    async def _refresh(self, *, force: bool = False, unknown_kid: bool = False) -> None:
        _validate_jwks_url(self.url)
        async with self._lock:
            now = time.monotonic()
            if not force and now < self._expires:
                return
            task = self._loading
            if task is None:
                if (unknown_kid or not force) and now < self._next_refresh:
                    raise TokenValidationError("JWKS refresh throttled")
                if unknown_kid:
                    self._next_refresh = now + self._refresh_cooldown
                task = asyncio.create_task(self._fetch())
                self._loading = task
        try:
            await asyncio.shield(task)
        finally:
            async with self._lock:
                if self._loading is task and task.done():
                    self._loading = None

    async def _fetch(self) -> None:
        _validate_jwks_url(self.url)
        headers = {"Cache-Control": "no-cache", "X-Klock-SDK": "klock-python/0.2.0"}
        if self.tenant:
            headers["X-Klock-Tenant"] = self.tenant
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        if self._etag:
            headers["If-None-Match"] = self._etag
        try:
            async with self._client.stream(
                "GET", self.url, headers=headers, follow_redirects=False
            ) as response:
                advisory = response.headers.get("X-Klock-SDK-Warning")
                if advisory and not self._warned_sdk:
                    self._warned_sdk = True
                    warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
                now = time.monotonic()
                if response.status_code == 304:
                    if self._etag is None or not self._keys:
                        raise TokenValidationError("received 304 without a cached JWKS")
                    self._expires = now + _max_age(
                        response.headers.get("Cache-Control"), self.ttl
                    )
                    return
                response.raise_for_status()
                _check_content_length(response)
                chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > MAX_JWKS_BYTES:
                        raise TokenValidationError("JWKS response exceeds maximum size")
                keys = _parse_jwks_bytes(bytes(chunks))
                self._keys = keys
                self._etag = response.headers.get("ETag")
                self._expires = now + _max_age(response.headers.get("Cache-Control"), self.ttl)
        except Exception:
            self._next_refresh = max(self._next_refresh, time.monotonic() + self._refresh_cooldown)
            raise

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
