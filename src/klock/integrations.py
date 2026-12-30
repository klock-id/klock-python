"""Optional FastAPI dependencies and framework-agnostic ASGI authentication."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from .jwks import AsyncJWKSProvider, JWKSProvider, TokenValidationError


def require_auth(
    provider: AsyncJWKSProvider | JWKSProvider, *, issuer: str, audience: str = "klock"
) -> Any:
    """Return a FastAPI dependency that validates a Bearer session token.

    FastAPI is imported only when this factory is called. Prefer an
    ``AsyncJWKSProvider`` in async apps so JWKS refresh does not block the loop.
    """
    from fastapi import Depends, HTTPException
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    bearer = HTTPBearer(auto_error=False)

    async def dependency(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> dict[str, Any]:
        if (
            credentials is None
            or credentials.scheme.lower() != "bearer"
            or not credentials.credentials.strip()
        ):
            raise HTTPException(
                status_code=401,
                detail="Bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = credentials.credentials.strip()
        try:
            if isinstance(provider, AsyncJWKSProvider):
                return await provider.decode(token, issuer=issuer, audience=audience)
            return provider.decode(token, issuer=issuer, audience=audience)
        except (TokenValidationError, httpx.HTTPError) as exc:
            raise HTTPException(
                status_code=401,
                detail="Invalid bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    return dependency


def require_role(role: str, *, auth_dependency: Callable[..., Any]) -> Any:
    """Create a FastAPI dependency enforcing exact membership in ``roles``."""
    from fastapi import Depends, HTTPException

    async def dependency(claims: dict[str, Any] = Depends(auth_dependency)) -> dict[str, Any]:
        if role not in claims.get("roles", []):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return claims

    return dependency


def require_permission(permission: str, *, auth_dependency: Callable[..., Any]) -> Any:
    """Create a FastAPI dependency enforcing an exact permission string."""
    from fastapi import Depends, HTTPException

    async def dependency(claims: dict[str, Any] = Depends(auth_dependency)) -> dict[str, Any]:
        if permission not in claims.get("permissions", []):
            raise HTTPException(status_code=403, detail="Insufficient permission")
        return claims

    return dependency


def require_any_permission(
    permissions: Sequence[str], *, auth_dependency: Callable[..., Any]
) -> Any:
    """Create a FastAPI dependency requiring at least one matching permission."""
    from fastapi import Depends, HTTPException

    async def dependency(claims: dict[str, Any] = Depends(auth_dependency)) -> dict[str, Any]:
        granted = set(claims.get("permissions", []))
        if not any(perm in granted for perm in permissions if perm):
            raise HTTPException(status_code=403, detail="Insufficient permission")
        return claims

    return dependency


def require_step_up_auth(
    max_age: float, *, auth_dependency: Callable[..., Any], clock_skew: float = 5.0
) -> Any:
    """Create a FastAPI dependency requiring strong authentication within ``max_age`` seconds."""
    from fastapi import Depends, HTTPException

    async def dependency(claims: dict[str, Any] = Depends(auth_dependency)) -> dict[str, Any]:
        auth_time = claims.get("auth_time")
        now = time.time()
        if (
            max_age <= 0
            or clock_skew < 0
            or isinstance(auth_time, bool)
            or not isinstance(auth_time, int | float)
            or not math.isfinite(auth_time)
            or auth_time <= 0
            or auth_time > now + clock_skew
            or (now - auth_time) >= max_age
        ):
            raise HTTPException(status_code=403, detail="step_up_required")
        return claims

    return dependency


def require_org(org_id: str | None = None, *, auth_dependency: Callable[..., Any]) -> Any:
    """Create a FastAPI dependency requiring an active organization claim."""
    from fastapi import Depends, HTTPException

    async def dependency(claims: dict[str, Any] = Depends(auth_dependency)) -> dict[str, Any]:
        active = claims.get("org_id")
        if not active or (org_id is not None and active != org_id):
            raise HTTPException(status_code=403, detail="Organization context required")
        return claims

    return dependency


class KlockASGIMiddleware:
    """ASGI middleware that authenticates bearer tokens and injects claim state.

    ``require_auth=False`` permits anonymous requests but still validates any
    supplied bearer token. Protected routes can reject absent ``klock_claims``.
    """

    def __init__(
        self,
        app: Any,
        provider: AsyncJWKSProvider | JWKSProvider,
        *,
        issuer: str,
        audience: str = "klock",
        require_auth: bool = False,
    ) -> None:
        self.app, self.provider = app, provider
        self.issuer, self.audience, self.required = issuer, audience, require_auth

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        auth_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"authorization"
        ]
        claims: dict[str, Any] | None = None
        if len(auth_values) > 1:
            await self._reject(send, 401, "invalid_token")
            return
        if len(auth_values) == 1:
            scheme, sep, rest = auth_values[0].partition(" ")
            token = rest.strip()
            if not sep or scheme.lower() != "bearer" or not token:
                await self._reject(send, 401, "invalid_token")
                return
            try:
                if isinstance(self.provider, AsyncJWKSProvider):
                    claims = await self.provider.decode(
                        token, issuer=self.issuer, audience=self.audience
                    )
                else:
                    claims = self.provider.decode(token, issuer=self.issuer, audience=self.audience)
            except (TokenValidationError, httpx.HTTPError):
                await self._reject(send, 401, "invalid_token")
                return
        elif self.required:
            await self._reject(send, 401, "authentication_required")
            return
        scope["klock_claims"] = claims
        scope.setdefault("state", {})["klock_claims"] = claims
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(send: Any, status: int, code: str) -> None:
        import json

        body = json.dumps({"detail": code}).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
        ]
        if status == 401:
            headers.append((b"www-authenticate", b"Bearer"))
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})
