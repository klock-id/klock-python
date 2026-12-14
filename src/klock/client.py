"""Idiomatic synchronous and asynchronous Klock Core clients."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast
from uuid import uuid4

import httpx
from pydantic import BaseModel

from .models import (
    JWKS,
    AdminRole,
    AdminUser,
    CurrentSession,
    MFARequired,
    PasswordlessChallenge,
    PasswordlessStart,
    RoleInput,
    SessionTokens,
    SystemConfig,
    TenantInfo,
    UserPatch,
)

T = TypeVar("T", bound=BaseModel)
SDK_HEADER = "klock-python/0.1.0"


class KlockAPIError(httpx.HTTPStatusError):
    """An HTTP error returned by Klock Core, with structured error details."""

    def __init__(self, response: httpx.Response) -> None:
        self.code: str | None = None
        self.trace_id: str | None = None
        try:
            payload = response.json()
            self.code = payload.get("code")
            self.trace_id = payload.get("trace_id")
            message = payload.get("message", response.text)
        except (ValueError, AttributeError):
            message = response.text
        super().__init__(
            f"Klock API returned {response.status_code}: {message}",
            request=response.request,
            response=response,
        )


def _json(value: BaseModel | Mapping[str, Any] | None) -> Any:
    if value is None:
        return None
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True, exclude_none=True)
    return dict(value)


def _headers(
    tenant: str | None, token: str | None, headers: Mapping[str, str] | None
) -> dict[str, str]:
    result = dict(headers or {})

    def set_header(name: str, value: str) -> None:
        for existing in tuple(result):
            if existing.casefold() == name.casefold():
                del result[existing]
        result[name] = value

    set_header("X-Klock-SDK", SDK_HEADER)
    set_header("Accept", "application/json")
    if tenant:
        set_header("X-Klock-Tenant", tenant)
    if token:
        set_header("Authorization", f"Bearer {token}")
    return result


class KlockClient:
    """Synchronous API client. Use as a context manager to close its connection pool."""

    def __init__(
        self,
        base_url: str,
        *,
        tenant: str | None = None,
        access_token: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant, self.access_token = tenant, access_token
        self._client = client or httpx.Client(timeout=timeout)
        self._owns_client = client is None
        self._headers = _headers(tenant, access_token, headers)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> KlockClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        json: BaseModel | Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
        response_model: type[T] | None = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> T | dict[str, Any] | list[Any] | None:
        request_headers = dict(self._headers)
        request_headers.update(headers or {})
        request_headers["X-Klock-SDK"] = SDK_HEADER
        if self.tenant:
            request_headers["X-Klock-Tenant"] = self.tenant
        if self.access_token:
            request_headers["Authorization"] = f"Bearer {self.access_token}"
        if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            request_headers["Idempotency-Key"] = idempotency_key or str(uuid4())
        response = self._client.request(
            method,
            f"{self.base_url}/{path.lstrip('/')}",
            json=_json(json),
            params=params,
            headers=request_headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        if response.status_code == 204 or not response.content:
            return None
        payload: object = response.json()
        if response_model is not None:
            return response_model.model_validate(payload)
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, list):
            return payload
        raise ValueError("Klock API response must be a JSON object or array")

    def signin(self, email: str, password: str) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = self._client.post(
            f"{self.base_url}/auth/signin",
            json={"email": email, "password": password},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    def start_passwordless(self, request: PasswordlessStart) -> PasswordlessChallenge:
        return cast(
            PasswordlessChallenge,
            self.request(
                "POST",
                "/auth/passwordless/start",
                json=request,
                response_model=PasswordlessChallenge,
            ),
        )

    def verify_passwordless(self, challenge_id: str, code: str) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = self._client.post(
            f"{self.base_url}/auth/passwordless/verify",
            json={"challengeId": challenge_id, "code": code},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    def get_session(self) -> CurrentSession:
        return cast(
            CurrentSession, self.request("GET", "/auth/session/me", response_model=CurrentSession)
        )

    def refresh_session(self, refresh_token: str | None = None) -> SessionTokens:
        return cast(
            SessionTokens,
            self.request(
                "POST",
                "/auth/session/refresh",
                json={"refreshToken": refresh_token} if refresh_token else {},
                response_model=SessionTokens,
            ),
        )

    def switch_organization(self, org_id: str) -> SessionTokens:
        return cast(
            SessionTokens,
            self.request(
                "POST",
                "/auth/session/switch-org",
                json={"orgId": org_id},
                response_model=SessionTokens,
            ),
        )

    def discovery(self) -> dict[str, Any]:
        payload = self.request("GET", "/.well-known/openid-configuration")
        if not isinstance(payload, dict):
            raise ValueError("OpenID discovery response must be an object")
        return payload

    def system_config(self) -> SystemConfig:
        return cast(
            SystemConfig, self.request("GET", "/api/v1/system/config", response_model=SystemConfig)
        )

    def jwks(self) -> JWKS:
        return cast(JWKS, self.request("GET", "/.well-known/jwks.json", response_model=JWKS))

    def list_tenants(self) -> list[TenantInfo]:
        payload = self.request("GET", "/internal/v1/tenants")
        if not isinstance(payload, list):
            raise ValueError("tenant catalog response must be an array")
        return [TenantInfo.model_validate(item) for item in payload]

    def create_tenant(self, tenant: TenantInfo) -> TenantInfo:
        return cast(
            TenantInfo,
            self.request("POST", "/internal/v1/tenants", json=tenant, response_model=TenantInfo),
        )

    def admin_users(self) -> list[AdminUser]:
        payload = self.request("GET", "/api/v1/admin/users")
        if not isinstance(payload, list):
            raise ValueError("admin users response must be an array")
        return [AdminUser.model_validate(item) for item in payload]

    def update_user(self, user_id: str, patch: UserPatch) -> None:
        self.request("PATCH", f"/api/v1/admin/users/{user_id}", json=patch)

    def admin_roles(self) -> list[AdminRole]:
        payload = self.request("GET", "/api/v1/admin/roles")
        if not isinstance(payload, list):
            raise ValueError("admin roles response must be an array")
        return [AdminRole.model_validate(item) for item in payload]

    def create_role(self, role: RoleInput) -> None:
        self.request("POST", "/api/v1/admin/roles", json=role)


class AsyncKlockClient:
    """Asynchronous API client. Use ``async with`` to close its connection pool."""

    def __init__(
        self,
        base_url: str,
        *,
        tenant: str | None = None,
        access_token: str | None = None,
        timeout: float = 10.0,
        client: httpx.AsyncClient | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant, self.access_token = tenant, access_token
        self._client = client or httpx.AsyncClient(timeout=timeout)
        self._owns_client = client is None
        self._headers = _headers(tenant, access_token, headers)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncKlockClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def request(
        self,
        method: str,
        path: str,
        *,
        json: BaseModel | Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
        response_model: type[T] | None = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> T | dict[str, Any] | list[Any] | None:
        request_headers = dict(self._headers)
        request_headers.update(headers or {})
        request_headers["X-Klock-SDK"] = SDK_HEADER
        if self.tenant:
            request_headers["X-Klock-Tenant"] = self.tenant
        if self.access_token:
            request_headers["Authorization"] = f"Bearer {self.access_token}"
        if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            request_headers["Idempotency-Key"] = idempotency_key or str(uuid4())
        response = await self._client.request(
            method,
            f"{self.base_url}/{path.lstrip('/')}",
            json=_json(json),
            params=params,
            headers=request_headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        if response.status_code == 204 or not response.content:
            return None
        payload: object = response.json()
        if response_model is not None:
            return response_model.model_validate(payload)
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, list):
            return payload
        raise ValueError("Klock API response must be a JSON object or array")

    async def signin(self, email: str, password: str) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = await self._client.post(
            f"{self.base_url}/auth/signin",
            json={"email": email, "password": password},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    async def start_passwordless(self, request: PasswordlessStart) -> PasswordlessChallenge:
        return cast(
            PasswordlessChallenge,
            await self.request(
                "POST",
                "/auth/passwordless/start",
                json=request,
                response_model=PasswordlessChallenge,
            ),
        )

    async def verify_passwordless(
        self, challenge_id: str, code: str
    ) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = await self._client.post(
            f"{self.base_url}/auth/passwordless/verify",
            json={"challengeId": challenge_id, "code": code},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    async def get_session(self) -> CurrentSession:
        return cast(
            CurrentSession,
            await self.request("GET", "/auth/session/me", response_model=CurrentSession),
        )

    async def refresh_session(self, refresh_token: str | None = None) -> SessionTokens:
        return cast(
            SessionTokens,
            await self.request(
                "POST",
                "/auth/session/refresh",
                json={"refreshToken": refresh_token} if refresh_token else {},
                response_model=SessionTokens,
            ),
        )

    async def switch_organization(self, org_id: str) -> SessionTokens:
        return cast(
            SessionTokens,
            await self.request(
                "POST",
                "/auth/session/switch-org",
                json={"orgId": org_id},
                response_model=SessionTokens,
            ),
        )

    async def discovery(self) -> dict[str, Any]:
        payload = await self.request("GET", "/.well-known/openid-configuration")
        if not isinstance(payload, dict):
            raise ValueError("OpenID discovery response must be an object")
        return payload

    async def system_config(self) -> SystemConfig:
        return cast(
            SystemConfig,
            await self.request("GET", "/api/v1/system/config", response_model=SystemConfig),
        )

    async def jwks(self) -> JWKS:
        return cast(JWKS, await self.request("GET", "/.well-known/jwks.json", response_model=JWKS))

    async def list_tenants(self) -> list[TenantInfo]:
        payload = await self.request("GET", "/internal/v1/tenants")
        if not isinstance(payload, list):
            raise ValueError("tenant catalog response must be an array")
        return [TenantInfo.model_validate(item) for item in payload]

    async def create_tenant(self, tenant: TenantInfo) -> TenantInfo:
        return cast(
            TenantInfo,
            await self.request(
                "POST", "/internal/v1/tenants", json=tenant, response_model=TenantInfo
            ),
        )

    async def admin_users(self) -> list[AdminUser]:
        payload = await self.request("GET", "/api/v1/admin/users")
        if not isinstance(payload, list):
            raise ValueError("admin users response must be an array")
        return [AdminUser.model_validate(item) for item in payload]

    async def update_user(self, user_id: str, patch: UserPatch) -> None:
        await self.request("PATCH", f"/api/v1/admin/users/{user_id}", json=patch)

    async def admin_roles(self) -> list[AdminRole]:
        payload = await self.request("GET", "/api/v1/admin/roles")
        if not isinstance(payload, list):
            raise ValueError("admin roles response must be an array")
        return [AdminRole.model_validate(item) for item in payload]

    async def create_role(self, role: RoleInput) -> None:
        await self.request("POST", "/api/v1/admin/roles", json=role)
