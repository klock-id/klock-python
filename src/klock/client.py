"""Idiomatic synchronous and asynchronous Klock Core clients."""

from __future__ import annotations

import warnings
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
    NotificationSettings,
    PasswordlessChallenge,
    PasswordlessStart,
    RoleInput,
    ScimGroup,
    ScimGroupMappingInput,
    ScimToken,
    ScimTokenInput,
    ScimTokenSecret,
    SecurityPolicy,
    SessionTokens,
    SmsChallenge,
    SsoDiscovery,
    SystemConfig,
    TenantInfo,
    UserPatch,
    WebhookDelivery,
    WebhookDeliveryPage,
)

T = TypeVar("T", bound=BaseModel)
SDK_HEADER = "klock-python/0.2.0"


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
        self._warned_sdk = False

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
        advisory = response.headers.get("X-Klock-SDK-Warning")
        if advisory and not self._warned_sdk:
            self._warned_sdk = True
            warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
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

    def discover_sso(self, email: str) -> SsoDiscovery:
        return cast(
            SsoDiscovery,
            self.request(
                "POST",
                "/auth/discover",
                json={"email": email},
                response_model=SsoDiscovery,
            ),
        )

    def start_sms_passwordless(self, phone: str) -> SmsChallenge:
        return cast(
            SmsChallenge,
            self.request(
                "POST",
                "/auth/passwordless/sms/start",
                json={"phone": phone},
                response_model=SmsChallenge,
            ),
        )

    def verify_sms_passwordless(
        self, challenge_id: str, code: str
    ) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = self._client.post(
            f"{self.base_url}/auth/passwordless/sms/verify",
            json={"challengeId": challenge_id, "code": code},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    def link_account(
        self,
        *,
        link_token: str | None = None,
        provider: str | None = None,
        provider_sub: str | None = None,
        email: str | None = None,
        email_verified: bool | None = None,
        name: str | None = None,
        groups: list[str] | None = None,
    ) -> None:
        body: dict[str, Any] = {
            "linkToken": link_token,
            "provider": provider,
            "providerSub": provider_sub,
            "email": email,
            "emailVerified": email_verified,
            "name": name,
            "groups": groups,
        }
        self.request(
            "POST",
            "/auth/account/link",
            json={key: value for key, value in body.items() if value is not None},
        )

    def unlink_account(self, provider: str) -> None:
        self.request("DELETE", f"/auth/account/link/{provider}")

    def security_policy(self) -> SecurityPolicy:
        return cast(
            SecurityPolicy,
            self.request(
                "GET", "/api/v1/admin/security", response_model=SecurityPolicy
            ),
        )

    def update_security_policy(
        self, policy: BaseModel | Mapping[str, Any]
    ) -> None:
        self.request("PUT", "/api/v1/admin/security", json=policy)

    def list_scim_tokens(self) -> list[ScimToken]:
        payload = self.request("GET", "/api/v1/admin/scim/tokens")
        if not isinstance(payload, list):
            raise ValueError("SCIM tokens response must be an array")
        return [ScimToken.model_validate(item) for item in payload]

    def create_scim_token(self, token: ScimTokenInput) -> ScimTokenSecret:
        return cast(
            ScimTokenSecret,
            self.request(
                "POST",
                "/api/v1/admin/scim/tokens",
                json=token,
                response_model=ScimTokenSecret,
            ),
        )

    def revoke_scim_token(self, token_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/scim/tokens/{token_id}")

    def list_scim_groups(self) -> list[ScimGroup]:
        payload = self.request("GET", "/api/v1/admin/scim/groups")
        if not isinstance(payload, list):
            raise ValueError("SCIM groups response must be an array")
        return [ScimGroup.model_validate(item) for item in payload]

    def update_scim_group_mapping(
        self, group_id: str, mapping: ScimGroupMappingInput
    ) -> None:
        self.request("PUT", f"/api/v1/admin/scim/groups/{group_id}", json=mapping)

    def notifications(self) -> NotificationSettings:
        return cast(
            NotificationSettings,
            self.request(
                "GET",
                "/api/v1/admin/notifications",
                response_model=NotificationSettings,
            ),
        )

    def update_notifications(
        self, settings: BaseModel | Mapping[str, Any]
    ) -> None:
        self.request("PUT", "/api/v1/admin/notifications", json=settings)

    def send_test_email(self, to: str) -> None:
        self.request("POST", "/api/v1/admin/notifications/test-email", json={"to": to})

    def send_test_sms(self, to: str) -> None:
        self.request("POST", "/api/v1/admin/notifications/test-sms", json={"to": to})

    def list_webhook_deliveries(
        self, webhook_id: str, *, cursor: str | None = None, limit: int | None = None
    ) -> WebhookDeliveryPage:
        params = {
            key: value
            for key, value in {"cursor": cursor, "limit": limit}.items()
            if value is not None
        }
        return cast(
            WebhookDeliveryPage,
            self.request(
                "GET",
                f"/api/v1/admin/webhooks/{webhook_id}/deliveries",
                params=params,
                response_model=WebhookDeliveryPage,
            ),
        )

    def replay_webhook_delivery(
        self, webhook_id: str, delivery_id: str
    ) -> WebhookDelivery:
        return cast(
            WebhookDelivery,
            self.request(
                "POST",
                f"/api/v1/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/replay",
                response_model=WebhookDelivery,
            ),
        )

    def _form_request(
        self, path: str, data: Mapping[str, str], *, auth: tuple[str, str] | None = None
    ) -> dict[str, Any]:
        request_headers = dict(self._headers)
        request_headers["X-Klock-SDK"] = SDK_HEADER
        if self.tenant:
            request_headers["X-Klock-Tenant"] = self.tenant
        if self.access_token and auth is None:
            request_headers["Authorization"] = f"Bearer {self.access_token}"
        response = self._client.post(
            f"{self.base_url}/{path.lstrip('/')}",
            data=dict(data),
            headers=request_headers,
            auth=auth if auth is not None else httpx.USE_CLIENT_DEFAULT,
        )
        if response.is_error:
            raise KlockAPIError(response)
        if response.status_code == 204 or not response.content:
            return {}
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Klock OAuth response must be a JSON object")
        return payload

    # --- Organizations ---

    def list_organizations(self) -> Any:
        return self.request("GET", "/api/v1/admin/organizations")

    def create_organization(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/organizations", json=body)

    def list_org_members(self, org_id: str) -> Any:
        return self.request("GET", f"/api/v1/orgs/{org_id}/members")

    def add_org_member(self, org_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", f"/api/v1/orgs/{org_id}/members", json=body)

    def remove_org_member(self, org_id: str, user_id: str) -> None:
        self.request("DELETE", f"/api/v1/orgs/{org_id}/members/{user_id}")

    def list_org_invites(self, org_id: str) -> Any:
        return self.request("GET", f"/api/v1/orgs/{org_id}/invites")

    def create_org_invite(self, org_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", f"/api/v1/orgs/{org_id}/invites", json=body)

    def revoke_org_invite(self, org_id: str, invite_id: str) -> None:
        self.request("DELETE", f"/api/v1/orgs/{org_id}/invites/{invite_id}")

    def list_org_setup_links(self, org_id: str) -> Any:
        return self.request("GET", f"/api/v1/orgs/{org_id}/setup-links")

    def create_org_setup_link(self, org_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", f"/api/v1/orgs/{org_id}/setup-links", json=body)

    def revoke_org_setup_link(self, org_id: str, link_id: str) -> None:
        self.request("DELETE", f"/api/v1/orgs/{org_id}/setup-links/{link_id}")

    def list_org_audit_logs(
        self, org_id: str, *, params: Mapping[str, Any] | None = None
    ) -> Any:
        return self.request("GET", f"/api/v1/orgs/{org_id}/audit-logs", params=params)

    # --- Applications, SAML Apps & Client Scopes ---

    def list_clients(self) -> Any:
        return self.request("GET", "/api/v1/admin/clients")

    def create_client(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/clients", json=body)

    def update_client(self, client_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("PUT", f"/api/v1/admin/clients/{client_id}", json=body)

    def delete_client(self, client_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/clients/{client_id}")

    def rotate_client_secret(self, client_id: str) -> Any:
        return self.request("POST", f"/api/v1/admin/clients/{client_id}/rotate")

    def preview_token(self, client_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", f"/api/v1/admin/clients/{client_id}/preview-token", json=body)

    def list_saml_apps(self) -> Any:
        return self.request("GET", "/api/v1/admin/saml-apps")

    def create_saml_app(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/saml-apps", json=body)

    def update_saml_app(self, app_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("PUT", f"/api/v1/admin/saml-apps/{app_id}", json=body)

    def delete_saml_app(self, app_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/saml-apps/{app_id}")

    def preview_assertion(self, app_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request(
            "POST", f"/api/v1/admin/saml-apps/{app_id}/preview-assertion", json=body
        )

    def list_client_scopes(self) -> Any:
        return self.request("GET", "/api/v1/admin/client-scopes")

    def create_client_scope(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/client-scopes", json=body)

    def delete_client_scope(self, scope_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/client-scopes/{scope_id}")

    # --- API Keys & Webhooks ---

    def list_api_keys(self) -> Any:
        return self.request("GET", "/api/v1/admin/api-keys")

    def create_api_key(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/api-keys", json=body)

    def revoke_api_key(self, key_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/api-keys/{key_id}")

    def list_webhooks(self) -> Any:
        return self.request("GET", "/api/v1/admin/webhooks")

    def create_webhook(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/webhooks", json=body)

    def update_webhook(self, webhook_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("PUT", f"/api/v1/admin/webhooks/{webhook_id}", json=body)

    def delete_webhook(self, webhook_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/webhooks/{webhook_id}")

    def rotate_webhook_secret(self, webhook_id: str) -> Any:
        return self.request("POST", f"/api/v1/admin/webhooks/{webhook_id}/rotate")

    def test_webhook(self, webhook_id: str) -> Any:
        return self.request("POST", f"/api/v1/admin/webhooks/{webhook_id}/test")

    # --- Brokers, SSO & Monitoring ---

    def list_brokers(self) -> Any:
        return self.request("GET", "/api/v1/admin/brokers")

    def save_broker(self, broker_slug: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("PUT", f"/api/v1/admin/brokers/{broker_slug}", json=body)

    def delete_broker(self, broker_slug: str) -> None:
        self.request("DELETE", f"/api/v1/admin/brokers/{broker_slug}")

    def test_broker(self, broker_slug: str) -> Any:
        return self.request("POST", f"/api/v1/admin/brokers/{broker_slug}/test")

    def test_sso_routing(self, email: str) -> Any:
        return self.request("POST", "/api/v1/admin/sso/test-routing", json={"email": email})

    def list_audit_logs(self, *, params: Mapping[str, Any] | None = None) -> Any:
        return self.request("GET", "/api/v1/admin/audit-logs", params=params)

    def get_analytics(self, *, range: str | None = None) -> Any:
        params = {"range": range} if range is not None else None
        return self.request("GET", "/api/v1/admin/analytics", params=params)

    def list_security_alerts(self, *, status: str | None = None) -> Any:
        params = {"status": status} if status is not None else None
        return self.request("GET", "/api/v1/admin/security-alerts", params=params)

    def acknowledge_security_alert(self, alert_id: str) -> Any:
        return self.request("POST", f"/api/v1/admin/security-alerts/{alert_id}/acknowledge")

    def resolve_security_alert(self, alert_id: str) -> Any:
        return self.request("POST", f"/api/v1/admin/security-alerts/{alert_id}/resolve")

    # --- Invites & User Lifecycle ---

    def list_invites(self) -> Any:
        return self.request("GET", "/api/v1/admin/invites")

    def create_invite(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/invites", json=body)

    def revoke_invite(self, invite_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/invites/{invite_id}")

    def import_users(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return self.request("POST", "/api/v1/admin/users/import", json=body)

    def get_user_details(self, user_id: str) -> Any:
        return self.request("GET", f"/api/v1/admin/users/{user_id}/details")

    def reset_user_mfa(self, user_id: str) -> None:
        self.request("POST", f"/api/v1/admin/users/{user_id}/mfa/reset")

    def unlock_user(self, user_id: str) -> None:
        self.request("POST", f"/api/v1/admin/users/{user_id}/unlock")

    def list_user_sessions(self, user_id: str) -> Any:
        return self.request("GET", f"/api/v1/admin/users/{user_id}/sessions")

    def revoke_session(self, session_id: str) -> None:
        self.request("DELETE", f"/api/v1/admin/sessions/{session_id}")

    # --- OAuth 2.1 Server Helpers ---

    def introspect_token(
        self, token: str, *, client_id: str | None = None, client_secret: str | None = None
    ) -> dict[str, Any]:
        auth = (client_id, client_secret) if client_id and client_secret else None
        return self._form_request("/oauth2/introspect", {"token": token}, auth=auth)

    def revoke_token(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
    ) -> None:
        data = {"token": token}
        if token_type_hint:
            data["token_type_hint"] = token_type_hint
        if client_id and not client_secret:
            data["client_id"] = client_id
        auth = (client_id, client_secret) if client_id and client_secret else None
        self._form_request("/oauth2/revoke", data, auth=auth)

    def userinfo(self, access_token: str | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {access_token}"} if access_token else None
        payload = self.request("GET", "/oauth2/userinfo", headers=headers)
        if not isinstance(payload, dict):
            raise ValueError("userinfo response must be a JSON object")
        return payload

    def client_credentials_token(
        self, client_id: str, client_secret: str, *, scope: str | None = None
    ) -> dict[str, Any]:
        data = {"grant_type": "client_credentials"}
        if scope:
            data["scope"] = scope
        return self._form_request("/oauth2/token", data, auth=(client_id, client_secret))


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
        self._warned_sdk = False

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
        advisory = response.headers.get("X-Klock-SDK-Warning")
        if advisory and not self._warned_sdk:
            self._warned_sdk = True
            warnings.warn(f"klock-python: {advisory}", UserWarning, stacklevel=2)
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

    async def discover_sso(self, email: str) -> SsoDiscovery:
        return cast(
            SsoDiscovery,
            await self.request(
                "POST",
                "/auth/discover",
                json={"email": email},
                response_model=SsoDiscovery,
            ),
        )

    async def start_sms_passwordless(self, phone: str) -> SmsChallenge:
        return cast(
            SmsChallenge,
            await self.request(
                "POST",
                "/auth/passwordless/sms/start",
                json={"phone": phone},
                response_model=SmsChallenge,
            ),
        )

    async def verify_sms_passwordless(
        self, challenge_id: str, code: str
    ) -> SessionTokens | MFARequired:
        headers = {**self._headers, "Idempotency-Key": str(uuid4())}
        response = await self._client.post(
            f"{self.base_url}/auth/passwordless/sms/verify",
            json={"challengeId": challenge_id, "code": code},
            headers=headers,
        )
        if response.is_error:
            raise KlockAPIError(response)
        return (MFARequired if response.status_code == 202 else SessionTokens).model_validate(
            response.json()
        )

    async def link_account(
        self,
        *,
        link_token: str | None = None,
        provider: str | None = None,
        provider_sub: str | None = None,
        email: str | None = None,
        email_verified: bool | None = None,
        name: str | None = None,
        groups: list[str] | None = None,
    ) -> None:
        body: dict[str, Any] = {
            "linkToken": link_token,
            "provider": provider,
            "providerSub": provider_sub,
            "email": email,
            "emailVerified": email_verified,
            "name": name,
            "groups": groups,
        }
        await self.request(
            "POST",
            "/auth/account/link",
            json={key: value for key, value in body.items() if value is not None},
        )

    async def unlink_account(self, provider: str) -> None:
        await self.request("DELETE", f"/auth/account/link/{provider}")

    async def security_policy(self) -> SecurityPolicy:
        return cast(
            SecurityPolicy,
            await self.request(
                "GET", "/api/v1/admin/security", response_model=SecurityPolicy
            ),
        )

    async def update_security_policy(
        self, policy: BaseModel | Mapping[str, Any]
    ) -> None:
        await self.request("PUT", "/api/v1/admin/security", json=policy)

    async def list_scim_tokens(self) -> list[ScimToken]:
        payload = await self.request("GET", "/api/v1/admin/scim/tokens")
        if not isinstance(payload, list):
            raise ValueError("SCIM tokens response must be an array")
        return [ScimToken.model_validate(item) for item in payload]

    async def create_scim_token(self, token: ScimTokenInput) -> ScimTokenSecret:
        return cast(
            ScimTokenSecret,
            await self.request(
                "POST",
                "/api/v1/admin/scim/tokens",
                json=token,
                response_model=ScimTokenSecret,
            ),
        )

    async def revoke_scim_token(self, token_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/scim/tokens/{token_id}")

    async def list_scim_groups(self) -> list[ScimGroup]:
        payload = await self.request("GET", "/api/v1/admin/scim/groups")
        if not isinstance(payload, list):
            raise ValueError("SCIM groups response must be an array")
        return [ScimGroup.model_validate(item) for item in payload]

    async def update_scim_group_mapping(
        self, group_id: str, mapping: ScimGroupMappingInput
    ) -> None:
        await self.request("PUT", f"/api/v1/admin/scim/groups/{group_id}", json=mapping)

    async def notifications(self) -> NotificationSettings:
        return cast(
            NotificationSettings,
            await self.request(
                "GET",
                "/api/v1/admin/notifications",
                response_model=NotificationSettings,
            ),
        )

    async def update_notifications(
        self, settings: BaseModel | Mapping[str, Any]
    ) -> None:
        await self.request("PUT", "/api/v1/admin/notifications", json=settings)

    async def send_test_email(self, to: str) -> None:
        await self.request("POST", "/api/v1/admin/notifications/test-email", json={"to": to})

    async def send_test_sms(self, to: str) -> None:
        await self.request("POST", "/api/v1/admin/notifications/test-sms", json={"to": to})

    async def list_webhook_deliveries(
        self, webhook_id: str, *, cursor: str | None = None, limit: int | None = None
    ) -> WebhookDeliveryPage:
        params = {
            key: value
            for key, value in {"cursor": cursor, "limit": limit}.items()
            if value is not None
        }
        return cast(
            WebhookDeliveryPage,
            await self.request(
                "GET",
                f"/api/v1/admin/webhooks/{webhook_id}/deliveries",
                params=params,
                response_model=WebhookDeliveryPage,
            ),
        )

    async def replay_webhook_delivery(
        self, webhook_id: str, delivery_id: str
    ) -> WebhookDelivery:
        return cast(
            WebhookDelivery,
            await self.request(
                "POST",
                f"/api/v1/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/replay",
                response_model=WebhookDelivery,
            ),
        )

    async def _form_request(
        self, path: str, data: Mapping[str, str], *, auth: tuple[str, str] | None = None
    ) -> dict[str, Any]:
        request_headers = dict(self._headers)
        request_headers["X-Klock-SDK"] = SDK_HEADER
        if self.tenant:
            request_headers["X-Klock-Tenant"] = self.tenant
        if self.access_token and auth is None:
            request_headers["Authorization"] = f"Bearer {self.access_token}"
        response = await self._client.post(
            f"{self.base_url}/{path.lstrip('/')}",
            data=dict(data),
            headers=request_headers,
            auth=auth if auth is not None else httpx.USE_CLIENT_DEFAULT,
        )
        if response.is_error:
            raise KlockAPIError(response)
        if response.status_code == 204 or not response.content:
            return {}
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Klock OAuth response must be a JSON object")
        return payload

    # --- Organizations ---

    async def list_organizations(self) -> Any:
        return await self.request("GET", "/api/v1/admin/organizations")

    async def create_organization(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/organizations", json=body)

    async def list_org_members(self, org_id: str) -> Any:
        return await self.request("GET", f"/api/v1/orgs/{org_id}/members")

    async def add_org_member(self, org_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", f"/api/v1/orgs/{org_id}/members", json=body)

    async def remove_org_member(self, org_id: str, user_id: str) -> None:
        await self.request("DELETE", f"/api/v1/orgs/{org_id}/members/{user_id}")

    async def list_org_invites(self, org_id: str) -> Any:
        return await self.request("GET", f"/api/v1/orgs/{org_id}/invites")

    async def create_org_invite(self, org_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", f"/api/v1/orgs/{org_id}/invites", json=body)

    async def revoke_org_invite(self, org_id: str, invite_id: str) -> None:
        await self.request("DELETE", f"/api/v1/orgs/{org_id}/invites/{invite_id}")

    async def list_org_setup_links(self, org_id: str) -> Any:
        return await self.request("GET", f"/api/v1/orgs/{org_id}/setup-links")

    async def create_org_setup_link(
        self, org_id: str, body: BaseModel | Mapping[str, Any]
    ) -> Any:
        return await self.request("POST", f"/api/v1/orgs/{org_id}/setup-links", json=body)

    async def revoke_org_setup_link(self, org_id: str, link_id: str) -> None:
        await self.request("DELETE", f"/api/v1/orgs/{org_id}/setup-links/{link_id}")

    async def list_org_audit_logs(
        self, org_id: str, *, params: Mapping[str, Any] | None = None
    ) -> Any:
        return await self.request("GET", f"/api/v1/orgs/{org_id}/audit-logs", params=params)

    # --- Applications, SAML Apps & Client Scopes ---

    async def list_clients(self) -> Any:
        return await self.request("GET", "/api/v1/admin/clients")

    async def create_client(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/clients", json=body)

    async def update_client(self, client_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("PUT", f"/api/v1/admin/clients/{client_id}", json=body)

    async def delete_client(self, client_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/clients/{client_id}")

    async def rotate_client_secret(self, client_id: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/clients/{client_id}/rotate")

    async def preview_token(self, client_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request(
            "POST", f"/api/v1/admin/clients/{client_id}/preview-token", json=body
        )

    async def list_saml_apps(self) -> Any:
        return await self.request("GET", "/api/v1/admin/saml-apps")

    async def create_saml_app(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/saml-apps", json=body)

    async def update_saml_app(self, app_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("PUT", f"/api/v1/admin/saml-apps/{app_id}", json=body)

    async def delete_saml_app(self, app_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/saml-apps/{app_id}")

    async def preview_assertion(self, app_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request(
            "POST", f"/api/v1/admin/saml-apps/{app_id}/preview-assertion", json=body
        )

    async def list_client_scopes(self) -> Any:
        return await self.request("GET", "/api/v1/admin/client-scopes")

    async def create_client_scope(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/client-scopes", json=body)

    async def delete_client_scope(self, scope_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/client-scopes/{scope_id}")

    # --- API Keys & Webhooks ---

    async def list_api_keys(self) -> Any:
        return await self.request("GET", "/api/v1/admin/api-keys")

    async def create_api_key(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/api-keys", json=body)

    async def revoke_api_key(self, key_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/api-keys/{key_id}")

    async def list_webhooks(self) -> Any:
        return await self.request("GET", "/api/v1/admin/webhooks")

    async def create_webhook(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/webhooks", json=body)

    async def update_webhook(self, webhook_id: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("PUT", f"/api/v1/admin/webhooks/{webhook_id}", json=body)

    async def delete_webhook(self, webhook_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/webhooks/{webhook_id}")

    async def rotate_webhook_secret(self, webhook_id: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/webhooks/{webhook_id}/rotate")

    async def test_webhook(self, webhook_id: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/webhooks/{webhook_id}/test")

    # --- Brokers, SSO & Monitoring ---

    async def list_brokers(self) -> Any:
        return await self.request("GET", "/api/v1/admin/brokers")

    async def save_broker(self, broker_slug: str, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("PUT", f"/api/v1/admin/brokers/{broker_slug}", json=body)

    async def delete_broker(self, broker_slug: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/brokers/{broker_slug}")

    async def test_broker(self, broker_slug: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/brokers/{broker_slug}/test")

    async def test_sso_routing(self, email: str) -> Any:
        return await self.request("POST", "/api/v1/admin/sso/test-routing", json={"email": email})

    async def list_audit_logs(self, *, params: Mapping[str, Any] | None = None) -> Any:
        return await self.request("GET", "/api/v1/admin/audit-logs", params=params)

    async def get_analytics(self, *, range: str | None = None) -> Any:
        params = {"range": range} if range is not None else None
        return await self.request("GET", "/api/v1/admin/analytics", params=params)

    async def list_security_alerts(self, *, status: str | None = None) -> Any:
        params = {"status": status} if status is not None else None
        return await self.request("GET", "/api/v1/admin/security-alerts", params=params)

    async def acknowledge_security_alert(self, alert_id: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/security-alerts/{alert_id}/acknowledge")

    async def resolve_security_alert(self, alert_id: str) -> Any:
        return await self.request("POST", f"/api/v1/admin/security-alerts/{alert_id}/resolve")

    # --- Invites & User Lifecycle ---

    async def list_invites(self) -> Any:
        return await self.request("GET", "/api/v1/admin/invites")

    async def create_invite(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/invites", json=body)

    async def revoke_invite(self, invite_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/invites/{invite_id}")

    async def import_users(self, body: BaseModel | Mapping[str, Any]) -> Any:
        return await self.request("POST", "/api/v1/admin/users/import", json=body)

    async def get_user_details(self, user_id: str) -> Any:
        return await self.request("GET", f"/api/v1/admin/users/{user_id}/details")

    async def reset_user_mfa(self, user_id: str) -> None:
        await self.request("POST", f"/api/v1/admin/users/{user_id}/mfa/reset")

    async def unlock_user(self, user_id: str) -> None:
        await self.request("POST", f"/api/v1/admin/users/{user_id}/unlock")

    async def list_user_sessions(self, user_id: str) -> Any:
        return await self.request("GET", f"/api/v1/admin/users/{user_id}/sessions")

    async def revoke_session(self, session_id: str) -> None:
        await self.request("DELETE", f"/api/v1/admin/sessions/{session_id}")

    # --- OAuth 2.1 Server Helpers ---

    async def introspect_token(
        self, token: str, *, client_id: str | None = None, client_secret: str | None = None
    ) -> dict[str, Any]:
        auth = (client_id, client_secret) if client_id and client_secret else None
        return await self._form_request("/oauth2/introspect", {"token": token}, auth=auth)

    async def revoke_token(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
    ) -> None:
        data = {"token": token}
        if token_type_hint:
            data["token_type_hint"] = token_type_hint
        if client_id and not client_secret:
            data["client_id"] = client_id
        auth = (client_id, client_secret) if client_id and client_secret else None
        await self._form_request("/oauth2/revoke", data, auth=auth)

    async def userinfo(self, access_token: str | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {access_token}"} if access_token else None
        payload = await self.request("GET", "/oauth2/userinfo", headers=headers)
        if not isinstance(payload, dict):
            raise ValueError("userinfo response must be a JSON object")
        return payload

    async def client_credentials_token(
        self, client_id: str, client_secret: str, *, scope: str | None = None
    ) -> dict[str, Any]:
        data = {"grant_type": "client_credentials"}
        if scope:
            data["scope"] = scope
        return await self._form_request("/oauth2/token", data, auth=(client_id, client_secret))
