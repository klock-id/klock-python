"""Pydantic models for the stable Klock Core HTTP contract."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class KlockModel(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class PasswordInput(KlockModel):
    email: str
    password: str


class PasswordlessStart(KlockModel):
    email: str
    method: Literal["otp", "magic_link"]


class PasswordlessChallenge(KlockModel):
    challenge_id: str = Field(alias="challengeId")


class MFAChallengeInput(KlockModel):
    mfa_ticket: str = Field(alias="mfaTicket")
    code: str


class SessionTokens(KlockModel):
    access_token: str = Field(alias="accessToken")
    refresh_token: str | None = Field(default=None, alias="refreshToken")
    csrf_token: str | None = Field(default=None, alias="csrfToken")


class MFARequired(KlockModel):
    mfa_ticket: str = Field(alias="mfaTicket")


class CurrentSession(KlockModel):
    id: str
    email: str
    tenant: str
    roles: list[str]
    permissions: list[str]
    auth_time: int = Field(alias="authTime")
    amr: list[str]
    org_id: str | None = Field(default=None, alias="orgId")


class TenantInfo(KlockModel):
    id: str | None = None
    slug: str
    name: str
    issuer_url: str = Field(alias="issuerUrl")
    status: Literal["active", "suspended"] | None = None


class SystemConfig(KlockModel):
    deployment_mode: Literal["standalone", "cloud"] = Field(alias="deploymentMode")
    default_tenant: str = Field(alias="defaultTenant")
    features: dict[str, bool]
    cloud_control_plane_url: str | None = Field(alias="cloudControlPlaneUrl")
    bot_provider: str | None = Field(default=None, alias="botProvider")
    site_key: str | None = Field(default=None, alias="siteKey")


class JWK(KlockModel):
    kty: str
    kid: str
    use: str
    alg: str
    key_ops: list[str] | None = Field(default=None, alias="key_ops")
    crv: str | None = None
    x: str | None = None
    n: str | None = None
    e: str | None = None


class JWKS(KlockModel):
    keys: list[JWK]


class RoleInput(KlockModel):
    name: str
    description: str
    permissions: list[str]


class AdminRole(RoleInput):
    id: str


class UserPatch(KlockModel):
    public_metadata: dict[str, Any] | None = Field(default=None, alias="publicMetadata")
    private_metadata: dict[str, Any] | None = Field(default=None, alias="privateMetadata")
    role_ids: list[str] | None = Field(default=None, alias="roleIds")
    banned: bool | None = None
    reason: str | None = None


class AdminUser(KlockModel):
    id: str
    email: str
    email_verified: bool = Field(alias="emailVerified")
    status: str
    created_at: datetime = Field(alias="createdAt")
    public_metadata: dict[str, Any] = Field(alias="publicMetadata")
    private_metadata: dict[str, Any] = Field(alias="privateMetadata")
    role_ids: list[str] = Field(alias="roleIds")


class ErrorResponse(KlockModel):
    code: str
    message: str
    trace_id: str


class AuditPage(KlockModel):
    items: list[dict[str, Any]]
    next_cursor: str | None = Field(default=None, alias="nextCursor")
    trace_url: str | None = Field(default=None, alias="traceUrl")
