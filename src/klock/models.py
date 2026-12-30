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
    use: str | None = None
    alg: str | None = None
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

class SsoDiscovery(KlockModel):
    matched: bool
    provider: str | None = None
    slug: str | None = None
    name: str | None = None
    protocol: str | None = None
    start_url: str | None = Field(default=None, alias="startUrl")


class SmsChallenge(KlockModel):
    challenge_id: str = Field(alias="challengeId")


class ScimTokenInput(KlockModel):
    name: str
    organization_id: str | None = Field(default=None, alias="organizationId")
    role_id: str | None = Field(default=None, alias="roleId")
    expires_at: str | None = Field(default=None, alias="expiresAt")


class ScimToken(KlockModel):
    id: str
    name: str
    prefix: str
    organization_id: str | None = Field(default=None, alias="organizationId")
    role_id: str | None = Field(default=None, alias="roleId")
    created_at: str = Field(alias="createdAt")
    last_used_at: str | None = Field(default=None, alias="lastUsedAt")
    expires_at: str | None = Field(default=None, alias="expiresAt")
    revoked_at: str | None = Field(default=None, alias="revokedAt")


class ScimTokenSecret(KlockModel):
    secret: str
    token: ScimToken


class ScimGroup(KlockModel):
    id: str
    external_id: str | None = Field(default=None, alias="externalId")
    display_name: str = Field(alias="displayName")
    organization_id: str | None = Field(default=None, alias="organizationId")
    role_id: str | None = Field(default=None, alias="roleId")
    member_count: int = Field(alias="memberCount")
    created_at: str = Field(alias="createdAt")
    updated_at: str | None = Field(default=None, alias="updatedAt")


class ScimGroupMappingInput(KlockModel):
    organization_id: str | None = Field(default=None, alias="organizationId")
    role_id: str | None = Field(default=None, alias="roleId")


class NotificationSettings(KlockModel):
    from_address: str = Field(alias="fromAddress")
    from_name: str = Field(alias="fromName")
    smtp_host: str = Field(alias="smtpHost")
    smtp_port: int = Field(alias="smtpPort")
    smtp_username: str = Field(alias="smtpUsername")
    smtp_password_configured: bool = Field(alias="smtpPasswordConfigured")
    smtp_tls_mode: str = Field(alias="smtpTlsMode")
    templates: dict[str, dict[str, str]]
    sms_provider: str = Field(alias="smsProvider")
    sms_from_number: str = Field(alias="smsFromNumber")
    sms_twilio_account_sid: str = Field(alias="smsTwilioAccountSid")
    sms_twilio_auth_token_configured: bool = Field(alias="smsTwilioAuthTokenConfigured")
    sms_webhook_url: str = Field(alias="smsWebhookUrl")
    sms_webhook_secret_configured: bool = Field(alias="smsWebhookSecretConfigured")


class WebhookDelivery(KlockModel):
    id: str
    webhook_id: str = Field(alias="webhookId")
    event_type: str = Field(alias="eventType")
    status: Literal["pending", "delivered", "failed"]
    http_status: int | None = Field(default=None, alias="httpStatus")
    latency_ms: int | None = Field(default=None, alias="latencyMs")
    error_summary: str | None = Field(default=None, alias="errorSummary")
    attempt_count: int = Field(alias="attemptCount")
    created_at: str = Field(alias="createdAt")
    updated_at: str = Field(alias="updatedAt")


class WebhookDeliveryPage(KlockModel):
    items: list[WebhookDelivery]
    next_cursor: str | None = Field(default=None, alias="nextCursor")


class SecurityPolicy(KlockModel):
    block_breached_passwords: bool = Field(alias="blockBreachedPasswords")
    max_concurrent_sessions: int = Field(alias="maxConcurrentSessions")
    self_signup: bool = Field(alias="selfSignup")
    allowed_origins: list[str] = Field(alias="allowedOrigins")
    bot_provider: str = Field(alias="botProvider")
    site_key: str = Field(alias="siteKey")
    mfa_policy: Literal["optional", "required_all", "required_non_sso"] = Field(
        alias="mfaPolicy"
    )
    auto_link_verified_emails: bool | None = Field(default=None, alias="autoLinkVerifiedEmails")
    sms_otp_enabled: bool | None = Field(default=None, alias="smsOtpEnabled")
    failed_login_limit: int | None = Field(default=None, alias="failedLoginLimit")
    failed_login_window_seconds: int | None = Field(
        default=None, alias="failedLoginWindowSeconds"
    )
    lockout_seconds: int | None = Field(default=None, alias="lockoutSeconds")
    credential_ip_rate_limit: int | None = Field(default=None, alias="credentialIpRateLimit")
    credential_ip_rate_window_seconds: int | None = Field(
        default=None, alias="credentialIpRateWindowSeconds"
    )
    pre_token_webhook_url: str | None = Field(default=None, alias="preTokenWebhookUrl")
    pre_token_webhook_secret: str | None = Field(default=None, alias="preTokenWebhookSecret")
    pre_token_webhook_fail_open: bool | None = Field(
        default=None, alias="preTokenWebhookFailOpen"
    )
