"""Klock Python SDK."""

from __future__ import annotations

from .client import AsyncKlockClient, KlockAPIError, KlockClient
from .integrations import KlockASGIMiddleware, require_auth, require_permission, require_role
from .jwks import AsyncJWKSProvider, JWKSProvider, TokenValidationError
from .models import (
    JWK,
    JWKS,
    AdminRole,
    AdminUser,
    CurrentSession,
    ErrorResponse,
    MFAChallengeInput,
    MFARequired,
    PasswordInput,
    PasswordlessChallenge,
    PasswordlessStart,
    RoleInput,
    SessionTokens,
    SystemConfig,
    TenantInfo,
    UserPatch,
)

__version__ = "0.1.0"

__all__ = [
    "AdminRole",
    "AdminUser",
    "AsyncJWKSProvider",
    "AsyncKlockClient",
    "CurrentSession",
    "ErrorResponse",
    "JWKS",
    "JWK",
    "JWKSProvider",
    "KlockAPIError",
    "KlockASGIMiddleware",
    "KlockClient",
    "MFAChallengeInput",
    "MFARequired",
    "PasswordInput",
    "PasswordlessChallenge",
    "PasswordlessStart",
    "RoleInput",
    "SessionTokens",
    "SystemConfig",
    "TenantInfo",
    "TokenValidationError",
    "UserPatch",
    "require_auth",
    "require_permission",
    "require_role",
]
