"""Webhook signature verification and pre-token hook helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from datetime import datetime

from pydantic import ValidationError

from .models import KlockModel

DEFAULT_WEBHOOK_TOLERANCE = 300.0


class KlockWebhookError(ValueError):
    """Raised when webhook verification or payload decoding fails."""


class WebhookSignatureError(KlockWebhookError):
    """Raised when an X-Klock-Signature header is missing, malformed, stale, or invalid."""


class PreTokenPayload(KlockModel):
    tenant: str
    user_id: str
    session_id: str
    issued_at: datetime


def verify_webhook_signature(
    payload: bytes | str,
    signature_header: str,
    secret: str | bytes,
    *,
    tolerance: float = DEFAULT_WEBHOOK_TOLERANCE,
    now: float | None = None,
) -> int:
    """Verify an X-Klock-Signature header (`t=<unix>,v1=<hex>`) and return its timestamp."""
    if not secret:
        raise WebhookSignatureError("missing webhook secret")
    if isinstance(tolerance, bool) or not math.isfinite(tolerance) or tolerance <= 0:
        raise WebhookSignatureError("webhook tolerance must be positive")
    if not signature_header:
        raise WebhookSignatureError("missing X-Klock-Signature header")
    ts_str = ""
    sig_hex = ""
    for part in signature_header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            ts_str = value
        elif key == "v1":
            sig_hex = value
    if not ts_str or not sig_hex:
        raise WebhookSignatureError("malformed X-Klock-Signature header")
    try:
        timestamp = int(ts_str)
    except ValueError as exc:
        raise WebhookSignatureError("invalid X-Klock-Signature timestamp") from exc

    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance:
        raise WebhookSignatureError("expired X-Klock-Signature timestamp")

    raw_payload = payload.encode("utf-8") if isinstance(payload, str) else payload
    raw_secret = secret.encode("utf-8") if isinstance(secret, str) else secret
    expected = hmac.new(
        raw_secret,
        f"{ts_str}.".encode("ascii") + raw_payload,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig_hex.lower(), expected):
        raise WebhookSignatureError("invalid X-Klock-Signature digest")
    return timestamp


def parse_pre_token_webhook(
    payload: bytes | str,
    signature_header: str,
    secret: str | bytes,
    *,
    tolerance: float = DEFAULT_WEBHOOK_TOLERANCE,
    now: float | None = None,
) -> PreTokenPayload:
    """Verify X-Klock-Signature and decode a PreTokenPayload."""
    verify_webhook_signature(
        payload, signature_header, secret, tolerance=tolerance, now=now
    )
    try:
        raw = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        parsed = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise KlockWebhookError("invalid webhook JSON payload") from None
    try:
        return PreTokenPayload.model_validate(parsed)
    except ValidationError:
        raise KlockWebhookError("invalid pre-token webhook payload") from None
