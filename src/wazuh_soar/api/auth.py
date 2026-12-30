"""Local API-key authentication using constant-time comparison.

Fail-closed design:
- If `SOAR_API_KEY` is not configured, protected endpoints return HTTP 503.
- If `X-API-Key` is missing or does not match, return HTTP 401.
- Uses `hmac.compare_digest` to prevent timing side-channel leaks.
"""

from __future__ import annotations

import hmac
from typing import Optional

from fastapi import Header, HTTPException, Request, status


def require_api_key(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> str:
    expected: Optional[str] = request.app.state.config.api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SOAR_API_KEY is not configured; protected endpoints are disabled.",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    return "api_key_client"
