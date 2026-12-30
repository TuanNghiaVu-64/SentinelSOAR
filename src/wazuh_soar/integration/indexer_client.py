"""Authenticated HTTPS client for Wazuh Indexer with strict TLS verification.

Security guarantees:
- Always uses `ssl.CERT_REQUIRED` and `check_hostname = True`.
- Trusts only the explicitly configured CA certificate (`WAZUH_INDEXER_CA_CERT`).
- Supports optional `tls_server_name` (equivalent to `curl --resolve`) when the
  Docker-issued certificate SAN (`wazuh.indexer`) does not include `localhost`
  or `127.0.0.1` — WITHOUT ever disabling certificate or hostname checks.
"""

from __future__ import annotations

import base64
import http.client
import json
import socket
import ssl
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from .config import IndexerConfig
from .models import (
    IndexerAPIError,
    IndexerAuthError,
    IndexerConnectionError,
    IndexerTimeoutError,
    IndexerTLSError,
)
from .query import validate_alert_index_pattern


class _PinnedHostHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection verifying TLS certificate SAN against an explicit hostname."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        context: ssl.SSLContext,
        timeout: float,
        tls_server_name: Optional[str] = None,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._tls_server_name = tls_server_name

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        server_hostname = self._tls_server_name or self.host
        self.sock = self._context.wrap_socket(sock, server_hostname=server_hostname)


def build_strict_ssl_context(
    ca_cert_path: str,
    *,
    allow_legacy_ca_key_usage: bool = False,
) -> ssl.SSLContext:
    """Create an SSLContext with mandatory CA and hostname verification.

    Python 3.13+/3.14 enables OpenSSL's `VERIFY_X509_STRICT` by default, which
    rejects Wazuh Docker's stock `root-ca.pem` because it omits the X.509
    `keyUsage` extension. When explicitly opted in via
    `allow_legacy_ca_key_usage=True`, ONLY `VERIFY_X509_STRICT` is cleared;
    `CERT_REQUIRED` chain validation, expiration checks, and `check_hostname`
    SAN verification remain strictly enforced.
    """
    ctx = ssl.create_default_context(cafile=ca_cert_path)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    if allow_legacy_ca_key_usage and hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class WazuhIndexerClient:
    """Minimal, strictly verified HTTPS client for Wazuh Indexer REST API."""

    def __init__(self, config: IndexerConfig) -> None:
        self.config = config
        parsed = urlparse(config.url)
        self._host = parsed.hostname or ""
        self._port = parsed.port or 9200
        self._base_path = parsed.path.rstrip("/")
        self._ssl_context = build_strict_ssl_context(
            str(config.ca_cert_path),
            allow_legacy_ca_key_usage=config.allow_legacy_ca_key_usage,
        )
        raw_creds = f"{config.username}:{config.password}".encode("utf-8")
        self._auth_header = "Basic " + base64.b64encode(raw_creds).decode("ascii")

    def request_json(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send an authenticated HTTPS request and parse a JSON object response."""
        full_path = f"{self._base_path}{path}"
        headers = {
            "Accept": "application/json",
            "Authorization": self._auth_header,
        }
        payload: Optional[bytes] = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn = _PinnedHostHTTPSConnection(
            host=self._host,
            port=self._port,
            context=self._ssl_context,
            timeout=self.config.timeout_seconds,
            tls_server_name=self.config.tls_server_name,
        )
        try:
            conn.request(method, full_path, body=payload, headers=headers)
            response = conn.getresponse()
            raw_body = response.read().decode("utf-8", errors="replace")
            status = response.status
        except ssl.SSLError as exc:
            raise IndexerTLSError(f"TLS verification failed for {self.config.url}: {exc}") from exc
        except (socket.timeout, TimeoutError) as exc:
            raise IndexerTimeoutError(
                f"Request timed out after {self.config.timeout_seconds}s: {exc}"
            ) from exc
        except OSError as exc:
            raise IndexerConnectionError(
                f"Failed to connect to Wazuh Indexer at {self.config.url}: {exc}"
            ) from exc
        finally:
            conn.close()

        if status in (401, 403):
            raise IndexerAuthError(
                f"Wazuh Indexer authentication/authorization failed (HTTP {status})."
            )
        if status >= 400:
            raise IndexerAPIError(
                f"Wazuh Indexer returned HTTP {status}: {raw_body[:300]}",
                status_code=status,
            )

        try:
            data = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise IndexerAPIError(
                f"Wazuh Indexer returned invalid JSON (HTTP {status}): {exc}",
                status_code=status,
            ) from exc

        if not isinstance(data, dict):
            raise IndexerAPIError(
                f"Expected JSON object from Indexer, got {type(data).__name__}",
                status_code=status,
            )
        return data

    def health_check(self) -> Dict[str, Any]:
        """Verify TLS, authentication, and retrieve basic cluster metadata."""
        return self.request_json("GET", "/")

    def search_alerts_page(
        self,
        body: Dict[str, Any],
        *,
        index_pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a search request restricted strictly to alert indices."""
        target_index = index_pattern or self.config.alert_index
        validate_alert_index_pattern(target_index)
        return self.request_json("POST", f"/{target_index}/_search", body=body)
