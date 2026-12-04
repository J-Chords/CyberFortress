"""Read-only checks for the local ZAP API."""

import os
import re
from dataclasses import dataclass, field

import requests


@dataclass(frozen=True)
class ReadinessSettings:
    """A snapshot of the local diagnostic settings, taken after configuration loads."""

    host: str
    port: str | int
    key: str = field(repr=False)

    @classmethod
    def from_environment(cls):
        return cls(
            os.getenv("ZAP_HOST", "127.0.0.1"),
            os.getenv("ZAP_PORT", "8080"),
            os.getenv("ZAP_API_KEY", ""),
        )

    @property
    def key_configured(self) -> bool:
        return bool(self.key.strip() and not self.key.strip().lower().startswith("replace-with-"))


def check_zap(host, port, key, timeout=2.5):
    settings = ReadinessSettings(host, port, key or "")
    result = {"version": None, "authenticated": False, "capabilities": [], "reachable": False}
    auth_errors = {"bad_api_key", "missing_api_key"}

    def finish(status, label, message):
        return {**result, "status": status, "label": label, "detail": {"message": message}}

    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    if host not in {"127.0.0.1", "localhost"} or not 1 <= port <= 65535:
        return finish("invalid-config", "Invalid configuration", "Use a loopback ZAP address and a valid port.")
    if not settings.key_configured:
        return finish("missing-key", "API key missing", "Set ZAP_API_KEY to the key configured in ZAP.")
    if settings.key != settings.key.strip() or any(not 32 <= ord(char) <= 126 for char in settings.key):
        return finish("invalid-config", "Invalid API key format", "Check the API key for whitespace or unsupported characters.")

    with requests.Session() as client:
        client.trust_env = False
        base = f"http://127.0.0.1:{port}/JSON/"

        def view(endpoint, supplied_key=None):
            headers = {"X-ZAP-API-Key": supplied_key} if supplied_key else {}
            response = client.get(
                base + endpoint + "/",
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )

            # Inspect explicit API-key errors before raising for HTTP errors.
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}

            if (response.status_code in {400, 401, 403}
                    and payload.get("code") in auth_errors):
                return payload

            response.raise_for_status()
            return payload if response.status_code == 200 else {}

        def version_from(value):
            raw = value.get("version")
            return raw if isinstance(raw, str) and re.fullmatch(
                r"[0-9]+(?:\.[0-9]+){1,3}(?:[-.][a-zA-Z0-9]+)?", raw
            ) else None

        try:
            verified = view("core/view/version", settings.key)
            version = version_from(verified)
        except requests.Timeout:
            return finish("timeout", "Request timed out", "ZAP did not answer the version request in time.")
        except requests.ConnectionError as exc:
            if "connection refused" in str(exc).lower() or "10061" in str(exc):
                return finish("offline", "Offline", "Start ZAP and check its loopback listener.")
            return finish("connection-failed", "Connection closed", "Check the local API permissions and matching key in ZAP.")
        except (requests.RequestException, ValueError):
            return finish("invalid-response", "Unexpected response", "The configured port did not return a ZAP version response.")

        if verified.get("code") not in auth_errors and not version:
            return finish("invalid-response", "Unexpected response", "The configured port did not return a ZAP version response.")
        result["version"] = version
        result["reachable"] = True
        if not version or verified.get("code") in auth_errors:
            return finish("authentication-failed", "Authentication rejected", "Check the API key and localhost permissions in ZAP.")

        try:
            denied = view("core/view/version").get("code") in auth_errors
        except (requests.RequestException, ValueError):
            return finish("auth-unverified", "Authentication unverified",
                          "The anonymous request did not return a verifiable authentication rejection.")
        if not denied:
            return finish("auth-unverified", "Authentication unverified",
                          "The version endpoint did not reject an anonymous request. Require an API key for safe operations and retry.")

        result["authenticated"] = True
        for name, endpoint, expected_field in (
            ("Discovery", "spider/view/scans", "scans"),
            ("Passive Analysis", "pscan/view/recordsToScan", "recordsToScan"),
            ("Active Assessment", "ascan/view/scans", "scans"),
        ):
            try:
                if expected_field in view(endpoint, settings.key):
                    result["capabilities"].append(name)
            except (requests.RequestException, ValueError):
                continue
        if len(result["capabilities"]) < 3:
            return finish("capability-unavailable", "Scanner API incomplete",
                          "ZAP authenticated successfully, but one or more scanner views did not respond.")
        return finish("ready", "Readiness checks passed", "API authentication and scanner views were verified.")
