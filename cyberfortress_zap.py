"""Bounded, loopback-only OWASP ZAP integration for CyberFortress."""
from __future__ import annotations

import html
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import requests
from zapv2 import ZAPv2

ZAP_HOST = os.getenv("ZAP_HOST", "127.0.0.1")
ZAP_PORT = int(os.getenv("ZAP_PORT", "8080"))
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
TARGET = os.getenv("CYBERFORTRESS_LAB_URL", "http://127.0.0.1:5001")
CONNECT_TIMEOUT = float(os.getenv("ZAP_CONNECT_TIMEOUT", "2.5"))
SPIDER_TIMEOUT = int(os.getenv("ZAP_SPIDER_TIMEOUT", "300"))
PASSIVE_TIMEOUT = int(os.getenv("ZAP_PASSIVE_TIMEOUT", "180"))
ACTIVE_TIMEOUT = int(os.getenv("ZAP_ACTIVE_TIMEOUT", "900"))
_last_zap_error: dict[str, str] | None = None


class ZapOperationError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _proxy() -> str:
    return f"http://{ZAP_HOST}:{ZAP_PORT}"


def set_target(url: str) -> None:
    global TARGET
    TARGET = url.rstrip("/")


def get_target() -> str:
    return TARGET


def set_zap_connection(host: str | None = None, port: int | str | None = None,
                       apikey: str | None = None) -> None:
    global ZAP_HOST, ZAP_PORT, ZAP_API_KEY
    if host:
        if host not in {"127.0.0.1", "localhost"}:
            raise ValueError("Competition mode requires ZAP on loopback.")
        ZAP_HOST = host
    if port:
        value = int(port)
        if not 1 <= value <= 65535:
            raise ValueError("ZAP port must be between 1 and 65535.")
        ZAP_PORT = value
    if apikey is not None:
        ZAP_API_KEY = apikey


def get_zap_connection() -> dict[str, Any]:
    return {"host": ZAP_HOST, "port": ZAP_PORT, "proxy": _proxy(),
            "api_key_configured": bool(ZAP_API_KEY)}


def get_last_zap_error() -> dict[str, str] | None:
    return _last_zap_error


def _api_params(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    params = dict(extra or {})
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    return params


def connect_zap(timeout: float | None = None):
    """Return (client, version, status), with a short deterministic preflight."""
    global _last_zap_error
    url = f"{_proxy()}/JSON/core/view/version/"
    try:
        response = requests.get(url, params=_api_params(), timeout=timeout or CONNECT_TIMEOUT,
                                proxies={"http": None, "https": None})
        body = response.text.lower()
        if response.status_code in {401, 403} or ("apikey" in body and "error" in body):
            raise ZapOperationError("authentication-failed", "ZAP rejected the configured API key.")
        response.raise_for_status()
        version = response.json().get("version")
        if not version:
            raise ZapOperationError("invalid-response", "ZAP returned an unexpected API response.")
        zap = ZAPv2(apikey=ZAP_API_KEY, proxies={"http": _proxy(), "https": _proxy()})
        _last_zap_error = None
        return zap, version, "connected"
    except ZapOperationError as exc:
        _last_zap_error = {"code": exc.code, "message": str(exc)}
    except requests.Timeout:
        _last_zap_error = {"code": "timeout", "message": "ZAP did not respond before the connection timeout."}
    except requests.ConnectionError:
        _last_zap_error = {"code": "offline", "message": "No ZAP API is listening on the configured loopback port."}
    except (requests.RequestException, ValueError) as exc:
        _last_zap_error = {"code": "request-failed", "message": f"ZAP API request failed: {type(exc).__name__}."}
    return None, None, _last_zap_error["code"] if _last_zap_error else "offline"


def _poll(value: Callable[[], Any], complete: Callable[[Any], bool], timeout: int,
          label: str, progress: Callable[[int | None], None] | None = None,
          interval: float = 2.0) -> Any:
    deadline = time.monotonic() + timeout
    failures = 0
    while time.monotonic() < deadline:
        try:
            current = value()
            failures = 0
            if progress:
                progress(int(current) if str(current).isdigit() else None)
            if complete(current):
                return current
        except Exception as exc:
            failures += 1
            if failures >= 3:
                raise ZapOperationError("polling-failed", f"{label} status could not be read.") from exc
        time.sleep(interval)
    raise ZapOperationError("timed-out", f"{label} exceeded its {timeout}-second time limit.")


def create_assessment_context(zap, assessment_id: str) -> tuple[str, str]:
    """Create a ZAP context whose scope is limited to the approved lab origin."""
    name = f"CyberFortress-{assessment_id[:8]}"
    context_id = str(zap.context.new_context(name, apikey=ZAP_API_KEY))
    zap.context.include_in_context(name, re.escape(TARGET) + r"(?:/.*)?$", apikey=ZAP_API_KEY)
    return name, context_id


def run_spider(zap, progress: Callable[[int | None], None] | None = None,
               context_name: str | None = None) -> list[str]:
    scan_id = zap.spider.scan(TARGET, recurse=True, contextname=context_name,
                              subtreeonly=True, apikey=ZAP_API_KEY)
    _poll(lambda: zap.spider.status(scan_id), lambda s: str(s).isdigit() and int(s) >= 100,
          SPIDER_TIMEOUT, "Discovery", progress)
    return list(zap.spider.results(scan_id))


def run_passive_scan(zap, progress: Callable[[int | None], None] | None = None) -> list[dict[str, Any]]:
    def remaining():
        if progress:
            progress(None)
        return int(zap.pscan.records_to_scan)
    _poll(remaining, lambda value: int(value) == 0, PASSIVE_TIMEOUT, "Passive analysis")
    return list(zap.core.alerts(baseurl=TARGET))


def categorize(alerts: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    result = {"all": alerts, "high": [], "medium": [], "low": [], "info": []}
    mapping = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
    for alert in alerts:
        result[mapping.get(alert.get("risk"), "info")].append(alert)
    return result


def run_active_scan(zap, progress: Callable[[int | None], None] | None = None,
                    context_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
    zap.urlopen(TARGET)
    scan_id = zap.ascan.scan(TARGET, recurse=True, inscopeonly=True, contextid=context_id,
                             apikey=ZAP_API_KEY)
    _poll(lambda: zap.ascan.status(scan_id), lambda s: str(s).isdigit() and int(s) >= 100,
          ACTIVE_TIMEOUT, "Active assessment", progress, interval=3)
    return categorize(list(zap.core.alerts(baseurl=TARGET)))


def get_intercepted_requests(zap) -> list[dict[str, str]]:
    output = []
    for message in zap.core.messages(baseurl=TARGET):
        request_line = message.get("requestHeader", "").split("\r\n", 1)[0].split()
        response_line = message.get("responseHeader", "").split("\r\n", 1)[0].split()
        output.append({"method": request_line[0] if request_line else "GET",
                       "url": request_line[1] if len(request_line) > 1 else TARGET,
                       "status_code": response_line[1] if len(response_line) > 1 else "N/A"})
    return output


def run_fuzzing(zap=None) -> list[dict[str, Any]]:
    """Small established reflected-input check against the approved lab only."""
    results = []
    for payload in ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>"):
        try:
            response = requests.get(f"{TARGET}/search", params={"q": payload}, timeout=5)
            results.append({"endpoint": "/search", "type": "Reflected input", "payload": payload,
                            "status_code": response.status_code,
                            "result": "Reflected" if payload in response.text else "Encoded or not reflected"})
        except requests.RequestException:
            results.append({"endpoint": "/search", "type": "Reflected input", "payload": payload,
                            "status_code": "Error", "result": "Request failed"})
    return results


def run_auth_testing(zap=None) -> list[dict[str, Any]]:
    results = []
    for username, password, expected in (("admin", "admin123", "accepted"), ("admin", "incorrect", "rejected")):
        try:
            response = requests.post(f"{TARGET}/login", data={"username": username, "password": password}, timeout=5)
            actual = "accepted" if "Login SUCCESS" in response.text else "rejected"
            results.append({"username": username, "expected": expected, "actual": actual,
                            "result": "Expected behavior" if actual == expected else "Unexpected behavior"})
        except requests.RequestException:
            results.append({"username": username, "expected": expected, "actual": "error", "result": "Request failed"})
    return results


def scan_api_endpoints(zap=None) -> list[dict[str, Any]]:
    results = []
    for endpoint in ("/api/status", "/api/users", "/api/user/test"):
        try:
            response = requests.get(f"{TARGET}{endpoint}", timeout=5)
            results.append({"url": endpoint, "method": "GET", "status_code": response.status_code,
                            "accessible": "Accessible" if response.ok else "Restricted",
                            "response": response.text[:120]})
        except requests.RequestException:
            results.append({"url": endpoint, "method": "GET", "status_code": "Error",
                            "accessible": "Unavailable", "response": ""})
    return results


def generate_report(assessment: dict[str, Any], report_dir: str | Path) -> tuple[str, str]:
    """Generate assessment-specific JSON and standalone, print-friendly HTML."""
    directory = Path(report_dir)
    directory.mkdir(parents=True, exist_ok=True)
    assessment_id = assessment.get("assessment_id", "current")
    alerts = assessment.get("alerts", [])
    safe_id = "".join(ch for ch in str(assessment_id) if ch.isalnum() or ch in "-_")
    json_path = directory / f"cyberfortress-{safe_id}.json"
    html_path = directory / f"cyberfortress-{safe_id}.html"
    export = {"report_title": "CyberFortress Web Application Security Assessment Report",
              "tagline": "Securing the Digital Future",
              "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
              "assessment": {k: v for k, v in assessment.items() if k not in {"alerts_json", "urls_json"}}}
    json_path.write_text(json.dumps(export, indent=2, ensure_ascii=False), encoding="utf-8")
    rows = "".join(
        "<tr><td><b>{risk}</b></td><td>{name}</td><td>{url}</td><td>{confidence}</td><td>{solution}</td></tr>".format(
            risk=html.escape(str(a.get("risk", "Informational"))),
            name=html.escape(str(a.get("alert", a.get("name", "Unknown")))),
            url=html.escape(str(a.get("url", ""))), confidence=html.escape(str(a.get("confidence", "N/A"))),
            solution=html.escape(str(a.get("solution", "Review and validate the scanner guidance."))))
        for a in alerts) or "<tr><td colspan='5'>No findings were recorded for this assessment.</td></tr>"
    title = export["report_title"]
    html_doc = f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>{title}</title><style>
body{{font:16px/1.55 Arial,sans-serif;color:#14213d;background:#eef3f8;margin:0}}main{{max-width:1100px;margin:auto;padding:32px}}header{{background:#071d3b;color:white;padding:36px}}h1{{margin:0;font-size:32px}}header p{{color:#9be7ff}}.meta,.section{{background:white;padding:24px;margin:20px 0;border:1px solid #d5dfeb;border-radius:12px}}.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}}.stat{{padding:18px;border:1px solid #d5dfeb;border-radius:10px}}.stat b{{display:block;font-size:34px}}table{{width:100%;border-collapse:collapse}}th,td{{padding:12px;text-align:left;border-bottom:1px solid #d5dfeb;vertical-align:top}}th{{background:#eaf2fb}}@media(max-width:700px){{.stats{{grid-template-columns:1fr 1fr}}.table{{overflow:auto}}}}@media print{{body{{background:white}}main{{max-width:none;padding:0}}.section,.meta{{break-inside:avoid}}}}</style></head><body>
<header><h1>{title}</h1><p>CyberFortress — Securing the Digital Future</p></header><main><div class='meta'><b>Assessment:</b> {html.escape(str(assessment_id))}<br><b>Application:</b> {html.escape(str(assessment.get('application_name','CyberFortress Security Lab')))}<br><b>Authorised target:</b> {html.escape(str(assessment.get('target_url','')))}<br><b>Status:</b> {html.escape(str(assessment.get('status','Unknown')))}<br><b>Generated:</b> {html.escape(export['generated_at'])}</div>
<section class='section'><h2>Executive summary</h2><p>This report records automated scanner observations for an authorised local assessment. Scanner alerts require human validation and do not constitute a security certification.</p><div class='stats'><div class='stat'><b>{assessment.get('high_count',0)}</b>High</div><div class='stat'><b>{assessment.get('medium_count',0)}</b>Medium</div><div class='stat'><b>{assessment.get('low_count',0)}</b>Low</div><div class='stat'><b>{assessment.get('info_count',0)}</b>Informational</div></div></section>
<section class='section'><h2>Detailed findings</h2><div class='table'><table><thead><tr><th>Severity</th><th>Finding</th><th>Endpoint</th><th>Confidence</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table></div></section><section class='section'><h2>Limitations and responsible use</h2><p>Results reflect the scanner, profile, target state, and time of testing. Absence of an alert is not proof that a weakness does not exist. Test only systems you own or are explicitly authorised to assess.</p></section></main></body></html>"""
    html_path.write_text(html_doc, encoding="utf-8")
    return str(json_path.resolve()), str(html_path.resolve())
