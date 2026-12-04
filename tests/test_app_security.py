from unittest.mock import patch

import requests

from cyberfortress_app import canonical_target


def test_public_landing_and_protected_dashboard(client):
    landing = client.get("/")
    assert landing.status_code == 200
    assert b"Discover Security Weaknesses" in landing.data
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 302
    assert "/login" in dashboard.headers["Location"]


def test_login_logout_and_cookie_controls(client, app):
    with client.session_transaction() as state:
        state["csrf_token"] = "login-token"
    bad = client.post("/login", data={"username": "demo", "password": "wrong", "csrf_token": "login-token"})
    assert b"incorrect" in bad.data
    good = client.post("/login", data={"username": "demo", "password": "TestPassword!", "csrf_token": "login-token"})
    assert good.status_code == 302
    cookie = good.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    with client.session_transaction() as state:
        token = state["csrf_token"]
    logout = client.post("/logout", data={"csrf_token": token})
    assert logout.status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_csrf_blocks_state_change(authenticated):
    response = authenticated.post("/new-scan", data={"target_url": "http://127.0.0.1:5001"})
    assert response.status_code == 400


def test_target_allowlist_rejects_alternative_representations():
    assert canonical_target("http://127.0.0.1:5001") == "http://127.0.0.1:5001"
    assert canonical_target("http://localhost:5001/") == "http://localhost:5001"
    for value in ("https://127.0.0.1:5001", "http://127.0.0.1:5000", "http://2130706433:5001",
                  "http://127.0.0.1:5001/search", "http://user@127.0.0.1:5001", "http://example.com"):
        assert canonical_target(value) is None


def test_new_scan_requires_authorisation_and_approved_target(authenticated):
    with authenticated.session_transaction() as state:
        token = state["csrf_token"]
    rejected = authenticated.post("/new-scan", data={"csrf_token": token, "app_name": "Lab",
        "target_url": "http://example.com", "confirm_authorized": "on", "modules": "spider"})
    assert b"permits only" in rejected.data
    missing_auth = authenticated.post("/new-scan", data={"csrf_token": token, "app_name": "Lab",
        "target_url": "http://127.0.0.1:5001", "modules": "spider"})
    assert b"explicit authorisation" in missing_auth.data
    accepted = authenticated.post("/new-scan", data={"csrf_token": token, "app_name": "Lab",
        "target_url": "http://127.0.0.1:5001", "confirm_authorized": "on",
        "modules": ["spider", "passive", "active"], "lab_state": "vulnerable"})
    assert accepted.status_code == 302 and "/scan-progress" in accepted.headers["Location"]


def test_security_headers(client):
    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]


def test_major_pages_render_without_template_errors(authenticated, app):
    db = app.extensions["cyberfortress_db"]
    assessment = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard",
                                      {"spider": True, "passive": True, "active": True}, "vulnerable")
    db.complete_assessment(assessment["assessment_id"], [{"pluginId": "1", "alert": "Test Alert",
        "risk": "Medium", "url": "http://127.0.0.1:5001/search", "param": "q", "confidence": "Medium"}], [])
    with authenticated.session_transaction() as state:
        state["assessment_id"] = assessment["assessment_id"]
    routes = ["/dashboard", "/new-scan", "/scan-progress", "/vulnerabilities",
              "/vulnerabilities/0", "/risk-assessment", "/remediation", "/compare",
              "/scan-history", f"/scan-history/{assessment['assessment_id']}", "/reports",
              "/settings", "/guided-demo", "/about"]
    for route in routes:
        response = authenticated.get(route)
        assert response.status_code == 200, route


def test_zap_offline_and_auth_errors_are_classified():
    import cyberfortress_zap as service
    with patch.object(service.requests, "get", side_effect=requests.ConnectionError):
        assert service.connect_zap()[2] == "offline"
        assert service.get_last_zap_error()["code"] == "offline"
    response = type("Response", (), {"status_code": 403, "text": "Invalid API key",
                                      "raise_for_status": lambda self: None})()
    with patch.object(service.requests, "get", return_value=response):
        assert service.connect_zap()[2] == "authentication-failed"


def test_bounded_poll_timeout():
    import cyberfortress_zap as service
    try:
        service._poll(lambda: 0, lambda value: False, 0, "Test")
    except service.ZapOperationError as exc:
        assert exc.code == "timed-out"
    else:
        raise AssertionError("poll should time out")
