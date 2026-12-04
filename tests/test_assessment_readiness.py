import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import cyberfortress_app
import zap_readiness
from environment import workspace_id


@pytest.mark.parametrize("profile,active", [("quick", False), ("passive", False), ("standard", True)])
def test_server_uses_profile_stages_even_with_forged_stage_fields(authenticated, app, profile, active):
    with authenticated.session_transaction() as state:
        token = state["csrf_token"]
    result = authenticated.post("/new-scan", data={
        "csrf_token": token, "target_url": "http://127.0.0.1:5001",
        "confirm_authorized": "on", "scan_mode": profile, "lab_state": "corrected",
        "modules": ["active"],
    })
    assert result.status_code == 302
    saved = app.extensions["cyberfortress_db"].list_assessments(1)[0]
    assert saved["profile"] == ("quick" if profile == "passive" else profile)
    assert saved["scanner"] == {"spider": True, "passive": True, "active": active}


def test_url_validation_rejects_paths_empty_userinfo_and_trailing_delimiters():
    for url in ("http://@127.0.0.1:5001", "http://127.0.0.1:5001/?", "http://127.0.0.1:5001/#",
                "http://127.0.0.1:5001/;path", "http://local\nhost:5001"):
        assert cyberfortress_app.canonical_target(url) is None


def test_failed_assessment_has_no_low_risk_verdict(authenticated, app):
    db = app.extensions["cyberfortress_db"]
    saved = db.create_assessment("Lab", "http://127.0.0.1:5001", "quick", {}, "corrected")
    db.update_assessment(saved["assessment_id"], status="Failed", error_message="Diagnostic preserved")
    with authenticated.session_transaction() as state:
        state["assessment_id"] = saved["assessment_id"]
    assert b"No completed assessment selected" in authenticated.get("/dashboard").data
    assert b"Low risk" not in authenticated.get("/risk-assessment").data
    assert b"Diagnostic preserved" in authenticated.get("/scan-progress").data


def test_readiness_checks_refuse_a_mismatched_running_lab(authenticated, app, monkeypatch):
    db = app.extensions["cyberfortress_db"]
    saved = db.create_assessment("Lab", "http://127.0.0.1:5001", "quick",
                                 {"spider": True, "passive": True, "active": False}, "vulnerable")
    lab_check = Mock()
    lab_check.__enter__ = Mock(return_value=lab_check)
    lab_check.__exit__ = Mock(return_value=False)
    lab_check.get.return_value = SimpleNamespace(status_code=200, json=lambda: {
        "service": "lab", "workspace": workspace_id(), "mode": "corrected",
    })
    monkeypatch.setattr(cyberfortress_app.http, "Session", lambda: lab_check)
    zap_check = Mock(side_effect=AssertionError("ZAP should not be contacted"))
    monkeypatch.setattr(cyberfortress_app, "check_zap", zap_check)
    with authenticated.session_transaction() as state:
        state["assessment_id"] = saved["assessment_id"]
        token = state["csrf_token"]
    assert authenticated.post("/scan/start", data={"csrf_token": token}).status_code == 302
    deadline = time.monotonic() + 2
    while app.extensions["scan_runtime"]["running"] and time.monotonic() < deadline:
        time.sleep(.01)
    recorded = db.get_assessment(saved["assessment_id"])
    assert recorded["status"] == "Failed"
    assert recorded["stage"] == "target-readiness"
    assert "lab mode differs" in recorded["error_message"].lower()
    assert lab_check.get.call_args.kwargs["allow_redirects"] is False
    zap_check.assert_not_called()


@pytest.mark.parametrize(("responses", "status"), [
    ([(200, {"version": "2.17.1"}), (200, {"version": "2.17.1"})], "auth-unverified"),
    ([(403, {})], "authentication-failed"),
    ([(200, {"version": "2.17.1"}), (403, {}),
      (200, {"scans": []}), (200, {"recordsToScan": "0"}), (200, {})], "capability-unavailable"),
    ([(200, {"version": "2.17.1"}), (403, {}),
      (200, {"scans": []}), (200, {"recordsToScan": "0"}), (200, {"scans": []})], "ready"),
])
def test_zap_readiness_requires_a_protected_version_endpoint(monkeypatch, responses, status):
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.get.side_effect = [SimpleNamespace(status_code=code, json=lambda body=data: body,
                                             raise_for_status=lambda: None) for code, data in responses]
    monkeypatch.setattr(zap_readiness.requests, "Session", lambda: client)
    result = zap_readiness.check_zap("127.0.0.1", 8080, "test-credential")
    assert result["status"] == status
    assert client.trust_env is False
    assert all(call.kwargs["allow_redirects"] is False for call in client.get.call_args_list)
    assert "test-credential" not in repr(result)
