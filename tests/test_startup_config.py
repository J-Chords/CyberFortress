import os

import cyberfortress_app
from environment import load_env


def test_env_bom_quotes_equals_and_parent_precedence(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        'CF_TEST_VALUE="  café = # literal  "\nCF_TEST_VALUE=duplicate\nLAB_MODE=vulnerable\n',
        encoding="utf-8-sig",
    )
    monkeypatch.delenv("CF_TEST_VALUE", raising=False)
    monkeypatch.setenv("LAB_MODE", "corrected")

    load_env(env_file)

    assert os.environ["CF_TEST_VALUE"] == "  café = # literal  "
    assert os.environ["LAB_MODE"] == "corrected"


def test_health_identifies_the_workspace(client):
    result = client.get("/healthz")
    assert result.json["service"] == "app"
    assert len(result.json["workspace"]) == 64
    assert result.json["assessment_running"] is False
    assert "Set-Cookie" not in result.headers
    assert client.get("/healthz", environ_overrides={"REMOTE_ADDR": "192.0.2.1"}).status_code == 404


def test_lab_switch_lock_blocks_new_assessment_start(authenticated, app, monkeypatch, tmp_path):
    db = app.extensions["cyberfortress_db"]
    assessment = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard", {}, "corrected")
    monkeypatch.setattr(cyberfortress_app, "RUNTIME_DIR", tmp_path)
    (tmp_path / "lab-switch.lock").touch()
    with authenticated.session_transaction() as state:
        state["assessment_id"] = assessment["assessment_id"]
        token = state["csrf_token"]

    result = authenticated.post("/scan/start", data={"csrf_token": token})

    assert result.status_code == 409
    assert app.extensions["scan_runtime"]["running"] is False


def test_lab_reports_the_explicit_mode(monkeypatch):
    from cyberfortress_lab import create_lab

    monkeypatch.setenv("LAB_MODE", "vulnerable")
    lab = create_lab("corrected", testing=True).test_client()
    assert lab.get("/healthz").json["mode"] == "corrected"
    assert lab.get("/api/status").json["mode"] == "corrected"
