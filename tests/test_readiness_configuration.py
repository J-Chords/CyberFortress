import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

import zap_readiness


@pytest.mark.parametrize("process_override", [None, "probe-override", ""])
def test_readiness_loads_dotenv_in_a_clean_process(tmp_path, process_override):
    source = Path(__file__).resolve().parents[1]
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for name in ("cyberfortress_app.py", "cyberfortress_zap.py", "environment.py", "config.py",
                 "database.py", "remediation_db.py", "risk_assessment.py", "zap_readiness.py"):
        shutil.copyfile(source / name, workspace / name)
    (workspace / ".env").write_text(
        'ZAP_HOST=localhost\nZAP_PORT=18080\nZAP_API_KEY="probe-dotenv-value"\n', encoding="utf-8-sig",
    )
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("ZAP_", "CYBERFORTRESS_", "CARLSCAN_", "LAB_"))}
    expected = "probe-dotenv-value" if process_override is None else process_override
    if process_override is not None:
        env["ZAP_API_KEY"] = process_override
    # Windows PowerShell can remove empty environment assignments. Set an empty override
    # within the child to exercise Python's explicit-empty precedence on all hosts.
    script = """
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock
sys.path.insert(0, sys.argv[1])
if sys.argv[2] == '':
    os.environ['ZAP_API_KEY'] = ''
import cyberfortress_zap as scanner
import cyberfortress_app as application

def version_check(host, port, key):
    assert host == 'localhost'
    assert str(port) == '18080'
    assert key == sys.argv[2]
    return dict(status='ready', label='Mock API ready', version='2.17.1',
                authenticated=True, detail=dict(message='mock'))

application.check_zap = version_check
scanner.connect_zap = Mock(side_effect=AssertionError('Assessment setup must remain blocked'))

class LabSession:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        pass
    def get(self, url, **options):
        assert url == 'http://127.0.0.1:5001/healthz'
        assert options['allow_redirects'] is False
        return SimpleNamespace(status_code=200, json=lambda: {
            'service': 'lab', 'workspace': application.workspace_id(), 'mode': 'corrected',
        })

application.http.Session = LabSession
db = application.app.extensions['cyberfortress_db']
assessment = db.create_assessment('Lab', 'http://127.0.0.1:5001', 'quick',
                                  {'spider': True, 'passive': True, 'active': False}, 'corrected')
with application.app.test_client() as client:
    with client.session_transaction() as state:
        state.update(logged_in=True, csrf_token='test-csrf', assessment_id=assessment['assessment_id'])
    result = client.post('/zap/test', data={'csrf_token': 'test-csrf'})
    assert result.status_code == 200
    payload = result.get_json()
    assert payload['status'] == 'scanner-configuration'
    assert payload['authenticated'] is True
    assert payload['prerequisites_ready'] is False
    assert 'probe-' not in repr(payload)
    assert client.post('/scan/start', data={'csrf_token': 'test-csrf'}).status_code == 302
    runtime = application.app.extensions['scan_runtime']
    deadline = time.monotonic() + 2
    while runtime['running'] and time.monotonic() < deadline:
        time.sleep(0.01)
    failure = db.get_assessment(assessment['assessment_id'])
    assert failure['status'] == 'Failed'
    assert failure['stage'] == 'target-readiness'
    assert 'did not load the verified configuration' in failure['error_message']
    scanner.connect_zap.assert_not_called()
"""
    subprocess.run([sys.executable, "-c", script, str(workspace), expected],
                   cwd=tmp_path, env=env, check=True, capture_output=True, timeout=15)


@pytest.mark.parametrize("value", [None, "", "   ", "replace-with-placeholder"])
def test_missing_key_stops_before_any_request(monkeypatch, value):
    session = Mock(side_effect=AssertionError("Missing keys must not trigger a request"))
    monkeypatch.setattr(zap_readiness.requests, "Session", session)

    assert zap_readiness.check_zap("127.0.0.1", "8080", value)["status"] == "missing-key"
    session.assert_not_called()


def test_readiness_needs_more_than_a_closed_anonymous_connection(monkeypatch):
    session = Mock()
    session.__enter__ = Mock(return_value=session)
    session.__exit__ = Mock(return_value=False)
    session.get.side_effect = [
        SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {"version": "2.17.1"}),
        requests.ConnectionError("connection closed"),
    ]
    monkeypatch.setattr(zap_readiness.requests, "Session", lambda: session)

    result = zap_readiness.check_zap("127.0.0.1", 8080, "test-readiness-key")

    assert result["status"] == "auth-unverified"
    assert result["reachable"] is True
    assert result["authenticated"] is False
    assert session.get.call_args_list[0].kwargs["headers"] == {"X-ZAP-API-Key": "test-readiness-key"}
    assert session.get.call_args_list[1].kwargs["headers"] == {}


def test_credential_hidden_from_settings_repr():
    settings = zap_readiness.ReadinessSettings("127.0.0.1", 8080, "test-readiness-key")
    assert settings.key_configured
    assert "test-readiness-key" not in repr(settings)
