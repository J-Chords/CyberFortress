import json

from database import finding_key


def make_alert(index, risk="Low"):
    return {"pluginId": str(index), "alert": f"Finding {index}", "risk": risk,
            "url": f"http://127.0.0.1:5001/item/{index}", "param": "q", "confidence": "Medium"}


def test_complete_finding_persistence_not_truncated(app):
    db = app.extensions["cyberfortress_db"]
    assessment = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard",
                                      {"spider": True, "passive": True, "active": True}, "vulnerable")
    alerts = [make_alert(i, "High" if i < 2 else "Low") for i in range(17)]
    db.complete_assessment(assessment["assessment_id"], alerts, ["http://127.0.0.1:5001/"])
    stored = db.get_assessment(assessment["assessment_id"])
    assert stored["total_alerts"] == 17
    assert len(stored["alerts"]) == 17
    assert stored["high_count"] == 2


def test_historical_report_uses_selected_assessment(authenticated, app):
    db = app.extensions["cyberfortress_db"]
    first = db.create_assessment("First Lab", "http://127.0.0.1:5001", "standard", {}, "vulnerable")
    second = db.create_assessment("Second Lab", "http://127.0.0.1:5001", "standard", {}, "corrected")
    db.complete_assessment(first["assessment_id"], [make_alert(1)], [])
    db.complete_assessment(second["assessment_id"], [make_alert(2), make_alert(3)], [])
    report = authenticated.get(f"/reports/{first['assessment_id']}/json")
    assert report.status_code == 200
    data = json.loads(report.data)
    assert data["assessment"]["application_name"] == "First Lab"
    assert data["assessment"]["total_alerts"] == 1


def test_explicit_comparison_and_validation(authenticated, app):
    db = app.extensions["cyberfortress_db"]
    before = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard",
                                  {"spider": True}, "vulnerable")
    after = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard",
                                 {"spider": True}, "corrected")
    db.complete_assessment(before["assessment_id"], [make_alert(1), make_alert(2)], [])
    db.complete_assessment(after["assessment_id"], [make_alert(2), make_alert(3)], [])
    page = authenticated.get(f"/compare?before={before['assessment_id']}&after={after['assessment_id']}")
    assert page.status_code == 200
    assert b"Not observed on retest" in page.data and b"Newly observed" in page.data
    other = db.create_assessment("Different", "http://127.0.0.1:5001", "passive", {}, "corrected")
    db.complete_assessment(other["assessment_id"], [], [])
    invalid = authenticated.get(f"/compare?before={before['assessment_id']}&after={other['assessment_id']}")
    assert b"not comparable" in invalid.data


def test_remediation_is_bound_to_assessment_and_finding(authenticated, app):
    db = app.extensions["cyberfortress_db"]
    assessment = db.create_assessment("Lab", "http://127.0.0.1:5001", "standard", {}, "vulnerable")
    alert = make_alert(1)
    db.complete_assessment(assessment["assessment_id"], [alert], [])
    with authenticated.session_transaction() as state:
        state["assessment_id"] = assessment["assessment_id"]
        token = state["csrf_token"]
    response = authenticated.post("/remediation/status", data={"csrf_token": token,
        "assessment_id": assessment["assessment_id"], "finding_key": finding_key(alert),
        "status": "Correction Applied", "notes": "Encoded output in corrected mode."})
    assert response.status_code == 302
    status = db.remediation_map(assessment["assessment_id"])[finding_key(alert)]
    assert status["status"] == "Correction Applied"
    assert len(db.get_assessment(assessment["assessment_id"])["alerts"]) == 1
