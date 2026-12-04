"""CyberFortress competition application."""
from __future__ import annotations

import json
import secrets
import threading
import time
import traceback
from dataclasses import replace
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

import requests as http

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import cyberfortress_zap as zap_service
from zap_readiness import ReadinessSettings, check_zap
from config import Config, REPORT_DIR
from config import Config, REPORT_DIR
import cyberfortress_zap as zap_service
from zap_readiness import ReadinessSettings, check_zap
from environment import RUNTIME_DIR, configured, workspace_id
from database import Database, finding_key, utc_now
from remediation_db import get_remediation
from risk_assessment import calculate_overall_risk, get_risk_data

ALLOWED_TARGETS = {"http://127.0.0.1:5001", "http://localhost:5001"}
PROFILES = {
    "quick": ("Quick", "Discovery and passive analysis", ("spider", "passive")),
    "standard": ("Standard", "Discovery, passive analysis and active assessment", ("spider", "passive", "active")),
}
STAGE_LABELS = {"spider": "Discovery / Spider", "passive": "Passive Analysis", "active": "Active Assessment"}
REMEDIATION_STATES = {"Open", "Under Review", "Correction Applied", "Retest Required", "Not Observed on Retest"}


def canonical_target(value: str) -> str | None:
    """Accept only the explicitly approved loopback lab origin."""
    try:
        value = value.strip()
        if not value or any(ord(char) < 33 for char in value) or any(char in value for char in "?#;\\"):
            return None
        parsed = urlparse(value)
        if parsed.username is not None or parsed.password is not None or parsed.params:
            return None
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
            return None
        if parsed.port != 5001 or parsed.path not in {"", "/"}:
            return None
        return f"http://{parsed.hostname}:5001"
    except (ValueError, AttributeError):
        return None


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="cf_templates", static_folder="static")
    app.config.from_object(Config)
    app.config.setdefault("REPORT_DIR", REPORT_DIR)
    if overrides:
        app.config.update(overrides)
    approved = {canonical_target(target) for target in app.config["APPROVED_TARGETS"].split(",")} & ALLOWED_TARGETS
    preferred_target = canonical_target(app.config["LAB_TARGET"])
    default_target = preferred_target if preferred_target in approved else next(iter(sorted(approved)), "")
    db = Database(app.config["DATABASE"])
    db.init()
    app.extensions["cyberfortress_db"] = db
    password = app.config.get("APP_PASSWORD")
    password_hash = app.config.get("APP_PASSWORD_HASH")
    if not configured(password_hash):
        password_hash = generate_password_hash(password) if configured(password) else None
    runtime_lock = threading.RLock()
    scan_runtime = {
        "running": False, "assessment_id": None, "stage": "target-readiness",
        "progress": None, "message": "Ready for an authorised local assessment.",
        "stages": {name: "Not Started" for name in (
            "target-readiness", "discovery", "passive-analysis", "active-assessment",
            "findings-collection", "report-availability")},
    }
    app.extensions["scan_runtime"] = scan_runtime
    readiness_settings = ReadinessSettings.from_environment()
    readiness_lock = threading.Lock()
    health_cache = {"checked": 0.0}

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("logged_in"):
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapped

    def csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.before_request
    def protect_state_changes():
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("csrf_token")
            if not expected or not supplied or not secrets.compare_digest(expected, supplied):
                abort(400, description="The security token is missing or expired. Refresh and try again.")

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        response.headers.pop("Server", None)
        return response

    def zap_health(force: bool = False) -> dict:
        with readiness_lock:
            now = time.monotonic()
            if force or "status" not in health_cache or now - health_cache["checked"] > 15:
                config = readiness_settings
                health = check_zap(config.host, config.port, config.key)
                active = zap_service.get_zap_connection()
                if health["status"] == "ready" and (
                        active["host"] != config.host or str(active["port"]) != str(config.port)
                        or zap_service.ZAP_API_KEY != config.key):
                    health.update(status="scanner-configuration", label="Assessment client configuration",
                                  detail={"message": "The API authenticated, but the assessment client did not load the verified configuration."})
                health["prerequisites_ready"] = health["status"] == "ready"
                health_cache.update(health, checked=now)
            return dict(health_cache)

    def lab_mode_at(target: str) -> str:
        if canonical_target(target) not in approved:
            raise zap_service.ZapOperationError("invalid-target", "The lab address is outside the approved inventory.")
        try:
            with http.Session() as client:
                client.trust_env = False
                response = client.get("http://127.0.0.1:5001/healthz", timeout=1, allow_redirects=False)
                if response.status_code == 200:
                    status = response.json()
                    if (isinstance(status, dict) and status.get("service") == "lab"
                            and status.get("workspace") == workspace_id()
                            and status.get("mode") in {"vulnerable", "corrected"}):
                        return status["mode"]
        except http.Timeout as exc:
            raise zap_service.ZapOperationError("timed-out", "The Security Lab readiness check timed out.") from exc
        except (http.RequestException, ValueError) as exc:
            raise zap_service.ZapOperationError("target-unreachable", "Start the Security Lab on port 5001 and retry.") from exc
        raise zap_service.ZapOperationError("invalid-lab", "Port 5001 did not respond as this workspace’s Security Lab.")

    def selected_assessment() -> dict | None:
        identifier = session.get("assessment_id")
        assessment = db.get_assessment(identifier) if identifier else None
        if assessment:
            return assessment
        scans = db.list_assessments(1)
        return scans[0] if scans else None

    def status_for(alert: dict, assessment_id: str, statuses: dict) -> dict:
        key = finding_key(alert)
        state = statuses.get(key, {})
        return {"finding_key": key, "status": state.get("status", "Open"), "notes": state.get("notes", "")}

    @app.context_processor
    def globals_for_templates():
        assessment = selected_assessment() if session.get("logged_in") else None
        return {
            "brand": {"name": Config.PRODUCT_NAME, "tagline": Config.TAGLINE,
                      "description": Config.PRODUCT_DESCRIPTION, "version": Config.VERSION},
            "csrf_token": csrf_token,
            "logged_in": bool(session.get("logged_in")),
            "current_username": session.get("username"),
            "current_assessment": assessment,
            "scan_runtime": dict(scan_runtime),
            "zap_topbar": zap_health(False) if session.get("logged_in") else None,
        }

    @app.get("/")
    def landing():
        return render_template("landing.html")

    @app.get("/healthz")
    def local_health():
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            abort(404)
        with runtime_lock:
            return jsonify(service="app", workspace=workspace_id(),
                           assessment_running=scan_runtime["running"])

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("logged_in"):
            return redirect(url_for("dashboard"))
        error = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if password_hash and username == app.config["APP_USERNAME"] and check_password_hash(password_hash, password):
                session.clear()
                session["logged_in"] = True
                session["username"] = username
                session["csrf_token"] = secrets.token_urlsafe(32)
                destination = request.args.get("next", "")
                if not destination.startswith("/") or destination.startswith("//"):
                    destination = url_for("dashboard")
                return redirect(destination)
            error = "The username or password is incorrect."
        return render_template("login.html", error=error)

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("landing"))

    @app.get("/dashboard")
    @login_required
    def dashboard():
        recent = db.list_assessments(5)
        current = selected_assessment()
        counts = {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
        overall = {"score": 0, "level": "N/A", "message": "Run an assessment to establish a prioritisation indicator."}
        remediation_count = 0
        if current:
            counts = {"high": current["high_count"], "medium": current["medium_count"],
                      "low": current["low_count"], "info": current["info_count"],
                      "total": current["total_alerts"]}
            overall = calculate_overall_risk(counts["high"], counts["medium"], counts["low"])
            remediation_count = sum(1 for item in db.remediation_map(current["assessment_id"]).values()
                                    if item["status"] in {"Correction Applied", "Not Observed on Retest"})
        return render_template("dashboard.html", recent_scans=recent, assessment=current,
                               counts=counts, overall=overall, remediation_count=remediation_count)

    @app.route("/new-scan", methods=["GET", "POST"])
    @login_required
    def new_scan():
        prior = db.get_assessment(request.args["retry"]) if request.args.get("retry") else None
        selected = {
            "app_name": prior["application_name"] if prior else "CyberFortress Security Lab",
            "target_url": prior["target_url"] if prior else default_target,
            "scan_mode": prior["profile"] if prior else "standard",
            "lab_state": prior["lab_state"] if prior else app.config["LAB_MODE"],
        }
        if selected["scan_mode"] == "passive":
            selected["scan_mode"] = "quick"
        if request.method == "POST":
            selected.update({key: request.form.get(key, value) for key, value in selected.items()})
            target = canonical_target(selected["target_url"])
            authorised = request.form.get("confirm_authorized") == "on"
            profile = "quick" if selected["scan_mode"] == "passive" else selected["scan_mode"]
            if not target:
                flash("Enter a complete lab URL, such as http://127.0.0.1:5001. Competition mode permits only the local lab origin.", "error")
            elif target not in approved:
                flash("The target address is outside the approved Security Lab inventory.", "error")
            elif not authorised:
                flash("Confirm explicit authorisation before preparing an assessment.", "error")
            elif profile not in PROFILES or selected["lab_state"] not in {"vulnerable", "corrected"}:
                flash("Choose a supported profile and lab mode.", "error")
            else:
                with runtime_lock:
                    if scan_runtime["running"]:
                        flash("Wait for the current assessment to end before preparing another.", "error")
                    else:
                        stages = {stage: stage in PROFILES[profile][2] for stage in STAGE_LABELS}
                        assessment = db.create_assessment(
                            selected["app_name"].strip() or "CyberFortress Security Lab",
                            target, profile, stages, selected["lab_state"],
                        )
                        session["assessment_id"] = assessment["assessment_id"]
                        return redirect(url_for("scan_progress"))
        return render_template("new_scan.html", selected=selected, profiles=PROFILES,
                               stages=STAGE_LABELS, approved_targets=sorted(approved))

    def set_stage(assessment_id: str, stage: str, state: str, progress=None, message: str | None = None):
        with runtime_lock:
            scan_runtime.update(assessment_id=assessment_id, stage=stage, progress=progress)
            scan_runtime["stages"][stage] = state
            if message:
                scan_runtime["message"] = message
        db.update_assessment(assessment_id, stage=stage, status="Running" if state == "Running" else state)

    def assessment_worker(assessment_id: str):
        assessment = db.get_assessment(assessment_id)
        urls: list[str] = []
        alerts: list[dict] = []
        try:
            set_stage(assessment_id, "target-readiness", "Running", None, "Checking the lab and ZAP API…")
            if not assessment or canonical_target(assessment["target_url"]) not in approved:
                raise zap_service.ZapOperationError("invalid-target", "This assessment no longer has an approved lab target.")
            if lab_mode_at(assessment["target_url"]) != assessment["lab_state"]:
                raise zap_service.ZapOperationError("lab-mode-mismatch", "The running Security Lab mode differs from this assessment. Switch the lab mode or prepare a new assessment.")
            readiness = zap_health(force=True)
            if readiness["status"] != "ready":
                raise zap_service.ZapOperationError(readiness["status"], readiness["detail"]["message"])
            zap, version, status = zap_service.connect_zap()
            if not zap:
                detail = zap_service.get_last_zap_error() or {"message": "ZAP is unavailable."}
                raise zap_service.ZapOperationError(status, detail["message"])
            # A new named ZAP session isolates observations without deleting saved sessions.
            zap.core.new_session(name=f"CyberFortress-{assessment_id[:8]}", overwrite=False,
                                 apikey=zap_service.ZAP_API_KEY)
            context_name, context_id = zap_service.create_assessment_context(zap, assessment_id)
            set_stage(assessment_id, "target-readiness", "Completed", 100, f"ZAP {version} connected.")
            scanner = assessment["scanner"]
            if scanner.get("spider"):
                set_stage(assessment_id, "discovery", "Running", 0, "Discovering approved local routes…")
                urls = zap_service.run_spider(zap, lambda p: set_stage(assessment_id, "discovery", "Running", p),
                                              context_name=context_name)
                set_stage(assessment_id, "discovery", "Completed", 100)
            else:
                set_stage(assessment_id, "discovery", "Completed", None, "Discovery skipped by profile.")
            if scanner.get("passive"):
                set_stage(assessment_id, "passive-analysis", "Running", None, "Waiting for passive analysis…")
                alerts = zap_service.run_passive_scan(zap, lambda p: set_stage(assessment_id, "passive-analysis", "Running", p))
                set_stage(assessment_id, "passive-analysis", "Completed", 100)
            else:
                set_stage(assessment_id, "passive-analysis", "Completed", None, "Passive analysis skipped.")
            if scanner.get("active"):
                set_stage(assessment_id, "active-assessment", "Running", 0, "Running the authorised active assessment…")
                active = zap_service.run_active_scan(zap, lambda p: set_stage(assessment_id, "active-assessment", "Running", p),
                                                     context_id=context_id)
                alerts = active["all"]
                set_stage(assessment_id, "active-assessment", "Completed", 100)
            else:
                set_stage(assessment_id, "active-assessment", "Completed", None, "Active assessment skipped by profile.")
            set_stage(assessment_id, "findings-collection", "Running", None, "Collecting complete finding records…")
            db.complete_assessment(assessment_id, alerts, urls)
            set_stage(assessment_id, "findings-collection", "Completed", 100)
            set_stage(assessment_id, "report-availability", "Completed", 100, "Assessment complete. Findings and reports are ready.")
        except zap_service.ZapOperationError as exc:
            app.logger.warning("Assessment %s stage=%s diagnostic=%s", assessment_id, scan_runtime["stage"], exc.code)
            timed_out = exc.code in {"timed-out", "timeout"}
            with runtime_lock:
                scan_runtime["stages"][scan_runtime["stage"]] = "Timed Out" if timed_out else "Failed"
                scan_runtime["message"] = str(exc)
            db.update_assessment(assessment_id, completed_at=utc_now(), status="Timed Out" if timed_out else "Failed",
                                 error_message=str(exc))
        except Exception as exc:
            frames = traceback.extract_tb(exc.__traceback__)
            callers = " > ".join(frame.name for frame in frames[-4:])
            app.logger.error("Assessment %s stage=%s exception=%s via %s", assessment_id,
                             scan_runtime["stage"], type(exc).__name__, callers)
            if isinstance(exc, http.exceptions.ProxyError):
                message = "ZAP closed an API request. Check the API key and allowed local addresses, then check ZAP readiness."
            elif isinstance(exc, http.exceptions.Timeout):
                message = "A ZAP request timed out. Check service readiness before preparing a retry."
            else:
                message = "An internal error stopped this assessment. Look up the assessment ID in the local application log."
            failure = "Timed Out" if isinstance(exc, http.exceptions.Timeout) else "Failed"
            with runtime_lock:
                scan_runtime["stages"][scan_runtime["stage"]] = failure
                scan_runtime["message"] = message
            db.update_assessment(assessment_id, completed_at=utc_now(), status=failure, error_message=message)
        finally:
            with runtime_lock:
                scan_runtime["running"] = False

    @app.get("/scan-progress")
    @login_required
    def scan_progress():
        return render_template("scan_progress.html", assessment=selected_assessment(), profiles=PROFILES)

    @app.post("/scan/start")
    @login_required
    def start_scan():
        assessment = selected_assessment()
        if not assessment or canonical_target(assessment["target_url"]) not in approved:
            abort(403, description="No approved assessment is configured.")
        if assessment["status"] != "Ready":
            return jsonify({"success": False, "message": "Create a new assessment record before retrying a completed or failed run."}), 409
        with runtime_lock:
            if (RUNTIME_DIR / "lab-switch.lock").exists():
                return jsonify({"success": False, "message": "The Security Lab is switching modes. Try again once it is ready."}), 409
            if scan_runtime["running"]:
                return jsonify({"success": False, "message": "An assessment is already running."}), 409
            zap_service.set_target(assessment["target_url"])
            scan_runtime.update(running=True, assessment_id=assessment["assessment_id"],
                                stage="target-readiness", progress=None, message="Checking the lab and ZAP API…")
            scan_runtime["stages"] = {name: "Not Started" for name in scan_runtime["stages"]}
            scan_runtime["stages"]["target-readiness"] = "Running"
        thread = threading.Thread(target=assessment_worker, args=(assessment["assessment_id"],), daemon=True)
        thread.start()
        return redirect(url_for("scan_progress"))

    @app.get("/api/scan-status")
    @login_required
    def scan_status_api():
        with runtime_lock:
            return jsonify(dict(scan_runtime))

    @app.post("/zap/test")
    @login_required
    def test_zap():
        return jsonify(zap_health(True))

    def assessment_or_404(identifier=None):
        assessment = db.get_assessment(identifier) if identifier else selected_assessment()
        if not assessment:
            abort(404)
        return assessment

    @app.get("/vulnerabilities")
    @login_required
    def vulnerabilities():
        assessment = assessment_or_404(request.args.get("assessment")) if (request.args.get("assessment") or selected_assessment()) else None
        findings = []
        if assessment:
            statuses = db.remediation_map(assessment["assessment_id"])
            for idx, alert in enumerate(assessment["alerts"]):
                item = dict(alert)
                item.update(status_for(alert, assessment["assessment_id"], statuses))
                item["index"] = idx
                findings.append(item)
        return render_template("vulnerabilities.html", findings=findings, assessment=assessment)

    @app.get("/vulnerabilities/<int:index>")
    @login_required
    def vulnerability_detail(index):
        assessment = assessment_or_404(request.args.get("assessment"))
        if index < 0 or index >= len(assessment["alerts"]):
            abort(404)
        alert = assessment["alerts"][index]
        state = status_for(alert, assessment["assessment_id"], db.remediation_map(assessment["assessment_id"]))
        name = alert.get("alert", alert.get("name", "Unknown finding"))
        return render_template("vulnerability_detail.html", alert=alert, assessment=assessment,
                               name=name, risk=get_risk_data(name), guide=get_remediation(name), state=state)

    @app.get("/risk-assessment")
    @login_required
    def risk_assessment():
        assessment = selected_assessment()
        unique = {}
        for alert in assessment["alerts"] if assessment else []:
            name = alert.get("alert", alert.get("name", "Unknown finding"))
            unique.setdefault(name, {"name": name, "scanner_risk": alert.get("risk", "Informational"),
                                     "data": get_risk_data(name)})
        counts = {"high": assessment["high_count"], "medium": assessment["medium_count"],
                  "low": assessment["low_count"], "info": assessment["info_count"]} if assessment else {k: 0 for k in ("high", "medium", "low", "info")}
        overall = calculate_overall_risk(counts["high"], counts["medium"], counts["low"])
        return render_template("risk_assessment.html", assessment=assessment, vulns=list(unique.values()),
                               counts=counts, overall=overall)

    @app.get("/remediation")
    @login_required
    def remediation():
        assessment = selected_assessment()
        items = []
        if assessment:
            statuses = db.remediation_map(assessment["assessment_id"])
            for alert in assessment["alerts"]:
                name = alert.get("alert", alert.get("name", "Unknown finding"))
                items.append({"alert": alert, "name": name, "guide": get_remediation(name),
                              **status_for(alert, assessment["assessment_id"], statuses)})
        return render_template("remediation.html", assessment=assessment, items=items,
                               remediation_states=REMEDIATION_STATES)

    @app.post("/remediation/status")
    @login_required
    def remediation_status():
        assessment = assessment_or_404(request.form.get("assessment_id"))
        key = request.form.get("finding_key", "")
        valid_keys = {finding_key(alert) for alert in assessment["alerts"]}
        status = request.form.get("status", "Open")
        if key not in valid_keys or status not in REMEDIATION_STATES:
            abort(400)
        db.set_remediation(assessment["assessment_id"], key, status, request.form.get("notes", "")[:2000])
        flash("Remediation review state updated. Historical evidence remains unchanged.", "success")
        return redirect(url_for("remediation"))

    def compare_data(before: dict, after: dict) -> dict:
        issues = []
        for field, label in (("application_name", "application"), ("target_url", "target"), ("profile", "profile")):
            if before[field] != after[field]:
                issues.append(f"The {label} differs between the selected assessments.")
        if before["scanner"] != after["scanner"]:
            issues.append("The enabled scanner stages differ.")
        if before["status"] != "Completed" or after["status"] != "Completed":
            issues.append("Both assessments must be completed.")
        before_map = {finding_key(a): a for a in before["alerts"]}
        after_map = {finding_key(a): a for a in after["alerts"]}
        return {"valid": not issues, "issues": issues,
                "not_observed": [before_map[k] for k in before_map.keys() - after_map.keys()],
                "still_observed": [after_map[k] for k in before_map.keys() & after_map.keys()],
                "newly_observed": [after_map[k] for k in after_map.keys() - before_map.keys()],
                "difference": before["total_alerts"] - after["total_alerts"],
                "lab_note": ("Expected vulnerable-to-corrected sequence." if before["lab_state"] == "vulnerable" and after["lab_state"] == "corrected"
                             else "The selected laboratory states are not the recommended vulnerable-to-corrected sequence.")}

    @app.get("/compare")
    @login_required
    def compare():
        scans = db.list_assessments(100)
        before = db.get_assessment(request.args.get("before", "")) if request.args.get("before") else None
        after = db.get_assessment(request.args.get("after", "")) if request.args.get("after") else None
        comparison = compare_data(before, after) if before and after and before["assessment_id"] != after["assessment_id"] else None
        return render_template("comparison.html", scans=scans, before=before, after=after, comparison=comparison)

    @app.get("/scan-history")
    @login_required
    def scan_history():
        return render_template("scan_history.html", scans=db.list_assessments(200))

    @app.get("/scan-history/<identifier>")
    @login_required
    def scan_history_detail(identifier):
        return render_template("scan_history_detail.html", scan=assessment_or_404(identifier))

    @app.post("/assessments/<identifier>/select")
    @login_required
    def select_assessment(identifier):
        assessment = assessment_or_404(identifier)
        session["assessment_id"] = assessment["assessment_id"]
        return redirect(request.form.get("next") if request.form.get("next", "").startswith("/") else url_for("dashboard"))

    @app.get("/reports")
    @login_required
    def reports():
        return render_template("reports.html", scans=db.list_assessments(100), assessment=selected_assessment())

    @app.get("/reports/<identifier>/<fmt>")
    @login_required
    def download_report(identifier, fmt):
        if fmt not in {"html", "json"}:
            abort(404)
        assessment = assessment_or_404(identifier)
        json_path, html_path = zap_service.generate_report(assessment, app.config["REPORT_DIR"])
        path = html_path if fmt == "html" else json_path
        return send_file(path, as_attachment=True,
                         download_name=f"CyberFortress-{assessment['assessment_id'][:8]}-report.{fmt}")

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        nonlocal readiness_settings
        if request.method == "POST":
            host = request.form.get("zap_host", "127.0.0.1")
            port = request.form.get("zap_port", "8080")
            try:
                port = int(port)
                if host not in {"127.0.0.1", "localhost"} or not 1 <= port <= 65535:
                    raise ValueError
                with readiness_lock:
                    zap_service.set_zap_connection(host, port)
                    readiness_settings = replace(readiness_settings, host=host, port=port)
                    health_cache.clear()
                    health_cache["checked"] = 0.0
                flash("Local ZAP connection settings updated for this process.", "success")
            except (ValueError, TypeError):
                flash("Use a loopback ZAP host and a port from 1 to 65535.", "error")
        lab_mode = "offline"
        try:
            lab_mode = lab_mode_at(default_target)
        except zap_service.ZapOperationError:
            pass
        with readiness_lock:
            connection = {"host": readiness_settings.host, "port": readiness_settings.port,
                          "api_key_configured": readiness_settings.key_configured}
        return render_template("settings.html", connection=connection,
                               health=zap_health(False), lab_ready=lab_mode != "offline", db_status=db.status(),
                               lab_mode=lab_mode, demo_mode=app.config["DEMO_MODE"])

    @app.get("/guided-demo")
    @login_required
    def guided_demo():
        return render_template("guided_demo.html", scans=db.list_assessments(20), health=zap_health(False))

    @app.get("/about")
    @login_required
    def about():
        return render_template("about.html")

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(500)
    def error_page(error):
        code = getattr(error, "code", 500)
        return render_template("error.html", code=code, message=getattr(error, "description", "Unexpected error")), code

    return app


app = create_app()
