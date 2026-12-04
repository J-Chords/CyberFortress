"""CyberFortress Security Lab with explicit vulnerable and corrected modes."""
from __future__ import annotations

import os
import secrets

from flask import Flask, abort, jsonify, render_template, request, session
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from environment import configured, load_env, workspace_id

load_env()

VULNERABLE_USERS = {"admin": "admin123", "user": "password123", "test": "test123"}


def create_lab(mode: str | None = None, testing: bool = False) -> Flask:
    selected_mode = (mode or os.getenv("LAB_MODE", "vulnerable")).lower()
    if selected_mode not in {"vulnerable", "corrected"}:
        raise ValueError("LAB_MODE must be 'vulnerable' or 'corrected'.")
    lab = Flask(__name__, template_folder="cf_lab_templates", static_folder="lab_static")
    lab_secret = os.getenv("LAB_SECRET_KEY")
    lab.config.update(SECRET_KEY=lab_secret if configured(lab_secret) else secrets.token_urlsafe(32),
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", TESTING=testing,
                      LAB_MODE=selected_mode)
    corrected_user = os.getenv("LAB_CORRECTED_USERNAME", "analyst")
    corrected_password = os.getenv("LAB_CORRECTED_PASSWORD")
    corrected_hash = generate_password_hash(corrected_password) if configured(corrected_password) else None

    @lab.context_processor
    def lab_globals():
        token = session.get("lab_csrf")
        if not token:
            token = secrets.token_urlsafe(24)
            session["lab_csrf"] = token
        return {"lab_mode": selected_mode, "lab_csrf_token": token}

    @lab.before_request
    def corrected_csrf():
        if selected_mode == "corrected" and request.method == "POST":
            expected = session.get("lab_csrf")
            supplied = request.form.get("csrf_token")
            if not expected or not supplied or not secrets.compare_digest(expected, supplied):
                abort(400)

    @lab.after_request
    def mode_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        if selected_mode == "corrected":
            response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    @lab.get("/")
    def home():
        return render_template("home.html")

    @lab.route("/login", methods=["GET", "POST"])
    def login():
        message = ""
        status = ""
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if selected_mode == "vulnerable":
                accepted = username in VULNERABLE_USERS and VULNERABLE_USERS[username] == password
            else:
                accepted = corrected_hash and username == corrected_user and check_password_hash(corrected_hash, password)
            if accepted:
                message, status = f"Login SUCCESS! Welcome {username}", "success"
            else:
                message, status = "Login FAILED! Invalid credentials", "failed"
        return render_template("login.html", message=message, status=status)

    @lab.get("/search")
    def search():
        query = request.args.get("q", "")
        display_query = Markup(query) if selected_mode == "vulnerable" else query
        return render_template("search.html", query=query, display_query=display_query)

    @lab.route("/comment", methods=["GET", "POST"])
    def comment():
        comment_text = request.form.get("comment", "") if request.method == "POST" else ""
        display_comment = Markup(comment_text) if selected_mode == "vulnerable" else comment_text
        return render_template("comment.html", comment_text=comment_text, display_comment=display_comment)

    @lab.get("/api/users")
    def api_users():
        if selected_mode == "corrected":
            return jsonify({"error": "Authentication required"}), 401
        return jsonify({"users": ["admin", "user", "test"], "total": 3})

    @lab.get("/api/user/<username>")
    def api_user(username):
        if selected_mode == "corrected":
            return jsonify({"error": "Authentication required"}), 401
        if username in VULNERABLE_USERS:
            return jsonify({"username": username, "role": "admin" if username == "admin" else "user", "status": "active"})
        return jsonify({"error": "User not found"}), 404

    @lab.get("/api/status")
    def api_status():
        return jsonify({"app": "CyberFortress Security Lab", "version": "2.0", "status": "running",
                        "mode": selected_mode, "scope": "loopback training environment",
                        "endpoints": ["/login", "/search", "/comment", "/api/status"]})

    @lab.get("/healthz")
    def local_health():
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            abort(404)
        return jsonify(service="lab", workspace=workspace_id(), mode=selected_mode)

    return lab


target = create_lab()

