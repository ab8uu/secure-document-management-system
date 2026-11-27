"""Secure Document Management System (SDMS) - Flask application factory."""
import os
import secrets

from flask import Flask, g, redirect, render_template, request, session, url_for

from . import audit, sessions
from .db import close_db, get_db, init_db

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_or_create_secret(path, nbytes=32):
    """Secrets live in instance/, separate from the database and blob storage."""
    if not os.path.exists(path):
        with open(path, "wb") as fh:
            fh.write(secrets.token_bytes(nbytes))
    with open(path, "rb") as fh:
        return fh.read()


def create_app(test_config=None):
    app = Flask(__name__)
    data_dir = os.environ.get("SDMS_DATA_DIR", os.path.join(BASE_DIR, "data"))
    instance_dir = os.environ.get("SDMS_INSTANCE_DIR", os.path.join(BASE_DIR, "instance"))
    app.config.update(
        DATA_DIR=data_dir,
        INSTANCE_DIR=instance_dir,
        DB_PATH=os.path.join(data_dir, "sdms.db"),
        BLOB_DIR=os.path.join(data_dir, "blobs"),
        AUDIT_ANCHOR_PATH=os.path.join(instance_dir, "audit_anchor.json"),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,           # 10 MB upload limit
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("SDMS_SECURE_COOKIES", "0") == "1",
        SESSION_COOKIE_NAME="sdms_session",
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.config["BLOB_DIR"], exist_ok=True)
    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)
    app.secret_key = _load_or_create_secret(os.path.join(app.config["INSTANCE_DIR"], "flask_secret.key"))
    app.config["AUDIT_KEY"] = _load_or_create_secret(os.path.join(app.config["INSTANCE_DIR"], "audit_hmac.key"))
    init_db(app.config["DB_PATH"])
    app.teardown_appcontext(close_db)

    @app.before_request
    def load_user_and_check_csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        g.user, g.sess = None, None
        sess = sessions.get(session.get("sid"))
        if sess:
            user = get_db().execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
            if user and not user["disabled"]:
                g.user, g.sess = user, sess
            else:
                sessions.destroy(session.get("sid"))
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            if not secrets.compare_digest(token, session["csrf"]):
                audit.log("csrf_check", "denied", details=f"{request.method} {request.path}")
                return render_template("error.html", code=400, message="Invalid or missing CSRF token."), 400

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if g.get("user") is not None:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def inject():
        return {"current_user": g.get("user"), "csrf_token": session.get("csrf", "")}

    @app.errorhandler(401)
    def unauthorized(_e):
        return redirect(url_for("main.login", next=request.path))

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, message="You are not allowed to do that."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, message="Not found."), 404

    @app.errorhandler(413)
    def too_large(_e):
        return render_template("error.html", code=413, message="File is larger than 10 MB."), 413

    from .views import bp
    app.register_blueprint(bp)
    return app
