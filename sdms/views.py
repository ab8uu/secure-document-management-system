import io
import re
import secrets
import time
from datetime import datetime

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.utils import secure_filename

from . import audit, crypto, services, sessions
from .authz import admin_required, authorize, login_required
from .db import get_db

bp = Blueprint("main", __name__)

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 5 * 60
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
# Dummy hash so a login for an unknown user costs the same as for a real one.
_DUMMY_HASH = crypto.hash_password(secrets.token_hex(16))


def _password_problem(pw):
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if pw.isalpha() or pw.isdigit():
        return "Password must mix letters with digits or symbols."
    return None


def _user_by_name(name):
    return get_db().execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


def _fmt(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "never"


bp.add_app_template_filter(_fmt, "ts")


# ======================================================================== auth
@bp.route("/")
def index():
    return redirect(url_for("main.documents") if g.user else url_for("main.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3-32 letters, digits, '.', '_' or '-'."
        elif password != request.form.get("confirm", ""):
            error = "Passwords do not match."
        else:
            error = _password_problem(password)
        if error is None and _user_by_name(username):
            error = "That username is taken."
        if error:
            flash(error, "error")
            return render_template("register.html"), 400
        user_id, recovery_key = services.create_user(get_db(), username, password)
        audit.log("register", actor={"id": user_id, "username": username})
        return render_template("recovery_key.html", username=username, recovery_key=recovery_key)
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = _user_by_name(username)
        now = time.time()
        if user is None:
            crypto.verify_password(_DUMMY_HASH, password)
            audit.log("login", "failure", details=f"unknown username '{username[:32]}'")
        elif user["disabled"]:
            audit.log("login", "denied", details="account disabled", actor=user)
        elif user["locked_until"] > now:
            audit.log("login", "denied", details="account locked", actor=user)
        elif not crypto.verify_password(user["password_hash"], password):
            fails = user["failed_logins"] + 1
            locked = now + LOCKOUT_SECONDS if fails >= MAX_FAILED_LOGINS else 0
            db.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                       (0 if locked else fails, locked, user["id"]))
            audit.log("login", "failure", details="bad password" + ("; account locked" if locked else ""), actor=user)
        else:
            x_priv, s_priv = services.unlock_keys(user, password)
            db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
            sessions.destroy(session.get("sid"))
            session.clear()                                   # prevent session fixation
            session["sid"] = sessions.create(user["id"], x_priv, s_priv)
            session["csrf"] = secrets.token_urlsafe(32)
            g.user = user
            audit.log("login", "success")
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("main.documents"))
        # One generic message for every failure: no username enumeration.
        flash("Invalid credentials, or the account is locked. Try again later.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit.log("logout")
    sessions.destroy(session.get("sid"))
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        user = _user_by_name(request.form.get("username", "").strip())
        new_pw = request.form.get("password", "")
        problem = _password_problem(new_pw)
        if problem:
            flash(problem, "error")
            return render_template("recover.html"), 400
        try:
            if user is None:
                raise crypto.IntegrityError
            services.recover_account(get_db(), user, request.form.get("recovery_key", ""), new_pw)
        except crypto.IntegrityError:
            audit.log("account_recovery", "failure", actor=user)
            flash("Recovery failed: username or recovery key is wrong.", "error")
            return render_template("recover.html"), 400
        sessions.destroy_user(user["id"])
        audit.log("account_recovery", "success", actor=user)
        flash("Password reset. Your documents are still accessible. Please log in.", "ok")
        return redirect(url_for("main.login"))
    return render_template("recover.html")


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        new_pw = request.form.get("new_password", "")
        if not crypto.verify_password(g.user["password_hash"], request.form.get("current_password", "")):
            audit.log("password_change", "failure", details="wrong current password")
            flash("Current password is wrong.", "error")
        elif (problem := _password_problem(new_pw)):
            flash(problem, "error")
        else:
            services.reseal_with_password(get_db(), g.user, g.sess["x_priv"], g.sess["sign_priv"], new_pw)
            audit.log("password_change")
            flash("Password changed.", "ok")
            return redirect(url_for("main.documents"))
    return render_template("password.html")


# ======================================================================== documents
@bp.route("/documents")
@login_required
def documents():
    db = get_db()
    rows = db.execute(
        "SELECT d.id, d.owner_id, d.current_version, d.created_at, g.role, g.expires_at, g.wrapped_dek,"
        " g.doc_id, g.user_id, u.username AS owner_name, v.name_ct, v.version, v.size"
        " FROM grants g JOIN documents d ON d.id = g.doc_id"
        " JOIN users u ON u.id = d.owner_id"
        " JOIN versions v ON v.doc_id = d.id AND v.version = d.current_version"
        " WHERE g.user_id = ? AND d.deleted = 0 ORDER BY d.created_at DESC",
        (g.user["id"],),
    ).fetchall()
    now = time.time()
    docs = []
    for r in rows:
        if r["expires_at"] is not None and r["expires_at"] < now:
            continue
        try:
            name = services.decrypt_name(services.get_dek(g.sess, r), r["id"], r)
        except crypto.IntegrityError:
            name = "[key unwrap failed]"
        docs.append({"id": r["id"], "name": name, "role": r["role"], "owner": r["owner_name"],
                     "version": r["current_version"], "size": r["size"], "created": r["created_at"],
                     "expires": r["expires_at"]})
    return render_template("documents.html", docs=docs)


def _read_upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return None, None
    name = secure_filename(f.filename) or "unnamed"
    return name, f.read()


@bp.route("/documents/upload", methods=["POST"])
@login_required
def upload():
    name, data = _read_upload()
    if not data:
        flash("Choose a non-empty file.", "error")
        return redirect(url_for("main.documents"))
    doc_id = services.upload(get_db(), g.user, g.sess, name, data)
    audit.log("doc_upload", doc_id=doc_id, details=f"{len(data)} bytes")
    flash("Uploaded and encrypted.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>")
@login_required
def document(doc_id):
    doc, grant = authorize(doc_id, "read")
    db = get_db()
    dek = services.get_dek(g.sess, grant)
    versions = []
    for v in db.execute(
        "SELECT v.*, u.username AS uploader FROM versions v JOIN users u ON u.id = v.uploader_id"
        " WHERE v.doc_id = ? ORDER BY v.version DESC", (doc_id,)
    ):
        versions.append({"version": v["version"], "name": services.decrypt_name(dek, doc_id, v),
                         "size": v["size"], "uploader": v["uploader"], "created": v["created_at"]})
    grants = []
    if grant["role"] == "owner":
        grants = db.execute(
            "SELECT g.role, g.granted_at, g.expires_at, u.username, u.id AS user_id FROM grants g"
            " JOIN users u ON u.id = g.user_id WHERE g.doc_id = ? ORDER BY g.role, u.username", (doc_id,)
        ).fetchall()
    audit.log("doc_view", doc_id=doc_id)
    return render_template("document.html", doc=doc, grant=grant, versions=versions, grants=grants,
                           verify=None)


@bp.route("/documents/<doc_id>/download")
@login_required
def download(doc_id):
    doc, grant = authorize(doc_id, "read")
    db = get_db()
    version = request.args.get("version", type=int) or doc["current_version"]
    v = services.get_version(db, doc_id, version)
    if v is None:
        abort(404)
    dek = services.get_dek(g.sess, grant)
    ok, reasons, pt = services.check_version(db, dek, doc_id, v)
    if not ok:
        audit.log("integrity_failure", "detected", doc_id=doc_id, details=f"v{version}: " + "; ".join(reasons))
        return render_template("error.html", code=409,
                               message="Download refused: this document failed its integrity check. "
                                       + " ".join(reasons)), 409
    name = services.decrypt_name(dek, doc_id, v)
    audit.log("doc_download", doc_id=doc_id, details=f"v{version}")
    # Decrypted in memory only; no plaintext temp file is ever written on the server.
    resp = send_file(io.BytesIO(pt), as_attachment=True, download_name=name,
                     mimetype="application/octet-stream")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.route("/documents/<doc_id>/verify", methods=["POST"])
@login_required
def verify(doc_id):
    doc, grant = authorize(doc_id, "read")
    db = get_db()
    dek = services.get_dek(g.sess, grant)
    results = []
    for v in db.execute("SELECT * FROM versions WHERE doc_id = ? ORDER BY version DESC", (doc_id,)):
        ok, reasons, _ = services.check_version(db, dek, doc_id, v)
        results.append({"version": v["version"], "ok": ok, "reasons": reasons})
    bad = [r for r in results if not r["ok"]]
    audit.log("integrity_check", "detected" if bad else "success", doc_id=doc_id,
              details="; ".join(f"v{r['version']}: {', '.join(r['reasons'])}" for r in bad) or None)
    flash("All versions passed the integrity check." if not bad else "Integrity check FAILED.",
          "ok" if not bad else "error")
    for r in results:
        flash(f"v{r['version']}: " + ("intact (GCM tag + hash + Ed25519 signature valid)"
                                       if r["ok"] else "; ".join(r["reasons"])), "ok" if r["ok"] else "error")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/versions", methods=["POST"])
@login_required
def new_version(doc_id):
    doc, grant = authorize(doc_id, "update")
    name, data = _read_upload()
    if not data:
        flash("Choose a non-empty file.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    version = services.add_version(get_db(), g.user, g.sess, doc, grant, name, data)
    audit.log("doc_new_version", doc_id=doc_id, details=f"v{version}, {len(data)} bytes")
    flash(f"Version {version} uploaded.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@login_required
def share(doc_id):
    doc, grant = authorize(doc_id, "share")
    db = get_db()
    target = _user_by_name(request.form.get("username", "").strip())
    role = request.form.get("role", "viewer")
    expires_at = None
    days = request.form.get("expires_days", "").strip()
    if days:
        try:
            expires_at = time.time() + float(days) * 86400
        except ValueError:
            flash("Expiry must be a number of days.", "error")
            return redirect(url_for("main.document", doc_id=doc_id))
    if target is None:
        flash("No such user.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    try:
        services.share(db, g.sess, doc, grant, target, role, expires_at)
    except services.ServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    audit.log("doc_share", doc_id=doc_id, target_user=target["username"],
              details=f"role={role}" + (f", expires={_fmt(expires_at)}" if expires_at else ""))
    flash(f"Shared with {target['username']} as {role}.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@login_required
def revoke(doc_id):
    doc, grant = authorize(doc_id, "share")
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (request.form.get("user_id", ""),)).fetchone()
    rotate = request.form.get("rotate") == "1"
    if target is None:
        abort(404)
    try:
        services.revoke(db, g.sess, doc, grant, target["id"], rotate)
    except services.ServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    audit.log("doc_revoke", doc_id=doc_id, target_user=target["username"],
              details="key rotated" if rotate else "grant removed")
    flash(f"Access revoked for {target['username']}" + (" and document key rotated." if rotate else "."), "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@login_required
def delete(doc_id):
    doc, _grant = authorize(doc_id, "delete")
    services.delete(get_db(), doc)
    audit.log("doc_delete", doc_id=doc_id)
    flash("Document deleted (ciphertext and all wrapped keys destroyed).", "ok")
    return redirect(url_for("main.documents"))


# ======================================================================== admin
def _suspicious(db):
    """Simple rules that separate unusual behaviour from normal use."""
    now = time.time()
    flags = []
    for r in db.execute(
        "SELECT actor_name, COUNT(*) n FROM audit_log WHERE outcome = 'denied' AND ts > ?"
        " AND actor_name IS NOT NULL GROUP BY actor_name HAVING n >= 3", (now - 3600,)
    ):
        flags.append(f"{r['actor_name']}: {r['n']} denied requests in the last hour (probing / IDOR attempts?)")
    for r in db.execute(
        "SELECT COALESCE(actor_name, details) who, COUNT(*) n FROM audit_log WHERE action = 'login'"
        " AND outcome = 'failure' AND ts > ? GROUP BY who HAVING n >= 3", (now - 3600,)
    ):
        flags.append(f"{r['who']}: {r['n']} failed logins in the last hour (password guessing?)")
    for r in db.execute(
        "SELECT actor_name, COUNT(*) n FROM audit_log WHERE action = 'doc_download' AND ts > ?"
        " GROUP BY actor_name HAVING n >= 20", (now - 600,)
    ):
        flags.append(f"{r['actor_name']}: {r['n']} downloads in 10 minutes (bulk exfiltration?)")
    for r in db.execute("SELECT COUNT(*) n FROM audit_log WHERE action = 'integrity_failure'"):
        if r["n"]:
            flags.append(f"{r['n']} integrity failure(s) recorded: stored data was modified outside the app")
    return flags


@bp.route("/admin")
@admin_required
def admin():
    db = get_db()
    users = db.execute(
        "SELECT u.*, (SELECT COUNT(*) FROM documents d WHERE d.owner_id = u.id AND d.deleted = 0) AS docs"
        " FROM users u ORDER BY u.username"
    ).fetchall()
    audit.log("admin_view_users")
    return render_template("admin.html", users=users, flags=_suspicious(db), now=time.time())


@bp.route("/admin/users/<user_id>/<action>", methods=["POST"])
@admin_required
def admin_user(user_id, action):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None or action not in ("disable", "enable", "unlock"):
        abort(404)
    if target["id"] == g.user["id"]:
        flash("You cannot change your own account here.", "error")
        return redirect(url_for("main.admin"))
    if action == "disable":
        db.execute("UPDATE users SET disabled = 1 WHERE id = ?", (user_id,))
        sessions.destroy_user(user_id)
    elif action == "enable":
        db.execute("UPDATE users SET disabled = 0 WHERE id = ?", (user_id,))
    else:
        db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user_id,))
    audit.log(f"admin_user_{action}", target_user=target["username"])
    flash(f"{target['username']}: {action} done.", "ok")
    return redirect(url_for("main.admin"))


@bp.route("/admin/audit")
@admin_required
def admin_audit():
    db = get_db()
    q, args = "SELECT * FROM audit_log WHERE 1=1", []
    for field in ("actor_name", "action", "outcome", "doc_id"):
        val = request.args.get(field, "").strip()
        if val:
            q += f" AND {field} = ?"
            args.append(val)
    q += " ORDER BY seq DESC LIMIT 500"
    rows = db.execute(q, args).fetchall()
    return render_template("audit.html", rows=rows, problems=None, args=request.args)


@bp.route("/admin/audit/verify", methods=["POST"])
@admin_required
def admin_audit_verify():
    db = get_db()
    problems = audit.verify_chain(db, current_app.config["AUDIT_KEY"], current_app.config["AUDIT_ANCHOR_PATH"])
    audit.log("audit_verify", "detected" if problems else "success",
              details=f"{len(problems)} problem(s)" if problems else None)
    rows = db.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT 500").fetchall()
    return render_template("audit.html", rows=rows, problems=problems, args={})
