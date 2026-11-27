"""Central authorisation policy.

Model: RBAC for system functions (admin / user) + DAC for documents
(per-document grants with roles owner / editor / viewer).

Every document route calls authorize() on the server before doing anything,
regardless of what the UI shows. Denials return 404 (not 403) so that a user
cannot learn whether a document id exists, and every denial is audited.
"""
import time
from functools import wraps

from flask import abort, g

from . import audit
from .db import get_db

DOC_PERMISSIONS = {
    "read":   {"owner", "editor", "viewer"},   # view metadata, download, verify integrity
    "update": {"owner", "editor"},             # upload a new version
    "share":  {"owner"},                       # grant / revoke access
    "delete": {"owner"},
}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            abort(401)
        if g.user["role"] != "admin":
            audit.log("admin_access", "denied", details=f"attempted {view.__name__}")
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def authorize(doc_id, action):
    """Return (document, grant) if g.user may perform `action` on `doc_id`; else 404."""
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id = ? AND deleted = 0", (doc_id,)).fetchone()
    grant = None
    if doc is not None:
        grant = db.execute(
            "SELECT * FROM grants WHERE doc_id = ? AND user_id = ?", (doc_id, g.user["id"])
        ).fetchone()
    reason = None
    if doc is None:
        reason = "no such document"
    elif grant is None:
        reason = "no grant"
    elif grant["expires_at"] is not None and grant["expires_at"] < time.time():
        reason = "grant expired"
    elif grant["role"] not in DOC_PERMISSIONS[action]:
        reason = f"role {grant['role']} cannot {action}"
    if reason:
        audit.log(f"doc_{action}", "denied", doc_id=doc_id, details=reason)
        abort(404)
    return doc, grant
