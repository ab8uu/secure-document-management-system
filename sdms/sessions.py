"""Server-side session store.

The browser cookie (signed by Flask) holds only a random session id. The user's
unlocked private keys and CSRF token live in this process's memory and are
discarded on logout, on timeout, or when the server restarts. They are never
written to disk, the database or logs.
"""
import secrets
import threading
import time

IDLE_TIMEOUT = 15 * 60
ABSOLUTE_TIMEOUT = 8 * 60 * 60

_lock = threading.Lock()
_store = {}


def create(user_id, x_priv, sign_priv):
    sid = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        _store[sid] = {
            "user_id": user_id,
            "x_priv": x_priv,
            "sign_priv": sign_priv,
            "csrf": secrets.token_urlsafe(32),
            "created": now,
            "seen": now,
        }
    return sid


def get(sid):
    if not sid:
        return None
    now = time.time()
    with _lock:
        s = _store.get(sid)
        if s is None:
            return None
        if now - s["seen"] > IDLE_TIMEOUT or now - s["created"] > ABSOLUTE_TIMEOUT:
            del _store[sid]
            return None
        s["seen"] = now
        return s


def destroy(sid):
    with _lock:
        _store.pop(sid, None)


def destroy_user(user_id):
    """Kill every session of a user (used when an admin disables an account)."""
    with _lock:
        for sid in [k for k, v in _store.items() if v["user_id"] == user_id]:
            del _store[sid]
