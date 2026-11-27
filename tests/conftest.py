import os
import re
import sqlite3
import tempfile

import pytest

EVIDENCE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evidence")
PASSWORDS = {"admin": "Admin#Test2026", "alice": "Alice#Test2026", "bob": "Bob#Test2026xx",
             "carol": "Carol#Test2026", "mallory": "Mallory#Test26"}


@pytest.fixture(scope="session", autouse=True)
def _evidence_dir():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)


@pytest.fixture
def app(tmp_path):
    os.environ["SDMS_DATA_DIR"] = str(tmp_path / "data")
    os.environ["SDMS_INSTANCE_DIR"] = str(tmp_path / "instance")
    from sdms import create_app, services
    from sdms.db import get_db
    app = create_app({"TESTING": True})
    with app.app_context():
        db = get_db()
        for name, pw in PASSWORDS.items():
            services.create_user(db, name, pw, "admin" if name == "admin" else "user")
    yield app


class Client:
    """Thin wrapper around Flask's test client that handles login and CSRF tokens."""

    def __init__(self, app):
        self.app = app
        self.c = app.test_client()
        self.c.get("/login")

    @property
    def csrf(self):
        with self.c.session_transaction() as s:
            return s["csrf"]

    def login(self, user):
        r = self.c.post("/login", data={"username": user, "password": PASSWORDS[user], "csrf_token": self.csrf})
        assert r.status_code == 302, f"login failed for {user}"
        return self

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.csrf)
        return self.c.post(url, data=data, **kw)

    def upload(self, name, content):
        import io
        r = self.post("/documents/upload", data={"file": (io.BytesIO(content), name)},
                      content_type="multipart/form-data")
        assert r.status_code == 302
        return r.headers["Location"].rsplit("/", 1)[-1]


@pytest.fixture
def client(app):
    return lambda user=None: Client(app).login(user) if user else Client(app)


@pytest.fixture
def raw_db(app):
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()


class Evidence:
    """Collects a human-readable transcript of a test for the security testing report."""

    def __init__(self, name):
        self.path = os.path.join(EVIDENCE_DIR, f"{name}.txt")
        self.lines = []

    def __call__(self, *parts):
        line = " ".join(str(p) for p in parts)
        self.lines.append(line)
        print(line)

    def save(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.lines) + "\n")


@pytest.fixture
def evidence(request):
    ev = Evidence(re.sub(r"^test_", "", request.node.name))
    yield ev
    ev.save()
