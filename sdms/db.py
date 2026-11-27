"""SQLite metadata store. Document contents are never stored here, only ciphertext
locations, hashes, signatures, access-control entries and wrapped keys."""
import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               TEXT PRIMARY KEY,
    username         TEXT UNIQUE NOT NULL,
    password_hash    TEXT NOT NULL,          -- Argon2id (PHC string)
    role             TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    kek_salt         BLOB NOT NULL,          -- salt for password -> KEK
    sealed_keys      BLOB NOT NULL,          -- X25519 + Ed25519 private keys under KEK
    recovery_salt    BLOB NOT NULL,
    recovery_sealed  BLOB NOT NULL,          -- same private keys under recovery-key KEK
    x25519_pub       BLOB NOT NULL,
    ed25519_pub      BLOB NOT NULL,
    failed_logins    INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL NOT NULL DEFAULT 0,
    disabled         INTEGER NOT NULL DEFAULT 0,
    created_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id               TEXT PRIMARY KEY,       -- random UUID
    owner_id         TEXT NOT NULL REFERENCES users(id),
    current_version  INTEGER NOT NULL,
    key_epoch        INTEGER NOT NULL DEFAULT 1,  -- bumped when the DEK is rotated
    created_at       REAL NOT NULL,
    deleted          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS versions (
    doc_id           TEXT NOT NULL REFERENCES documents(id),
    version          INTEGER NOT NULL,
    blob_id          TEXT NOT NULL,          -- random file name in blob storage
    name_ct          BLOB NOT NULL,          -- original filename, encrypted under the DEK
    size             INTEGER NOT NULL,
    ct_sha256        TEXT NOT NULL,          -- fast check of the stored file
    signature        BLOB NOT NULL,          -- Ed25519 by uploader over SHA-256 of plaintext;
                                             -- plaintext hash itself is not stored
    uploader_id      TEXT NOT NULL REFERENCES users(id),
    created_at       REAL NOT NULL,
    PRIMARY KEY (doc_id, version)
);

CREATE TABLE IF NOT EXISTS grants (
    doc_id           TEXT NOT NULL REFERENCES documents(id),
    user_id          TEXT NOT NULL REFERENCES users(id),
    role             TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    wrapped_dek      BLOB NOT NULL,
    granted_by       TEXT NOT NULL,
    granted_at       REAL NOT NULL,
    expires_at       REAL,                   -- NULL = no expiry
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               REAL NOT NULL,
    actor_id         TEXT,
    actor_name       TEXT,
    action           TEXT NOT NULL,
    outcome          TEXT NOT NULL,
    doc_id           TEXT,
    target_user      TEXT,
    ip               TEXT,
    details          TEXT,
    prev_hash        TEXT NOT NULL,
    entry_hash       TEXT NOT NULL,
    mac              TEXT NOT NULL
);

-- Defence in depth: the application never needs to change or remove audit rows.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def connect(path):
    conn = sqlite3.connect(path, isolation_level=None)  # explicit transactions
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.close()
