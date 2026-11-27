"""Business logic for users and documents. Routes in views.py handle HTTP and
call authorize() first; functions here assume the caller is already authorised."""
import os
import secrets
import time
import uuid

from flask import current_app

from . import crypto

ROLES = ("owner", "editor", "viewer")


class ServiceError(Exception):
    pass


# ======================================================================== users
def create_user(db, username, password, role="user"):
    """Create a user with fresh key pairs. Returns the one-time recovery key."""
    user_id = str(uuid.uuid4())
    x_key, s_key = crypto.generate_user_keys()
    x_priv, s_priv = crypto.raw_private(x_key), crypto.raw_private(s_key)

    kek_salt = os.urandom(16)
    sealed = crypto.seal_private_keys(crypto.derive_kek(password, kek_salt), x_priv, s_priv, user_id)

    recovery_key = "-".join(secrets.token_hex(4) for _ in range(6))  # 192 bits, shown once
    recovery_salt = os.urandom(16)
    recovery_sealed = crypto.seal_private_keys(
        crypto.derive_kek(recovery_key, recovery_salt), x_priv, s_priv, user_id
    )
    db.execute(
        "INSERT INTO users (id, username, password_hash, role, kek_salt, sealed_keys,"
        " recovery_salt, recovery_sealed, x25519_pub, ed25519_pub, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (user_id, username, crypto.hash_password(password), role, kek_salt, sealed,
         recovery_salt, recovery_sealed, crypto.raw_public(x_key), crypto.raw_public(s_key),
         time.time()),
    )
    return user_id, recovery_key


def unlock_keys(user, password):
    kek = crypto.derive_kek(password, user["kek_salt"])
    return crypto.open_private_keys(kek, user["sealed_keys"], user["id"])


def reseal_with_password(db, user, x_priv, s_priv, new_password):
    kek_salt = os.urandom(16)
    sealed = crypto.seal_private_keys(crypto.derive_kek(new_password, kek_salt), x_priv, s_priv, user["id"])
    db.execute(
        "UPDATE users SET password_hash = ?, kek_salt = ?, sealed_keys = ?, failed_logins = 0,"
        " locked_until = 0 WHERE id = ?",
        (crypto.hash_password(new_password), kek_salt, sealed, user["id"]),
    )


def recover_account(db, user, recovery_key, new_password):
    """Reset a forgotten password using the recovery key. Documents stay readable."""
    kek = crypto.derive_kek(recovery_key.strip(), user["recovery_salt"])
    x_priv, s_priv = crypto.open_private_keys(kek, user["recovery_sealed"], user["id"])
    reseal_with_password(db, user, x_priv, s_priv, new_password)


# ======================================================================== blobs
def _blob_path(blob_id):
    return os.path.join(current_app.config["BLOB_DIR"], blob_id)


def _write_blob(data: bytes) -> str:
    blob_id = uuid.uuid4().hex
    tmp = _blob_path(blob_id) + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, _blob_path(blob_id))
    return blob_id


def _read_blob(blob_id) -> bytes:
    with open(_blob_path(blob_id), "rb") as fh:
        return fh.read()


def _remove_blob(blob_id):
    try:
        os.remove(_blob_path(blob_id))
    except FileNotFoundError:
        pass


def _content_aad(doc_id, version):
    return f"content|{doc_id}|{version}".encode()


def _name_aad(doc_id, version):
    return f"name|{doc_id}|{version}".encode()


# ======================================================================== documents
def _store_version(db, doc_id, version, dek, filename, data, uploader_id, sign_priv):
    ct = crypto.aead_encrypt(dek, data, _content_aad(doc_id, version))
    blob_id = _write_blob(ct)
    signature = crypto.sign(sign_priv, crypto.signing_message(doc_id, version, crypto.sha256(data)))
    db.execute(
        "INSERT INTO versions (doc_id, version, blob_id, name_ct, size, ct_sha256, signature,"
        " uploader_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (doc_id, version, blob_id,
         crypto.aead_encrypt(dek, filename.encode(), _name_aad(doc_id, version)),
         len(data), crypto.sha256(ct), signature, uploader_id, time.time()),
    )


def upload(db, user, sess, filename, data):
    doc_id = str(uuid.uuid4())
    dek = crypto.new_dek()
    db.execute("BEGIN")
    try:
        db.execute(
            "INSERT INTO documents (id, owner_id, current_version, created_at) VALUES (?, ?, 1, ?)",
            (doc_id, user["id"], time.time()),
        )
        _store_version(db, doc_id, 1, dek, filename, data, user["id"], sess["sign_priv"])
        db.execute(
            "INSERT INTO grants (doc_id, user_id, role, wrapped_dek, granted_by, granted_at)"
            " VALUES (?, ?, 'owner', ?, ?, ?)",
            (doc_id, user["id"], crypto.wrap_dek(user["x25519_pub"], dek, doc_id, user["id"]),
             user["id"], time.time()),
        )
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return doc_id


def get_dek(sess, grant):
    return crypto.unwrap_dek(sess["x_priv"], grant["wrapped_dek"], grant["doc_id"], grant["user_id"])


def add_version(db, user, sess, doc, grant, filename, data):
    dek = get_dek(sess, grant)
    version = doc["current_version"] + 1
    db.execute("BEGIN")
    try:
        _store_version(db, doc["id"], version, dek, filename, data, user["id"], sess["sign_priv"])
        db.execute("UPDATE documents SET current_version = ? WHERE id = ?", (version, doc["id"]))
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return version


def decrypt_name(dek, doc_id, version_row):
    try:
        return crypto.aead_decrypt(dek, version_row["name_ct"], _name_aad(doc_id, version_row["version"])).decode()
    except crypto.IntegrityError:
        return "[name failed integrity check]"


def check_version(db, dek, doc_id, v):
    """Full integrity check of one stored version. Returns (ok, reasons, plaintext)."""
    reasons = []
    try:
        ct = _read_blob(v["blob_id"])
    except FileNotFoundError:
        return False, ["stored file is missing"], None
    if crypto.sha256(ct) != v["ct_sha256"]:
        reasons.append("stored file hash differs from recorded hash")
    try:
        pt = crypto.aead_decrypt(dek, ct, _content_aad(doc_id, v["version"]))
    except crypto.IntegrityError:
        reasons.append("AES-GCM authentication tag invalid (ciphertext modified or substituted)")
        return False, reasons, None
    uploader = db.execute("SELECT ed25519_pub FROM users WHERE id = ?", (v["uploader_id"],)).fetchone()
    msg = crypto.signing_message(doc_id, v["version"], crypto.sha256(pt))
    if uploader is None or not crypto.verify_signature(uploader["ed25519_pub"], v["signature"], msg):
        reasons.append("uploader's Ed25519 signature does not match content")
    return not reasons, reasons, pt


def get_version(db, doc_id, version):
    return db.execute(
        "SELECT * FROM versions WHERE doc_id = ? AND version = ?", (doc_id, version)
    ).fetchone()


def share(db, owner_sess, doc, owner_grant, target, role, expires_at):
    if role not in ("editor", "viewer"):
        raise ServiceError("role must be editor or viewer")
    if target["id"] == owner_grant["user_id"]:
        raise ServiceError("you already own this document")
    if target["disabled"]:
        raise ServiceError("that account is disabled")
    dek = get_dek(owner_sess, owner_grant)
    wrapped = crypto.wrap_dek(target["x25519_pub"], dek, doc["id"], target["id"])
    db.execute(
        "INSERT INTO grants (doc_id, user_id, role, wrapped_dek, granted_by, granted_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(doc_id, user_id) DO UPDATE SET role = excluded.role,"
        " wrapped_dek = excluded.wrapped_dek, granted_by = excluded.granted_by,"
        " granted_at = excluded.granted_at, expires_at = excluded.expires_at",
        (doc["id"], target["id"], role, wrapped, owner_grant["user_id"], time.time(), expires_at),
    )


def revoke(db, owner_sess, doc, owner_grant, target_id, rotate):
    """Remove a grant. With rotate=True, re-encrypt every version under a new DEK so
    that a DEK the revoked user may have extracted earlier is useless."""
    if target_id == owner_grant["user_id"]:
        raise ServiceError("owner access cannot be revoked")
    if not rotate:
        db.execute("DELETE FROM grants WHERE doc_id = ? AND user_id = ?", (doc["id"], target_id))
        return
    old_dek = get_dek(owner_sess, owner_grant)
    new_dek = crypto.new_dek()
    versions = db.execute("SELECT * FROM versions WHERE doc_id = ?", (doc["id"],)).fetchall()
    new_blobs, old_blobs = [], []
    db.execute("BEGIN")
    try:
        db.execute("DELETE FROM grants WHERE doc_id = ? AND user_id = ?", (doc["id"], target_id))
        for v in versions:
            ok, reasons, pt = check_version(db, old_dek, doc["id"], v)
            if not ok:
                raise ServiceError(f"version {v['version']} failed integrity check; rotation aborted")
            name = crypto.aead_decrypt(old_dek, v["name_ct"], _name_aad(doc["id"], v["version"]))
            ct = crypto.aead_encrypt(new_dek, pt, _content_aad(doc["id"], v["version"]))
            blob_id = _write_blob(ct)
            new_blobs.append(blob_id)
            old_blobs.append(v["blob_id"])
            db.execute(
                "UPDATE versions SET blob_id = ?, ct_sha256 = ?, name_ct = ? WHERE doc_id = ? AND version = ?",
                (blob_id, crypto.sha256(ct),
                 crypto.aead_encrypt(new_dek, name, _name_aad(doc["id"], v["version"])),
                 doc["id"], v["version"]),
            )
        for gr in db.execute(
            "SELECT g.user_id, u.x25519_pub FROM grants g JOIN users u ON u.id = g.user_id WHERE g.doc_id = ?",
            (doc["id"],),
        ).fetchall():
            db.execute(
                "UPDATE grants SET wrapped_dek = ? WHERE doc_id = ? AND user_id = ?",
                (crypto.wrap_dek(gr["x25519_pub"], new_dek, doc["id"], gr["user_id"]), doc["id"], gr["user_id"]),
            )
        db.execute("UPDATE documents SET key_epoch = key_epoch + 1 WHERE id = ?", (doc["id"],))
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        for b in new_blobs:
            _remove_blob(b)
        raise
    for b in old_blobs:
        _remove_blob(b)


def delete(db, doc):
    """Crypto-shred: remove every wrapped DEK and every ciphertext file. Metadata rows
    are kept (marked deleted) so audit entries still resolve to a document id."""
    blobs = [r["blob_id"] for r in db.execute("SELECT blob_id FROM versions WHERE doc_id = ?", (doc["id"],))]
    db.execute("BEGIN")
    db.execute("DELETE FROM grants WHERE doc_id = ?", (doc["id"],))
    db.execute("UPDATE documents SET deleted = 1 WHERE id = ?", (doc["id"],))
    db.execute("COMMIT")
    for b in blobs:
        _remove_blob(b)
