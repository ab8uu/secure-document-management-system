"""Tamper-evident audit trail.

Each entry stores the hash of the previous entry (a hash chain) and an HMAC of its
own hash under a key that lives in the instance/ directory, not in the database.
Someone who can only write to the database cannot forge a valid MAC, so any edit,
deletion, insertion or reordering is detected by verify_chain().

The latest (seq, hash) is also written to an anchor file outside the database so
that truncating the newest entries ("delete the tail") is detected as well.

Passwords, keys and document contents are never passed to this module.
"""
import json
import time

from flask import current_app, g, request

from . import crypto
from .db import get_db

GENESIS = "0" * 64


def _canonical(row: dict) -> bytes:
    fields = ("seq", "ts", "actor_id", "actor_name", "action", "outcome",
              "doc_id", "target_user", "ip", "details", "prev_hash")
    return json.dumps({k: row[k] for k in fields}, sort_keys=True, separators=(",", ":")).encode()


def _write_anchor(seq, entry_hash, key):
    anchor = {"seq": seq, "hash": entry_hash}
    anchor["mac"] = crypto.hmac_sha256(key, json.dumps(anchor, sort_keys=True).encode())
    with open(current_app.config["AUDIT_ANCHOR_PATH"], "w") as fh:
        json.dump(anchor, fh)


def log(action, outcome="success", doc_id=None, target_user=None, details=None, actor=None):
    actor = actor or getattr(g, "user", None)
    db = get_db()
    key = current_app.config["AUDIT_KEY"]
    try:
        ip = request.remote_addr
    except RuntimeError:
        ip = None
    db.execute("BEGIN IMMEDIATE")  # serialise writers so the chain stays linear
    try:
        last = db.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        row = {
            "seq": (last["seq"] + 1) if last else 1,
            "ts": round(time.time(), 3),
            "actor_id": actor["id"] if actor else None,
            "actor_name": actor["username"] if actor else None,
            "action": action,
            "outcome": outcome,
            "doc_id": doc_id,
            "target_user": target_user,
            "ip": ip,
            "details": details,
            "prev_hash": last["entry_hash"] if last else GENESIS,
        }
        row["entry_hash"] = crypto.sha256(_canonical(row))
        row["mac"] = crypto.hmac_sha256(key, row["entry_hash"].encode())
        db.execute(
            "INSERT INTO audit_log (seq, ts, actor_id, actor_name, action, outcome, doc_id,"
            " target_user, ip, details, prev_hash, entry_hash, mac)"
            " VALUES (:seq, :ts, :actor_id, :actor_name, :action, :outcome, :doc_id,"
            " :target_user, :ip, :details, :prev_hash, :entry_hash, :mac)",
            row,
        )
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    _write_anchor(row["seq"], row["entry_hash"], key)


def verify_chain(db, key, anchor_path):
    """Return a list of human-readable problems; an empty list means the log is intact."""
    problems = []
    prev_hash, expected_seq = GENESIS, 1
    last_seq, last_hash = 0, GENESIS
    for r in db.execute("SELECT * FROM audit_log ORDER BY seq"):
        row = dict(r)
        if row["seq"] != expected_seq:
            problems.append(f"entries {expected_seq}..{row['seq'] - 1} are missing (deleted)")
        if row["prev_hash"] != prev_hash:
            problems.append(f"entry {row['seq']}: chain broken (prev_hash does not match previous entry)")
        if crypto.sha256(_canonical(row)) != row["entry_hash"]:
            problems.append(f"entry {row['seq']}: contents modified (hash mismatch)")
        if not crypto.constant_time_eq(crypto.hmac_sha256(key, row["entry_hash"].encode()), row["mac"]):
            problems.append(f"entry {row['seq']}: invalid MAC (forged or re-hashed)")
        prev_hash, expected_seq = row["entry_hash"], row["seq"] + 1
        last_seq, last_hash = row["seq"], row["entry_hash"]

    try:
        with open(anchor_path) as fh:
            anchor = json.load(fh)
        mac = anchor.pop("mac")
        if not crypto.constant_time_eq(crypto.hmac_sha256(key, json.dumps(anchor, sort_keys=True).encode()), mac):
            problems.append("anchor file MAC invalid")
        elif anchor["seq"] != last_seq:
            problems.append(
                f"log ends at entry {last_seq} but anchor records entry {anchor['seq']} "
                "(newest entries removed)"
            )
        elif anchor["hash"] != last_hash:
            problems.append(f"latest entry {last_seq} does not match the hash recorded in the anchor")
    except FileNotFoundError:
        if last_seq:
            problems.append("anchor file missing")
    return problems
