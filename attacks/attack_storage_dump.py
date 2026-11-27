"""Scenario 3 live demo: act as an attacker who has copied data/ (blobs + database).

    python attacks/attack_storage_dump.py
Only for use against your own local SDMS instance.
"""
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

print("=== Blob storage (data/blobs) ===")
for name in sorted(os.listdir(os.path.join(DATA, "blobs"))):
    blob = open(os.path.join(DATA, "blobs", name), "rb").read()
    printable = sum(32 <= b < 127 for b in blob) / max(len(blob), 1)
    print(f"{name}  {len(blob):6} bytes  printable={printable:.0%}  head={blob[:24].hex()}")

db = sqlite3.connect(os.path.join(DATA, "sdms.db"))
print("\n=== Database: what the attacker can read ===")
for u in db.execute("SELECT username, role, substr(password_hash,1,30) FROM users"):
    print("user", u)
for d in db.execute("SELECT d.id, u.username, d.current_version, d.created_at FROM documents d JOIN users u ON u.id=d.owner_id"):
    print("document", d)
for g in db.execute("SELECT g.doc_id, u.username, g.role FROM grants g JOIN users u ON u.id=g.user_id"):
    print("grant", g)
for v in db.execute("SELECT doc_id, version, size, hex(substr(name_ct,1,16)) FROM versions"):
    print("version (filename encrypted)", v)

needle = (sys.argv[1] if len(sys.argv) > 1 else "CONFIDENTIAL").encode()
hits = [n for n in os.listdir(os.path.join(DATA, "blobs"))
        if needle in open(os.path.join(DATA, "blobs", n), "rb").read()]
dump = "\n".join(db.iterdump()).encode()
print(f"\nSearch for plaintext {needle!r}: blobs={hits or 'none'}  database={'FOUND' if needle in dump else 'none'}")
print("Conclusion: contents and filenames are unreadable; sizes, timestamps, owners and sharing graph are visible.")
