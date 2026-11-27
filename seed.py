"""Create controlled test accounts and sample documents for demos.

All credentials below are FAKE test data for a local demo; they protect nothing real.
Run once on an empty data/ directory:   python seed.py
"""
import sys

from sdms import create_app
from sdms import services, sessions
from sdms.db import get_db

TEST_USERS = [
    ("admin", "Admin#Demo2026", "admin"),
    ("alice", "Alice#Demo2026", "user"),
    ("bob",   "Bob#Demo2026xx", "user"),
    ("carol", "Carol#Demo2026", "user"),
]

app = create_app()
with app.app_context():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        sys.exit("data/ already has users; delete data/ and instance/ to reseed.")
    from sdms import audit
    print("Test accounts (fake credentials, demo only):")
    for name, pw, role in TEST_USERS:
        uid, rk = services.create_user(db, name, pw, role)
        audit.log("register", details="seed script", actor={"id": uid, "username": name})
        print(f"  {name:6} / {pw:16} role={role:5} recovery key={rk}")

    alice = db.execute("SELECT * FROM users WHERE username = 'alice'").fetchone()
    bob = db.execute("SELECT * FROM users WHERE username = 'bob'").fetchone()
    xa, sa = services.unlock_keys(alice, "Alice#Demo2026")
    sess = sessions.get(sessions.create(alice["id"], xa, sa))
    doc_id = services.upload(db, alice, sess, "alice_salaries_Q3.txt",
                             b"CONFIDENTIAL - Q3 salary review (synthetic test data)\nEmployee A: 100\nEmployee B: 120\n")
    audit.log("doc_upload", doc_id=doc_id, details="seed script", actor=alice)
    xb, sb = services.unlock_keys(bob, "Bob#Demo2026xx")
    bsess = sessions.get(sessions.create(bob["id"], xb, sb))
    bdoc = services.upload(db, bob, bsess, "bob_project_plan.txt",
                           b"Bob's project plan (synthetic test data)\nMilestone 1: design\n")
    audit.log("doc_upload", doc_id=bdoc, details="seed script", actor=bob)
    print(f"\nSample documents: alice -> {doc_id}\n                  bob   -> {bdoc}")
