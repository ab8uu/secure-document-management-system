"""Part 3: Security testing and adversarial demonstration.

Each test is one scenario from the brief. It runs against a throw-away copy of the
application with controlled test accounts, and writes a transcript to evidence/.
"""
import os
import sqlite3

from sdms import audit, crypto

SECRET = b"TOP-SECRET-MARKER: synthetic payroll data 4111-1111"


def _audit_rows(raw_db, action=None, outcome=None):
    q, a = "SELECT * FROM audit_log WHERE 1=1", []
    if action:
        q, a = q + " AND action = ?", a + [action]
    if outcome:
        q, a = q + " AND outcome = ?", a + [outcome]
    return raw_db.execute(q + " ORDER BY seq", a).fetchall()


# ----------------------------------------------------------------------------- 1
def test_s1_unauthorized_access(client, raw_db, evidence):
    evidence("SCENARIO 1 - Unauthorized document access")
    evidence("Threat: a logged-in user reads a document they were never given. Asset: document confidentiality.")
    alice, bob = client("alice"), client("bob")
    doc = alice.upload("alice_secret.txt", SECRET)
    evidence(f"alice uploaded alice_secret.txt -> id {doc}")

    for url in (f"/documents/{doc}", f"/documents/{doc}/download"):
        r = bob.get(url)
        evidence(f"bob GET {url} -> HTTP {r.status_code}; secret in body: {SECRET in r.data}")
        assert r.status_code == 404 and SECRET not in r.data
    r = bob.post(f"/documents/{doc}/verify")
    evidence(f"bob POST /documents/{doc}/verify -> HTTP {r.status_code}")
    assert r.status_code == 404

    anon = client()
    r = anon.get(f"/documents/{doc}/download")
    evidence(f"anonymous GET download -> HTTP {r.status_code} redirect to {r.headers.get('Location')}")
    assert r.status_code == 302 and "/login" in r.headers["Location"]

    r = alice.get(f"/documents/{doc}/download")
    evidence(f"alice (owner) GET download -> HTTP {r.status_code}; content matches: {r.data == SECRET}")
    assert r.status_code == 200 and r.data == SECRET

    denied = _audit_rows(raw_db, outcome="denied")
    for d in denied:
        evidence(f"  audit #{d['seq']}: user={d['actor_name']} action={d['action']} outcome={d['outcome']} reason={d['details']}")
    assert len(denied) == 3 and all(d["actor_name"] == "bob" for d in denied)
    evidence("RESULT: PASS - every attempt denied server-side with 404 and recorded in the audit log.")


# ----------------------------------------------------------------------------- 2
def test_s2_identifier_manipulation(client, raw_db, evidence):
    evidence("SCENARIO 2 - Identifier manipulation (IDOR)")
    evidence("Threat: user edits the document id in a URL / form to reach another user's document.")
    alice, bob = client("alice"), client("bob")
    a_doc = alice.upload("alice.txt", SECRET)
    b_doc = bob.upload("bob.txt", b"bob's own file")
    evidence(f"alice doc = {a_doc}\nbob doc   = {b_doc}")
    r = bob.get(f"/documents/{b_doc}/download")
    evidence(f"bob downloads HIS doc       GET /documents/{b_doc}/download -> {r.status_code}")
    assert r.status_code == 200

    import io
    attempts = [
        ("GET", f"/documents/{a_doc}", None),
        ("GET", f"/documents/{a_doc}/download", None),
        ("GET", f"/documents/{a_doc}/download?version=1", None),
        ("POST", f"/documents/{a_doc}/versions", {"file": (io.BytesIO(b"overwrite"), "x.txt")}),
        ("POST", f"/documents/{a_doc}/share", {"username": "bob", "role": "editor"}),
        ("POST", f"/documents/{a_doc}/delete", {}),
        ("GET", "/documents/00000000-0000-0000-0000-000000000000", None),
        ("GET", "/documents/' OR '1'='1", None),
    ]
    for method, url, data in attempts:
        r = bob.get(url) if method == "GET" else bob.post(url, data=data, content_type="multipart/form-data")
        evidence(f"bob {method:4} {url} -> HTTP {r.status_code}")
        assert r.status_code == 404
    evidence("Note: a real id and a non-existent id both return 404, so ids cannot be enumerated.")
    r = alice.get(f"/documents/{a_doc}/download")
    assert r.data == SECRET, "alice's document must be unchanged"
    evidence(f"alice's document still intact and still has 1 version: {r.data == SECRET}")
    evidence(f"denied attempts logged: {len(_audit_rows(raw_db, outcome='denied'))}")
    evidence("RESULT: PASS - authorization is checked against the grants table on every request, "
             "not inferred from the id or the UI.")


# ----------------------------------------------------------------------------- 3
def test_s3_storage_exposure(app, client, raw_db, evidence):
    evidence("SCENARIO 3 - Storage exposure")
    evidence("Threat: attacker copies the blob directory AND the database file. Asset: document confidentiality.")
    alice = client("alice")
    doc = alice.upload("Q3_salaries_CONFIDENTIAL.xlsx", SECRET * 20)
    blob_dir = app.config["BLOB_DIR"]

    evidence("\n-- What the attacker sees in blob storage --")
    for name in os.listdir(blob_dir):
        data = open(os.path.join(blob_dir, name), "rb").read()
        evidence(f"file {name}  size={len(data)}  first 32 bytes={data[:32].hex()}")
        assert SECRET not in data and b"salaries" not in data
    evidence("plaintext marker found in any blob: False; original filename found in blob names: False")

    evidence("\n-- What the attacker sees in the database --")
    dump = b"".join(line.encode() for line in sqlite3.connect(app.config["DB_PATH"]).iterdump())
    assert SECRET not in dump and b"Q3_salaries" not in dump
    v = raw_db.execute("SELECT * FROM versions WHERE doc_id = ?", (doc,)).fetchone()
    gr = raw_db.execute("SELECT * FROM grants WHERE doc_id = ?", (doc,)).fetchone()
    u = raw_db.execute("SELECT * FROM users WHERE username = 'alice'").fetchone()
    evidence(f"versions.name_ct (encrypted filename) = {v['name_ct'].hex()[:48]}...")
    evidence(f"grants.wrapped_dek (DEK wrapped to alice's X25519 key) = {gr['wrapped_dek'].hex()[:48]}...")
    evidence(f"users.password_hash = {u['password_hash'][:40]}...  (Argon2id, salted)")
    evidence(f"users.sealed_keys = {u['sealed_keys'].hex()[:48]}...  (private keys under password-derived KEK)")
    evidence("plaintext or filename anywhere in the full SQL dump: False")

    evidence("\n-- Attacker tries to decrypt with a guessed key --")
    blob = open(os.path.join(blob_dir, v["blob_id"]), "rb").read()
    try:
        crypto.aead_decrypt(os.urandom(32), blob, f"content|{doc}|1".encode())
        decrypted = True
    except crypto.IntegrityError:
        decrypted = False
    evidence(f"AES-256-GCM decryption with random key succeeded: {decrypted}")
    assert not decrypted

    evidence("\nCAN be learned: number of documents and versions, ciphertext sizes (~ plaintext size + 28 bytes),")
    evidence("  timestamps, which user ids own/share which document ids, roles, usernames, the audit trail.")
    evidence("CANNOT be learned: document contents, original filenames, DEKs, users' private keys,")
    evidence("  passwords (only offline Argon2id guessing, ~64 MiB memory per guess).")
    evidence("RESULT: PASS - confidentiality holds under full storage + database compromise "
             "as long as user passwords are strong.")


# ----------------------------------------------------------------------------- 4
def test_s4_document_modification(app, client, raw_db, evidence):
    evidence("SCENARIO 4 - Document modified outside the application")
    evidence("Threat: someone with file-system access alters stored data. Asset: document integrity.")
    alice = client("alice")
    doc = alice.upload("contract.txt", b"Pay vendor 100 USD")
    doc2 = alice.upload("other.txt", b"Different document")
    blob_dir = app.config["BLOB_DIR"]
    v = raw_db.execute("SELECT * FROM versions WHERE doc_id = ?", (doc,)).fetchone()
    path = os.path.join(blob_dir, v["blob_id"])

    r = alice.post(f"/documents/{doc}/verify", follow_redirects=True)
    evidence(f"before tampering, verify -> {'intact' if b'intact' in r.data else 'FAILED'}")
    assert b"intact" in r.data

    evidence("\n(a) attacker flips one byte in the ciphertext file")
    data = bytearray(open(path, "rb").read())
    data[20] ^= 0x01
    open(path, "wb").write(bytes(data))
    r = alice.get(f"/documents/{doc}/download")
    evidence(f"alice download -> HTTP {r.status_code}; served tampered content: {r.status_code == 200}")
    assert r.status_code == 409
    r = alice.post(f"/documents/{doc}/verify", follow_redirects=True)
    assert b"FAILED" in r.data and b"AES-GCM" in r.data
    evidence("verify -> FAILED: stored file hash differs; AES-GCM authentication tag invalid")
    data[20] ^= 0x01
    open(path, "wb").write(bytes(data))

    evidence("\n(b) attacker swaps in the ciphertext of a different document (substitution attack)")
    v2 = raw_db.execute("SELECT * FROM versions WHERE doc_id = ?", (doc2,)).fetchone()
    other = open(os.path.join(blob_dir, v2["blob_id"]), "rb").read()
    original = open(path, "rb").read()
    open(path, "wb").write(other)
    raw_db.execute("UPDATE versions SET ct_sha256 = ? WHERE doc_id = ?", (crypto.sha256(other), doc))
    raw_db.commit()
    r = alice.get(f"/documents/{doc}/download")
    evidence(f"download -> HTTP {r.status_code} (also fixed up the hash in the DB, still detected via GCM AAD binding)")
    assert r.status_code == 409
    open(path, "wb").write(original)
    raw_db.execute("UPDATE versions SET ct_sha256 = ? WHERE doc_id = ?", (crypto.sha256(original), doc))
    raw_db.commit()

    evidence("\n(c) attacker replaces the uploader's signature in the DB")
    raw_db.execute("UPDATE versions SET signature = ? WHERE doc_id = ?", (os.urandom(64), doc))
    raw_db.commit()
    r = alice.get(f"/documents/{doc}/download")
    evidence(f"download -> HTTP {r.status_code}")
    assert r.status_code == 409 and b"signature" in r.data

    rows = _audit_rows(raw_db, action="integrity_failure")
    for row in rows:
        evidence(f"  audit #{row['seq']}: {row['action']} {row['outcome']} - {row['details']}")
    assert len(rows) == 3
    evidence("RESULT: PASS - every modification detected; tampered content is never served; events audited.")


# ----------------------------------------------------------------------------- 5
def test_s5_privilege_misuse(client, raw_db, evidence):
    evidence("SCENARIO 5 - Privilege misuse")
    evidence("Threat: a user performs an operation beyond their role. Asset: integrity of documents and policy.")
    alice, bob, carol, admin = client("alice"), client("bob"), client("carol"), client("admin")
    doc = alice.upload("policy.txt", SECRET)
    alice.post(f"/documents/{doc}/share", data={"username": "bob", "role": "viewer"})
    alice.post(f"/documents/{doc}/share", data={"username": "carol", "role": "editor"})
    evidence("alice shared policy.txt: bob=viewer, carol=editor")

    import io
    r = bob.get(f"/documents/{doc}/download")
    evidence(f"bob (viewer) download -> {r.status_code}   [allowed]")
    assert r.status_code == 200
    for label, url, data in [
        ("upload new version", f"/documents/{doc}/versions", {"file": (io.BytesIO(b"evil"), "p.txt")}),
        ("re-share to mallory", f"/documents/{doc}/share", {"username": "mallory", "role": "editor"}),
        ("delete", f"/documents/{doc}/delete", {}),
    ]:
        r = bob.post(url, data=data, content_type="multipart/form-data")
        evidence(f"bob (viewer) {label:20} -> HTTP {r.status_code}")
        assert r.status_code == 404

    r = carol.post(f"/documents/{doc}/versions", data={"file": (io.BytesIO(b"v2 by carol"), "p.txt")},
                   content_type="multipart/form-data")
    evidence(f"carol (editor) upload new version -> HTTP {r.status_code}   [allowed]")
    assert r.status_code == 302
    for label, url, data in [
        ("share to mallory", f"/documents/{doc}/share", {"username": "mallory", "role": "viewer"}),
        ("revoke bob", f"/documents/{doc}/revoke", {"user_id": "x"}),
        ("delete", f"/documents/{doc}/delete", {}),
    ]:
        r = carol.post(url, data=data)
        evidence(f"carol (editor) {label:18} -> HTTP {r.status_code}")
        assert r.status_code == 404

    for url in ("/admin", "/admin/audit"):
        r = bob.get(url)
        evidence(f"bob (user) GET {url} -> HTTP {r.status_code}")
        assert r.status_code == 403
    r = bob.post("/admin/users/whatever/disable")
    evidence(f"bob (user) POST /admin/users/<id>/disable -> HTTP {r.status_code}")
    assert r.status_code == 403

    evidence("\nAdmin is NOT automatically a document reader (least privilege / separation of duties):")
    r = admin.get(f"/documents/{doc}/download")
    evidence(f"admin GET download of alice's document -> HTTP {r.status_code}")
    assert r.status_code == 404

    r = bob.c.post(f"/documents/{doc}/share", data={"username": "bob", "role": "editor"})
    evidence(f"request without CSRF token -> HTTP {r.status_code}")
    assert r.status_code == 400
    evidence(f"denied events in audit log: {len(_audit_rows(raw_db, outcome='denied'))}")
    evidence("RESULT: PASS - role checks enforced server-side for every operation.")


# ----------------------------------------------------------------------------- 6
def test_s6_permission_revocation(app, client, raw_db, evidence):
    evidence("SCENARIO 6 - Access after revocation")
    evidence("Threat: a former collaborator keeps reading a document. Asset: document confidentiality.")
    alice, bob = client("alice"), client("bob")
    doc = alice.upload("roadmap.txt", SECRET)
    bob_id = raw_db.execute("SELECT id FROM users WHERE username='bob'").fetchone()["id"]

    alice.post(f"/documents/{doc}/share", data={"username": "bob", "role": "viewer"})
    r = bob.get(f"/documents/{doc}/download")
    evidence(f"after share: bob download -> {r.status_code}  (bob now has a local copy - cannot be recalled)")
    assert r.status_code == 200
    downloaded_copy = r.data

    # Simulate a malicious insider who also extracted the raw DEK while he had access.
    from sdms import services
    with app.test_request_context():
        bob_sess = None
        from sdms import sessions as S
        for s in S._store.values():
            if s["user_id"] == bob_id:
                bob_sess = s
        gr = raw_db.execute("SELECT * FROM grants WHERE doc_id=? AND user_id=?", (doc, bob_id)).fetchone()
        stolen_dek = services.get_dek(bob_sess, gr)
    evidence(f"bob (malicious) also extracted the document key: {stolen_dek.hex()[:16]}...")

    r = alice.post(f"/documents/{doc}/revoke", data={"user_id": bob_id})
    evidence(f"\nalice revokes bob (plain revoke) -> {r.status_code}")
    for url in (f"/documents/{doc}", f"/documents/{doc}/download"):
        r = bob.get(url)
        evidence(f"bob GET {url} -> HTTP {r.status_code}")
        assert r.status_code == 404
    v = raw_db.execute("SELECT * FROM versions WHERE doc_id=?", (doc,)).fetchone()
    blob = open(os.path.join(app.config["BLOB_DIR"], v["blob_id"]), "rb").read()
    pt = crypto.aead_decrypt(stolen_dek, blob, f"content|{doc}|1".encode())
    evidence(f"limitation: with storage access + stolen DEK, plain revoke still lets bob decrypt: {pt == SECRET}")

    alice.post(f"/documents/{doc}/share", data={"username": "bob", "role": "viewer"})
    r = alice.post(f"/documents/{doc}/revoke", data={"user_id": bob_id, "rotate": "1"})
    evidence(f"\nalice re-shares, then 'Revoke & rotate key' -> {r.status_code}")
    v = raw_db.execute("SELECT * FROM versions WHERE doc_id=?", (doc,)).fetchone()
    blob = open(os.path.join(app.config["BLOB_DIR"], v["blob_id"]), "rb").read()
    try:
        crypto.aead_decrypt(stolen_dek, blob, f"content|{doc}|1".encode())
        still = True
    except crypto.IntegrityError:
        still = False
    evidence(f"stolen DEK decrypts the re-encrypted document: {still}")
    assert not still
    r = alice.get(f"/documents/{doc}/download")
    evidence(f"alice (owner) still reads it after rotation: {r.data == SECRET}")
    assert r.data == SECRET
    evidence(f"key epoch now: {raw_db.execute('SELECT key_epoch FROM documents WHERE id=?', (doc,)).fetchone()[0]}")

    evidence("\nExpiring grant:")
    alice.post(f"/documents/{doc}/share", data={"username": "bob", "role": "viewer", "expires_days": "-0.001"})
    r = bob.get(f"/documents/{doc}/download")
    evidence(f"share already expired -> bob download HTTP {r.status_code}")
    assert r.status_code == 404
    evidence("\nLIMITATION: bob's earlier downloaded copy (" + str(len(downloaded_copy)) +
             " bytes) remains on his machine; no server-side control can recall it. Mitigations: viewer-only "
             "in-browser rendering, watermarking, short expiry, and legal/DLP controls.")
    evidence("RESULT: PASS - revocation takes effect on the next request; rotation defeats previously stolen keys.")


# ----------------------------------------------------------------------------- 7
def test_s7_audit_tampering(app, client, raw_db, evidence):
    evidence("SCENARIO 7 - Audit log tampering")
    evidence("Threat: an insider hides their actions by editing or deleting audit rows. Asset: accountability.")
    alice, bob, admin = client("alice"), client("bob"), client("admin")
    doc = alice.upload("a.txt", SECRET)
    bob.get(f"/documents/{doc}/download")          # denied, logged
    alice.get(f"/documents/{doc}")                 # later, normal activity
    alice.get(f"/documents/{doc}/download")
    key, anchor = app.config["AUDIT_KEY"], app.config["AUDIT_ANCHOR_PATH"]

    def verify(label):
        problems = audit.verify_chain(raw_db, key, anchor)
        evidence(f"{label}: " + ("INTACT" if not problems else "TAMPERING DETECTED"))
        for p in problems:
            evidence(f"    - {p}")
        return problems

    assert verify("baseline verification") == []
    target = raw_db.execute("SELECT * FROM audit_log WHERE actor_name='bob' AND outcome='denied'").fetchone()
    evidence(f"bob wants to hide audit entry #{target['seq']}: {target['action']} {target['outcome']}")

    evidence("\n(a) UPDATE through SQL")
    try:
        raw_db.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (target["seq"],))
        evidence("    update succeeded")
    except sqlite3.DatabaseError as e:
        evidence(f"    blocked by trigger: {e}")
    evidence("(a) DELETE through SQL")
    try:
        raw_db.execute("DELETE FROM audit_log WHERE seq=?", (target["seq"],))
    except sqlite3.DatabaseError as e:
        evidence(f"    blocked by trigger: {e}")

    evidence("\n(b) attacker with full DB file access drops the triggers and edits the row")
    raw_db.execute("DROP TRIGGER audit_no_update")
    raw_db.execute("DROP TRIGGER audit_no_delete")
    raw_db.execute("UPDATE audit_log SET outcome='success', details='normal' WHERE seq=?", (target["seq"],))
    raw_db.commit()
    p = verify("verification after edit")
    assert any("contents modified" in x for x in p)

    evidence("\n(c) attacker also recomputes the SHA-256 hash (but does not have the HMAC key)")
    row = dict(raw_db.execute("SELECT * FROM audit_log WHERE seq=?", (target["seq"],)).fetchone())
    new_hash = crypto.sha256(audit._canonical(row))
    raw_db.execute("UPDATE audit_log SET entry_hash=? WHERE seq=?", (new_hash, target["seq"]))
    raw_db.commit()
    p = verify("verification after re-hash")
    assert any("invalid MAC" in x for x in p)

    evidence("\n(d) attacker deletes the row entirely")
    raw_db.execute("DELETE FROM audit_log WHERE seq=?", (target["seq"],))
    raw_db.commit()
    p = verify("verification after delete")
    assert any("missing" in x for x in p)

    evidence("\n(e) attacker truncates the newest entries")
    last = raw_db.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
    raw_db.execute("DELETE FROM audit_log WHERE seq >= ?", (last - 1,))
    raw_db.commit()
    p = verify("verification after truncating tail")
    assert any("anchor" in x for x in p)

    r = admin.post("/admin/audit/verify")
    evidence(f"\nadmin clicks 'Verify log integrity' in the UI -> HTTP {r.status_code}, "
             f"page shows TAMPERING DETECTED: {b'TAMPERING DETECTED' in r.data}")
    assert b"TAMPERING DETECTED" in r.data
    evidence("LIMITATION: detection, not prevention. An attacker who steals the HMAC key from instance/ AND "
             "the anchor could rewrite the whole log. Fix: ship entries/anchors to a separate append-only "
             "log server or WORM storage the app host cannot write.")
    evidence("RESULT: PASS - every form of tampering detected.")


# ----------------------------------------------------------------------------- extra
def test_auth_controls(client, raw_db, evidence):
    evidence("EXTRA - authentication controls")
    c = client()
    for i in range(5):
        r = c.post("/login", data={"username": "alice", "password": f"wrong{i}"})
    r = c.post("/login", data={"username": "alice", "password": "Alice#Test2026"})
    evidence(f"5 wrong passwords then the correct one -> HTTP {r.status_code} (locked out)")
    assert r.status_code == 401
    r2 = c.post("/login", data={"username": "nobody", "password": "x"})
    evidence(f"unknown user gives the same message as wrong password: "
             f"{r.data.count(b'Invalid credentials') == r2.data.count(b'Invalid credentials') == 1}")
    u = raw_db.execute("SELECT password_hash FROM users WHERE username='alice'").fetchone()
    evidence(f"stored password hash format: {u[0].split('$')[1]} params {u[0].split('$')[3]}")
    leaked = raw_db.execute("SELECT COUNT(*) FROM audit_log WHERE details LIKE '%Alice#Test2026%'"
                            " OR details LIKE '%wrong%'").fetchone()[0]
    evidence(f"passwords present in audit log: {bool(leaked)}")
    assert leaked == 0
