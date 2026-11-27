# SDMS — Secure Document Management System

CS3002 Information Security semester project. A web application to upload, store, share,
version and delete confidential documents, where:

- every document is encrypted with its own AES-256-GCM key before it touches disk;
- that key is wrapped separately for each authorised user with their X25519 public key, so
  **only users with a grant, and not administrators or someone who steals the server's storage, can decrypt**;
- every version is signed with the uploader's Ed25519 key, and modification is detected on download;
- access is checked on the server on every request (RBAC for system roles + per-document DAC grants);
- owners can share with an expiry, revoke, and optionally rotate the document key on revoke;
- every security-relevant action goes into a hash-chained, HMAC-protected, append-only audit log.

## Setup (Windows, macOS or Linux, Python 3.11+)

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python seed.py          # creates test accounts + two sample documents (prints recovery keys)
python run.py           # http://127.0.0.1:5000
# or: python run.py --https   (self-signed certificate, Secure cookies)
```

### Test accounts (fake demo credentials, created by `seed.py`)

| Username | Password         | Role  |
|----------|------------------|-------|
| admin    | `Admin#Demo2026` | admin |
| alice    | `Alice#Demo2026` | user  |
| bob      | `Bob#Demo2026xx` | user  |
| carol    | `Carol#Demo2026` | user  |

To reset everything: stop the server, delete the `data/` and `instance/` folders, run `python seed.py` again.

## Security tests (Part 3)

```bash
python -m pytest -v tests
```

Each of the seven scenarios from the brief is one test in `tests/test_security.py`, and each writes a
transcript to `evidence/`. Tests run on a temporary copy of the app, not on your demo data.

| Scenario | Test | Live demo script |
|---|---|---|
| 1 Unauthorized access | `test_s1_unauthorized_access` | log in as bob, open alice's document URL |
| 2 Identifier manipulation | `test_s2_identifier_manipulation` | edit the id in the URL |
| 3 Storage exposure | `test_s3_storage_exposure` | `python attacks/attack_storage_dump.py` |
| 4 Document modification | `test_s4_document_modification` | `python attacks/attack_tamper_document.py <doc-id>` |
| 5 Privilege misuse | `test_s5_privilege_misuse` | bob opens `/admin` |
| 6 Permission revocation | `test_s6_permission_revocation` | share, revoke, retry |
| 7 Audit tampering | `test_s7_audit_tampering` | `python attacks/attack_tamper_audit.py` then Admin → Verify |

## Project layout

```
sdms/
  __init__.py   app factory, CSRF check, security headers, secret loading
  crypto.py     all cryptography (wrappers around pyca/cryptography and argon2-cffi)
  db.py         SQLite schema (metadata only) incl. append-only triggers on the audit log
  services.py   user keys, encrypt/decrypt, versions, sharing, revocation/rotation, crypto-shredding
  authz.py      central authorisation policy (RBAC + per-document grants)
  audit.py      hash-chained + HMAC audit log and verifier
  sessions.py   server-side session store holding unlocked keys in memory only
  views.py      HTTP routes
tests/          security test suite (Part 3)
attacks/        attacker scripts for live demonstrations against your own local instance
data/           (generated) sdms.db + blobs/ - ciphertext only
instance/       (generated) Flask secret, audit HMAC key, audit anchor - kept apart from data/
```

## Third-party components

| Component | Use | Licence |
|---|---|---|
| [Flask](https://flask.palletsprojects.com/) 3.1 | web framework, signed session cookie | BSD-3 |
| [pyca/cryptography](https://cryptography.io/) 50 | AES-GCM, X25519, Ed25519, HKDF, HMAC, SHA-256, TLS certificate | Apache-2.0 / BSD |
| [argon2-cffi](https://argon2-cffi.readthedocs.io/) 25 | Argon2id password hashing and key derivation | MIT |
| [pytest](https://pytest.org/) 9 | test runner | MIT |
| SQLite (Python standard library) | metadata database | public domain |

No cryptographic algorithm is implemented in this project; `sdms/crypto.py` only composes library primitives.
