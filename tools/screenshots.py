"""Capture demonstration screenshots from a running local SDMS (python run.py, freshly seeded).

    pip install playwright      (uses the installed Microsoft Edge; no browser download)
    python tools/screenshots.py

Writes PNGs to screenshots/. It runs the attack scripts, so reset the demo data afterwards
(delete data/ and instance/, then run seed.py).
"""
import html
import os
import subprocess
import sys

from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "screenshots")
BASE = "http://127.0.0.1:5000"
PW = {"admin": "Admin#Demo2026", "alice": "Alice#Demo2026", "bob": "Bob#Demo2026xx", "carol": "Carol#Demo2026"}
os.makedirs(OUT, exist_ok=True)


def caption(page, text):
    page.evaluate(
        """t => { const d = document.createElement('div'); d.textContent = t;
        d.style.cssText = 'background:#fff3c4;color:#5c4400;padding:8px 24px;font:13px Consolas,monospace;border-bottom:1px solid #e0c96b';
        document.body.prepend(d); }""", text)


def shot(page, name, text=None):
    caption(page, text or f"URL: {page.url}")
    page.screenshot(path=os.path.join(OUT, name + ".png"), full_page=True)
    print("saved", name)


def login(browser, user):
    ctx = browser.new_context(viewport={"width": 1200, "height": 700}, bypass_csp=True, accept_downloads=True)
    p = ctx.new_page()
    p.goto(BASE + "/login")
    p.fill("input[name=username]", user)
    p.fill("input[name=password]", PW[user])
    p.click("form button")
    return p


def terminal(page, name, title, cmd):
    out = subprocess.run([sys.executable] + cmd, cwd=ROOT, capture_output=True, text=True).stdout
    page.set_content(f"<body style='margin:0;background:#0c0c0c'><pre style='color:#cccccc;font:13px Consolas,monospace;"
                     f"padding:16px;white-space:pre-wrap'><span style='color:#6a9955'>PS&gt; python {html.escape(' '.join(cmd))}"
                     f"</span>\n{html.escape(out)}</pre></body>")
    page.screenshot(path=os.path.join(OUT, name + ".png"), full_page=True)
    print("saved", name)
    return out


def doc_id_of(page):
    return page.url.rstrip("/").rsplit("/", 1)[-1]


with sync_playwright() as pw:
    b = pw.chromium.launch(channel="msedge")
    anon = b.new_context(viewport={"width": 1200, "height": 700}).new_page()
    anon.goto(BASE + "/login")
    shot(anon, "01_login")

    alice = login(b, "alice")
    alice.click("text=alice_salaries_Q3.txt")
    private_doc = doc_id_of(alice)
    alice.goto(BASE + "/documents")
    alice.set_input_files("input[type=file]", files=[{"name": "project_budget_2026.txt", "mimeType": "text/plain",
                          "buffer": b"CONFIDENTIAL project budget (synthetic test data)\nLine 1: 5000\n"}])
    alice.click("text=Encrypt & upload")
    shared_doc = doc_id_of(alice)
    for user, role in (("bob", "viewer"), ("carol", "editor")):
        alice.fill("form[action$='/share'] input[name=username]", user)
        alice.select_option("form[action$='/share'] select", role)
        alice.click("form[action$='/share'] button")
    shot(alice, "02_document_owner_view")
    alice.goto(BASE + "/documents")
    shot(alice, "03_documents_list")

    bob = login(b, "bob")
    shot(bob, "04_bob_shared_with_me")
    bob.goto(f"{BASE}/documents/{shared_doc}")
    shot(bob, "05_viewer_view_no_share_controls")
    # Scenario 1 + 2: bob edits the id in the URL to alice's private document
    bob.goto(f"{BASE}/documents/{private_doc}")
    shot(bob, "06_s1_s2_idor_denied")
    # Scenario 5: user opens the admin console
    bob.goto(BASE + "/admin")
    shot(bob, "07_s5_user_opens_admin_denied")

    # Scenario 6: revoke bob, then bob retries
    alice.goto(f"{BASE}/documents/{shared_doc}")
    alice.click("tr:has-text('bob') >> text=Revoke & rotate key")
    shot(alice, "08_s6_owner_revokes_and_rotates")
    bob.goto(f"{BASE}/documents/{shared_doc}/download")
    shot(bob, "09_s6_bob_after_revocation_denied")

    # Scenario 4: tamper with stored ciphertext
    term = b.new_context(viewport={"width": 1000, "height": 400}).new_page()
    terminal(term, "10_s4_tamper_script", "", ["attacks/attack_tamper_document.py", shared_doc])
    alice.goto(f"{BASE}/documents/{shared_doc}")
    alice.click("text=Verify integrity")
    shot(alice, "11_s4_verify_detects_tampering")
    alice.goto(f"{BASE}/documents/{shared_doc}/download")
    shot(alice, "12_s4_download_refused")
    subprocess.run([sys.executable, "attacks/attack_tamper_document.py", shared_doc, "--restore"], cwd=ROOT)
    alice.goto(f"{BASE}/documents/{shared_doc}")
    alice.click("text=Verify integrity")
    shot(alice, "13_s4_after_restore_intact")

    # Scenario 3: storage exposure
    terminal(term, "14_s3_storage_dump", "", ["attacks/attack_storage_dump.py"])

    # Admin view + Scenario 7
    admin = login(b, "admin")
    admin.goto(BASE + "/admin")
    shot(admin, "15_admin_alerts_and_users")
    admin.goto(f"{BASE}/documents/{private_doc}")
    shot(admin, "16_admin_cannot_read_documents")
    admin.goto(BASE + "/admin/audit")
    admin.click("text=Verify log integrity")
    shot(admin, "17_s7_audit_verified_intact")
    terminal(term, "18_s7_audit_tamper_script", "", ["attacks/attack_tamper_audit.py"])
    admin.goto(BASE + "/admin/audit")
    admin.click("text=Verify log integrity")
    shot(admin, "19_s7_audit_tampering_detected")
    b.close()
