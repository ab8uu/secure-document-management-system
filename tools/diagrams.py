"""Render the report diagrams (SVG -> PNG via headless Edge) into docs/diagrams/."""
import os

from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "diagrams")
os.makedirs(OUT, exist_ok=True)

STYLE = """
<style>
 body{margin:0;background:#fff;font-family:'Segoe UI',Arial,sans-serif}
 text{font-family:'Segoe UI',Arial,sans-serif;fill:#1d2330}
 .t{font-size:15px;font-weight:600} .s{font-size:12px;fill:#475467} .h{font-size:13px;font-weight:700;fill:#b42318}
 .box{fill:#f5f8ff;stroke:#2457c5;stroke-width:1.5}
 .store{fill:#f6fef9;stroke:#067647;stroke-width:1.5}
 .secret{fill:#fffaeb;stroke:#b54708;stroke-width:1.5}
 .user{fill:#f9fafb;stroke:#475467;stroke-width:1.5}
 .tb{fill:none;stroke:#b42318;stroke-width:2;stroke-dasharray:8 5}
 .a{stroke:#344054;stroke-width:1.6;fill:none;marker-end:url(#ar)}
 .al{font-size:11.5px;fill:#344054}
</style>
<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
<path d="M0,0 L10,5 L0,10 z" fill="#344054"/></marker></defs>
"""

ARCH = """
<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="640">""" + STYLE + """
<rect class="tb" x="250" y="20" width="830" height="600" rx="10"/>
<text class="h" x="262" y="42">Trust boundary 2: SDMS server host</text>
<rect class="tb" x="20" y="20" width="200" height="600" rx="10"/>
<text class="h" x="32" y="42">Trust boundary 1: client</text>

<rect class="user" x="40" y="80" width="160" height="80" rx="8"/><text class="t" x="58" y="108">User browser</text>
<text class="s" x="58" y="128">owner / editor / viewer</text><text class="s" x="58" y="146">HTTPS + session cookie</text>
<rect class="user" x="40" y="200" width="160" height="70" rx="8"/><text class="t" x="58" y="230">Admin browser</text>
<text class="s" x="58" y="250">accounts + audit only</text>

<rect class="box" x="290" y="70" width="300" height="230" rx="8"/>
<text class="t" x="305" y="95">Flask web layer (views.py)</text>
<text class="s" x="305" y="118">• CSRF check on every POST</text>
<text class="s" x="305" y="136">• Security headers (CSP, no-store, DENY)</text>
<text class="s" x="305" y="154">• Argon2id login + lockout</text>
<text class="s" x="305" y="172">• Session id cookie (HttpOnly, SameSite)</text>
<rect class="box" x="305" y="190" width="270" height="95" rx="6"/>
<text class="t" x="318" y="212">Authorization (authz.py)</text>
<text class="s" x="318" y="232">RBAC: admin / user</text>
<text class="s" x="318" y="250">DAC grants: owner / editor / viewer</text>
<text class="s" x="318" y="268">deny = 404 + audit entry</text>

<rect class="secret" x="290" y="330" width="300" height="110" rx="8"/>
<text class="t" x="305" y="355">Session store (RAM only)</text>
<text class="s" x="305" y="377">unlocked X25519 + Ed25519 private keys</text>
<text class="s" x="305" y="395">per-session CSRF token</text>
<text class="s" x="305" y="413">15 min idle / 8 h absolute timeout</text>

<rect class="box" x="290" y="470" width="300" height="120" rx="8"/>
<text class="t" x="305" y="495">Crypto service (crypto.py, services.py)</text>
<text class="s" x="305" y="517">AES-256-GCM per-document DEK</text>
<text class="s" x="305" y="535">X25519 ECIES key wrapping, HKDF-SHA256</text>
<text class="s" x="305" y="553">Ed25519 signatures, SHA-256</text>
<text class="s" x="305" y="571">pyca/cryptography + argon2-cffi</text>

<rect class="store" x="680" y="70" width="370" height="150" rx="8"/>
<text class="t" x="695" y="95">data/sdms.db  (SQLite, metadata)</text>
<text class="s" x="695" y="117">users: Argon2id hash, sealed private keys, public keys</text>
<text class="s" x="695" y="135">documents, versions: encrypted names, hashes, signatures</text>
<text class="s" x="695" y="153">grants: role, expiry, DEK wrapped per user</text>
<text class="s" x="695" y="171">audit_log: hash chain + HMAC, append-only triggers</text>
<text class="s" x="695" y="195">NO plaintext, NO usable keys</text>

<rect class="store" x="680" y="410" width="370" height="90" rx="8"/>
<text class="t" x="695" y="435">data/blobs/  (file storage)</text>
<text class="s" x="695" y="457">one file per version, random 128-bit name</text>
<text class="s" x="695" y="475">nonce || AES-GCM ciphertext || tag</text>

<rect class="secret" x="680" y="250" width="370" height="110" rx="8"/>
<text class="t" x="695" y="275">instance/  (secrets, separate directory)</text>
<text class="s" x="695" y="297">audit_hmac.key - MAC key for audit entries</text>
<text class="s" x="695" y="315">audit_anchor.json - latest entry hash (+MAC)</text>
<text class="s" x="695" y="333">flask_secret.key - cookie signing key</text>

<path class="a" d="M200,115 L290,115"/>
<path class="a" d="M200,235 L290,235"/>
<path class="a" d="M440,300 L440,330"/>
<path class="a" d="M440,440 L440,470"/>
<path class="a" d="M590,145 L680,145"/><text class="al" x="600" y="137">SQL (params)</text>
<path class="a" d="M590,530 C640,530 640,455 680,455"/><text class="al" x="598" y="555">ciphertext only</text>
<path class="a" d="M590,250 C640,250 640,305 680,305"/><text class="al" x="600" y="242">audit HMAC</text>
</svg>"""

KEYS = """
<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="520">""" + STYLE + """
<rect class="user" x="30" y="40" width="190" height="60" rx="8"/><text class="t" x="48" y="66">User password</text>
<text class="s" x="48" y="86">never stored</text>
<rect class="user" x="30" y="150" width="190" height="60" rx="8"/><text class="t" x="48" y="176">Recovery key</text>
<text class="s" x="48" y="196">192-bit, shown once</text>

<rect class="secret" x="300" y="40" width="210" height="60" rx="8"/><text class="t" x="316" y="66">KEK (password)</text>
<text class="s" x="316" y="86">Argon2id(pw, salt) 64 MiB</text>
<rect class="secret" x="300" y="150" width="210" height="60" rx="8"/><text class="t" x="316" y="176">KEK (recovery)</text>
<text class="s" x="316" y="196">Argon2id(rk, salt2)</text>

<rect class="box" x="590" y="80" width="230" height="90" rx="8"/><text class="t" x="606" y="106">User private keys</text>
<text class="s" x="606" y="126">X25519 (decrypt) + Ed25519 (sign)</text>
<text class="s" x="606" y="144">stored sealed with AES-GCM</text>
<text class="s" x="606" y="160">unlocked into RAM at login</text>

<rect class="box" x="590" y="260" width="230" height="90" rx="8"/><text class="t" x="606" y="286">Document DEK</text>
<text class="s" x="606" y="306">random 256-bit, one per document</text>
<text class="s" x="606" y="324">stored only wrapped, once per</text>
<text class="s" x="606" y="340">user with a grant (ECIES)</text>

<rect class="store" x="880" y="260" width="190" height="90" rx="8"/><text class="t" x="896" y="286">Document blob</text>
<text class="s" x="896" y="306">AES-256-GCM</text>
<text class="s" x="896" y="324">AAD = doc id | version</text>

<rect class="store" x="880" y="85" width="190" height="80" rx="8"/><text class="t" x="896" y="111">Signature</text>
<text class="s" x="896" y="131">Ed25519 over</text>
<text class="s" x="896" y="149">doc|version|SHA-256(pt)</text>

<rect class="user" x="300" y="400" width="210" height="80" rx="8"/><text class="t" x="316" y="426">Recipient public key</text>
<text class="s" x="316" y="446">X25519, stored in clear</text>
<text class="s" x="316" y="464">used when owner shares</text>

<path class="a" d="M220,70 L300,70"/><path class="a" d="M220,180 L300,180"/>
<path class="a" d="M510,70 L590,110"/><text class="al" x="520" y="78">decrypts</text>
<path class="a" d="M510,180 L590,145"/>
<path class="a" d="M705,170 L705,260"/><text class="al" x="712" y="220">X25519 unwraps DEK</text>
<path class="a" d="M820,305 L880,305"/><text class="al" x="826" y="296">encrypts</text>
<path class="a" d="M510,440 C620,440 620,350 650,350"/><text class="al" x="300" y="390">share = wrap DEK for recipient</text>
<path class="a" d="M820,125 L880,125"/><text class="al" x="826" y="116">signs</text>
</svg>"""

THREAT = """
<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="470">""" + STYLE + """
<rect class="tb" x="20" y="20" width="250" height="430" rx="10"/><text class="h" x="32" y="42">Untrusted: Internet / client</text>
<rect class="tb" x="300" y="20" width="360" height="430" rx="10"/><text class="h" x="312" y="42">Trusted: application process</text>
<rect class="tb" x="690" y="20" width="390" height="430" rx="10"/><text class="h" x="702" y="42">Semi-trusted: storage at rest</text>

<rect class="user" x="45" y="70" width="200" height="56" rx="8"/><text class="t" x="60" y="95">Outsider</text><text class="s" x="60" y="114">guessing, CSRF, sniffing</text>
<rect class="user" x="45" y="150" width="200" height="56" rx="8"/><text class="t" x="60" y="175">Malicious user</text><text class="s" x="60" y="194">IDOR, privilege misuse</text>
<rect class="user" x="45" y="230" width="200" height="56" rx="8"/><text class="t" x="60" y="255">Revoked collaborator</text><text class="s" x="60" y="274">keeps old keys/copies</text>
<rect class="user" x="45" y="310" width="200" height="56" rx="8"/><text class="t" x="60" y="335">Curious administrator</text><text class="s" x="60" y="354">reads others' documents</text>

<rect class="box" x="325" y="70" width="310" height="300" rx="8"/>
<text class="t" x="340" y="96">Mitigations at boundary 1</text>
<text class="s" x="340" y="122">Argon2id + 5-try lockout, generic errors</text>
<text class="s" x="340" y="142">CSRF tokens, SameSite=Strict, CSP</text>
<text class="s" x="340" y="162">TLS (--https), Secure cookies</text>
<text class="s" x="340" y="182">authorize() on every request, 404 on deny</text>
<text class="s" x="340" y="202">grant expiry + revoke + key rotation</text>
<text class="s" x="340" y="222">admin role has no document grants/keys</text>
<text class="s" x="340" y="242">every denial audited, alert rules</text>
<text class="s" x="340" y="262">downloads as attachment, no temp files</text>
<text class="t" x="340" y="300">Assets</text>
<text class="s" x="340" y="322">document contents + names, DEKs,</text>
<text class="s" x="340" y="340">private keys, passwords, audit trail</text>

<rect class="user" x="710" y="70" width="350" height="56" rx="8"/><text class="t" x="725" y="95">Storage / backup thief</text><text class="s" x="725" y="114">copies data/ folder</text>
<rect class="user" x="710" y="150" width="350" height="56" rx="8"/><text class="t" x="725" y="175">Insider with file access</text><text class="s" x="725" y="194">edits blobs or audit rows</text>
<rect class="store" x="710" y="230" width="350" height="140" rx="8"/>
<text class="t" x="725" y="256">Mitigations at boundary 2</text>
<text class="s" x="725" y="280">ciphertext only; names encrypted; keys wrapped</text>
<text class="s" x="725" y="300">GCM tag + AAD + Ed25519 detect tampering</text>
<text class="s" x="725" y="320">audit hash chain + HMAC (key in instance/)</text>
<text class="s" x="725" y="340">anchor file detects truncation</text>
<text class="s" x="725" y="360">append-only triggers block casual edits</text>
<path class="a" d="M245,98 L325,140"/><path class="a" d="M245,178 L325,180"/><path class="a" d="M245,258 L325,220"/><path class="a" d="M245,338 L325,240"/>
<path class="a" d="M710,180 L635,200"/>
</svg>"""

with sync_playwright() as p:
    b = p.chromium.launch(channel="msedge")
    page = b.new_page(device_scale_factor=2)
    for name, svg in (("architecture", ARCH), ("key_hierarchy", KEYS), ("threat_model", THREAT)):
        page.set_content(f"<html><body>{svg}</body></html>")
        page.locator("svg").screenshot(path=os.path.join(OUT, name + ".png"))
        print("saved", name)
    b.close()
