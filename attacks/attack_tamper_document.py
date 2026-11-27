"""Scenario 4 live demo: modify a stored document outside the application.

    python attacks/attack_tamper_document.py <document-id>            # flip one byte
    python attacks/attack_tamper_document.py <document-id> --restore  # undo it
Then use "Verify integrity" or "Download" in the web app to see the detection.
Only for use against your own local SDMS instance.
"""
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

if len(sys.argv) < 2:
    sys.exit(__doc__)
doc_id = sys.argv[1]
db = sqlite3.connect(os.path.join(DATA, "sdms.db"))
row = db.execute("SELECT blob_id FROM versions WHERE doc_id=? ORDER BY version DESC LIMIT 1", (doc_id,)).fetchone()
if row is None:
    sys.exit("no such document")
path = os.path.join(DATA, "blobs", row[0])
data = bytearray(open(path, "rb").read())
data[len(data) // 2] ^= 0x01        # flipping twice restores the original
open(path, "wb").write(bytes(data))
print(("Restored" if "--restore" in sys.argv else "Tampered with") + f" {path} (flipped bit at offset {len(data) // 2})")
