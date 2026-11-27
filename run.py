"""Start the SDMS development server.

    python run.py            -> http://127.0.0.1:5000
    python run.py --https    -> https://127.0.0.1:5000 (self-signed certificate, Secure cookies on)
"""
import os
import sys

if "--https" in sys.argv:
    os.environ["SDMS_SECURE_COOKIES"] = "1"

from sdms import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    ssl = None
    if "--https" in sys.argv:
        from tools.make_cert import ensure_cert
        ssl = ensure_cert(app.config["INSTANCE_DIR"])
    # Bound to localhost only; debug mode is off so the Werkzeug debugger is never exposed.
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context=ssl)
