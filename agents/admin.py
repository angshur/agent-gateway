"""The admin key the demo scripts use: ADMIN_KEY, or the one the server saved to data/admin.key."""
import os
from pathlib import Path


def admin_headers() -> dict:
    key = os.getenv("ADMIN_KEY") or (Path("data/admin.key").read_text().strip() if Path("data/admin.key").exists() else "")
    if not key:
        raise SystemExit("No admin key: start the server once (make serve) or set ADMIN_KEY.")
    return {"Authorization": f"Bearer {key}"}
