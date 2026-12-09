import os

os.environ.setdefault("ADMIN_KEY", "test-admin-key")
os.environ.setdefault("DEMO_PASSWORD", "demo")
ADMIN = {"Authorization": "Bearer " + os.environ["ADMIN_KEY"]}

import pytest  # noqa: E402

BASE = "http://127.0.0.1:8100"


@pytest.fixture(scope="session")
def client(tmp_path_factory):
    """One running app for every HTTP test: the MCP session manager can only be started once per process."""
    os.environ["ISOLATION"] = "inproc"
    os.environ["AUDIT_DB"] = str(tmp_path_factory.mktemp("app") / "audit.db")
    from fastapi.testclient import TestClient

    from gateway import app as appmod
    with TestClient(appmod.app, base_url=BASE, follow_redirects=False) as c:
        yield c
