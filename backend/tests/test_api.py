import asyncio
import hashlib

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app import main, security, worker
from app.models import Base, User


@pytest.fixture
def client(tmp_path, monkeypatch, request):
    engine = create_async_engine("sqlite+aiosqlite:///" + (tmp_path / "test.sqlite3").as_posix(), poolclass=NullPool)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    for module in (main, security, worker):
        monkeypatch.setattr(module, "Session", session_factory)
    monkeypatch.setattr(main.settings, "quarantine", tmp_path / "quarantine")
    monkeypatch.setattr(main.settings, "inline_jobs", True)
    main.login_limits.clear()

    async def seed():
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        if getattr(request, "param", False):
            return
        async with session_factory() as session:
            session.add(User(username="analyst", password_hash=security.passwords.hash("password-for-test"), role="analyst"))
            await session.commit()

    asyncio.run(seed())
    with TestClient(main.app, base_url="http://localhost", client=("127.0.0.1", 50000)) as test_client:
        yield test_client
    asyncio.run(engine.dispose())


def login(client):
    response = client.post("/api/auth/login", json={"username": "analyst", "password": "password-for-test"})
    assert response.status_code == 200
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_upload_cache_and_job(client):
    content = b"// Harmless fixture https://example.test/catalog\n"
    files = {"file": ("fixture.js", content)}
    assert client.post("/api/samples", files=files).status_code == 401
    headers = login(client)
    response = client.post("/api/samples", files=files, headers=headers)
    assert response.status_code == 200
    uploaded = response.json()
    digest = hashlib.sha256(content).hexdigest()
    assert uploaded["sha256"] == digest
    assert not uploaded["cached"]
    assert (main.settings.quarantine / digest).read_bytes() == content
    assert client.get(f"/api/jobs/{uploaded['job_id']}", headers=headers).json()["status"] == "complete"
    report = client.get(f"/api/samples/{digest}/static", headers=headers).json()
    assert report["indicators"]["url"] == ["https://example.test/catalog"]
    duplicate = client.post("/api/samples", files=files, headers=headers).json()
    assert duplicate["cached"]
    assert "job_id" not in duplicate
    rerun = client.post(f"/api/samples/{digest}/reanalyze", headers=headers).json()
    assert rerun["job_id"] != uploaded["job_id"]
    assert client.get(f"/api/jobs/{rerun['job_id']}", headers=headers).json()["status"] == "complete"


def test_rejects_binary_masquerading_as_script(client):
    response = client.post("/api/samples", headers=login(client), files={"file": ("bad.js", b"\x7f\x00\xff")})
    assert response.status_code == 415


def test_rejects_oversize_sample(client, monkeypatch):
    monkeypatch.setattr(main.settings, "max_upload_bytes", 16)
    response = client.post("/api/samples", headers=login(client), files={"file": ("test.js", b"x" * 17)})
    assert response.status_code == 413


def test_reanalysis_preserves_prior_report(client, monkeypatch):
    headers = login(client)
    uploaded = client.post(
        "/api/samples", headers=headers, files={"file": ("fixture.js", b"// harmless report fixture")},
    ).json()
    base = f"/api/samples/{uploaded['sha256']}"
    first_id = uploaded["job_id"]
    first = client.get(f"{base}/reports/{first_id}", headers=headers).json()
    original = worker.inspect_sample

    def updated_scan(*args):
        return original(*args) | {"test_revision": 2}

    monkeypatch.setattr(worker, "inspect_sample", updated_scan)
    second_id = client.post(f"{base}/reanalyze", headers=headers).json()["job_id"]
    listed = client.get(f"{base}/reports", headers=headers).json()["reports"]
    assert [report["id"] for report in listed] == [second_id, first_id]
    assert client.get(f"{base}/reports/{first_id}", headers=headers).json() == first
    second = client.get(f"{base}/reports/{second_id}", headers=headers).json()
    assert second["analysis"]["test_revision"] == 2


@pytest.mark.parametrize("client", [True], indirect=True)
def test_local_first_account_setup(client):
    credentials = {"username": "admin", "password": "local-account-password"}
    assert client.get("/api/setup").json() == {"required": True}
    assert client.post("/api/setup", json=credentials, headers={"Origin": "http://foreign.test"}).status_code == 403
    assert client.post("/api/setup", json=credentials, headers={"Origin": "null"}).status_code == 403
    assert client.post("/api/setup", json={**credentials, "password": "short"}).status_code == 422
    response = client.post("/api/setup", json=credentials, headers={"Origin": main.settings.frontend_origin})
    assert response.status_code == 201
    assert client.get("/api/samples", headers={"Authorization": "Bearer " + response.json()["access_token"]}).status_code == 200
    assert client.get("/api/setup").json() == {"required": False}
    assert client.post("/api/setup", json={**credentials, "username": "another"}).status_code == 409
