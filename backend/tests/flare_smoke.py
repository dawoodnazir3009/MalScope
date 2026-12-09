"""Exercise the FLARE HTTP protocol against MySQL without keeping test records."""

import asyncio
import hashlib
import tempfile
import uuid
from datetime import timedelta
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch

import httpx
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app import flare_api, main, security
from app.core import engine, settings
from app.models import Job, User, now


async def smoke(sessions, user, quarantine):
    address = "192.0.2.10"
    async def authenticate(_token):
        return user

    async def skip_local_job(*_args):
        pass

    token = "test-" + uuid.uuid4().hex
    data = b"// Harmless FLARE protocol check " + uuid.uuid4().hex.encode()
    digest = hashlib.sha256(data).hexdigest()
    headers = {"Authorization": "Bearer " + token}
    main.app.dependency_overrides[main.current_user] = lambda: user
    try:
        with (
            patch.object(main, "Session", sessions), patch.object(flare_api, "Session", sessions),
            patch.object(main, "authenticate", authenticate), patch.object(main, "dispatch", skip_local_job),
            patch.object(settings, "quarantine", quarantine),
            patch.object(settings, "flare_worker_token", SecretStr(token)),
            patch.object(settings, "flare_worker_address", IPv4Address(address)),
        ):
            async with (
                httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://127.0.0.1", headers=headers) as portal,
                httpx.AsyncClient(transport=httpx.ASGITransport(app=flare_api.api, client=(address, 50000)), base_url="http://127.0.0.1", headers=headers) as worker,
                httpx.AsyncClient(transport=httpx.ASGITransport(app=flare_api.api, client=("192.0.2.11", 50000)), base_url="http://127.0.0.1", headers=headers) as foreign,
            ):
                assert (await foreign.post("/worker/jobs/next")).status_code == 403
                upload = await portal.post("/api/samples", files={"file": ("fixture.js", data)})
                assert upload.status_code == 200, upload.text
                job_id = upload.json()["flare_job_id"]
                assert upload.json()["sha256"] == digest
                claimed = await worker.post("/worker/jobs/next")
                assert claimed.status_code == 200, claimed.text
                assert claimed.json()["job_id"] == job_id
                first = {"X-Flare-Lease": claimed.json()["lease"]}
                assert (await worker.post("/worker/jobs/next")).status_code == 204
                assert (await portal.get("/api/flare/status")).json()["address"] == address

                async with sessions() as session:
                    row = await session.get(Job, job_id)
                    row.lease_until = now() - timedelta(seconds=1)
                    await session.commit()
                reclaimed = await worker.post("/worker/jobs/next")
                assert reclaimed.json()["job_id"] == job_id
                lease = {"X-Flare-Lease": reclaimed.json()["lease"]}
                base = f"/worker/jobs/{job_id}"
                assert (await worker.get(f"{base}/sample", headers=first)).status_code == 409
                downloaded = await worker.get(f"{base}/sample", headers=lease)
                assert downloaded.content == data
                assert reclaimed.json()["original_filename"] == "fixture.js"
                assert (await worker.post(f"{base}/stage", json={"stage": "saving"}, headers=lease)).status_code == 409
                for stage in ("verified", "analyzing", "saving"):
                    assert (await worker.post(f"{base}/stage", json={"stage": stage}, headers=lease)).status_code == 204
                report = {
                    "sha256": digest, "outcome": "complete",
                    "recording_scope": {
                        "channel": "Microsoft-Windows-Sysmon/Operational", "window_start": "2026-12-01T00:00:00Z",
                        "window_end": "2026-12-01T00:01:00Z", "requested_event_ids": [1, 3, 11],
                    },
                    "analysis": {"strings": {}, "indicators": {}, "sections": [], "imports": [], "exports": []},
                    "observations": [{
                        "category": "file", "timestamp": "2026-12-01T00:00:00Z", "target": "fixture.txt",
                        "detail": "Harmless fixture observation", "source": "recorded",
                    }, {
                        "category": "network", "event_id": 3, "timestamp": "2026-12-01T00:00:01Z",
                        "target": "8.8.8.8:443", "source": "sysmon",
                    }, {
                        "category": "network", "event_id": 3, "timestamp": "2026-12-01T00:00:02Z",
                        "target": "192.168.151.1:8444", "source": "sysmon",
                    }],
                }
                for _ in range(2):
                    assert (await worker.post(f"{base}/report", headers=lease, json=report)).status_code == 204
                detail = (await portal.get(f"/api/samples/{digest}/reports/{job_id}")).json()
                assert detail["coverage"]["event_count"] == 3
                assert detail["coverage"]["recording_scope"]["requested_event_ids"] == [1, 3, 11]
                assert [row["stage"] for row in detail["job_events"]] == [
                    "queued", "downloading", "downloading", "verified", "analyzing", "saving", "report_saved",
                ]
                with patch.object(settings, "evidence_agent_model", ""):
                    path = f"/api/samples/{digest}/reports/{job_id}"
                    brief = await portal.post(path + "/agent")
                    assert brief.status_code == 200 and any(item["evidence"] == [1] for item in brief.json()["findings"])
                    assert (await portal.get(path)).json()["evidence_brief"] == brief.json()
                await reputation_smoke(portal, f"/api/samples/{digest}/reports/{job_id}")
                new_job = (await portal.post(f"/api/samples/{digest}/flare")).json()["job_id"]
                claimed = await worker.post("/worker/jobs/next")
                assert claimed.json()["job_id"] == new_job
                revoked = {"X-Flare-Lease": claimed.json()["lease"]}
                assert (await portal.post(f"/api/jobs/{new_job}/cancel")).status_code == 200
                assert (await worker.post(f"/worker/jobs/{new_job}/report", json=report, headers=revoked)).status_code == 409
                retried = await portal.post(f"/api/jobs/{new_job}/retry")
                assert retried.status_code == 202 and retried.json()["job_id"] != new_job
    finally:
        main.app.dependency_overrides.pop(main.current_user, None)


async def reputation_smoke(portal, report_path):
    path = report_path + "/ip-reputation"
    assert (await portal.post(path, json={"ip": "8.8.8.8"})).status_code == 422
    assert (await portal.post(path, json={"ip": "192.168.151.1", "confirm_public_submission": True})).status_code == 422
    lookups = []

    class MockVirusTotal:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            pass

        async def get(self, url, headers):
            lookups.append(url)
            assert headers["x-apikey"] == "mock-key"
            return httpx.Response(200, request=httpx.Request("GET", url), json={
                "data": {"attributes": {
                    "last_analysis_stats": {"malicious": 1, "undetected": 2},
                    "last_analysis_results": {"Fixture engine": {"method": "blacklist", "category": "malicious"}},
                }},
            })

    with patch.object(settings, "virustotal_api_key", SecretStr("mock-key")), patch.object(main.httpx, "AsyncClient", return_value=MockVirusTotal()):
        for _ in range(2):
            result = await portal.post(path, json={"ip": "8.8.8.8", "confirm_public_submission": True})
            assert result.status_code == 200 and result.json()["potential_malware"]
            assert result.json()["evidence"] == [2]
            assert result.json()["blocklist_engines"] == ["Fixture engine"]
    assert lookups == ["https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"]
    assert (await portal.get(report_path)).json()["analysis"]["ip_reputation"]["8.8.8.8"]["stats"]["malicious"] == 1


async def password_smoke(sessions):
    old_password = "smoke-" + uuid.uuid4().hex
    new_password = "smoke-" + uuid.uuid4().hex
    async with sessions() as session:
        account = User(username="smoke-" + uuid.uuid4().hex, role="analyst", password_hash=security.passwords.hash(old_password))
        session.add(account)
        await session.commit()
        old_token = security.issue_token(account)
    with patch.object(main, "Session", sessions), patch.object(security, "Session", sessions):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://127.0.0.1") as portal:
            old_header = {"Authorization": "Bearer " + old_token}
            updated = await portal.post("/api/auth/password", headers=old_header, json={
                "current_password": old_password, "new_password": new_password,
            })
            assert updated.status_code == 200
            assert (await portal.get("/api/samples", headers=old_header)).status_code == 401
            new_header = {"Authorization": "Bearer " + updated.json()["access_token"]}
            assert (await portal.get("/api/samples", headers=new_header)).status_code == 200


async def main_check():
    async with engine.connect() as connection:
        transaction = await connection.begin()
        try:
            sessions = async_sessionmaker(connection, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions() as session:
                user = await session.scalar(select(User).limit(1))
                if user is None:
                    raise RuntimeError("Create a MalScope account before running the smoke check.")
                # Temporarily hide existing sample jobs in this transaction so the
                # worker claim can deterministically select the harmless fixture.
                active = await session.scalars(select(Job).where(Job.kind == "flare", Job.status.in_(["queued", "running"])))
                for job in active:
                    job.status = "canceled"
                await session.commit()
            with tempfile.TemporaryDirectory() as temporary:
                await smoke(sessions, user, Path(temporary))
                await password_smoke(sessions)
        finally:
            await transaction.rollback()
    await engine.dispose()
    print("Verified FLARE lifecycle, saved evidence summaries, mocked IP reputation, and password rotation.")


if __name__ == "__main__":
    asyncio.run(main_check())
