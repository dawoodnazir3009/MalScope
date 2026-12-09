import asyncio
import re
import time
from collections import Counter, OrderedDict
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
import pefile
from argon2.exceptions import VerificationError
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, UploadFile, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from starlette.websockets import WebSocketDisconnect

from .analysis import build_call_graph, disassemble, trace_function
from .binary_inspection import file_entropy, packing_assessment, read_hex_window
from .coder_agent import describe_function, render_listing
from .core import Session, settings
from .evidence_agent import analyze_evidence
from .entropy_plot import render_entropy_plot
from .flare_api import worker_enabled
from .flare_jobs import FLARE_JOB, complete_job, record_stage
from .live_console import relay_console, session_lock
from .models import AnalysisReport, Audit, EvidenceBrief, ExternalReport, FlareGuestStatus, FunctionNote, Job, JobEvent, JobTelemetry, Sample, StaticResult, User, now
from .network_indicators import parse_reputation, recorded_signals
from .network_triage import network_triage, observable_csv, observable_stix, report_observables
from .security import authenticate, current_user, issue_token, passwords
from .storage import store_sample
from .virustotal import parse_file_report
from .worker import analyze, run_analysis
from .yara_library import artifact_choices, change_rule_file, library_snapshot, publish_virustotal_rule


app = FastAPI(title="MalScope", version="0.1.0")
app.add_middleware(
    CORSMiddleware, allow_origins=[settings.frontend_origin],
    allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Authorization", "Content-Type"],
)
login_limits = OrderedDict()
dummy_hash = passwords.hash("placeholder used for timing consistency")


@app.middleware("http")
async def gate_upload(request: Request, call_next):
    if request.method == "POST" and request.url.path.rstrip("/") == "/api/samples":
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        user = await authenticate(token) if scheme.lower() == "bearer" and token else None
        if not user or user.role not in {"admin", "analyst"}:
            return JSONResponse({"detail": "Authentication required"}, 401, {"WWW-Authenticate": "Bearer"})
        raw_length = request.headers.get("content-length", "")
        if not re.fullmatch(r"[0-9]{1,16}", raw_length):
            return JSONResponse({"detail": "A valid Content-Length is required"}, 411)
        if int(raw_length) > settings.max_upload_bytes + 65536:
            return JSONResponse({"detail": "Upload exceeds the configured size limit"}, 413)
    return await call_next(request)


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class FirstAccount(Login):
    password: str = Field(min_length=12, max_length=256)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


def loopback_peer(host):
    try:
        address = ip_address(host)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback


def lan_portal_request(request):
    lan = settings.portal_lan_interface
    if not lan or not request.client or request.url.netloc != f"{lan.ip}:5173":
        return False
    try:
        peer = ip_address(request.client.host)
    except ValueError:
        return False
    return peer in lan.network


def lan_portal_websocket(socket):
    return (
        lan_portal_request(socket)
        and socket.headers.get("origin") == f"http://{settings.portal_lan_interface.ip}:5173"
    )


@app.middleware("http")
async def restrict_portal_network(request: Request, call_next):
    if settings.portal_lan_interface and (not request.client or not (
        loopback_peer(request.client.host) or lan_portal_request(request)
    )):
        return JSONResponse({"detail": "Portal access is limited to localhost and the configured LAN."}, 403)
    return await call_next(request)


def local_request(request, *, allow_frontend=False):
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    host = request.url.hostname
    if host not in local_hosts or not request.client or not loopback_peer(request.client.host):
        return False
    origin = request.headers.get("origin")
    scheme = {"ws": "http", "wss": "https"}.get(request.url.scheme, request.url.scheme)
    if origin is None or origin == f"{scheme}://{request.url.netloc}":
        return True
    if not allow_frontend:
        return False
    configured = settings.frontend_origin.rstrip("/")
    return origin == configured and urlsplit(configured).hostname in local_hosts


@app.get("/api/setup")
async def setup_status(request: Request):
    if not local_request(request, allow_frontend=True):
        return {"required": False}
    try:
        async with Session() as session:
            account = await session.scalar(select(User.id).limit(1))
    except OperationalError as exc:
        raise HTTPException(503, "The database is unavailable. Check the MalScope server configuration.") from exc
    return {"required": account is None}


@app.post("/api/setup", status_code=201)
async def setup_account(body: FirstAccount, request: Request):
    if not local_request(request, allow_frontend=True):
        raise HTTPException(403, "Initial account setup is available on localhost.")
    username = body.username.strip()
    if not username:
        raise HTTPException(422, "Enter a username.")
    async with Session() as session:
        if await session.scalar(select(User.id).limit(1)) is not None:
            raise HTTPException(409, "An account already exists. Sign in instead.")
        password_hash = await asyncio.to_thread(passwords.hash, body.password)
        user = User(id=1, username=username, password_hash=password_hash, role="admin")
        session.add(user)
        try:
            await session.commit()
        except IntegrityError as exc:
            raise HTTPException(409, "An account already exists. Sign in instead.") from exc
    return {"access_token": issue_token(user), "role": user.role}


def sample_data(sample):
    return {
        "sha256": sample.sha256, "sha1": sample.sha1, "md5": sample.md5,
        "imphash": sample.imphash, "name": sample.name, "size": sample.size,
        "kind": sample.kind, "first_seen": sample.first_seen.replace(tzinfo=UTC),
        "verdict": sample.verdict,
    }


def job_data(job):
    return {
        "id": job.id, "kind": job.kind, "status": job.status, "error": job.error,
        "original_filename": job.original_filename,
        "stage": job.stage or job.status,
        "attempts": job.attempts,
        "lease_expired": bool(job.status == "running" and job.lease_until and job.lease_until <= now()),
        "created": job.created.replace(tzinfo=UTC),
    }


async def find_sample(session, sha256):
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise HTTPException(404, "Sample not found")
    sample = await session.scalar(select(Sample).where(Sample.sha256 == sha256))
    if not sample:
        raise HTTPException(404, "Sample not found")
    return sample


async def dispatch(job_id, background):
    if settings.inline_jobs:
        background.add_task(run_analysis, job_id)
        return
    try:
        await asyncio.to_thread(analyze.apply_async, args=[job_id], retry=False)
    except Exception:
        async with Session() as session:
            job = await session.get(Job, job_id)
            if job.status == "queued":
                job.status = "failed"
                job.error = "Worker queue unavailable. Retry analysis after restoring Redis."
                job.finished = now()
                await session.commit()


@app.post("/api/auth/login")
async def login(body: Login, request: Request):
    host = request.client.host if request.client else "local"
    current = time.monotonic()
    start, count = login_limits.get(host, (current, 0))
    if current - start >= 60:
        start, count = current, 0
    if count >= 10:
        raise HTTPException(429, "Too many login attempts", headers={"Retry-After": "60"})
    login_limits[host] = (start, count + 1)
    login_limits.move_to_end(host)
    if len(login_limits) > 4096:
        login_limits.popitem(last=False)
    try:
        async with Session() as session:
            user = await session.scalar(select(User).where(User.username == body.username))
    except OperationalError as exc:
        raise HTTPException(503, "The database is unavailable. Check the MalScope server configuration.") from exc
    try:
        valid = await asyncio.to_thread(passwords.verify, user.password_hash if user else dummy_hash, body.password)
    except VerificationError:
        valid = False
    if not user or not valid:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": issue_token(user), "token_type": "bearer", "role": user.role}


@app.get("/api/samples")
async def list_samples(user: User = Depends(current_user)):
    async with Session() as session:
        rows = await session.scalars(select(Sample).order_by(Sample.first_seen.desc()).limit(100))
        return [sample_data(row) for row in rows]


@app.post("/api/auth/password")
async def change_password(body: PasswordChange, user: User = Depends(current_user)):
    if body.current_password == body.new_password:
        raise HTTPException(422, "Choose a different password")
    async with Session() as session:
        account = await session.scalar(select(User).where(User.id == user.id).with_for_update())
        if not account or account.token_version != user.token_version:
            raise HTTPException(401, "Sign in again to change your password")
        try:
            await asyncio.to_thread(passwords.verify, account.password_hash, body.current_password)
        except VerificationError as exc:
            raise HTTPException(400, "The current password was incorrect") from exc
        account.password_hash = await asyncio.to_thread(passwords.hash, body.new_password)
        account.token_version += 1
        session.add(Audit(user_id=account.id, action="change_password", target=str(account.id)))
        await session.commit()
        return {"access_token": issue_token(account)}


@app.post("/api/samples")
async def upload(file: UploadFile, background: BackgroundTasks, user: User = Depends(current_user)):
    try:
        values = await asyncio.to_thread(store_sample, file.file, file.filename or "")
    finally:
        await file.close()
    async with Session() as session:
        existing = await session.scalar(select(Sample).where(Sample.sha256 == values["sha256"]))
        job = None
        if not existing:
            sample = Sample(**values)
            session.add(sample)
            try:
                await session.flush()
                job = Job(sample_id=sample.id)
                session.add(job)
            except IntegrityError:
                await session.rollback()
                existing = await find_sample(session, values["sha256"])
        if existing:
            sample = existing
        flare_job = await enqueue_flare(session, sample, user, values["name"]) if worker_enabled() else None
        session.add(Audit(user_id=user.id, action="upload", target=sample.sha256))
        await session.commit()
        result = sample_data(sample) | {"cached": bool(existing)}
        if flare_job:
            result["flare_job_id"] = flare_job.id
        if job:
            result["job_id"] = job.id
            await dispatch(job.id, background)
        return result


@app.get("/api/samples/{sha256}")
async def get_sample(sha256: str, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        jobs = await session.scalars(select(Job).where(Job.sample_id == sample.id).order_by(Job.id.desc()).limit(20))
        return sample_data(sample) | {"jobs": [job_data(job) for job in jobs]}


@app.post("/api/samples/{sha256}/reanalyze")
async def reanalyze(sha256: str, background: BackgroundTasks, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        await session.refresh(sample, with_for_update=True)
        job = await session.scalar(
            select(Job).where(Job.sample_id == sample.id, Job.kind == "static", Job.status.in_(["queued", "running"]))
            .order_by(Job.id.desc()).limit(1)
        )
        if job:
            return {"job_id": job.id}
        job = Job(sample_id=sample.id)
        session.add_all([job, Audit(user_id=user.id, action="reanalyze", target=sha256)])
        await session.commit()
        await dispatch(job.id, background)
        return {"job_id": job.id}


class YaraFileCreate(BaseModel):
    filename: str = Field(max_length=64)
    source: str = Field(max_length=64 * 1024)


class YaraFileUpdate(BaseModel):
    source: str = Field(max_length=64 * 1024)
    version: str = Field(pattern=r"^[a-f0-9]{64}$")


@app.get("/api/yara-rules")
async def list_yara_rules(user: User = Depends(current_user)):
    try:
        library = await asyncio.to_thread(library_snapshot)
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "The YARA rule directories could not be read.") from exc
    async with Session() as session:
        worker = await session.get(FlareGuestStatus, 2)
    return {
        "scopes": library, "can_edit": user.role == "admin",
        "worker_revision": worker.data.get("yara_revision") if worker else None,
        "worker_persisted": bool(worker and worker.data.get("yara_persisted")),
        "worker_online": bool(worker and now() - worker.received_at <= timedelta(seconds=150)),
    }


async def edit_yara_rules(user, scope, filename, source, version):
    if user.role != "admin":
        raise HTTPException(403, "Only an administrator can change YARA rules.")
    try:
        await asyncio.to_thread(change_rule_file, scope, filename, source, version)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(503, "The YARA rule directory could not be updated.") from exc


@app.post("/api/yara-rules/{scope}", status_code=204)
async def create_yara_rules(scope: Literal["local", "flare"], body: YaraFileCreate, user: User = Depends(current_user)):
    await edit_yara_rules(user, scope, body.filename, body.source, None)


@app.put("/api/yara-rules/{scope}/{filename}", status_code=204)
async def update_yara_rules(scope: Literal["local", "flare"], filename: str, body: YaraFileUpdate, user: User = Depends(current_user)):
    await edit_yara_rules(user, scope, filename, body.source, body.version)


@app.delete("/api/yara-rules/{scope}/{filename}", status_code=204)
async def delete_yara_rules(scope: Literal["local", "flare"], filename: str,
                            version: str = Query(pattern=r"^[a-f0-9]{64}$"), user: User = Depends(current_user)):
    await edit_yara_rules(user, scope, filename, None, version)


@app.get("/api/flare/status")
async def flare_status(user: User = Depends(current_user)):
    async with Session() as session:
        heartbeat = await session.get(FlareGuestStatus, 2)
        return {
            "enabled": worker_enabled(),
            "online": bool(heartbeat and now() - heartbeat.received_at <= timedelta(seconds=150)),
            "last_seen": heartbeat.received_at.replace(tzinfo=UTC) if heartbeat else None,
            "address": heartbeat.data.get("address") if heartbeat else None,
        }


@app.get("/api/flare/telemetry")
async def flare_telemetry(user: User = Depends(current_user)):
    async with Session() as session:
        snapshot = await session.get(FlareGuestStatus, 1)
        if snapshot is None:
            return {"online": False, "received_at": None, "snapshot": None}
        return {
            "online": now() - snapshot.received_at <= timedelta(seconds=20),
            "received_at": snapshot.received_at.replace(tzinfo=UTC),
            "snapshot": snapshot.data,
        }


@app.get("/api/flare/performance-history/{run}")
async def performance_history(run: int, user: User = Depends(current_user)):
    async with Session() as session:
        statement = (
            select(Job, Sample.sha256, JobTelemetry.data).join(Sample)
            .outerjoin(JobTelemetry, JobTelemetry.job_id == Job.id)
            .where(Job.kind == "flare_demo", Job.id == run, Job.status == "complete")
        )
        result = (await session.execute(statement.order_by(Job.id.desc()).limit(1))).first()
        if result is None:
            return None
        job, sha256, telemetry = result
        return job_data(job) | {"sha256": sha256, "telemetry": telemetry}


@app.get("/api/live/status")
async def live_status(user: User = Depends(current_user)):
    return {"configured": settings.live_vnc_port is not None, "authorized": user.role == "admin"}


@app.post("/api/samples/{sha256}/flare", status_code=202)
async def queue_flare(sha256: str, user: User = Depends(current_user)):
    if not worker_enabled():
        raise HTTPException(503, "The FLARE worker is not configured on this PC")
    async with Session() as session:
        sample = await find_sample(session, sha256)
        job = await enqueue_flare(session, sample, user, sample.name)
        await session.commit()
        return {"job_id": job.id}


async def enqueue_flare(session, sample, user, filename):
    await session.refresh(sample, with_for_update=True)
    pending = await session.scalars(
        select(Job).where(Job.sample_id == sample.id, Job.kind == FLARE_JOB, Job.status.in_(["queued", "running"]))
        .order_by(Job.id.desc()).with_for_update()
    )
    existing = next((job for job in pending if (job.original_filename or sample.name) == filename), None)
    if existing is not None:
        return existing
    job = Job(sample_id=sample.id, kind=FLARE_JOB, original_filename=filename)
    session.add_all([job, Audit(user_id=user.id, action="queue_flare", target=sample.sha256)])
    await session.flush()
    record_stage(session, job, "queued")
    return job


@app.get("/api/samples/{sha256}/external")
async def external(sha256: str, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        cached = await session.get(ExternalReport, (sample.id, "virustotal"))
        links = {
            "virustotal": f"https://www.virustotal.com/gui/file/{sha256}",
            "anyrun": "https://app.any.run/submissions/",
        }
        key = settings.virustotal_api_key.get_secret_value().strip()
        result = {"links": links, "configured": bool(key), "virustotal": None, "can_publish_yara": user.role == "admin"}
        if cached and now() - cached.fetched_at < timedelta(hours=12) and (
            "stats" in cached.data or not key
        ):
            return result | {
                "virustotal": cached.data, "lookup_status": "cached",
                "fetched_at": cached.fetched_at.replace(tzinfo=UTC),
            }
        if not key:
            return result | {"lookup_status": "unconfigured", "notice": "Set VIRUSTOTAL_API_KEY in backend/.env and restart MalScope."}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key}
                )
        except httpx.HTTPError:
            return result | {"lookup_status": "unavailable", "notice": "VirusTotal connection unavailable."}
        if response.status_code != 200:
            status, notice = {
                401: ("rejected", "VirusTotal rejected the API key. Check the key in backend/.env."),
                403: ("denied", "The VirusTotal account lacks access to this lookup."),
                404: ("not_found", "VirusTotal has no report for this SHA-256."),
                429: ("rate_limited", "VirusTotal lookup quota reached. Try again later."),
            }.get(response.status_code, ("unavailable", "VirusTotal lookup unavailable."))
            return result | {"lookup_status": status, "notice": notice}
        try:
            data = parse_file_report(response.json())
        except (KeyError, TypeError, ValueError, AttributeError):
            return result | {"lookup_status": "unavailable", "notice": "VirusTotal returned an unreadable file report."}
        fetched_at = now()
        await session.merge(ExternalReport(sample_id=sample.id, provider="virustotal", data=data, fetched_at=fetched_at))
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
        return result | {"virustotal": data, "lookup_status": "fresh", "fetched_at": fetched_at.replace(tzinfo=UTC)}


class VirusTotalYaraRequest(BaseModel):
    artifacts: list[str] = Field(min_length=1, max_length=12)


async def vt_rule_artifacts(sha256):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        report = await session.get(ExternalReport, (sample.id, "virustotal"))
        if report is None or now() - report.fetched_at >= timedelta(hours=12):
            raise HTTPException(409, "Refresh the VirusTotal file report before publishing a rule.")
        malicious = report.data.get("malicious")
        if type(malicious) is not int or malicious <= 0:
            raise HTTPException(409, "VirusTotal must report at least one malicious detection.")
        local = await session.get(StaticResult, sample.id)
        flare = await session.scalar(
            select(AnalysisReport).join(Job).where(Job.sample_id == sample.id, Job.kind == FLARE_JOB)
            .order_by(Job.id.desc()).limit(1)
        )
    return artifact_choices(local.data if local else None, flare.data if flare else None)


@app.get("/api/samples/{sha256}/external/yara-artifacts")
async def list_virustotal_yara_artifacts(sha256: str, user: User = Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(403, "Only an administrator can publish YARA rules.")
    return await vt_rule_artifacts(sha256)


@app.post("/api/samples/{sha256}/external/yara-rule")
async def add_virustotal_yara_rule(sha256: str, body: VirusTotalYaraRequest, user: User = Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(403, "Only an administrator can publish YARA rules.")
    available = {item["value"] for item in await vt_rule_artifacts(sha256)}
    if not set(body.artifacts) <= available:
        raise HTTPException(422, "Select artifacts from the current static or FLARE report.")
    try:
        return await asyncio.to_thread(publish_virustotal_rule, sha256, body.artifacts)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(503, "The rule could not be published to both libraries.") from exc


@app.get("/api/samples/{sha256}/hex")
async def sample_hex(
    sha256: str,
    offset: int = Query(0, ge=0, le=2**53 - 1),
    length: int = Query(256, ge=1, le=4096),
    user: User = Depends(current_user),
):
    async with Session() as session:
        await find_sample(session, sha256)
    try:
        data = await asyncio.to_thread(read_hex_window, settings.quarantine / sha256, offset, length)
    except FileNotFoundError as error:
        raise HTTPException(410, "The quarantined sample is missing") from error
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


@app.get("/api/samples/{sha256}/entropy")
async def sample_entropy(sha256: str, plot: bool = False, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        result = await session.get(StaticResult, sample.id) if sample.kind == "pe" else None
        assessment = packing_assessment(sample.kind, result.data if result else None)
    try:
        data = await asyncio.to_thread(file_entropy, settings.quarantine / sha256)
    except FileNotFoundError as error:
        raise HTTPException(410, "The quarantined sample is missing") from error
    if plot:
        try:
            data["plot_png"] = await asyncio.to_thread(render_entropy_plot, data["blocks"])
        except ImportError:
            data["plot_error"] = "Matplotlib is unavailable in the PC backend Python environment."
    return data | {"packing": assessment}


@app.get("/api/samples/{sha256}/static")
async def static(sha256: str, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        result = await session.get(StaticResult, sample.id)
        return result.data if result else None


@app.get("/api/samples/{sha256}/imports")
async def imports(sha256: str, user: User = Depends(current_user)):
    result = await static(sha256, user)
    return result["imports"] if result else []


@app.get("/api/samples/{sha256}/reports")
async def report_history(sha256: str, before: int | None = Query(None, ge=1), user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        statement = select(Job).join(AnalysisReport).where(Job.sample_id == sample.id)
        if before is not None:
            statement = statement.where(Job.id < before)
        jobs = list(await session.scalars(statement.order_by(Job.id.desc()).limit(51)))
        return {
            "reports": [job_data(job) | {"finished": job.finished.replace(tzinfo=UTC)} for job in jobs[:50]],
            "next_before": jobs[49].id if len(jobs) > 50 else None,
        }


@app.get("/api/samples/{sha256}/reports/{job_id}")
async def get_report(sha256: str, job_id: int, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        report = (await session.execute(
            select(AnalysisReport, Job)
            .join(Job).where(Job.sample_id == sample.id, Job.id == job_id)
        )).one_or_none()
        if report is None:
            raise HTTPException(404, "Report not found")
        result, job = report
        observations = result.data.get("observations", [])
        return {
            "sample": sample_data(sample) | {"imphash": result.data.get("imphash")},
            "job": job_data(job) | {"finished": job.finished.replace(tzinfo=UTC)},
            "analysis": result.data,
            "evidence_brief": await get_evidence_brief(session, job.id),
            "job_events": await job_events(session, job.id),
            "coverage": report_coverage(result.data.get("observations", []), result.data.get("recording_scope")),
            "behavior_signals": recorded_signals(observations),
            "network_triage": network_triage(observations, result.data.get("ip_reputation") or {}),
        }


@app.get("/api/samples/{sha256}/reports/{job_id}/observables")
async def export_observables(
    sha256: str, job_id: int, format: Literal["csv", "stix"], user: User = Depends(current_user),
):
    report = await get_report(sha256, job_id, user)
    candidates = report_observables(report["network_triage"], report["analysis"].get("indicators") or {})
    name = f"malscope-{sha256}-{job_id}-observables"
    if format == "csv":
        return Response(observable_csv(sha256, candidates), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    return JSONResponse(observable_stix(sha256, candidates),
                        headers={"Content-Disposition": f'attachment; filename="{name}.stix.json"'})


class IPReputationRequest(BaseModel):
    ip: str = Field(min_length=2, max_length=45)
    confirm_public_submission: Literal[True]


@app.post("/api/samples/{sha256}/reports/{job_id}/ip-reputation")
async def check_report_ip(
    sha256: str, job_id: int, body: IPReputationRequest, user: User = Depends(current_user),
):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        report = await session.scalar(select(AnalysisReport).join(Job).where(
            Job.id == job_id, Job.sample_id == sample.id, Job.kind == FLARE_JOB,
        ))
        if report is None:
            raise HTTPException(404, "FLARE report not found")
        evidence = next((
            item["evidence"] for item in recorded_signals(report.data.get("observations", []))["destinations"]
            if item["ip"] == body.ip
        ), None)
        if evidence is None:
            raise HTTPException(422, "Choose a public destination IP recorded in this report")
        cached = report.data.get("ip_reputation", {}).get(body.ip)
        if cached and now().replace(tzinfo=UTC).timestamp() - cached["checked_at"] < 86400:
            return cached

    key = settings.virustotal_api_key.get_secret_value().strip()
    if not key:
        raise HTTPException(503, "Configure VIRUSTOTAL_API_KEY on the PC first")
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{body.ip}", headers={"x-apikey": key},
            )
        if response.status_code == 429:
            raise HTTPException(429, "VirusTotal rate limit reached. Try again later")
        if response.status_code == 404:
            raise HTTPException(404, "VirusTotal returned no report for this address")
        response.raise_for_status()
        data = parse_reputation(response.json())
    except httpx.HTTPError as exc:
        raise HTTPException(503, "VirusTotal IP lookup is unavailable. Check the API key or service") from exc
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(502, "VirusTotal returned an invalid IP report") from exc
    checked = data | {
        "ip": body.ip, "evidence": evidence, "checked_at": int(now().replace(tzinfo=UTC).timestamp()),
    }
    async with Session() as session:
        report = await session.scalar(select(AnalysisReport).where(AnalysisReport.job_id == job_id).with_for_update())
        if report is None:
            raise HTTPException(404, "FLARE report not found")
        ip_reports = report.data.get("ip_reputation", {}) | {body.ip: checked}
        report.data = report.data | {"ip_reputation": ip_reports}
        session.add(Audit(user_id=user.id, action="virustotal_ip_lookup", target=body.ip))
        await session.commit()
    return checked


def report_coverage(events, scope=None):
    timestamps = []
    for event in events:
        try:
            value = datetime.fromisoformat(event.get("timestamp", ""))
            timestamps.append(value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC))
        except (ValueError, TypeError):
            continue
    return {
        "event_count": len(events),
        "sources": dict(Counter(event.get("source") or "recorded" for event in events)),
        "categories": dict(Counter(event.get("category") or "unknown" for event in events)),
        "first_event": min(timestamps) if timestamps else None,
        "last_event": max(timestamps) if timestamps else None,
        "linked_processes": len({event["process_guid"] for event in events if event.get("process_guid")}),
        "recording_scope": scope,
    }


async def get_evidence_brief(session, job_id):
    brief = await session.get(EvidenceBrief, job_id)
    if brief is None:
        return None
    return brief.data | {"generated_at": brief.generated_at.replace(tzinfo=UTC)}


@app.post("/api/samples/{sha256}/reports/{job_id}/agent")
async def run_evidence_agent(sha256: str, job_id: int, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        report = await session.scalar(
            select(AnalysisReport).join(Job).where(Job.id == job_id, Job.sample_id == sample.id, Job.kind == FLARE_JOB)
        )
        if report is None:
            raise HTTPException(404, "FLARE report not found")
        events = report.data.get("observations", [])
        if not events:
            raise HTTPException(422, "This report has no recorded observations to summarize")
        saved = await get_evidence_brief(session, job_id)
        if saved is not None and saved.get("model") == (settings.evidence_agent_model or None):
            return saved

    try:
        source, model, brief = await analyze_evidence(events, settings.evidence_agent_model)
    except httpx.HTTPError as exc:
        raise HTTPException(503, "The configured local Ollama model is unavailable") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(502, "The local model did not return a valid evidence summary") from exc
    generated = now().replace(microsecond=0)
    data = brief.model_dump() | {"source": source, "model": model}
    async with Session() as session:
        await session.scalar(select(AnalysisReport.job_id).where(AnalysisReport.job_id == job_id).with_for_update())
        await session.merge(EvidenceBrief(job_id=job_id, data=data, generated_at=generated))
        await session.commit()
    return data | {"generated_at": generated.replace(tzinfo=UTC)}


@app.get("/api/samples/{sha256}/call-graph")
async def call_graph(sha256: str, root: str | None = None, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        if sample.kind != "pe":
            raise HTTPException(422, "Call graphs require a PE sample")
    path = settings.quarantine / sha256
    if not path.is_file():
        raise HTTPException(410, "The quarantined sample is missing")
    try:
        address = int(root, 16) if root else None
        if address is not None and not 0 <= address <= 0xFFFFFFFF:
            raise ValueError("RVA must fit in 32 bits.")
        return await asyncio.to_thread(build_call_graph, path, address)
    except (ValueError, pefile.PEFormatError) as exc:
        raise HTTPException(422, str(exc)) from exc


def parse_function_rva(value):
    if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,8}", value):
        raise HTTPException(422, "Enter a hexadecimal function RVA")
    return int(value, 16)


def function_note_data(note):
    return note.data | {"model": note.model, "rva": note.rva, "generated_at": note.generated_at.replace(tzinfo=UTC)}


@app.get("/api/samples/{sha256}/functions/{address}/note")
async def get_function_note(sha256: str, address: str, user: User = Depends(current_user)):
    rva = parse_function_rva(address)
    async with Session() as session:
        sample = await find_sample(session, sha256)
        note = await session.get(FunctionNote, (sample.id, rva))
        return function_note_data(note) if note else None


@app.post("/api/samples/{sha256}/functions/{address}/note")
async def generate_function_note(sha256: str, address: str, user: User = Depends(current_user)):
    model = settings.coder_model
    if not model:
        raise HTTPException(503, "Set CODER_MODEL in the PC configuration")
    rva = parse_function_rva(address)
    async with Session() as session:
        sample = await find_sample(session, sha256)
        sample_id = sample.id
        if sample.kind != "pe":
            raise HTTPException(422, "Assembly notes require a PE sample")
        existing = await session.get(FunctionNote, (sample_id, rva))
        if existing and existing.model == model:
            return function_note_data(existing)
    path = settings.quarantine / sha256
    if not path.is_file():
        raise HTTPException(410, "The quarantined sample is missing")
    try:
        instructions = await asyncio.to_thread(trace_function, path, rva)
    except (ValueError, pefile.PEFormatError) as exc:
        raise HTTPException(422, str(exc)) from exc
    if not instructions:
        raise HTTPException(422, "No instructions could be decoded at this RVA")
    try:
        note = await describe_function(rva, instructions, model)
    except httpx.HTTPError as exc:
        raise HTTPException(503, f"The local Ollama model {model} is unavailable. Check Ollama and the model download.") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(502, "The local model did not return valid assembly notes with matching RVAs") from exc
    async with Session() as session:
        await session.scalar(select(Sample.id).where(Sample.id == sample_id).with_for_update())
        saved = await session.merge(FunctionNote(
            sample_id=sample_id, rva=rva, model=model, data=note.model_dump(),
            generated_at=now().replace(microsecond=0),
        ))
        await session.commit()
        return function_note_data(saved)


@app.get("/api/samples/{sha256}/assembly-notes")
async def assembly_notes(sha256: str, user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        if sample.kind != "pe":
            raise HTTPException(422, "Assembly listings require a PE sample")
        rows = await session.scalars(select(FunctionNote).where(FunctionNote.sample_id == sample.id))
        notes = {row.rva: function_note_data(row) for row in rows}
    path = settings.quarantine / sha256
    if not path.is_file():
        raise HTTPException(410, "The quarantined sample is missing")
    try:
        graph = await asyncio.to_thread(build_call_graph, path)
    except (ValueError, pefile.PEFormatError) as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"filename": f"malscope-{sha256[:16]}-assembly.c.txt", "listing": render_listing(sha256, graph, notes)}


@app.get("/api/samples/{sha256}/disasm")
async def disasm(sha256: str, addr: str | None = None, n: int = Query(200, ge=1, le=2000),
                 user: User = Depends(current_user)):
    async with Session() as session:
        sample = await find_sample(session, sha256)
        if sample.kind != "pe":
            raise HTTPException(422, "Disassembly requires a PE sample")
    try:
        address = int(addr, 16) if addr else None
        if address is not None and not 0 <= address <= 0xFFFFFFFF:
            raise ValueError("RVA must fit in 32 bits.")
        return await asyncio.to_thread(disassemble, settings.quarantine / sha256, address, n)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/jobs")
async def list_jobs(user: User = Depends(current_user)):
    async with Session() as session:
        rows = await session.execute(
            select(Job, Sample.sha256).join(Sample).order_by(Job.id.desc()).limit(100)
        )
        return [job_data(job) | {"sha256": sha256} for job, sha256 in rows]


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: int, user: User = Depends(current_user)):
    async with Session() as session:
        job = await session.get(Job, job_id)
        if not job:
            raise HTTPException(404, "Job not found")
        return job_data(job) | {"events": await job_events(session, job.id)}


async def job_events(session, job_id):
    rows = await session.scalars(select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.id))
    return [
        {"stage": row.stage, "detail": row.detail, "timestamp": row.timestamp.replace(tzinfo=UTC)}
        for row in rows
    ]


@app.post("/api/jobs/{job_id}/cancel")
async def cancel_flare_job(job_id: int, user: User = Depends(current_user)):
    async with Session() as session:
        job = await session.scalar(select(Job).where(Job.id == job_id, Job.kind == FLARE_JOB).with_for_update())
        if job is None:
            raise HTTPException(404, "FLARE job not found")
        if job.status not in {"queued", "running"}:
            raise HTTPException(409, "Only queued or running jobs can be canceled")
        complete_job(session, job, "canceled", "Canceled from the portal.")
        job.lease = None
        session.add(Audit(user_id=user.id, action="cancel_flare", target=str(job.id)))
        await session.commit()
        return job_data(job)


@app.post("/api/jobs/{job_id}/retry", status_code=202)
async def retry_flare_job(job_id: int, user: User = Depends(current_user)):
    if not worker_enabled():
        raise HTTPException(503, "The FLARE worker is not configured on this PC")
    async with Session() as session:
        previous = await session.get(Job, job_id)
        if previous is None or previous.kind != FLARE_JOB:
            raise HTTPException(404, "FLARE job not found")
        if previous.status not in {"failed", "canceled"}:
            raise HTTPException(409, "Only failed or canceled jobs can be retried")
        sample = await session.get(Sample, previous.sample_id)
        job = await enqueue_flare(session, sample, user, previous.original_filename or sample.name)
        await session.commit()
        return {"job_id": job.id}


@app.websocket("/ws/jobs/{job_id}")
async def stream_job(socket: WebSocket, job_id: int):
    if not (local_request(socket, allow_frontend=True) or lan_portal_websocket(socket)):
        await socket.close(code=1008)
        return
    await socket.accept()
    try:
        token = await asyncio.wait_for(socket.receive_text(), timeout=5)
        user = await authenticate(token)
        if not user or user.role not in {"admin", "analyst"}:
            await socket.close(code=1008)
            return
        previous = None
        for _ in range(300):
            try:
                job = await get_job(job_id, user)
            except HTTPException:
                await socket.close(code=1008)
                return
            stage = (job["status"], job["stage"])
            if stage != previous:
                previous = stage
                await socket.send_json({
                    **{key: value for key, value in job.items() if key != "events"},
                    "created": job["created"].isoformat(),
                })
            if job["status"] in {"complete", "failed", "canceled"}:
                break
            await asyncio.sleep(1)
        await socket.close()
    except TimeoutError:
        await socket.close(code=1008)
    except WebSocketDisconnect:
        pass


@app.websocket("/ws/live-console")
async def live_console(socket: WebSocket):
    port = settings.live_vnc_port
    if not port or not socket.headers.get("origin") or not (
        local_request(socket, allow_frontend=True) or lan_portal_websocket(socket)
    ):
        await socket.close(code=1008)
        return
    protocols = socket.scope.get("subprotocols", [])
    credential = next((value[5:] for value in protocols if value.startswith("auth.")), None)
    user = await authenticate(credential) if credential and "malscope-live" in protocols else None
    if not user or user.role != "admin" or session_lock.locked():
        await socket.close(code=1008)
        return
    async with session_lock:
        await socket.accept(subprotocol="malscope-live")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=3)
        except (OSError, TimeoutError):
            await socket.close(code=1013, reason="FLARE VNC console is unavailable")
            return
        try:
            async with Session() as session:
                session.add(Audit(user_id=user.id, action="live_console", target="flare"))
                await session.commit()
            await relay_console(socket, reader, writer)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            try:
                await socket.close()
            except (WebSocketDisconnect, RuntimeError):
                pass


frontend = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if (frontend / "index.html").is_file() and (frontend / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=frontend / "assets"), name="portal-assets")

    @app.get("/", include_in_schema=False)
    @app.get("/login", include_in_schema=False)
    @app.get("/upload", include_in_schema=False)
    @app.get("/jobs", include_in_schema=False)
    @app.get("/account", include_in_schema=False)
    @app.get("/live", include_in_schema=False)
    @app.get("/flare-monitor", include_in_schema=False)
    @app.get("/dynamic", include_in_schema=False)
    @app.get("/dynamic-analysis", include_in_schema=False)
    @app.get("/static-analysis", include_in_schema=False)
    @app.get("/threat-intelligence", include_in_schema=False)
    @app.get("/reports", include_in_schema=False)
    @app.get("/entropy-heatmap", include_in_schema=False)
    @app.get("/hex-analysis", include_in_schema=False)
    @app.get("/yara-rules", include_in_schema=False)
    @app.get("/samples/{sha256}", include_in_schema=False)
    async def portal():
        return FileResponse(frontend / "index.html", headers={"Cache-Control": "no-cache"})
