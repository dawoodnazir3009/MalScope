from secrets import compare_digest, token_hex
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_, select

from .core import Session, settings
from .flare_jobs import FLARE_JOB, LEASE_DURATION, MAX_ATTEMPTS, NEXT_STAGE, TERMINAL, complete_job, record_stage
from .flare_observations import Observation, RecordingScope
from .flare_telemetry import GuestSnapshot
from .models import AnalysisReport, FlareGuestStatus, Job, Sample, now
from .yara_bundle import read_sources, rules_revision, validate_sources
from .yara_library import rule_directory


api = FastAPI(title="MalScope FLARE worker", docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer(auto_error=False)


def worker_enabled():
    return len(settings.flare_worker_token.get_secret_value()) >= 32


def require_worker(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    expected = settings.flare_worker_token.get_secret_value().encode("utf-8")
    if not worker_enabled() or credentials is None or not compare_digest(credentials.credentials.encode("utf-8"), expected):
        raise HTTPException(401, "Invalid worker credentials")
    if settings.flare_worker_address and (not request.client or request.client.host != str(settings.flare_worker_address)):
        raise HTTPException(403, "Worker address is outside the configured scope")


class WorkerReport(BaseModel):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    analysis: dict | None = None
    observations: list[Observation] = Field(default_factory=list, max_length=1000)
    observation_note: str | None = Field(default=None, max_length=512)
    recording_scope: RecordingScope | None = None
    outcome: Literal["complete", "failed"]
    failure: Literal["download", "verification", "inspection", "report_size"] | None = None


class StageUpdate(BaseModel):
    stage: Literal["verified", "analyzing", "saving"]


FAILURE_DETAILS = {
    "download": "FLARE could not download the quarantined sample.",
    "verification": "FLARE rejected the sample size or SHA-256.",
    "inspection": "FLARE could not inspect the sample. Check the worker log.",
    "report_size": "The FLARE report exceeded the allowed size.",
}


async def leased_job(session, job_id, request):
    job = await session.scalar(select(Job).where(Job.id == job_id, Job.kind == FLARE_JOB).with_for_update())
    supplied = request.headers.get("x-flare-lease", "")
    if not job or not job.lease or not compare_digest(job.lease.encode(), supplied.encode()):
        raise HTTPException(409, "This FLARE lease is no longer valid")
    return job


def active_lease(job):
    if job.status != "running" or job.lease_until is None or job.lease_until <= now():
        raise HTTPException(409, "This FLARE job is no longer active")


@api.post("/worker/telemetry", status_code=204, dependencies=[Depends(require_worker)])
async def update_guest_status(request: Request):
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > 2 * 1024**2:
            raise HTTPException(413, "Guest snapshot is too large")
        payload.extend(chunk)
    try:
        snapshot = GuestSnapshot.model_validate_json(payload)
    except ValueError as exc:
        raise HTTPException(422, "Invalid guest snapshot") from exc
    async with Session() as session:
        await session.merge(FlareGuestStatus(id=1, data=snapshot.model_dump(), received_at=now()))
        await session.commit()


def flare_rules():
    try:
        sources = read_sources(rule_directory("flare"))
        validate_sources(sources)
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "The FLARE rule library could not be read.") from exc
    return sources, rules_revision(sources)


@api.get("/worker/yara", dependencies=[Depends(require_worker)])
def worker_yara(request: Request):
    sources, revision = flare_rules()
    etag = f'"{revision}"'
    headers = {"ETag": etag, "Cache-Control": "no-store"}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return JSONResponse({"revision": revision, "files": sources}, headers=headers)


@api.post("/worker/jobs/next", dependencies=[Depends(require_worker)])
async def next_job(request: Request):
    revision = request.headers.get("x-yara-revision")
    if revision is not None and revision != flare_rules()[1]:
        raise HTTPException(412, "Refresh the FLARE YARA rules before claiming a job.")
    async with Session() as session:
        await session.merge(FlareGuestStatus(
            id=2, received_at=now(), data={
                "address": request.client.host if request.client else None,
                "yara_revision": revision,
                "yara_persisted": revision is not None and request.headers.get("x-yara-persisted") == "1",
            },
        ))
        job = await session.scalar(
            select(Job).where(
                Job.kind == FLARE_JOB,
                or_(Job.status == "queued", and_(Job.status == "running", Job.lease_until <= now())),
            ).order_by(Job.id).limit(1).with_for_update(skip_locked=True)
        )
        if job is None:
            await session.commit()
            return Response(status_code=204)
        sample = await session.get(Sample, job.sample_id)
        if job.attempts >= MAX_ATTEMPTS:
            complete_job(session, job, "failed", "FLARE stopped responding after three attempts. Restart the worker and retry.")
            await session.commit()
            return Response(status_code=204)
        job.status = "running"
        job.started = job.started or now()
        job.attempts += 1
        job.lease = token_hex(32)
        job.lease_until = now() + LEASE_DURATION
        record_stage(session, job, "downloading", "Resumed after an interrupted attempt." if job.attempts > 1 else None)
        await session.commit()
        return {
            "job_id": job.id, "sha256": sample.sha256, "kind": sample.kind, "size": sample.size,
            "original_filename": job.original_filename or sample.name, "lease": job.lease,
        }


@api.get("/worker/jobs/{job_id}/sample", dependencies=[Depends(require_worker)])
async def download_sample(job_id: int, request: Request):
    async with Session() as session:
        job = await leased_job(session, job_id, request)
        active_lease(job)
        sample = await session.get(Sample, job.sample_id)
        if sample is None:
            raise HTTPException(404, "Queued sample not found")
        path = settings.quarantine / sample.sha256
        if not path.is_file():
            raise HTTPException(410, "Quarantined sample is missing")
        return FileResponse(path, media_type="application/octet-stream")


@api.post("/worker/jobs/{job_id}/stage", status_code=204, dependencies=[Depends(require_worker)])
async def update_stage(job_id: int, body: StageUpdate, request: Request):
    async with Session() as session:
        job = await leased_job(session, job_id, request)
        active_lease(job)
        if job.stage != body.stage:
            if NEXT_STAGE.get(job.stage) != body.stage:
                raise HTTPException(409, "Unexpected FLARE stage")
            record_stage(session, job, body.stage)
        job.lease_until = now() + LEASE_DURATION
        await session.commit()


@api.post("/worker/jobs/{job_id}/report", status_code=204, dependencies=[Depends(require_worker)])
async def save_report(job_id: int, request: Request):
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > 16 * 1024**2:
            raise HTTPException(413, "Worker report is too large")
        payload.extend(chunk)
    try:
        report = WorkerReport.model_validate_json(payload)
    except ValueError as exc:
        raise HTTPException(422, "Invalid worker report") from exc
    if report.outcome == "complete":
        required = {"strings": dict, "indicators": dict, "sections": list, "imports": list, "exports": list}
        if report.analysis is None or any(not isinstance(report.analysis.get(key), kind) for key, kind in required.items()):
            raise HTTPException(422, "Worker report is missing static analysis")
    async with Session() as session:
        job = await leased_job(session, job_id, request)
        sample = await session.get(Sample, job.sample_id)
        if sample is None or report.sha256 != sample.sha256:
            raise HTTPException(404, "FLARE job or sample not found")
        if job.status in TERMINAL:
            if job.status == "canceled":
                raise HTTPException(409, "The FLARE job was canceled")
            return
        active_lease(job)
        if report.outcome == "complete":
            if job.stage != "saving":
                raise HTTPException(409, "FLARE has not reached the report stage")
            session.add(AnalysisReport(
                job_id=job.id,
                data=report.analysis | {
                    "observations": [item.model_dump() for item in report.observations],
                    "observation_note": report.observation_note,
                    "recording_scope": report.recording_scope.model_dump(mode="json") if report.recording_scope else None,
                },
            ))
        complete_job(session, job, report.outcome, (
            FAILURE_DETAILS.get(report.failure, FAILURE_DETAILS["inspection"]) if report.outcome == "failed" else None
        ))
        await session.commit()


