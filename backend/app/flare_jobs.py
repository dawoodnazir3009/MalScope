from datetime import timedelta

from .models import JobEvent, now

FLARE_JOB = "flare"
LEASE_DURATION = timedelta(minutes=3)
MAX_ATTEMPTS = 3
TERMINAL = {"complete", "failed", "canceled"}
NEXT_STAGE = {"downloading": "verified", "verified": "analyzing", "analyzing": "saving"}


def record_stage(session, job, stage, detail=None):
    job.stage = stage
    session.add(JobEvent(job_id=job.id, stage=stage, detail=detail))


def complete_job(session, job, status, detail=None):
    job.status = status
    job.finished = now()
    job.lease_until = None
    job.error = detail
    record_stage(session, job, "report_saved" if status == "complete" else status, detail)
