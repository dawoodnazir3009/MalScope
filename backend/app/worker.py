import asyncio
import logging

from celery import Celery
from sqlalchemy import update

from .analysis import inspect_sample
from .core import Session, settings
from .models import AnalysisReport, Job, Sample, StaticResult, now


celery = Celery("malscope", broker=settings.redis_url)
celery.conf.broker_connection_timeout = 3
logger = logging.getLogger(__name__)


async def run_analysis(job_id):
    async with Session() as session:
        claim = await session.execute(
            update(Job).where(Job.id == job_id, Job.status == "queued")
            .values(status="running", started=now())
        )
        await session.commit()
        if claim.rowcount != 1:
            return
        job = await session.get(Job, job_id)
        sample = await session.get(Sample, job.sample_id)
        try:
            data = await asyncio.to_thread(
                inspect_sample, settings.quarantine / sample.sha256, sample.kind, settings.yara_rules,
            )
        except Exception:
            logger.exception("Static analysis failed for job %d", job_id)
            job.status = "failed"
            job.error = "Static analysis failed. Check the worker log."
        else:
            await session.merge(StaticResult(sample_id=sample.id, data=data))
            session.add(AnalysisReport(job_id=job.id, data=data))
            sample.imphash = data.get("imphash")
            job.status = "complete"
        job.finished = now()
        await session.commit()


@celery.task(ignore_result=True)
def analyze(job_id):
    asyncio.run(run_analysis(job_id))
