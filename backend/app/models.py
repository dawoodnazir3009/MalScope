from datetime import UTC, datetime

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def now():
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class Sample(Base):
    __tablename__ = "samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    sha1: Mapped[str] = mapped_column(String(40))
    md5: Mapped[str] = mapped_column(String(32))
    imphash: Mapped[str | None] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(64))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=now, index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unreviewed")


class StaticResult(Base):
    __tablename__ = "static_results"

    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)


class ExternalReport(Base):
    __tablename__ = "external_reports"

    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class Job(Base):
    __tablename__ = "analysis_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32), default="static")
    status: Mapped[str] = mapped_column(String(24), default="queued")
    created: Mapped[datetime] = mapped_column(DateTime, default=now, index=True)
    started: Mapped[datetime | None] = mapped_column(DateTime)
    finished: Mapped[datetime | None] = mapped_column(DateTime)
    error: Mapped[str | None] = mapped_column(String(512))
    original_filename: Mapped[str | None] = mapped_column(String(255))
    stage: Mapped[str | None] = mapped_column(String(32))
    lease: Mapped[str | None] = mapped_column(String(64))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class JobEvent(Base):
    __tablename__ = "job_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id"), index=True)
    stage: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str | None] = mapped_column(String(512))
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=now)


class AnalysisReport(Base):
    __tablename__ = "analysis_reports"

    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id"), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)


class EvidenceBrief(Base):
    __tablename__ = "evidence_briefs"

    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_reports.job_id"), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class FunctionNote(Base):
    __tablename__ = "function_notes"

    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), primary_key=True)
    rva: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    model: Mapped[str] = mapped_column(String(120))
    data: Mapped[dict] = mapped_column(JSON)
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class JobTelemetry(Base):
    __tablename__ = "job_telemetry"

    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id"), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)


class FlareGuestStatus(Base):
    __tablename__ = "flare_guest_status"

    id: Mapped[int] = mapped_column(primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class Audit(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(40))
    target: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=now, index=True)
