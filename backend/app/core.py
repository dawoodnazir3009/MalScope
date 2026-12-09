from pathlib import Path
from ipaddress import IPv4Address, IPv4Interface

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str
    redis_url: str = "redis://127.0.0.1:6379/0"
    jwt_secret: SecretStr
    quarantine: Path = Path("quarantine")
    max_upload_bytes: int = 50 * 1024**2
    frontend_origin: str = "http://127.0.0.1:5173"
    portal_lan_interface: IPv4Interface | None = None
    virustotal_api_key: SecretStr = SecretStr("")
    inline_jobs: bool = False
    yara_rules: Path = Path("../infra/yara_rules")
    flare_worker_token: SecretStr = SecretStr("")
    flare_worker_address: IPv4Address | None = None
    live_vnc_port: int | None = Field(default=None, ge=1024, le=65535)
    evidence_agent_model: str = Field(default="", max_length=120)
    coder_model: str = Field(default="qwen2.5-coder:3b", max_length=120)


settings = Settings()
if len(settings.jwt_secret.get_secret_value()) < 32:
    raise ValueError("Set JWT_SECRET to a random value of at least 32 characters.")

engine = create_async_engine(settings.database_url, poolclass=NullPool)
Session = async_sessionmaker(engine, expire_on_commit=False)
