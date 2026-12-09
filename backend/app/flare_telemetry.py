from pydantic import BaseModel, Field


MAX_PROCESSES = 4096


class GuestProcess(BaseModel):
    pid: int = Field(ge=0)
    parent_pid: int | None = Field(default=None, ge=0)
    name: str = Field(max_length=260)
    cpu_percent: float | None = Field(default=None, ge=0, le=100)
    memory_bytes: int | None = Field(default=None, ge=0)


class GuestSnapshot(BaseModel):
    cpu_percent: float = Field(ge=0, le=100)
    memory_bytes: int = Field(ge=0)
    total_memory_bytes: int = Field(gt=0)
    process_count: int = Field(ge=0)
    processes: list[GuestProcess] = Field(max_length=MAX_PROCESSES)
