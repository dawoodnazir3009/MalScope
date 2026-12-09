from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator


class Observation(BaseModel):
    category: Literal["process", "directory", "file", "registry", "network", "image"]
    timestamp: str = Field(max_length=64)
    target: str = Field(min_length=1, max_length=1024)
    detail: str = Field(default="", max_length=1024)
    source: Literal["recorded", "sysmon"] = "recorded"
    process_guid: str | None = Field(default=None, max_length=64)
    parent_process_guid: str | None = Field(default=None, max_length=64)
    process_id: int | None = Field(default=None, ge=0, le=4294967295)
    event_id: int | None = Field(default=None, ge=1, le=65535)
    initiated: bool | None = None


class RecordingScope(BaseModel):
    channel: Literal["Microsoft-Windows-Sysmon/Operational"]
    window_start: AwareDatetime
    window_end: AwareDatetime
    requested_event_ids: list[Annotated[int, Field(ge=1, le=65535)]] = Field(max_length=64)

    @model_validator(mode="after")
    def ordered_window(self):
        if self.window_start >= self.window_end:
            raise ValueError("Recording end must follow its start")
        return self
