from datetime import datetime
from enum import Enum
import ipaddress
from typing import Optional

from datetime import timezone
from pydantic import BaseModel, ConfigDict, Field, field_validator


class AlertSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"


class AlertCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(..., min_length=2, max_length=100)
    event_type: str = Field(..., min_length=2, max_length=100)
    severity: AlertSeverity

    source_ip: Optional[str] = Field(None, max_length=45)
    destination_ip: Optional[str] = Field(None, max_length=45)

    raw_log: str = Field(..., min_length=1, max_length=250_000)

    timestamp: datetime

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value):
        if value is None:
            return value
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as error:
            raise ValueError("Must be a valid IPv4 or IPv6 address") from error

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp_to_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value
        return value.astimezone(timezone.utc).replace(tzinfo=None)


class AlertResponse(AlertCreate):
    id: int
    status: AlertStatus

    class Config:
        from_attributes = True
