from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class FindingAssignRequest(BaseModel):
    assigned_to_id: int = Field(gt=0)


class FindingStatusUpdate(BaseModel):
    status: str


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int

    resource_type: str
    resource_name: str
    check: str
    severity: str
    recommendation: str | None = None

    exposure: int | None = None
    asset_sensitivity: int | None = None
    exploitability: int | None = None

    score: float | None = None
    risk_level: str | None = None

    issue_resolved: bool
    status: str
    assigned_to_id: int | None = None

    resolved_at: datetime | None = None
    resolution_method: str | None = None
    verified_at: datetime | None = None

    first_detected_at: datetime
    last_detected_at: datetime