from datetime import datetime
from pydantic import BaseModel
from app.schemas.finding import FindingOut


class ScanSummary(BaseModel):
    id: int
    file_name: str
    file_type: str
    status: str
    risk_score: float
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanDetail(ScanSummary):
    findings: list[FindingOut] = []
