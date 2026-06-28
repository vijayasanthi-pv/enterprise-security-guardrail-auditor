from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import func
from pathlib import Path
from app.database import get_db
from app.models.scan import Scan
from app.models.finding import Finding

router = APIRouter(tags=["dashboard"])

_templates = Jinja2Templates(directory=str(Path(__file__).parent.parent / "templates"))


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
async def dashboard(request: Request):
    return _templates.TemplateResponse(request, "dashboard.html")


@router.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    total_findings = db.query(func.count(Finding.id)).scalar() or 0
    avg_score = db.query(func.avg(Scan.risk_score)).scalar() or 0.0

    severity_counts = (
        db.query(Finding.severity, func.count(Finding.id))
        .group_by(Finding.severity)
        .all()
    )
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for sev, cnt in severity_counts:
        if sev in by_severity:
            by_severity[sev] = cnt

    # Risk score buckets: 0-25, 26-50, 51-75, 76-100
    scans = db.query(Scan.risk_score).all()
    buckets = {"0-25": 0, "26-50": 0, "51-75": 0, "76-100": 0}
    for (score,) in scans:
        if score <= 25:
            buckets["0-25"] += 1
        elif score <= 50:
            buckets["26-50"] += 1
        elif score <= 75:
            buckets["51-75"] += 1
        else:
            buckets["76-100"] += 1

    recent_scans = (
        db.query(Scan)
        .order_by(Scan.created_at.desc())
        .limit(10)
        .all()
    )

    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "avg_risk_score": round(avg_score, 1),
        "by_severity": by_severity,
        "risk_buckets": buckets,
        "recent_scans": [
            {
                "id": s.id,
                "file_name": s.file_name,
                "file_type": s.file_type,
                "risk_score": s.risk_score,
                "total_findings": s.total_findings,
                "critical_count": s.critical_count,
                "high_count": s.high_count,
                "medium_count": s.medium_count,
                "low_count": s.low_count,
                "created_at": s.created_at.isoformat(),
            }
            for s in recent_scans
        ],
    }
