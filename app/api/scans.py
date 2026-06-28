from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.orm import Session
from app.database import get_db
from app.engine.scanner import run_scan
from app.models.scan import Scan
from app.schemas.scan import ScanSummary, ScanDetail
from app.config import UPLOAD_MAX_SIZE_MB

router = APIRouter(tags=["scans"])

_MAX_BYTES = UPLOAD_MAX_SIZE_MB * 1024 * 1024


@router.post("/scans/upload", response_model=ScanDetail, status_code=201)
async def upload_and_scan(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    raw = await file.read()
    if len(raw) > _MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"File exceeds {UPLOAD_MAX_SIZE_MB} MB limit.")

    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded text.")

    try:
        scan = run_scan(file.filename, content, db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    return scan


@router.get("/scans", response_model=list[ScanSummary])
def list_scans(db: Session = Depends(get_db)):
    return db.query(Scan).order_by(Scan.created_at.desc()).all()


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    db.delete(scan)
    db.commit()
