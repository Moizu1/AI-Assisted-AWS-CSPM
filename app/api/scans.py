from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.dependencies import get_db
from app.core.dependencies import get_current_user

from app.models.user import User
from app.models.scan import Scan
from app.models.aws_connection import AWSConnection

from app.schemas.scan_schema import ScanResponse, ScanRequest
from app.schemas.finding_schema import FindingResponse

from app.services.scan_history_service import get_findings_by_scan_id
from app.services.scan_orchestrator import run_full_scan
import logging


router = APIRouter()
logger = logging.getLogger(__name__)

# Get scan history belonging to the logged-in user
@router.get("/scan-history", response_model=list[ScanResponse])
def read_scan_history(
    db: Session = Depends(get_db),
    limit: int = 10,
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Scan)
        .join(AWSConnection, Scan.aws_connection_id == AWSConnection.id)
        .filter(AWSConnection.user_id == current_user.id)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )


# Get a specific scan
@router.get("/{scan_id}", response_model=ScanResponse)
def read_scan_by_id(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = (
        db.query(Scan)
        .join(AWSConnection, Scan.aws_connection_id == AWSConnection.id)
        .filter(
            Scan.id == scan_id,
            AWSConnection.user_id == current_user.id
        )
        .first()
    )

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return scan


# Get findings belonging to a specific scan
@router.get("/{scan_id}/findings", response_model=list[FindingResponse])
def read_findings_by_scan_id(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = (
        db.query(Scan)
        .join(AWSConnection, Scan.aws_connection_id == AWSConnection.id)
        .filter(
            Scan.id == scan_id,
            AWSConnection.user_id == current_user.id
        )
        .first()
    )

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return get_findings_by_scan_id(db, scan_id)


# Trigger a scan using a selected AWS connection
@router.post("/run")
def trigger_scan(
    request: ScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    connection = (
        db.query(AWSConnection)
        .filter(
            AWSConnection.id == request.connection_id,
            AWSConnection.user_id == current_user.id
        )
        .first()
    )

    if not connection:
        raise HTTPException(
            status_code=404,
            detail="AWS connection not found"
        )

    if connection.status != "CONNECTED":
        raise HTTPException(
            status_code=400,
            detail="AWS connection is not verified or is disabled"
        )

    try:
        scan, findings, scanner_errors = run_full_scan(
            db=db,
            aws_connection=connection
        )

    except Exception:
     logger.exception(
        "Scan failed for AWS connection ID %s",
        connection.id
    )

     raise HTTPException(
        status_code=500,
        detail="Scan could not be completed due to an internal error. Please try again later."
     )

    return {
        "scan_id": scan.id,
        "connection_id": connection.id,
        "status": scan.status,
        "region": scan.region,
        "total_findings": len(findings),
        "risk_score": scan.risk_score,
        "scanner_errors": scanner_errors
    }