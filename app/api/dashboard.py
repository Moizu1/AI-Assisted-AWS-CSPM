from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.dependencies import get_db
from app.core.dependencies import get_current_user
from app.models.user import User
from app.schemas.scan_schema import ScanResponse

from app.services.dashboard_service import (
    get_dashboard_summary,
    get_recent_scans,
    get_risk_distribution,
    get_lifecycle_distribution,
)

router = APIRouter()


@router.get("/summary")
def dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_dashboard_summary(db, current_user.id)


@router.get("/recent-scans", response_model=list[ScanResponse])
def recent_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(default=5, ge=1, le=50),
):
    return get_recent_scans(db, current_user.id, limit=limit)


@router.get("/risk-distribution")
def risk_distribution(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_risk_distribution(db, current_user.id)


@router.get("/lifecycle-distribution")
def lifecycle_distribution(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_lifecycle_distribution(db, current_user.id)
