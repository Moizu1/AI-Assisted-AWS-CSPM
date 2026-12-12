from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.dependencies import get_db
from app.core.dependencies import get_current_user, require_roles

from app.models.user import User
from app.models.finding_record import FindingRecord
from app.models.scan import Scan
from app.models.aws_connection import AWSConnection

from app.schemas.finding_schema import (
    FindingResponse,
    FindingAssignRequest,
    FindingStatusUpdate,
)

from app.services.finding_service import (
    assign_finding,
    update_finding_status,
    resolve_finding,
)


router = APIRouter()


# Verify that a finding belongs to an AWS connection
# owned by the currently logged-in user.
def get_owned_finding(
    db: Session,
    finding_id: int,
    user_id: int,
):
    finding = (
        db.query(FindingRecord)
        .join(Scan, FindingRecord.scan_id == Scan.id)
        .join(
            AWSConnection,
            Scan.aws_connection_id == AWSConnection.id
        )
        .filter(
            FindingRecord.id == finding_id,
            AWSConnection.user_id == user_id,
        )
        .first()
    )

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found."
        )

    return finding


# Get all findings belonging to the logged-in user's AWS connections.
@router.get("/", response_model=list[FindingResponse])
def read_findings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(FindingRecord)
        .join(Scan, FindingRecord.scan_id == Scan.id)
        .join(
            AWSConnection,
            Scan.aws_connection_id == AWSConnection.id
        )
        .filter(AWSConnection.user_id == current_user.id)
        .order_by(FindingRecord.first_detected_at.desc())
        .all()
    )


# Get a specific finding.
@router.get("/{finding_id}", response_model=FindingResponse)
def read_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_owned_finding(
        db,
        finding_id,
        current_user.id
    )


# Assign a finding to an active user.
@router.patch(
    "/{finding_id}/assign",
    response_model=FindingResponse
)
def assign_finding_endpoint(
    finding_id: int,
    request: FindingAssignRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("SUPER_ADMIN", "ADMIN", "ANALYST")
    ),
):
    get_owned_finding(db, finding_id, current_user.id)

    return assign_finding(
        db=db,
        finding_id=finding_id,
        assigned_to_id=request.assigned_to_id,
        performed_by=current_user,
    )


# Update a finding's lifecycle status.
@router.patch(
    "/{finding_id}/status",
    response_model=FindingResponse
)
def update_finding_status_endpoint(
    finding_id: int,
    request: FindingStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("SUPER_ADMIN", "ADMIN", "ANALYST")
    ),
):
    get_owned_finding(db, finding_id, current_user.id)

    return update_finding_status(
        db=db,
        finding_id=finding_id,
        new_status=request.status,
        performed_by=current_user,
    )


# Manually resolve a finding.
@router.patch(
    "/{finding_id}/resolve",
    response_model=FindingResponse
)
def resolve_finding_endpoint(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("SUPER_ADMIN", "ADMIN", "ANALYST")
    ),
):
    get_owned_finding(db, finding_id, current_user.id)

    return resolve_finding(
        db=db,
        finding_id=finding_id,
        performed_by=current_user,
    )