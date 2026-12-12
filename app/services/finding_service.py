from datetime import datetime, timezone

from sqlalchemy.orm import Session
from fastapi import HTTPException

from app.models.finding_record import FindingRecord
from app.models.user import User
from app.services.audit_service import create_audit_log


VALID_STATUSES = {
    "OPEN",
    "ASSIGNED",
    "IN_PROGRESS",
    "RESOLVED",
    "VERIFIED",
}


def get_finding(db: Session, finding_id: int):
    finding = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id)
        .first()
    )

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found."
        )

    return finding


def get_all_findings(db: Session):
    return (
        db.query(FindingRecord)
        .order_by(FindingRecord.first_detected_at.desc())
        .all()
    )


def assign_finding(
    db: Session,
    finding_id: int,
    assigned_to_id: int,
    performed_by: User
):
    finding = get_finding(db, finding_id)

    assigned_user = (
        db.query(User)
        .filter(
            User.id == assigned_to_id,
            User.status == "ACTIVE"
        )
        .first()
    )

    if not assigned_user:
        raise HTTPException(
            status_code=404,
            detail="Active user not found."
        )

    if assigned_user.role == "VIEWER":
        raise HTTPException(
            status_code=400,
            detail="Findings cannot be assigned to Viewer accounts."
        )

    old_assignee = finding.assigned_to_id

    finding.assigned_to_id = assigned_to_id
    finding.status = "ASSIGNED"

    try:
        db.commit()
        db.refresh(finding)

        create_audit_log(
            db=db,
            performed_by_id=performed_by.id,
            action="FINDING_ASSIGNED",
            details=(
                f"Finding ID: {finding.id}; "
                f"Previous assignee: {old_assignee}; "
                f"New assignee: {assigned_to_id}"
            )
        )

        return finding

    except Exception:
        db.rollback()
        raise


def update_finding_status(
    db: Session,
    finding_id: int,
    new_status: str,
    performed_by: User
):
    finding = get_finding(db, finding_id)

    new_status = new_status.upper()

    if new_status not in VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid finding status."
        )

    allowed_transitions = {
        "OPEN": {"ASSIGNED", "IN_PROGRESS"},
        "ASSIGNED": {"IN_PROGRESS", "OPEN"},
        "IN_PROGRESS": {"ASSIGNED"},
        "RESOLVED": {"IN_PROGRESS"},
        "VERIFIED": set(),
    }

    if new_status == "VERIFIED":
        raise HTTPException(
            status_code=400,
            detail="Findings can only be verified through a subsequent scan."
        )

    if new_status not in allowed_transitions[finding.status]:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Cannot change finding status "
                f"from {finding.status} to {new_status}."
            )
        )

    old_status = finding.status

    finding.status = new_status

    if new_status != "RESOLVED":
        finding.issue_resolved = False
        finding.resolved_at = None
        finding.resolution_method = None

    try:
        db.commit()
        db.refresh(finding)

        create_audit_log(
            db=db,
            performed_by_id=performed_by.id,
            action="FINDING_STATUS_UPDATED",
            details=(
                f"Finding ID: {finding.id}; "
                f"Old status: {old_status}; "
                f"New status: {new_status}"
            )
        )

        return finding

    except Exception:
        db.rollback()
        raise


def resolve_finding(
    db: Session,
    finding_id: int,
    performed_by: User
):
    finding = get_finding(db, finding_id)

    if finding.status != "IN_PROGRESS":
        raise HTTPException(
            status_code=400,
            detail="Only findings in progress can be resolved."
        )

    finding.status = "RESOLVED"
    finding.issue_resolved = True
    finding.resolved_at = datetime.now(timezone.utc)
    finding.resolution_method = "MANUAL"

    try:
        db.commit()
        db.refresh(finding)

        create_audit_log(
            db=db,
            performed_by_id=performed_by.id,
            action="FINDING_RESOLVED",
            details=(
                f"Finding ID: {finding.id}; "
                f"Resolution method: MANUAL"
            )
        )

        return finding

    except Exception:
        db.rollback()
        raise