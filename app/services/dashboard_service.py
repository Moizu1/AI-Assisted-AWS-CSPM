from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.scan import Scan
from app.models.finding_record import FindingRecord
from app.models.aws_connection import AWSConnection


ACTIVE_STATUSES = ["OPEN", "ASSIGNED", "IN_PROGRESS"]

RISK_LEVELS = ["Critical", "High", "Medium", "Low"]


def get_user_latest_findings(db: Session, user_id: int):
    """
    Get the latest finding record for each unique issue
    belonging to the user's AWS connections.

    Only completed scans are considered.
    """

    ranked_findings = (
        db.query(
            FindingRecord.id.label("finding_id"),
            func.row_number()
            .over(
                partition_by=(
                    Scan.aws_connection_id,
                    FindingRecord.resource_type,
                    FindingRecord.resource_name,
                    FindingRecord.check,
                ),
                order_by=(
                    Scan.started_at.desc(),
                    FindingRecord.id.desc(),
                ),
            )
            .label("row_number"),
        )
        .join(Scan, FindingRecord.scan_id == Scan.id)
        .join(
            AWSConnection,
            Scan.aws_connection_id == AWSConnection.id,
        )
        .filter(
            AWSConnection.user_id == user_id,
            Scan.status == "COMPLETED",
        )
        .subquery()
    )

    latest_findings = (
        db.query(FindingRecord)
        .join(
            ranked_findings,
            FindingRecord.id == ranked_findings.c.finding_id,
        )
        .filter(ranked_findings.c.row_number == 1)
        .all()
    )

    return latest_findings


def get_dashboard_summary(db: Session, user_id: int):

    total_scans = (
        db.query(func.count(Scan.id))
        .join(
            AWSConnection,
            Scan.aws_connection_id == AWSConnection.id,
        )
        .filter(AWSConnection.user_id == user_id)
        .scalar()
    ) or 0

    connected_accounts = (
        db.query(func.count(AWSConnection.id))
        .filter(
            AWSConnection.user_id == user_id,
            AWSConnection.status == "CONNECTED",
        )
        .scalar()
    ) or 0

    findings = get_user_latest_findings(db, user_id)

    total_findings = len(findings)

    active_findings = [
        finding for finding in findings
        if finding.status in ACTIVE_STATUSES
    ]

    resolved_findings = sum(
        finding.status == "RESOLVED"
        for finding in findings
    )

    verified_findings = sum(
        finding.status == "VERIFIED"
        for finding in findings
    )

    risk_counts = {
        risk: sum(
            finding.risk_level == risk
            for finding in active_findings
        )
        for risk in RISK_LEVELS
    }

    return {
        "total_scans": total_scans,
        "connected_accounts": connected_accounts,
        "total_findings": total_findings,
        "active_findings": len(active_findings),
        "critical_findings": risk_counts["Critical"],
        "high_findings": risk_counts["High"],
        "medium_findings": risk_counts["Medium"],
        "low_findings": risk_counts["Low"],
        "resolved_findings": resolved_findings,
        "verified_findings": verified_findings,
    }


def get_recent_scans(
    db: Session,
    user_id: int,
    limit: int = 5,
):

    return (
        db.query(Scan)
        .join(
            AWSConnection,
            Scan.aws_connection_id == AWSConnection.id,
        )
        .filter(AWSConnection.user_id == user_id)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )


def get_risk_distribution(db: Session, user_id: int):

    findings = get_user_latest_findings(db, user_id)

    active_findings = [
        finding for finding in findings
        if finding.status in ACTIVE_STATUSES
    ]

    return {
        risk: sum(
            finding.risk_level == risk
            for finding in active_findings
        )
        for risk in RISK_LEVELS
    }


def get_lifecycle_distribution(db: Session, user_id: int):

    findings = get_user_latest_findings(db, user_id)

    statuses = [
        "OPEN",
        "ASSIGNED",
        "IN_PROGRESS",
        "RESOLVED",
        "VERIFIED",
    ]

    return {
        status: sum(
            finding.status == status
            for finding in findings
        )
        for status in statuses
    }
