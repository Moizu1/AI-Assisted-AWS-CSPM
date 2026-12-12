from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.finding_record import FindingRecord
from app.models.audit_log import AuditLog


def save_scan_results(
    db: Session,
    findings: list,
    status: str = "COMPLETED",
    region: str = "us-east-1",
    aws_connection_id: int = None,
) -> Scan:

    try:
        now = datetime.now(timezone.utc)

        # 1. Calculate the overall scan risk score.
        scores = [
            finding.score
            for finding in findings
            if finding.score is not None
        ]

        overall_risk_score = max(scores) if scores else None

        # 2. Create the scan record.
        scan = Scan(
            started_at=now,
            completed_at=now,
            status=status,
            region=region,
            total_findings=len(findings),
            risk_score=overall_risk_score,
            aws_connection_id=aws_connection_id,
        )

        db.add(scan)
        db.flush()

        # 3. Identify findings detected in the current scan.
        current_keys = {
            (
                finding.resource_type,
                finding.resource_name,
                finding.check,
            )
            for finding in findings
        }

        # 4. Compare against previous completed scans
        # belonging to the same AWS connection.
        if status == "COMPLETED" and aws_connection_id is not None:

            previous_records = (
                db.query(FindingRecord)
                .join(Scan, FindingRecord.scan_id == Scan.id)
                .filter(
                    Scan.aws_connection_id == aws_connection_id,
                    Scan.id != scan.id,
                    Scan.status == "COMPLETED",
                )
                .order_by(
                    Scan.started_at.desc(),
                    FindingRecord.id.desc(),
                )
                .all()
            )

            # Keep only the latest previous record for each finding.
            previous_findings = {}

            for record in previous_records:
                key = (
                    record.resource_type,
                    record.resource_name,
                    record.check,
                )

                if key not in previous_findings:
                    previous_findings[key] = record

            # 5. Automatically verify findings that are no longer detected.
            for key, previous in previous_findings.items():

                if key not in current_keys and previous.status != "VERIFIED":

                    previous.status = "VERIFIED"
                    previous.issue_resolved = True
                    previous.verified_at = now

                    # Preserve manual resolution.
                    # Otherwise, record the resolution as automatic.
                    if previous.resolution_method != "MANUAL":
                        previous.resolution_method = "AUTO"

                        if previous.resolved_at is None:
                            previous.resolved_at = now

                    db.add(previous)

                    # Record the automatic verification in the audit log.
                    audit_log = AuditLog(
                        performed_by_id=None,
                        action="FINDING_AUTO_VERIFIED",
                        details=(
                            f"Finding ID: {previous.id}; "
                            f"Previous Scan ID: {previous.scan_id}; "
                            f"Verification Scan ID: {scan.id}; "
                            f"AWS Connection ID: {aws_connection_id}; "
                            f"Resource: {previous.resource_name}; "
                            f"Check: {previous.check}"
                        ),
                    )

                    db.add(audit_log)

            # 6. Carry forward the workflow state of findings
            # that are still detected.
            for finding in findings:

                key = (
                    finding.resource_type,
                    finding.resource_name,
                    finding.check,
                )

                previous = previous_findings.get(key)

                if previous is None:
                    continue

                finding.assigned_to_id = previous.assigned_to_id

                if previous.status == "RESOLVED":

                    # The issue is still present, so it was not resolved.
                    finding.status = "IN_PROGRESS"
                    finding.issue_resolved = False

                elif previous.status == "VERIFIED":

                    # A previously fixed issue has appeared again.
                    finding.status = "OPEN"
                    finding.issue_resolved = False

                else:

                    finding.status = previous.status
                    finding.issue_resolved = False

        # 7. Save the current scan findings.
        for finding in findings:

            finding_record = FindingRecord(
                scan_id=scan.id,
                resource_type=finding.resource_type,
                resource_name=finding.resource_name,
                check=finding.check,
                severity=finding.severity,
                recommendation=finding.recommendation,
                exposure=finding.exposure,
                asset_sensitivity=finding.asset_sensitivity,
                exploitability=finding.exploitability,
                score=finding.score,
                risk_level=finding.risk_level,
                issue_resolved=getattr(
                    finding,
                    "issue_resolved",
                    False,
                ),
                status=getattr(
                    finding,
                    "status",
                    "OPEN",
                ),
                assigned_to_id=getattr(
                    finding,
                    "assigned_to_id",
                    None,
                ),
                resolved_at=getattr(
                    finding,
                    "resolved_at",
                    None,
                ),
                resolution_method=getattr(
                    finding,
                    "resolution_method",
                    None,
                ),
            )

            db.add(finding_record)

        # 8. Commit scan and lifecycle changes together.
        db.commit()
        db.refresh(scan)

        return scan

    except Exception:
        db.rollback()
        raise