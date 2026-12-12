from app.models.scan import Scan
from app.models.finding_record import FindingRecord
from app.models.finding import Finding
from app.services.scan_service import save_scan_results
from app.services.risk_scoring import RiskScoringService
from app.models.user import User
from app.models.aws_connection import AWSConnection
from app.models.audit_log import AuditLog
import uuid
from datetime import datetime, timezone

def create_test_aws_connection(db):
    user = User(
        full_name="Test Admin",
        email=f"test_admin_{uuid.uuid4().hex}@example.com",
        hashed_password="test_password",
        role="SUPER_ADMIN",
        status="ACTIVE",
    )

    db.add(user)
    db.flush()

    connection = AWSConnection(
        user_id=user.id,
        account_name="Lifecycle Test Account",
        aws_account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/TestRole",
        region="us-east-1",
        status="CONNECTED",
    )

    db.add(connection)
    db.commit()

    return connection

def test_resolved_finding_is_auto_verified_when_missing(db):
    connection = create_test_aws_connection(db)

    # First scan: finding is detected.
    original_finding = Finding(
        resource_type="S3 Bucket",
        resource_name="lifecycle-test-bucket",
        check="S3 PUBLIC ACCESS BLOCK",
        severity="High",
        recommendation="Block public access.",
    )

    original_finding.status = "RESOLVED"
    original_finding.issue_resolved = True
    original_finding.resolution_method = "MANUAL"
    original_finding.resolved_at = datetime.now(timezone.utc)

    first_scan = save_scan_results(
        db=db,
        findings=[original_finding],
        status="COMPLETED",
        aws_connection_id=connection.id,
    )

    original_record = (
        db.query(FindingRecord)
        .filter_by(scan_id=first_scan.id)
        .first()
    )

    assert original_record.status == "RESOLVED"

    # Second scan: finding is no longer detected.
    second_scan = save_scan_results(
        db=db,
        findings=[],
        status="COMPLETED",
        aws_connection_id=connection.id,
    )

    db.refresh(original_record)

    assert second_scan.status == "COMPLETED"
    assert original_record.status == "VERIFIED"
    assert original_record.issue_resolved is True
    assert original_record.resolution_method == "MANUAL"
    assert original_record.verified_at is not None

    # Confirm automatic verification was audited.
    audit = (
        db.query(AuditLog)
        .filter_by(action="FINDING_AUTO_VERIFIED")
        .order_by(AuditLog.id.desc())
        .first()
    )

    assert audit is not None
    assert f"Finding ID: {original_record.id}" in audit.details

def test_resolved_finding_still_detected_becomes_in_progress(db):
    connection = create_test_aws_connection(db)

    # First scan: finding is detected and manually resolved.
    original_finding = Finding(
        resource_type="S3 Bucket",
        resource_name="persistent-test-bucket",
        check="S3 PUBLIC ACCESS BLOCK",
        severity="High",
        recommendation="Block public access.",
    )

    original_finding.status = "RESOLVED"
    original_finding.issue_resolved = True
    original_finding.resolution_method = "MANUAL"
    original_finding.resolved_at = datetime.now(timezone.utc)

    first_scan = save_scan_results(
        db=db,
        findings=[original_finding],
        status="COMPLETED",
        aws_connection_id=connection.id,
    )

    original_record = (
        db.query(FindingRecord)
        .filter_by(scan_id=first_scan.id)
        .first()
    )

    assert original_record.status == "RESOLVED"

    # Second scan: the same finding is still detected.
    recurring_finding = Finding(
        resource_type="S3 Bucket",
        resource_name="persistent-test-bucket",
        check="S3 PUBLIC ACCESS BLOCK",
        severity="High",
        recommendation="Block public access.",
    )

    second_scan = save_scan_results(
        db=db,
        findings=[recurring_finding],
        status="COMPLETED",
        aws_connection_id=connection.id,
    )

    # Retrieve the new finding record.
    new_record = (
        db.query(FindingRecord)
        .filter_by(scan_id=second_scan.id)
        .first()
    )

    db.refresh(original_record)

    # Previous record must remain unchanged.
    assert original_record.status == "RESOLVED"

    # New record must return to IN_PROGRESS.
    assert new_record.status == "IN_PROGRESS"
    assert new_record.issue_resolved is False

    # Assignment should be carried forward if present.
    assert new_record.assigned_to_id == original_record.assigned_to_id

    # The issue must not be automatically verified.
    assert new_record.verified_at is None

def test_partial_scan_does_not_auto_verify_findings(db):
    connection = create_test_aws_connection(db)

    # First scan: finding is detected and resolved.
    original_finding = Finding(
        resource_type="S3 Bucket",
        resource_name="partial-test-bucket",
        check="S3 PUBLIC ACCESS BLOCK",
        severity="High",
        recommendation="Block public access.",
    )

    original_finding.status = "RESOLVED"
    original_finding.issue_resolved = True
    original_finding.resolution_method = "MANUAL"
    original_finding.resolved_at = datetime.now(timezone.utc)

    first_scan = save_scan_results(
        db=db,
        findings=[original_finding],
        status="COMPLETED",
        aws_connection_id=connection.id,
    )

    original_record = (
        db.query(FindingRecord)
        .filter_by(scan_id=first_scan.id)
        .first()
    )

    # Second scan: partial scan does not detect the finding.
    second_scan = save_scan_results(
        db=db,
        findings=[],
        status="PARTIAL",
        aws_connection_id=connection.id,
    )

    db.refresh(original_record)

    # Verify that the partial scan did not change the lifecycle.
    assert second_scan.status == "PARTIAL"
    assert original_record.status == "RESOLVED"
    assert original_record.issue_resolved is True
    assert original_record.verified_at is None

    # No automatic verification audit log should exist.
    audit = (
    db.query(AuditLog)
    .filter(
        AuditLog.action == "FINDING_AUTO_VERIFIED",
        AuditLog.details.contains(
            f"Finding ID: {original_record.id}"
        ),
    )
    .first()
)

    assert audit is None

def test_save_scan_results(db):

    try:
        # Create a sample finding.
        finding = Finding(
            resource_type="S3 Bucket",
            resource_name="test-bucket",
            check="S3 PUBLIC ACCESS BLOCK",
            severity="High",
            recommendation="Block public access to the bucket.",
        )

        # Calculate its risk score using your existing service.
        risk_scoring_service = RiskScoringService()
        risk_scoring_service.process_finding(finding)

        # Save the finding and scan to PostgreSQL.
        scan = save_scan_results(
            db=db,
            findings=[finding],
            region="us-east-1",
        )

        # Verify the scan was saved.
        saved_scan = db.query(Scan).filter_by(id=scan.id).first()

        assert saved_scan is not None
        assert saved_scan.status == "COMPLETED"
        assert saved_scan.total_findings == 1
        assert saved_scan.region == "us-east-1"

        # Verify the finding was saved.
        saved_finding = (
            db.query(FindingRecord)
            .filter_by(scan_id=scan.id)
            .first()
        )

        assert saved_finding is not None
        assert saved_finding.resource_name == "test-bucket"
        assert saved_finding.check == "S3 PUBLIC ACCESS BLOCK"
        assert saved_finding.score is not None

        print(f"\nScan saved successfully. Scan ID: {scan.id}")
        print(f"Risk score: {saved_scan.risk_score}")
        print(f"Finding score: {saved_finding.score}")

    finally:
        # Clean up the database after the test.
        db.query(FindingRecord).delete()
        db.query(Scan).delete()
        db.commit()