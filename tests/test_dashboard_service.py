import uuid
from datetime import datetime, timezone, timedelta

from app.models.user import User
from app.models.aws_connection import AWSConnection
from app.models.scan import Scan
from app.models.finding_record import FindingRecord

from app.services.dashboard_service import (
    get_dashboard_summary,
    get_risk_distribution,
    get_lifecycle_distribution,
    get_recent_scans,
)


def create_user_and_connection(db, name):
    user = User(
        full_name=name,
        email=f"{uuid.uuid4().hex}@example.com",
        hashed_password="test_password",
        role="ADMIN",
        status="ACTIVE",
    )

    db.add(user)
    db.flush()

    connection = AWSConnection(
        user_id=user.id,
        account_name=f"{name} AWS Account",
        aws_account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/TestRole",
        region="us-east-1",
        status="CONNECTED",
    )

    db.add(connection)
    db.flush()

    return user, connection


def create_scan(db, connection, started_at):
    scan = Scan(
        aws_connection_id=connection.id,
        started_at=started_at,
        completed_at=started_at + timedelta(minutes=2),
        status="COMPLETED",
        region="us-east-1",
        total_findings=0,
    )

    db.add(scan)
    db.flush()

    return scan


def create_finding(
    db,
    scan,
    resource_name,
    check,
    risk_level,
    status="OPEN",
):
    finding = FindingRecord(
        scan_id=scan.id,
        resource_type="S3 Bucket",
        resource_name=resource_name,
        check=check,
        severity="High",
        risk_level=risk_level,
        score=80,
        status=status,
        issue_resolved=status in ["RESOLVED", "VERIFIED"],
    )

    db.add(finding)
    db.flush()

    return finding


def test_dashboard_summary_uses_latest_unique_findings(db):
    user, connection = create_user_and_connection(db, "Dashboard User")

    now = datetime.now(timezone.utc)

    first_scan = create_scan(
        db,
        connection,
        now - timedelta(days=2),
    )

    second_scan = create_scan(
        db,
        connection,
        now - timedelta(days=1),
    )

    # Same issue appears in both scans.
    create_finding(
        db,
        first_scan,
        "test-bucket",
        "PUBLIC_ACCESS",
        "Critical",
        "OPEN",
    )

    create_finding(
        db,
        second_scan,
        "test-bucket",
        "PUBLIC_ACCESS",
        "High",
        "ASSIGNED",
    )

    # A separate resolved issue.
    create_finding(
        db,
        second_scan,
        "resolved-bucket",
        "ENCRYPTION",
        "Medium",
        "RESOLVED",
    )

    # A separate verified issue.
    create_finding(
        db,
        second_scan,
        "verified-bucket",
        "LOGGING",
        "Low",
        "VERIFIED",
    )

    db.commit()

    result = get_dashboard_summary(db, user.id)

    assert result["total_scans"] == 2
    assert result["connected_accounts"] == 1

    # Four records, but only three unique issues.
    assert result["total_findings"] == 3

    assert result["active_findings"] == 1
    assert result["critical_findings"] == 0
    assert result["high_findings"] == 1

    assert result["resolved_findings"] == 1
    assert result["verified_findings"] == 1


def test_dashboard_does_not_expose_other_users_data(db):
    user1, connection1 = create_user_and_connection(db, "User One")
    user2, connection2 = create_user_and_connection(db, "User Two")

    now = datetime.now(timezone.utc)

    scan1 = create_scan(db, connection1, now)
    scan2 = create_scan(
        db,
        connection2,
        now + timedelta(minutes=1),
    )

    create_finding(
        db,
        scan1,
        "user-one-bucket",
        "PUBLIC_ACCESS",
        "High",
    )

    create_finding(
        db,
        scan2,
        "user-two-bucket",
        "PUBLIC_ACCESS",
        "Critical",
    )

    db.commit()

    result = get_dashboard_summary(db, user1.id)

    assert result["total_scans"] == 1
    assert result["total_findings"] == 1
    assert result["critical_findings"] == 0
    assert result["high_findings"] == 1


def test_dashboard_risk_distribution(db):
    user, connection = create_user_and_connection(db, "Risk User")

    now = datetime.now(timezone.utc)
    scan = create_scan(db, connection, now)

    create_finding(
        db, scan, "bucket-1", "CHECK-1", "Critical", "OPEN"
    )

    create_finding(
        db, scan, "bucket-2", "CHECK-2", "High", "OPEN"
    )

    create_finding(
        db, scan, "bucket-3", "CHECK-3", "Medium", "RESOLVED"
    )

    db.commit()

    result = get_risk_distribution(db, user.id)

    assert result == {
        "Critical": 1,
        "High": 1,
        "Medium": 0,
        "Low": 0,
    }


def test_dashboard_lifecycle_distribution(db):
    user, connection = create_user_and_connection(db, "Lifecycle User")

    now = datetime.now(timezone.utc)
    scan = create_scan(db, connection, now)

    for index, status in enumerate(
        ["OPEN", "ASSIGNED", "IN_PROGRESS", "RESOLVED", "VERIFIED"]
    ):
        create_finding(
            db,
            scan,
            f"bucket-{index}",
            f"CHECK-{index}",
            "High",
            status,
        )

    db.commit()

    result = get_lifecycle_distribution(db, user.id)

    assert result == {
        "OPEN": 1,
        "ASSIGNED": 1,
        "IN_PROGRESS": 1,
        "RESOLVED": 1,
        "VERIFIED": 1,
    }


def test_recent_scans_only_returns_user_scans(db):
    user1, connection1 = create_user_and_connection(db, "Recent User")
    user2, connection2 = create_user_and_connection(db, "Other User")

    now = datetime.now(timezone.utc)

    create_scan(db, connection1, now - timedelta(days=2))
    create_scan(db, connection1, now - timedelta(days=1))
    create_scan(db, connection2, now)

    db.commit()

    result = get_recent_scans(db, user1.id, limit=5)

    assert len(result) == 2

    assert all(
        scan.aws_connection_id == connection1.id
        for scan in result
    )