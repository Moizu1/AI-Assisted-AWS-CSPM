from unittest.mock import patch, MagicMock

from app.services import scan_orchestrator


def run_mock_scan(simulate_rds_failure=False):

    db = MagicMock()

    aws_connection = MagicMock()
    aws_connection.id = 1
    aws_connection.role_arn = "arn:aws:iam::123456789012:role/TestRole"
    aws_connection.external_id = "test-external-id"
    aws_connection.region = "us-east-1"

    temporary_credentials = {
        "aws_access_key_id": "test-access-key",
        "aws_secret_access_key": "test-secret-key",
        "aws_session_token": "test-session-token",
    }

    with patch.object(
        scan_orchestrator,
        "get_temporary_credentials",
        return_value=temporary_credentials
    ) as mock_credentials, \
         patch.object(scan_orchestrator, "AWSClient"), \
         patch.object(scan_orchestrator, "IAMScanner") as mock_iam, \
         patch.object(scan_orchestrator, "EC2Scanner") as mock_ec2, \
         patch.object(scan_orchestrator, "RDSScanner") as mock_rds, \
         patch.object(scan_orchestrator, "S3Scanner") as mock_s3, \
         patch.object(scan_orchestrator, "CloudTrailScanner") as mock_cloudtrail, \
         patch.object(scan_orchestrator, "EBSScanner") as mock_ebs, \
         patch.object(scan_orchestrator, "RiskScoringService"), \
         patch.object(scan_orchestrator, "save_scan_results") as mock_save:

        sample_finding = MagicMock()
        sample_finding.resource_name = "test-user"

        mock_iam.return_value.scan.return_value = [sample_finding]

        mock_ec2.return_value.scan.return_value = []
        mock_rds.return_value.scan.return_value = []
        mock_s3.return_value.scan.return_value = []
        mock_cloudtrail.return_value.scan.return_value = []
        mock_ebs.return_value.scan.return_value = []

        if simulate_rds_failure:
            mock_rds.return_value.scan.side_effect = Exception(
                "Simulated RDS scan failure"
            )

        mock_scan = MagicMock()
        mock_scan.id = 101
        mock_scan.status = (
            "PARTIAL" if simulate_rds_failure else "COMPLETED"
        )
        mock_scan.risk_score = 80.0

        mock_save.return_value = mock_scan

        scan, findings, scanner_errors = scan_orchestrator.run_full_scan(
            db=db,
            aws_connection=aws_connection
        )

        return (
            scan,
            findings,
            scanner_errors,
            db,
            aws_connection,
            mock_credentials,
            mock_save,
            mock_iam,
            mock_ec2,
            mock_rds,
            mock_s3,
            mock_cloudtrail,
            mock_ebs,
            sample_finding
        )


def test_scan_partial_when_scanner_fails():

    (
        scan,
        findings,
        scanner_errors,
        db,
        connection,
        mock_credentials,
        mock_save,
        mock_iam,
        mock_ec2,
        mock_rds,
        mock_s3,
        mock_cloudtrail,
        mock_ebs,
        sample_finding
    ) = run_mock_scan(simulate_rds_failure=True)

    assert scan.status == "PARTIAL"

    assert "MagicMock" in scanner_errors
    assert scanner_errors["MagicMock"] == "Simulated RDS scan failure"

    assert len(findings) == 1
    assert findings[0] is sample_finding

    # Scanners after RDS must still execute.
    mock_s3.return_value.scan.assert_called_once()
    mock_cloudtrail.return_value.scan.assert_called_once()
    mock_ebs.return_value.scan.assert_called_once()

    # Verify temporary credentials were requested.
    mock_credentials.assert_called_once_with(
        role_arn=connection.role_arn,
        external_id=connection.external_id,
        region=connection.region
    )

    # Verify scan results were saved.
    mock_save.assert_called_once()

    assert mock_save.call_args.kwargs["status"] == "PARTIAL"
    assert mock_save.call_args.kwargs["aws_connection_id"] == connection.id

    # The orchestrator must not close the caller's database session.
    db.close.assert_not_called()


def test_scan_completed_when_all_scanners_succeed():

    (
        scan,
        findings,
        scanner_errors,
        db,
        connection,
        mock_credentials,
        mock_save,
        mock_iam,
        mock_ec2,
        mock_rds,
        mock_s3,
        mock_cloudtrail,
        mock_ebs,
        sample_finding
    ) = run_mock_scan(simulate_rds_failure=False)

    assert scan.status == "COMPLETED"
    assert scanner_errors == {}

    assert len(findings) == 1

    # Verify all six scanners executed.
    mock_iam.return_value.scan.assert_called_once()
    mock_ec2.return_value.scan.assert_called_once()
    mock_rds.return_value.scan.assert_called_once()
    mock_s3.return_value.scan.assert_called_once()
    mock_cloudtrail.return_value.scan.assert_called_once()
    mock_ebs.return_value.scan.assert_called_once()

    # Verify results were saved against the selected connection.
    mock_save.assert_called_once()

    assert mock_save.call_args.kwargs["status"] == "COMPLETED"
    assert mock_save.call_args.kwargs["aws_connection_id"] == connection.id

    db.close.assert_not_called()