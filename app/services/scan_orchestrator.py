from sqlalchemy.orm import Session

from app.models.aws_connection import AWSConnection
from app.scanners.iam_scanner import IAMScanner
from app.scanners.ec2_scanner import EC2Scanner
from app.scanners.rds_scanner import RDSScanner
from app.scanners.s3_scanner import S3Scanner
from app.scanners.cloudtrail_scanner import CloudTrailScanner
from app.scanners.ebs_scanner import EBSScanner

from app.clients.aws_client import AWSClient
from app.services.aws_credential_service import get_temporary_credentials
from app.services.risk_scoring import RiskScoringService
from app.services.scan_service import save_scan_results


def run_full_scan(db: Session, aws_connection: AWSConnection):

    # Get connection details
    region = aws_connection.region or "us-east-1"

    # Obtain temporary AWS credentials using STS
    credentials = get_temporary_credentials(
        role_arn=aws_connection.role_arn,
        external_id=aws_connection.external_id,
        region=region
    )

    # Initialize AWS client using temporary credentials
    aws_client = AWSClient(
        region_name=region,
        aws_access_key_id=credentials["aws_access_key_id"],
        aws_secret_access_key=credentials["aws_secret_access_key"],
        aws_session_token=credentials["aws_session_token"]
    )

    # Initialize all six scanners
    scanners = [
        IAMScanner(aws_client),
        EC2Scanner(aws_client),
        RDSScanner(aws_client),
        S3Scanner(aws_client),
        CloudTrailScanner(aws_client),
        EBSScanner(aws_client)
    ]

    all_findings = []
    scanner_errors = {}

    # Execute scanners
    for scanner in scanners:
        try:
            findings = scanner.scan()
            all_findings.extend(findings)

        except Exception as e:
            scanner_errors[scanner.__class__.__name__] = str(e)

            print(
                f"Error occurred while scanning with "
                f"{scanner.__class__.__name__}: {e}"
            )

    # Determine scan status
    scanner_status = "COMPLETED" if not scanner_errors else "PARTIAL"

    # Apply risk scoring
    risk_scoring_service = RiskScoringService()

    for finding in all_findings:
        try:
            risk_scoring_service.process_finding(finding)

        except ValueError as e:
            print(
                f"Error processing finding "
                f"{finding.resource_name}: {e}"
            )

    # Save scan results against the selected AWS connection
    scan = save_scan_results(
        db=db,
        findings=all_findings,
        region=region,
        status=scanner_status,
        aws_connection_id=aws_connection.id
    )

    print(f"\nScan saved successfully. Scan ID: {scan.id}")
    print(f"AWS Connection ID: {aws_connection.id}")
    print(f"Total findings: {len(all_findings)}")
    print(f"Risk score: {scan.risk_score}")

    if scanner_errors:
        print("\nErrors occurred during scanning:")

        for scanner_name, error_msg in scanner_errors.items():
            print(f"{scanner_name}: {error_msg}")

    return scan, all_findings, scanner_errors