import boto3
import re

from datetime import datetime, timezone
from botocore.exceptions import ClientError, BotoCoreError
from sqlalchemy.orm import Session

from app.models.aws_connection import AWSConnection


def verify_aws_role(
    role_arn: str,
    external_id: str,
    expected_account_id: str,
    region: str = "us-east-1"
):
    """Verify an AWS connection using STS AssumeRole."""

    sts_client = boto3.client("sts", region_name=region)

    response = sts_client.assume_role(
        RoleArn=role_arn,
        RoleSessionName="CloudSentinelConnectionCheck",
        ExternalId=external_id,
        DurationSeconds=900
    )

    credentials = response["Credentials"]

    assumed_role_sts = boto3.client(
        "sts",
        region_name=region,
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"]
    )

    identity = assumed_role_sts.get_caller_identity()

    actual_account_id = identity["Account"]

    if actual_account_id != expected_account_id:
        raise ValueError(
            f"AWS account mismatch. Expected {expected_account_id}, "
            f"but connected to {actual_account_id}."
        )

    return {
        "account_id": actual_account_id,
        "arn": identity["Arn"],
        "user_id": identity["UserId"]
    }


def create_aws_connection(
    db: Session,
    user_id: int,
    account_name: str,
    aws_account_id: str,
    role_arn: str,
    region: str = "us-east-1"
):
    """Create and save a new AWS connection."""

    if not re.fullmatch(r"\d{12}", aws_account_id):
        raise ValueError("AWS Account ID must contain exactly 12 digits.")

    arn_pattern = (
        rf"^arn:(aws|aws-us-gov|aws-cn):iam::{aws_account_id}:role/.+$"
    )

    if not re.fullmatch(arn_pattern, role_arn):
        raise ValueError("Invalid IAM Role ARN or account ID mismatch.")

    connection = AWSConnection(
        user_id=user_id,
        account_name=account_name,
        aws_account_id=aws_account_id,
        role_arn=role_arn,
        region=region,
        status="PENDING"
    )

    db.add(connection)
    db.commit()
    db.refresh(connection)

    return connection


def get_user_connections(db: Session, user_id: int):
    """Return only connections owned by the specified user."""

    return (
        db.query(AWSConnection)
        .filter(AWSConnection.user_id == user_id)
        .order_by(AWSConnection.created_at.desc())
        .all()
    )


def disable_aws_connection(
    db: Session,
    connection_id: int,
    user_id: int
):
    """Disable a connection only if it belongs to the user."""

    connection = (
        db.query(AWSConnection)
        .filter(
            AWSConnection.id == connection_id,
            AWSConnection.user_id == user_id
        )
        .first()
    )

    if not connection:
        return None

    connection.status = "DISABLED"
    connection.last_error = None

    db.commit()
    db.refresh(connection)

    return connection

def verify_aws_connection(
    db: Session,
    connection_id: int,
    user_id: int
):
    """Verify an owned AWS connection and update its status."""

    connection = (
        db.query(AWSConnection)
        .filter(
            AWSConnection.id == connection_id,
            AWSConnection.user_id == user_id
        )
        .first()
    )

    if not connection:
        return None

    if connection.status == "DISABLED":
        raise ValueError("This AWS connection is disabled.")

    try:
        identity = verify_aws_role(
            role_arn=connection.role_arn,
            external_id=connection.external_id,
            expected_account_id=connection.aws_account_id,
            region=connection.region
        )

        connection.status = "CONNECTED"
        connection.last_verified_at = datetime.now(timezone.utc)
        connection.last_error = None

        db.commit()
        db.refresh(connection)

        return {
            "status": connection.status,
            "account_id": identity["account_id"],
            "assumed_role_arn": identity["arn"]
        }

    except ValueError as e:
        connection.status = "FAILED"
        connection.last_error = str(e)

    except ClientError as e:
        connection.status = "FAILED"
        error_code = e.response.get("Error", {}).get("Code", "AWS_ERROR")
        connection.last_error = f"AWS verification failed: {error_code}"

    except BotoCoreError:
        connection.status = "FAILED"
        connection.last_error = "Unable to communicate with AWS STS."

    db.commit()

    raise ValueError(connection.last_error)