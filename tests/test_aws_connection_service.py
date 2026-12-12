from unittest.mock import patch, MagicMock

import pytest
from app.services.aws_credential_service import get_temporary_credentials

from app.services.aws_connection_service import verify_aws_connection
from botocore.exceptions import ClientError
from app.services.aws_connection_service import (
    create_aws_connection,
    get_user_connections,
    disable_aws_connection,
    verify_aws_role
)


@patch("app.services.aws_connection_service.boto3.client")
def test_verify_aws_role_success(mock_boto_client):
    mock_sts = MagicMock()
    mock_assumed_sts = MagicMock()

    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "TEMP_ACCESS_KEY",
            "SecretAccessKey": "TEMP_SECRET_KEY",
            "SessionToken": "TEMP_SESSION_TOKEN"
        }
    }

    mock_assumed_sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:sts::123456789012:assumed-role/TestRole/Session",
        "UserId": "TEST_USER"
    }

    mock_boto_client.side_effect = [mock_sts, mock_assumed_sts]

    result = verify_aws_role(
        role_arn="arn:aws:iam::123456789012:role/TestRole",
        external_id="test-external-id",
        expected_account_id="123456789012"
    )

    assert result["account_id"] == "123456789012"
    assert result["user_id"] == "TEST_USER"


@patch("app.services.aws_connection_service.boto3.client")
def test_verify_aws_role_account_mismatch(mock_boto_client):
    mock_sts = MagicMock()
    mock_assumed_sts = MagicMock()

    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "TEMP_ACCESS_KEY",
            "SecretAccessKey": "TEMP_SECRET_KEY",
            "SessionToken": "TEMP_SESSION_TOKEN"
        }
    }

    mock_assumed_sts.get_caller_identity.return_value = {
        "Account": "999999999999",
        "Arn": "arn:aws:sts::999999999999:assumed-role/TestRole/Session",
        "UserId": "TEST_USER"
    }

    mock_boto_client.side_effect = [mock_sts, mock_assumed_sts]

    with pytest.raises(ValueError, match="AWS account mismatch"):
        verify_aws_role(
            role_arn="arn:aws:iam::123456789012:role/TestRole",
            external_id="test-external-id",
            expected_account_id="123456789012"
        )



def test_create_aws_connection_success():
    db = MagicMock()

    connection = create_aws_connection(
        db=db,
        user_id=1,
        account_name="My AWS Account",
        aws_account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelRole",
        region="us-east-1"
    )

    assert connection.user_id == 1
    assert connection.account_name == "My AWS Account"
    assert connection.aws_account_id == "123456789012"
    assert connection.status == "PENDING"

    db.add.assert_called_once_with(connection)
    db.commit.assert_called_once()
    db.refresh.assert_called_once_with(connection)


def test_create_aws_connection_invalid_account_id():
    db = MagicMock()

    with pytest.raises(ValueError, match="12 digits"):
        create_aws_connection(
            db=db,
            user_id=1,
            account_name="Invalid Account",
            aws_account_id="12345",
            role_arn="arn:aws:iam::123456789012:role/TestRole"
        )

    db.add.assert_not_called()
    db.commit.assert_not_called()


def test_create_aws_connection_invalid_role_arn():
    db = MagicMock()

    with pytest.raises(ValueError, match="Invalid IAM Role ARN"):
        create_aws_connection(
            db=db,
            user_id=1,
            account_name="Invalid Role",
            aws_account_id="123456789012",
            role_arn="invalid-role-arn"
        )

    db.add.assert_not_called()


def test_get_user_connections():
    db = MagicMock()
    mock_query = db.query.return_value

    expected_connections = [MagicMock(), MagicMock()]
    mock_query.filter.return_value.order_by.return_value.all.return_value = (
        expected_connections
    )

    result = get_user_connections(db, user_id=1)

    assert result == expected_connections
    db.query.assert_called_once()


def test_disable_aws_connection_success():
    db = MagicMock()
    mock_query = db.query.return_value

    connection = MagicMock()
    connection.status = "CONNECTED"

    mock_query.filter.return_value.first.return_value = connection

    result = disable_aws_connection(
        db=db,
        connection_id=1,
        user_id=1
    )

    assert result == connection
    assert connection.status == "DISABLED"

    db.commit.assert_called_once()
    db.refresh.assert_called_once_with(connection)


def test_disable_aws_connection_not_owned():
    db = MagicMock()
    mock_query = db.query.return_value

    mock_query.filter.return_value.first.return_value = None

    result = disable_aws_connection(
        db=db,
        connection_id=1,
        user_id=2
    )

    assert result is None
    db.commit.assert_not_called()

@patch("app.services.aws_connection_service.verify_aws_role")
def test_verify_aws_connection_success(mock_verify):
    db = MagicMock()
    connection = MagicMock()

    connection.status = "PENDING"
    connection.role_arn = "arn:aws:iam::123456789012:role/TestRole"
    connection.external_id = "test-external-id"
    connection.aws_account_id = "123456789012"
    connection.region = "us-east-1"

    db.query.return_value.filter.return_value.first.return_value = connection

    mock_verify.return_value = {
        "account_id": "123456789012",
        "arn": "arn:aws:sts::123456789012:assumed-role/TestRole/Session",
        "user_id": "TEST_USER"
    }

    result = verify_aws_connection(db, 1, 1)

    assert result["status"] == "CONNECTED"
    assert connection.status == "CONNECTED"
    assert connection.last_verified_at is not None
    assert connection.last_error is None
    db.commit.assert_called_once()


@patch("app.services.aws_connection_service.verify_aws_role")
def test_verify_aws_connection_account_mismatch(mock_verify):
    db = MagicMock()
    connection = MagicMock()

    connection.status = "PENDING"
    connection.role_arn = "arn:aws:iam::123456789012:role/TestRole"
    connection.external_id = "test-external-id"
    connection.aws_account_id = "123456789012"
    connection.region = "us-east-1"

    db.query.return_value.filter.return_value.first.return_value = connection

    mock_verify.side_effect = ValueError("AWS account mismatch")

    with pytest.raises(ValueError, match="AWS account mismatch"):
        verify_aws_connection(db, 1, 1)

    assert connection.status == "FAILED"
    assert connection.last_error == "AWS account mismatch"
    db.commit.assert_called_once()


@patch("app.services.aws_connection_service.verify_aws_role")
def test_verify_aws_connection_permission_error(mock_verify):
    db = MagicMock()
    connection = MagicMock()

    connection.status = "PENDING"
    connection.role_arn = "arn:aws:iam::123456789012:role/TestRole"
    connection.external_id = "test-external-id"
    connection.aws_account_id = "123456789012"
    connection.region = "us-east-1"

    db.query.return_value.filter.return_value.first.return_value = connection

    mock_verify.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Not authorized"
            }
        },
        "AssumeRole"
    )

    with pytest.raises(ValueError, match="AWS verification failed: AccessDenied"):
        verify_aws_connection(db, 1, 1)

    assert connection.status == "FAILED"
    assert "AccessDenied" in connection.last_error
    db.commit.assert_called_once()


def test_verify_aws_connection_disabled():
    db = MagicMock()
    connection = MagicMock()

    connection.status = "DISABLED"

    db.query.return_value.filter.return_value.first.return_value = connection

    with pytest.raises(ValueError, match="connection is disabled"):
        verify_aws_connection(db, 1, 1)

    db.commit.assert_not_called()

@patch("app.services.aws_credential_service.boto3.client")
def test_get_temporary_credentials_success(mock_boto_client):
    from datetime import datetime, timezone

    mock_sts = MagicMock()

    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "TEMP_ACCESS_KEY",
            "SecretAccessKey": "TEMP_SECRET_KEY",
            "SessionToken": "TEMP_SESSION_TOKEN",
            "Expiration": datetime.now(timezone.utc)
        }
    }

    mock_boto_client.return_value = mock_sts

    result = get_temporary_credentials(
        role_arn="arn:aws:iam::020426223371:role/CloudSentinelScannerRole",
        external_id="test-external-id"
    )

    assert result["aws_access_key_id"] == "TEMP_ACCESS_KEY"
    assert result["aws_secret_access_key"] == "TEMP_SECRET_KEY"
    assert result["aws_session_token"] == "TEMP_SESSION_TOKEN"

    mock_sts.assume_role.assert_called_once()