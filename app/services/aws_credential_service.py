import boto3


def get_temporary_credentials(
    role_arn: str,
    external_id: str,
    region: str = "us-east-1"
):
    """
    Obtain temporary AWS credentials using STS AssumeRole.
    """

    sts_client = boto3.client(
        "sts",
        region_name=region
    )

    response = sts_client.assume_role(
        RoleArn=role_arn,
        RoleSessionName="CloudSentinelSecurityScan",
        ExternalId=external_id,
        DurationSeconds=3600
    )

    credentials = response["Credentials"]

    return {
        "aws_access_key_id": credentials["AccessKeyId"],
        "aws_secret_access_key": credentials["SecretAccessKey"],
        "aws_session_token": credentials["SessionToken"],
        "expiration": credentials["Expiration"]
    }