import boto3


class AWSClient:

    def __init__(
        self,
        region_name="us-east-1",
        aws_access_key_id=None,
        aws_secret_access_key=None,
        aws_session_token=None
    ):
        credentials = {}

        if aws_access_key_id and aws_secret_access_key and aws_session_token:
            credentials = {
                "aws_access_key_id": aws_access_key_id,
                "aws_secret_access_key": aws_secret_access_key,
                "aws_session_token": aws_session_token
            }

        self.iam = boto3.client(
            "iam",
            region_name=region_name,
            **credentials
        )

        self.s3 = boto3.client(
            "s3",
            region_name=region_name,
            **credentials
        )

        self.ec2 = boto3.client(
            "ec2",
            region_name=region_name,
            **credentials
        )

        self.rds = boto3.client(
            "rds",
            region_name=region_name,
            **credentials
        )

        self.cloudtrail = boto3.client(
            "cloudtrail",
            region_name=region_name,
            **credentials
        )