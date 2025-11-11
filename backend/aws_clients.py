import boto3, os
from botocore.exceptions import NoCredentialsError, PartialCredentialsError

def get_client(service: str):
    """
    boto3 default credential chain istifadə olunur:
    - ENV (AWS_ACCESS_KEY_ID və s.)
    - ~/.aws/credentials
    - IAM role (əgər varsa)
    """
    region = os.getenv("AWS_REGION", "us-east-1")
    try:
        return boto3.client(service, region_name=region)
    except (NoCredentialsError, PartialCredentialsError) as e:
        raise RuntimeError("AWS credentials not found") from e
