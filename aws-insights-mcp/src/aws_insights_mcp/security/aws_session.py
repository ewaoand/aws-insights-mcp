"""AWS Session factory - creates boto3 sessions with per-request credential isolation.

All tools should use get_aws_session() instead of boto3.Session() directly.
This ensures HTTP header credentials are used when available (multi-user mode).
"""

import os

import boto3

from aws_insights_mcp.credentials_context import get_credentials

DEFAULT_REGION = os.environ.get('AWS_REGION', 'cn-north-1')


def get_aws_session(
    region: str | None = None,
    aws_profile: str | None = None,
) -> boto3.Session:
    """Create a boto3 Session with per-request credential isolation.

    Priority:
    1. HTTP header credentials (from contextvar, multi-user mode)
    2. AWS profile (from parameter or AWS_PROFILE env var)
    3. Default credential chain

    Args:
        region: AWS region. Falls back to header region, then AWS_REGION env, then cn-north-1.
        aws_profile: AWS profile name. Ignored when header credentials are present.

    Returns:
        boto3.Session configured with appropriate credentials and region.
    """
    creds = get_credentials()

    if creds:
        # Use credentials from HTTP headers (per-request isolation)
        effective_region = region or creds.region or DEFAULT_REGION
        return boto3.Session(
            aws_access_key_id=creds.access_key_id,
            aws_secret_access_key=creds.secret_access_key,
            aws_session_token=creds.session_token,
            region_name=effective_region,
        )

    # Fallback: use profile or default credential chain
    profile_name = aws_profile or os.environ.get('AWS_PROFILE') or None
    effective_region = region or DEFAULT_REGION

    if profile_name and profile_name != 'default':
        return boto3.Session(profile_name=profile_name, region_name=effective_region)
    else:
        return boto3.Session(region_name=effective_region)
