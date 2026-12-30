# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""AWS client utilities for CloudWatch MCP Server with multi-profile support."""

from os import getenv

from boto3 import Session
from botocore.config import Config

from aws_insights_mcp import __version__ as MCP_SERVER_VERSION


def get_aws_client(
    service_name: str,
    region_name: str | None = None,
    profile_name: str | None = None,
):
    """AWS Client handler with multi-profile support and HTTP header credential isolation.

    Args:
        service_name: AWS service name (e.g., 'logs', 'cloudwatch')
        region_name: AWS region. Defaults to AWS_REGION env var or us-east-1 if not set
        profile_name: AWS CLI profile name. Falls back to AWS_PROFILE env var if not specified,
            or uses default AWS credential chain

    Returns:
        boto3 client for the specified service
    """
    # Check for per-request credentials from HTTP headers (multi-user mode)
    from aws_insights_mcp.credentials_context import get_credentials

    creds = get_credentials()

    # Configure user agent
    config = Config(user_agent_extra=f'md/aws-insights-mcp#cloudwatch#{MCP_SERVER_VERSION}')

    if creds:
        # Use credentials from HTTP headers (per-request isolation)
        region = region_name or creds.region or getenv('AWS_REGION', 'cn-north-1')
        session = Session(
            aws_access_key_id=creds.access_key_id,
            aws_secret_access_key=creds.secret_access_key,
            aws_session_token=creds.session_token,
            region_name=region,
        )
        return session.client(service_name, region_name=region, config=config)

    # Fallback: use profile or default credential chain
    if profile_name is None:
        profile_name = getenv('AWS_PROFILE', None)

    if profile_name:
        session = Session(profile_name=profile_name)
    else:
        session = Session()

    # Use provided region, or session's region, or fallback to cn-north-1
    region = region_name or session.region_name or 'cn-north-1'

    return session.client(service_name, region_name=region, config=config)
