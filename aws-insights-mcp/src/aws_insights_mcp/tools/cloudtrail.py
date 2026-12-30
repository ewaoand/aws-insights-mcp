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

"""The CloudTrail Lake tool: runs an SQL query on CloudTrail Lake and returns its results."""

"""CloudTrail tools for MCP server."""

import os
import time
from typing import Annotated

import boto3
from botocore.config import Config
from fastmcp import Context, FastMCP
from loguru import logger
from pydantic import Field

from aws_insights_mcp import __version__ as MCP_SERVER_VERSION
from aws_insights_mcp.cloudtrail.models import (
    QueryResult,
)
from aws_insights_mcp.parameters import with_call_parameters


class CloudTrailTools:
    """CloudTrail tools for MCP server."""

    def __init__(self):
        """Initialize the CloudTrail tools."""
        pass

    def _get_cloudtrail_client(self, region: str):
        """Create a CloudTrail client for the specified region."""
        from aws_insights_mcp.credentials_context import get_credentials

        config = Config(
            user_agent_extra=f'md/aws-insights-mcp#cloudtrail#{MCP_SERVER_VERSION}'
        )

        try:
            creds = get_credentials()
            if creds:
                # Use credentials from HTTP headers (per-request isolation)
                effective_region = region or creds.region or 'cn-north-1'
                return boto3.Session(
                    aws_access_key_id=creds.access_key_id,
                    aws_secret_access_key=creds.secret_access_key,
                    aws_session_token=creds.session_token,
                    region_name=effective_region,
                ).client('cloudtrail', config=config)
            elif aws_profile := os.environ.get('AWS_PROFILE'):
                return boto3.Session(profile_name=aws_profile, region_name=region).client(
                    'cloudtrail', config=config
                )
            else:
                return boto3.Session(region_name=region).client('cloudtrail', config=config)
        except Exception as e:
            logger.error(f'Error creating CloudTrail client for region {region}: {str(e)}')
            raise

    def register(self, mcp):
        """Register all CloudTrail tools with the MCP server."""

        # Register lake_query tool
        mcp.tool(name='lake_query')(with_call_parameters(self.lake_query))




    async def lake_query(
        self,
        ctx: Context,
        sql: Annotated[
            str,
            Field(
                description="SQL query to execute against CloudTrail Lake. IMPORTANT: You must include a valid Event Data Store (EDS) ID in the FROM clause of your SQL query. Use list_event_data_stores tool to get available EDS IDs first. CloudTrail Lake only supports SELECT statements using Trino-compatible SQL syntax. Example: SELECT * FROM 0233062b-51c6-4d18-8dec-a8c90da840d9 WHERE eventname = 'ConsoleLogin'"
            ),
        ],
        wait_for_completion: Annotated[
            bool,
            Field(
                description='Whether to wait for query completion and return results. If False, returns immediately with query_id for manual result fetching using get_query_results. Default: True'
            ),
        ] = True,
        region: Annotated[
            str,
            Field(description='AWS region to query. Defaults to cn-north-1.'),
        ] = 'cn-north-1',
    ) -> QueryResult:
        """Execute a SQL query against CloudTrail Lake for complex analytics and filtering.

        CloudTrail Lake allows you to run SQL queries against your CloudTrail events for advanced
        analysis. This is more powerful than the basic lookup functions and allows for complex
        filtering, aggregation, and analysis.

        PAGINATION WORKFLOW:
        For large result sets, you have two options:
        1. Use wait_for_completion=False to get the query_id immediately, then use get_query_results with pagination
        2. Use wait_for_completion=True (default) to get first page of results, then use get_query_results with next_token for additional pages

        IMPORTANT LIMITATIONS:
        - CloudTrail Lake only supports SELECT statements using Trino-compatible SQL syntax
        - INSERT, UPDATE, DELETE, CREATE, DROP, and other DDL/DML operations are not supported
        - Do not use Common Table Expression (CTE)
        - Your SQL query MUST include a valid Event Data Store (EDS) ID in the FROM clause
        - Use the list_event_data_stores tool first to get available EDS IDs, then reference the EDS ID
          directly in your FROM clause
        - Always use a start and end time using eventtime or have a limit on total output by default

        CLOUDTRAIL EVENT SCHEMA:
        All CloudTrail events contain these key fields that you can query:

        Core Fields (Always Present):
        - eventTime: UTC timestamp when request completed
        - eventVersion: Log format version (current: 1.11)
        - eventSource: AWS service name (e.g., "s3.amazonaws.com")
        - eventName: API action name
        - awsRegion: AWS region where request was made
        - sourceIPAddress: IP address of requester
        - eventID: Unique GUID for this event
        - eventType: AwsApiCall, AwsServiceEvent, AwsConsoleAction, AwsConsoleSignIn, AwsVpceEvent
        - eventCategory: Management, Data, NetworkActivity, Insight

        UserIdentity Object (Always Present):
        - userIdentity.type: Root, IAMUser, AssumedRole, Role, FederatedUser, Directory, AWSAccount, AWSService, IdentityCenterUser, SAMLUser, WebIdentityUser, Unknown
        - userIdentity.principalId: Unique identifier for the entity
        - userIdentity.arn: ARN of the principal
        - userIdentity.accountId: Account that owns the entity
        - userIdentity.accessKeyId: Access key used (may be empty for security)
        - userIdentity.userName: Friendly name (when available)
        - userIdentity.invokedBy: AWS service that made the request
        - userIdentity.identityProvider: External identity provider (SAML/Web)
        - userIdentity.credentialId: Bearer token credential ID
        - userIdentity.sessionContext: For temporary credentials (AssumedRole, FederatedUser)
          - sessionIssuer.type: Source type (Root, IAMUser, Role)
          - sessionIssuer.principalId: Internal ID of issuer
          - sessionIssuer.arn: ARN of issuer
          - sessionIssuer.accountId: Account of issuer
          - sessionIssuer.userName: Name of credential issuer
          - attributes.mfaAuthenticated: "true"/"false" if MFA was used
          - attributes.creationDate: When credentials were issued (ISO 8601)
          - webIdFederationData.federatedProvider: Identity provider name
          - webIdFederationData.attributes: Provider-specific attributes
          - sourceIdentity: Original user identity for role chaining
          - ec2RoleDelivery: "1.0" or "2.0" for IMDS version
          - assumedRoot: True for AssumeRoot sessions
        - userIdentity.onBehalfOf: IAM Identity Center user info
          - userId: Identity Center user ID
          - identityStoreArn: Identity store ARN
        - userIdentity.inScopeOf: Service scope information
          - sourceArn: Invoking resource ARN
          - sourceAccount: Source account ID
          - issuerType: Credential issuer type
          - credentialsIssuedTo: Credential target resource

        Optional Fields (Conditionally Present):
        - userAgent: Client that made the request (max 1KB)
        - errorCode: AWS service error code if request failed (max 1KB)
        - errorMessage: Error description if request failed (max 1KB)
        - requestParameters: Request parameters (object, max 100KB)
        - responseElements: Response elements for write operations (object, max 100KB)
        - additionalEventData: Additional event data (object, max 28KB)
        - requestID: Service-generated request identifier (max 1KB)
        - apiVersion: API version for AwsApiCall events
        - managementEvent: True if management event
        - readOnly: true/false if read-only operation
        - resources: Array of resources accessed
          - resources[].type: Resource type (e.g., "AWS::S3::Object", "AWS::DynamoDB::Table")
          - resources[].ARN: Resource ARN
          - resources[].accountId: Resource owner account
        - recipientAccountId: Account that received the event
        - serviceEventDetails: Service event details (object, max 100KB)
        - sharedEventID: Shared GUID for cross-account events
        - vpcEndpointId: VPC endpoint identifier (for network events)
        - vpcEndpointAccountId: VPC endpoint owner account
        - addendum: Information about delayed/updated events
          - reason: Why event was delayed (DELIVERY_DELAY, UPDATED_DATA, SERVICE_OUTAGE)
          - updatedFields: Event record fields updated by addendum
          - originalRequestID: Original unique ID of request
          - originalEventID: Original event ID
        - sessionCredentialFromConsole: "true" if from console session
        - eventContext: Enriched event context (tags, IAM conditions)
          - requestContext: IAM condition keys evaluated during authorization
          - tagContext: Tags associated with resources and IAM principals
            - resourceTags: Array of resource tag information
              - resourceTags[].arn: ARN of the tagged resource
              - resourceTags[].tags: Object containing tag key-value pairs
            - principalTags: Tags associated with the IAM principal making the request
        - edgeDeviceDetails: Edge device information (object, max 28KB)
        - tlsDetails: TLS connection information
          - tlsVersion: TLS version used
          - cipherSuite: Cipher suite used
          - clientProvidedHostHeader: Client-provided hostname

        Example SQL queries:
        - SELECT eventname, count(*) FROM eds-id WHERE eventtime > '2025-01-01 00:00:00' GROUP BY eventname
        - SELECT errorcode, errormessage, eventname FROM eds-id WHERE errorcode IS NOT NULL OR errormessage IS NOT NULL LIMIT 10
        - SELECT eventname, resources FROM eds-id WHERE any_match(resources, x -> x.type = 'AWS::S3::Object') LIMIT 10
        - SELECT useridentity.sessioncontext.sessionissuer.username FROM eds-id WHERE useridentity.type = 'AssumedRole' LIMIT 10
        - SELECT sourceipaddress, count(*) FROM eds-id WHERE eventname = 'ConsoleLogin' GROUP BY sourceipaddress LIMIT 10
        - SELECT eventname, filter(resources, x -> x.type = 'AWS::Lambda::Function') as lambda_resources FROM eds-id WHERE cardinality(filter(resources, x -> x.type = 'AWS::Lambda::Function')) > 0 LIMIT 5

        Returns:
        --------
        QueryResult containing:
            - query_id: Unique identifier for the query
            - query_status: Current status of the query
            - query_result_rows: Results if query completed successfully (only when wait_for_completion=True)
            - next_token: Token for pagination (only when wait_for_completion=True and results are paginated)
            - query_statistics: Performance statistics for the query
        """
        try:
            # Create CloudTrail client for the specified region
            cloudtrail_client = self._get_cloudtrail_client(region)

            logger.info(f'Starting CloudTrail Lake query in region {region}')
            logger.info(f'SQL: {sql}')

            # Start the query directly with the provided SQL
            start_response = cloudtrail_client.start_query(
                QueryStatement=sql,
            )

            query_id = start_response['QueryId']
            logger.info(f'Started query with ID: {query_id}')

            # If not waiting for completion, return immediately with query_id
            if not wait_for_completion:
                # Get initial status to return
                initial_status = cloudtrail_client.describe_query(QueryId=query_id)
                return QueryResult(
                    query_id=query_id,
                    query_status=initial_status['QueryStatus'],
                    query_statistics=initial_status.get('QueryStatistics'),
                    error_message=initial_status.get('ErrorMessage'),
                )

            # Poll for completion (with a reasonable timeout)
            max_wait_time = 300  # 5 minutes
            poll_interval = 2  # 2 seconds
            elapsed_time = 0

            # Initialize variables to avoid "possibly unbound" errors
            query_status = 'RUNNING'
            status_response = {}

            while elapsed_time < max_wait_time:
                status_response = cloudtrail_client.describe_query(QueryId=query_id)
                query_status = status_response['QueryStatus']

                if query_status in ['FINISHED', 'FAILED', 'CANCELLED', 'TIMED_OUT']:
                    break

                time.sleep(poll_interval)
                elapsed_time += poll_interval

            # Get final results
            if query_status == 'FINISHED':
                # Use the existing get_query_results method for consistency and better error handling
                return await self.get_query_results(
                    ctx=ctx, query_id=query_id, max_results=50, next_token=None, region=region
                )
            else:
                return QueryResult(
                    query_id=query_id,
                    query_status=query_status,
                    query_statistics=status_response.get('QueryStatistics'),
                    error_message=status_response.get('ErrorMessage'),
                )

        except Exception as e:
            logger.error(f'Error in lake_query: {str(e)}')
            await ctx.error(f'Error executing CloudTrail Lake query: {str(e)}')
            raise


cloudtrail_server = FastMCP(
    name='cloudtrail',
    instructions='Tools for working with AWS CloudTrail',
)
CloudTrailTools().register(cloudtrail_server)
