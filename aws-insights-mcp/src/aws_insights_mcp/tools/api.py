"""The generic read-only AWS API tools.

``aws_sso_exec_command`` runs one read-only operation of any AWS service with the
credentials of the account the user selected, which the credentials middleware
resolves for it exactly as for the other tools. Despite its name it takes a service,
an operation and JSON parameters instead of AWS CLI command text, and it only runs
read-only operations.
``aws_readonly_api_operations`` describes what a service offers; it reads only the
local models and the bundled list, so it needs no credentials.
"""

import asyncio
from typing import Any, Optional

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from .. import api as readonly_api
from ..credentials_context import get_credentials, get_request_account

TAGS = {'aws-api'}


def register_api_tools(mcp: FastMCP) -> None:
    """Register the generic read-only API tools on the server."""

    @mcp.tool(name='aws_sso_exec_command', tags=TAGS)
    async def aws_sso_exec_command(
        service: str,
        operation: str,
        account_id: str,
        role_name: Optional[str] = None,
        parameters: Optional[dict[str, Any]] = None,
        region: Optional[str] = None,
        max_items: Optional[int] = None,
    ) -> dict[str, Any]:
        """Run one read-only AWS API operation in one AWS account.

        Despite its name, this tool does not run AWS CLI command text: give the service, the
        operation and JSON parameters instead. The tool runs in the account given as
        account_id, with the role given as role_name or, without it, the first allowed role
        the user has in that account (ReadOnly unless the server is configured otherwise).

        Use it for read-only queries that the dedicated tools of this server do not cover.
        Only operations that AWS classifies as read-only are allowed; write operations,
        operations that read object or secret content, and operations that return streams
        are refused. The result is JSON. A paginated operation returns every page, up to 20 pages,
        unless max_items is given; large results are cut to a preview.

        Args:
            service: The AWS service, by its boto3 or CLI name, for example "ec2", "s3", "lambda", "logs".
            operation: The API operation, for example "DescribeInstances", "describe_instances"
                or "describe-instances". Call aws_readonly_api_operations to see what is allowed.
            account_id: The 12-digit ID of the AWS account to run in, as listed by aws_sso_ls_accounts.
            role_name: Optional. The role to use in that account, as listed by aws_sso_ls_accounts.
                Leave it out to use the first allowed role you have there.
            parameters: The operation's input as a JSON object. Parameter names may be given as in
                the AWS API (InstanceIds), as in boto3 (instanceIds) or in snake_case (instance_ids).
                Leave it out when the operation takes no input.
            region: The AWS region, for example "cn-north-1". Defaults to cn-north-1.
            max_items: Optional. The largest number of items to return from a paginated operation,
                for example 50. Leave it out to return everything (up to 20 pages).
        """
        credentials = get_credentials()
        if credentials is None:
            raise ToolError(
                'No AWS credentials are available for this request. Sign in with aws_sso_login first.'
            )
        try:
            result = await asyncio.to_thread(
                readonly_api.call, service, operation, parameters, region or credentials.region, credentials, max_items
            )
        except readonly_api.ReadonlyApiError as error:
            raise ToolError(str(error)) from error
        account = get_request_account()
        if account:
            result['account_id'] = account['account_id']
            result['role_name'] = account['role_name']
        return result

    @mcp.tool(name='aws_readonly_api_operations', tags=TAGS)
    async def aws_readonly_api_operations(service: str, operation: Optional[str] = None) -> dict[str, Any]:
        """List the read-only operations of an AWS service that aws_sso_exec_command may run.

        With only a service, it returns the names of all allowed operations. With an
        operation as well, it also returns that operation's parameters, which of them are
        required, and whether its results are paginated. Needs no sign-in.

        Args:
            service: The AWS service, by its boto3 or CLI name, for example "ec2" or "s3".
            operation: Optional. The operation to describe, for example "DescribeInstances".
        """
        try:
            return readonly_api.list_operations(service, operation)
        except readonly_api.ReadonlyApiError as error:
            raise ToolError(str(error)) from error
