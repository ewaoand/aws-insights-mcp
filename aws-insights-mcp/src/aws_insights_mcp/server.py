"""AWS Insights MCP Server: read-only AWS observability, cost and security tools.

One MCP endpoint with the tools of several categories:
- Billing and cost management
- CloudWatch logs, metrics and alarms
- CloudTrail Lake queries
- Security checks

Each request runs with AWS credentials from one of two places:
1. IAM Identity Center, when AWS_SSO_START_URL and AWS_SSO_REGION are set: the user
   signs in once with the aws_sso_login tool and every tool then runs, in the account
   given with the call, with an allowed role of that user.
2. Otherwise, keys in the request headers (X-AWS-Access-Key-Id,
   X-AWS-Secret-Access-Key, X-AWS-Session-Token).
"""

import asyncio
import logging
import os
import time

from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from .credentials_middleware import AWSCredentialsMiddleware

logger = logging.getLogger(__name__)

# Fixed for the life of the process: the AgentCore prober must not see a
# changing value on every request.
START_TIME_EPOCH_SECONDS = int(time.time())

INSTRUCTIONS = """AWS Insights MCP Server - read-only AWS observability, FinOps and security tools.

## Billing & Cost Management
- cost-explorer: Historical cost and usage from Cost Explorer, with defaults and pagination
- aws-pricing: Service pricing
- free-tier-usage: Free tier consumption
- rec-details: Detailed cost optimization recommendations gathered from several services
- session-sql: SQL over the results that cost-explorer saved
- storage-lens: S3 Storage Lens metrics queried through Athena

## CloudWatch
- Logs: execute_log_insights_query (runs a Logs Insights query and waits for the results),
  execute_cwl_insights_batch (across log groups, accounts and regions), analyze_log_group
- Log index recommendations: recommend_indexes_loggroup, recommend_indexes_account
- Metrics: get_metric_data, get_metric_metadata, analyze_metric (statistical analysis)
- Alarms: get_alarm_history, get_recommended_metric_alarms

## CloudTrail
- lake_query: Runs an SQL query on CloudTrail Lake and returns the results

## Security checks
- CheckSecurityServices: Which security services are enabled
- GetSecurityFindings: Findings from several security services
- CheckStorageEncryption: Whether storage resources are encrypted, with findings per resource
- CheckNetworkSecurity: Whether network resources use encrypted transport, with findings
- ListServicesInRegion: AWS services in use in a region

## Sign-in (IAM Identity Center)
When the aws_sso_login tool is present, start here:
- aws_sso_status: Is the user signed in?
- aws_sso_login: Start the sign-in; the user opens the returned link and enters the code.
- aws_sso_ls_accounts: Accounts the user may use, with the roles the server may use in each.
- aws_sso_logout: Forget the user's sign-in on this server.
Every other tool takes "account_id": the 12-digit ID of the AWS account to run in, as listed by
aws_sso_ls_accounts. The tools run with an allowed role you have in that account (ReadOnly by
default); when an account offers several, the optional "role_name" picks one. Pass account_id
with every call; when a tool reports that sign-in is missing, call aws_sso_login and retry.

## Other read-only AWS queries
- aws_sso_exec_command: Run one read-only AWS API operation in the selected account, for any
  service (for example listing EC2 instances, IAM roles or Lambda functions).
- aws_readonly_api_operations: List the operations of a service that aws_sso_exec_command may run.
Prefer the dedicated tools above: they combine several calls, add analysis and apply defaults.
Use aws_sso_exec_command for read-only queries they do not cover.

All tools are READ-ONLY: no AWS resources are modified, except that storage-lens creates the
database and tables it queries in Athena.
Default region: cn-north-1.
"""


def create_mcp(sso_service=None, default_identity=None) -> FastMCP:
    """Create the server with its credentials middleware and, when configured, the sign-in and API tools."""
    mcp = FastMCP(name='aws-insights-mcp', instructions=INSTRUCTIONS)
    mcp.add_middleware(AWSCredentialsMiddleware(sso_service=sso_service, default_identity=default_identity))
    if sso_service is not None:
        from .tools.api import register_api_tools
        from .tools.sign_in import register_sign_in_tools

        register_sign_in_tools(mcp, sso_service)
        register_api_tools(mcp)
    return mcp


# The tool modules, each with its own FastMCP instance (see aws_insights_mcp.tools).
TOOL_MODULES = ('billing', 'cloudwatch_logs', 'cloudwatch_metrics', 'cloudwatch_alarms', 'cloudtrail', 'security')


async def setup(mcp: FastMCP) -> None:
    """Add the tool modules to the server."""
    from importlib import import_module

    for name in TOOL_MODULES:
        module = import_module(f'aws_insights_mcp.tools.{name}')
        mcp.mount(getattr(module, f"{name}_server"))
        logger.info('%s tools added', name)
    logger.info('AWS Insights MCP Server setup complete')


def register_ping_route(mcp: FastMCP) -> None:
    """Register ``GET /ping`` once.

    The AgentCore prober calls it before the runtime becomes READY and sends no
    token, so the route answers without authentication.
    """
    app = mcp.http_app(transport='streamable-http', stateless_http=True)
    if any(getattr(route, 'path', None) == '/ping' for route in app.routes):
        return

    @mcp.custom_route('/ping', methods=['GET'], include_in_schema=False)
    async def ping(request: Request) -> JSONResponse:
        return JSONResponse({'status': 'Healthy', 'time_of_last_update': START_TIME_EPOCH_SECONDS})


def create_app(mcp: FastMCP) -> Starlette:
    """Build the ASGI app (stateless streamable HTTP with the ping route), without serving."""
    register_ping_route(mcp)
    return mcp.http_app(transport='streamable-http', stateless_http=True)


def build_sso(transport: str) -> tuple:
    """Return (SSOService or None, whether the caller must sign in)."""
    from .sign_in.config import load_sso_config
    from .sign_in.identity import configure_identity
    from .sign_in.service import SSOService
    from .sign_in.store import build_token_store

    config = load_sso_config()
    configure_identity(
        trust_runtime_jwt=os.getenv('MCP_TRUST_RUNTIME_JWT', '').strip().lower() == 'true',
        jwks_url=os.getenv('MCP_JWT_JWKS_URL'),
        audience=os.getenv('MCP_JWT_AUDIENCE'),
        issuer=os.getenv('MCP_JWT_ISSUER'),
    )
    if config is None:
        return None, False

    store = build_token_store(transport=transport)
    service = SSOService(config, store)
    logger.info(
        'IAM Identity Center sign-in enabled (region=%s). Bearer tokens are %s.',
        config.region,
        'verified here with a JWKS'
        if os.getenv('MCP_JWT_JWKS_URL')
        else 'trusted from the AgentCore runtime JWT authorizer'
        if os.getenv('MCP_TRUST_RUNTIME_JWT', '').strip().lower() == 'true'
        else 'NOT trusted: set MCP_JWT_JWKS_URL or MCP_TRUST_RUNTIME_JWT=true',
    )
    return service, True


async def build_server() -> FastMCP:
    """Create the server: SSO login when configured, the four sub-servers, the ping route."""
    transport = os.getenv('MCP_TRANSPORT', 'streamable-http')
    service, _ = await asyncio.to_thread(build_sso, transport)
    default_identity = None
    if service is not None and transport == 'stdio':
        from .sign_in.identity import UserIdentity

        default_identity = UserIdentity(user_id='local', display_name='local')
    mcp = create_mcp(sso_service=service, default_identity=default_identity)
    await setup(mcp)
    create_app(mcp)
    return mcp


def main():
    """Entry point for the unified AWS Insights MCP server."""
    logging.basicConfig(
        level=os.getenv('LOG_LEVEL', 'INFO'),
        format='%(asctime)s %(levelname)s %(name)s %(message)s',
    )

    mcp = asyncio.run(build_server())

    # Start server
    transport = os.getenv('MCP_TRANSPORT', 'streamable-http')
    if transport == 'stdio':
        mcp.run(transport='stdio')
    else:
        host = os.getenv('MCP_HOST', '0.0.0.0')
        port = int(os.getenv('MCP_PORT', '8000'))
        logger.info(f'Starting aws-insights-mcp on {host}:{port} (streamable-http, stateless)')
        mcp.run(transport='streamable-http', host=host, port=port, stateless_http=True)


if __name__ == '__main__':
    main()
