"""AWS Bedrock AgentCore entry point for aws-insights-mcp.

AgentCore runs ``python agentcore_entry.py`` from the root of the deployed ZIP,
where the build script places this file next to the installed packages and the
``aws_insights_mcp`` package. It
starts the stateless streamable HTTP MCP server on the host, port and path of
the AgentCore MCP contract and adds the ``GET /ping`` health check that
AgentCore polls before a runtime becomes READY.

The server is configured by environment variables; the IAM Identity Center
sign-in is enabled by AWS_SSO_START_URL and AWS_SSO_REGION. When they are not
set, the server behaves as before and expects AWS credentials in the request
headers.
"""

import asyncio
import logging
import sys

from aws_insights_mcp import server

# AgentCore reaches the server through the container's network interface.
HOST = "0.0.0.0"  # noqa: S104 - the AgentCore MCP contract requires all interfaces
PORT = 8000
TRANSPORT = "streamable-http"

logger = logging.getLogger("aws-insights-mcp.agentcore-entry")


def _log_level() -> int:
    """Map LOG_LEVEL to a logging level; the default is INFO."""
    return getattr(logging, (sys.argv[0] and __import__("os").environ.get("LOG_LEVEL", "INFO")).upper(), logging.INFO)


def create_app():
    """Build the ASGI app with the ping route, without starting a server."""
    mcp = server.create_mcp()
    return server.create_app(mcp)


def main() -> None:
    """Serve MCP over stateless streamable HTTP until the process is stopped."""
    logging.basicConfig(
        level=_log_level(), format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    mcp = asyncio.run(server.build_server())
    logger.info("aws-insights-mcp listening on %s:%s", HOST, PORT)
    asyncio.run(
        mcp.run_async(
            transport=TRANSPORT,
            host=HOST,
            port=PORT,
            stateless_http=True,
        )
    )


if __name__ == "__main__":
    main()
