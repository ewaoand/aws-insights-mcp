"""The SSO tools: sign in to IAM Identity Center and list the accounts the user may use."""

import asyncio
from datetime import UTC, datetime
from typing import Any, Optional

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from ..credentials_context import get_identity, get_identity_error
from ..sign_in.errors import SSOError
from ..sign_in.service import SSOService

TAGS = {'sso'}


def current_identity():
    """The identity of the caller, or a ToolError explaining why there is none."""
    error = get_identity_error()
    if error:
        raise ToolError(error)
    identity = get_identity()
    if identity is None:
        raise ToolError(
            'This tool needs to know who is calling. Send a bearer token in the Authorization header '
            'of a verified sign-in.'
        )
    return identity


def _run(operation, *args, **kwargs):
    """Call the service outside the event loop and turn its errors into tool errors."""
    try:
        return operation(*args, **kwargs)
    except SSOError as e:
        raise ToolError(str(e)) from e


def _iso(epoch_seconds: Optional[int]) -> Optional[str]:
    return None if not epoch_seconds else datetime.fromtimestamp(epoch_seconds, tz=UTC).isoformat()


def register_sign_in_tools(mcp: FastMCP, service: SSOService) -> None:
    """Register the aws_sso_* tools on the server."""

    @mcp.tool(name='aws_sso_login', tags=TAGS)
    async def aws_sso_login() -> dict[str, Any]:
        """Start the sign-in to IAM Identity Center and return a link and a code for the user.

        The call returns at once; the sign-in is finished when the user opens the link and enters
        the code. Afterwards any other tool call completes it automatically. The sign-in is
        renewed by the server until the IAM Identity Center session ends, so this is needed
        only once per session.
        """
        identity = current_identity()
        info = await asyncio.to_thread(_run, service.start_login, identity)
        return {
            'status': 'authorization_started',
            'login_url': info.url,
            'user_code': info.user_code,
            'expires_at': _iso(info.expires_at),
            'message': (
                f'Open {info.url} and sign in to IAM Identity Center with the code {info.user_code}. '
                'This takes about a minute; call aws_sso_status when it is done.'
            ),
        }

    @mcp.tool(name='aws_sso_status', tags=TAGS)
    async def aws_sso_status() -> dict[str, Any]:
        """Check whether the user is signed in to IAM Identity Center.

        Also finishes a sign-in that the user has completed in the browser. Call it before the
        Insights tools when unsure whether the user has signed in.
        """
        identity = current_identity()
        status = await asyncio.to_thread(_run, service.status, identity)
        return status

    @mcp.tool(name='aws_sso_ls_accounts', tags=TAGS)
    async def aws_sso_ls_accounts() -> dict[str, Any]:
        """List the AWS accounts the user may use through IAM Identity Center.

        Lists the accounts in which you have a role this server may use (ReadOnly by
        default; the server can be configured to allow other roles), each with those roles.
        Requires a completed sign-in. Pass the ID of one of these accounts as "account_id"
        with every other tool call; pass "role_name" only when the account offers several.
        """
        identity = current_identity()
        accounts = await asyncio.to_thread(_run, service.list_accounts, identity)
        return {
            'accounts': [
                {
                    'account_id': account.account_id,
                    'account_name': account.account_name,
                    'roles': roles,
                }
                for account, roles in accounts
            ]
        }

    @mcp.tool(name='aws_sso_logout', tags=TAGS)
    async def aws_sso_logout() -> dict[str, Any]:
        """Forget the user's IAM Identity Center tokens on this server.

        Call it when the wrong user signed in, or when the user wants to leave no sign-in behind.
        """
        identity = current_identity()
        await asyncio.to_thread(_run, service.logout, identity)
        return {'status': 'signed_out', 'message': 'The sign-in was removed.'}
