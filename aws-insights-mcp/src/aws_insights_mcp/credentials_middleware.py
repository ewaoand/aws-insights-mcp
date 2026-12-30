"""Middleware that gives each request its own AWS credentials and user identity.

Which AWS credentials a request runs with depends on whether IAM Identity Center
sign-in is configured:

- Sign-in configured: before an Insights tool runs, the middleware fetches temporary
  credentials for the calling user's selected account, always with its read-only
  role. Keys sent in request headers are ignored, because they would let a caller
  run with any credentials, including a role that is not read-only.
- Sign-in not configured: credentials come from the request headers
  ``X-AWS-Access-Key-Id`` and ``X-AWS-Secret-Access-Key`` (with optional
  ``X-AWS-Session-Token`` and ``X-AWS-Region``), as before.

The user identity is resolved from the request's bearer token; the SSO tools read
it, and without it the SSO tools refuse to run.
"""

import asyncio
import logging
from typing import Optional

from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.types import TextContent

from .credentials_context import (
    AWSCredentials,
    get_credentials,
    get_identity,
    get_identity_error,
    set_credentials,
    set_identity,
    set_identity_error,
    set_request_account,
)
from .parameters import ACCOUNT_ID_PARAMETER, ROLE_NAME_PARAMETER, requires_account_id
from .sign_in.identity import IdentityRejected, UserIdentity, identity_from_headers

logger = logging.getLogger(__name__)


NO_IDENTITY = (
    'This request carries no user identity, so no AWS tool can run. Send a bearer token in the '
    'Authorization header.'
)

NO_ACCOUNT = (
    'This tool needs "account_id": the 12-digit ID of the AWS account to run in. Call '
    'aws_sso_ls_accounts for the accounts you can use.'
)


class AWSCredentialsMiddleware(Middleware):
    """Extract AWS credentials and the user identity for the current request."""

    def __init__(self, sso_service=None, default_identity: Optional[UserIdentity] = None) -> None:
        # ``sso_service`` is None when IAM Identity Center login is not configured.
        self.sso_service = sso_service
        # The identity used when the request carries no bearer token (stdio runs).
        self.default_identity = default_identity

    async def on_request(self, context: MiddlewareContext, call_next):
        """Intercept each request and set credentials and identity into contextvars."""
        headers = get_http_headers(include_all=True)

        access_key = headers.get('x-aws-access-key-id', '')
        secret_key = headers.get('x-aws-secret-access-key', '')
        if access_key and secret_key and self.sso_service is None:
            creds = AWSCredentials(
                access_key_id=access_key,
                secret_access_key=secret_key,
                session_token=headers.get('x-aws-session-token', '') or None,
                region=headers.get('x-aws-region', '') or None,
            )
            set_credentials(creds)
            logger.debug('AWS credentials set from HTTP headers')

        if self.sso_service is not None:
            self._set_identity(headers)
        return await call_next(context)

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        """Give a tool the read-only credentials of the account named in its ``account_id`` argument."""
        if self.sso_service is None or get_credentials() is not None:
            return await call_next(context)
        params = getattr(context.message, 'root', context.message)
        tool_name = str(getattr(params, 'name', ''))
        if not requires_account_id(tool_name):
            return await call_next(context)

        identity = get_identity()
        if identity is None:
            # With SSO enabled, a request without a trusted identity runs no
            # Insights tool: it must not fall back to the server's own credentials.
            return _error_result(get_identity_error() or NO_IDENTITY)

        arguments = getattr(params, 'arguments', None) or {}
        account_id = arguments.get(ACCOUNT_ID_PARAMETER)
        if not account_id:
            return _error_result(NO_ACCOUNT)
        role_name = arguments.get(ROLE_NAME_PARAMETER) or None
        # The arguments stay in the call: every credentialed tool is wrapped by
        # ``with_call_parameters`` and takes them (see parameters.py).

        try:
            role_credentials, role = await asyncio.to_thread(
                self.sso_service.resolve_credentials, identity, str(account_id), role_name
            )
        except Exception as e:
            # Returned as a tool error, so the model reads what to do next instead
            # of the call failing at the protocol level.
            return _error_result(str(e) or 'The AWS credentials could not be resolved.')
        region = get_http_headers(include_all=True).get('x-aws-region', '') or None
        set_credentials(
            AWSCredentials(
                access_key_id=role_credentials.access_key_id,
                secret_access_key=role_credentials.secret_access_key,
                session_token=role_credentials.session_token,
                region=region,
            )
        )
        set_request_account({'account_id': str(account_id), 'role_name': role})
        logger.debug(
            'AWS credentials set from IAM Identity Center for user %s in account %s as %s',
            identity.display_name,
            account_id,
            role,
        )
        return await call_next(context)

    def _set_identity(self, headers: dict[str, str]) -> None:
        set_identity(None)
        set_identity_error(None)
        try:
            identity = identity_from_headers(headers) or self.default_identity
        except IdentityRejected as e:
            set_identity_error(str(e))
            logger.warning('Rejected a bearer token: %s', e)
            return
        if identity is not None:
            set_identity(identity)


def _error_result(message: str) -> ToolResult:
    """A tool result that carries an error, as a failed tool would return."""
    return ToolResult(content=[TextContent(type='text', text=message)], is_error=True)
