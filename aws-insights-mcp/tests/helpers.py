"""Shared helpers for the tests that drive the server through its middleware."""

import json

import jwt
from fastmcp import Client

from aws_insights_mcp import server
from aws_insights_mcp.sign_in.config import SSOConfig
from aws_insights_mcp.sign_in.service import SSOService
from aws_insights_mcp.sign_in.store import FileTokenStore
from tests.fakes import FakeSSOClient

CONFIG = SSOConfig(start_url='https://d-1.awsapps.com.cn/start', region='cn-north-1')
_SECRET = 'x' * 32


def bearer(**claims) -> str:
    return f"Bearer {jwt.encode(claims, _SECRET, algorithm='HS256')}"


class Headers:
    """Stands in for the HTTP request headers of the current call.

    Assign to ``current`` between calls; header names are lower-cased as a real
    request would deliver them.
    """

    def __init__(self, **headers):
        self.current = headers

    @property
    def current(self) -> dict[str, str]:
        return self._current

    @current.setter
    def current(self, headers: dict[str, str]) -> None:
        self._current = {k.lower(): v for k, v in headers.items()}


def make_service(tmp_path, client=None):
    client = client or FakeSSOClient()
    service = SSOService(CONFIG, FileTokenStore(tmp_path / 'tokens.json'), client=client)
    return service, client


def make_server(service):
    mcp = server.create_mcp(sso_service=service)

    def probe() -> dict:
        """Reports the credentials the middleware gave this call."""
        from aws_insights_mcp.credentials_context import get_credentials, get_identity

        creds = get_credentials()
        return {
            'access_key_id': creds.access_key_id if creds else None,
            'region': creds.region if creds else None,
            'user': get_identity().user_id if get_identity() else None,
        }

    # Registered the way the real tools are: with account_id and role_name.
    from aws_insights_mcp.parameters import with_call_parameters

    mcp.tool(name='probe')(with_call_parameters(probe))
    return mcp


# The account test calls run in; the service takes it with every call.
DEFAULT_ACCOUNT = '111111111111'


async def call_tool(mcp, name, arguments=None, account_id=DEFAULT_ACCOUNT):
    """Call a tool through the server.

    ``account_id`` is added to the arguments of every tool that runs with the user's
    credentials, as a real caller must; pass ``account_id=None`` to leave it out.
    Returns the parsed JSON of a dict result, the text of any other result, and
    whether the result is an error.
    """
    from aws_insights_mcp.parameters import requires_account_id

    given = dict(arguments or {})
    # An ``account_id`` key in the arguments (even an empty one) is the caller's own choice:
    # the default account is added only when the caller did not mention one.
    arguments = {k: v for k, v in given.items() if not (k == 'account_id' and v is None)}
    if account_id is not None and requires_account_id(name) and 'account_id' not in given:
        arguments['account_id'] = account_id
    async with Client(mcp) as client:
        result = await client.call_tool(name, arguments, raise_on_error=False)
    text = ' '.join(getattr(block, 'text', '') for block in result.content)
    is_error = bool(getattr(result, 'is_error', getattr(result, 'isError', False)))
    try:
        return json.loads(text), is_error
    except (json.JSONDecodeError, TypeError):
        return text, is_error
