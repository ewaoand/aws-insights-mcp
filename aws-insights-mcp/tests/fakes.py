"""An in-memory stand-in for the IAM Identity Center client, used by the tests."""

import time
from typing import Optional

from aws_insights_mcp.sign_in.client import AuthorizationPending
from aws_insights_mcp.sign_in.errors import SSOAuthRequired, SSOClientRejected
from aws_insights_mcp.sign_in.store import (
    Account,
    OIDCClient,
    PendingLogin,
    RoleCredentials,
    SSOToken,
)

USER_ID = 'object-1'
ACCOUNTS = {'111111111111': ('Sandbox', ['ReadOnly']), '222222222222': ('Platform', ['ReadOnly', 'Operator'])}


class FakeSSOClient:
    """Behaves like SSOClient; ``authorize()`` simulates the user finishing the sign-in."""

    def __init__(self, *, clock=time.time, accounts=None) -> None:
        self.clock = clock
        self.accounts = accounts if accounts is not None else ACCOUNTS
        self.calls: list[str] = []
        self.authorized = False
        self.device_authorizations = 0
        self.registrations = 0
        self.refresh_rejected = False
        self.role_denied: set[tuple[str, str]] = set()
        # Set by a test: IAM Identity Center rejects this access token / the registered client.
        self.reject_token: Optional[str] = None
        self.reject_client = False
        self.tokens_issued = 0
        self.fail_with: Optional[Exception] = None

    def register_client(self) -> OIDCClient:
        self.calls.append('register_client')
        self.registrations += 1
        return OIDCClient('client-id', 'client-secret', int(self.clock()) + 90 * 86400)

    def start_device_authorization(self, client: OIDCClient, start_url: str) -> PendingLogin:
        self.calls.append('start_device_authorization')
        self.device_authorizations += 1
        return PendingLogin(
            device_code=f'device-{self.device_authorizations}',
            interval=5,
            expires_at=int(self.clock()) + 600,
            user_code='ABCD-EFGH',
            verification_uri_complete=f'{start_url}/device?code=ABCD-EFGH',
        )

    def authorize(self) -> None:
        """The user finished the device authorization in the browser."""
        self.authorized = True

    def create_token_device_code(self, client: OIDCClient, device_code: str) -> SSOToken:
        self.calls.append('create_token_device_code')
        if not self.authorized:
            raise AuthorizationPending('authorization_pending')
        return self._token()

    def create_token_refresh(self, client: OIDCClient, refresh_token: str) -> SSOToken:
        self.calls.append('create_token_refresh')
        if self.reject_client:
            raise SSOClientRejected('IAM Identity Center rejected the client (InvalidClientException).')
        if self.refresh_rejected or refresh_token != 'refresh-1':
            raise SSOAuthRequired('IAM Identity Center rejected the request (InvalidGrantException).')
        return SSOToken('access-2', 'refresh-2', int(self.clock()) + 28800)

    def list_accounts(self, access_token: str) -> list[Account]:
        self.calls.append('list_accounts')
        self._maybe_fail()
        if self.reject_token is not None and access_token == self.reject_token:
            raise SSOAuthRequired('IAM Identity Center rejected the request (UnauthorizedException).')
        return [Account(a, n) for a, (n, _) in self.accounts.items()]

    def list_account_roles(self, access_token: str, account_id: str) -> list[str]:
        self.calls.append('list_account_roles')
        self._maybe_fail()
        return sorted(self.accounts[account_id][1])

    def get_role_credentials(self, access_token: str, account_id: str, role_name: str) -> RoleCredentials:
        self.calls.append('get_role_credentials')
        self._maybe_fail()
        if (account_id, role_name) in self.role_denied:
            raise SSOAuthRequired('IAM Identity Center refused the request (UnauthorizedException).')
        return RoleCredentials(
            f'AKIA-{account_id[-4:]}-{role_name}', 'secret', 'session', int(self.clock()) + 3600
        )

    def _token(self) -> SSOToken:
        self.tokens_issued += 1
        return SSOToken('access-1', 'refresh-1', int(self.clock()) + 28800)

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with
