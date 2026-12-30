"""Calls to IAM Identity Center's OIDC and portal APIs.

None of these calls is signed: the OIDC endpoints take the registered client, the
portal endpoints take the access token. No AWS credentials are needed.
"""

import threading
import time
from typing import Any, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .errors import (
    SSOAuthRequired,
    SSOClientRejected,
    SSOInvalidAccount,
    SSOServiceUnavailable,
)
from .store import Account, OIDCClient, PendingLogin, RoleCredentials, SSOToken

DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
REFRESH_TOKEN_GRANT = 'refresh_token'
CLIENT_NAME = 'aws-insights-mcp'
SCOPES = ['sso:account:access']


class AuthorizationPending(Exception):
    """The user has not finished the device authorization yet."""


class AuthorizationExpired(Exception):
    """The device code expired before the user signed in."""


class SSOClient:
    """IAM Identity Center client for one instance region."""

    def __init__(self, region: str) -> None:
        self._region = region
        self._oidc: Any = None
        # One portal client per thread: the service looks up several accounts at once.
        self._local = threading.local()

    def _oidc_client(self) -> Any:
        if self._oidc is None:
            self._oidc = boto3.client('sso-oidc', region_name=self._region)
        return self._oidc

    def _portal_client(self) -> Any:
        portal = getattr(self._local, 'portal', None)
        if portal is None:
            portal = boto3.client('sso', region_name=self._region)
            self._local.portal = portal
        return portal

    def register_client(self) -> OIDCClient:
        """Register a public OIDC client that may use the device code grant."""
        response = self._call(self._oidc_client().register_client, 'register_client',
                              clientName=CLIENT_NAME, clientType='public', scopes=SCOPES,
                              grantTypes=[DEVICE_CODE_GRANT])
        return OIDCClient(
            client_id=response['clientId'],
            client_secret=response['clientSecret'],
            secret_expires_at=_epoch(response.get('clientSecretExpiresAt')),
        )

    def start_device_authorization(self, client: OIDCClient, start_url: str) -> PendingLogin:
        try:
            response = self._call(
                self._oidc_client().start_device_authorization, 'start_device_authorization',
                clientId=client.client_id, clientSecret=client.client_secret, startUrl=start_url)
        except SSOServiceUnavailable as e:
            raise SSOServiceUnavailable(
                f'{e} Check that AWS_SSO_START_URL ({start_url}) is the start URL of an IAM Identity '
                f'Center instance in region {self._region}.'
            ) from e
        now = time.time()
        return PendingLogin(
            device_code=response['deviceCode'],
            interval=int(response.get('interval') or 5),
            expires_at=int(now + int(response.get('expiresIn') or 600)),
            user_code=response['userCode'],
            verification_uri_complete=response.get('verificationUriComplete') or response.get('verificationUri', ''),
        )

    def create_token_device_code(self, client: OIDCClient, device_code: str) -> SSOToken:
        """Exchange the device code for tokens once the user has signed in."""
        response = self._call(
            self._oidc_client().create_token, 'create_token',
            clientId=client.client_id, clientSecret=client.client_secret,
            grantType=DEVICE_CODE_GRANT, deviceCode=device_code)
        return _token(response)

    def create_token_refresh(self, client: OIDCClient, refresh_token: str) -> SSOToken:
        response = self._call(
            self._oidc_client().create_token, 'create_token',
            clientId=client.client_id, clientSecret=client.client_secret,
            grantType=REFRESH_TOKEN_GRANT, refreshToken=refresh_token)
        return _token(response)

    def list_accounts(self, access_token: str) -> list[Account]:
        accounts: list[Account] = []
        next_token: Optional[str] = None
        while True:
            kwargs: dict[str, Any] = {'accessToken': access_token}
            if next_token:
                kwargs['nextToken'] = next_token
            response = self._call(self._portal_client().list_accounts, 'list_accounts', **kwargs)
            for item in response.get('accountList', []):
                accounts.append(Account(account_id=item['accountId'], account_name=item.get('accountName', '')))
            next_token = response.get('nextToken')
            if not next_token:
                return accounts

    def list_account_roles(self, access_token: str, account_id: str) -> list[str]:
        roles: list[str] = []
        next_token: Optional[str] = None
        while True:
            kwargs: dict[str, Any] = {'accessToken': access_token, 'accountId': account_id}
            if next_token:
                kwargs['nextToken'] = next_token
            response = self._call(self._portal_client().list_account_roles, 'list_account_roles', **kwargs)
            for item in response.get('roleList', []):
                roles.append(item['roleName'])
            next_token = response.get('nextToken')
            if not next_token:
                return sorted(roles)

    def get_role_credentials(self, access_token: str, account_id: str, role_name: str) -> RoleCredentials:
        """Temporary AWS credentials for the user's role in the account."""
        response = self._call(
            self._portal_client().get_role_credentials, 'get_role_credentials',
            accessToken=access_token, accountId=account_id, roleName=role_name)
        creds = response['roleCredentials']
        return RoleCredentials(
            access_key_id=creds['accessKeyId'],
            secret_access_key=creds['secretAccessKey'],
            session_token=creds.get('sessionToken'),
            expires_at=_epoch(creds.get('expiration')),
        )

    @staticmethod
    def _call(operation: Any, name: str, **kwargs: Any) -> dict[str, Any]:
        """Call an IAM Identity Center API and translate its errors."""
        try:
            return operation(**kwargs)
        except ClientError as e:
            code = e.response.get('Error', {}).get('Code', '')
            if code in ('AuthorizationPendingException', 'SlowDownException'):
                raise AuthorizationPending(str(e)) from e
            if code == 'ExpiredTokenException':
                raise AuthorizationExpired(str(e)) from e
            if code in ('UnauthorizedClientException', 'InvalidClientException', 'InvalidClientMetadataException'):
                # The registered client itself is not accepted any more.
                raise SSOClientRejected(f'IAM Identity Center rejected the client ({code}).') from e
            if code in ('InvalidGrantException', 'UnauthorizedException'):
                raise SSOAuthRequired(f'IAM Identity Center rejected the request ({code}).') from e
            if code in ('ForbiddenException', 'ResourceNotFoundException'):
                raise SSOInvalidAccount(f'IAM Identity Center refused the request ({code}).') from e
            raise SSOServiceUnavailable(f'IAM Identity Center call {name} failed: {code}') from e
        except (BotoCoreError, OSError) as e:
            raise SSOServiceUnavailable(f'cannot reach IAM Identity Center ({name}): {type(e).__name__}') from e


def _epoch(value: Any) -> int:
    """Convert a timestamp to epoch seconds.

    IAM Identity Center sends numbers, sometimes in milliseconds (role credential
    expiration) and sometimes in seconds, or ISO 8601 strings. Anything after the
    year 5138 in seconds is taken to be milliseconds.
    """
    if value is None:
        return 0
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = None
    if number is not None:
        return int(number // 1000) if number > 1e11 else int(number)
    try:
        from datetime import datetime

        return int(datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp())
    except ValueError:
        return 0


def _token(response: dict[str, Any]) -> SSOToken:
    now = time.time()
    return SSOToken(
        access_token=response['accessToken'],
        refresh_token=response.get('refreshToken') or '',
        expires_at=int(now + int(response.get('expiresIn') or 28800)),
    )
