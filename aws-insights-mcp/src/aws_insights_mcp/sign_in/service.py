"""The SSO login flow: one place that knows what to store, when to refresh, and how
to turn the user's IAM Identity Center token into AWS credentials."""

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Callable, Optional, Sequence

from .client import AuthorizationExpired, AuthorizationPending, SSOClient
from .config import SSOConfig
from .errors import (
    SSOAuthRequired,
    SSOClientRejected,
    SSOError,
    SSOInvalidAccount,
    SSOServiceUnavailable,
)
from .identity import UserIdentity
from .store import (
    Account,
    PendingLogin,
    RoleCredentials,
    SSOToken,
    TokenStore,
    UserRecord,
)

# An access token is renewed shortly before it expires, and role credentials are
# refetched shortly before they expire.
ACCESS_TOKEN_SAFETY_SECONDS = 60
ROLE_CREDENTIALS_SAFETY_SECONDS = 300
# A registered OIDC client is replaced a week before its secret expires.
CLIENT_RENEW_BEFORE_SECONDS = 7 * 24 * 60 * 60

# The IAM Identity Center roles (permission sets) the server may use. The tools of this
# server are read-only, so by default only the read-only permission set is allowed: a
# missing setting must never widen what the tools can do. ``SSO_ALLOWED_ROLES`` sets
# one or more roles (comma-separated); ``*`` allows every role the user has.
DEFAULT_ALLOWED_ROLES = ('ReadOnly',)
ALLOW_ALL_ROLES = '*'
ALLOWED_ROLES_ENV = 'SSO_ALLOWED_ROLES'


def parse_allowed_roles(value: Optional[str]) -> tuple[str, ...]:
    """The roles ``SSO_ALLOWED_ROLES`` names, in the order given; the default when unset.

    When several roles are allowed, the first one the user has in an account is used
    unless a call names the role.
    """
    if value is None or not value.strip():
        return DEFAULT_ALLOWED_ROLES
    roles = tuple(dict.fromkeys(part.strip() for part in value.split(',') if part.strip()))
    return (ALLOW_ALL_ROLES,) if ALLOW_ALL_ROLES in roles else roles

# A sign-in that the user has not used for this long is dropped (the period the
# user chose), so a stored refresh token does not stay forever.
DEFAULT_TOKEN_IDLE_SECONDS = 30 * 24 * 60 * 60
# Which accounts offer that role is looked up in parallel and remembered for a while.
ROLE_LOOKUP_WORKERS = 8
ELIGIBLE_ACCOUNTS_CACHE_SECONDS = 600

NOT_SIGNED_IN = 'Not signed in to IAM Identity Center. Call aws_sso_login and open the link it returns.'
CLIENT_REJECTED = SSOAuthRequired(
    'IAM Identity Center no longer accepts the sign-in client. Call aws_sso_login to sign in again.'
)


@dataclass(frozen=True)
class LoginInfo:
    """What the user needs to finish the sign-in."""

    url: str
    user_code: str
    expires_at: int


class SSOService:
    """Sign-in and credential resolution for the server."""

    def __init__(
        self,
        config: SSOConfig,
        store: TokenStore,
        client: Optional[SSOClient] = None,
        clock: Callable[[], float] = time.time,
        token_idle_seconds: Optional[int] = None,
        allowed_roles: Optional[Sequence[str]] = None,
    ) -> None:
        self.config = config
        self.store = store
        if token_idle_seconds is None:
            token_idle_seconds = int(float(os.environ.get('SSO_TOKEN_IDLE_HOURS') or 720) * 3600)
        self.token_idle_seconds = token_idle_seconds
        if allowed_roles is None:
            allowed_roles = parse_allowed_roles(os.environ.get(ALLOWED_ROLES_ENV))
        self.allowed_roles: tuple[str, ...] = tuple(allowed_roles)
        self.client = client or SSOClient(config.region)
        self._clock = clock
        self._role_credentials: dict[tuple[str, str, str], tuple[RoleCredentials, int]] = {}
        # Per user: when the lookup was made, and for each usable account the roles
        # (among the allowed ones) the user has there, in the order they are allowed.
        self._eligible: dict[str, tuple[int, dict[str, tuple[Account, tuple[str, ...]]]]] = {}
        self._lock = threading.Lock()
        # The sign-in state of a user is read, changed and written back by each
        # request that needs it. Requests of the same user take turns, so that two
        # of them do not overwrite each other's write (for example two refreshes of
        # the same token). One user's requests never wait behind another user's.
        self._user_locks: dict[str, threading.RLock] = {}

    def _lock_for(self, user_id: str) -> threading.RLock:
        """The lock that serializes the sign-in state changes of one user."""
        with self._lock:
            return self._user_locks.setdefault(user_id, threading.RLock())

    @property
    def allows_all_roles(self) -> bool:
        """Whether every role the user has may be used (``SSO_ALLOWED_ROLES=*``)."""
        return ALLOW_ALL_ROLES in self.allowed_roles

    def _roles_allowed_in(self, roles: list[str]) -> tuple[str, ...]:
        """Which of the user's ``roles`` in an account the server may use, best first."""
        if self.allows_all_roles:
            return tuple(roles)
        by_name = {role: role for role in roles}
        return tuple(by_name[role] for role in self.allowed_roles if role in by_name)

    # ── sign-in ────────────────────────────────────────────────────────────────

    def start_login(self, identity: UserIdentity) -> LoginInfo:
        """Start a device authorization for the user.
        Waits while another request of the same user changes the sign-in state.
        """
        with self._lock_for(identity.user_id):
            return self._start_login(identity)

    def _start_login(self, identity: UserIdentity) -> LoginInfo:
        """Start a device authorization for the user.

        The call does not wait for the user: the authorization is stored, and the
        next call that needs a token finishes it.
        """
        record = self._load(identity)
        client = record.client
        if client is None or client.secret_expires_at <= self._now() + CLIENT_RENEW_BEFORE_SECONDS:
            client = self.client.register_client()
        try:
            pending = self.client.start_device_authorization(client, self.config.start_url)
        except SSOClientRejected:
            # The registered client is no longer accepted: register a new one.
            client = self.client.register_client()
            pending = self.client.start_device_authorization(client, self.config.start_url)
        except SSOError:
            raise
        except Exception as e:  # unexpected: still readable to the caller
            raise SSOServiceUnavailable(f'cannot start the sign-in: {e}') from e
        self._save(replace(record, client=client, pending=pending))
        return LoginInfo(pending.verification_uri_complete, pending.user_code, pending.expires_at)

    def resolve_token(self, identity: UserIdentity) -> SSOToken:
        """Return a valid access token, or raise SSOAuthRequired.
        Waits while another request of the same user changes the sign-in state.
        """
        with self._lock_for(identity.user_id):
            return self._resolve_token(identity)

    def _resolve_token(self, identity: UserIdentity) -> SSOToken:
        """Return a valid access token, or raise SSOAuthRequired.

        Finishes a pending device authorization when the user has signed in, and
        refreshes a token that is about to expire.
        """
        record = self._load(identity)
        token = record.token
        if token is None and record.pending is not None:
            record, token = self._complete_pending(record)
        if token is None:
            raise SSOAuthRequired(*self._sign_in_message(record))
        if token.expires_at <= self._now() + ACCESS_TOKEN_SAFETY_SECONDS:
            if not token.refresh_token:
                self._save(replace(record, token=None))
                raise SSOAuthRequired(NOT_SIGNED_IN)
            record, token = self._refresh(record, token)
        else:
            record = self._touch(record)
        return token

    def _touch(self, record: UserRecord) -> UserRecord:
        """Mark the sign-in as used, so it is kept for another idle period."""
        now = self._now()
        used_at = record.token_used_at or now
        if now - used_at < self.token_idle_seconds // 2:
            return record  # recently marked already: no write needed
        record = replace(record, token_used_at=now)
        self._save(record)
        return record

    def _complete_pending(self, record: UserRecord) -> tuple[UserRecord, Optional[SSOToken]]:
        pending = record.pending
        assert pending is not None and record.client is not None
        if pending.expires_at <= self._now():
            record = replace(record, pending=None)
            self._save(record)
            return record, None
        try:
            token = self.client.create_token_device_code(record.client, pending.device_code)
        except AuthorizationPending:
            return record, None
        except AuthorizationExpired:
            record = replace(record, pending=None)
            self._save(record)
            return record, None
        except SSOClientRejected:
            # The registered client is no longer accepted; it is forgotten so that
            # the next aws_sso_login registers a new one.
            self._save(replace(record, client=None, pending=None))
            raise CLIENT_REJECTED from None
        except SSOAuthRequired:
            # The device code is no longer usable; the user has to start over.
            self._save(replace(record, pending=None))
            raise SSOAuthRequired(
                'The sign-in could not be completed. Call aws_sso_login to start again.'
            ) from None
        record = replace(record, token=token, pending=None, token_used_at=self._now())
        self._save(record)
        return record, token

    def _refresh(self, record: UserRecord, token: SSOToken) -> SSOToken:
        assert record.client is not None
        try:
            refreshed = self.client.create_token_refresh(record.client, token.refresh_token)
        except SSOClientRejected:
            # The registered client is no longer accepted; it is forgotten so that
            # the next aws_sso_login registers a new one.
            self._save(replace(record, client=None, token=None))
            raise CLIENT_REJECTED from None
        except SSOAuthRequired:
            self._save(replace(record, token=None))
            raise SSOAuthRequired(
                'Your IAM Identity Center session has ended. Call aws_sso_login to sign in again.'
            ) from None
        renewed = SSOToken(
            access_token=refreshed.access_token,
            refresh_token=refreshed.refresh_token or token.refresh_token,
            expires_at=refreshed.expires_at,
        )
        record = replace(record, token=renewed, token_used_at=self._now())
        self._save(record)
        return record, renewed

    @staticmethod
    def _sign_in_message(record: UserRecord) -> tuple[str, Optional[str]]:
        """The message for a user without a token, and the sign-in link if one is pending."""
        pending = record.pending
        if pending is None:
            return NOT_SIGNED_IN, None
        return (
            f'Sign-in to IAM Identity Center is not finished yet. Open {pending.verification_uri_complete}, '
            f'enter the code {pending.user_code}, then try again.'
        ), pending.verification_uri_complete

    # ── accounts and roles ─────────────────────────────────────────────────────

    def _usable_accounts(self, identity: UserIdentity, token: Optional[SSOToken] = None) -> dict[str, tuple[Account, tuple[str, ...]]]:
        """The accounts the user may use, with the allowed roles the user has in each.

        One role lookup per account, made in parallel and remembered for a few
        minutes, so a user with many accounts does not wait for all of them on
        every call.
        """
        token = token or self.resolve_token(identity)
        cached = self._eligible.get(identity.user_id)
        if cached and cached[0] > self._now():
            return cached[1]
        usable: dict[str, tuple[Account, tuple[str, ...]]] = {}
        try:
            accounts = self.client.list_accounts(token.access_token)
            with ThreadPoolExecutor(max_workers=ROLE_LOOKUP_WORKERS) as pool:
                futures = [
                    pool.submit(self.client.list_account_roles, token.access_token, a.account_id)
                    for a in accounts
                ]
                for account, future in zip(accounts, futures):
                    roles = self._roles_allowed_in(list(future.result()))
                    if roles:
                        usable[account.account_id] = (account, roles)
        except SSOAuthRequired:
            # The token was not accepted, although it has not expired by our clock
            # (the session was ended or revoked): forget it, so that the next call
            # completes a pending login or asks the user to sign in again.
            self._invalidate(identity, token)
            raise
        with self._lock:
            self._eligible[identity.user_id] = (self._now() + ELIGIBLE_ACCOUNTS_CACHE_SECONDS, usable)
        return usable

    def eligible_accounts(self, identity: UserIdentity, token: Optional[SSOToken] = None) -> list[Account]:
        """The accounts in which the user has an allowed role."""
        return [account for account, _ in self._usable_accounts(identity, token).values()]

    def list_accounts(self, identity: UserIdentity) -> list[tuple[Account, list[str]]]:
        """List the accounts the user may use, each with the roles the server may use there."""
        return [(account, list(roles)) for account, roles in self._usable_accounts(identity).values()]

    # ── credentials for the Insights tools ─────────────────────────────────────

    def resolve_credentials(
        self, identity: UserIdentity, account_id: str, role_name: Optional[str] = None
    ) -> tuple[RoleCredentials, str]:
        """Temporary AWS credentials of an allowed role in ``account_id``.
        Waits while another request of the same user changes the sign-in state.
        """
        with self._lock_for(identity.user_id):
            return self._resolve_credentials(identity, account_id, role_name)

    def _resolve_credentials(
        self, identity: UserIdentity, account_id: str, role_name: Optional[str] = None
    ) -> tuple[RoleCredentials, str]:
        """Temporary AWS credentials of an allowed role in ``account_id``.

        The account is given with every call; nothing about it is stored. With
        ``role_name`` that role is used, otherwise the first allowed role the user
        has in the account. Returns the credentials and the role they belong to.
        """
        token = self._resolve_token(identity)
        account_id = (account_id or '').strip()
        entry = self._usable_accounts(identity, token).get(account_id)
        if entry is None:
            raise SSOInvalidAccount(
                f'Account {account_id} is not available to you with an allowed role '
                f'({", ".join(self.allowed_roles)}). Call aws_sso_ls_accounts for the accounts you can use.'
            )
        _, roles = entry
        role = (role_name or '').strip() or roles[0]
        if role not in roles:
            raise SSOInvalidAccount(
                f'Role {role} cannot be used in account {account_id}. '
                f'You have these allowed roles there: {", ".join(roles)}.'
            )
        key = (identity.user_id, account_id, role)
        with self._lock:
            cached = self._role_credentials.get(key)
            if cached and cached[1] > self._now():
                return cached[0], role
        try:
            credentials = self.client.get_role_credentials(token.access_token, account_id, role)
        except SSOAuthRequired:
            # The token was not accepted, although it has not expired by our clock:
            # forget it, so that the next call signs in again.
            with self._lock:
                self._role_credentials.pop(key, None)
            self._invalidate(identity, token)
            raise
        except SSOInvalidAccount:
            # The role is no longer usable in this account.
            with self._lock:
                self._role_credentials.pop(key, None)
            raise
        until = credentials.expires_at - ROLE_CREDENTIALS_SAFETY_SECONDS
        with self._lock:
            self._role_credentials[key] = (credentials, until)
        return credentials, role

    # ── status and sign-out ────────────────────────────────────────────────────

    def status(self, identity: UserIdentity) -> dict:
        """A plain description of where the user's sign-in stands."""
        with self._lock_for(identity.user_id):
            return self._status(identity)

    def _status(self, identity: UserIdentity) -> dict:
        """A plain description of where the user's sign-in stands."""
        now = self._now()
        status: dict = {
            'user': identity.display_name,
            'authenticated': False,
            'token_expires_at': None,
            'login': None,
        }
        try:
            token = self.resolve_token(identity)
        except SSOAuthRequired:
            pass
        else:
            status['authenticated'] = True
            status['token_expires_at'] = _iso(token.expires_at)
        pending = self._load(identity).pending
        if pending is not None and pending.expires_at > now:
            status['login'] = {
                'url': pending.verification_uri_complete,
                'user_code': pending.user_code,
                'expires_at': _iso(pending.expires_at),
            }
        return status

    def logout(self, identity: UserIdentity) -> None:
        """Forget the user's tokens and account choice on this server."""
        with self._lock_for(identity.user_id):
            self.store.delete(identity.user_id)
            with self._lock:
                for key in [k for k in self._role_credentials if k[0] == identity.user_id]:
                    del self._role_credentials[key]
                self._eligible.pop(identity.user_id, None)
        self.store.delete(identity.user_id)
        with self._lock:
            for key in [k for k in self._role_credentials if k[0] == identity.user_id]:
                del self._role_credentials[key]
            self._eligible.pop(identity.user_id, None)

    # ── helpers ────────────────────────────────────────────────────────────────

    def _now(self) -> int:
        return int(self._clock())

    def _load(self, identity: UserIdentity) -> UserRecord:
        try:
            record = self.store.get(identity.user_id)
        except Exception as e:
            raise SSOServiceUnavailable(f'The login state cannot be read: {e}') from e
        if record is None:
            return UserRecord(user_id=identity.user_id, display_name=identity.display_name)
        if record.token is not None:
            used_at = record.token_used_at
            # A sign-in without a last-used time counts as just used: it must not
            # be dropped for the sake of a missing timestamp.
            if used_at is not None and self._now() - used_at > self.token_idle_seconds:
                # Not used for longer than the idle period: the sign-in is dropped
                # (the table's time-to-live removes it too, but not at once).
                self._forget(identity)
                return UserRecord(user_id=identity.user_id, display_name=identity.display_name)
        return replace(record, display_name=identity.display_name or record.display_name)

    def _invalidate(self, identity: UserIdentity, token: SSOToken) -> None:
        """Forget a token that IAM Identity Center no longer accepts."""
        record = self._load(identity)
        if record.token == token:
            self._save(replace(record, token=None))
        with self._lock:
            self._eligible.pop(identity.user_id, None)
            for key in [k for k in self._role_credentials if k[0] == identity.user_id]:
                del self._role_credentials[key]

    def _forget(self, identity: UserIdentity) -> None:
        try:
            self.store.delete(identity.user_id)
        except Exception as e:
            raise SSOServiceUnavailable(f'The login state cannot be removed: {e}') from e

    def _save(self, record: UserRecord) -> None:
        try:
            self.store.save(record)
        except Exception as e:
            raise SSOServiceUnavailable(f'The login state cannot be saved: {e}') from e


def _iso(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=UTC).isoformat()


__all__ = ['LoginInfo', 'SSOService', 'PendingLogin']
