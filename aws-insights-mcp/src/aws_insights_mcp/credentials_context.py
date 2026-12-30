"""Per-request AWS credential and user identity isolation via contextvars."""

import contextvars
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class AWSCredentials:
    """AWS credentials the current request runs with.

    They come either from HTTP request headers or from the user's IAM Identity
    Center role.
    """

    access_key_id: str
    secret_access_key: str
    session_token: Optional[str] = None
    region: Optional[str] = None


_request_credentials: contextvars.ContextVar[Optional[AWSCredentials]] = contextvars.ContextVar(
    'aws_credentials', default=None
)


def set_credentials(creds: AWSCredentials) -> contextvars.Token:
    """Store credentials for the current request."""
    return _request_credentials.set(creds)


def get_credentials() -> Optional[AWSCredentials]:
    """Retrieve credentials for the current request."""
    return _request_credentials.get()


_request_identity: contextvars.ContextVar[Optional['UserIdentity']] = contextvars.ContextVar(
    'user_identity', default=None
)
_request_identity_error: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    'user_identity_error', default=None
)


def set_identity(identity: Optional['UserIdentity']) -> None:
    """Store (or clear, with None) the identity of the current request."""
    _request_identity.set(identity)


def get_identity() -> Optional['UserIdentity']:
    """Retrieve the identity of the current request, or None."""
    return _request_identity.get()


def set_identity_error(message: Optional[str]) -> None:
    """Record why the identity of the current request could not be trusted."""
    _request_identity_error.set(message)


def get_identity_error() -> Optional[str]:
    """The reason the current request has no trusted identity, or None."""
    return _request_identity_error.get()


_request_account: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar(
    'request_account', default=None
)


def set_request_account(account: Optional[dict]) -> None:
    """Record the account and role the current request's credentials belong to."""
    _request_account.set(account)


def get_request_account() -> Optional[dict]:
    """The account and role of the current request's credentials, or None."""
    return _request_account.get()


from .sign_in.identity import UserIdentity  # noqa: E402  (kept at the end to limit import cycles)
