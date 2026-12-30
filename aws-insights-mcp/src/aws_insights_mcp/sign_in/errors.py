"""Errors of the SSO login. All of them carry a message meant to be read by the user."""

from typing import Optional


class SSOError(Exception):
    """Base error of the SSO login."""


class SSOAuthRequired(SSOError):
    """The user has no usable IAM Identity Center token yet."""

    def __init__(self, message: str, login_url: Optional[str] = None) -> None:
        super().__init__(message)
        self.login_url = login_url


class SSOClientRejected(SSOAuthRequired):
    """IAM Identity Center no longer accepts the registered OIDC client.

    The client has to be registered again before the user can sign in.
    """


class SSOAccountSelectionRequired(SSOError):
    """The user can use more than one account and role, and has not chosen one."""

    def __init__(self, message: str, options: list[dict[str, str]]) -> None:
        listed = ', '.join(
            f"{o['account_id']} ({o.get('account_name') or 'unnamed'})"
            + (f" / {o['role_name']}" if o.get('role_name') else '')
            for o in options
        )
        super().__init__(f'{message} Options: {listed}.')
        self.options = options


class SSOInvalidAccount(SSOError):
    """The account or role cannot be used by this user."""


class SSOServiceUnavailable(SSOError):
    """IAM Identity Center or the token store cannot be reached."""
