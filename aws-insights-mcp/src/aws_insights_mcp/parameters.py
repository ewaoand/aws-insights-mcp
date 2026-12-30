"""Parameters the server adds to every tool that runs with the user's credentials.

The account is chosen with every call; nothing about it is stored. The upstream
tools do not know these parameters: they are added to what a tool advertises so that
callers send them, the credentials middleware reads them, and for the tools that do
not take them themselves they are removed before the tool runs.
"""

# Tools that run without the user's credentials: the sign-in tools manage the sign-in
# themselves, and the operations listing reads only local data.
TOOLS_WITHOUT_CREDENTIALS = ('aws_sso_', 'aws_readonly_api_operations')
# The generic API tool keeps the aws_sso_ name it was first given, but unlike the
# others with that prefix it runs with the user's credentials.
TOOLS_WITH_CREDENTIALS = ('aws_sso_exec_command',)
# Tools that already take an ``account_id`` of their own, meaning the same account the
# call runs in, so the argument is passed on to them as it is.
TOOLS_WITH_OWN_ACCOUNT_ID = frozenset({'aws_sso_exec_command', 'budgets', 'CheckSecurityServices'})

import inspect
from typing import Annotated, Any, Optional, get_type_hints

from pydantic import Field

ACCOUNT_ID_PARAMETER = 'account_id'
# Optional with every call: which of the allowed roles to use. Without it the first
# allowed role the user has in the account is used.
ROLE_NAME_PARAMETER = 'role_name'

ACCOUNT_ID_DESCRIPTION = (
    'The 12-digit ID of the AWS account to run in, as listed by aws_sso_ls_accounts. '
    'The tools run with one of the allowed roles you have in that account (ReadOnly by default).'
)
ROLE_NAME_DESCRIPTION = (
    'Optional. The role to use in that account, as listed by aws_sso_ls_accounts. '
    'Leave it out to use the first allowed role you have there.'
)


def requires_account_id(tool_name: str) -> bool:
    """Whether a tool runs with the credentials of the account named in ``account_id``."""
    return tool_name in TOOLS_WITH_CREDENTIALS or not tool_name.startswith(TOOLS_WITHOUT_CREDENTIALS)


def _parameter(name: str, description: str, *, required: bool, hint: Any = None) -> inspect.Parameter:
    """A ``str`` parameter with a description, as the tool schemas carry them."""
    annotation = (
        Annotated[str, Field(description=description)]
        if required
        else Annotated[Optional[str], Field(description=description)]
    )
    return inspect.Parameter(
        name,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        default=inspect.Parameter.empty if required else None,
        annotation=hint or annotation,
    )


def with_call_parameters(fn):
    """Wrap a tool function so that it takes ``account_id`` (required) and ``role_name``.

    The credentials middleware reads both from every call. The server cannot add
    them to a tool's schema afterwards (tools are rebuilt from their functions each
    time the tool list is produced), so this wrapper gives the function the
    parameters for real. ``account_id`` is passed on to functions that take it
    themselves; otherwise neither parameter reaches ``fn``.
    """
    import functools

    signature = inspect.signature(fn)
    hints = get_type_hints(fn, include_extras=True)
    original = list(signature.parameters.values())
    keeps_account = any(p.name == ACCOUNT_ID_PARAMETER for p in original)

    parameters = [p for p in original if p.name != ACCOUNT_ID_PARAMETER]
    # The required account goes after the last parameter that has no default: required
    # parameters must not follow optional ones.
    position = len(parameters)
    while position and parameters[position - 1].default is not inspect.Parameter.empty:
        position -= 1
    parameters.insert(position, _parameter(ACCOUNT_ID_PARAMETER, ACCOUNT_ID_DESCRIPTION, required=True))
    if not any(p.name == ROLE_NAME_PARAMETER for p in parameters):
        parameters.append(_parameter(ROLE_NAME_PARAMETER, ROLE_NAME_DESCRIPTION, required=False))

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not keeps_account:
            kwargs.pop(ACCOUNT_ID_PARAMETER, None)
        kwargs.pop(ROLE_NAME_PARAMETER, None)
        return fn(*args, **kwargs)

    wrapper.__signature__ = signature.replace(parameters=parameters)
    wrapper.__annotations__ = {
        **{name: hint for name, hint in hints.items() if name != 'return'},
        ACCOUNT_ID_PARAMETER: parameters[[p.name for p in parameters].index(ACCOUNT_ID_PARAMETER)].annotation,
        ROLE_NAME_PARAMETER: _parameter(ROLE_NAME_PARAMETER, ROLE_NAME_DESCRIPTION, required=False).annotation,
        **({'return': hints['return']} if 'return' in hints else {}),
    }
    return wrapper


def tool_with_call_parameters(server, **registration):
    """A tool decorator: registers the function with ``server`` and adds the call parameters.

    Used where tools are registered with a decorator, as ``@tool_with_call_parameters(server, name=...)``.
    """

    def register(fn):
        return server.tool(**registration)(with_call_parameters(fn))

    return register
