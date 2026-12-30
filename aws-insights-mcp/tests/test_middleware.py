"""Tests for the unified credentials middleware: the account comes with every call."""

import json

import pytest

from aws_insights_mcp import server
from aws_insights_mcp.credentials_middleware import AWSCredentialsMiddleware
from tests.helpers import DEFAULT_ACCOUNT, bearer, call_tool, make_server, make_service

OTHER_ACCOUNT = '222222222222'
WITHOUT_ACCOUNT = {'account_id': None}


@pytest.mark.asyncio
async def test_header_credentials_are_not_used_when_sso_is_enabled(tmp_path, http):
    # With the sign-in enabled, every tool runs with the signed-in user's read-only
    # role. Keys sent in request headers would bypass that rule, so they are ignored.
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {
        'Authorization': bearer(oid='object-1'),
        'X-AWS-Access-Key-Id': 'AKIAADMIN',
        'X-AWS-Secret-Access-Key': 'header-secret',
    }

    result, is_error = await call_tool(mcp, 'probe')

    assert is_error and 'aws_sso_login' in result


@pytest.mark.asyncio
async def test_credentials_are_those_of_the_account_given_with_the_call(tmp_path, http):
    service, client = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1', email='a@example.com')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()

    first, is_error = await call_tool(mcp, 'probe', account_id=DEFAULT_ACCOUNT)
    second, is_error_2 = await call_tool(mcp, 'probe', account_id=OTHER_ACCOUNT)

    assert not is_error and not is_error_2
    assert first['access_key_id'] == 'AKIA-1111-ReadOnly'
    assert second['access_key_id'] == 'AKIA-2222-ReadOnly'  # the account of this call, not an earlier one


@pytest.mark.asyncio
async def test_call_without_an_account_is_refused(tmp_path, http):
    service, client = make_service(tmp_path)
    client.authorize()
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'probe', WITHOUT_ACCOUNT)

    assert is_error, result
    assert 'account_id' in result and 'aws_sso_ls_accounts' in result


@pytest.mark.asyncio
async def test_account_without_the_read_only_role_is_refused(tmp_path, http):
    service, client = make_service(tmp_path)
    client.accounts = {DEFAULT_ACCOUNT: ('Sandbox', ['ReadOnly']), OTHER_ACCOUNT: ('Platform', ['Operator'])}
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()

    result, is_error = await call_tool(mcp, 'probe', account_id=OTHER_ACCOUNT)

    assert is_error, result
    assert 'ReadOnly' in result


@pytest.mark.asyncio
async def test_unauthenticated_insights_call_returns_login_error(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'probe')

    assert is_error and 'aws_sso_login' in result


@pytest.mark.asyncio
async def test_sso_tools_are_not_intercepted(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_status')

    assert not is_error, result
    assert result['authenticated'] is False


@pytest.mark.asyncio
async def test_credentials_do_not_leak_between_requests(tmp_path, http):
    service, client = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()
    result, is_error = await call_tool(mcp, 'probe')
    assert not is_error and result['access_key_id'] == 'AKIA-1111-ReadOnly'

    http.current = {'Authorization': bearer(oid='object-2')}
    result, is_error = await call_tool(mcp, 'probe')
    assert is_error, result  # user object-2 has not signed in and gets nothing of object-1
    assert 'aws_sso_login' in result

    http.current = {}
    result, is_error = await call_tool(mcp, 'probe')
    assert is_error


@pytest.mark.asyncio
async def test_insights_tool_fails_cleanly_on_corrupt_store_record(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    (tmp_path / 'tokens.json').write_text(json.dumps({'object-1': {'user_id': 'object-1', 'token': {'a': 1}}}))

    result, is_error = await call_tool(mcp, 'probe')
    assert is_error and 'login state' in result

    result, is_error = await call_tool(mcp, 'aws_sso_status')
    assert is_error


@pytest.mark.asyncio
async def test_forged_bearer_is_rejected_when_not_trusted(tmp_path, http):
    from aws_insights_mcp.sign_in import identity

    identity.configure_identity()  # neither a JWKS nor trust in the runtime
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_status')

    assert is_error and 'MCP_TRUST_RUNTIME_JWT' in result


@pytest.mark.asyncio
async def test_sso_disabled_keeps_existing_behavior(tmp_path, http):
    mcp = server.create_mcp(sso_service=None)

    @mcp.tool(name='probe')
    def probe() -> dict:
        from aws_insights_mcp.credentials_context import get_credentials

        creds = get_credentials()
        return {'access_key_id': creds.access_key_id if creds else None}

    http.current = {}
    result, is_error = await call_tool(mcp, 'probe', WITHOUT_ACCOUNT)
    assert not is_error and result['access_key_id'] is None

    http.current = {'X-AWS-Access-Key-Id': 'AKIAHEADER', 'X-AWS-Secret-Access-Key': 's'}
    result, is_error = await call_tool(mcp, 'probe', WITHOUT_ACCOUNT)
    assert not is_error and result['access_key_id'] == 'AKIAHEADER'


def test_middleware_without_sso_has_no_opinion():
    assert AWSCredentialsMiddleware().sso_service is None


@pytest.mark.asyncio
async def test_a_configured_list_of_roles_is_offered_and_can_be_chosen_per_call(tmp_path, http):
    service, client = make_service(tmp_path)
    service.allowed_roles = ('Operator', 'ReadOnly')
    client.accounts = {DEFAULT_ACCOUNT: ('Sandbox', ['ReadOnly', 'Operator'])}
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()

    result, is_error = await call_tool(mcp, 'aws_sso_ls_accounts')
    assert not is_error, result
    assert result['accounts'] == [{'account_id': DEFAULT_ACCOUNT, 'account_name': 'Sandbox', 'roles': ['Operator', 'ReadOnly']}]

    default_call, is_error = await call_tool(mcp, 'probe')  # no role named: the first allowed one
    assert not is_error and default_call['access_key_id'] == 'AKIA-1111-Operator'

    named_call, is_error = await call_tool(mcp, 'probe', {'role_name': 'ReadOnly'})
    assert not is_error and named_call['access_key_id'] == 'AKIA-1111-ReadOnly'

    refused, is_error = await call_tool(mcp, 'probe', {'role_name': 'Administrator'})
    assert is_error and 'Administrator' in refused
