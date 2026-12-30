"""Tests for the aws_sso_* tools, driven through the server."""

import pytest

from tests.helpers import bearer, call_tool, make_server, make_service


@pytest.mark.asyncio
async def test_login_returns_url_and_code(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1', email='a@example.com')}

    result, is_error = await call_tool(mcp, 'aws_sso_login')

    assert not is_error, result
    assert result['status'] == 'authorization_started'
    assert result['login_url'] == 'https://d-1.awsapps.com.cn/start/device?code=ABCD-EFGH'
    assert result['user_code'] == 'ABCD-EFGH'


@pytest.mark.asyncio
async def test_status_before_login(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_status')

    assert not is_error, result
    assert result == {
        'user': 'object-1',
        'authenticated': False,
        'token_expires_at': None,
        'login': None,
    }


@pytest.mark.asyncio
async def test_ls_accounts_requires_login(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_ls_accounts')

    assert is_error and 'aws_sso_login' in result


@pytest.mark.asyncio
async def test_list_accounts_and_status_after_sign_in(tmp_path, http):
    service, client = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()

    result, is_error = await call_tool(mcp, 'aws_sso_ls_accounts')
    assert not is_error, result
    assert [(a['account_id'], a['roles']) for a in result['accounts']] == [
        ('111111111111', ['ReadOnly']),
        ('222222222222', ['ReadOnly']),  # only the role the server allows is reported
    ]

    result, is_error = await call_tool(mcp, 'aws_sso_status')
    assert not is_error and result['authenticated'] is True and result['login'] is None


@pytest.mark.asyncio
async def test_logout_clears_state(tmp_path, http):
    service, client = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {'Authorization': bearer(oid='object-1')}
    await call_tool(mcp, 'aws_sso_login')
    client.authorize()
    await call_tool(mcp, 'aws_sso_status')

    result, is_error = await call_tool(mcp, 'aws_sso_logout')
    assert not is_error and result['status'] == 'signed_out'

    result, is_error = await call_tool(mcp, 'aws_sso_status')
    assert not is_error and result['authenticated'] is False


@pytest.mark.asyncio
async def test_tool_reports_error_when_identity_is_missing(tmp_path, http):
    service, _ = make_service(tmp_path)
    mcp = make_server(service)
    http.current = {}

    result, is_error = await call_tool(mcp, 'aws_sso_status')

    assert is_error and 'Authorization' in result
