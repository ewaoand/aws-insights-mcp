"""Tests for the generic read-only API tools, driven through the server."""

import json
from datetime import UTC, datetime

import pytest

from aws_insights_mcp import api as readonly_api
from aws_insights_mcp.sign_in.identity import UserIdentity
from tests.helpers import bearer, call_tool, make_server, make_service  # noqa: F401

DATA = {'source': 'test', 'services': {'ec2': ['describe_instances']}}


class FakeClient:
    def __init__(self):
        from botocore import xform_name
        from botocore.session import get_session

        model = get_session().get_service_model('ec2')
        self.meta = type('Meta', (), {})()
        self.meta.service_model = model
        self.meta.method_to_api_mapping = {xform_name(n, '_'): n for n in model.operation_names}
        self.sessions = []

    def get_paginator(self, method):
        raise readonly_api.OperationNotPageableError(operation_name=method)

    def describe_instances(self, **params):
        return {
            'Reservations': [{'Instances': [{'InstanceId': 'i-1', 'LaunchTime': datetime(2026, 12, 1, tzinfo=UTC)}]}],
            'ResponseMetadata': {'HTTPStatusCode': 200},
        }


@pytest.fixture
def generic_server(tmp_path, monkeypatch):
    monkeypatch.setattr(readonly_api, '_data', json.loads(json.dumps(DATA)))
    service, client = make_service(tmp_path)
    client.accounts = {'111111111111': ('Sandbox', ['ReadOnly'])}
    mcp = make_server(service)
    return mcp, service, client


@pytest.mark.asyncio
async def test_operations_can_be_listed_without_signing_in(generic_server, http):
    mcp, _, _ = generic_server
    http.current = {}

    result, is_error = await call_tool(mcp, 'aws_readonly_api_operations', {'service': 'ec2'})

    assert not is_error, result
    assert result['operations'] == ['describe_instances']


@pytest.mark.asyncio
async def test_call_needs_an_account(generic_server, http):
    mcp, service, client = generic_server
    identity = UserIdentity('object-1', 'object-1')
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)  # signed in
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_exec_command', {'service': 'ec2', 'operation': 'DescribeInstances', 'account_id': None})

    assert is_error and 'account_id' in result


@pytest.mark.asyncio
async def test_call_runs_in_the_account_given_with_the_call(generic_server, http, monkeypatch):
    mcp, service, client = generic_server
    client.accounts = {'111111111111': ('Sandbox', ['ReadOnly']), '222222222222': ('Platform', ['ReadOnly'])}
    identity = UserIdentity('object-1', 'object-1')
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)
    seen = []
    monkeypatch.setattr(readonly_api, '_client_for', lambda s, r, c: seen.append(c.access_key_id) or FakeClient())
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_exec_command', {'service': 'ec2', 'operation': 'DescribeInstances'}, account_id='222222222222')

    assert not is_error, result
    assert seen == ['AKIA-2222-ReadOnly']
    assert result['account_id'] == '222222222222' and result['role_name'] == 'ReadOnly'


@pytest.mark.asyncio
async def test_call_needs_a_sign_in(generic_server, http):
    mcp, _, _ = generic_server
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_exec_command', {'service': 'ec2', 'operation': 'DescribeInstances'})

    assert is_error and 'aws_sso_login' in result


@pytest.mark.asyncio
async def test_call_reports_the_account_it_ran_in(generic_server, http, monkeypatch):
    mcp, service, client = generic_server
    identity = UserIdentity('object-1', 'object-1')
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)
    fake = FakeClient()
    seen = []

    def client_for(service_name, region, credentials):
        seen.append((service_name, region, credentials.access_key_id))
        return fake

    monkeypatch.setattr(readonly_api, '_client_for', client_for)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_exec_command', {'service': 'ec2', 'operation': 'DescribeInstances'})

    assert not is_error, result
    assert seen == [('ec2', 'cn-north-1', 'AKIA-1111-ReadOnly')]
    assert result['account_id'] == '111111111111' and result['role_name'] == 'ReadOnly'
    assert result['result']['Reservations'][0]['Instances'][0]['InstanceId'] == 'i-1'


@pytest.mark.asyncio
async def test_refused_operations_are_reported_as_tool_errors(generic_server, http):
    mcp, service, client = generic_server
    identity = UserIdentity('object-1', 'object-1')
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)
    http.current = {'Authorization': bearer(oid='object-1')}

    result, is_error = await call_tool(mcp, 'aws_sso_exec_command', {'service': 'ec2', 'operation': 'TerminateInstances'})

    assert is_error and 'not in the read-only list' in result
