"""End to end over the four real sub-servers: which AWS credentials does each tool receive?

The IAM Identity Center side is a fake whose role credentials name the account and
role they belong to (``AKIA-<last 4 digits>-<role>``). Every boto3 session the tools
create is recorded instead of opened, so the test shows exactly what a tool would
have run with.
"""

import asyncio

import boto3
import pytest

from aws_insights_mcp import server
from aws_insights_mcp.cloudwatch import aws_common
from tests.helpers import bearer, call_tool, make_server, make_service  # noqa: F401

# One or two tools from each sub-server.
TOOLS = [
    ('cost-explorer', {'operation': 'getCostAndUsage', 'start_date': '2026-12-01', 'end_date': '2026-12-08'}),
    ('aws-pricing', {'operation': 'get_service_codes'}),
    ('free-tier-usage', {}),
    ('rec-details', {'recommendation_id': 'a1b2c3d4-0000-1111-2222-333344445555'}),
    ('budgets', {}),
    ('storage-lens', {'query': 'SELECT 1', 'manifest_location': 's3://example-bucket/manifest.json', 'output_location': 's3://example-bucket/output'}),
    ('execute_log_insights_query', {
        'log_group_names': ['/aws/test'], 'query_string': 'fields @timestamp | limit 1',
        'start_time': '2026-12-30T00:00:00Z', 'end_time': '2026-12-30T01:00:00Z',
    }),
    ('get_metric_data', {'namespace': 'AWS/Lambda', 'metric_name': 'Invocations'}),
    ('lake_query', {'sql': 'SELECT eventId FROM f5e8a1b2-1234-4abc-9def-000000000001 LIMIT 1'}),
    ('CheckSecurityServices', {}),
    ('ListServicesInRegion', {}),
    ('aws_sso_exec_command', {'service': 'ec2', 'operation': 'describe-instances'}),
]
ACCOUNTS = {
    '111111111111': ('Sandbox', ['ReadOnly']),
    '222222222222': ('Platform', ['ReadOnly', 'Administrator']),
}


class SessionRecorded(Exception):
    """Raised by the recording session, so no AWS call is made."""


class RecordingSession:
    sessions: list[dict] = []

    def __init__(self, **kwargs):
        RecordingSession.sessions.append(kwargs)
        raise SessionRecorded()


@pytest.fixture
def recorded_sessions(monkeypatch):
    RecordingSession.sessions = []
    monkeypatch.setattr(boto3, 'Session', RecordingSession)
    monkeypatch.setattr(aws_common, 'Session', RecordingSession)
    yield RecordingSession.sessions
    RecordingSession.sessions = []


@pytest.fixture(scope='module')
def real_server(tmp_path_factory):
    """The real server with its four sub-servers, in front of a fake IAM Identity Center."""
    client = None
    from tests.fakes import FakeSSOClient

    client = FakeSSOClient(accounts=ACCOUNTS)
    service, _ = make_service(tmp_path_factory.mktemp('real-server'), client=client)
    client.authorize()
    mcp = server.create_mcp(sso_service=service)
    asyncio.run(server.setup(mcp))
    return mcp, service, client


@pytest.mark.asyncio
@pytest.mark.parametrize('account_suffix', ['2222', '1111'])
async def test_every_tool_runs_with_the_read_only_credentials_of_the_account_given_with_the_call(
    real_server, recorded_sessions, http, account_suffix
):
    mcp, service, client = real_server
    user = f'user-{account_suffix}'
    from aws_insights_mcp.sign_in.identity import UserIdentity

    identity = UserIdentity(user, user)
    http.current = {'Authorization': bearer(oid=user)}
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)
    account = '222222222222' if account_suffix == '2222' else '111111111111'

    for tool, arguments in TOOLS:
        recorded_sessions.clear()
        result, is_error = await call_tool(mcp, tool, arguments, account_id=account)

        assert recorded_sessions, f'{tool} created no boto3 session: {result}'
        for session in recorded_sessions:
            assert session.get('aws_access_key_id') == f'AKIA-{account_suffix}-ReadOnly', (tool, session)
            assert session.get('aws_secret_access_key') == 'secret', (tool, session)
            assert session.get('aws_session_token') == 'session', (tool, session)
            assert session.get('profile_name') is None, (tool, session)
            # The Pricing API exists only in specific regions; the tool picks one itself.
            expected_region = 'cn-northwest-1' if tool == 'aws-pricing' else 'cn-north-1'
            assert session.get('region_name') == expected_region, (tool, session)


@pytest.mark.asyncio
async def test_no_tool_runs_without_an_account(real_server, recorded_sessions, http):
    mcp, service, client = real_server
    from aws_insights_mcp.sign_in.identity import UserIdentity

    identity = UserIdentity('user-unselected', 'user-unselected')
    http.current = {'Authorization': bearer(oid='user-unselected')}
    client.authorize()
    service.start_login(identity)
    service.resolve_token(identity)

    for tool, arguments in TOOLS:
        recorded_sessions.clear()
        result, is_error = await call_tool(mcp, tool, arguments, account_id=None)
        assert is_error and 'account_id' in result, (tool, result)
        assert recorded_sessions == [], f'{tool} created a boto3 session anyway'
