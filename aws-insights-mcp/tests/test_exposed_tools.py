"""Which tools the server exposes."""

import asyncio

import pytest

from aws_insights_mcp import server

# The 23 tools of the four sub-servers that are offered. Removed on the user's decisions: the
# 34 single-API forwarders, the 5 PromQL tools, and describe_log_groups and get-resource-policy.
# budgets and ListServicesInRegion stay until the user decides about them.
EXPECTED_TOOLS = {
    # Billing and cost
    'aws-pricing', 'budgets', 'cost-explorer', 'free-tier-usage', 'rec-details',
    'session-sql', 'storage-lens',
    # CloudWatch
    'analyze_log_group', 'analyze_metric', 'execute_cwl_insights_batch',
    'execute_log_insights_query', 'get_alarm_history', 'get_metric_data', 'get_metric_metadata',
    'get_recommended_metric_alarms',
    'recommend_indexes_account', 'recommend_indexes_loggroup',
    # CloudTrail
    'lake_query',
    # Security
    'CheckNetworkSecurity', 'CheckSecurityServices', 'CheckStorageEncryption', 'GetSecurityFindings',
    'ListServicesInRegion',
}


@pytest.fixture(scope='module')
def built_in_tools():
    async def collect():
        mcp = server.create_mcp()
        await server.setup(mcp)
        return {t.name for t in await mcp.list_tools()}

    return asyncio.run(collect())


def test_retired_tools_are_not_offered(built_in_tools):
    # The tools that only forwarded to one API operation were retired; their code is gone.
    retired = {
        'lookup_events', 'get_query_status', 'get_query_results', 'list_event_data_stores',
        'get_active_alarms', 'get_logs_insight_query_results', 'cancel_logs_insight_query',
        'describe_log_groups', 'cost-anomaly', 'ri-performance', 'sp-performance', 'compute-optimizer',
        'GetStoredSecurityContext', 'execute_promql_query',
    }
    assert built_in_tools.isdisjoint(retired)


@pytest.mark.asyncio
async def test_every_tool_that_runs_with_credentials_takes_an_account_id():
    mcp = server.create_mcp(sso_service=object())
    await server.setup(mcp)
    tools = {t.name: t for t in await mcp.list_tools()}

    without = {'aws_sso_login', 'aws_sso_status', 'aws_sso_ls_accounts', 'aws_sso_logout', 'aws_readonly_api_operations'}
    assert {name for name, tool in tools.items() if 'account_id' in tool.parameters.get('properties', {})} == set(tools) - without
    for name in set(tools) - without:
        assert 'account_id' in tools[name].parameters['required'], name
    assert 'aws_sso_use_account' not in tools  # the account is given with each call, not chosen once


@pytest.mark.asyncio
async def test_the_role_is_an_optional_parameter_of_the_same_tools():
    mcp = server.create_mcp(sso_service=object())
    await server.setup(mcp)
    tools = {t.name: t for t in await mcp.list_tools()}
    for name, tool in tools.items():
        has_role = 'role_name' in tool.parameters.get('properties', {})
        assert has_role == ('account_id' in tool.parameters['properties']), name
        if has_role:
            assert 'role_name' not in (tool.parameters.get('required') or []), name


def test_exactly_the_expected_tools_are_offered(built_in_tools):
    """A tool that stops registering (for example after the code was moved) is noticed."""
    assert built_in_tools == EXPECTED_TOOLS


def test_recommendation_templates_are_found():
    from aws_insights_mcp.tools.billing import get_template_for_recommendation

    template = get_template_for_recommendation({'actionType': 'Stop'}, {})

    assert template and 'cost optimization' in template.lower() or (template and 'FinOps' in template)
