"""Tests for SSO configuration loading."""

import pytest

from aws_insights_mcp.sign_in.config import SSOConfig, load_sso_config


def test_config_reads_both_values():
    config = load_sso_config(
        {'AWS_SSO_START_URL': 'https://d-1.awsapps.com.cn/start', 'AWS_SSO_REGION': 'cn-north-1'}
    )

    assert config == SSOConfig(start_url='https://d-1.awsapps.com.cn/start', region='cn-north-1')


def test_config_requires_both_values_or_neither():
    assert load_sso_config({}) is None

    with pytest.raises(ValueError, match='AWS_SSO_REGION'):
        load_sso_config({'AWS_SSO_START_URL': 'https://d-1.awsapps.com.cn/start'})
    with pytest.raises(ValueError, match='AWS_SSO_START_URL'):
        load_sso_config({'AWS_SSO_REGION': 'cn-north-1'})
