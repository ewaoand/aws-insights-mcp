"""Configuration of the IAM Identity Center login."""

from dataclasses import dataclass
from typing import Mapping, Optional


@dataclass(frozen=True)
class SSOConfig:
    """Where the IAM Identity Center instance lives."""

    start_url: str
    region: str


def load_sso_config(env: Mapping[str, str] | None = None) -> Optional[SSOConfig]:
    """Read the SSO settings from the environment.

    Returns None when SSO login is not configured at all, and raises when only one of
    the two required values is set, so a half-configured deployment fails loudly.
    """
    import os

    env = os.environ if env is None else env
    start_url = (env.get('AWS_SSO_START_URL') or '').strip()
    region = (env.get('AWS_SSO_REGION') or '').strip()
    if not start_url and not region:
        return None
    if not start_url:
        raise ValueError('AWS_SSO_START_URL is required when AWS_SSO_REGION is set')
    if not region:
        raise ValueError('AWS_SSO_REGION is required when AWS_SSO_START_URL is set')
    return SSOConfig(start_url=start_url, region=region)
