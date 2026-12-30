"""Fixtures shared by the tests, and the path to the package under src/."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from aws_insights_mcp import credentials_middleware  # noqa: E402
from aws_insights_mcp.sign_in import identity  # noqa: E402
from tests.helpers import Headers  # noqa: E402


@pytest.fixture
def http(monkeypatch):
    headers = Headers()
    monkeypatch.setattr(credentials_middleware, 'get_http_headers', lambda **_: dict(headers.current))
    identity.configure_identity(trust_runtime_jwt=True)
    yield headers
    identity.configure_identity()
    headers.current = {}
