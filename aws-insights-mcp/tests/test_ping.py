"""Tests for the AgentCore health check and the app the entry point serves."""

import importlib.util
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from aws_insights_mcp import server

ENTRY_PATH = Path(__file__).resolve().parents[1] / 'Deploy' / 'agentcore_entry.py'


def load_entry() -> ModuleType:
    spec = importlib.util.spec_from_file_location('agentcore_entry_under_test', ENTRY_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def entry():
    return load_entry()


@pytest.mark.anyio
async def test_ping_body_is_healthy_and_fixed_for_the_life_of_the_process(entry):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=entry.create_app()), base_url='http://testserver') as client:
        first = await client.get('/ping')
        second = await client.get('/ping')

    assert first.status_code == 200
    assert first.headers['content-type'] == 'application/json'
    expected = f'{{"status":"Healthy","time_of_last_update":{server.START_TIME_EPOCH_SECONDS}}}'
    assert first.text == expected
    assert second.text == expected  # fixed for the lifetime of the process


@pytest.mark.anyio
async def test_register_ping_route_is_idempotent(entry):
    mcp = server.create_mcp()

    server.register_ping_route(mcp)
    server.register_ping_route(mcp)
    paths = [getattr(route, 'path', None) for route in server.create_app(mcp).routes]
    assert paths.count('/ping') == 1
    assert paths.count('/mcp') == 1


@pytest.mark.anyio
async def test_app_serves_stateless_mcp_at_default_path(entry):
    paths = {getattr(route, 'path', None) for route in entry.create_app().routes}
    assert '/mcp' in paths


def test_entry_constants():
    entry = load_entry()
    assert entry.HOST == '0.0.0.0'
    assert entry.PORT == 8000
    assert entry.TRANSPORT == 'streamable-http'
