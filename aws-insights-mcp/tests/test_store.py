"""Tests for the per-user token store."""

import json
import os
import stat
from dataclasses import replace
from decimal import Decimal

import pytest

from aws_insights_mcp.sign_in.store import (
    DynamoDBTokenStore,
    FileTokenStore,
    OIDCClient,
    PendingLogin,
    SSOToken,
    TokenStore,
    UserRecord,
    build_token_store,
)

ENV = {'AWS_SSO_START_URL': 'https://d-1.awsapps.com.cn/start', 'AWS_SSO_REGION': 'cn-north-1'}


def full_record() -> UserRecord:
    return UserRecord(
        user_id='object-1',
        display_name='a@example.com',
        client=OIDCClient('client-id', 'client-secret', 2_000_000_000),
        token=SSOToken('access', 'refresh', 1_999_000_000),
        pending=PendingLogin('device-code', 5, 1_900_000_000, 'ABCD-EFGH', 'https://d-1.awsapps.com.cn/start'),
    )


def test_record_round_trips_through_item():
    record = full_record()

    assert UserRecord.from_mapping(json.loads(json.dumps(record.to_mapping()))) == record

    empty = UserRecord(user_id='u', display_name='u')
    assert UserRecord.from_mapping(empty.to_mapping()) == empty


def test_file_store_round_trips_with_owner_only_permissions(tmp_path):
    path = tmp_path / 'tokens.json'
    store = FileTokenStore(path)

    store.save(full_record())
    store.save(UserRecord(user_id='u2', display_name='two'))

    assert store.get('object-1') == full_record()
    assert store.get('u2') == UserRecord(user_id='u2', display_name='two')
    assert store.get('missing') is None
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    store.delete('u2')
    assert store.get('u2') is None
    store.delete('u2')  # deleting a missing user is not an error


class FakeTable:
    def __init__(self):
        self.items: dict[str, dict] = {}

    def get_item(self, Key, **_):
        item = self.items.get(Key['user_id'])
        return {'Item': item} if item else {}

    def put_item(self, Item, **_):
        # Like DynamoDB, which hands numbers back as Decimal.
        self.items[Item['user_id']] = json.loads(json.dumps(Item), parse_int=Decimal)

    def delete_item(self, Key, **_):
        self.items.pop(Key['user_id'], None)


class FakeResource:
    def __init__(self):
        self.table = FakeTable()

    def Table(self, _name):
        return self.table


def dynamo_store(idle_seconds=12 * 3600) -> DynamoDBTokenStore:
    """A DynamoDB store over a fake table, encrypted with a fake KMS."""
    from aws_insights_mcp.sign_in.crypto import KmsEnvelopeCipher
    from tests.test_crypto import FakeKms

    store = DynamoDBTokenStore('tokens', cipher=KmsEnvelopeCipher(FakeKms(), 'key-1'), idle_seconds=idle_seconds)
    store._resource = FakeResource()
    return store


def test_dynamo_store_encrypts_sign_ins_and_reads_them_back():
    store = dynamo_store()
    record = replace(full_record(), token_used_at=1_800_000_000)

    store.save(record)

    item = store._resource.table.items['object-1']
    stored_text = json.dumps(item, default=str)
    for secret in ('client-secret', 'access', 'refresh', 'device-code'):
        assert secret not in stored_text  # the table holds ciphertext only
    assert item['expires_at'] == 1_800_000_000 + 12 * 3600  # some time after the last use
    assert store.get('object-1') == record


def test_dynamo_store_cannot_be_read_without_the_kms_key():
    from aws_insights_mcp.sign_in.crypto import (
        KmsEnvelopeCipher,
        TokenCipherUnavailable,
    )
    from aws_insights_mcp.sign_in.store import TokenStoreUnavailable
    from tests.test_crypto import FakeKms

    store = dynamo_store()
    store.save(replace(full_record(), token_used_at=1_800_000_000))
    item = dict(store._resource.table.items['object-1'])

    # Another party reads the same item with a KMS that does not know the key.
    stranger = DynamoDBTokenStore('tokens', cipher=KmsEnvelopeCipher(FakeKms(), 'key-1'))
    stranger._table = FakeTable()
    stranger._table.items['object-1'] = item

    with pytest.raises(TokenStoreUnavailable, match='cannot be decrypted'):
        stranger.get('object-1')
    with pytest.raises(TokenCipherUnavailable):
        KmsEnvelopeCipher(FakeKms(), 'key-1').decrypt(item['protected'])


def test_dynamo_store_reads_numbers_back_as_integers():
    """DynamoDB returns numbers as Decimal; the timestamps must still be usable."""
    store = dynamo_store()

    store.save(replace(full_record(), token_used_at=1_800_000_000))

    record = store.get('object-1')
    assert record.token_used_at == 1_800_000_000 and type(record.token_used_at) is int
    assert record == replace(full_record(), token_used_at=1_800_000_000)


def test_dynamo_store_ttl_follows_pending_login():
    store = dynamo_store()

    store.save(replace(full_record(), token=None))

    assert store._resource.table.items['object-1']['expires_at'] == 1_900_000_000


def test_dynamo_store_logs_access_without_logging_secrets(caplog):
    import logging

    store = dynamo_store()

    with caplog.at_level(logging.INFO, logger='aws_insights_mcp.sign_in.store'):
        store.save(replace(full_record(), token_used_at=1_800_000_000))
        store.get('object-1')
        store.delete('object-1')

    text = caplog.text
    for operation in ('wrote sign-in', 'read sign-in', 'deleted sign-in'):
        assert f'Token store: {operation} of user object-1' in text
    assert 'refresh' not in text and 'client-secret' not in text


def test_build_store_requires_store_when_sso_is_enabled_in_http_mode():
    with pytest.raises(ValueError, match='SSO_TOKEN_STORE'):
        build_token_store(ENV, transport='streamable-http')
    with pytest.raises(ValueError, match='SSO_TOKEN_STORE_TABLE'):
        build_token_store({**ENV, 'SSO_TOKEN_STORE': 'dynamodb'}, transport='streamable-http')
    with pytest.raises(ValueError, match='SSO_TOKEN_KMS_KEY_ID'):
        build_token_store({**ENV, 'SSO_TOKEN_STORE': 'dynamodb', 'SSO_TOKEN_STORE_TABLE': 'tokens'}, transport='streamable-http')
    with pytest.raises(ValueError, match='SSO_TOKEN_STORE'):
        build_token_store({**ENV, 'SSO_TOKEN_STORE': 'redis'}, transport='streamable-http')


def test_build_store_defaults_to_file_for_stdio(tmp_path):
    store = build_token_store(
        {**ENV, 'SSO_TOKEN_STORE_FILE': str(tmp_path / 'cache.json')}, transport='stdio'
    )

    assert isinstance(store, FileTokenStore)


def test_build_store_returns_none_when_sso_is_disabled():
    assert build_token_store({}, transport='streamable-http') is None


def test_build_store_builds_dynamo_store():
    store = build_token_store(
        {
            **ENV,
            'SSO_TOKEN_STORE': 'dynamodb',
            'SSO_TOKEN_STORE_TABLE': 'tokens',
            'SSO_TOKEN_KMS_KEY_ID': 'key-1',
            'SSO_TOKEN_IDLE_HOURS': '6',
        }
    )

    assert isinstance(store, DynamoDBTokenStore)
    assert isinstance(store, TokenStore)
    assert store._idle_seconds == 6 * 3600


def test_default_idle_period_is_30_days():
    from aws_insights_mcp.sign_in import service, store

    assert store.TOKEN_IDLE_SECONDS == 30 * 24 * 3600
    assert service.DEFAULT_TOKEN_IDLE_SECONDS == 30 * 24 * 3600
    settings = {
        **ENV, 'SSO_TOKEN_STORE': 'dynamodb', 'SSO_TOKEN_STORE_TABLE': 'tokens', 'SSO_TOKEN_KMS_KEY_ID': 'key-1',
    }
    assert build_token_store(settings)._idle_seconds == 30 * 24 * 3600
