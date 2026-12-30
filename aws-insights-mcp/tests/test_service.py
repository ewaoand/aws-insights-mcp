"""Tests for the SSO service: sign-in, refresh and credentials per account."""

import time

import pytest
from botocore.exceptions import ClientError

from aws_insights_mcp.sign_in import client as client_module
from aws_insights_mcp.sign_in.client import SSOClient
from aws_insights_mcp.sign_in.config import SSOConfig
from aws_insights_mcp.sign_in.errors import (
    SSOAuthRequired,
    SSOError,
    SSOInvalidAccount,
    SSOServiceUnavailable,
)
from aws_insights_mcp.sign_in.identity import UserIdentity
from aws_insights_mcp.sign_in.service import ACCESS_TOKEN_SAFETY_SECONDS, SSOService
from aws_insights_mcp.sign_in.store import FileTokenStore, SSOToken
from tests.fakes import USER_ID, FakeSSOClient

IDENTITY = UserIdentity(USER_ID, 'a@example.com')
CONFIG = SSOConfig(start_url='https://d-1.awsapps.com.cn/start', region='cn-north-1')


class Clock:
    def __init__(self, start=1_800_000_000):
        self.now = start

    def __call__(self):
        return self.now


@pytest.fixture
def service(tmp_path):
    clock = Clock()
    client = FakeSSOClient(clock=clock)
    store = FileTokenStore(tmp_path / 'tokens.json')
    return SSOService(CONFIG, store, client=client, clock=clock), client, clock, store


def sign_in(service, client) -> None:
    service.start_login(IDENTITY)
    client.authorize()
    service.resolve_token(IDENTITY)


def test_start_login_registers_client_and_saves_pending(service):
    sso, client, _, store = service

    info = sso.start_login(IDENTITY)

    assert info.url == f'{CONFIG.start_url}/device?code=ABCD-EFGH'
    assert info.user_code == 'ABCD-EFGH'
    record = store.get(USER_ID)
    assert record.pending is not None and record.pending.device_code == 'device-1'
    assert record.client.client_id == 'client-id'
    assert record.token is None  # the call does not wait for the user
    assert client.registrations == 1

    sso.start_login(IDENTITY)  # a second sign-in reuses the registered client
    assert client.registrations == 1
    assert client.device_authorizations == 2


def test_resolve_token_exchanges_pending_device_code_once(service):
    sso, client, _, store = service
    sso.start_login(IDENTITY)
    client.authorize()

    token = sso.resolve_token(IDENTITY)

    assert token == SSOToken('access-1', 'refresh-1', 1_800_028_800)
    assert client.calls.count('create_token_device_code') == 1
    assert store.get(USER_ID).pending is None
    sso.resolve_token(IDENTITY)
    assert client.calls.count('create_token_device_code') == 1  # the stored token is used


def test_resolve_token_returns_pending_when_authorization_is_still_pending(service):
    sso, client, _, store = service
    sso.start_login(IDENTITY)

    with pytest.raises(SSOAuthRequired) as error:
        sso.resolve_token(IDENTITY)

    assert 'not finished' in str(error.value)
    assert error.value.login_url == f'{CONFIG.start_url}/device?code=ABCD-EFGH'
    assert store.get(USER_ID).pending is not None  # still waiting for the user


def test_resolve_token_refreshes_expired_access_token(service):
    sso, client, clock, store = service
    sign_in(sso, client)
    clock.now += 28800 - ACCESS_TOKEN_SAFETY_SECONDS  # inside the renewal window

    token = sso.resolve_token(IDENTITY)

    assert token.access_token == 'access-2'
    assert store.get(USER_ID).token.refresh_token == 'refresh-2'

    clock.now += 1
    sso.resolve_token(IDENTITY)
    assert client.calls.count('create_token_refresh') == 1  # not renewed again


def test_resolve_token_clears_tokens_when_refresh_fails(service):
    sso, client, clock, store = service
    sign_in(sso, client)
    client.refresh_rejected = True
    clock.now += 28800

    with pytest.raises(SSOAuthRequired, match='session has ended'):
        sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).token is None


def test_resolve_token_raises_when_expired_pending_is_dropped(service):
    sso, client, clock, store = service
    sso.start_login(IDENTITY)
    clock.now += 601

    with pytest.raises(SSOAuthRequired, match='aws_sso_login'):
        sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).pending is None


def test_only_accounts_with_the_read_only_role_can_be_used(service):
    sso, client, _, _ = service
    client.accounts = {
        '111111111111': ('Sandbox', ['ReadOnly', 'Operator']),
        '222222222222': ('Platform', ['Operator', 'Administrator']),
        '333333333333': ('Data', ['ReadOnly']),
    }
    sign_in(sso, client)

    listed = sso.list_accounts(IDENTITY)
    assert [(a.account_id, roles) for a, roles in listed] == [
        ('111111111111', ['ReadOnly']), ('333333333333', ['ReadOnly']),
    ]
    assert sso.resolve_credentials(IDENTITY, '111111111111')[0].access_key_id == 'AKIA-1111-ReadOnly'
    assert sso.resolve_credentials(IDENTITY, '333333333333')[0].access_key_id == 'AKIA-3333-ReadOnly'
    sso.list_accounts(IDENTITY)
    assert client.calls.count('list_account_roles') == 3  # looked up once, then remembered


def test_an_account_without_the_read_only_role_is_refused(service):
    sso, client, _, store = service
    sign_in(sso, client)

    client.accounts = {**client.accounts, '444444444444': ('Other', ['Operator', 'Administrator'])}
    with pytest.raises(SSOInvalidAccount, match='ReadOnly'):
        sso.resolve_credentials(IDENTITY, '444444444444')[0]  # no ReadOnly role there
    with pytest.raises(SSOInvalidAccount, match='not available'):
        sso.resolve_credentials(IDENTITY, '999999999999')[0]
    assert store.get(USER_ID).token is not None  # a refused account does not end the sign-in


def test_role_credentials_are_cached_per_account_until_expiry(service):
    sso, client, clock, _ = service
    sign_in(sso, client)

    first = sso.resolve_credentials(IDENTITY, '111111111111')[0]
    assert sso.resolve_credentials(IDENTITY, '111111111111')[0] == first
    other = sso.resolve_credentials(IDENTITY, '222222222222')[0]
    assert other.access_key_id == 'AKIA-2222-ReadOnly'
    assert client.calls.count('get_role_credentials') == 2

    clock.now += 3600 - 300 + 1  # inside the renewal window
    sso.resolve_credentials(IDENTITY, '111111111111')[0]
    assert client.calls.count('get_role_credentials') == 3


def test_role_that_is_no_longer_usable_is_refused_and_fetched_again_next_time(service):
    sso, client, clock, _ = service
    sign_in(sso, client)
    sso.resolve_credentials(IDENTITY, '111111111111')[0]  # cached in this process
    client.role_denied.add(('111111111111', 'ReadOnly'))
    clock.now += 3600  # the cached credentials have run out

    with pytest.raises(SSOAuthRequired):
        sso.resolve_credentials(IDENTITY, '111111111111')[0]

    client.role_denied.clear()
    # IAM Identity Center rejected the request, so the stored sign-in was forgotten:
    # the user has to sign in again.
    with pytest.raises(SSOAuthRequired):
        sso.resolve_token(IDENTITY)
    sign_in(sso, client)
    assert sso.resolve_credentials(IDENTITY, '111111111111')[0].access_key_id == 'AKIA-1111-ReadOnly'


def test_status_reports_the_sign_in(service):
    sso, client, _, _ = service
    sso.start_login(IDENTITY)

    status = sso.status(IDENTITY)
    assert status['authenticated'] is False
    assert status['login']['url'] == f'{CONFIG.start_url}/device?code=ABCD-EFGH'
    assert status['login']['user_code'] == 'ABCD-EFGH'

    client.authorize()
    status = sso.status(IDENTITY)
    assert status['authenticated'] is True and status['login'] is None
    assert 'account_id' not in status  # the account is given with each call, not kept


def test_logout_deletes_record(service):
    sso, client, _, store = service
    sign_in(sso, client)

    sso.logout(IDENTITY)

    assert store.get(USER_ID) is None
    assert sso.status(IDENTITY)['authenticated'] is False


def test_store_failures_are_reported_as_unavailable(tmp_path):
    class BrokenStore:
        def get(self, user_id):
            raise RuntimeError('table missing')

        def save(self, record):
            raise RuntimeError('table missing')

        def delete(self, user_id):
            raise RuntimeError('table missing')

    sso = SSOService(CONFIG, BrokenStore(), client=FakeSSOClient(), clock=Clock())

    with pytest.raises(SSOServiceUnavailable, match='login state'):
        sso.start_login(IDENTITY)


def test_corrupt_store_record_is_reported_not_raised(tmp_path):
    import json

    path = tmp_path / 'tokens.json'
    path.write_text(json.dumps({USER_ID: {'user_id': USER_ID, 'token': {'access_token': 'x'}}}))
    sso = SSOService(CONFIG, FileTokenStore(path), client=FakeSSOClient(), clock=Clock())

    with pytest.raises((SSOServiceUnavailable, SSOInvalidAccount, SSOError)):
        sso.resolve_token(IDENTITY)


class BrokenBoto:
    def __init__(self, exc):
        self.exc = exc

    def list_accounts(self, **_):
        raise self.exc


def test_client_maps_boto_errors_to_readable_sso_errors():
    client = SSOClient('cn-north-1')
    client._local.portal = BrokenBoto(ClientError({'Error': {'Code': 'UnauthorizedException', 'Message': 'x'}}, 'ListAccounts'))

    with pytest.raises(SSOAuthRequired):
        client.list_accounts('token')

    client._local.portal = BrokenBoto(ConnectionError('connection refused'))
    with pytest.raises(SSOServiceUnavailable, match='cannot reach'):
        client.list_accounts('token')


class StubPortal:
    """Answers the boto3 ``sso`` client calls with the shapes of the real service model."""

    def __init__(self, accounts_pages, creds=None):
        self.accounts_pages = accounts_pages
        self.creds = creds or {
            'accessKeyId': 'AKIA', 'secretAccessKey': 'secret', 'sessionToken': 'session',
            'expiration': 1_800_003_600_000,  # epoch milliseconds
        }

    def list_accounts(self, **kwargs):
        page = self.accounts_pages.pop(0)
        return page

    def list_account_roles(self, **kwargs):
        return {'roleList': [{'roleName': 'ReadOnly', 'accountId': kwargs['accountId']}]}

    def get_role_credentials(self, **kwargs):
        return {'roleCredentials': self.creds}


def test_client_reads_account_list_across_pages():
    client = SSOClient('cn-north-1')
    client._local.portal = StubPortal([
        {'accountList': [{'accountId': '111111111111', 'accountName': 'Sandbox'}], 'nextToken': 'page-2'},
        {'accountList': [{'accountId': '222222222222', 'accountName': 'Platform'}]},
    ])

    accounts = client.list_accounts('token')
    roles = client.list_account_roles('token', '111111111111')

    assert [(a.account_id, a.account_name) for a in accounts] == [
        ('111111111111', 'Sandbox'), ('222222222222', 'Platform'),
    ]
    assert roles == ['ReadOnly']


def test_client_converts_millisecond_expiration_to_seconds():
    client = SSOClient('cn-north-1')
    client._local.portal = StubPortal([{'accountList': []}])

    credentials = client.get_role_credentials('token', '111111111111', 'ReadOnly')

    assert credentials.expires_at == 1_800_003_600
    assert client_module._epoch(1_800_003_600) == 1_800_003_600  # seconds stay as they are


def test_a_transient_failure_does_not_end_the_sign_in(service):
    sso, client, _, store = service
    sign_in(sso, client)
    client.fail_with = SSOServiceUnavailable('cannot reach IAM Identity Center')

    with pytest.raises(SSOServiceUnavailable):
        sso.resolve_credentials(IDENTITY, '111111111111')[0]
    assert store.get(USER_ID).token is not None

    client.fail_with = None
    assert sso.resolve_credentials(IDENTITY, '111111111111')[0].access_key_id == 'AKIA-1111-ReadOnly'


def test_sign_in_dropped_after_the_idle_period(service):
    sso, client, clock, store = service
    sign_in(sso, client)
    sso.token_idle_seconds = 12 * 3600
    clock.now += 13 * 3600  # a night without use

    with pytest.raises(SSOAuthRequired, match='aws_sso_login'):
        sso.resolve_token(IDENTITY)
    assert store.get(USER_ID) is None  # the refresh token is gone, not merely ignored


def test_using_the_sign_in_extends_how_long_it_is_kept(service):
    sso, client, clock, store = service
    sign_in(sso, client)
    sso.token_idle_seconds = 12 * 3600
    first_used = store.get(USER_ID).token_used_at

    clock.now += 4 * 3600  # used again well inside the idle period
    sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).token_used_at == first_used  # not yet worth a write

    clock.now += 3 * 3600  # more than half the idle period since it was last marked
    sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).token_used_at == clock.now

    clock.now += 11 * 3600  # still within one idle period of that use
    sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).token is not None


# ── which roles the server may use ────────────────────────────────────────────


def test_the_only_allowed_role_is_read_only_unless_configured():
    from aws_insights_mcp.sign_in.service import parse_allowed_roles

    assert parse_allowed_roles(None) == ('ReadOnly',)
    assert parse_allowed_roles('  ') == ('ReadOnly',)
    assert parse_allowed_roles('ReadOnly') == ('ReadOnly',)
    assert parse_allowed_roles(' ReadOnly , Operator ,ReadOnly ') == ('ReadOnly', 'Operator')
    assert parse_allowed_roles('Operator,*') == ('*',)


def test_several_roles_are_allowed_in_the_configured_order(service):
    sso, client, _, _ = service
    sso.allowed_roles = ('Operator', 'ReadOnly')
    client.accounts = {'111111111111': ('Sandbox', ['ReadOnly', 'Operator', 'Administrator'])}
    sign_in(sso, client)

    assert [(a.account_id, roles) for a, roles in sso.list_accounts(IDENTITY)] == [
        ('111111111111', ['Operator', 'ReadOnly'])  # Administrator is not allowed
    ]
    credentials, role = sso.resolve_credentials(IDENTITY, '111111111111')
    assert role == 'Operator' and credentials.access_key_id == 'AKIA-1111-Operator'  # the first allowed

    assert sso.resolve_credentials(IDENTITY, '111111111111', 'ReadOnly')[1] == 'ReadOnly'
    with pytest.raises(SSOInvalidAccount, match='Administrator'):
        sso.resolve_credentials(IDENTITY, '111111111111', 'Administrator')


def test_every_role_is_allowed_when_configured_with_a_star(service):
    sso, client, _, _ = service
    sso.allowed_roles = ('*',)
    client.accounts = {'111111111111': ('Sandbox', ['Operator', 'Administrator'])}
    sign_in(sso, client)

    # The roles are listed in the order IAM Identity Center returns them; the first is the
    # default, so with "*" a call should name the role it wants.
    assert sso.resolve_credentials(IDENTITY, '111111111111', 'Administrator')[1] == 'Administrator'
    assert sso.resolve_credentials(IDENTITY, '111111111111', 'Operator')[1] == 'Operator'
    with pytest.raises(SSOInvalidAccount, match='ReadOnly'):
        sso.resolve_credentials(IDENTITY, '111111111111', 'ReadOnly')  # not held in that account


def test_sign_in_survives_being_saved_and_read_back_from_dynamodb(tmp_path):
    """The whole path on the deployed store: numbers come back as Decimal."""
    from aws_insights_mcp.sign_in.crypto import KmsEnvelopeCipher
    from aws_insights_mcp.sign_in.identity import UserIdentity
    from aws_insights_mcp.sign_in.store import DynamoDBTokenStore
    from tests.fakes import FakeSSOClient
    from tests.test_crypto import FakeKms
    from tests.test_store import FakeResource

    store = DynamoDBTokenStore('tokens', cipher=KmsEnvelopeCipher(FakeKms(), 'key-1'))
    store._resource = FakeResource()
    clock = Clock()
    client = FakeSSOClient(clock=clock, accounts={'111111111111': ('Sandbox', ['ReadOnly'])})
    sso = SSOService(CONFIG, store, client=client, clock=clock)
    identity = UserIdentity('user-1', 'user-1')

    sso.start_login(identity)
    client.authorize()
    status = sso.status(identity)  # completes the sign-in, then reads the record again

    assert status['authenticated'] is True
    assert sso.status(identity)['authenticated'] is True  # still signed in afterwards
    assert sso.resolve_credentials(identity, '111111111111')[0].access_key_id == 'AKIA-1111-ReadOnly'


# ── requests of the same user take turns ─────────────────────────────────────


def test_requests_of_one_user_are_processed_one_after_the_other(service):
    """Two refreshes of the same token at once: IAM Identity Center is asked once."""
    import threading

    sso, client, clock, store = service
    sign_in(sso, client)
    clock.now += 28800  # the access token has to be renewed
    started = []
    real_refresh = client.create_token_refresh

    def slow_refresh(oidc_client, refresh_token):
        started.append(threading.current_thread().name)
        time.sleep(0.05)
        return real_refresh(oidc_client, refresh_token)

    client.create_token_refresh = slow_refresh
    results = []

    def worker():
        try:
            results.append(sso.resolve_token(IDENTITY).access_token)
        except Exception as e:  # pragma: no cover - reported through the assertion below
            results.append(e)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results == ['access-2'] * 4, results
    assert len(started) == 1  # the three other requests waited and used the renewed token
    assert store.get(USER_ID).token.access_token == 'access-2'


def test_a_sign_in_rejected_by_iam_identity_center_is_forgotten(service):
    """A token that IAM Identity Center no longer accepts does not block a new sign-in."""
    sso, client, _, store = service
    sign_in(sso, client)
    old_token = store.get(USER_ID).token
    client.authorized = False  # the user has to confirm a new device-code login
    sso.start_login(IDENTITY)
    client.authorized = True
    client.reject_token = old_token.access_token  # IAM Identity Center rejects the old token

    with pytest.raises(SSOAuthRequired):
        sso.list_accounts(IDENTITY)
    assert store.get(USER_ID).token is None  # the rejected token is gone

    # The next call completes the new sign-in instead of using the rejected token.
    client.reject_token = 'no-longer-issued'
    client.tokens_issued = 0
    listed = sso.list_accounts(IDENTITY)
    assert [a.account_id for a, _ in listed] == ['111111111111', '222222222222']
    assert client.tokens_issued == 1  # the pending device-code login was completed
    assert store.get(USER_ID).pending is None


def test_a_rejected_sign_in_client_is_replaced_at_the_next_login(service):
    """When IAM Identity Center no longer accepts the registered client, a new one is registered."""
    sso, client, clock, store = service
    sign_in(sso, client)
    clock.now += 28800  # the access token has to be renewed, which needs the client
    client.reject_client = True  # the registered client is no longer accepted

    with pytest.raises(SSOAuthRequired, match='sign-in client'):
        sso.resolve_token(IDENTITY)
    assert store.get(USER_ID).token is None and store.get(USER_ID).client is None

    client.reject_client = False
    client.registrations = 0
    client.authorized = False
    sso.start_login(IDENTITY)
    assert client.registrations == 1  # a new client was registered for the new login
    client.authorized = True
    assert sso.resolve_token(IDENTITY).access_token == 'access-1'
