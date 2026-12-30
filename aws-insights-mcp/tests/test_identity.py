"""Tests for resolving the calling user from request headers."""

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aws_insights_mcp.sign_in import identity
from aws_insights_mcp.sign_in.identity import (
    IdentityRejected,
    UserIdentity,
    identity_from_headers,
)

_SECRET = 'x' * 32


def bearer(**claims) -> dict[str, str]:
    token = jwt.encode(claims, _SECRET, algorithm='HS256')
    return {'authorization': f'Bearer {token}'}


@pytest.fixture(autouse=True)
def default_settings():
    identity.configure_identity()
    yield
    identity.configure_identity()


def test_identity_uses_oid_then_sub_and_prefers_readable_claim():
    identity.configure_identity(trust_runtime_jwt=True)

    token = jwt.encode({'sub': 'user-1', 'email': 'daoyu.wang@example.com'}, _SECRET, algorithm='HS256')
    by_email = identity_from_headers({'authorization': f'Bearer {token}'})
    by_oid = identity_from_headers(bearer(oid='object-1', sub='pairwise-sub', upn='someone@example.com'))

    assert by_email == UserIdentity(user_id='user-1', display_name='daoyu.wang@example.com')
    assert by_oid == UserIdentity(user_id='object-1', display_name='someone@example.com')
    assert identity_from_headers(bearer(oid='object-1')) == UserIdentity('object-1', 'object-1')


def test_identity_rejects_unverified_bearer_without_trust():
    with pytest.raises(IdentityRejected, match='MCP_TRUST_RUNTIME_JWT'):
        identity_from_headers(bearer(oid='object-1'))


def test_identity_accepts_bearer_when_runtime_is_trusted():
    identity.configure_identity(trust_runtime_jwt=True)

    assert identity_from_headers(bearer(oid='object-1', email='a@example.com')) == UserIdentity(
        'object-1', 'a@example.com'
    )


def test_identity_returns_none_without_bearer():
    assert identity_from_headers({}) is None
    assert identity_from_headers({'authorization': 'Basic abc'}) is None


def test_identity_rejects_malformed_token_when_trusted():
    identity.configure_identity(trust_runtime_jwt=True)

    with pytest.raises(IdentityRejected):
        identity_from_headers({'authorization': 'Bearer not-a-jwt'})


def test_identity_rejects_token_without_subject_when_trusted():
    identity.configure_identity(trust_runtime_jwt=True)

    with pytest.raises(IdentityRejected):
        identity_from_headers(bearer(email='a@example.com'))


def rsa_jwks(monkeypatch, **claim_overrides):
    """Sign a token with a private key and serve the public key as a JWKS."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    claims = {'oid': 'object-1', 'email': 'a@example.com', 'aud': 'audience-1'}
    claims.update(claim_overrides)
    token = jwt.encode(claims, private_key, algorithm='RS256', headers={'kid': 'key-1'})
    public = private_key.public_key().public_numbers()
    jwks = {
        'keys': [
            {
                'kty': 'RSA',
                'kid': 'key-1',
                'n': identity.int_to_base64url(public.n),
                'e': identity.int_to_base64url(public.e),
            }
        ]
    }
    monkeypatch.setattr(identity.httpx, 'get', lambda url, timeout: httpx_response(jwks))
    return token


def httpx_response(payload):
    import httpx

    return httpx.Response(200, json=payload, request=httpx.Request('GET', 'https://jwks.example/keys'))


def test_identity_accepts_valid_signature_with_jwks(monkeypatch):
    identity.configure_identity(jwks_url='https://jwks.example/keys', audience='audience-1')
    token = rsa_jwks(monkeypatch)

    got = identity_from_headers({'authorization': f'Bearer {token}'})

    assert got == UserIdentity('object-1', 'a@example.com')


def test_identity_rejects_bad_signature_with_jwks(monkeypatch):
    identity.configure_identity(jwks_url='https://jwks.example/keys', audience='audience-1')
    rsa_jwks(monkeypatch)  # installs the JWKS of a key this token was not signed with
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = jwt.encode({'oid': 'object-1', 'aud': 'audience-1'}, other_key, algorithm='RS256')

    with pytest.raises(IdentityRejected):
        identity_from_headers({'authorization': f'Bearer {token}'})


def test_identity_rejects_wrong_audience(monkeypatch):
    identity.configure_identity(jwks_url='https://jwks.example/keys', audience='audience-2')
    token = rsa_jwks(monkeypatch)

    with pytest.raises(IdentityRejected):
        identity_from_headers({'authorization': f'Bearer {token}'})
