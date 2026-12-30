"""Who is calling: resolved from the bearer token of the HTTP request.

The user id keys everything the server keeps per user (IAM Identity Center tokens,
the selected account), so it must come from a token that was verified either by the
AgentCore runtime's JWT authorizer or here with a JWKS.
"""

import base64
import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional

import httpx
import jwt
from jwt import InvalidTokenError

logger = logging.getLogger(__name__)

DEFAULT_DISPLAY_CLAIMS = ('preferred_username', 'email', 'upn', 'name')


class IdentityRejected(Exception):
    """A bearer token was presented but cannot be trusted as a user identity."""


@dataclass(frozen=True)
class UserIdentity:
    """The calling user."""

    user_id: str
    display_name: str


@dataclass(frozen=True)
class _IdentitySettings:
    trust_runtime_jwt: bool = False
    jwks_url: Optional[str] = None
    audience: Optional[str] = None
    issuer: Optional[str] = None

_settings = _IdentitySettings()

# The signing algorithms this server accepts; anything else is refused whatever the
# token says about itself.
SUPPORTED_ALGORITHMS = ('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512')
# The signing keys are fetched from the identity provider at most this often.
JWKS_CACHE_SECONDS = 600
_jwks_cache: tuple[float, str] = (0.0, '')  # fetched at, the key set as text
_jwks_lock = threading.Lock()


def configure_identity(
    *,
    trust_runtime_jwt: bool = False,
    jwks_url: Optional[str] = None,
    audience: Optional[str] = None,
    issuer: Optional[str] = None,
) -> None:
    """Set how bearer tokens are verified. Called once at startup.

    ``issuer`` is checked when given: tokens signed by another identity provider are then refused.
    """
    global _settings
    _settings = _IdentitySettings(
        trust_runtime_jwt=trust_runtime_jwt,
        jwks_url=(jwks_url or '').strip() or None,
        audience=(audience or '').strip() or None,
        issuer=(issuer or '').strip() or None,
    )


def int_to_base64url(value: int) -> str:
    """Encode an integer the way a JWKS does."""
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def _fetch_jwks(url: str) -> dict[str, Any]:
    """The identity provider's signing keys, fetched again at most every 10 minutes."""
    with _jwks_lock:
        fetched_at, text = _jwks_cache
        if text and fetched_at > time.monotonic():
            return json.loads(text)
        response = httpx.get(url, timeout=10.0)
        response.raise_for_status()
        keys = response.json()
        globals()['_jwks_cache'] = (time.monotonic() + JWKS_CACHE_SECONDS, response.text)
        return keys


def _verified_claims(token: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
        jwks = _fetch_jwks(_settings.jwks_url)  # type: ignore[arg-type]
        keys = jwks.get('keys', [])
        candidates = [k for k in keys if k.get('kid') == header.get('kid')] or keys
        if not candidates:
            raise IdentityRejected('The JWKS has no keys')
        errors = []
        for key_data in candidates:
            try:
                key = jwt.PyJWK(key_data).key
            except jwt.PyJWKError as e:  # wrong key type for this entry
                errors.append(str(e))
                continue
            try:
                return jwt.decode(
                    token,
                    key,
                    algorithms=list(SUPPORTED_ALGORITHMS),
                    audience=_settings.audience,
                    issuer=_settings.issuer,
                )
            except InvalidTokenError as e:
                errors.append(str(e))
        raise IdentityRejected('The bearer token failed verification: ' + '; '.join(errors))
    except IdentityRejected:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError, InvalidTokenError) as e:
        raise IdentityRejected(f'The bearer token could not be verified: {e}') from e


def _unverified_claims(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, options={'verify_signature': False, 'verify_exp': True})
    except InvalidTokenError as e:
        raise IdentityRejected(f'The bearer token is not a valid JWT: {e}') from e


def _claims_to_identity(claims: dict[str, Any]) -> UserIdentity:
    user_id = claims.get('oid') or claims.get('sub')
    if not isinstance(user_id, str) or not user_id.strip():
        raise IdentityRejected('The bearer token has no oid or sub claim')
    display_name = next((claims[c] for c in DEFAULT_DISPLAY_CLAIMS if isinstance(claims.get(c), str)), user_id)
    return UserIdentity(user_id=user_id, display_name=display_name)


def identity_from_headers(headers: Mapping[str, str]) -> Optional[UserIdentity]:
    """Resolve the caller's identity from request headers.

    Returns None when no bearer token is presented. Raises IdentityRejected when a
    token is presented but cannot be trusted.
    """
    lowered = {str(k).lower(): v for k, v in headers.items()}
    authorization = lowered.get('authorization', '')
    if not authorization.lower().startswith('bearer '):
        return None
    token = authorization[7:].strip()
    if not token:
        return None

    if _settings.jwks_url:
        claims = _verified_claims(token)
    elif _settings.trust_runtime_jwt:
        claims = _unverified_claims(token)
    else:
        raise IdentityRejected(
            'A bearer token was presented but the server cannot verify it. Set '
            'MCP_JWT_JWKS_URL and MCP_JWT_AUDIENCE to verify tokens here, or set '
            'MCP_TRUST_RUNTIME_JWT=true when the AgentCore runtime has a JWT authorizer.'
        )
    return _claims_to_identity(claims)
