"""Per-user storage of IAM Identity Center tokens and the selected account.

AgentCore Runtime is stateless HTTP: one user's requests can land on different
instances, so the state lives outside the process, in a DynamoDB table or in a
local file.
"""

import json
import logging
import os
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Mapping, Optional, Protocol, runtime_checkable

logger = logging.getLogger(__name__)

# A sign-in is kept this long after the user last used it (30 days). After that
# the record is dropped (the table's time-to-live does the same for users who
# never come back) and the user signs in again.
TOKEN_IDLE_SECONDS = 30 * 24 * 60 * 60
DEFAULT_FILE_PATH = '~/.aws/mcp/aws-insights-sso-cache.json'


@dataclass(frozen=True)
class OIDCClient:
    """The OIDC client registered with IAM Identity Center for this user."""

    client_id: str
    client_secret: str
    secret_expires_at: int


@dataclass(frozen=True)
class SSOToken:
    """The IAM Identity Center access token and the refresh token that renews it."""

    access_token: str
    refresh_token: str
    expires_at: int


@dataclass(frozen=True)
class PendingLogin:
    """A device authorization that is waiting for the user to sign in."""

    device_code: str
    interval: int
    expires_at: int
    user_code: str
    verification_uri_complete: str


@dataclass(frozen=True)
class Account:
    """An AWS account the user may sign in to."""

    account_id: str
    account_name: str


@dataclass(frozen=True)
class RoleCredentials:
    """Temporary AWS credentials of one role in one account."""

    access_key_id: str
    secret_access_key: str
    session_token: Optional[str]
    expires_at: int


@dataclass(frozen=True)
class UserRecord:
    """Everything the server keeps about one user."""

    user_id: str
    display_name: str
    client: Optional[OIDCClient] = None
    token: Optional[SSOToken] = None
    pending: Optional[PendingLogin] = None
    # When the sign-in was last used (epoch seconds); the sign-in is dropped after
    # a long idle period.
    token_used_at: Optional[int] = None

    def to_mapping(self) -> dict[str, Any]:
        """Convert to a JSON-compatible mapping."""
        return {
            'user_id': self.user_id,
            'display_name': self.display_name,
            'client': _optional(self.client),
            'token': _optional(self.token),
            'pending': _optional(self.pending),
            'token_used_at': self.token_used_at,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> 'UserRecord':
        """Rebuild a record from what ``to_mapping`` wrote."""
        return cls(
            user_id=str(data['user_id']),
            display_name=str(data.get('display_name') or data['user_id']),
            client=_build(OIDCClient, data.get('client')),
            token=_build(SSOToken, data.get('token')),
            pending=_build(PendingLogin, data.get('pending')),
            token_used_at=_as_int(data.get('token_used_at')),
        )

    def expires_at(self, now: Optional[int] = None, idle_seconds: int = TOKEN_IDLE_SECONDS) -> Optional[int]:
        """When this record stops being kept: a sign-in some time after its last use,
        a pending device authorization when that expires."""
        now = int(datetime.now(tz=UTC).timestamp()) if now is None else now
        if self.token:
            return (self.token_used_at or now) + idle_seconds
        if self.pending:
            return self.pending.expires_at
        return now + idle_seconds


def _as_int(value: Any) -> Optional[int]:
    """A whole number as ``int``.

    DynamoDB returns numbers as ``Decimal``; a timestamp that is not a whole
    number, or is missing, becomes None.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else None
    if isinstance(value, (int, float)):
        return int(value) if float(value).is_integer() else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return None


def _optional(value: Any) -> Optional[dict[str, Any]]:
    return None if value is None else {k: getattr(value, k) for k in value.__dataclass_fields__}


def _build(cls: type, data: Any) -> Any:
    if not isinstance(data, Mapping):
        return None
    try:
        return cls(**{f: data[f] for f in cls.__dataclass_fields__})
    except (KeyError, TypeError) as e:
        raise ValueError(f'invalid {cls.__name__} in the token store') from e


@runtime_checkable
class TokenStore(Protocol):
    """Where user records live."""

    def get(self, user_id: str) -> Optional[UserRecord]:
        """Return the user's record, or None when there is none."""
        ...  # pragma: no cover

    def save(self, record: UserRecord) -> None:
        """Store the record, replacing any earlier one for the user."""
        ...  # pragma: no cover

    def delete(self, user_id: str) -> None:
        """Forget the user."""
        ...  # pragma: no cover


class DynamoDBTokenStore:
    """Token store backed by one DynamoDB table.

    The table has ``user_id`` as the partition key. Everything that would let
    someone use the sign-in (the OIDC client secret, the tokens, the device code)
    is encrypted with a KMS key before it is written, and only the encrypted form
    is stored. The user's display name is not sensitive
    and are stored as they are. ``expires_at`` is the time-to-live attribute.
    """

    def __init__(
        self,
        table_name: str,
        region: Optional[str] = None,
        key_id: Optional[str] = None,
        cipher: Any = None,
        idle_seconds: int = TOKEN_IDLE_SECONDS,
    ) -> None:
        self.table_name = table_name
        self._region = region or os.environ.get('AWS_DEFAULT_REGION') or os.environ.get('AWS_REGION') or None
        self._key_id = key_id
        self._cipher = cipher
        self._idle_seconds = idle_seconds
        self._resource: Any = None
        self._table: Any = None
        self._kms: Any = None

    @property
    def cipher(self) -> Any:
        """The cipher for the token fields, created on first use."""
        if self._cipher is None:
            from .crypto import KmsEnvelopeCipher

            self._cipher = KmsEnvelopeCipher(self.kms_client, self._key_id)
        return self._cipher

    @property
    def kms_client(self) -> Any:
        if self._kms is None:
            import boto3

            self._kms = boto3.client('kms', region_name=self._region)
        return self._kms

    @property
    def table(self) -> Any:
        """The DynamoDB table handle, created on first use."""
        if self._table is None:
            import boto3

            self._resource = self._resource or boto3.resource('dynamodb', region_name=self._region)
            self._table = self._resource.Table(self.table_name)
        return self._table

    def get(self, user_id: str) -> Optional[UserRecord]:
        try:
            response = self.table.get_item(Key={'user_id': user_id}, ConsistentRead=True)
        except Exception as e:
            raise TokenStoreUnavailable(f'cannot read the token store: {e}') from e
        item = response.get('Item')
        if not item:
            return None
        try:
            mapping: dict[str, Any] = {
                'user_id': item.get('user_id'),
                'display_name': item.get('display_name'),
                'token_used_at': item.get('token_used_at'),
            }
            if item.get('protected'):
                from .crypto import TokenCipherUnavailable, decrypt_record

                try:
                    mapping.update(decrypt_record(self.cipher, item['protected']))
                except TokenCipherUnavailable as e:
                    raise TokenStoreUnavailable(f'the stored sign-in cannot be decrypted: {e}') from e
            record = UserRecord.from_mapping(mapping)
        except (ValueError, KeyError, TypeError) as e:
            logger.warning('Dropping an unreadable token store record')
            raise TokenStoreUnavailable('the token store record for this user is unreadable') from e
        # Access audit (the record's content is never logged).
        logger.info('Token store: read sign-in of user %s', user_id)
        return record

    def save(self, record: UserRecord) -> None:
        from .crypto import TokenCipherUnavailable, encrypt_record

        mapping = record.to_mapping()
        sensitive = {key: mapping[key] for key in ('client', 'token', 'pending') if mapping[key] is not None}
        item: dict[str, Any] = {'user_id': record.user_id, 'display_name': record.display_name}
        if record.token_used_at is not None:
            item['token_used_at'] = record.token_used_at
        try:
            if sensitive:
                item['protected'] = encrypt_record(self.cipher, sensitive)
        except TokenCipherUnavailable as e:
            raise TokenStoreUnavailable(f'the sign-in cannot be encrypted: {e}') from e
        expires_at = record.expires_at(idle_seconds=self._idle_seconds)
        if expires_at:
            item['expires_at'] = expires_at
        try:
            self.table.put_item(Item=item)
        except Exception as e:
            raise TokenStoreUnavailable(f'cannot write the token store: {e}') from e
        logger.info('Token store: wrote sign-in of user %s', record.user_id)

    def delete(self, user_id: str) -> None:
        try:
            self.table.delete_item(Key={'user_id': user_id})
        except Exception as e:
            raise TokenStoreUnavailable(f'cannot write the token store: {e}') from e
        logger.info('Token store: deleted sign-in of user %s', user_id)


class FileTokenStore:
    """Token store backed by a local JSON file, for local runs and stdio."""

    def __init__(self, path: os.PathLike[str] | str) -> None:
        self._path = Path(path).expanduser()
        self._lock = threading.Lock()

    def get(self, user_id: str) -> Optional[UserRecord]:
        with self._lock:
            data = self._read().get(user_id)
            return None if data is None else UserRecord.from_mapping(data)

    def save(self, record: UserRecord) -> None:
        with self._lock:
            records = self._read()
            records[record.user_id] = record.to_mapping()
            self._write(records)

    def delete(self, user_id: str) -> None:
        with self._lock:
            records = self._read()
            records.pop(user_id, None)
            self._write(records)

    def _read(self) -> dict[str, dict[str, Any]]:
        try:
            raw = json.loads(self._path.read_text(encoding='utf-8'))
        except FileNotFoundError:
            return {}
        except json.JSONDecodeError:
            logger.warning('Token store file %s is not valid JSON; starting empty', self._path)
            return {}
        if not isinstance(raw, dict):
            logger.warning('Token store file %s is not a JSON object; starting empty', self._path)
            return {}
        return {str(k): v for k, v in raw.items() if isinstance(v, dict)}

    def _write(self, records: Mapping[str, dict[str, Any]]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(dir=self._path.parent, prefix='.sso-cache-')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                json.dump(records, handle)
            os.chmod(temp_name, 0o600)
            os.replace(temp_name, self._path)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise


class TokenStoreUnavailable(Exception):
    """The token store cannot be reached or holds an unreadable record."""


def build_token_store(env: Mapping[str, str] | None = None, transport: str = 'streamable-http') -> Optional[TokenStore]:
    """Build the token store the environment asks for.

    Returns None when SSO login is not configured. In HTTP mode a store must be
    named, because a store inside the process would ask the user to sign in again
    on every new runtime instance.
    """
    from .config import load_sso_config

    settings = dict(os.environ if env is None else env)
    if load_sso_config(settings) is None:
        return None

    kind = (settings.get('SSO_TOKEN_STORE') or '').strip().lower()
    if not kind:
        if transport == 'stdio':
            kind = 'file'
        else:
            raise ValueError(
                'SSO_TOKEN_STORE must be "dynamodb" or "file" when SSO login is enabled in HTTP mode'
            )
    if kind == 'dynamodb':
        table = (settings.get('SSO_TOKEN_STORE_TABLE') or '').strip()
        if not table:
            raise ValueError('SSO_TOKEN_STORE_TABLE is required when SSO_TOKEN_STORE is dynamodb')
        key_id = (settings.get('SSO_TOKEN_KMS_KEY_ID') or '').strip()
        if not key_id:
            raise ValueError(
                'SSO_TOKEN_KMS_KEY_ID is required when SSO_TOKEN_STORE is dynamodb: the KMS key '
                'that encrypts the stored sign-ins'
            )
        idle_seconds = int(float(settings.get('SSO_TOKEN_IDLE_HOURS') or 720) * 3600)
        region = (
            settings.get('SSO_TOKEN_STORE_REGION')
            or settings.get('AWS_DEFAULT_REGION')
            or settings.get('AWS_REGION')
            or None
        )
        return DynamoDBTokenStore(table, region=region, key_id=key_id, idle_seconds=idle_seconds)
    if kind == 'file':
        return FileTokenStore(settings.get('SSO_TOKEN_STORE_FILE') or DEFAULT_FILE_PATH)
    raise ValueError(f'unknown SSO_TOKEN_STORE "{kind}": expected "dynamodb" or "file"')
