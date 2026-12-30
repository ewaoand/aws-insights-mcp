"""Encryption of what the token store keeps about a user.

Envelope encryption with a customer-managed KMS key: KMS creates a data key, the
record is encrypted with that key (AES-GCM), and only the encrypted data key is
stored next to it. Someone who can read the table but cannot use the KMS key
therefore sees ciphertext only.
"""

import base64
import json
import os
import threading
import time
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Binds a stored box to this server, so a box cannot be swapped in from elsewhere.
_ASSOCIATED_DATA = b'aws-insights-mcp/sso-token/v1'
# The data key is fetched from KMS once and kept in memory for a while.
DATA_KEY_CACHE_SECONDS = 3600


class TokenCipherUnavailable(Exception):
    """A record could not be encrypted or decrypted; the message says why."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode('ascii')


def _unb64(text: Any) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (TypeError, ValueError) as e:
        raise TokenCipherUnavailable('a stored value is not valid base64') from e


class KmsEnvelopeCipher:
    """Encrypts and decrypts with data keys of one KMS key."""

    def __init__(self, kms_client: Any, key_id: str, clock=time.monotonic) -> None:
        self._kms = kms_client
        self.key_id = key_id
        self._clock = clock
        self._lock = threading.Lock()
        self._data_key: Optional[tuple[bytes, bytes, float]] = None  # plaintext, encrypted, until
        self._decrypted: dict[bytes, bytes] = {}

    def encrypt(self, plaintext: bytes) -> dict[str, str]:
        """Return the encrypted form of ``plaintext`` as JSON- and DynamoDB-friendly strings."""
        try:
            key, encrypted_key = self._get_data_key()
            nonce = os.urandom(12)
            ciphertext = AESGCM(key).encrypt(nonce, plaintext, _ASSOCIATED_DATA)
        except TokenCipherUnavailable:
            raise
        except (BotoCoreError, ClientError) as e:
            raise TokenCipherUnavailable(f'KMS refused to create a data key: {_describe(e)}') from e
        return {'kid': self.key_id, 'k': _b64(encrypted_key), 'n': _b64(nonce), 'c': _b64(ciphertext)}

    def decrypt(self, box: Any) -> bytes:
        """Return the plaintext of a box that ``encrypt`` produced."""
        if not isinstance(box, dict) or not {'kid', 'k', 'n', 'c'} <= set(box):
            raise TokenCipherUnavailable('a stored record is not in the expected encrypted form')
        try:
            key = self._plaintext_key(_unb64(box['k']))
            return AESGCM(key).decrypt(_unb64(box['n']), _unb64(box['c']), _ASSOCIATED_DATA)
        except TokenCipherUnavailable:
            raise
        except InvalidTag as e:
            raise TokenCipherUnavailable('a stored record failed its integrity check') from e
        except (BotoCoreError, ClientError) as e:
            raise TokenCipherUnavailable(f'KMS refused to decrypt a data key: {_describe(e)}') from e

    def _get_data_key(self) -> tuple[bytes, bytes]:
        with self._lock:
            cached = self._data_key
            if cached and cached[2] > self._clock():
                return cached[0], cached[1]
            response = self._kms.generate_data_key(KeyId=self.key_id, KeySpec='AES_256')
            key, encrypted_key = bytes(response['Plaintext']), bytes(response['CiphertextBlob'])
            self._data_key = (key, encrypted_key, self._clock() + DATA_KEY_CACHE_SECONDS)
            self._decrypted[encrypted_key] = key
            return key, encrypted_key

    def _plaintext_key(self, encrypted_key: bytes) -> bytes:
        """The data key for a record: remembered, or fetched from KMS."""
        with self._lock:
            cached = self._decrypted.get(encrypted_key)
        if cached is not None:
            return cached
        response = self._kms.decrypt(CiphertextBlob=encrypted_key)
        key = bytes(response['Plaintext'])
        with self._lock:
            self._decrypted[encrypted_key] = key
        return key


def _describe(error: Exception) -> str:
    if isinstance(error, ClientError):
        return error.response.get('Error', {}).get('Message') or error.response.get('Error', {}).get('Code') or 'error'
    return type(error).__name__


def encrypt_record(cipher: Any, sensitive: dict[str, Any]) -> dict[str, str]:
    """Encrypt the sensitive parts of a user record."""
    return cipher.encrypt(json.dumps(sensitive, separators=(',', ':')).encode('utf-8'))


def decrypt_record(cipher: Any, box: Any) -> dict[str, Any]:
    """Recover the sensitive parts of a user record."""
    try:
        data = json.loads(cipher.decrypt(box).decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as e:
        raise TokenCipherUnavailable('a decrypted record is not valid JSON') from e
    if not isinstance(data, dict):
        raise TokenCipherUnavailable('a decrypted record has an unexpected shape')
    return data
