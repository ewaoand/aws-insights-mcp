"""Tests for the encryption of what the token store keeps."""

import base64
import json
import os

import pytest
from botocore.exceptions import ClientError

from aws_insights_mcp.sign_in.crypto import KmsEnvelopeCipher, TokenCipherUnavailable


class FakeKms:
    """generate_data_key and decrypt as KMS behaves, with a random "master key" per id."""

    def __init__(self):
        self.master = {key: os.urandom(32) for key in ('key-1', 'key-2')}
        self.calls: list[str] = []
        self.fail = False

    def generate_data_key(self, KeyId, KeySpec):
        self.calls.append('generate_data_key')
        if self.fail:
            raise ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'not allowed'}}, 'GenerateDataKey')
        data_key = os.urandom(32)
        blob = KeyId.encode() + b'|' + bytes(a ^ b for a, b in zip(data_key, self.master[KeyId]))
        return {'CiphertextBlob': blob, 'Plaintext': data_key, 'KeyId': KeyId}

    def decrypt(self, CiphertextBlob):
        self.calls.append('decrypt')
        key_id, mixed = CiphertextBlob.split(b'|', 1)
        return {'Plaintext': bytes(a ^ b for a, b in zip(mixed, self.master[key_id.decode()])), 'KeyId': key_id.decode()}


@pytest.fixture
def kms():
    return FakeKms()


def test_round_trip_and_no_plaintext_in_the_stored_form(kms):
    cipher = KmsEnvelopeCipher(kms, 'key-1')

    box = cipher.encrypt(b'{"refresh_token": "very-secret-refresh"}')

    assert set(box) == {'kid', 'k', 'n', 'c'}
    assert 'very-secret-refresh' not in json.dumps(box)
    assert cipher.decrypt(box) == b'{"refresh_token": "very-secret-refresh"}'


def test_each_record_gets_its_own_nonce(kms):
    cipher = KmsEnvelopeCipher(kms, 'key-1')

    first, second = cipher.encrypt(b'same text'), cipher.encrypt(b'same text')

    assert first['n'] != second['n'] and first['c'] != second['c']


def test_tampering_is_detected(kms):
    cipher = KmsEnvelopeCipher(kms, 'key-1')
    box = cipher.encrypt(b'{"token": "abc"}')
    raw = bytearray(base64.b64decode(box['c']))
    raw[0] ^= 1
    box['c'] = base64.b64encode(bytes(raw)).decode()

    with pytest.raises(TokenCipherUnavailable):
        cipher.decrypt(box)


def test_data_key_is_reused_and_old_records_still_decrypt(kms):
    cipher = KmsEnvelopeCipher(kms, 'key-1')
    first = cipher.encrypt(b'first')
    for _ in range(5):
        cipher.encrypt(b'more')
    assert kms.calls.count('generate_data_key') == 1  # the data key is cached

    other = KmsEnvelopeCipher(kms, 'key-1')  # a new process: no cached key
    assert other.decrypt(first) == b'first'
    assert kms.calls.count('decrypt') == 1


def test_key_rotation_keeps_old_records_readable(kms):
    old = KmsEnvelopeCipher(kms, 'key-1').encrypt(b'written under the old key')
    rotated = KmsEnvelopeCipher(kms, 'key-2')

    assert rotated.decrypt(old) == b'written under the old key'


def test_kms_errors_are_reported_not_raised_raw(kms):
    kms.fail = True
    cipher = KmsEnvelopeCipher(kms, 'key-1')

    with pytest.raises(TokenCipherUnavailable, match='not allowed'):
        cipher.encrypt(b'text')


def test_bad_box_is_reported():
    cipher = KmsEnvelopeCipher(FakeKms(), 'key-1')

    with pytest.raises(TokenCipherUnavailable):
        cipher.decrypt({'kid': 'key-1', 'k': 'not base64!', 'n': '', 'c': ''})
