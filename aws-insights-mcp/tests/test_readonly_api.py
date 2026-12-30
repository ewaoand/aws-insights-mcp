"""Tests for the generic read-only API tool."""

import json
import pathlib
import subprocess
import sys
from datetime import UTC, datetime

import boto3
import pytest
from botocore import xform_name
from botocore.exceptions import ClientError, OperationNotPageableError
from botocore.session import get_session

from aws_insights_mcp import api as readonly_api
from aws_insights_mcp.api import (
    ReadonlyApiError,
    call,
    list_operations,
    resolve_operation,
)
from aws_insights_mcp.credentials_context import AWSCredentials

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
EC2 = get_session().get_service_model('ec2')
S3 = get_session().get_service_model('s3')

# A stand-in for the generated file: only what these tests need.
FAKE_DATA = {
    'source': 'test',
    'services': {
        'ec2': ['describe_instances', 'describe_vpcs', 'get_password_data', 'create_volume'],
        's3': ['list_objects_v2'],
    },
}
CREDS = AWSCredentials('AKIA-TEST', 'secret', 'session', 'cn-north-1')


@pytest.fixture(autouse=True)
def fresh_data(monkeypatch):
    monkeypatch.setattr(readonly_api, '_data', json.loads(json.dumps(FAKE_DATA)))
    monkeypatch.delenv('READONLY_API_DENIED', raising=False)
    yield


class FakePaginator:
    def __init__(self, client, method):
        self.client, self.method = client, method
        # The result keys exactly as botocore hands them out.
        self.result_keys = boto3.client('ec2', region_name='cn-north-1').get_paginator(method).result_keys

    def paginate(self, **params):
        if self.client.error:
            self.client.calls.append({'method': self.method, 'params': dict(params)})
            raise self.client.error
        for page in self.client.pages:
            self.client.calls.append({'method': self.method, 'params': dict(params)})
            if self.client.error:
                raise self.client.error
            yield page

    @staticmethod
    def can_get_more_pages(page):
        return bool(page.get('NextToken'))


class FakeClient:
    """The ec2 client as far as the tests are concerned, backed by the real service model."""

    def __init__(self, pages=None, error=None, pageable=True):
        self.pages = pages or []
        self.error = error
        self.pageable = pageable
        self.calls: list[dict] = []
        model = EC2
        self.meta = type('Meta', (), {})()
        self.meta.service_model = model
        self.meta.method_to_api_mapping = {xform_name(name, '_'): name for name in model.operation_names}

    def get_paginator(self, method):
        if not self.pageable:
            raise OperationNotPageableError(operation_name=method)
        return FakePaginator(self, method)

    def __getattr__(self, method):
        def run(**params):
            self.calls.append({'method': method, 'params': params})
            if self.error:
                raise self.error
            return self.pages[0]

        return run


# ── which operations are allowed ──────────────────────────────────────────────


@pytest.mark.parametrize('spelling', ['DescribeInstances', 'describe_instances', 'describe-instances'])
def test_operation_accepts_api_boto3_and_cli_spellings(spelling):
    assert resolve_operation('ec2', spelling) == ('ec2', 'describe_instances')


def test_service_accepts_cli_and_boto3_names():
    assert readonly_api.service_name('s3api') == 's3'
    assert readonly_api.service_name('SageMaker-Runtime') == 'sagemaker_runtime'


def test_operations_outside_the_list_are_refused():
    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('ec2', 'TerminateInstances')
    assert error.value.kind == 'not_read_only'

    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('s3', 'PutObject')
    assert error.value.kind == 'not_read_only'


def test_unknown_service_is_refused():
    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('not-a-service', 'DescribeThing')
    assert error.value.kind == 'unknown_service'


def test_operations_that_return_secrets_or_credentials_are_refused():
    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('ec2', 'get_password_data')
    assert error.value.kind == 'denied'

    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('ec2', 'GetPasswordData')
    assert error.value.kind == 'denied'


def test_extra_refusals_come_from_the_environment(monkeypatch):
    monkeypatch.setenv('READONLY_API_DENIED', 'ec2.describe_vpcs, s3.list_objects_v2')

    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('ec2', 'describe_vpcs')
    assert error.value.kind == 'denied'
    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('s3', 'ListObjectsV2')
    assert error.value.kind == 'denied'


def test_unreadable_list_is_reported(monkeypatch):
    monkeypatch.setattr(readonly_api, '_data', None)
    with pytest.raises(ReadonlyApiError, match='unreadable'):
        readonly_api.load_read_only_operations(pathlib.Path('/nonexistent/read_only_operations.json'))


# ── parameters ────────────────────────────────────────────────────────────────


def test_parameters_accept_api_boto3_and_snake_names_at_every_level():
    shape = EC2.operation_model('DescribeInstances').input_shape

    given = {
        'filters': [{'name': 'instance-state-name', 'values': ['running']}],
        'max_results': 5,
    }

    assert readonly_api.normalize_parameters(shape, given) == {
        'Filters': [{'Name': 'instance-state-name', 'Values': ['running']}],
        'MaxResults': 5,
    }
    assert readonly_api.normalize_parameters(shape, {'Filters': [{'Name': 'a', 'Values': ['b']}]}) == {
        'Filters': [{'Name': 'a', 'Values': ['b']}]
    }


def test_unknown_parameter_names_the_valid_ones():
    shape = EC2.operation_model('DescribeInstances').input_shape

    with pytest.raises(ReadonlyApiError) as error:
        readonly_api.normalize_parameters(shape, {'Nope': 1})
    assert error.value.kind == 'invalid_parameters'
    assert 'Filters' in str(error.value)


def test_parameters_must_be_an_object():
    with pytest.raises(ReadonlyApiError):
        readonly_api.normalize_parameters(None, ['not', 'an', 'object'])


# ── calling ───────────────────────────────────────────────────────────────────


def test_call_returns_the_result_as_json(monkeypatch):
    page = {
        'Reservations': [{'Instances': [{'LaunchTime': datetime(2026, 12, 1, tzinfo=UTC), 'InstanceId': 'i-1'}]}],
        'NextToken': '',
        'ResponseMetadata': {'HTTPStatusCode': 200},
    }
    client = FakeClient([page])
    monkeypatch.setattr(readonly_api, '_client_for', lambda service, region, creds: client)

    result = call('ec2', 'DescribeInstances', {'max_results': 5}, credentials=CREDS)

    assert result['service'] == 'ec2' and result['operation'] == 'describe_instances'
    assert result['region'] == 'cn-north-1'
    assert result['truncated'] is False
    assert result['result']['Reservations'][0]['Instances'][0]['LaunchTime'] == '2026-12-01T00:00:00+00:00'
    assert 'ResponseMetadata' not in result['result']
    assert client.calls == [{'method': 'describe_instances', 'params': {'MaxResults': 5}}]


def test_call_merges_pages_and_stops_at_the_page_limit(monkeypatch):
    pages = [
        {'Reservations': [{'InstanceId': 'i-1'}], 'NextToken': 'p2'},
        {'Reservations': [{'InstanceId': 'i-2'}], 'NextToken': 'p3'},
        {'Reservations': [{'InstanceId': 'i-3'}], 'NextToken': 'p4'},
    ]
    client = FakeClient(pages)
    monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)
    monkeypatch.setattr(readonly_api, 'MAX_PAGES', 2)

    result = call('ec2', 'describe-instances', credentials=CREDS)

    assert [r['InstanceId'] for r in result['result']['Reservations']] == ['i-1', 'i-2']
    assert result['page_limit_reached'] is True


def test_call_reads_all_pages_when_there_are_few(monkeypatch):
    client = FakeClient([
        {'Reservations': [{'InstanceId': 'i-1'}], 'NextToken': 'p2'},
        {'Reservations': [{'InstanceId': 'i-2'}], 'NextToken': ''},
    ])
    monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)

    result = call('ec2', 'describe-instances', credentials=CREDS)

    assert [r['InstanceId'] for r in result['result']['Reservations']] == ['i-1', 'i-2']
    assert result['page_limit_reached'] is False


def test_call_handles_operations_without_pagination(monkeypatch):
    client = FakeClient([{'Vpcs': [{'VpcId': 'vpc-1'}]}], pageable=False)
    monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)

    result = call('ec2', 'describe_vpcs', credentials=CREDS)

    assert result['result'] == {'Vpcs': [{'VpcId': 'vpc-1'}]}


def test_call_reports_aws_errors_instead_of_raising(monkeypatch):
    error = ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'not allowed'}, 'ResponseMetadata': {'HTTPStatusCode': 403}}, 'DescribeInstances')
    monkeypatch.setattr(readonly_api, '_client_for', lambda *args: FakeClient(error=error))

    result = call('ec2', 'describe_instances', credentials=CREDS)

    assert result['error'] == {'code': 'AccessDenied', 'message': 'not allowed', 'http_status': 403}


def test_large_results_are_cut_to_a_preview(monkeypatch):
    client = FakeClient([{'Vpcs': [{'VpcId': 'vpc-' + 'x' * 200} for _ in range(10)]}])
    monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)
    monkeypatch.setattr(readonly_api, 'MAX_OUTPUT_BYTES', 500)

    result = call('ec2', 'describe_instances', credentials=CREDS)

    assert result['truncated'] is True and result['result_bytes'] > 500
    assert 'Narrow the request' in result['note']


def test_streaming_output_is_detected():
    assert readonly_api._streaming_output(S3.operation_model('GetObject')) == 'Body'
    assert readonly_api._streaming_output(EC2.operation_model('DescribeInstances')) is None


def test_reading_object_content_is_not_offered():
    # The generator leaves out data-plane operations that read data; none is listed.
    assert 'get_object' not in readonly_api.load_read_only_operations()['services']['s3']
    with pytest.raises(ReadonlyApiError) as error:
        resolve_operation('s3', 'GetObject')
    assert error.value.kind == 'not_read_only'


# ── describing operations ─────────────────────────────────────────────────────


def test_list_operations_names_the_read_only_ones():
    described = list_operations('ec2')

    assert described['service'] == 'ec2'
    assert 'describe_instances' in described['operations']
    assert 'create_volume' in described['operations']  # whatever the list holds is offered
    assert 'terminate_instances' not in described['operations']


def test_list_operations_describes_one_operation():
    described = list_operations('ec2', 'DescribeInstances')

    assert described['api_name'] == 'DescribeInstances'
    assert described['required_parameters'] == []
    assert described['parameters']['MaxResults'] == 'integer'
    assert described['paginated'] is True
    assert described['parameters']['Filters'] == 'list'


def test_list_operations_refuses_services_and_operations_outside_the_list():
    with pytest.raises(ReadonlyApiError):
        list_operations('dynamodb')
    with pytest.raises(ReadonlyApiError):
        list_operations('ec2', 'TerminateInstances')


# ── the generator ─────────────────────────────────────────────────────────────


def test_generator_builds_a_list_from_the_aws_reference(tmp_path):
    output = tmp_path / 'list.json'
    script = PROJECT_ROOT / 'scripts' / 'build_readonly_operations.py'
    completed = subprocess.run(
        [sys.executable, str(script), '--only', 'ec2,s3,s3-object-lambda', '--output', str(output), '--cache', str(tmp_path / 'cache')],
        capture_output=True, text=True, timeout=300,
    )

    assert completed.returncode == 0, completed.stderr[-800:]
    data = json.loads(output.read_text())
    assert 'describe_instances' in data['services']['ec2']
    assert 'terminate_instances' not in data['services']['ec2']
    assert 'list_objects_v2' in data['services']['s3']
    assert 'get_object' not in data['services']['s3']  # data plane
    assert 'put_object' not in data['services']['s3']
    assert 'create_tags' not in data['services']['ec2']  # tagging counts as a write


def test_pages_are_merged_through_the_real_paginator(monkeypatch):
    """The same path as a real call: boto3's own paginator over stubbed responses."""
    client = boto3.client('ec2', region_name='cn-north-1', aws_access_key_id='x', aws_secret_access_key='y')
    from botocore.stub import Stubber

    with Stubber(client) as stubber:
        stubber.add_response('describe_instances', {'Reservations': [{'Instances': [{'InstanceId': 'i-1'}]}], 'NextToken': 'p2'}, {'MaxResults': 5})
        stubber.add_response('describe_instances', {'Reservations': [{'Instances': [{'InstanceId': 'i-2'}]}], 'NextToken': ''}, {'MaxResults': 5, 'NextToken': 'p2'})
        monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)

        result = call('ec2', 'describe-instances', {'max_results': 5}, credentials=CREDS)

    assert [i['InstanceId'] for r in result['result']['Reservations'] for i in r['Instances']] == ['i-1', 'i-2']
    assert result['result']['NextToken'] == ''
    assert result['page_limit_reached'] is False


def test_result_key_forms():
    assert readonly_api._key_path('Items') == ('Items',)
    assert readonly_api._key_path(['A', 'B']) == ('A', 'B')
    assert readonly_api._key_path({'type': 'field', 'children': [], 'value': 'Reservations'}) == ('Reservations',)
    nested = {'type': 'field', 'value': 'Outer', 'children': [{'type': 'field', 'children': [], 'value': 'Inner'}]}
    assert readonly_api._key_path(nested) == ('Outer', 'Inner')
    real = boto3.client('ec2', region_name='cn-north-1').get_paginator('describe_instances').result_keys[0]
    assert readonly_api._key_path(real) == ('Reservations',)


def test_unknown_parameters_are_reported_with_the_valid_ones():
    with pytest.raises(ReadonlyApiError) as error:
        readonly_api.normalize_parameters(S3.operation_model('ListObjectsV2').input_shape, {'bucket_name': 'x'})
    assert 'bucket_name' in str(error.value) and 'Bucket' in str(error.value) and 'MaxKeys' in str(error.value)


def test_max_items_caps_a_paginated_operation(monkeypatch):
    client = boto3.client('ec2', region_name='cn-north-1', aws_access_key_id='x', aws_secret_access_key='y')
    from botocore.stub import Stubber

    with Stubber(client) as stubber:
        stubber.add_response('describe_instances', {'Reservations': [{'Instances': [{'InstanceId': 'i-1'}]}, {'Instances': [{'InstanceId': 'i-2'}]}], 'NextToken': 'p2'})
        monkeypatch.setattr(readonly_api, '_client_for', lambda *args: client)

        result = call('ec2', 'describe-instances', credentials=CREDS, max_items=1)

    assert [r['Instances'][0]['InstanceId'] for r in result['result']['Reservations']] == ['i-1']
