"""Call any read-only AWS API operation of a service with the request's credentials.

Which operations may run is decided by ``data/read_only_operations.json``, built
from the AWS Service Authorization Reference by
``scripts/build_readonly_operations.py``. An operation is in that file only when
every IAM action it needs is neither a write, nor a permission-management, nor a
tagging, nor a data-plane action. An operation that is not in the file is refused,
so this module fails closed.

The service's own ``ReadOnly`` role is the second line of defence: an operation
wrongly listed here still could not modify anything without the IAM permissions.
"""

import base64
import json
import logging
import os
import re
import threading
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Optional

import boto3
from botocore import xform_name
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    OperationNotPageableError,
    UnknownServiceError,
)
from botocore.model import ListShape, MapShape, StructureShape

from .credentials_context import AWSCredentials

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parent / 'data' / 'read_only_operations.json'
DEFAULT_REGION = 'cn-north-1'
# A result larger than this is replaced by a preview of itself.
MAX_OUTPUT_BYTES = 50_000
# How many pages of a paginated operation are fetched at most.
MAX_PAGES = 20
REQUEST_TIMEOUT_SECONDS = 60

# CLI names that differ from the boto3 service names.
SERVICE_ALIASES = {'s3api': 's3'}

# Operations that AWS classifies as read-only but that this server still refuses:
# they return credentials, keys or passwords, generate reports, or change state
# (for example by consuming a message).
DENIED_OPERATIONS = frozenset(
    {
        ('ec2', 'get_password_data'),
        ('ec2', 'get_console_screenshot'),
        ('iam', 'generate_credential_report'),
        ('iam', 'generate_service_last_accessed_details'),
        ('lightsail', 'get_instance_access_details'),
        ('lightsail', 'get_relational_database_master_user_password'),
        ('redshift', 'get_cluster_credentials'),
        ('ssm', 'get_parameter'),
        ('ssm', 'get_parameters'),
        ('ssm', 'get_parameter_history'),
        ('sqs', 'receive_message'),
        ('s3', 'get_object'),
        ('s3', 'head_object'),
        ('s3', 'select_object_content'),
        ('mediastore-data', 'get_object'),
        ('secretsmanager', 'get_secret_value'),
        ('bedrock-runtime', 'invoke_model'),
        ('bedrock-runtime', 'invoke_model_with_response_stream'),
        ('sts', 'get_session_token'),
    }
)

_data: Optional[dict[str, Any]] = None
_data_lock = threading.Lock()


class ReadonlyApiError(Exception):
    """The request cannot be carried out; the message says why and is shown to the user."""

    def __init__(self, message: str, kind: str = 'refused') -> None:
        super().__init__(message)
        self.kind = kind


def load_read_only_operations(path: Path = DATA_FILE) -> dict[str, Any]:
    """The generated list of read-only operations, read once per process."""
    global _data
    with _data_lock:
        if _data is None:
            try:
                _data = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as e:
                raise ReadonlyApiError(
                    f'The list of read-only operations is unreadable ({type(e).__name__}). '
                    'Rebuild it with scripts/build_readonly_operations.py.'
                ) from e
            if not isinstance(_data.get('services'), dict):
                raise ReadonlyApiError(
                    'The list of read-only operations has an unexpected format. '
                    'Rebuild it with scripts/build_readonly_operations.py.'
                )
        return _data


def service_name(service: str) -> str:
    """The boto3 name of a service given by its CLI or boto3 name."""
    name = xform_name((service or '').strip().replace('-', '_').lower(), '_')
    return SERVICE_ALIASES.get(name, name)


def _normalized(name: str) -> str:
    """A name without separators or case, to compare API, boto3 and CLI spellings."""
    return name.replace('-', '').replace('_', '').lower()


def _listed_methods(service: str) -> dict[str, str]:
    """The read-only operations of ``service`` keyed by their normalized name."""
    data = load_read_only_operations()
    index = data.setdefault('_index', {})
    if service not in index:
        index[service] = {_normalized(method): method for method in data['services'][service]}
    return index[service]


def _denied_operations() -> set[tuple[str, str]]:
    """The built-in refusals plus the ones from ``READONLY_API_DENIED`` ("service.operation, ...")."""
    extra: set[tuple[str, str]] = set()
    for item in os.environ.get('READONLY_API_DENIED', '').split(','):
        if '.' in item:
            name, operation = item.strip().split('.', 1)
            extra.add((service_name(name), xform_name(operation.strip().replace('-', '_').lower(), '_')))
    return set(DENIED_OPERATIONS) | extra


def _api_name_of_method(method: str) -> str:
    return ''.join(part[:1].upper() + part[1:] for part in method.split('_'))


def resolve_operation(service: str, operation: str) -> tuple[str, str]:
    """Return the boto3 names of ``service`` and ``operation``.

    The operation may be given as its API name (``DescribeInstances``), its boto3
    name (``describe_instances``) or its CLI form (``describe-instances``).
    """
    service = service_name(service)
    data = load_read_only_operations()
    if service not in data['services']:
        raise ReadonlyApiError(
            f'Service "{service}" is not in the bundled list of read-only operations, which covers '
            f'{len(data["services"])} services.',
            kind='unknown_service',
        )
    method = _listed_methods(service).get(_normalized((operation or '').strip()))
    if method is None:
        raise ReadonlyApiError(
            f'Operation "{operation}" of service "{service}" is not in the read-only list, so it is '
            'not allowed: it is either a write operation or one the list does not cover. Call '
            'aws_readonly_api_operations to see what this service offers.',
            kind='not_read_only',
        )
    if (service, method) in _denied_operations():
        raise ReadonlyApiError(
            f'Operation "{operation}" of service "{service}" can return credentials, keys or secrets, '
            'or change state, so this server refuses it although AWS lists it as read-only.',
            kind='denied',
        )
    return service, method


def list_operations(service: str, operation: Optional[str] = None) -> dict[str, Any]:
    """Describe the read-only operations of a service, or one operation's parameters."""
    service = service_name(service)
    data = load_read_only_operations()
    methods = data['services'].get(service)
    if methods is None:
        raise ReadonlyApiError(
            f'Service "{service}" is not in the bundled list of read-only operations, which covers '
            f'{len(data["services"])} services.',
            kind='unknown_service',
        )
    if not operation:
        return {'service': service, 'read_only_operation_count': len(methods), 'operations': list(methods)}

    service, method = resolve_operation(service, operation)
    try:
        # No credentials are needed to read the service's model.
        client = boto3.client(service, region_name=DEFAULT_REGION)
        model = client.meta.service_model
        api_name = client.meta.method_to_api_mapping.get(method)
        operation_model = model.operation_model(api_name)
    except (UnknownServiceError, BotoCoreError, KeyError) as e:
        raise ReadonlyApiError(
            f'boto3 does not know the operation "{method}" of "{service}".', kind='unknown_operation'
        ) from e
    input_shape = operation_model.input_shape
    return {
        'service': service,
        'operation': method,
        'api_name': api_name,
        'required_parameters': list(input_shape.required_members) if input_shape else [],
        'parameters': {name: shape.type_name for name, shape in input_shape.members.items()} if input_shape else {},
        'paginated': client.can_paginate(method),
    }


def _api_name(api_names: list[str], given: str) -> Optional[str]:
    """The API (PascalCase) name of a parameter given in API, boto3 or snake form."""
    for api in api_names:
        if given in (api, xform_name(api), xform_name(api, '_')):
            return api
    return None


def normalize_parameters(shape: Optional[StructureShape], params: Any) -> dict[str, Any]:
    """Convert parameter names to the API names that boto3 accepts."""
    if not isinstance(params, dict):
        raise ReadonlyApiError('parameters must be a JSON object.', kind='invalid_parameters')
    if shape is None:
        if params:
            raise ReadonlyApiError('This operation takes no parameters.', kind='invalid_parameters')
        return {}
    result: dict[str, Any] = {}
    for key, value in params.items():
        api = _api_name(list(shape.members), str(key))
        if api is None:
            required = ', '.join(shape.required_members) or 'none'
            raise ReadonlyApiError(
                f'Unknown parameter "{key}". This operation takes: {", ".join(shape.members)}. '
                f'Required: {required}.',
                kind='invalid_parameters',
            )
        result[api] = _normalize_value(shape.members[api], value)
    return result


def _normalize_value(shape: Any, value: Any) -> Any:
    """Rename the keys of nested structures, lists and maps the same way."""
    if isinstance(shape, StructureShape) and isinstance(value, dict):
        return normalize_parameters(shape, value)
    if isinstance(shape, ListShape) and isinstance(value, list):
        return [_normalize_value(shape.member, item) for item in value]
    if isinstance(shape, MapShape) and isinstance(value, dict):
        return {str(key): _normalize_value(shape.value, item) for key, item in value.items()}
    return value


def _client_for(service: str, region: str, credentials: AWSCredentials) -> Any:
    session = boto3.Session(
        aws_access_key_id=credentials.access_key_id,
        aws_secret_access_key=credentials.secret_access_key,
        aws_session_token=credentials.session_token,
        region_name=region,
    )
    return session.client(
        service,
        region_name=region,
        config=Config(
            connect_timeout=10,
            read_timeout=REQUEST_TIMEOUT_SECONDS,
            retries={'max_attempts': 3, 'mode': 'standard'},
        ),
    )


def _streaming_output(operation_model: Any) -> Optional[str]:
    """The name of the output member that is a stream, if there is one."""
    streaming = operation_model.get_streaming_output()
    return streaming.name if streaming is not None else None


def _get_path(document: dict[str, Any], keys: tuple[str, ...]) -> Any:
    current: Any = document
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _set_path(document: dict[str, Any], keys: tuple[str, ...], value: Any) -> None:
    current = document
    for key in keys[:-1]:
        current = current.setdefault(key, {})
    current[keys[-1]] = value


def _field(node: Any, name: str) -> Any:
    """A member of a result-key node, which may be a dict or a JMESPath object."""
    if isinstance(node, dict):
        return node.get(name)
    return getattr(node, name, None)


def _key_path(result_key: Any) -> Optional[tuple[str, ...]]:
    """The path a result key points to, for the forms botocore uses.

    A result key is either a name, a list of names, or a parsed JMESPath
    expression whose repr looks like ``{"type": "field", "value": "Reservations"}``
    with nested fields under ``children``.
    """
    if isinstance(result_key, str):
        return (result_key,)
    if isinstance(result_key, (list, tuple)):
        return tuple(str(part) for part in result_key)
    expression = getattr(result_key, 'expression', None)
    if isinstance(expression, str):
        # A compiled JMESPath expression; only a plain dotted path of names is taken.
        return tuple(expression.split('.')) if expression and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*', expression) else None
    fields: list[str] = []
    node: Any = result_key
    while node is not None and _field(node, 'type') == 'field':
        fields.append(str(_field(node, 'value')))
        children = _field(node, 'children') or []
        node = children[0] if children else None
    if node is None and fields:
        return tuple(fields)
    return None  # an expression this function does not understand


def _merge_pages(pages: list[dict[str, Any]], result_keys: list[Any]) -> dict[str, Any]:
    """One response out of the pages of a paginated operation."""
    merged = dict(pages[0])
    merged_keys: set[str] = set()
    for result_key in result_keys:
        keys = _key_path(result_key)
        if keys is None:
            raise ReadonlyApiError(
                'The pages of this operation could not be combined, so no result is returned rather than a partial one.',
                kind='pagination_unsupported',
            )
        items: list[Any] = []
        for page in pages:
            found = _get_path(page, keys)
            if isinstance(found, list):
                items.extend(found)
        _set_path(merged, keys, items)
        merged_keys.add(keys[0])
    # Later pages carry the newer tokens and counts.
    for page in pages[1:]:
        for key, value in page.items():
            if key not in merged_keys:
                merged[key] = value
    return merged


def _to_jsonable(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode('ascii')
    if isinstance(value, (set, frozenset, list, tuple)):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _to_jsonable(item) for key, item in value.items()}
    return value


def _dump(body: dict[str, Any]) -> dict[str, Any]:
    """The response body as JSON, replaced by a preview when it is too large."""
    result = _to_jsonable(body)
    text = json.dumps(result, ensure_ascii=False)
    size = len(text.encode('utf-8'))
    if size > MAX_OUTPUT_BYTES:
        return {
            'truncated': True,
            'result_bytes': size,
            'preview': text[:MAX_OUTPUT_BYTES],
            'note': (
                f'The result is larger than {MAX_OUTPUT_BYTES} bytes and was cut. Narrow the request, '
                'for example with a filter or a smaller page size.'
            ),
        }
    return {'truncated': False, 'result': result}


def call(
    service: str,
    operation: str,
    parameters: Optional[dict[str, Any]] = None,
    region: Optional[str] = None,
    credentials: Optional[AWSCredentials] = None,
    max_items: Optional[int] = None,
) -> dict[str, Any]:
    """Run one read-only API operation and return a JSON-compatible response.

    ``max_items`` caps how many items a paginated operation returns.
    """
    service, method = resolve_operation(service, operation)
    region = (region or DEFAULT_REGION).strip()
    if credentials is None:
        raise ReadonlyApiError('No AWS credentials are available for this request.', kind='no_credentials')

    try:
        client = _client_for(service, region, credentials)
    except (UnknownServiceError, BotoCoreError) as e:
        raise ReadonlyApiError(
            f'Service "{service}" cannot be used in region {region}: {type(e).__name__}. '
            'The service may not be offered in this region.',
            kind='unavailable',
        ) from e
    model = client.meta.service_model
    api_name = client.meta.method_to_api_mapping.get(method)
    if api_name is None:
        raise ReadonlyApiError(
            f'boto3 does not know the operation "{method}" of "{service}".', kind='unknown_operation'
        )
    operation_model = model.operation_model(api_name)
    streaming = _streaming_output(operation_model)
    if streaming:
        raise ReadonlyApiError(
            f'Operation "{operation}" returns a stream ({streaming}), which this tool does not support.',
            kind='streaming',
        )
    params = normalize_parameters(operation_model.input_shape, parameters or {})

    pages: list[dict[str, Any]] = []
    page_limit_reached = False
    try:
        try:
            paginator = client.get_paginator(method)
        except OperationNotPageableError:
            response = getattr(client, method)(**params)
            pages.append(response)
        else:
            pagination = {'PaginationConfig': {'MaxItems': int(max_items)}} if max_items else {}
            for page in paginator.paginate(**pagination, **params):
                pages.append(page)
                if len(pages) >= MAX_PAGES and paginator.can_get_more_pages(page):
                    page_limit_reached = True
                    break
            response = _merge_pages(pages, paginator.result_keys) if pages else {}
    except ClientError as e:
        error = e.response.get('Error', {})
        return {
            'service': service,
            'operation': method,
            'region': region,
            'error': {
                'code': error.get('Code'),
                'message': error.get('Message'),
                'http_status': e.response.get('ResponseMetadata', {}).get('HTTPStatusCode'),
            },
        }
    except BotoCoreError as e:
        # A parameter validation error says exactly which parameter is missing or unknown.
        detail = ' '.join(str(e).split())
        raise ReadonlyApiError(
            f'The call to {service}.{method} was not accepted: {detail}. Use '
            'aws_readonly_api_operations to see the parameters this operation takes.',
            kind='invalid_parameters',
        ) from e

    body = dict(response)
    body.pop('ResponseMetadata', None)
    return {
        'service': service,
        'operation': method,
        'region': region,
        **_dump(body),
        'page_limit_reached': page_limit_reached,
    }
