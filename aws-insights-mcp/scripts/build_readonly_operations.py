#!/usr/bin/env python3
"""Build ``src/aws_insights_mcp/data/read_only_operations.json``.

The file tells the ``aws_sso_exec_command`` tool which AWS API operations a
read-only role may run. It is generated from the AWS Service Authorization
Reference (https://docs.aws.amazon.com/service-authorization/latest/reference/),
which maps every API operation to the IAM actions it needs and classifies each
action. An operation is kept only when

- every IAM action AWS lists for it is a read action, that is neither a write, a
  permission-management nor a tagging action (the list holds the operation's own
  action and the optional ones, and a write operation always lists its own write
  action), and
- none of those actions reads data content: it is not a data-plane action, or it
  lists, or it is one of a few allowed exceptions (metrics and log data). So
  listing an S3 bucket is kept, while downloading an object is not.

A few reviewed operations are added back by ``OPERATIONS_ALLOWED``.

Usage:
    python scripts/build_readonly_operations.py                 # all services
    python scripts/build_readonly_operations.py --only ec2,s3   # a few services

The service documents are cached under ~/.cache/aws-read-only-operations, so a
second run only downloads what changed. HTTPS_PROXY is honoured.
"""

import argparse
import json
import pathlib
import sys
import time
import urllib.request
from datetime import UTC, datetime

INDEX_URL = 'https://servicereference.us-east-1.amazonaws.com/'
DEFAULT_OUTPUT = pathlib.Path(__file__).resolve().parents[1] / 'src/aws_insights_mcp/data/read_only_operations.json'
DEFAULT_CACHE = pathlib.Path('~/.cache/aws-read-only-operations').expanduser()
WRITING = ('IsWrite', 'IsPermissionManagement', 'IsTaggingOnly')
# Data-plane actions that read data and are nevertheless kept: the metric and log
# data this server's own tools read as well.
# Operations (IAM service prefix, API name) that the rule below leaves out because
# AWS lists an optional write or data action next to their own read action, and
# that were reviewed and are kept.
OPERATIONS_ALLOWED = frozenset({('logs', 'StartQuery'), ('dynamodb', 'DescribeTable')})

DATA_READS_ALLOWED = frozenset(
    {
        ('s3', 'GetObjectAcl'),  # listed next to ListBucket for listing an S3 bucket
        ('cloudwatch', 'GetMetricData'),
        ('cloudwatch', 'GetMetricStatistics'),
        ('logs', 'FilterLogEvents'),
        ('logs', 'GetLogEvents'),
        ('logs', 'GetQueryResults'),
    }
)


def fetch(url: str, attempts: int = 4) -> bytes:
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                return response.read()
        except OSError as e:
            if attempt == attempts:
                raise
            print(f'  retry {attempt}/{attempts - 1} after {type(e).__name__}: {url}', file=sys.stderr)
            time.sleep(2 * attempt)
    raise AssertionError('unreachable')


def load_document(service: str, url: str, modified: int, cache: pathlib.Path) -> dict:
    path = cache / f'{service}-{modified}.json'
    if path.exists():
        return json.loads(path.read_text())
    document = json.loads(fetch(url))
    path.write_text(json.dumps(document))
    return document


def is_read_only(operation: dict, actions: list[dict], classification: dict[tuple[str, str], dict[str, bool]]) -> bool:
    """Whether an operation that involves these IAM actions may be kept.

    The reference lists, for an operation, every action that can be involved in
    authorizing it: its own action and the optional ones (for a layer, a role, a
    tag). A write operation always lists its own write action. So an operation is
    kept only when every listed action is a read action (not a write, not a
    permission-management, not a tagging action) and none of them reads data
    content, unless it lists or is an allowed exception. An action that is not
    classified anywhere is not trusted. This errs on the side of leaving an
    operation out; ``OPERATIONS_ALLOWED`` adds reviewed ones back.
    """
    for action in actions:
        flags = classification.get((action['Service'], action['Name']))
        if flags is None or any(flags[flag] for flag in WRITING):
            return False
        if flags['IsDataPlane'] and not flags['IsList'] and (action['Service'], action['Name']) not in DATA_READS_ALLOWED:
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--only', help='comma-separated IAM service prefixes to include (for testing)')
    parser.add_argument('--output', type=pathlib.Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--cache', type=pathlib.Path, default=DEFAULT_CACHE)
    args = parser.parse_args()

    args.cache.mkdir(parents=True, exist_ok=True)
    index = json.loads(fetch(INDEX_URL))
    only = {s.strip() for s in args.only.split(',')} if args.only else None
    if only:
        missing = only - {entry['service'] for entry in index}
        if missing:
            parser.error(f'unknown service prefixes: {sorted(missing)}')

    documents: dict[str, dict] = {}
    entries = [e for e in index if only is None or e['service'] in only]
    print(f'downloading {len(entries)} service documents', file=sys.stderr)
    for number, entry in enumerate(entries, 1):
        documents[entry['service']] = load_document(entry['service'], entry['url'], entry['modified'], args.cache)
        if number % 50 == 0:
            print(f'  {number}/{len(entries)}', file=sys.stderr)

    # Pass 1: how every action is classified, across all services (an operation can
    # need actions of another service, such as s3-object-lambda).
    classification: dict[tuple[str, str], dict[str, bool]] = {}
    for prefix, document in documents.items():
        for action in document['Actions']:
            properties = action.get('Annotations', {}).get('Properties', {})
            classification[(prefix, action['Name'])] = {
                flag: bool(properties.get(flag)) for flag in (*WRITING, 'IsDataPlane', 'IsList')
            }

    # Pass 2: keep the operations whose every action is read-only.
    services: dict[str, set[str]] = {}
    operation_count = 0
    for document in documents.values():
        for operation in document.get('Operations', []):
            operation_count += 1
            actions = operation.get('AuthorizedActions') or []
            allowed = (
                (document['Name'], operation['Name']) in OPERATIONS_ALLOWED
                or bool(actions) and is_read_only(operation, actions, classification)
            )
            if not allowed:
                continue
            for sdk in operation.get('SDK', []):
                if sdk.get('Package') == 'Boto3':
                    services.setdefault(sdk['Name'], set()).add(sdk['Method'])

    data = {
        'source': INDEX_URL,
        'generated_at': datetime.now(tz=UTC).isoformat(timespec='seconds'),
        'rule': 'every listed IAM action is a read action and not a data-plane read (or lists, or is an allowed exception)',
        'services': {name: sorted(methods) for name, methods in sorted(services.items())},
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=0, sort_keys=False) + '\n')
    print(
        f'wrote {args.output}: {len(data["services"])} services, '
        f'{sum(len(m) for m in data["services"].values())} read-only operations '
        f'(of {operation_count} operations examined)',
        file=sys.stderr,
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
