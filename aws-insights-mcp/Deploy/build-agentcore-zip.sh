#!/usr/bin/env bash
# Build a ZIP for AWS Bedrock AgentCore Runtime - direct code deployment (CodeZip).
#
# Output: /tmp/aws-insights-mcp-agentcore/aws-insights-mcp.zip
#
# What the ZIP contains: Deploy/agentcore_entry.py, the aws_insights_mcp package and every
# dependency side by side at the ZIP root, so Python finds them without a sys.path
# change. The entry file starts the MCP server on 0.0.0.0:8000 and answers GET /ping.
#
# The dependencies are installed as linux/arm64 wheels because AgentCore runs the
# code on ARM64 with a Python 3.12 runtime. The build fails when a package has no
# wheel, rather than silently shipping a macOS binary.
#
# Prereqs: uv, zip.
#
# Usage:
#   bash Deploy/build-agentcore-zip.sh [BUILD_DIR]    default: /tmp/aws-insights-mcp-agentcore

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${1:-/tmp/aws-insights-mcp-agentcore}"
STAGE_DIR="$BUILD_DIR/site"
ZIP_PATH="$BUILD_DIR/aws-insights-mcp.zip"
ENTRY_NAME="agentcore_entry.py"
PYTHON_VERSION="3.12"
PYTHON_PLATFORM="aarch64-manylinux_2_28"

for tool in uv zip; do
  command -v "$tool" >/dev/null || { echo "!! $tool is required" >&2; exit 1; }
done

echo "==> Preparing build directory: $BUILD_DIR"
rm -rf "$STAGE_DIR" "$ZIP_PATH"
mkdir -p "$STAGE_DIR"

echo "==> Installing the dependencies as linux/arm64 wheels"
uv pip install --target "$STAGE_DIR" \
  --python-version "$PYTHON_VERSION" --python-platform "$PYTHON_PLATFORM" \
  --only-binary :all: --requirements "$PROJECT_ROOT/requirements.txt"

echo "==> Copying the server code"
cp -R "$PROJECT_ROOT/src/aws_insights_mcp" "$STAGE_DIR/aws_insights_mcp"
find "$STAGE_DIR/aws_insights_mcp" -type d \( -name '__pycache__' -o -name 'tests' \) -prune -exec rm -rf {} +
# The billing sub-server writes a log file next to its package at import time.
cp "$PROJECT_ROOT/Deploy/$ENTRY_NAME" "$STAGE_DIR/$ENTRY_NAME"

find "$STAGE_DIR" -type d -name '__pycache__' -prune -exec rm -rf {} +
find "$STAGE_DIR" -name '*.pyc' -delete

echo "==> Checking that every native library is a 64-bit ARM64 ELF file"
python3 - "$STAGE_DIR" <<'PY'
import pathlib
import sys

bad = []
libraries = sorted(pathlib.Path(sys.argv[1]).rglob("*.so"))
for path in libraries:
    header = path.read_bytes()[:20]
    is_arm64_elf = header[:4] == b"\x7fELF" and header[4] == 2 and header[18:20] == b"\xb7\x00"
    if not is_arm64_elf:
        bad.append(str(path))
if bad:
    print("!! not a 64-bit ARM64 ELF file, AgentCore would reject it:", *bad, sep="\n   ", file=sys.stderr)
    sys.exit(1)
print(f"    {len(libraries)} native libraries checked")
PY

echo "==> Setting POSIX permissions (644 files / 755 dirs)"
find "$STAGE_DIR" -type d -exec chmod 755 {} +
find "$STAGE_DIR" -type f -exec chmod 644 {} +

echo "==> Zipping"
(cd "$STAGE_DIR" && zip -qr -X "$ZIP_PATH" . -x '*.DS_Store')

unzipped_mb="$(du -sm "$STAGE_DIR" | awk '{print $1}')"
echo ""
echo "==> Done."
echo "    Package: $ZIP_PATH ($(du -h "$ZIP_PATH" | awk '{print $1}') zipped, about ${unzipped_mb} MB unzipped)"
echo "    Limits:  250 MB zipped, 750 MB unzipped"
echo "    Next:    bash Deploy/deploy-insights.sh --env dev --dry-run"
