"""Top-level entry point: python3 run.py"""
import sys
from pathlib import Path

# The package lives in src/ (see the directory structure in the README).
sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))

from aws_insights_mcp.server import main  # noqa: E402

main()
