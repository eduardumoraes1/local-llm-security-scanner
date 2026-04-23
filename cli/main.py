"""Command-line interface for the local LLM security scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from scanner.constants import DEFAULT_MODEL, DEFAULT_OUTPUT_PATH, DEFAULT_TARGET
from scanner.service import run_scan


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Scan source code for security issues using a local Ollama model.",
        epilog=(
            "Examples:\n"
            "  python -m cli\n"
            "  python -m cli /path/to/repository\n"
            "  python -m cli --model qwen2.5:7b --output report.md ."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=DEFAULT_TARGET,
        help=f"Local directory or Git URL to scan (default: {DEFAULT_TARGET})",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        metavar="MODEL",
        help=f"Ollama model name to use (default: {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT_PATH,
        metavar="FILE",
        help=f"Output Markdown report path (default: {DEFAULT_OUTPUT_PATH})",
    )
    return parser


def main() -> int:
    """Run the CLI and return an exit code."""
    args = build_parser().parse_args()

    try:
        result = run_scan(
            target=args.target,
            model=args.model,
            output_path=Path(args.output),
        )
    except RuntimeError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(f"Target: {result.target}")
    print(f"Files scanned: {result.files_scanned}")
    print(f"Total findings: {result.total_findings}")
    print(f"Report written to: {result.output_path}")
    return 0
