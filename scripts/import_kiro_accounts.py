#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Import pasted Kiro account credentials into a JSON account directory.
"""

import argparse
import sys
from pathlib import Path
from typing import Sequence

from loguru import logger

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kiro.account_importer import (
    AccountImportError,
    ImportStatus,
    add_json_directory_to_credentials_config,
    import_accounts,
    parse_accounts_from_text,
)


DEFAULT_OUTPUT_DIR = "~/.kiro-gateway/accounts/json"
DEFAULT_CREDENTIALS_FILE = "credentials.json"


def main(argv: Sequence[str] | None = None) -> int:
    """
    Run the Kiro account import CLI.

    Args:
        argv: Optional command-line arguments.

    Returns:
        Process exit code.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)

    logger.remove()
    logger.add(sys.stderr, level="DEBUG" if args.verbose else "INFO")

    input_path = Path(args.input_file).expanduser()
    output_dir = Path(args.output_dir).expanduser()
    credentials_file = Path(args.credentials_file).expanduser()
    dry_run = not args.apply

    try:
        text = input_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"Unable to read input file: {exc}", file=sys.stderr)
        return 1

    try:
        accounts = parse_accounts_from_text(text)
        results = import_accounts(
            accounts,
            output_dir,
            prefix=args.prefix,
            dry_run=dry_run,
            overwrite=args.overwrite,
            preserve_metadata=not args.strip_metadata,
            include_card_key=args.include_card_key,
        )

        credentials_changed = False
        if args.update_credentials:
            credentials_changed = add_json_directory_to_credentials_config(
                credentials_file,
                output_dir,
                dry_run=dry_run,
            )
    except AccountImportError as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1

    _print_summary(results, output_dir, dry_run=dry_run, credentials_changed=credentials_changed)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """
    Build the command-line parser.

    Returns:
        Configured argument parser.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Parse pasted Kiro account blocks and create one JSON credential "
            "file per account. The default mode is a dry run."
        )
    )
    parser.add_argument("input_file", help="Text file containing pasted account blocks")
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for generated account JSON files (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--prefix",
        default="kiro-account",
        help="Filename prefix for generated JSON files",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually create files. Without this flag, only a dry-run preview is shown.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite an existing generated file when the target path already exists.",
    )
    parser.add_argument(
        "--strip-metadata",
        action="store_true",
        help="Keep only authentication and common metadata fields in generated JSON files.",
    )
    parser.add_argument(
        "--include-card-key",
        action="store_true",
        help='Store detected "卡密:" lines as "_cardKey" in generated files.',
    )
    parser.add_argument(
        "--update-credentials",
        action="store_true",
        help="Add the output directory to credentials.json as a json account source.",
    )
    parser.add_argument(
        "--credentials-file",
        default=DEFAULT_CREDENTIALS_FILE,
        help=f"credentials.json path used with --update-credentials (default: {DEFAULT_CREDENTIALS_FILE})",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show debug logs.",
    )
    return parser


def _print_summary(results, output_dir: Path, *, dry_run: bool, credentials_changed: bool) -> None:
    """
    Print an import summary without exposing credential secrets.

    Args:
        results: Import results.
        output_dir: Account JSON directory.
        dry_run: Whether this run only previewed changes.
        credentials_changed: Whether credentials.json was or would be updated.
    """
    mode = "DRY RUN" if dry_run else "APPLIED"
    counts = {status: 0 for status in ImportStatus}
    for result in results:
        counts[result.status] += 1

    print(f"{mode}: parsed {len(results)} account(s)")
    print(f"Output directory: {output_dir.expanduser()}")
    for result in results:
        print(f"- {result.account.label}: {result.status.value} -> {result.path.name}")

    if credentials_changed:
        verb = "would be updated" if dry_run else "updated"
        print(f"credentials.json {verb} with the output directory entry")

    if dry_run:
        print("No files were written. Re-run with --apply to create the account JSON files.")
    else:
        print(
            "Written: "
            f"{counts[ImportStatus.WRITTEN]}, "
            f"duplicates skipped: {counts[ImportStatus.SKIPPED_DUPLICATE]}, "
            f"existing files skipped: {counts[ImportStatus.SKIPPED_EXISTS]}"
        )


if __name__ == "__main__":
    raise SystemExit(main())
