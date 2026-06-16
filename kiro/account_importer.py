# -*- coding: utf-8 -*-

"""
Utilities for importing pasted Kiro account credentials.

The importer accepts text blocks such as:

    第1张
    {"clientId":"...","clientSecret":"...","refreshToken":"...","region":"us-east-1"}

It parses each JSON object, validates the fields required by KiroAuthManager,
and writes one credential JSON file per account.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from json import JSONDecodeError
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from loguru import logger


LABEL_PATTERN = re.compile(
    r"^\s*(?P<label>第\s*(?:\d+|[一二三四五六七八九十百千万两]+)\s*张)\s*(?P<rest>.*)$",
    re.MULTILINE,
)
CARD_KEY_PATTERN = re.compile(
    r"^\s*(?:卡密|card[_\s-]*key|license[_\s-]*key)\s*[:：]\s*(?P<value>\S+)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
ACCOUNT_NUMBER_PATTERN = re.compile(r"\d+")
SAFE_FILENAME_PATTERN = re.compile(r"[^a-zA-Z0-9_.-]+")

AUTH_FIELDS = {"refreshToken", "clientId", "clientSecret", "accessToken", "expiresAt", "region", "profileArn"}
METADATA_FIELDS = {"email", "provider", "subscription", "creditLimit", "creditUsed", "time"}


class ImportStatus(Enum):
    """
    Result status for a credential file import.
    """

    DRY_RUN = "dry_run"
    WRITTEN = "written"
    SKIPPED_DUPLICATE = "skipped_duplicate"
    SKIPPED_EXISTS = "skipped_exists"


@dataclass(frozen=True)
class ParsedAccount:
    """
    Parsed account credential from a pasted text block.

    Attributes:
        label: Human label from the pasted text, such as "第1张".
        credential: Parsed credential JSON object.
        index: One-based order in the input.
        card_key: Optional card key line associated with the block.
    """

    label: str
    credential: Dict[str, Any]
    index: int
    card_key: Optional[str] = None


@dataclass(frozen=True)
class ImportResult:
    """
    Result of writing or previewing one parsed account.

    Attributes:
        account: Parsed account.
        path: Target path for the credential file.
        status: Import outcome.
        fingerprint: Short non-secret credential fingerprint.
    """

    account: ParsedAccount
    path: Path
    status: ImportStatus
    fingerprint: str


class AccountImportError(ValueError):
    """
    Raised when pasted credential text cannot be imported safely.
    """


def parse_accounts_from_text(text: str) -> List[ParsedAccount]:
    """
    Parse pasted Kiro account credentials from text.

    Args:
        text: Raw pasted text containing labeled JSON credential blocks.

    Returns:
        Parsed account records in input order.

    Raises:
        AccountImportError: If no credential JSON blocks are found or a block is invalid.
    """
    blocks = _split_labeled_blocks(text)
    accounts: List[ParsedAccount] = []

    for fallback_index, (label, block_text) in enumerate(blocks, start=1):
        credential_objects = _extract_json_objects(block_text)
        if not credential_objects:
            logger.debug(f"No JSON credential object found in block: {label}")
            continue

        card_key = _extract_card_key(block_text)
        for credential in credential_objects:
            _validate_credential(credential, label)
            account_index = len(accounts) + 1
            accounts.append(
                ParsedAccount(
                    label=label or f"account-{fallback_index}",
                    credential=credential,
                    index=account_index,
                    card_key=card_key,
                )
            )

    if not accounts:
        raise AccountImportError("No valid Kiro credential JSON objects were found in the pasted text.")

    logger.info(f"Parsed {len(accounts)} Kiro account credential(s) from pasted text")
    return accounts


def import_accounts(
    accounts: Iterable[ParsedAccount],
    output_dir: Path,
    *,
    prefix: str = "kiro-account",
    dry_run: bool = True,
    overwrite: bool = False,
    preserve_metadata: bool = True,
    include_card_key: bool = False,
) -> List[ImportResult]:
    """
    Write parsed Kiro accounts into a JSON credentials folder.

    Args:
        accounts: Parsed account records.
        output_dir: Directory where account JSON files will be created.
        prefix: Prefix used for generated filenames.
        dry_run: When True, preview paths without creating files.
        overwrite: When True, replace existing target files.
        preserve_metadata: When True, keep non-auth metadata from the input JSON.
        include_card_key: When True, store detected card keys under "_cardKey".

    Returns:
        Import results for every parsed account.
    """
    expanded_output_dir = output_dir.expanduser()
    account_list = list(accounts)
    existing_fingerprints = _load_existing_fingerprints(expanded_output_dir)
    results: List[ImportResult] = []

    if not dry_run:
        expanded_output_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Writing Kiro account credentials to {expanded_output_dir}")

    seen_fingerprints: set[str] = set()
    for account in account_list:
        fingerprint = build_credential_fingerprint(account.credential)
        target_path = expanded_output_dir / _build_filename(account, prefix, fingerprint)

        if fingerprint in existing_fingerprints or fingerprint in seen_fingerprints:
            results.append(
                ImportResult(
                    account=account,
                    path=target_path,
                    status=ImportStatus.SKIPPED_DUPLICATE,
                    fingerprint=fingerprint,
                )
            )
            logger.info(f"Skipping duplicate Kiro account credential: {account.label}")
            continue

        if target_path.exists() and not overwrite:
            results.append(
                ImportResult(
                    account=account,
                    path=target_path,
                    status=ImportStatus.SKIPPED_EXISTS,
                    fingerprint=fingerprint,
                )
            )
            logger.warning(f"Skipping existing credential file: {target_path}")
            continue

        results.append(
            ImportResult(
                account=account,
                path=target_path,
                status=ImportStatus.DRY_RUN if dry_run else ImportStatus.WRITTEN,
                fingerprint=fingerprint,
            )
        )

        if not dry_run:
            credential = _prepare_output_credential(
                account,
                preserve_metadata=preserve_metadata,
                include_card_key=include_card_key,
            )
            _write_json_file(target_path, credential)

        seen_fingerprints.add(fingerprint)

    logger.info(f"Prepared import results for {len(results)} Kiro account credential(s)")
    return results


def add_json_directory_to_credentials_config(credentials_file: Path, output_dir: Path, *, dry_run: bool = True) -> bool:
    """
    Add a JSON directory entry to credentials.json if it is missing.

    Args:
        credentials_file: Path to the account-system credentials.json file.
        output_dir: Directory containing account JSON files.
        dry_run: When True, do not modify credentials.json.

    Returns:
        True if a new entry would be or was added, False if it already exists.

    Raises:
        AccountImportError: If credentials.json exists but is not a JSON list.
    """
    expanded_credentials_file = credentials_file.expanduser()
    expanded_output_dir = output_dir.expanduser()
    existing_entries = _load_credentials_config(expanded_credentials_file)
    normalized_output = _normalize_path_for_compare(expanded_output_dir)

    for entry in existing_entries:
        if entry.get("type") != "json":
            continue
        entry_path = entry.get("path")
        if not isinstance(entry_path, str):
            continue
        if _normalize_path_for_compare(Path(entry_path).expanduser()) == normalized_output:
            logger.info(f"credentials.json already contains JSON account directory: {expanded_output_dir}")
            return False

    if dry_run:
        logger.info(f"Dry-run: credentials.json would receive JSON account directory: {expanded_output_dir}")
        return True

    expanded_credentials_file.parent.mkdir(parents=True, exist_ok=True)
    existing_entries.append({"type": "json", "path": str(expanded_output_dir)})
    _write_json_file(expanded_credentials_file, existing_entries)
    logger.info(f"Added JSON account directory to credentials.json: {expanded_output_dir}")
    return True


def build_credential_fingerprint(credential: Dict[str, Any]) -> str:
    """
    Build a short non-secret fingerprint for a credential object.

    Args:
        credential: Credential JSON object.

    Returns:
        First 12 hex characters of a SHA-256 digest.
    """
    source = credential.get("refreshToken") or credential.get("clientId")
    if not isinstance(source, str) or not source:
        raise AccountImportError("Credential is missing refreshToken and clientId.")
    return hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]


def _split_labeled_blocks(text: str) -> List[Tuple[str, str]]:
    """
    Split input text into label blocks.

    Args:
        text: Raw pasted text.

    Returns:
        List of label and block text pairs.
    """
    matches = list(LABEL_PATTERN.finditer(text))
    if not matches:
        return [("", text)]

    blocks: List[Tuple[str, str]] = []
    for index, match in enumerate(matches):
        start = match.start("rest")
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        block_text = text[start:end]
        blocks.append((match.group("label").strip(), block_text))
    return blocks


def _extract_json_objects(text: str) -> List[Dict[str, Any]]:
    """
    Extract JSON objects from block text.

    Args:
        text: Block text that may contain one or more JSON objects.

    Returns:
        JSON objects in discovery order.

    Raises:
        AccountImportError: If a JSON value is found but is not an object.
    """
    decoder = json.JSONDecoder()
    objects: List[Dict[str, Any]] = []
    position = 0

    while position < len(text):
        brace_position = text.find("{", position)
        if brace_position == -1:
            break

        try:
            value, end_position = decoder.raw_decode(text[brace_position:])
        except JSONDecodeError as exc:
            raise AccountImportError(f"Invalid JSON credential near character {brace_position}: {exc.msg}") from exc

        if not isinstance(value, dict):
            raise AccountImportError(f"Expected a JSON object near character {brace_position}.")

        objects.append(value)
        position = brace_position + end_position

    return objects


def _extract_card_key(text: str) -> Optional[str]:
    """
    Extract an optional card key from a labeled block.

    Args:
        text: Labeled block text.

    Returns:
        Card key value if present.
    """
    match = CARD_KEY_PATTERN.search(text)
    if not match:
        return None
    return match.group("value")


def _validate_credential(credential: Dict[str, Any], label: str) -> None:
    """
    Validate required Kiro credential fields.

    Args:
        credential: Credential JSON object.
        label: Human label used in error messages.

    Raises:
        AccountImportError: If required fields are missing or malformed.
    """
    refresh_token = credential.get("refreshToken")
    if not isinstance(refresh_token, str) or not refresh_token.strip():
        raise AccountImportError(f"{label or 'Account'} is missing required refreshToken.")

    client_id = credential.get("clientId")
    client_secret = credential.get("clientSecret")
    if (client_id is None) != (client_secret is None):
        raise AccountImportError(f"{label or 'Account'} must include both clientId and clientSecret, or neither.")

    if client_id is not None and (not isinstance(client_id, str) or not client_id.strip()):
        raise AccountImportError(f"{label or 'Account'} has an invalid clientId.")
    if client_secret is not None and (not isinstance(client_secret, str) or not client_secret.strip()):
        raise AccountImportError(f"{label or 'Account'} has an invalid clientSecret.")


def _build_filename(account: ParsedAccount, prefix: str, fingerprint: str) -> str:
    """
    Build a deterministic credential filename.

    Args:
        account: Parsed account.
        prefix: Filename prefix.
        fingerprint: Credential fingerprint.

    Returns:
        Filename ending in .json.
    """
    number_match = ACCOUNT_NUMBER_PATTERN.search(account.label)
    number = int(number_match.group(0)) if number_match else account.index
    safe_prefix = SAFE_FILENAME_PATTERN.sub("-", prefix).strip("-") or "kiro-account"
    return f"{safe_prefix}-{number:03d}-{fingerprint}.json"


def _prepare_output_credential(
    account: ParsedAccount,
    *,
    preserve_metadata: bool,
    include_card_key: bool,
) -> Dict[str, Any]:
    """
    Prepare a credential object for writing.

    Args:
        account: Parsed account.
        preserve_metadata: Whether to keep metadata fields from input.
        include_card_key: Whether to include the detected card key.

    Returns:
        Credential JSON object.
    """
    if preserve_metadata:
        credential = dict(account.credential)
    else:
        allowed_fields = AUTH_FIELDS | METADATA_FIELDS
        credential = {key: value for key, value in account.credential.items() if key in allowed_fields}

    if include_card_key and account.card_key:
        credential["_cardKey"] = account.card_key

    return credential


def _load_existing_fingerprints(output_dir: Path) -> set[str]:
    """
    Load fingerprints for existing account JSON files.

    Args:
        output_dir: Account JSON directory.

    Returns:
        Existing credential fingerprints.
    """
    if not output_dir.exists():
        return set()

    fingerprints: set[str] = set()
    for path in output_dir.glob("*.json"):
        try:
            with open(path, "r", encoding="utf-8") as file:
                data = json.load(file)
        except (OSError, JSONDecodeError) as exc:
            logger.debug(f"Skipping existing non-importable credential file {path}: {exc}")
            continue

        if not isinstance(data, dict):
            continue

        try:
            fingerprints.add(build_credential_fingerprint(data))
        except AccountImportError:
            continue

    return fingerprints


def _load_credentials_config(credentials_file: Path) -> List[Dict[str, Any]]:
    """
    Load account-system credentials.json entries.

    Args:
        credentials_file: Path to credentials.json.

    Returns:
        Existing entries, or an empty list when the file does not exist.

    Raises:
        AccountImportError: If the file exists but does not contain a JSON list.
    """
    if not credentials_file.exists():
        return []

    try:
        with open(credentials_file, "r", encoding="utf-8") as file:
            data = json.load(file)
    except JSONDecodeError as exc:
        raise AccountImportError(f"credentials.json is not valid JSON: {exc.msg}") from exc
    except OSError as exc:
        raise AccountImportError(f"Unable to read credentials.json: {exc}") from exc

    if not isinstance(data, list):
        raise AccountImportError("credentials.json must contain a JSON list.")

    return data


def _write_json_file(path: Path, data: Any) -> None:
    """
    Write JSON data with stable formatting.

    Args:
        path: Target file path.
        data: JSON-serializable data.

    Raises:
        AccountImportError: If the file cannot be written.
    """
    try:
        with open(path, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=2, ensure_ascii=False)
            file.write("\n")
    except OSError as exc:
        raise AccountImportError(f"Unable to write {path}: {exc}") from exc


def _normalize_path_for_compare(path: Path) -> str:
    """
    Normalize a path for duplicate detection.

    Args:
        path: Path to normalize.

    Returns:
        Resolved path when possible, otherwise an absolute normalized string.
    """
    try:
        return str(path.resolve())
    except OSError:
        return str(path.absolute())
