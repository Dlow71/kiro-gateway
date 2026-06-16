# -*- coding: utf-8 -*-

"""
Tests for kiro/account_importer.py.

The importer parses pasted account credential blocks and writes one JSON file
per account for the Account System directory scanner.
"""

import json

import pytest

from kiro.account_importer import (
    AccountImportError,
    ImportStatus,
    add_json_directory_to_credentials_config,
    import_accounts,
    parse_accounts_from_text,
)


class TestParseAccountsFromText:
    """
    Tests for parsing pasted account credential blocks.
    """

    def test_parses_labeled_json_blocks(self):
        """
        Test parsing multiple labeled Kiro account JSON blocks.

        What it does: Parses two "第N张" blocks with JSON credentials.
        Purpose: Ensure the paste format can be batch imported.
        """
        print("\n=== Test: parses labeled JSON blocks ===")

        # Arrange
        text = """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1"}
第2张
{"clientId":"client_two","clientSecret":"secret_two","refreshToken":"refresh_two","region":"us-east-1"}
"""

        # Act
        accounts = parse_accounts_from_text(text)

        # Assert
        print(f"Parsed accounts: {len(accounts)}")
        assert len(accounts) == 2
        assert accounts[0].label == "第1张"
        assert accounts[0].credential["clientId"] == "client_one"
        assert accounts[1].label == "第2张"
        assert accounts[1].credential["refreshToken"] == "refresh_two"

    def test_parses_optional_card_key(self):
        """
        Test parsing optional card key metadata.

        What it does: Reads a "卡密:" line in the same account block.
        Purpose: Support pasted supplier formats that include a card key.
        """
        print("\n=== Test: parses optional card key ===")

        # Arrange
        text = """
第1张
卡密: card-key-one
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1"}
"""

        # Act
        accounts = parse_accounts_from_text(text)

        # Assert
        print(f"Card key: {accounts[0].card_key}")
        assert accounts[0].card_key == "card-key-one"

    def test_rejects_missing_refresh_token(self):
        """
        Test rejecting credentials without refreshToken.

        What it does: Parses a JSON object missing the required refreshToken.
        Purpose: Prevent unusable account files from being generated.
        """
        print("\n=== Test: rejects missing refreshToken ===")

        # Arrange
        text = """
第1张
{"clientId":"client_one","clientSecret":"secret_one","region":"us-east-1"}
"""

        # Act / Assert
        with pytest.raises(AccountImportError, match="refreshToken"):
            parse_accounts_from_text(text)

    def test_rejects_partial_oidc_credentials(self):
        """
        Test rejecting credentials with only one OIDC field.

        What it does: Parses a JSON object with clientId but no clientSecret.
        Purpose: Ensure generated files do not fail later during token refresh.
        """
        print("\n=== Test: rejects partial OIDC credentials ===")

        # Arrange
        text = """
第1张
{"clientId":"client_one","refreshToken":"refresh_one","region":"us-east-1"}
"""

        # Act / Assert
        with pytest.raises(AccountImportError, match="both clientId and clientSecret"):
            parse_accounts_from_text(text)

    def test_rejects_invalid_json(self):
        """
        Test rejecting malformed JSON.

        What it does: Parses an account block with invalid JSON syntax.
        Purpose: Surface paste errors before writing any files.
        """
        print("\n=== Test: rejects invalid JSON ===")

        # Arrange
        text = """
第1张
{"clientId":"client_one","clientSecret":
"""

        # Act / Assert
        with pytest.raises(AccountImportError, match="Invalid JSON credential"):
            parse_accounts_from_text(text)


class TestImportAccounts:
    """
    Tests for writing imported account JSON files.
    """

    def test_dry_run_does_not_create_files(self, tmp_path):
        """
        Test dry-run import.

        What it does: Previews output paths without creating files.
        Purpose: Keep the default import mode safe for real credential pastes.
        """
        print("\n=== Test: dry-run does not create files ===")

        # Arrange
        accounts = parse_accounts_from_text(
            """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1"}
"""
        )
        output_dir = tmp_path / "json"

        # Act
        results = import_accounts(accounts, output_dir, dry_run=True)

        # Assert
        print(f"Results: {results}")
        assert results[0].status == ImportStatus.DRY_RUN
        assert not output_dir.exists()
        assert not results[0].path.exists()

    def test_apply_writes_account_files(self, tmp_path):
        """
        Test writing account credential files.

        What it does: Creates one JSON file in the target account directory.
        Purpose: Verify generated files are compatible with directory scanning.
        """
        print("\n=== Test: apply writes account files ===")

        # Arrange
        accounts = parse_accounts_from_text(
            """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1","email":"one@example.com"}
"""
        )
        output_dir = tmp_path / "json"

        # Act
        results = import_accounts(accounts, output_dir, dry_run=False)

        # Assert
        print(f"Written path: {results[0].path}")
        assert results[0].status == ImportStatus.WRITTEN
        assert results[0].path.exists()

        data = json.loads(results[0].path.read_text(encoding="utf-8"))
        assert data["clientId"] == "client_one"
        assert data["clientSecret"] == "secret_one"
        assert data["refreshToken"] == "refresh_one"
        assert data["email"] == "one@example.com"

    def test_skips_duplicate_accounts_in_same_import(self, tmp_path):
        """
        Test duplicate detection within one import batch.

        What it does: Imports the same refreshToken twice.
        Purpose: Avoid creating duplicate files for the same account.
        """
        print("\n=== Test: skips duplicate accounts in same import ===")

        # Arrange
        accounts = parse_accounts_from_text(
            """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_same","region":"us-east-1"}
第2张
{"clientId":"client_two","clientSecret":"secret_two","refreshToken":"refresh_same","region":"us-east-1"}
"""
        )
        output_dir = tmp_path / "json"

        # Act
        results = import_accounts(accounts, output_dir, dry_run=False)

        # Assert
        statuses = [result.status for result in results]
        print(f"Statuses: {statuses}")
        assert statuses == [ImportStatus.WRITTEN, ImportStatus.SKIPPED_DUPLICATE]
        assert len(list(output_dir.glob("*.json"))) == 1

    def test_skips_existing_duplicate_file(self, tmp_path):
        """
        Test duplicate detection against existing files.

        What it does: Imports an account already present in the output directory.
        Purpose: Make repeated imports idempotent.
        """
        print("\n=== Test: skips existing duplicate file ===")

        # Arrange
        output_dir = tmp_path / "json"
        output_dir.mkdir()
        existing_file = output_dir / "existing.json"
        existing_file.write_text(
            json.dumps({"refreshToken": "refresh_one", "clientId": "client_one", "clientSecret": "secret_one"}),
            encoding="utf-8",
        )
        accounts = parse_accounts_from_text(
            """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1"}
"""
        )

        # Act
        results = import_accounts(accounts, output_dir, dry_run=False)

        # Assert
        print(f"Status: {results[0].status}")
        assert results[0].status == ImportStatus.SKIPPED_DUPLICATE
        assert len(list(output_dir.glob("*.json"))) == 1

    def test_include_card_key_writes_metadata_when_requested(self, tmp_path):
        """
        Test optional card key persistence.

        What it does: Writes detected card key when include_card_key=True.
        Purpose: Preserve supplier metadata only when explicitly requested.
        """
        print("\n=== Test: include card key writes metadata when requested ===")

        # Arrange
        accounts = parse_accounts_from_text(
            """
第1张
卡密: card-key-one
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1"}
"""
        )

        # Act
        results = import_accounts(accounts, tmp_path / "json", dry_run=False, include_card_key=True)

        # Assert
        data = json.loads(results[0].path.read_text(encoding="utf-8"))
        print(f"Card key stored: {'_cardKey' in data}")
        assert data["_cardKey"] == "card-key-one"


class TestCredentialsConfigUpdate:
    """
    Tests for adding the JSON account directory to credentials.json.
    """

    def test_adds_output_dir_to_missing_credentials_config(self, tmp_path):
        """
        Test creating credentials.json with a JSON directory entry.

        What it does: Adds the output directory to a missing config file.
        Purpose: Let users wire imported files into the Account System automatically.
        """
        print("\n=== Test: adds output dir to missing credentials config ===")

        # Arrange
        credentials_file = tmp_path / "credentials.json"
        output_dir = tmp_path / "json"

        # Act
        changed = add_json_directory_to_credentials_config(credentials_file, output_dir, dry_run=False)

        # Assert
        print(f"Changed: {changed}")
        assert changed is True
        data = json.loads(credentials_file.read_text(encoding="utf-8"))
        assert data == [{"type": "json", "path": str(output_dir)}]

    def test_does_not_duplicate_existing_directory_entry(self, tmp_path):
        """
        Test avoiding duplicate credentials.json directory entries.

        What it does: Adds an already configured output directory.
        Purpose: Keep repeated imports idempotent.
        """
        print("\n=== Test: does not duplicate existing directory entry ===")

        # Arrange
        credentials_file = tmp_path / "credentials.json"
        output_dir = tmp_path / "json"
        credentials_file.write_text(
            json.dumps([{"type": "json", "path": str(output_dir)}]),
            encoding="utf-8",
        )

        # Act
        changed = add_json_directory_to_credentials_config(credentials_file, output_dir, dry_run=False)

        # Assert
        data = json.loads(credentials_file.read_text(encoding="utf-8"))
        print(f"Changed: {changed}, entries: {len(data)}")
        assert changed is False
        assert len(data) == 1
