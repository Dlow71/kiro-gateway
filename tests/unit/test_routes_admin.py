# -*- coding: utf-8 -*-

"""
Tests for kiro/routes_admin.py.

The admin import routes provide a minimal local UI and API for importing pasted
Kiro account credentials without exposing secrets in responses.
"""

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from kiro.config import PROXY_API_KEY
from kiro.routes_admin import router, verify_admin_api_key


class TestVerifyAdminApiKey:
    """
    Tests for admin API key verification.
    """

    @pytest.mark.asyncio
    async def test_valid_bearer_key_returns_true(self):
        """
        Test valid admin Authorization header.

        What it does: Verifies Bearer PROXY_API_KEY is accepted.
        Purpose: Protect account import endpoints with the existing proxy key.
        """
        print("\n=== Test: valid admin bearer key ===")

        # Act
        result = await verify_admin_api_key(auth_header=f"Bearer {PROXY_API_KEY}")

        # Assert
        print(f"Result: {result}")
        assert result is True

    @pytest.mark.asyncio
    async def test_invalid_bearer_key_raises_401(self):
        """
        Test invalid admin Authorization header.

        What it does: Verifies wrong Bearer token is rejected.
        Purpose: Prevent unauthorized account import.
        """
        print("\n=== Test: invalid admin bearer key ===")

        # Arrange
        from fastapi import HTTPException

        # Act / Assert
        try:
            await verify_admin_api_key(auth_header="Bearer wrong")
        except HTTPException as exc:
            print(f"Status: {exc.status_code}")
            assert exc.status_code == 401
        else:
            raise AssertionError("Expected HTTPException")


class TestAccountImportPage:
    """
    Tests for the account import HTML page.
    """

    def test_import_page_returns_html(self):
        """
        Test admin import page rendering.

        What it does: Requests GET /admin/accounts/import.
        Purpose: Ensure the minimal UI is available when the router is mounted.
        """
        print("\n=== Test: import page returns HTML ===")

        # Arrange
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)

        # Act
        response = client.get("/admin/accounts/import")

        # Assert
        print(f"Status: {response.status_code}")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "Kiro" in response.text


class TestAccountImportEndpoint:
    """
    Tests for the account import POST endpoint.
    """

    def test_import_preview_requires_auth(self, tmp_path):
        """
        Test import endpoint authentication.

        What it does: Calls POST /admin/accounts/import without Authorization.
        Purpose: Ensure credential import cannot be used anonymously.
        """
        print("\n=== Test: import preview requires auth ===")

        # Arrange
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)

        # Act
        response = client.post(
            "/admin/accounts/import",
            json={
                "text": _sample_pasted_text(),
                "output_dir": str(tmp_path / "json"),
            },
        )

        # Assert
        print(f"Status: {response.status_code}")
        assert response.status_code == 401

    def test_import_preview_returns_sanitized_results(self, tmp_path, monkeypatch):
        """
        Test dry-run preview response.

        What it does: Parses pasted credentials and returns generated filenames.
        Purpose: Ensure secrets are not returned to the browser.
        """
        print("\n=== Test: import preview returns sanitized results ===")

        # Arrange
        credentials_file = tmp_path / "credentials.json"
        monkeypatch.setattr("kiro.routes_admin.ACCOUNTS_CONFIG_FILE", str(credentials_file))
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)

        # Act
        response = client.post(
            "/admin/accounts/import",
            headers={"Authorization": f"Bearer {PROXY_API_KEY}"},
            json={
                "text": _sample_pasted_text(),
                "output_dir": str(tmp_path / "json"),
                "update_credentials": True,
                "apply": False,
            },
        )

        # Assert
        print(f"Status: {response.status_code}")
        data = response.json()
        response_text = response.text
        assert response.status_code == 200
        assert data["mode"] == "dry_run"
        assert data["parsed_count"] == 2
        assert data["credentials_updated"] is True
        assert data["results"][0]["label"] == "第1张"
        assert data["results"][0]["email"] == "one@example.com"
        assert "secret_one" not in response_text
        assert "refresh_one" not in response_text
        assert not (tmp_path / "json").exists()
        assert not credentials_file.exists()

    def test_import_apply_writes_files_and_updates_credentials(self, tmp_path, monkeypatch):
        """
        Test applying an account import.

        What it does: Writes parsed account files and updates credentials.json.
        Purpose: Verify the UI can perform the same import as the CLI helper.
        """
        print("\n=== Test: import apply writes files and updates credentials ===")

        # Arrange
        credentials_file = tmp_path / "credentials.json"
        output_dir = tmp_path / "json"
        monkeypatch.setattr("kiro.routes_admin.ACCOUNTS_CONFIG_FILE", str(credentials_file))
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)

        # Act
        response = client.post(
            "/admin/accounts/import",
            headers={"Authorization": f"Bearer {PROXY_API_KEY}"},
            json={
                "text": _sample_pasted_text(),
                "output_dir": str(output_dir),
                "update_credentials": True,
                "apply": True,
            },
        )

        # Assert
        print(f"Status: {response.status_code}")
        data = response.json()
        assert response.status_code == 200
        assert data["mode"] == "applied"
        assert data["parsed_count"] == 2
        assert data["credentials_updated"] is True
        assert len(list(output_dir.glob("*.json"))) == 2

        credentials_data = json.loads(credentials_file.read_text(encoding="utf-8"))
        assert credentials_data == [{"type": "json", "path": str(output_dir)}]

    def test_import_invalid_text_returns_400(self, tmp_path):
        """
        Test invalid pasted text handling.

        What it does: Sends a JSON credential without refreshToken.
        Purpose: Return actionable client error instead of writing bad files.
        """
        print("\n=== Test: import invalid text returns 400 ===")

        # Arrange
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)

        # Act
        response = client.post(
            "/admin/accounts/import",
            headers={"Authorization": f"Bearer {PROXY_API_KEY}"},
            json={
                "text": '第1张\n{"clientId":"client_one","clientSecret":"secret_one"}',
                "output_dir": str(tmp_path / "json"),
            },
        )

        # Assert
        print(f"Status: {response.status_code}, body: {response.text}")
        assert response.status_code == 400
        assert "refreshToken" in response.json()["detail"]


def _sample_pasted_text() -> str:
    """
    Build sample pasted account text.

    Returns:
        Pasted account text with mock credentials.
    """
    return """
第1张
{"clientId":"client_one","clientSecret":"secret_one","refreshToken":"refresh_one","region":"us-east-1","email":"one@example.com"}
第2张
{"clientId":"client_two","clientSecret":"secret_two","refreshToken":"refresh_two","region":"us-east-1","email":"two@example.com"}
"""
