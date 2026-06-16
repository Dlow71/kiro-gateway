# -*- coding: utf-8 -*-

# Kiro Gateway
# https://github.com/jwadow/kiro-gateway
# Copyright (C) 2025 Jwadow
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

"""
Admin routes for local account management helpers.

The account import UI is intentionally small: it accepts pasted credential
blocks, previews generated files, and applies the import only when requested.
Secrets are accepted in requests but never returned in responses.
"""

from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Security
from fastapi.responses import HTMLResponse
from fastapi.security import APIKeyHeader
from loguru import logger
from pydantic import BaseModel, Field

from kiro.account_importer import (
    AccountImportError,
    ImportResult,
    add_json_directory_to_credentials_config,
    import_accounts,
    parse_accounts_from_text,
)
from kiro.config import ACCOUNT_IMPORT_JSON_DIR, ACCOUNTS_CONFIG_FILE, PROXY_API_KEY


admin_api_key_header = APIKeyHeader(name="Authorization", auto_error=False)


async def verify_admin_api_key(auth_header: Optional[str] = Security(admin_api_key_header)) -> bool:
    """
    Verify admin API key in Authorization header.

    Args:
        auth_header: Authorization header value.

    Returns:
        True when the key is valid.

    Raises:
        HTTPException: If the key is invalid or missing.
    """
    if not auth_header or auth_header != f"Bearer {PROXY_API_KEY}":
        logger.warning("Admin access attempt with invalid API key.")
        raise HTTPException(status_code=401, detail="Invalid or missing API Key")
    return True


class AccountImportRequest(BaseModel):
    """
    Request body for importing pasted Kiro account credentials.

    Attributes:
        text: Raw pasted account blocks.
        output_dir: Directory where credential JSON files should be written.
        update_credentials: Whether to add output_dir to credentials.json.
        include_card_key: Whether to preserve detected card key metadata.
        apply: When false, only preview import results.
        overwrite: Whether to overwrite existing generated file paths.
        strip_metadata: Whether to remove non-auth metadata from generated files.
    """

    text: str = Field(min_length=1)
    output_dir: str = Field(default=ACCOUNT_IMPORT_JSON_DIR, min_length=1)
    update_credentials: bool = True
    include_card_key: bool = False
    apply: bool = False
    overwrite: bool = False
    strip_metadata: bool = False


class AccountImportResultItem(BaseModel):
    """
    Sanitized import result returned to the UI.

    Attributes:
        label: Human label from pasted text.
        status: Import status.
        file_name: Generated credential filename.
        path: Full generated credential path.
        fingerprint: Short non-secret credential fingerprint.
        email: Optional email metadata from the input credential.
    """

    label: str
    status: str
    file_name: str
    path: str
    fingerprint: str
    email: Optional[str] = None


class AccountImportResponse(BaseModel):
    """
    Response body for account import previews and writes.

    Attributes:
        mode: "dry_run" or "applied".
        parsed_count: Number of parsed accounts.
        output_dir: Expanded output directory.
        credentials_file: Expanded credentials.json path.
        credentials_updated: Whether credentials.json was or would be updated.
        results: Sanitized per-account results.
    """

    mode: str
    parsed_count: int
    output_dir: str
    credentials_file: str
    credentials_updated: bool
    results: List[AccountImportResultItem]


router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/accounts/import", response_class=HTMLResponse)
async def account_import_page() -> HTMLResponse:
    """
    Render the local account import UI.

    Returns:
        HTML page response.
    """
    return HTMLResponse(content=_build_import_page())


@router.post(
    "/accounts/import",
    response_model=AccountImportResponse,
    dependencies=[Depends(verify_admin_api_key)],
)
async def import_account_credentials(request_data: AccountImportRequest) -> AccountImportResponse:
    """
    Preview or import pasted Kiro account credentials.

    Args:
        request_data: Import request body.

    Returns:
        Sanitized import results.

    Raises:
        HTTPException: If the pasted text is invalid or files cannot be written.
    """
    output_dir = Path(request_data.output_dir).expanduser()
    credentials_file = Path(ACCOUNTS_CONFIG_FILE).expanduser()
    dry_run = not request_data.apply

    try:
        accounts = parse_accounts_from_text(request_data.text)
        results = import_accounts(
            accounts,
            output_dir,
            dry_run=dry_run,
            overwrite=request_data.overwrite,
            preserve_metadata=not request_data.strip_metadata,
            include_card_key=request_data.include_card_key,
        )

        credentials_updated = False
        if request_data.update_credentials:
            credentials_updated = add_json_directory_to_credentials_config(
                credentials_file,
                output_dir,
                dry_run=dry_run,
            )

    except AccountImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    mode = "dry_run" if dry_run else "applied"
    logger.info(f"Admin account import {mode}: parsed={len(accounts)}, output_dir={output_dir}")

    return AccountImportResponse(
        mode=mode,
        parsed_count=len(accounts),
        output_dir=str(output_dir),
        credentials_file=str(credentials_file),
        credentials_updated=credentials_updated,
        results=[_sanitize_import_result(result) for result in results],
    )


def _sanitize_import_result(result: ImportResult) -> AccountImportResultItem:
    """
    Convert an internal import result to a secret-free API response item.

    Args:
        result: Internal import result.

    Returns:
        Sanitized result item.
    """
    email = result.account.credential.get("email")
    return AccountImportResultItem(
        label=result.account.label,
        status=result.status.value,
        file_name=result.path.name,
        path=str(result.path),
        fingerprint=result.fingerprint,
        email=email if isinstance(email, str) else None,
    )


def _build_import_page() -> str:
    """
    Build the minimal account import HTML page.

    Returns:
        HTML document.
    """
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Kiro Account Import</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f7f7f4;
      --panel: #ffffff;
      --text: #222426;
      --muted: #626a70;
      --line: #d8dcd8;
      --accent: #0d766e;
      --accent-strong: #095c55;
      --danger: #b42318;
      --code: #eef4f2;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #171918;
        --panel: #202321;
        --text: #ecefec;
        --muted: #a8afa9;
        --line: #3b423d;
        --accent: #39b9a9;
        --accent-strong: #72d8cb;
        --danger: #ff9b8f;
        --code: #27302d;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.45;
    }}
    main {{
      width: min(1120px, calc(100vw - 32px));
      margin: 24px auto 40px;
    }}
    header {{
      display: flex;
      align-items: end;
      justify-content: space-between;
      gap: 16px;
      margin-bottom: 16px;
    }}
    h1 {{
      margin: 0;
      font-size: 24px;
      font-weight: 720;
      letter-spacing: 0;
    }}
    .status {{
      color: var(--muted);
      font-size: 13px;
      text-align: right;
    }}
    .layout {{
      display: grid;
      grid-template-columns: minmax(0, 1.15fr) minmax(320px, 0.85fr);
      gap: 16px;
    }}
    section {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 16px;
    }}
    label {{
      display: block;
      margin: 0 0 6px;
      font-size: 13px;
      font-weight: 650;
    }}
    input[type="password"],
    input[type="text"],
    textarea {{
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 6px;
      background: transparent;
      color: var(--text);
      padding: 10px 12px;
      font: inherit;
    }}
    textarea {{
      min-height: 420px;
      resize: vertical;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      line-height: 1.5;
    }}
    .field {{ margin-bottom: 14px; }}
    .checks {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
      margin: 12px 0;
    }}
    .check {{
      display: flex;
      align-items: center;
      gap: 8px;
      color: var(--muted);
      font-size: 13px;
      min-height: 32px;
    }}
    .actions {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      margin-top: 14px;
    }}
    button {{
      border: 1px solid var(--accent);
      border-radius: 6px;
      background: var(--accent);
      color: white;
      min-height: 38px;
      padding: 0 14px;
      font: inherit;
      font-weight: 650;
      cursor: pointer;
    }}
    button.secondary {{
      background: transparent;
      color: var(--accent-strong);
    }}
    button:disabled {{
      opacity: 0.58;
      cursor: wait;
    }}
    .summary {{
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 12px;
      background: var(--code);
      font-size: 13px;
      color: var(--muted);
      margin-bottom: 12px;
      min-height: 46px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th, td {{
      border-bottom: 1px solid var(--line);
      padding: 9px 6px;
      text-align: left;
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 650; }}
    code {{
      background: var(--code);
      border-radius: 4px;
      padding: 2px 4px;
      overflow-wrap: anywhere;
    }}
    .error {{ color: var(--danger); }}
    @media (max-width: 860px) {{
      .layout {{ grid-template-columns: 1fr; }}
      header {{ align-items: start; flex-direction: column; }}
      .status {{ text-align: left; }}
      .checks {{ grid-template-columns: 1fr; }}
      textarea {{ min-height: 320px; }}
    }}
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>Kiro 账号导入</h1>
      </div>
      <div class="status">默认预览，不会写入文件</div>
    </header>
    <div class="layout">
      <section>
        <div class="field">
          <label for="apiKey">PROXY_API_KEY</label>
          <input id="apiKey" type="password" autocomplete="current-password" placeholder="Bearer key">
        </div>
        <div class="field">
          <label for="outputDir">JSON 账号目录</label>
          <input id="outputDir" type="text" value="{ACCOUNT_IMPORT_JSON_DIR}">
        </div>
        <div class="checks">
          <label class="check"><input id="updateCredentials" type="checkbox" checked> 更新 credentials.json</label>
          <label class="check"><input id="includeCardKey" type="checkbox"> 写入卡密 metadata</label>
          <label class="check"><input id="stripMetadata" type="checkbox"> 精简 metadata</label>
          <label class="check"><input id="overwrite" type="checkbox"> 覆盖同名文件</label>
        </div>
        <div class="field">
          <label for="pasteText">粘贴账号文本</label>
          <textarea id="pasteText" spellcheck="false" placeholder='第1张&#10;{{"clientId":"...","clientSecret":"...","refreshToken":"...","region":"us-east-1"}}&#10;第2张&#10;{{...}}'></textarea>
        </div>
        <div class="actions">
          <button class="secondary" id="previewBtn" type="button">预览</button>
          <button id="applyBtn" type="button">确认导入</button>
        </div>
      </section>
      <section>
        <div id="summary" class="summary">等待粘贴内容。</div>
        <table>
          <thead>
            <tr>
              <th>标签</th>
              <th>状态</th>
              <th>文件</th>
              <th>Email</th>
            </tr>
          </thead>
          <tbody id="results"></tbody>
        </table>
      </section>
    </div>
  </main>
  <script>
    const apiKey = document.getElementById('apiKey');
    const outputDir = document.getElementById('outputDir');
    const pasteText = document.getElementById('pasteText');
    const updateCredentials = document.getElementById('updateCredentials');
    const includeCardKey = document.getElementById('includeCardKey');
    const stripMetadata = document.getElementById('stripMetadata');
    const overwrite = document.getElementById('overwrite');
    const previewBtn = document.getElementById('previewBtn');
    const applyBtn = document.getElementById('applyBtn');
    const summary = document.getElementById('summary');
    const results = document.getElementById('results');

    apiKey.value = sessionStorage.getItem('kiroAdminApiKey') || '';
    apiKey.addEventListener('input', () => sessionStorage.setItem('kiroAdminApiKey', apiKey.value));

    async function runImport(apply) {{
      summary.className = 'summary';
      summary.textContent = apply ? '正在导入...' : '正在预览...';
      results.innerHTML = '';
      previewBtn.disabled = true;
      applyBtn.disabled = true;
      try {{
        const response = await fetch('/admin/accounts/import', {{
          method: 'POST',
          headers: {{
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${{apiKey.value}}`
          }},
          body: JSON.stringify({{
            text: pasteText.value,
            output_dir: outputDir.value,
            update_credentials: updateCredentials.checked,
            include_card_key: includeCardKey.checked,
            strip_metadata: stripMetadata.checked,
            overwrite: overwrite.checked,
            apply
          }})
        }});
        const data = await response.json();
        if (!response.ok) {{
          throw new Error(typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail));
        }}
        renderResults(data);
      }} catch (error) {{
        summary.className = 'summary error';
        summary.textContent = error.message || String(error);
      }} finally {{
        previewBtn.disabled = false;
        applyBtn.disabled = false;
      }}
    }}

    function renderResults(data) {{
      const action = data.mode === 'applied' ? '已导入' : '预览';
      const credentials = data.credentials_updated
        ? (data.mode === 'applied' ? '，credentials.json 已更新' : '，credentials.json 将更新')
        : '';
      summary.textContent = `${{action}} ${{data.parsed_count}} 个账号到 ${{data.output_dir}}${{credentials}}`;
      results.innerHTML = '';
      for (const item of data.results) {{
        const row = document.createElement('tr');
        row.innerHTML = `
          <td>${{escapeHtml(item.label)}}</td>
          <td><code>${{escapeHtml(item.status)}}</code></td>
          <td><code title="${{escapeHtml(item.path)}}">${{escapeHtml(item.file_name)}}</code></td>
          <td>${{escapeHtml(item.email || '')}}</td>
        `;
        results.appendChild(row);
      }}
    }}

    function escapeHtml(value) {{
      return String(value).replace(/[&<>"']/g, char => ({{
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
      }}[char]));
    }}

    previewBtn.addEventListener('click', () => runImport(false));
    applyBtn.addEventListener('click', () => runImport(true));
  </script>
</body>
</html>
"""
