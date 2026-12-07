#!/usr/bin/env python3
"""Prepare a local BloodHound API token and MCP payload without printing secrets.

Creates a private payload for POST /v1/aiMcpServers. The caller authenticates to
SkyShield using its normal admin session; credentials are encrypted by SkyShield.
"""
import json
import os
from pathlib import Path
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".local/bloodhound"

def private_json(path, value):
    temp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream)
    os.replace(temp, path)

def main():
    values = dict(line.split("=", 1) for line in (STATE / "compose.env").read_text().splitlines() if "=" in line)
    base = "http://127.0.0.1:" + values.get("SKYSHIELD_BH_PORT", "18080")
    session = ""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def request(method, path, payload=None):
        headers = {"Content-Type": "application/json"}
        if session:
            headers["Authorization"] = "Bearer " + session
        req = urllib.request.Request(base + path, data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method)
        try:
            with opener.open(req, timeout=30) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"BloodHound {method} {path} returned HTTP {error.code}") from None

    saved = STATE / "api-token.json"
    if saved.exists():
        token = json.loads(saved.read_text())
    else:
        result = request("POST", "/api/v2/login", {"login_method": "secret", "username": "skyshield-admin", "secret": values["SKYSHIELD_BH_ADMIN_PASSWORD"]})["data"]
        session = result["session_token"]
        account = request("GET", "/api/v2/self")["data"]
        # Complete the first-login reset only for this freshly provisioned user.
        secret = account.get("auth_secret") or {}
        if secret.get("needs_password_reset"):
            request("PUT", f"/api/v2/bloodhound-users/{account['id']}/secret", {"secret": values["SKYSHIELD_BH_ADMIN_PASSWORD"], "needs_password_reset": False})
        token = request("POST", "/api/v2/tokens", {"token_name": "SkyShield intranet integration", "user_id": account["id"]})["data"]
        private_json(saved, token)
    env = {"BLOODHOUND_DOMAIN": "127.0.0.1", "BLOODHOUND_SCHEME": "http", "BLOODHOUND_PORT": values.get("SKYSHIELD_BH_PORT", "18080"), "BLOODHOUND_TOKEN_ID": token["id"], "BLOODHOUND_TOKEN_KEY": token["key"], "BLOODHOUND_VERIFY_TLS": "true"}
    payload = {"displayName": "BloodHound-CE", "transport": "stdio", "command": str(ROOT / ".local/intranet-tools/sources/bloodhound_mcp/.venv/bin/python"), "args": ["-m", "main"], "env": env, "enabled": True, "agents": ["internal_pentest"]}
    private_json(STATE / "mcp-server.json", payload)
    print("Prepared private MCP configuration: .local/bloodhound/mcp-server.json")

if __name__ == "__main__":
    main()
