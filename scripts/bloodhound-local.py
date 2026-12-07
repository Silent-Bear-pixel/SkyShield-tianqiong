#!/usr/bin/env python3
"""Manage only the project's BloodHound CE containers and persistent volumes."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".local/bloodhound"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["pull", "up", "stop", "status", "logs"])
    args = parser.parse_args()
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    env_file = STATE / "compose.env"
    if not env_file.exists():
        values = {key: "Aa1" + secrets.token_hex(24) for key in ["SKYSHIELD_BH_POSTGRES_PASSWORD", "SKYSHIELD_BH_NEO4J_PASSWORD", "SKYSHIELD_BH_ADMIN_PASSWORD"]}
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write("\n".join(f"{key}={value}" for key, value in values.items()) + "\n")
    command = ["docker", "compose", "--env-file", str(env_file), "-f", str(ROOT / "deploy/bloodhound/docker-compose.yml")]
    action = {"pull": ["pull"], "up": ["up", "-d", "--wait", "--wait-timeout", "240"], "stop": ["stop"], "status": ["ps"], "logs": ["logs", "--tail", "80", "bloodhound"]}[args.action]
    subprocess.run(command + action, check=True)
    if args.action == "up":
        values = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line)
        base = "http://127.0.0.1:" + values.get("SKYSHIELD_BH_PORT", "18080")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 180
        while True:
            try:
                with opener.open(base + "/ui/login", timeout=3) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("BloodHound 容器已启动，但应用未就绪，请检查服务日志")
            time.sleep(2)
        print(f"BloodHound CE: {base} (credentials remain in .local/bloodhound/compose.env)")

if __name__ == "__main__":
    main()
