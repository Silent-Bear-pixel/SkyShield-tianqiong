#!/usr/bin/env bash
set -euo pipefail
umask 077

mkdir -p /run/skyshield-secrets /opt/skyshield/config
chmod 0700 /run/skyshield-secrets
chmod 0755 /opt/skyshield/config
for name in db_password jwt_secret ai_encryption_key; do
  path="/run/skyshield-secrets/$name"
  if [[ -L "$path" || ( -e "$path" && ! -f "$path" ) ]]; then
    printf 'Invalid persisted secret file: %s\n' "$name" >&2; exit 1
  fi
  if [[ ! -e "$path" ]]; then
    temporary="$(mktemp /run/skyshield-secrets/.secret.XXXXXX)"
    openssl rand -base64 32 | tr -d '\n' > "$temporary"
    chmod 0600 "$temporary"
    mv "$temporary" "$path"
  fi
  [[ -s "$path" ]] || { printf 'Empty persisted secret: %s\n' "$name" >&2; exit 1; }
done
cp /usr/local/share/skyshield/loki-config.yaml /opt/skyshield/config/loki-config.yaml
chmod 0644 /opt/skyshield/config/loki-config.yaml
printf 'Application secrets and configuration are ready.\n'
