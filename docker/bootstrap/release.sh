#!/usr/bin/env bash
set -euo pipefail

compose=(docker compose --project-name tianqiong -f /usr/local/share/skyshield/compose.release.yaml)
action="${1:-up}"
shift || true
case "$action" in
  up|pull)
    architecture="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')"
    [[ "$architecture" == linux/amd64 ]] || { echo 'v0.1.0 requires a Linux amd64 Docker daemon.' >&2; exit 1; }
    major="$(docker version --format '{{.Server.Version}}')"; major="${major%%.*}"
    [[ "$major" =~ ^[0-9]+$ && "$major" -ge 28 ]] || { echo 'Docker Engine 28 or newer is required for firmware volume isolation.' >&2; exit 1; }
    # Preserve an existing installation instead of silently replacing its data.
    for volume in lunafox_data lunafox_engine_execution lunafox_agent_state; do
      if docker volume inspect "$volume" >/dev/null 2>&1; then
        owner="$(docker volume inspect "$volume" --format '{{index .Labels "com.docker.compose.project"}}')"
        [[ "$owner" == tianqiong ]] || { echo "Volume $volume belongs to another installation." >&2; exit 1; }
      fi
    done
    if docker volume inspect lunafox_data >/dev/null 2>&1 && ! docker volume inspect tianqiong_secrets >/dev/null 2>&1; then
      echo 'An existing source/local deployment was detected. Migrate its secrets and firmware data before using the portable release.' >&2
      exit 1
    fi
    "${compose[@]}" pull
    # Preload the disposable worker; it is not a resident service.
    "${compose[@]}" --profile tools pull firmware-worker
    "${compose[@]}" up -d --no-build --wait --wait-timeout 900
    printf 'SkyShield v0.1.0 is ready: https://%s:%s\n' "${PUBLIC_HOST:-localhost}" "${PUBLIC_PORT:-8443}"
    ;;
  status) "${compose[@]}" ps ;;
  logs) "${compose[@]}" logs --tail 100 "$@" ;;
  stop) "${compose[@]}" stop ;;
  start) "${compose[@]}" start --wait ;;
  restart) "${compose[@]}" restart ;;
  config) "${compose[@]}" config "$@" ;;
  *) echo 'Usage: deploy.sh [up|status|logs [service]|stop|start|restart]' >&2; exit 2 ;;
esac
