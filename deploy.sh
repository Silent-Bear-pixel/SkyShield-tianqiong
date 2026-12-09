#!/bin/sh
set -eu

# This file is both the standalone host launcher and the release runtime.
# Send it to the bootstrap image so updates also work with an existing image.
if [ "${SKYSHIELD_RELEASE_RUNTIME:-0}" != 1 ]; then
  image="${SKYSHIELD_BOOTSTRAP_IMAGE:-docker.io/solder110/skyshield-bootstrap:v0.1.1}"
  if [ "$#" -eq 0 ]; then set -- up; fi
  exec docker run --rm --interactive \
    --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock \
    --env SKYSHIELD_RELEASE_RUNTIME=1 \
    --env PUBLIC_HOST="${PUBLIC_HOST:-localhost}" \
    --env PUBLIC_PORT="${PUBLIC_PORT:-8443}" \
    --env SKYSHIELD_HTTP_PROXY="${SKYSHIELD_HTTP_PROXY:-}" \
    --env SKYSHIELD_HTTPS_PROXY="${SKYSHIELD_HTTPS_PROXY:-}" \
    --env OAST_PUBLIC_URL="${OAST_PUBLIC_URL:-}" \
    --env SKYSHIELD_IMAGE_TAG="${SKYSHIELD_IMAGE_TAG:-v0.1.1}" \
    --env SKYSHIELD_PULL_IDLE_TIMEOUT="${SKYSHIELD_PULL_IDLE_TIMEOUT:-300}" \
    --env SKYSHIELD_PULL_ATTEMPTS="${SKYSHIELD_PULL_ATTEMPTS:-3}" \
    --entrypoint /bin/sh "$image" -s -- "$@" < "$0"
fi

compose() {
  docker compose --project-name tianqiong -f /usr/local/share/skyshield/compose.release.yaml "$@" </dev/null
}

pull_pid=
tee_pid=
pull_dir=
cleanup_pull() {
  if [ -n "$pull_pid" ]; then
    kill -TERM "-$pull_pid" 2>/dev/null || true
    kill -KILL "-$pull_pid" 2>/dev/null || true
    wait "$pull_pid" 2>/dev/null || true
    pull_pid=
  fi
  if [ -n "$tee_pid" ]; then
    kill "$tee_pid" 2>/dev/null || true
    wait "$tee_pid" 2>/dev/null || true
    tee_pid=
  fi
  if [ -n "$pull_dir" ]; then
    rm -f "$pull_dir/output" "$pull_dir/progress"
    rmdir "$pull_dir" 2>/dev/null || true
    pull_dir=
  fi
}
trap cleanup_pull 0
trap 'exit 130' INT
trap 'exit 143' TERM

# Watch the combined progress stream rather than total duration: a slow but
# progressing download or extraction must not be interrupted. The process
# group includes Docker's Compose plugin, which must be stopped before retry.
pull_with_retry() {
  pull_label=$1
  shift
  pull_attempt=1
  while [ "$pull_attempt" -le "$pull_attempts" ]; do
    printf 'Pulling %s (attempt %s/%s; idle timeout %ss).\n' \
      "$pull_label" "$pull_attempt" "$pull_attempts" "$pull_idle_timeout" >&2
    pull_dir=$(mktemp -d "${TMPDIR:-/tmp}/skyshield-pull.XXXXXX")
    : > "$pull_dir/progress"
    mkfifo "$pull_dir/output"
    tee "$pull_dir/progress" < "$pull_dir/output" &
    tee_pid=$!
    setsid docker compose --project-name tianqiong -f /usr/local/share/skyshield/compose.release.yaml \
      "$@" </dev/null > "$pull_dir/output" 2>&1 &
    pull_pid=$!

    pull_idle=0
    pull_size=0
    while kill -0 "$pull_pid" 2>/dev/null; do
      sleep 1
      if ! kill -0 "$pull_pid" 2>/dev/null; then break; fi
      pull_new_size=$(wc -c < "$pull_dir/progress")
      if [ "$pull_new_size" -ne "$pull_size" ]; then
        pull_size=$pull_new_size
        pull_idle=0
      else
        pull_idle=$((pull_idle + 1))
      fi
      if [ "$pull_idle_timeout" -gt 0 ] && [ "$pull_idle" -ge "$pull_idle_timeout" ]; then
        printf '\nNo pull output for %s seconds; stopping this attempt.\n' "$pull_idle_timeout" >&2
        kill -TERM "-$pull_pid" 2>/dev/null || true
        sleep 1
        kill -KILL "-$pull_pid" 2>/dev/null || true
        break
      fi
    done
    if wait "$pull_pid"; then pull_status=0; else pull_status=$?; fi
    pull_pid=
    if wait "$tee_pid"; then :; else
      printf 'Could not display or record pull progress.\n' >&2
      cleanup_pull
      return 1
    fi
    tee_pid=
    cleanup_pull
    if [ "$pull_status" -eq 0 ]; then return 0; fi
    if [ "$pull_attempt" -lt "$pull_attempts" ]; then
      printf 'Pull of %s failed (exit %s); retrying in 5 seconds.\n' "$pull_label" "$pull_status" >&2
      sleep 5
    fi
    pull_attempt=$((pull_attempt + 1))
  done
  printf 'Pull of %s failed after %s attempts. Check the Docker daemon proxy and registry connection.\n' \
    "$pull_label" "$pull_attempts" >&2
  return "$pull_status"
}

action="${1:-up}"
shift || true
case "$action" in
  up|pull)
    pull_idle_timeout="${SKYSHIELD_PULL_IDLE_TIMEOUT:-300}"
    pull_attempts="${SKYSHIELD_PULL_ATTEMPTS:-3}"
    case "$pull_idle_timeout" in ''|*[!0-9]*) echo 'SKYSHIELD_PULL_IDLE_TIMEOUT must be an integer from 0 to 86400 seconds.' >&2; exit 2 ;; esac
    case "$pull_attempts" in ''|*[!0-9]*) echo 'SKYSHIELD_PULL_ATTEMPTS must be an integer from 1 to 20.' >&2; exit 2 ;; esac
    if ! [ "$pull_idle_timeout" -le 86400 ] 2>/dev/null || ! [ "$pull_attempts" -ge 1 ] 2>/dev/null || ! [ "$pull_attempts" -le 20 ] 2>/dev/null; then
      echo 'SKYSHIELD_PULL_IDLE_TIMEOUT must be 0–86400 seconds and SKYSHIELD_PULL_ATTEMPTS must be 1–20.' >&2
      exit 2
    fi
    architecture=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' </dev/null)
    [ "$architecture" = linux/amd64 ] || { echo 'v0.1.1 requires a Linux amd64 Docker daemon.' >&2; exit 1; }
    major=$(docker version --format '{{.Server.Version}}' </dev/null)
    major=${major%%.*}
    case "$major" in ''|*[!0-9]*) echo 'Could not determine the Docker Engine version.' >&2; exit 1 ;; esac
    [ "$major" -ge 28 ] || { echo 'Docker Engine 28 or newer is required for firmware volume isolation.' >&2; exit 1; }
    for volume in lunafox_data lunafox_engine_execution lunafox_agent_state; do
      if docker volume inspect "$volume" </dev/null >/dev/null 2>&1; then
        owner=$(docker volume inspect "$volume" --format '{{index .Labels "com.docker.compose.project"}}' </dev/null)
        [ "$owner" = tianqiong ] || { echo "Volume $volume belongs to another installation." >&2; exit 1; }
      fi
    done
    if docker volume inspect lunafox_data </dev/null >/dev/null 2>&1 && ! docker volume inspect tianqiong_secrets </dev/null >/dev/null 2>&1; then
      echo 'An existing source/local deployment was detected. Migrate its secrets and firmware data before using the portable release.' >&2
      exit 1
    fi
    pull_with_retry 'application images' pull
    # The disposable firmware worker is large and is not a resident service.
    pull_with_retry 'firmware worker image' --profile tools pull firmware-worker
    compose up -d --no-build --wait --wait-timeout 900
    printf 'SkyShield %s is ready: https://%s:%s\n' "${SKYSHIELD_IMAGE_TAG:-v0.1.1}" "${PUBLIC_HOST:-localhost}" "${PUBLIC_PORT:-8443}"
    ;;
  status) compose ps ;;
  logs) compose logs --tail 100 "$@" ;;
  stop) compose stop ;;
  start) compose start --wait ;;
  restart) compose restart ;;
  config) compose config "$@" ;;
  *) echo 'Usage: deploy.sh [up|status|logs [service]|stop|start|restart]' >&2; exit 2 ;;
esac
