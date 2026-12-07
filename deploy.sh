#!/bin/sh
set -eu
# Only the Docker CLI is required on the host. Compose and initialization tools
# run from the release image. No source directory or host tools are mounted.
image="${SKYSHIELD_BOOTSTRAP_IMAGE:-docker.io/solder110/skyshield-bootstrap:v0.1.0}"
if [ "$#" -eq 0 ]; then set -- up; fi
exec docker run --rm --interactive \
  --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock \
  --env PUBLIC_HOST="${PUBLIC_HOST:-localhost}" \
  --env PUBLIC_PORT="${PUBLIC_PORT:-8443}" \
  --env SKYSHIELD_HTTP_PROXY="${SKYSHIELD_HTTP_PROXY:-}" \
  --env SKYSHIELD_HTTPS_PROXY="${SKYSHIELD_HTTPS_PROXY:-}" \
  --env OAST_PUBLIC_URL="${OAST_PUBLIC_URL:-}" \
  --env SKYSHIELD_IMAGE_TAG="${SKYSHIELD_IMAGE_TAG:-v0.1.0}" \
  --entrypoint /usr/local/bin/skyshield-release "$image" "$@"
