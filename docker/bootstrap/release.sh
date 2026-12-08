#!/bin/sh
set -eu
SKYSHIELD_RELEASE_RUNTIME=1 exec /usr/local/bin/skyshield-deploy "$@"
