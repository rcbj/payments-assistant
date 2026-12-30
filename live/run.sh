#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# The assistant against real gateways, a real Iya-STS and a person's browser.
#
#   live/run.sh check lab agentgateway ...   run the scenario through each
#   live/run.sh check all                    through every one
#   live/run.sh up agentgateway              leave it running, to try by hand
#   live/run.sh down                         remove all of it
#
# "alone" is no gateway: the payroll service itself, with the assistant
# registered by setup/register.py.
#
# STS_IMAGE is Iya-STS's tests image: the service, the kits that make a realm
# and its people, and a browser. Build it in a checkout of Iya-STS with
#   docker build -f tests/Dockerfile -t iya-sts-tests:local .
#
# Everything is in one network namespace, so https://localhost:$STS_PORT is one
# address in the service, the gateways, the assistant and your browser.
# FOR THIS MACHINE ALONE: Iya-STS is in development mode and checks no
# password, and the ports are published on 127.0.0.1.
set -euo pipefail
cd "$(dirname "$0")"

STS_IMAGE="${STS_IMAGE:-iya-sts-tests:local}"
ASSISTANT_IMAGE="${ASSISTANT_IMAGE:-payments-assistant:local}"
STS_PORT="${STS_PORT:-18560}"
ASSISTANT_PORT="${ASSISTANT_PORT:-18561}"
P="${LIVE_PREFIX:-payments-live}"
# More arguments for every container, such as --cpuset-cpus.
read -r -a MORE <<< "${LIVE_DOCKER_ARGS:-}"
# No compose project of somebody else's may take these for its own.
ARGS=(--label com.docker.compose.project=none --label "payments-assistant=$P" "${MORE[@]}")
BASE="https://localhost:$STS_PORT"

ALL=(alone lab agentgateway agentgateway-hold contextforge toolhive envoy agentgatewaygrpc)
AGENTGATEWAY=cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695
CONTEXTFORGE=ghcr.io/ibm/mcp-context-forge:v1.1.3@sha256:527b7e267387f8631d45380fcfec4a25f88e4b5a1a160ec80a1f3a8784f59c0f
TOOLHIVE=ghcr.io/stacklok/toolhive/vmcp:v0.82.0@sha256:20e22df42dd744307dd1e0deef3aad0daff1c871635ff4defbcc38f0981d937d
SHELL_IMAGE=docker.io/library/busybox:1.37.0-musl@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d
ENVOY=docker.io/envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb

say() { printf 'live: %s\n' "$*"; }

down() {
  local ids; ids="$(docker ps -aq --filter "label=payments-assistant=$P")"
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rm -fv $ids >/dev/null
  local volumes; volumes="$(docker volume ls -q --filter "label=payments-assistant=$P")"
  # shellcheck disable=SC2086
  [ -z "$volumes" ] || docker volume rm $volumes >/dev/null
}

volume() { docker volume create --label "payments-assistant=$P" "$1" >/dev/null; }
inside() { docker run -d "${ARGS[@]}" --network "container:$P-sts" "$@" >/dev/null; }

service() {
  [ -z "$(docker ps -q --filter "name=^$P-sts\$")" ] || return 0
  down
  docker image inspect "$STS_IMAGE" >/dev/null 2>&1 || { say "there is no image $STS_IMAGE (see the top of this file)"; exit 1; }
  docker image inspect "$ASSISTANT_IMAGE" >/dev/null 2>&1 || docker build -t "$ASSISTANT_IMAGE" ..
  volume "$P-gateways"; volume "$P-secrets"
  # The companion has the payroll service and the model the lab's gateways
  # stand in front of.
  if ! docker image inspect "$P-companion:local" >/dev/null 2>&1; then
    docker run --rm "${ARGS[@]}" --entrypoint tar "$STS_IMAGE" -C /usr/src/sts/companion -c . | docker build -q -t "$P-companion:local" - >/dev/null
  fi
  docker run --rm "${ARGS[@]}" --user 0 --entrypoint sh -v "$P-gateways:/gateways" "$STS_IMAGE" -c '
    mkdir -p /gateways/agentgateway /gateways/contextforge /gateways/toolhive /gateways/envoy /gateways/agentgatewaygrpc
    sh /usr/src/sts/tests/agent-gateways/prepare.sh'
  local secret; secret="$(head -c 24 /dev/urandom | base64 | tr -dc a-zA-Z0-9)"
  docker run --rm "${ARGS[@]}" --user 0 --entrypoint sh -e S="$secret" -v "$P-secrets:/secrets" "$STS_IMAGE" -c 'umask 077; printf %s "$S" > /secrets/admin'
  docker run -d "${ARGS[@]}" --name "$P-sts" -p "127.0.0.1:$STS_PORT:$STS_PORT" -p "127.0.0.1:$ASSISTANT_PORT:$ASSISTANT_PORT" \
    -e CONFIG_FILE=./env/test.js -e STS_PORT="$STS_PORT" -e STS_PUBLIC_BASE_URL="$BASE" \
    -e ADMIN_API_CLIENT_SECRET="$secret" -e STS_ADMIN_API_CLIENT_SECRET="$secret" "$STS_IMAGE" node server.js >/dev/null
  inside --name "$P-companion" -e COMPANION_STS_URL="$BASE" -e COMPANION_PORT=9700 -e COMPANION_PUBLIC_URL=http://localhost:9700 \
    -e COMPANION_KRB5_SERVICE_PORT=off \
    -e COMPANION_AGENT_ORIGINS=http://localhost:3000,http://localhost:3001,http://localhost:4000,http://localhost:4444,http://localhost:4483 \
    "$P-companion:local"
}

# The product, on its own directory and nothing else. They use the same ports,
# so there is one at a time.
gateway() {
  local at="$P-gateways" name="$P-gateway"
  docker rm -fv "$name" >/dev/null 2>&1 || true
  # What the last run left would start it with another realm's configuration.
  docker run --rm "${ARGS[@]}" --user 0 --entrypoint sh -v "$at:/gateways" "$STS_IMAGE" -c '
    rm -f /gateways/*/ready /gateways/*/environment
    for one in agentgateway agentgatewaygrpc; do printf "{}\n" > "/gateways/$one/config.yaml"; done'
  mount() { printf 'type=volume,src=%s,dst=/gateway,readonly,volume-subpath=%s' "$at" "$1"; }
  case "$1" in
    alone|lab) ;;
    agentgateway|agentgateway-hold)
      inside --name "$name" --mount "$(mount agentgateway)" -e SSL_CERT_FILE=/gateway/ca.pem "$AGENTGATEWAY" -f /gateway/config.yaml ;;
    agentgatewaygrpc)
      inside --name "$name" --mount "$(mount agentgatewaygrpc)" "$AGENTGATEWAY" -f /gateway/config.yaml ;;
    contextforge)
      inside --name "$name" --mount "$(mount contextforge)" --entrypoint sh "$CONTEXTFORGE" /gateway/wait.sh ./docker-entrypoint.sh ;;
    toolhive)
      docker run --rm "${ARGS[@]}" --user 0 --mount "type=volume,src=$at,dst=/gateway,volume-subpath=toolhive" "$SHELL_IMAGE" sh /gateway/shell.sh
      inside --name "$name" --mount "$(mount toolhive)" -e PATH=/gateway/bin --entrypoint /gateway/bin/sh "$TOOLHIVE" /gateway/wait.sh sh /gateway/toolhive.sh ;;
    envoy)
      inside --name "$name" --mount "$(mount envoy)" --entrypoint sh "$ENVOY" /gateway/wait.sh /docker-entrypoint.sh envoy -c /gateway/envoy.yaml ;;
    *) say "there is no gateway $1. There are: ${ALL[*]}"; exit 1 ;;
  esac
}

# setup/register.py fetches this itself. Its container has no git.
library() {
  python3 -B -c 'import sys; sys.path.insert(0, "../setup"); import register; print(register.fetched(register.HERE / "generated" / "library"))'
}

play() {
  local how="$1" which="$2"
  service
  LIBRARY="$(library)"
  say "$which"
  docker rm -fv "$P-assistant" "$P-driver" >/dev/null 2>&1 || true
  docker volume rm "$P-assistant" >/dev/null 2>&1 || true
  volume "$P-assistant"
  gateway "$which"
  # It waits for the driver to register it and write its configuration.
  inside --name "$P-assistant" -v "$P-assistant:/config:ro" -e RUST_LOG=info,rmcp=off,payments_assistant=debug --user 0 --entrypoint sh "$ASSISTANT_IMAGE" -c '
    until [ -f /config/assistant.json ]; do sleep 1; done; exec payments-assistant /config/assistant.json'
  inside --name "$P-driver" --user 0 --entrypoint sh -v "$PWD:/live:ro" -v "$PWD/../setup:/setup:ro" -v "$LIBRARY:/library:ro" -v "$P-assistant:/config" -v "$P-secrets:/secrets:ro" \
    -v "$P-gateways:/run/agent-gateways" -e LIVE_HOW="$how" -e LIVE_GATEWAY="$which" -e LIVE_BASE="$BASE" \
    -e LIVE_ASSISTANT="http://localhost:$ASSISTANT_PORT" "$STS_IMAGE" /live/driver.sh
  if [ "$how" = up ]; then
    until grep -q '^READY' <<< "$(docker logs "$P-driver" 2>&1)"; do
      [ -n "$(docker ps -q --filter "name=^$P-driver\$")" ] || { docker logs --tail 60 "$P-driver"; return 1; }
      sleep 2
    done
    docker logs "$P-driver" 2>&1 | sed -n '/^READY/,$p'
    return 0
  fi
  docker logs -f "$P-driver" 2>&1 | grep -v '^{"name"' || true
  [ "$(docker wait "$P-driver")" = 0 ]
}

how="${1:-}"; shift || true
case "$how" in
  down) down; docker image rm "$P-companion:local" >/dev/null 2>&1 || true ;;
  up) play up "${1:-agentgateway}" ;;
  check)
    [ "${1:-all}" = all ] && set -- "${ALL[@]}"
    failed=()
    for one in "$@"; do play check "$one" || failed+=("$one"); done
    if [ ${#failed[@]} -gt 0 ]; then say "FAILED: ${failed[*]}"; exit 1; fi
    say "passed: $*" ;;
  *) sed -n '5,14p' "$0"; exit 1 ;;
esac
