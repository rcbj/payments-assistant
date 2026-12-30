#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# In the driver's container: waits for Iya-STS, trusts the certificate chain
# it shows on this machine, has an administrator's token made as Iya-STS's own
# tests do, and starts drive.js. Node reads NODE_EXTRA_CA_CERTS only when it
# starts, so this is a script of its own.
set -eu
cd /usr/src/sts
export MOCK_STS_DIR=/usr/src/sts NODE_PATH=/usr/src/sts/node_modules:/usr/src/sts/tests/node_modules
ADMIN_API_CLIENT_SECRET="$(cat /secrets/admin)"
export ADMIN_API_CLIENT_SECRET STS_ADMIN_API_CLIENT_SECRET="$ADMIN_API_CLIENT_SECRET"
host="${LIVE_BASE#https://}"
i=0
until openssl s_client -connect "$host" -servername localhost -showcerts </dev/null 2>/dev/null |
        awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' > /tmp/ca.pem && [ -s /tmp/ca.pem ] &&
      NODE_EXTRA_CA_CERTS=/tmp/ca.pem node -e "require('https').get('$LIVE_BASE/admin-api/openapi.json',
        (r) => process.exit(r.statusCode < 500 ? 0 : 1)).on('error', () => process.exit(1))"; do
  i=$((i + 1)); [ "$i" -lt 300 ] || { echo "Iya-STS did not start"; exit 1; }
  sleep 1
done
export NODE_EXTRA_CA_CERTS=/tmp/ca.pem
STS_SPKI_PIN="$(node -e 'const c = require("crypto"); console.log(c.createHash("sha256").update(new c.X509Certificate(
  require("fs").readFileSync("/tmp/ca.pem")).publicKey.export({ type: "spki", format: "der" })).digest("base64"))')"
export STS_SPKI_PIN STS_LDAP_URL=ldap://localhost:389 WSTRUST_STS_URL="$LIVE_BASE/sts" OID4VCI_ISSUER_URL="$LIVE_BASE" \
  STS_TEST_SERVICE_URL="$LIVE_BASE" STS_COMPANION_URL=http://localhost:9700 AGENT_GATEWAYS_DIR=/run/agent-gateways \
  AGENT_GATEWAY_AGENTGATEWAY_URL=http://localhost:3000 AGENT_GATEWAY_CONTEXTFORGE_URL=http://localhost:4444 \
  AGENT_GATEWAY_TOOLHIVE_URL=http://localhost:4483 AGENT_GATEWAY_ENVOY_URL=http://localhost:3000 \
  AGENT_GATEWAY_AGENTGATEWAYGRPC_URL=http://localhost:3000 AGENT_GATEWAY_CALLBACK_HOST=localhost
STS_ADMIN_API_TOKEN="$(node tests/tools/admin-api-token.js "$LIVE_BASE")"
export STS_ADMIN_API_TOKEN CONFIG_FILE=./env/local.js LOG_LEVEL="${LOG_LEVEL:-warn}"
export NODE_OPTIONS="--require /usr/src/sts/tests/tools/attach-admin-token.js"
cd tests/protocol
exec node /live/drive.js
