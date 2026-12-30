// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// The gateways the assistant is run against. Iya-STS's own test kit sets up
// three of them. The other three are set up here, from its configurations.
//
// `door(w)` is what the assistant's configuration says of one.
//
const assert = require('assert');
const path = require('path');
const PROTOCOL = '/usr/src/sts/tests/protocol';
const kit = require(path.join(PROTOCOL, 'agent_job_kit.js'));
const files = require(path.join(PROTOCOL, 'agent_gateway_kit.js'));
const known = require(path.join(PROTOCOL, 'agent_e2e_gateways.js')).all;
const { serviceRoot } = require('/usr/src/sts/tests/tools/service_trust.js');
const payroll = require('./payroll.js');

const [lab, agentgateway, contextforge] = known;
const nothing = async function () {};
const own = (w) => ({ url: w.lab + '/model/v1', key: w.model.key });
const byToken = (w, url) => ({ url, token: true });

// The question MCP 2026-07-28 begins with. Without a rule for it Iya-STS
// refuses it, and the assistant opens a session as earlier versions do.
const discovers = (w, application) => kit.admin(w.base, '/applications/add', { application, attribute: 'appExtAuthzRule',
  value: JSON.stringify(Object.assign(JSON.parse(w.gatewayRules[0]), { rpc: 'server/discover' })) });

// One that asks Iya-STS by external authorization and hands the assistant's
// token on. The token is for the service itself, whose application says which
// question each request is.
function transparent(name, template, file) {
  return { name, tag: name.slice(0, 3), title: name, asksByEnvoy: true,
    can: Object.assign({}, agentgateway.can, { model: false, modelTakesToken: false }),
    overrides: agentgateway.overrides, connect: nothing, close: nothing, direct: true,
    toolName: (service, tool) => tool,
    setUp: async function (w) {
      const service = w.services.payroll;
      w.own = await payroll.start({ introspection: w.metadata.introspection_endpoint, client: service.client,
        secret: w.secretOf(service.client), audience: service.audience, tools: w.toolList, exceptions: w.exceptions });
      const at = { application: service.client, attribute: 'appExtAuthzRule' };
      for (const text of w.gatewayRules) {
        await kit.admin(w.base, '/applications/add', Object.assign({ value: text }, at));
      }
      await discovers(w, service.client);
      // Its certificate asks about one application, which is the service's here.
      const pep = { application: 'e2e-pep-' + w.stamp, attribute: 'appAuthzenApplication' };
      await kit.admin(w.base, '/applications/remove', Object.assign({ value: w.gatewayApp }, pep));
      await kit.admin(w.base, '/applications/add', Object.assign({ value: service.client }, pep));
      files.place(name, 'ca.pem', await serviceRoot(w.root));
      files.place(name, 'gateway.crt', w.pep.certPem);
      files.place(name, 'gateway.key', w.pep.keyPem);
      const sts = new URL(w.root);
      files.place(name, file, files.template(template, { STS_HOST: sts.hostname, STS_PORT: sts.port, RELAY_HOST: 'localhost', RELAY_PORT: '1',
        TOOLS_HOST: 'localhost', TOOLS_PORT: String(w.own.port) }));
      if (name === 'envoy') { files.start(name, {}); }
      await files.until(name + ' answers', 90, async () => (await kit.call('POST', 'http://localhost:3000/payroll/mcp',
        { jsonrpc: '2.0', id: 1, method: 'ping' })).status === 401);
    },
    door: (w) => ({ url: 'http://localhost:3000/payroll/mcp', scheme: 'DPoP', prefix: '', audience: w.services.payroll.audience, model: own(w) }),
    paid: async (w) => w.own.payments };
}

// No gateway: the payroll service itself, with the assistant registered by
// setup/register.py as an administrator would, and not by the kit.
const alone = { name: 'alone', tag: 'own', title: 'No gateway, registered by setup/register.py', registers: true, direct: true,
  can: Object.assign({}, agentgateway.can, { model: false, modelTakesToken: false }), overrides: agentgateway.overrides,
  connect: nothing, close: nothing, setUp: nothing, toolName: (service, tool) => tool,
  paid: async (w) => w.own.payments };

const toolhive = { name: 'toolhive', tag: 'th', title: 'ToolHive', can: Object.assign({}, contextforge.can, { model: false, modelTakesToken: false }),
  // It reads RSA and elliptic-curve signatures, and sends its secret by Basic.
  overrides: { 'keys.signingAlgorithms': 'RS256,ES256' },
  clientFields: () => ({ oauthTokenEndpointAuthMethod: 'client_secret_basic' }),
  connect: nothing, close: nothing,
  toolName: (service, tool) => service.name + '-' + tool,
  setUp: async function (w) {
    const service = w.services.payroll;
    const text = files.template('toolhive.yaml', { SERVER: 'payroll', TOOLS_URL: service.url, ISSUER: w.base + '/' + w.spec.exchangesAt,
      TOKEN_ENDPOINT: w.base + '/' + w.spec.exchangesAt + '/oauth2/token', CLIENT: w.gatewayClient, GATEWAY_AUDIENCE: w.audience,
      AUDIENCE: service.audience, SCOPE: w.permissions(service.audience, w.scopes).join('", "') });
    files.place('toolhive', 'ca.pem', await serviceRoot(w.root));
    // Its start script runs two. The second has nothing to do here.
    files.place('toolhive', 'docs.yaml', text);
    files.place('toolhive', 'calendar.yaml', text);
    files.start('toolhive', { SSL_CERT_FILE: '/gateway/ca.pem', TOOLHIVE_REALM_SECRET: w.secretOf(w.gatewayClient) });
    await files.until('toolhive answers', 90, async () => (await kit.call('POST', 'http://localhost:4483/mcp',
      { jsonrpc: '2.0', id: 1, method: 'ping' })).status === 401);
  },
  door: (w) => ({ url: 'http://localhost:4483/mcp', scheme: 'Bearer', prefix: 'payroll-', model: own(w) }) };

// The kit's own three, with what the assistant has to be told of each.
function kits(adapter, more) {
  return Object.assign(Object.create(adapter), adapter, more);
}

// Every gateway that exchanges does so at the payroll service's own
// authorization server, and the assistant gets its token for the gateway there
// by an identity assertion (ID-JAG): Iya-STS issues a token on a person's
// approval for the service the call is at and no other, unless that server
// answers for both. Through one that hands the token on, the assistant
// exchanges for the service itself (RFC 8693).
const exchangesAt = 'payroll-as';

exports.gateways = {
  alone,
  lab: kits(lab, { exchangesAt, door: (w) => ({ url: w.lab + '/mcp', scheme: 'DPoP', prefix: 'payroll-', model: byToken(w, w.lab + '/ai/v1') }) }),
  agentgateway: kits(agentgateway, { exchangesAt,
    door: (w) => ({ url: 'http://localhost:3000/payroll/mcp', scheme: 'DPoP', prefix: '', model: byToken(w, 'http://localhost:4000/v1') }) }),
  // The same, where Iya-STS asks the person as soon as the call arrives, and
  // the call waits at the gateway. The service gets the ordinary token then, so
  // the operation has another name than the scope, and the scope a class of its
  // own: one that needs an approval is in no token without it.
  'agentgateway-hold': kits(agentgateway, { exchangesAt, pays: 'pay', classes: ['payroll.pay=read'],
    overrides: Object.assign({ 'authzen.extAuthzHoldCalls': true }, agentgateway.overrides), setUp: async function (w) {
      await discovers(w, w.gatewayApp);
      await agentgateway.setUp(w);
    },
    door: (w) => ({ url: 'http://localhost:3000/payroll/mcp', scheme: 'DPoP', prefix: '', model: byToken(w, 'http://localhost:4000/v1') }) }),
  contextforge: kits(contextforge, { exchangesAt, door: (w) => ({ url: contextforge.place(w, w.services.payroll).url, scheme: 'Bearer', prefix: 'payroll-',
    headers: ['authorization', 'x-gateway-authorization'], model: byToken(w, 'http://localhost:4444/v1') }) }),
  toolhive: Object.assign(toolhive, { exchangesAt }),
  envoy: transparent('envoy', 'envoy.yaml', 'envoy.yaml'),
  agentgatewaygrpc: transparent('agentgatewaygrpc', 'agentgateway-grpc.yaml', 'config.yaml')
};
