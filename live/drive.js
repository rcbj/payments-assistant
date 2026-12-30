// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// One gateway's scenario, as the people in it play it: an administrator
// registers the assistant, Alice says on the portal what it may do, signs in
// to its page in a browser, asks, approves and refuses. What is checked is
// what Alice sees and what reached the payroll service.
//
// Iya-STS's own test kit makes the realm, the people and the gateway.
//
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const PROTOCOL = '/usr/src/sts/tests/protocol';
const kit = require(path.join(PROTOCOL, 'agent_job_kit.js'));
const worlds = require(path.join(PROTOCOL, 'agent_e2e_world.js'));
const payrollAs = require(path.join(PROTOCOL, 'agent_e2e_payroll_as.js'));
const { gateways } = require('./gateways.js');
const payroll = require('./payroll.js');

const ROOT = process.env.LIVE_BASE;
const HERE = process.env.LIVE_ASSISTANT;
const UP = process.env.LIVE_HOW === 'up';
const TASK = 'Summarize this week\'s payroll exceptions.';
const PAY = 'Pay Acme for invoice 1042.';
const BILL = { payee: 'Acme Ltd', amount: '100.00', currency: 'USD', invoice: '1042' };
const LATER = 'Pay Acme for invoice 1043.';
const FOUND = 'Two overtime entries lack a manager\'s approval.';
const text = { type: 'string' };
const NOTHING = { type: 'object', properties: {}, additionalProperties: false };
const PAYMENT = { type: 'object', additionalProperties: false, required: Object.keys(BILL),
  properties: { payee: text, amount: text, currency: text, invoice: text } };
const tools = (pay) => [
  { name: 'payroll-read', description: 'Reads this week\'s payroll exceptions.', scope: 'payroll.read', operation: 'payroll.read',
    collection: 'exceptions', inputSchema: NOTHING },
  { name: 'payroll-pay', description: 'Pays a bill.', scope: 'payroll.pay', operation: pay, gatewayAsks: true, effect: 'append',
    collection: 'payments', inputSchema: PAYMENT }];
const EXCEPTIONS = [{ id: 'ex-1', text: FOUND }];

let checks = 0;
let made = null;
function check(what, ok, shown) {
  assert.ok(ok, what + '\n    ' + JSON.stringify(shown === undefined ? null : shown).slice(0, 3000));
  checks += 1;
  console.log('  ok  ' + what);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const add = (w, application, attribute, value) => kit.admin(w.base, '/applications/add', { application, attribute, value });
const set = (w, application, attribute, value) => kit.admin(w.base, '/applications/set', { application, attribute, value });

function find(value, name) {
  if (!value || typeof value !== 'object') { return undefined; }
  if (value[name] !== undefined && value[name] !== null) { return value[name]; }
  return Object.values(value).map((one) => find(one, name)).find((one) => one !== undefined);
}

// The id of the host a client is.
function hostOf(value, client) {
  if (!value || typeof value !== 'object') { return ''; }
  if (value.clientId === client && value.id) { return value.id; }
  return Object.values(value).map((one) => hostOf(one, client)).find(Boolean) || '';
}

async function application(w, id) {
  return (await kit.call('GET', w.base + '/admin-api/applications?application=' + encodeURIComponent(id))).json;
}

// The assistant's client is the companion's already. This program gets a key of
// its own on it.
async function assistantKey(w) {
  const client = w.agents.assistant.client;
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const kid = crypto.randomUUID();
  const held = JSON.parse([].concat(find(await application(w, client), 'oauthJwks'))[0]);
  held.keys.push(Object.assign(pair.publicKey.export({ format: 'jwk' }), { kid, use: 'sig', alg: 'ES256' }));
  await set(w, client, 'oauthJwks', JSON.stringify(held));
  return JSON.stringify(Object.assign(pair.privateKey.export({ format: 'jwk' }), { kid, alg: 'ES256' }));
}

// The client Alice signs in with. The payroll service's own authorization
// server takes an identity assertion the assistant's client is issued on her
// ID token, so there one client does both. Where the assistant exchanges her
// access token itself, it is an application beside the agent's own client.
// Answers its part of the library's configuration.
async function signInClient(w, one) {
  const client = w.web;
  await add(w, client, 'oauthRedirectUri', HERE + '/callback');
  await add(w, client, 'oauthPostLogoutRedirectUri', HERE + '/');
  await add(w, client, 'oauthGrantType', 'refresh_token');
  await add(w, client, 'oauthAllowedScope', 'offline_access');
  await set(w, client, 'oauthIdTokenSignedResponseAlg', 'RS256');
  if (!one) {
    write('client-secret', w.secretOf(client));
    return { clientId: client, tokenEndpointAuthMethod: 'client_secret_post', clientSecret: 'file:client-secret', resource: w.site };
  }
  return { clientId: client, tokenEndpointAuthMethod: 'private_key_jwt', privateKey: 'file:key.json', privateKeyAlg: 'ES256',
    resource: w.metadata.issuer + '/resource' };
}

// The payroll service's own authorization server, set up as Iya-STS's
// tutorial does. It is told the name of a gateway its own list has.
async function resourceServer(w) {
  const quiet = async (what, probe) => probe();
  const { ras } = await payrollAs.atPayrollAs({ world: w, base: w.base, agents: w.agents, people: w.people, services: w.services,
    gateway: { name: 'lab', title: w.gateway && w.gateway.title }, check: quiet, notCovered: () => {} }, '');
  return ras.issuer;
}

function configuration(w, gateway, server) {
  const at = gateway.door(w);
  const audience = at.audience || w.audience;
  const scope = (name) => w.permissions(audience, [name])[0];
  const door = { authorizationServer: server, resource: audience, scheme: at.scheme, tokenHeaders: at.headers || ['authorization'] };
  const model = { api: 'chat-completions', url: at.model.url, name: w.model.name };
  if (at.model.token) { model.access = { door, scope: scope('payroll.read') }; } else { model.keyFile = 'model-key'; }
  return { name: 'Payments assistant', listen: '0.0.0.0:' + new URL(HERE).port, publicUrl: HERE, oidc: 'oidc.json',
    agentClient: server ? undefined : { clientId: w.agents.assistant.client, keyFile: 'key.json' },
    approvalsUrl: w.base + '/portal/agent-approvals', delegationsUrl: w.base + '/portal/agent-delegations',
    instructions: 'You help with payroll: you read its exceptions and pay its bills.', suggestions: [TASK, PAY], model,
    services: [{ name: 'payroll', url: at.url, door, listScope: scope('payroll.read'), toolPrefix: at.prefix, tools: {
      'payroll-read': { scope: scope('payroll.read') },
      'payroll-pay': { scope: scope('payroll.pay'), approval: gateway.pays || 'payroll.pay' } } }] };
}

function write(name, value) {
  fs.writeFileSync('/config/' + name + '.new', typeof value === 'string' ? value : JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync('/config/' + name + '.new', '/config/' + name);
}

// The assistant registered as its README says, with the payroll service on this
// machine and the stand-in model.
async function registered(w) {
  const service = { introspection: w.metadata.introspection_endpoint, tools: w.toolList, exceptions: w.exceptions };
  w.own = await payroll.start(service);
  const said = JSON.parse(fs.readFileSync('/setup/assistant.json', 'utf8'));
  Object.assign(said, { publicUrl: HERE, listen: '0.0.0.0:' + new URL(HERE).port,
    model: { api: 'chat-completions', url: w.lab + '/model/v1', name: w.model.name, keyFile: 'model-key' } });
  said.services[0].url = 'http://127.0.0.1:' + w.own.port + '/mcp';
  fs.writeFileSync('/tmp/assistant.json', JSON.stringify(said));
  const agent = JSON.parse(fs.readFileSync('/setup/payments-assistant.json', 'utf8'));
  const run = () => execFileSync('python3', ['-B', '/setup/register.py', '--library', '/library', '--idp', w.base, '--owner',
    w.people.alice.username, '--assistant', '/tmp/assistant.json', '--out', '/config'], { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' });
  write('model-key', w.model.key);
  const told = run();
  const made = JSON.parse(fs.readFileSync('/config/service.json', 'utf8'));
  Object.assign(service, { client: agent.service.clientId, secret: fs.readFileSync('/config/service-secret', 'utf8').trim(), audience: made.resource });
  const hosts = (await kit.call('GET', w.base + '/admin-api/agent-hosts')).json;
  const urn = 'urn:uuid:' + made.agentId;
  w.agents.assistant = { name: 'assistant', client: 'payments-assistant', urn, host: hostOf(hosts, 'payments-assistant') };
  assert.ok(told.includes(w.base + '/portal/agent-delegations?agent=' + made.agentId), told);
  const { scopes, audiences, resources, operations } = made.delegation;
  return { again: run, terms: { agent: urn, scopes, audiences, resources, operations, expiresInDays: 1 } };
}

// What Alice enters on the portal to let it work for her.
function grant(w, gateway, names, operations) {
  const audiences = Array.from(new Set([w.audience, w.services.payroll.audience]));
  const own = audiences.concat(w.metadata.issuer + '/resource');
  return { agent: w.agents.assistant.urn, scopes: w.permissions(audiences, names).concat('openid'), audiences: own, resources: own,
    operations: [worlds.SEEING].concat(operations), expiresInDays: 1, depth: 2 };
}

// Alice's browser, at the assistant's page.
function page(alice) {
  const state = () => alice.script('return fetch("/api/state").then((r) => r.json());');
  const go = () => alice.at(HERE + '/');
  const until = async function (what, probe, seconds) {
    const end = Date.now() + (seconds || 60) * 1000;
    let last;
    while (Date.now() < end) {
      last = await state();
      if (probe(last)) { return last; }
      await sleep(300);
    }
    throw new Error(what + ': ' + JSON.stringify(last).slice(0, 3000));
  };
  return { state, go, until,
    signIn: async function () {
      const at = await alice.visit(HERE + '/sign-in', HERE + '/');
      await sleep(500);
      return { at, state: await state(), shown: await alice.script('return document.body.innerText;') };
    },
    ask: async function (message) {
      await go();
      await until('the page is ready', (one) => one.signedIn && !one.busy);
      const before = (await state()).entries.length;
      await alice.until('the message is sent', () => alice.script('const m = document.querySelector("#message"); if (m.offsetParent === null) ' +
        '{ return false; } m.value = arguments[0]; document.querySelector("#send").click(); return true;', message));
      await until('it began', (one) => one.entries.length > before);
      return before;
    },
    // What it did with the last message, once it is done with it.
    done: async (before) => (await until('it ends', (one) => !one.busy, 120)).entries.slice(before) };
}

async function main() {
  const gateway = gateways[process.env.LIVE_GATEWAY];
  const PAYS = gateway.pays || 'payroll.pay';
  const TOOLS = tools(PAYS);
  const state = {};
  const spec = { title: 'Payments assistant', people: ['alice'], agents: ['assistant'], exchangesAt: gateway.exchangesAt,
    signsInAs: gateway.exchangesAt ? 'assistant' : '',
    classes: ['payroll.read=read', PAYS + '=consequential'].concat(gateway.classes || []),
    services: [{ name: 'payroll', tools: TOOLS, records: { exceptions: EXCEPTIONS, payments: [] } }],
    rules: [{ when: TASK, calls: [{ tool: 'payroll-read', arguments: {} }], say: 'This week: {results}' },
      { when: PAY, calls: [{ tool: 'payroll-pay', arguments: BILL }], say: '{results}' },
      { when: LATER, calls: [{ tool: 'payroll-pay', arguments: Object.assign({}, BILL, { invoice: '1043' }) }], say: '{results}' }] };
  const w = made = await worlds.make(ROOT, spec, gateway, state);
  Object.assign(w, { exceptions: EXCEPTIONS, toolList: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
  let server = '';
  let client = {};
  let registration = null;
  if (gateway.registers) {
    registration = await registered(w);
    check('setup/register.py registers it, and says what Alice is to allow', !!w.agents.assistant.host);
  } else {
    await w.register('assistant', { displayName: 'Payments assistant', purpose: 'Reads payroll exceptions and pays bills', owner: 'alice', sponsor: 'alice' });
    server = gateway.exchangesAt ? await resourceServer(w) : '';
    write('key.json', await assistantKey(w));
    client = await signInClient(w, !!server);
  }
  await gateway.setUp(w);
  const alice = w.people.alice;
  const ui = page(alice);

  const say = async (names) => alice.grant(registration ? registration.terms : grant(w, gateway, names, ['payroll.read', PAYS]));
  const both = ['payroll.read', 'payroll.pay'];
  // ContextForge makes its virtual server from what an agent's first call
  // listed, so there it has to work once before the assistant has an address.
  let given = '';
  if (gateway.connect.length || gateway.name === 'contextforge') {
    given = await say(both);
    w.grants.assistant = { scopes: both, person: 'alice' };
    await gateway.connect(w, 'alice', 'assistant', ['payroll']);
  }
  if (!registration) {
    write('model-key', w.model.key);
    write('ca.pem', fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS, 'utf8'));
    write('oidc.json', Object.assign({ issuer: w.metadata.issuer, metadataUrl: w.base + '/.well-known/openid-configuration',
      redirectUri: HERE + '/callback', postLogoutRedirectUri: HERE + '/', scopes: 'openid offline_access', tlsCa: 'ca.pem', signals: false, par: 'never', dpopAlg: 'ES384' }, client));
    write('assistant.json', configuration(w, gateway, server));
  }
  for (let i = 0; ; i += 1) {
    const up = await fetch(HERE + '/healthz').then((r) => r.ok, () => false);
    if (up) { break; }
    assert.ok(i < 60, 'the assistant did not start');
    await sleep(1000);
  }
  if (UP) {
    given = given || await say(both);
    console.log(['READY: ' + gateway.title, '  the assistant   ' + HERE, '  Alice           ' + alice.username + ' (any password)',
      '  approvals       ' + w.base + '/portal/agent-approvals', '  what she allows ' + w.base + '/portal/agent-delegations',
      '  administrator   ' + w.people.admin.username + ' at ' + w.base + '/admin',
      '  The model is a stand-in and knows two requests:', '    ' + TASK, '    ' + PAY].join('\n'));
    await new Promise(() => setInterval(() => {}, 1 << 30));
  }

  if (!given) {
    const first = await ui.signIn();
    if (server || registration) {
      check('before Alice allows it anything, it cannot sign her in, and says what to do', !first.state.signedIn &&
        /refused the sign-in/.test(first.shown), first);
    } else {
      const nothing = await ui.done(await ui.ask(TASK));
      check('before Alice allows it anything, it can do nothing, and says where to allow it',
        nothing.some((one) => one.help === 'delegations') && !nothing.some((one) => one.state === 'done'), nothing);
    }
    given = await say(both);
  }
  if (registration) {
    registration.again();
    check('registered again, it is as it was, with the details of a payment checked too', true);
  }
  const signed = await ui.signIn();
  check('Alice signs in to its page', signed.state.signedIn, signed);

  const paid = async function () {
    if (w.own) { return w.own.payments.slice(); }
    w.seen = (w.seen || []).concat((await w.arrived()).filter((one) => one.party === 'service:payroll' && one.tool === 'payroll-pay' && one.ok));
    return w.seen.map((one) => one.arguments);
  };

  let from = await ui.ask(TASK);
  let did = await ui.done(from);
  check('it reads payroll through the gateway and answers', did.some((one) => one.kind === 'step' && one.state === 'done') &&
    did.some((one) => one.kind === 'assistant' && one.text.includes(FOUND)), did);

  const waiting = async function (wanted) {
    from = await ui.ask(wanted);
    const at = await ui.until('a call waits', (one) => !one.busy || one.entries.slice(from).some((row) => row.state === 'waiting'));
    return at.entries.slice(from).find((row) => row.state === 'waiting') || at.entries.slice(from);
  };
  const waits = await waiting(PAY);
  check('a payment waits for her, and its page says so', waits.state === 'waiting', waits);
  check('nothing is paid meanwhile', (await paid()).length === 0, await paid());
  const shown = await alice.answer('', 'approve');
  check('Iya-STS showed her the payee, the amount and the invoice', [BILL.payee, '100.00', 'USD', '1042'].every((one) => shown.includes(one)), shown);
  await ui.go();
  did = await ui.done(from);
  check('approved, it is done', did.some((one) => one.state === 'done'), did);
  assert.deepStrictEqual(await paid(), [BILL]);
  check('Acme is paid exactly once, with what she approved', true);

  const again = await waiting(PAY);
  check('the same payment asked for again waits for her again', again.state === 'waiting', again);
  await alice.answer('', 'deny');
  await ui.go();
  did = await ui.done(from);
  check('she refuses, and it says it was not done', did.some((one) => one.state === 'refused') && !did.some((one) => one.state === 'done'), did);
  check('nobody is paid a second time', (await paid()).length === 1, await paid());

  await waiting(LATER);
  await ui.go();
  await alice.until('Stop is pressed', () => alice.script('const s = document.querySelector("#stop"); if (s.hidden) { return false; } s.click(); return true;'));
  did = await ui.done(from);
  check('she can stop what waits', did.some((one) => one.state === 'refused') && (await paid()).length === 1, did);

  // Her work with it goes on where the hold ends. What it had is over.
  const hold = await kit.hold(w.base, alice.dn, w.agents.assistant.host);
  did = await ui.done(await ui.ask(TASK));
  check('on hold, it does nothing for her', !did.some((one) => one.state === 'done') && did.some((one) => one.kind === 'problem' || one.state === 'refused'), did);
  await kit.admin(w.base, '/agent-holds/restore', { holdId: hold });
  await ui.signIn();
  did = await ui.done(await ui.ask(TASK));
  check('released, it works again', did.some((one) => one.state === 'done'), did);

  await alice.delegation(given, 'revoke');
  did = await ui.done(await ui.ask(TASK));
  check('once she takes back what she allowed, it does nothing', !did.some((one) => one.state === 'done') &&
    did.some((one) => one.kind === 'problem' || one.state === 'refused'), did);
  const everything = JSON.stringify(await ui.state());
  check('no token is ever in its page', !everything.includes('eyJ'), everything);

  await alice.until('Sign out is pressed', () => alice.script('document.querySelector("#sign-out").click(); return true;'));
  await sleep(1500);
  await ui.go();
  check('she signs out', !(await ui.state()).signedIn);
  await gateway.close(w);
  await w.close(null);
  console.log('PASSED ' + process.env.LIVE_GATEWAY + ': ' + checks + ' checks');
  process.exit(0);
}

main().catch(async function (e) {
  // What reached the companion's services, which says how far a call came.
  const rows = made ? await made.arrived().catch(() => []) : [];
  rows.slice(-12).forEach((one) => console.log('  came: ' + JSON.stringify([one.at, one.party, one.asked, one.tool, one.ok, one.why,
    (one.claims || {}).client_id, (one.claims || {}).scope, (one.claims || {}).operations])));
  console.log('FAILED ' + process.env.LIVE_GATEWAY + ' after ' + checks + ' checks: ' + ((e && e.stack) || e));
  process.exit(1);
});
