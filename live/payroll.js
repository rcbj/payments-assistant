// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// A payroll service for the gateways that hand the assistant's own token on
// (Envoy, and agentgateway with external authorization alone), or with none in
// front of it. The gateway asks Iya-STS about each request, the proof of the
// token's key included. This service asks, by introspection, whether the token
// still stands and is for it, and wants a payment approved, whoever asks it.
//
const http = require('http');

exports.start = async function (asked) {
  const payments = [];
  const tokens = new Set();

  async function claims(req) {
    const token = (/^(?:Bearer|DPoP) (\S+)$/i.exec(req.headers.authorization || '') || [])[1];
    if (!token) { return null; }
    const r = await fetch(asked.introspection, { method: 'POST', headers: { Authorization: 'Basic ' +
      Buffer.from(asked.client + ':' + asked.secret).toString('base64') }, body: new URLSearchParams({ token }) });
    const said = await r.json();
    const mine = said.active === true && [].concat(said.aud).join() === asked.audience;
    return mine ? Object.assign(said, { token }) : null;
  }

  function call(params, who) {
    if (params.name === 'payroll-read') { return { records: asked.exceptions }; }
    const agreed = [].concat(who.authorization_details || [])[0];
    // What was approved is what is done, and once.
    const args = params.arguments || {};
    const same = agreed && Object.keys(args).every((name) =>
      (agreed[name] === undefined ? (agreed.details || {})[name] : agreed[name]) === args[name]);
    if (params.name !== 'payroll-pay' || !same || tokens.has(who.token)) { return null; }
    tokens.add(who.token);
    payments.push(args);
    return { added: args };
  }

  const server = http.createServer(async function (req, res) {
    const send = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json' }).end(value ? JSON.stringify(value) : ''); };
    try {
      let text = '';
      for await (const chunk of req) { text += chunk; }
      const who = await claims(req);
      if (!who) { return send(401, { error: 'invalid_token' }); }
      if (req.method !== 'POST') { return send(405); }
      const message = JSON.parse(text);
      if (message.id === undefined) { return send(202); }
      let out = { error: { code: -32601, message: 'No such method.' } };
      if (message.method === 'initialize') {
        out = { result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'payroll', version: '1' } } };
      } else if (message.method === 'tools/list') {
        out = { result: { tools: asked.tools } };
      } else if (message.method === 'tools/call') {
        if (message.params.name === 'payroll-pay' && !who.authorization_details) {
          return send(403, { error: 'approval_required', message: 'A person has to approve this payment.',
            approval: { actions: ['payroll.pay'], identifier: asked.audience + 'payroll-pay' } });
        }
        const done = call(message.params, who);
        out = done ? { result: { content: [{ type: 'text', text: JSON.stringify(done) }], structuredContent: done, isError: false } }
          : { error: { code: -32001, message: 'Not permitted.' } };
      }
      return send(200, Object.assign({ jsonrpc: '2.0', id: message.id }, out));
    } catch (e) {
      console.log('the payroll service: ' + e.stack);
      return send(500);
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: server.address().port, payments };
};
