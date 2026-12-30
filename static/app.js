// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';

// Everything shown is written as text, never as HTML: a tool's answer and a
// model's words are nobody's markup.

const at = (id) => document.getElementById(id);
const NOTICES = {
  refused: 'Iya-STS refused the sign-in. If you have not said yet what this assistant may do for you, do that first, under “What you allow it”.',
  failed: 'The sign-in did not work. Try again.',
  'not-started': 'That sign-in was not started here, or it took too long. Try again.',
  unavailable: 'Iya-STS does not answer now. Try again in a moment.',
  ended: 'Your visit has ended. Sign in again to go on.'
};
const STATES = { calling: 'Working…', waiting: 'Waiting for your approval', done: 'Done', refused: 'Not done', unknown: 'Not known' };

let now = { signedIn: false };
let drawn = -1;
let timer = 0;

function element(name, text, kind) {
  const made = document.createElement(name);
  if (text) { made.textContent = text; }
  if (kind) { made.className = kind; }
  return made;
}

function link(text, href) {
  const made = element('a', text);
  made.href = href;
  made.target = '_blank';
  made.rel = 'noopener noreferrer';
  return made;
}

function value(one) {
  return typeof one === 'string' ? one : JSON.stringify(one);
}

function step(entry) {
  const row = element('li', '', 'step ' + entry.state);
  row.append(element('strong', entry.tool), ' ', element('span', STATES[entry.state], 'state'));
  const names = Object.keys(entry.arguments || {});
  if (names.length) {
    const list = element('dl');
    names.forEach((name) => list.append(element('dt', name), element('dd', value(entry.arguments[name]))));
    row.append(list);
  }
  if (entry.state === 'waiting') {
    const said = element('p', 'Nothing happens until you answer. ');
    said.append(link('Approve or refuse it at Iya-STS', now.approvals));
    row.append(said);
  }
  if (entry.note) { row.append(element('p', entry.note)); }
  return row;
}

function row(entry) {
  if (entry.kind === 'step') { return step(entry); }
  const made = element('li', '', entry.kind);
  made.append(element('span', entry.kind === 'person' ? 'You' : now.assistant, 'by'), element('p', entry.text));
  if (entry.help === 'delegations') { made.append(link('What you allow it', now.delegations)); }
  if (entry.help === 'signIn') {
    const again = element('a', 'Sign in again');
    again.href = '/sign-in';
    made.append(again);
  }
  return made;
}

function draw() {
  document.title = now.assistant;
  at('title').textContent = now.assistant;
  at('welcome').hidden = now.signedIn;
  at('chat').hidden = at('who').hidden = !now.signedIn;
  at('allow').href = now.delegations;
  if (!now.signedIn) { return; }
  at('person').textContent = now.person;
  at('send').disabled = at('new').disabled = now.busy;
  at('stop').hidden = !now.busy;
  if (now.changes !== drawn) {
    drawn = now.changes;
    at('entries').replaceChildren(...now.entries.map(row));
    window.scrollTo(0, document.body.scrollHeight);
  }
  at('suggestions').hidden = now.busy || now.entries.length > 0;
  if (!at('suggestions').children.length) {
    now.suggestions.forEach((text) => {
      const made = element('button', text);
      made.type = 'button';
      made.addEventListener('click', () => ask(text));
      at('suggestions').append(made);
    });
  }
}

function notice(name) {
  at('notice').textContent = NOTICES[name] || '';
  at('notice').hidden = !NOTICES[name];
}

async function look() {
  clearTimeout(timer);
  try {
    const was = now.signedIn;
    now = await (await fetch('/api/state')).json();
    if (was && !now.signedIn) { drawn = -1; notice('ended'); }
    draw();
  } catch (e) {
    // The server is away for a moment. The next look says.
    console.debug('state: ' + e);
  }
  // Slower where nothing is going on.
  timer = setTimeout(look, now.busy ? 1000 : 15000);
}

async function act(path, body) {
  const answer = await fetch('/api/' + path, { method: 'POST', body: body ? JSON.stringify(body) : undefined,
    headers: Object.assign({ 'X-Assistant': now.csrf }, body ? { 'Content-Type': 'application/json' } : {}) });
  if (path !== 'sign-out') { await look(); }
  return answer;
}

async function ask(text) {
  if ((await act('ask', { message: text })).ok) { at('message').value = ''; }
}

at('ask').addEventListener('submit', (event) => {
  event.preventDefault();
  if (!now.busy && at('message').value.trim()) { ask(at('message').value); }
});
at('message').addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    at('ask').requestSubmit();
  }
});
at('stop').addEventListener('click', () => act('stop'));
at('new').addEventListener('click', () => act('new'));
at('sign-out').addEventListener('click', async () => {
  const answer = await act('sign-out');
  const said = answer.ok ? await answer.json() : {};
  location.assign(said.go || '/');
});
document.addEventListener('visibilitychange', () => { if (!document.hidden) { look(); } });
notice(location.hash.slice(1));
if (location.hash) { history.replaceState(null, '', '/'); }
look();
