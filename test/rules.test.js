'use strict';
// The bulk sender rules card: one message set beside the published
// sender rules of Google, Yahoo, and Microsoft's Outlook.com, row by row.
const test = require('node:test');
const assert = require('node:assert');
const S = require('../scripts/sentences.js');
const { HA } = require('./load.js');

const of = (name) => { const c = S.CASES.find(x => x[0] === name); return S.run(c[0], c[1], c[2], c[3]).rules; };
const row = (r, key) => r.rows.find(x => x.key === key);
const states = (r) => Object.fromEntries(r.rows.map(x => [x.key, x.state]));

test('rules: eight rows in a fixed order, each with a label, a word, and a sentence', () => {
  const r = of('rules: every rule is met');
  assert.deepEqual(r.rows.map(x => x.key), ['spf', 'dkim', 'record', 'match', 'unsub', 'tls', 'ptr', 'msgid']);
  for (const x of r.rows) {
    assert.equal(x.label, HA.finding.RULES_UI[x.key]);
    assert.ok(x.word && x.line.plain && x.line.technical);
    assert.equal(x.line.state, x.state);
  }
});

test('rules: a message that meets every rule says yes, as far as the headers show', () => {
  const r = of('rules: every rule is met');
  assert.equal(r.state, 'pass');
  assert.ok(r.rows.every(x => x.state === 'pass'));
  assert.match(r.answer.plain, /^Yes, as far as the headers show\.$/);
  assert.match(row(r, 'ptr').line.technical, /recorded iprev=pass for 203\.0\.113\.90/);
  assert.match(row(r, 'tls').line.technical, /encrypted \(with ESMTPS\)/);
});

test('rules: one-click unsubscribe counts only when a passing signature covers it', () => {
  const r = of('rules: one-click unsubscribe the signature does not cover');
  assert.equal(row(r, 'unsub').state, 'caveat');
  assert.equal(r.state, 'caveat');
  assert.match(r.answer.plain, /^Not fully\. Mail sent this way falls short on one of eight rules\. The headers can't show one of the eight\.$/);
  assert.match(r.answer.technical, /One-click unsubscribe/);
  assert.equal(row(of('rules: unsubscribe by email only, and no DMARC record'), 'unsub').state, 'caveat');
});

test('rules: no unsubscribe field is not a failure, because the headers do not say what kind of mail this is', () => {
  const x = row(of('pass by both'), 'unsub');
  assert.equal(x.state, 'unknown');
  assert.match(x.line.technical, /marketing and subscribed messages.*personal or transactional message needs none/);
});

test('rules: each rule that falls short is named, and none is scored', () => {
  const r = of('rules: nothing passes, sent unencrypted, no server name, no message ID');
  assert.deepEqual(states(r), { spf: 'fail', dkim: 'fail', record: 'pass', match: 'fail', unsub: 'unknown', tls: 'fail', ptr: 'fail', msgid: 'fail' });
  assert.equal(r.state, 'fail');
  assert.match(r.answer.plain, /^No\. Mail sent this way falls short on six of eight rules\./);
  assert.ok(!/score|%/.test(r.answer.plain));
});

test('rules: no DMARC record falls short, and a record of p=none meets the rule', () => {
  const r = of('rules: unsubscribe by email only, and no DMARC record');
  assert.equal(row(r, 'record').state, 'fail');
  assert.equal(row(r, 'match').state, 'pass', 'the identifiers still match');
  assert.match(row(of('rules: every rule is met'), 'record').line.technical, /\(p=none\)\. The rule asks for p=none or stronger/);
});

test('rules: a temporary error is not checked, not a failure', () => {
  assert.equal(row(of('fail with SPF temperror'), 'spf').state, 'unknown');
  assert.equal(row(of('fail with DKIM temperror'), 'dkim').state, 'unknown');
  assert.equal(row(of('dmarc temperror'), 'record').state, 'unknown');
});

test('rules: reverse DNS comes from the DNS settings lookup when the receiver recorded none', () => {
  const ok = row(of('record check: brand logo set up with a certificate, server name matches'), 'ptr');
  assert.equal(ok.state, 'pass');
  assert.match(ok.line.plain, /^Looked up today\./);
  const none = row(of('record check: server has no name'), 'ptr');
  assert.equal(none.state, 'fail');
  assert.equal(row(of('record check: server name lookup got no answer'), 'ptr').state, 'unknown');
  assert.equal(row(of('pass by both'), 'ptr').state, 'unknown');
});

test('rules: Microsoft is credited only with the rules its page states', () => {
  const r = of('rules: every rule is met');
  assert.match(row(r, 'tls').line.technical, /Yahoo's and Microsoft's pages do not mention it/);
  assert.match(row(r, 'ptr').line.technical, /Microsoft's page does not mention it/);
  assert.match(r.scope.technical, /Yahoo gives no number/);
  assert.match(r.outside.technical, /0\.3%.*within two days \(Yahoo\)/);
});

test('rules: not written where the last server is not the sender\'s, or the message may be forged', () => {
  for (const n of ['forwarded with arc=pass', 'fail through a mailing list', 'display name impersonation', 'no Authentication-Results', 'no Received', 'two From fields', 'pass reported with DKIM nothing backs', 'fail with a hidden character in the From domain', 'rules: not written for a mailbox provider\'s own domain, so the delivery line speaks'])
    assert.equal(of(n), null, n);
});
