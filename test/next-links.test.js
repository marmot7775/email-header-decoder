'use strict';
// The links from one message to the whole domain: the dns-audit.com audit
// and the Sendermap lookup, opened with the From domain.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HA, fixture } = require('./load.js');

const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
const msg = (from, extra) => ['Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1; ' + DATE,
  'Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=b@shop.example; dmarc=pass header.from=shop.example'].concat(extra || [], ['From: ' + from, 'Date: ' + DATE]).join('\n') + '\n';

test('a normal From domain gets both links, with the domain as the only parameter', () => {
  const n = HA.analyze(msg('Shop <orders@Shop.Example>')).finding.next;
  assert.deepEqual([n.domain, n.audit, n.map], ['shop.example', 'https://dns-audit.com/?d=shop.example', 'https://sendermap.dns-audit.com/?d=shop.example']);
  assert.match(n.intro.plain, /These headers show one message\. A domain check reads every email setting for shop\.example/);
});

test('an internationalized From domain goes in its ASCII form', () => {
  const n = HA.analyze(msg('news@bücher.example')).finding.next;
  assert.equal(n.audit, 'https://dns-audit.com/?d=xn--bcher-kva.example');
});

test('no links for a mailbox provider, a domain that cannot exist, two From fields, or no From', () => {
  assert.equal(HA.analyze(msg('pat@gmail.com')).finding.next, null);
  assert.equal(HA.analyze(msg('pat@outlook.com')).finding.next, null);
  assert.equal(HA.analyze(msg('alerts@𝐛𝐚𝐧𝐤.example')).finding.next, null, 'look-alike letters');
  assert.equal(HA.analyze(msg('alerts@ba​nk.example')).finding.next, null, 'a hidden character');
  assert.equal(HA.analyze(msg('a@shop.example', ['From: b@other.example'])).finding.next, null);
  assert.equal(HA.analyze('Subject: x\nDate: ' + DATE + '\n').finding.next || null, null);
  assert.equal(HA.analyze(msg('root@localhost')).finding.next, null, 'a single label is not a domain to audit');
});

test('nothing but the domain reaches a link, whatever the address holds', () => {
  for (const f of fs.readdirSync(path.join(__dirname, 'fixtures'))) {
    const fnd = HA.analyze(fixture(f)).finding;
    if (!fnd || !fnd.next) continue;
    for (const u of [fnd.next.audit, fnd.next.map]) assert.match(u, /^https:\/\/(sendermap\.)?dns-audit\.com\/\?d=[a-z0-9.-]+$/, f + ' ' + u);
  }
});

test('page: the links are drawn from the finding, never for a sample, and open in a new tab without an opener', () => {
  const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
  assert.match(app, /if \(f\.next && !sample\) \{/);
  assert.equal(app.split('target="_blank" rel="noopener"').length - 1, 2);
  // The build accepts the Sendermap host and still refuses others
  const { linkAllowed } = require('../build.js');
  if (linkAllowed) {
    assert.ok(linkAllowed('https://sendermap.dns-audit.com/?d=shop.example'));
    assert.ok(!linkAllowed('https://sendermap.dns-audit.com.evil.example/?d=shop.example'));
  }
});
