'use strict';
// The fixes in a sending service's own words (src/platform-setup.js):
// the name of the setting and where it lives, read from the service's
// documentation, used only when the service is named with high confidence.
const test = require('node:test');
const assert = require('node:assert');
const S = require('../scripts/sentences.js');
const { HA, fixture } = require('./load.js');

const fixes = (name) => { const c = S.CASES.find(x => x[0].startsWith('setup names: ' + name)); return S.run(c[0], c[1]).fixes; };

test('setup names: every entry has a name, a place, a source, and a known return path kind', () => {
  const P = HA.platformSetup;
  for (const [n, x] of Object.entries(P.SETUP)) {
    assert.ok(x.dkim && x.where, n);
    assert.match(S.SETUP_SOURCES[n] || '', /^https:\/\//, n + ' has a source');
    assert.ok(x.rp === null || ['same', 'separate', 'support', 'addon', 'none'].includes(x.rp.kind), n);
    if (x.rp && ['separate', 'support', 'addon'].includes(x.rp.kind)) assert.ok(x.rp.term, n + ' names the setting');
  }
  assert.equal(P.of('constructor'), null);
  assert.equal(P.of('Nobody Mail'), null);
});

test('setup names: the DKIM fix names the setting and where it lives', () => {
  const f = fixes('SendGrid');
  assert.match(f[0].technical, /SendGrid calls it Domain Authentication, under Settings, then Sender Authentication\.$/);
  assert.match(f[0].plain, /SendGrid calls this Domain Authentication\. Look under Settings, then Sender Authentication\.$/);
  assert.match(fixes('Mailjet')[0].technical, /^Turn on DKIM signing.*Mailjet calls it SPF\/DKIM Authentication/);
});

test('setup names: where one setup covers the return path, no second step is asked', () => {
  const f = fixes('SendGrid');
  assert.equal(f.length, 2);
  assert.match(f[1].technical, /the Domain Authentication setup also sets the Return-Path \(bounce\) domain under shop\.example/);
  assert.match(f[1].plain, /no second step/);
  assert.match(fixes('Klaviyo')[0].plain, /finish the branded sending domain setup at Klaviyo, which also sets the return address/);
});

test('setup names: a separate, support, or paid return path setting is named as the service names it', () => {
  assert.match(fixes('Amazon SES')[1].technical, /Amazon SES calls it custom MAIL FROM domain, on the same domain page\.$/);
  assert.match(fixes('Mailjet')[1].technical, /calls it custom Return-Path, and its support team turns it on\.$/);
  assert.match(fixes('HubSpot')[1].plain, /At HubSpot that needs a dedicated IP or the transactional email add-on\.$/);
  assert.match(fixes('Postmark')[0].plain, /\(Postmark calls it custom Return-Path\.\)$/);
});

test('setup names: a service with no custom return path is not told to set one', () => {
  const f = fixes('Constant Contact');
  assert.equal(f.length, 1);
  assert.match(f[0].technical, /keeps its own domain in the Return-Path and offers no custom one/);
  assert.doesNotMatch(f.map(x => x.plain).join(' '), /custom return/);
});

test('setup names: below high confidence, or with no entry, the fix stays generic', () => {
  const text = fixture('esp-unaligned.txt');
  const r = HA.analyze(text);
  assert.notEqual(r.decoded.platform.confidence, 'high');
  assert.doesNotMatch(r.finding.fixes.map(x => x.technical).join(' '), / calls it /);
});
