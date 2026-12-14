'use strict';
// The sending platforms taken from Sendermap's catalog
// (src/platform-catalog.js, written by scripts/platforms-import.js).
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');

const DATE = 'Mon, 14 Dec 2026 09:14:00 +0000';
// A message from shop.example with the Return-Path, DKIM d= and first relay given.
function msg(o) {
  return ['Return-Path: <b-1@' + (o.rp || 'shop.example') + '>',
    'Received: from ' + (o.relay || 'o1.sender.example') + ' (' + (o.relay || 'o1.sender.example') + ' [203.0.113.90]) by mx.receiver.example with ESMTPS id c1; ' + DATE,
    'Authentication-Results: mx.receiver.example; dkim=pass header.d=' + (o.d || 'shop.example') + ' header.s=s1; spf=pass smtp.mailfrom=b-1@' + (o.rp || 'shop.example') + '; dmarc=pass header.from=shop.example',
    'From: Shop <orders@shop.example>', 'Date: ' + DATE].join('\n') + '\n';
}
const platform = (o) => HA.analyze(msg(o)).decoded.platform;

test('the catalog is well formed, and no domain belongs to two platforms', () => {
  const cat = HA.platformCatalog;
  assert.match(cat.source, /^sendermap \d+\.\d+\.\d+$/);
  assert.ok(cat.vendors.length >= 80);
  for (const [name, domains] of cat.vendors) {
    assert.ok(name && domains.length, name);
    for (const d of domains) assert.match(d, /^[a-z0-9.-]+\.[a-z0-9-]+$/, name + ' ' + d);
  }
  const seen = new Map();
  for (const p of HA.providers.PLATFORMS) for (const d of p.domains) {
    assert.ok(!seen.has(d), d + ' is under ' + seen.get(d) + ' and ' + p.name);
    seen.set(d, p.name);
  }
  // No platform's domain sits under another platform's
  for (const [d, n] of seen) for (const [e, m] of seen) assert.ok(d === e || !d.endsWith('.' + e) || n === m, d + ' under ' + e);
});

test('a name this page already used keeps its name and its header evidence', () => {
  const P = HA.providers.PLATFORMS;
  // Whole-entry matches against each platform's list of domains.
  const owns = (p, domain) => p.domains.some(d => d === domain);
  assert.equal(P.find(p => owns(p, 'exacttarget.com')).name, 'Salesforce Marketing Cloud');
  assert.deepEqual(P.find(p => p.name === 'SendGrid').headers, ['x-sg-eid', 'x-sg-id']);
  // The catalog adds domains to a name already here
  assert.ok(owns(P.find(p => p.name === 'HubSpot'), 'hubspot.com'));
  assert.equal(P.filter(p => p.name === 'HubSpot').length, 1);
});

test('a catalog platform is named with the confidence its evidence earns', () => {
  let p = platform({ rp: 'bounce.emsd1.com' });
  assert.deepEqual([p.name, p.confidence], ['ActiveCampaign', 'medium']);
  p = platform({ rp: 'bounce.emsd1.com', d: 'emsd1.com' });
  assert.deepEqual([p.name, p.confidence], ['ActiveCampaign', 'high']);
  p = platform({ relay: 'mta7.pardot.com' });
  assert.deepEqual([p.name, p.confidence], ['Salesforce Account Engagement', 'low']);
  // A label boundary, not a substring
  assert.equal(platform({ rp: 'bounce.notemsd1.com' }).name, '');
});

test('mailbox providers, gateways and SPF hosting services are not named as the platform', () => {
  for (const relay of ['mail-sor-f41.google.com', 'mx0a-001.pphosted.com', 'us-smtp-delivery-1.mimecast.com', 'out.messagingengine.com', 'a.spf.autospf.email', 'mail.adobe.com'])
    assert.equal(platform({ relay }).name, '', relay);
});

test('a fix names a catalog platform only at high confidence', () => {
  const text = msg({ rp: 'bounce.emsd1.com', d: 'emsd1.com' }).replace('dmarc=pass', 'dmarc=fail (p=REJECT sp=REJECT dis=REJECT)');
  const f = HA.analyze(text).finding;
  assert.ok(f.fixes.some(x => /ActiveCampaign/.test(x.plain)), f.fixes.map(x => x.plain).join(' | '));
});
