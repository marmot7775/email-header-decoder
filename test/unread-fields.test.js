'use strict';
// Readings added after counting the fields nothing read, and the hops
// messages take, over two sets of real mail (scripts/corpus-count.js,
// 2026-12-13). Every name and address here is synthetic.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');

const DATE = 'Fri, 23 Oct 2026 09:14:00 +0000';
const hop = (n) => 'Received: from r' + n + '.sender.example (r' + n + '.sender.example [203.0.113.' + n + ']) by r' + (n + 1) + '.sender.example with ESMTPS id h' + n + '; ' + DATE;
const message = (extra, hops) => [].concat(
  Array.from({ length: hops || 1 }, (_, i) => hop((hops || 1) - i)),
  extra || [],
  ['From: Shop <orders@shop.example>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + DATE, 'Message-ID: <case@shop.example>'],
).join('\n') + '\n';

const microsoft = (r) => r.decoded.filters.find(g => g.id === 'microsoft');
const get = (g, key) => g && g.items.find(i => i.key === key);
const plainIsSimple = (s) => assert.ok(!SIMPLE_BANNED.test(s.plain), s.plain);

test('Microsoft: AuthAs and AuthSource are read from the CrossTenant pair when the Organization pair is gone', () => {
  const r = HA.analyze(message([
    'X-MS-Exchange-CrossTenant-AuthAs: Anonymous',
    'X-MS-Exchange-CrossTenant-AuthSource: AB1PEPF00000001.namprd00.prod.outlook.com',
  ]));
  const ms = microsoft(r);
  assert.match(get(ms, 'AuthAs').technical, /external, unauthenticated/);
  assert.equal(get(ms, 'AuthSource').raw, 'AB1PEPF00000001.namprd00.prod.outlook.com');
  ms.items.forEach(plainIsSimple);
});

test('the Organization pair wins when both are present', () => {
  const r = HA.analyze(message([
    'X-MS-Exchange-Organization-AuthAs: Internal',
    'X-MS-Exchange-CrossTenant-AuthAs: Anonymous',
  ]));
  assert.equal(get(microsoft(r), 'AuthAs').raw, 'Internal');
});

test('Exchange end-to-end latency: seconds are info, ten minutes or more is a warning', () => {
  const quick = get(microsoft(HA.analyze(message(['X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.6541234']))), 'EndToEndLatency');
  assert.equal(quick.level, 'info');
  assert.match(quick.technical, /recorded 2\.7 seconds/);
  plainIsSimple(quick);
  const slow = get(microsoft(HA.analyze(message(['X-MS-Exchange-Transport-EndToEndLatency: 00:25:10.0000000']))), 'EndToEndLatency');
  assert.equal(slow.level, 'warn');
  assert.match(slow.technical, /25 minutes/);
  plainIsSimple(slow);
  const days = get(microsoft(HA.analyze(message(['X-MS-Exchange-Transport-EndToEndLatency: 1.02:00:00']))), 'EndToEndLatency');
  assert.match(days.technical, /26\.0 hours/);
});

test('a latency value that is not a time span is left alone', () => {
  const r = HA.analyze(message(['X-MS-Exchange-Transport-EndToEndLatency: soon']));
  assert.equal(get(microsoft(r), 'EndToEndLatency'), undefined);
});

test('CFBL-Address is read as the complaint address of RFC 9477', () => {
  const r = HA.analyze(message(['CFBL-Address: fbl@shop.example; report=arf']));
  const it = r.decoded.list.find(i => i.key === 'CFBL-Address');
  assert.match(it.technical, /RFC 9477/);
  assert.match(it.technical, /fbl@shop\.example when/);
  plainIsSimple(it);
});

test('a path of more than 10 hops gets a note, and 10 does not', () => {
  const long = HA.analyze(message([], 11));
  assert.equal(long.chain.count, 11);
  const note = long.chain.notes.find(n => /unusually long path/.test(n.technical));
  assert.ok(note);
  assert.equal(note.state, 'caveat');
  plainIsSimple(note);
  const ten = HA.analyze(message([], 10));
  assert.equal(ten.chain.count, 10);
  assert.ok(!ten.chain.notes.some(n => /unusually long path/.test(n.technical)));
});
