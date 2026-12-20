'use strict';
// The new domain signal (2026-12-20): after the record check, a From domain
// registered under 90 days before the message arrived is a caveat under the
// sender question, with its age in the words. The date comes from
// dns-audit.com's RDAP lookup. Every name here is synthetic, and fetch is a
// stand-in.
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const { SIMPLE_BANNED } = require('./simple-words.js');
const D = HA.dnsrecords;

const ARRIVED = 'Mon, 14 Dec 2026 09:14:00 +0000';
const OPTS = { now: Date.UTC(2026, 11, 20, 12), day: 'December 20, 2026', timeoutMs: 50, age: true };
const text = (date, from) => [
  'Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; ' + date,
  'Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=b@' + (from || 'mail.shop.example') + '; dmarc=pass header.from=' + (from || 'mail.shop.example'),
  'From: Shop <orders@' + (from || 'mail.shop.example') + '>', 'To: pat@receiver.example', 'Subject: Synthetic', 'Date: ' + date, 'Message-ID: <a1@shop.example>',
].join('\n') + '\n';

// DNS answers nothing; dns-audit.com answers with age, and every URL it is
// asked for is kept.
function fetcher(age, asked) {
  return (url) => {
    const u = new URL(url);
    if (u.host === 'dns-audit.com') {
      asked.push(url);
      if (age === 'hang') return new Promise(() => {});
      return Promise.resolve(age ? { ok: true, status: 200, json: async () => age } : { ok: false, status: 429 });
    }
    return Promise.resolve({ ok: true, status: 200, json: async () => ({ Status: 3 }) });
  };
}

async function signal(age, date, from) {
  const asked = [];
  const t = text(date || ARRIVED, from);
  const check = await D.checkAll(HA.analyze(t), fetcher(age, asked), OPTS);
  const f = HA.analyze(t, { recordCheck: check }).finding;
  return { item: f.signals.sender.items.find(x => /registered|registration date/.test(x.technical)), f, asked, check };
}

test('a domain registered six days before the message arrived is a caveat with its age', async () => {
  const { item, f, asked } = await signal({ domain: 'shop.example', registered: '2026-12-08', status: 'ok' });
  assert.equal(item.state, 'caveat');
  assert.match(item.plain, /^The sender's domain shop\.example was registered six days before this message arrived\./);
  assert.match(item.technical, /2026-12-08 as the registration date of shop\.example, 6 days before the message arrived/);
  assert.ok(!SIMPLE_BANNED.test(item.plain) && !/;/.test(item.plain), item.plain);
  assert.equal(f.signals.sender.state, 'caveat');
  assert.equal(f.status, 'pass', 'the status does not move');
  assert.deepEqual(asked, ['https://dns-audit.com/api/domain-age?domain=mail.shop.example'], 'only the From domain is sent');
});

test('89 days is flagged and 90 is not', async () => {
  assert.ok((await signal({ domain: 'shop.example', registered: '2026-09-16', status: 'ok' })).item);
  assert.equal((await signal({ domain: 'shop.example', registered: '2026-09-15', status: 'ok' })).item, undefined);
});

test('registered the day it arrived, and one day before, read in words', async () => {
  assert.match((await signal({ domain: 'shop.example', registered: '2026-12-14', status: 'ok' })).item.plain, /registered the same day this message arrived/);
  assert.match((await signal({ domain: 'shop.example', registered: '2026-12-13', status: 'ok' })).item.plain, /registered one day before this message arrived/);
});

test('a registration date after the message arrived says nothing', async () => {
  assert.equal((await signal({ domain: 'shop.example', registered: '2026-12-18', status: 'ok' })).item, undefined);
});

test('unavailable, refused, malformed or slow answers say nothing', async () => {
  for (const age of [{ domain: 'shop.example', registered: null, status: 'unavailable' }, null, { domain: 'shop.example', registered: '14/12/2026', status: 'ok' }, { domain: 'bad name', registered: '2026-12-08', status: 'ok' }, 'hang']) {
    const { item, check } = await signal(age);
    assert.equal(item, undefined, JSON.stringify(age));
    assert.equal(check.age, null);
  }
});

test('without opts.age the record check does not ask dns-audit.com', async () => {
  const asked = [];
  const check = await D.checkAll(HA.analyze(text(ARRIVED)), fetcher({ domain: 'shop.example', registered: '2026-12-08', status: 'ok' }, asked), Object.assign({}, OPTS, { age: false }));
  assert.deepEqual(asked, []);
  assert.equal(check.age, null);
});

test('without the record check nothing is said about age', () => {
  assert.equal(HA.analyze(text(ARRIVED)).finding.signals.sender.items.length, 0);
});
