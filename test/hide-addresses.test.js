'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { HA } = require('./load.js');
const hide = HA.parse.hideAddresses;

test('hideAddresses: the part before the @ is hidden and the domain stays', () => {
  assert.equal(hide('From: offers@deals.example'), 'From: [hidden]@deals.example');
  assert.equal(hide('Pat <pat.smith+tag@client.example>'), 'Pat <[hidden]@client.example>');
  assert.equal(hide('<weekly-1@newsletter.example.net>'), '<[hidden]@newsletter.example.net>');
  assert.equal(hide('bounce+abc=client.example@mail.example'), '[hidden]@mail.example');
});

test('hideAddresses: tags, IP addresses, and plain domains are left alone', () => {
  for (const s of ['dkim=pass header.i=@example.com', 'smtp.mailfrom=bounce.example', 'client-ip=2001:db8::1', 'the From domain example.com', 'Decoded at headers.dns-audit.com.']) assert.equal(hide(s), s);
});

test('hideAddresses: every address in a report from a fixture is hidden', () => {
  const { fixture } = require('./load.js');
  const r = HA.analyze(fixture('forwarded.txt'));
  const text = [r.finding.headline.plain, r.finding.headline.technical, r.message.from && r.message.from.address, 'To: old-address@relay.example'].filter(Boolean).join('\n');
  assert.match(text, /[a-z]@[a-z]/i);
  assert.doesNotMatch(hide(text), /[^\]]@[a-z]/i);
  assert.match(hide(text), /\[hidden\]@relay\.example/);
});
