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

// The report the page copies, cut from ui/app.js and run with the values it
// reads, so the test checks the text a reader would paste into a ticket.
const fs = require('fs');
const path = require('path');
const app = fs.readFileSync(path.join(__dirname, '..', 'ui', 'app.js'), 'utf8');
const cut = (name) => {
  const m = new RegExp('function ' + name + '\\([^)]*\\) \\{[\\s\\S]*?\\n  \\}\\n').exec(app);
  assert.ok(m, name + '() not found');
  return m[0];
};
function report(text, hide) {
  const R = HA.analyze(text);
  const HIDDEN_G = new RegExp(HA.psl.HIDDEN.source, 'g');
  const vis = (s) => String(s === null || s === undefined ? '' : s).replace(HIDDEN_G, c => '<U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + '>');
  const fmtDur = HA.received.fmtDur;
  const band = (sec) => [[2, 'neutral'], [60, 'info'], [600, 'warn'], [Infinity, 'fail']].find(b => sec < b[0])[1];
  const STATUS_WORD = HA.finding.STATUS_WORD, SIGNAL_UI = HA.finding.SIGNAL_UI, KEY_UI = HA.finding.KEY_UI;
  const voice = 'technical', RANK = { pass: 0, caveat: 1, fail: 2, unknown: 3 };
  const cap = (x) => x ? x.charAt(0).toUpperCase() + x.slice(1) : '';
  void R; void vis; void fmtDur; void band; void STATUS_WORD; void SIGNAL_UI; void KEY_UI; void voice; void RANK; void cap;
  // eval is intended: it runs functions cut from this repository's own app.js
  return eval(cut('tiles') + cut('reportText') + 'reportText(hide)');
}
const message = (from) => [
  'Return-Path: <SECRETrp+SECRETverp=rcpt.example@bounce.mailer.example>',
  'Received: from o1.mailer.example (o1.mailer.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1 for <SECRETfor@receiver.example>; Fri, 23 Oct 2026 09:14:02 +0000',
  'Authentication-Results: mx.receiver.example; dkim=fail header.i=SECRETi@shop.example header.s=s1; spf=pass smtp.mailfrom=SECRETmf@bounce.mailer.example; dmarc=fail (p=REJECT sp=REJECT dis=REJECT) header.from=shop.example',
  'From: ' + from,
  'Reply-To: SECRETreply@elsewhere.example',
  'To: SECRETto@receiver.example',
  'Subject: SECRETsubject',
  'Date: Fri, 23 Oct 2026 09:14:00 +0000',
  'Message-ID: <SECRETmid@shop.example>',
].join('\n');

test('copy without addresses: no part of the From address before the @ is left, whatever its form', () => {
  const forms = {
    plain: '"SECRETname SECRETd@bank.example" <SECRETfrom@shop.example>',
    'IDN domain': 'Shop <SECRETfrom@bücher.example>',
    'non-ASCII local part': 'Shop <SECRETjörg@shop.example>',
    'quoted local part': 'Shop <"SECRET one"@shop.example>',
    'local part with a space': 'Shop <SECRET one@shop.example>',
    'hidden character in the local part': 'Shop <SECRET​from@shop.example>',
    'hidden character in the domain': 'Shop <SECRETfrom@sh​op.example>',
    'look-alike domain': 'Shop <SECRETfrom@ｓｈｏｐ.example>',
    'address literal': 'Shop <SECRETfrom@[192.0.2.9]>',
    'single label': 'Shop <SECRETfrom@localhost>',
  };
  for (const [name, from] of Object.entries(forms)) {
    const text = report(message(from), true);
    assert.doesNotMatch(text, /SECRET/, name);
    assert.match(text, /^From: \[hidden\]@/m, name);
  }
  // The report with addresses keeps them
  assert.match(report(message(forms.plain), false), /^From: SECRETfrom@shop\.example$/m);
});

test('hideAddresses: non-ASCII, quoted, and literal forms are hidden too', () => {
  assert.equal(hide('From: jörg.müller@example.com'), 'From: [hidden]@example.com');
  assert.equal(hide('user@bücher.example and "pat smith"@example.com'), '[hidden]@bücher.example and [hidden]@example.com');
  assert.equal(hide('<user@[192.0.2.1]> (user@localhost)'), '<[hidden]@[192.0.2.1]> ([hidden]@localhost)');
  assert.equal(hide('a@b@c.example'), '[hidden]@[hidden]@c.example');
});

test('hideAddresses: a long run with no address in it is read once, not once per character', () => {
  const long = 'From: news@' + 'a'.repeat(200000) + '.example ' + '1'.repeat(200000) + ' x';
  const t = Date.now();
  assert.match(hide(long), /^From: \[hidden\]@a/);
  assert.ok(Date.now() - t < 1000, 'took ' + (Date.now() - t) + ' ms');
});
