// sentences.js: the sentence inventory. Drives src/finding.js through
// every status and cause with minimal synthetic headers built here, then
// adds every filter code meaning from src/providers.js, and writes the
// lot to docs/sentences.md so a diff shows every wording change.
// npm run sentences writes the file; test/sentences.test.js reads the
// same cases.
'use strict';
const fs = require('fs');
const path = require('path');
const { HA } = require('../test/load.js');

const FROM = 'Shop <orders@shop.example>';
const DATE = 'Fri, 23 Oct 2026 09:14:00 +0000';

function block(lines) { return lines.filter(Boolean).join('\n') + '\n'; }
function sig(d, s) { return 'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=' + d + '; s=' + s + '; h=from:to:subject:date:message-id; bh=SyntheticBh=; b=' + s + 'SyntheticValue'; }
function message(from, extra) {
  return [].concat(from === null ? [] : [].concat(from).map(f => 'From: ' + f), ['To: pat@receiver.example', 'Subject: Synthetic case', 'Date: ' + DATE, 'Message-ID: <case@shop.example>'], extra || []);
}

// A receiver that writes the RFC 8601 form with an authserv-id.
function rcv(o) {
  return block([
    'Delivered-To: pat@receiver.example',
    o.received === false ? '' : 'Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTPS id c1 for <pat@receiver.example>; ' + DATE,
    o.ar === undefined ? '' : 'Authentication-Results: mx.receiver.example; ' + o.ar,
  ].concat(o.above || [], (o.sigs || []).map(x => sig(x[0], x[1])), message(o.from === undefined ? FROM : o.from, o.extra)));
}

// Exchange Online: the id-less Authentication-Results form.
function ms(ar, extra) {
  return block([
    'Received: from BN3PEPF0000B077.namprd04.prod.outlook.com (2603:10b6:408:ed:cafe::4c) by BN0PR04CA0123.outlook.office365.com (2603:10b6:408:ed::8) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.9100.14 via Frontend Transport; ' + DATE,
    'Authentication-Results: ' + ar,
    'Received: from o1.sender.example (198.51.100.44) by BN3PEPF0000B077.mail.protection.outlook.com (10.167.243.77) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.9100.14 via Frontend Transport; ' + DATE,
    'X-MS-Exchange-Organization-AuthAs: Anonymous',
  ].concat(extra || [], message(FROM)));
}

// A forward through forward.example, sealed i=1 with what it saw on arrival.
function fwd(ar, pre) {
  return block([
    'Received: from out.forward.example (out.forward.example [198.51.100.80]) by mx.receiver.example with ESMTPS id f2 for <pat@receiver.example>; ' + DATE,
    'Authentication-Results: mx.receiver.example; ' + ar,
    'ARC-Seal: i=1; a=rsa-sha256; cv=none; d=forward.example; s=arc1; b=SyntheticSeal',
    'ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=forward.example; s=arc1; h=from:to:subject:date:message-id; bh=SyntheticBh=; b=SyntheticAms',
    'ARC-Authentication-Results: i=1; mx.forward.example; ' + pre,
    'Received: from mx.forward.example (mx.forward.example [10.9.0.4]) by out.forward.example (Postfix) with ESMTP id f1; ' + DATE,
    'Received: from mail.shop.example (mail.shop.example [192.0.2.55]) by mx.forward.example (Postfix) with ESMTPS id f0 for <pat@forward.example>; ' + DATE,
    sig('shop.example', 's1'),
  ].concat(message(FROM)));
}

const PASS_PRE = 'spf=pass smtp.mailfrom=orders@shop.example; dkim=pass header.d=shop.example header.s=s1; dmarc=pass header.from=shop.example';
const REJECT = 'dmarc=fail (p=REJECT sp=REJECT dis=REJECT) header.from=shop.example';
const ESP_SPF = 'spf=pass smtp.mailfrom=b-1@bounce.mailer.example';
const msFail = (spf, dkim, action, ca) => ms(spf + '; ' + dkim + '; dmarc=fail action=' + action + ' header.from=shop.example; compauth=' + ca);
const MS_SPF_FAIL = 'spf=fail (sender IP is 198.51.100.44) smtp.mailfrom=shop.example';
const MS_NO_DKIM = 'dkim=none (message not signed) header.d=none';

// Case name, headers. Names are stable: the test and the doc key on them.
const CASES = [
  ['pass by DKIM', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', sigs: [['shop.example', 's1']] })],
  ['pass with signs of DKIM replay', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', above: ['DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; t=' + (Date.parse(DATE) / 1000 - 9 * 86400) + '; h=from:subject:date; bh=SyntheticBh=; b=s1SyntheticValue'] })],
  ['pass by SPF', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example' })],
  ['pass by both', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=shop.example', sigs: [['shop.example', 's1']] })],
  ['pass reported with nothing aligned', rcv({ ar: ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example' })],
  ['pass computed, no DMARC result reported', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF, sigs: [['shop.example', 's1']] })],
  ['fail with no DKIM signature', rcv({ ar: 'spf=neutral smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with DKIM unaligned', rcv({ ar: 'dkim=pass header.d=mailer.example header.s=m1; ' + ESP_SPF + '; ' + REJECT, sigs: [['mailer.example', 'm1']] })],
  ['fail with DKIM broken in transit', rcv({ ar: 'dkim=fail (body hash did not verify) header.d=shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT, sigs: [['shop.example', 's1']] })],
  ['fail with SPF for the bounce domain only', rcv({ ar: ESP_SPF + '; ' + REJECT })],
  ['fail with SPF for HELO only', rcv({ ar: 'spf=pass smtp.helo=o1.mailer.example; ' + REJECT, above: ['Return-Path: <>'] })],
  ['fail with SPF fail', rcv({ ar: 'spf=fail smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with SPF softfail', rcv({ ar: 'spf=softfail smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with SPF none', rcv({ ar: 'spf=none smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with SPF permerror', rcv({ ar: 'spf=permerror smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with SPF temperror', rcv({ ar: 'spf=temperror smtp.mailfrom=orders@shop.example; ' + REJECT })],
  ['fail with DKIM permerror', rcv({ ar: 'dkim=permerror (no key for signature) header.d=shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT, sigs: [['shop.example', 's1']] })],
  ['fail with DKIM temperror', rcv({ ar: 'dkim=temperror (key query timeout) header.d=shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT, sigs: [['shop.example', 's1']] })],
  ['fail computed, no DMARC result reported', rcv({ ar: 'dkim=pass header.d=mailer.example header.s=m1; spf=none smtp.mailfrom=orders@shop.example', sigs: [['mailer.example', 'm1']] })],
  ['fail through a mailing list', rcv({ ar: 'dkim=fail header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=owner@list.example; ' + REJECT, sigs: [['shop.example', 's1']], extra: ['List-Id: <club.list.example>'] })],
  ['fail through a mailing list that kept its record', rcv({ ar: 'dkim=fail header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=owner@list.example; ' + REJECT, sigs: [['shop.example', 's1']], extra: ['List-Id: <club.list.example>', 'Authentication-Results-Original: mx.list.example; dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=news@shop.example; dmarc=pass header.from=shop.example'] })],
  ['fail with the receiver judging differently', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + REJECT, sigs: [['shop.example', 's1']] })],
  ['strict alignment suspected', rcv({ ar: 'dkim=pass header.d=mail.shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT, sigs: [['mail.shop.example', 's1']] })],
  ['dmarc none, would pass', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=none header.from=shop.example', sigs: [['shop.example', 's1']] })],
  ['dmarc none, would fail', rcv({ ar: ESP_SPF + '; dmarc=none header.from=shop.example' })],
  ['dmarc bestguesspass', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example; dmarc=bestguesspass header.from=shop.example' })],
  ['dmarc permerror', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example; dmarc=permerror header.from=shop.example' })],
  ['dmarc temperror', rcv({ ar: ESP_SPF + '; dmarc=temperror header.from=shop.example' })],
  ['dmarc result outside RFC 9989', rcv({ ar: ESP_SPF + '; dmarc=policy header.from=shop.example' })],
  ['forwarded with arc=pass', fwd('dkim=fail header.d=shop.example header.s=s1; arc=pass; spf=softfail smtp.mailfrom=orders@shop.example; ' + REJECT, PASS_PRE)],
  ['forwarded, noted but not relied on', fwd('dkim=fail header.d=shop.example header.s=s1; spf=softfail smtp.mailfrom=orders@shop.example; ' + REJECT, PASS_PRE)],
  ['forwarded, already failing before the forward', fwd('spf=pass smtp.mailfrom=srs@forward.example; arc=pass; ' + REJECT, 'spf=fail smtp.mailfrom=orders@shop.example; dmarc=fail header.from=shop.example')],
  ['pass reported with DKIM nothing backs', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example' })],
  ['no Authentication-Results', rcv({ sigs: [['shop.example', 's1']] })],
  ['Authentication-Results with no results', rcv({ ar: 'none' })],
  ['untrusted Authentication-Results claims a pass', rcv({ ar: 'dkim=pass header.d=mailer.example header.s=m1; spf=fail smtp.mailfrom=orders@shop.example; ' + REJECT, sigs: [['mailer.example', 'm1']], extra: ['Authentication-Results: spoof.example; dmarc=pass header.from=shop.example'] })],
  ['no Received', rcv({ received: false, sigs: [['shop.example', 's1']] })],
  ['two From fields', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass header.from=shop.example', from: [FROM, 'Bank <alerts@bank.example>'] })],
  ['From naming two domains', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example', from: 'orders@shop.example, alerts@bank.example' })],
  ['no From', rcv({ ar: 'spf=pass smtp.mailfrom=orders@shop.example', from: null })],
  ['display name impersonation', rcv({ ar: 'dkim=pass header.d=notify.example header.s=n1; spf=pass smtp.mailfrom=alerts@notify.example; dmarc=pass header.from=notify.example', sigs: [['notify.example', 'n1']], from: '"security@bank.example" <alerts@notify.example>' })],
  ['Microsoft action oreject', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'oreject', 'fail reason=000')],
  ['Microsoft action quarantine', msFail('spf=softfail (sender IP is 198.51.100.44) smtp.mailfrom=shop.example', 'dkim=fail (body hash did not verify) header.d=shop.example', 'quarantine', 'fail reason=000')],
  ['Microsoft action none', msFail('spf=pass (sender IP is 198.51.100.44) smtp.mailfrom=bounce.mailer.example', 'dkim=pass (signature was verified) header.d=mailer.example', 'none', 'fail reason=001')],
  ['compauth 0xx, explicit fail', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'reject', 'fail reason=002')],
  ['compauth 1xx, pass', ms('spf=pass (sender IP is 198.51.100.44) smtp.mailfrom=shop.example; dkim=pass (signature was verified) header.d=shop.example; dmarc=pass action=none header.from=shop.example; compauth=pass reason=100')],
  ['compauth 2xx, soft pass', ms(MS_SPF_FAIL + '; ' + MS_NO_DKIM + '; dmarc=none action=none header.from=shop.example; compauth=softpass reason=201')],
  ['compauth 3xx, not checked', ms(MS_SPF_FAIL + '; ' + MS_NO_DKIM + '; dmarc=none action=none header.from=shop.example; compauth=none reason=300')],
  ['compauth 4xx, bypassed', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'none', 'none reason=451')],
  ['compauth 5xx, bounce not enforced', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'none', 'pass reason=501')],
  ['compauth 6xx, implicit fail', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'quarantine', 'fail reason=601')],
  ['compauth 7xx, history pass', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'none', 'pass reason=701')],
  ['compauth 8xx, not in the table', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'quarantine', 'fail reason=801')],
  ['compauth 9xx, complex routing', msFail(MS_SPF_FAIL, MS_NO_DKIM, 'none', 'none reason=905')],
  ['pass by SPF for the HELO identity, null Return-Path', rcv({ ar: 'spf=pass smtp.helo=o1.shop.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', above: ['Return-Path: <>'] })],
  ['pass by DKIM known only by i=', rcv({ ar: 'dkim=pass header.i=@mail.shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example' })],
  ['fail with DKIM known only by i=', rcv({ ar: 'dkim=pass header.i=@mail.shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT })],
  ['pass by an rsa-sha1 signature', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', above: ['DKIM-Signature: v=1; a=rsa-sha1; c=relaxed/relaxed; d=shop.example; s=s1; h=from:to:subject:date:message-id; bh=SyntheticBh=; b=s1SyntheticValue'] })],
  ['fail with a list claim and nothing from before the list', rcv({ ar: 'dkim=pass header.d=list.example header.s=l1; spf=pass smtp.mailfrom=owner@list.example; ' + REJECT, sigs: [['list.example', 'l1']], extra: ['List-Id: <club.list.example>'] })],
  ['fail with a hidden character in the From domain', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=fail (p=REJECT sp=REJECT dis=REJECT) header.from=sh\u200bop.example', sigs: [['shop.example', 's1']], from: 'Shop <orders@sh\u200bop.example>' })],
  ['pass for a From domain that mixes Latin and Cyrillic letters', rcv({ ar: 'dkim=pass header.d=xn--shp-ted.example header.s=s1; spf=pass smtp.mailfrom=orders@xn--shp-ted.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=xn--shp-ted.example', sigs: [['xn--shp-ted.example', 's1']], from: 'Shop <orders@xn--shp-ted.example>' })],
  ['pass for a From domain in Cyrillic letters that read as Latin', rcv({ ar: 'dkim=pass header.d=xn--80ak6aa92e.com header.s=s1; spf=pass smtp.mailfrom=orders@xn--80ak6aa92e.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=xn--80ak6aa92e.com', sigs: [['xn--80ak6aa92e.com', 's1']], from: 'Apple <orders@xn--80ak6aa92e.com>' })],
  ['pass for a From domain that mixes alphabets with no Latin twin', rcv({ ar: 'spf=pass smtp.mailfrom=orders@xn--shpp-14d.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=xn--shpp-14d.example', from: 'Shop <orders@xn--shpp-14d.example>' })],
  ['pass after a three hour wait on the way in', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', sigs: [['shop.example', 's1']], extra: ['Received: from app1.shop.example (app1.shop.example [10.0.0.5]) by o1.sender.example with ESMTP id q1; Fri, 23 Oct 2026 06:02:00 +0000'] })],
  ['pass with DKIM2 fields beside DKIM', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example; dkim2=pass header.d=shop.example', sigs: [['shop.example', 's1']], above: ['DKIM2-Signature: i=1; m=1; t=1792746840; d=shop.example; s=s2:ed25519-sha256:SyntheticSig; mf=b3JkZXJzQHNob3AuZXhhbXBsZQ==; rt=cGF0QHJlY2VpdmVyLmV4YW1wbGU=', 'Message-Instance: m=1; h=sha256:SyntheticHeaderHash:SyntheticBodyHash'] })],
];

// The signature check, per outcome. Each check is written out by hand, in
// the shape src/dkimkey.js returns, so no key is made and nothing is
// looked up here. The first text has a signature the receiver failed, the
// second one it passed.
const KC_FAIL = rcv({ ar: 'dkim=fail header.d=shop.example header.s=s1; ' + ESP_SPF + '; ' + REJECT, sigs: [['shop.example', 's1']] });
const KC_PASS = rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; ' + ESP_SPF + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example', sigs: [['shop.example', 's1']] });
const KC_SHA1 = KC_PASS.replace('a=rsa-sha256', 'a=rsa-sha1');
const KC_NAME = 's1._domainkey.shop.example';
const kcDns = (status, o) => Object.assign({ status, cname: [], target: '', why: '', records: status === 'ok' ? 1 : 0 }, o);
const kcOk = { dns: kcDns('ok'), k: 'rsa', bits: 2048, testing: false, c: 'relaxed/relaxed', signedCount: 5, listed: 5 };
const kcBody = (matches) => ({ computed: 'SyntheticComputedBh=', matches, short: false, length: 120 });
function kc(source, r, o) {
  return Object.assign({ at: Date.UTC(2026, 10, 13, 12), day: 'November 13, 2026', source, truncated: false, bodyPresent: true, results: [Object.assign({ signature: 0, d: 'shop.example', s: 's1', a: 'rsa-sha256', l: null, name: KC_NAME }, r)] }, o);
}
// The block under the headline, where the flags and the filter rating show.
CASES.push(
  ['signals: pass with a forged display name and a reply address elsewhere', rcv({ ar: 'dkim=pass header.d=notify.example header.s=n1; spf=pass smtp.mailfrom=alerts@notify.example; dmarc=pass header.from=notify.example', sigs: [['notify.example', 'n1']], from: '"security@bank.example" <alerts@notify.example>', extra: ['Reply-To: help@other.example'] })],
  ['signals: pass that Microsoft rated as spam', ms('spf=pass (sender IP is 198.51.100.44) smtp.mailfrom=shop.example; dkim=pass (signature was verified) header.d=shop.example; dmarc=pass action=none header.from=shop.example; compauth=pass reason=100', ['X-Forefront-Antispam-Report: CIP:198.51.100.44;CTRY:US;SFV:SPM;SCL:5;CAT:SPM'])],
  ['signals: pass with a filter result and nothing against it', ms('spf=pass (sender IP is 198.51.100.44) smtp.mailfrom=shop.example; dkim=pass (signature was verified) header.d=shop.example; dmarc=pass action=none header.from=shop.example; compauth=pass reason=100', ['X-Forefront-Antispam-Report: CIP:198.51.100.44;CTRY:US;SFV:NSPM;SCL:1;CAT:NONE'])],
  ['signals: fail the receiver quarantined under the DMARC setting', rcv({ ar: 'dkim=pass header.d=mailer.example header.s=m1; spf=pass smtp.mailfrom=b@bounce.mailer.example; dmarc=fail (p=QUARANTINE sp=QUARANTINE dis=QUARANTINE) header.from=shop.example', sigs: [['mailer.example', 'm1']] })],
);

const KEY_CASES = [
  ['signature check: no key found', KC_FAIL, kc('paste', { outcome: 'no-key', dns: kcDns('nxdomain') })],
  ['signature check: no key at the end of a CNAME', KC_FAIL, kc('paste', { outcome: 'no-key', dns: kcDns('nxdomain', { cname: ['s1.dkim.mailer.example'], target: 's1.dkim.mailer.example' }) })],
  ['signature check: key revoked', KC_FAIL, kc('paste', { outcome: 'revoked', dns: kcDns('ok') })],
  ['signature check: key written wrong', KC_FAIL, kc('paste', { outcome: 'malformed', why: 'p= is not base64', dns: kcDns('ok') })],
  ['signature check: key too short', KC_FAIL, kc('file', { outcome: 'too-short', dns: kcDns('ok'), k: 'rsa', bits: 512, testing: false })],
  ['signature check: no answer', KC_FAIL, kc('paste', { outcome: 'dns-failed', dns: kcDns('timeout') })],
  ['signature check: checks out', KC_PASS, kc('file', Object.assign({ outcome: 'pass', body: kcBody(true) }, kcOk))],
  ['signature check: checks out, key shorter than recommended', KC_PASS, kc('file', Object.assign({ outcome: 'pass', body: kcBody(true) }, kcOk, { bits: 1024 }))],
  ['signature check: checks out now, failed on arrival', KC_FAIL, kc('file', Object.assign({ outcome: 'pass', body: kcBody(true) }, kcOk))],
  ['signature check: text changed', KC_FAIL, kc('file', Object.assign({ outcome: 'body-mismatch', body: kcBody(false) }, kcOk))],
  ['signature check: text not included', KC_FAIL, kc('paste', Object.assign({ outcome: 'no-body', body: null }, kcOk), { bodyPresent: false })],
  ['signature check: file too large for the text', KC_FAIL, kc('file', Object.assign({ outcome: 'no-body', body: null }, kcOk), { truncated: true })],
  ['signature check: signed detail changed', KC_FAIL, kc('file', Object.assign({ outcome: 'header-changed', body: kcBody(true) }, kcOk))],
  ['signature check: wrong key', KC_FAIL, kc('file', Object.assign({ outcome: 'key-mismatch', body: kcBody(true) }, kcOk))],
  ['signature check: cannot tell which (Ed25519)', KC_FAIL, kc('file', Object.assign({ outcome: 'ed25519-fail', body: kcBody(true) }, kcOk, { a: 'ed25519-sha256', k: 'ed25519', bits: 256 }))],
  ['signature check: pasted text', KC_FAIL, kc('paste', Object.assign({ outcome: 'header-changed', body: kcBody(true) }, kcOk))],
  ['signature check: passed on arrival, fails today', KC_PASS, kc('file', Object.assign({ outcome: 'key-mismatch', body: kcBody(true) }, kcOk))],
  ['signature check: rsa-sha1 is not checked', KC_SHA1, kc('paste', { outcome: 'sha1', a: 'rsa-sha1' })],
  ['signature check: unknown method', KC_PASS, kc('paste', { outcome: 'unknown-alg', a: 'rsa-sha512' })],
  ['signature check: signature incomplete', KC_PASS, kc('paste', { outcome: 'incomplete' })],
  ['signature check: browser without Ed25519', KC_PASS, kc('paste', { outcome: 'unsupported', a: 'ed25519-sha256', dns: kcDns('ok'), k: 'ed25519', bits: 256 })],
];
for (const c of KEY_CASES) CASES.push(c);

// The ARC part of the signature check, per outcome, over the forwarded
// fixture (two ARC sets, the receiver reported arc=pass) and a copy where
// it reported arc=fail.
const ARC_TEXT = require('../test/load.js').fixture('arc-forwarded-i2.txt');
const ARC_FAILED = ARC_TEXT.replace(/arc=pass/g, 'arc=fail');
const arcPart = (i, part, d, outcome, o) => Object.assign({ i, part, d, s: 'arc' + i, a: 'rsa-sha256', name: 'arc' + i + '._domainkey.' + d, outcome, src: [] }, o);
const arcSets = (o) => [1, 2].map((i) => { const d = i === 1 ? 'list.example' : 'forward.example'; const k = (p) => (o[p + i] || 'pass'); return { i, cv: i === 1 ? 'none' : 'pass', seal: arcPart(i, 'seal', d, k('seal')), ams: arcPart(i, 'ams', d, k('ams')) }; });
const arcKc = (source, o, top) => Object.assign({ at: Date.UTC(2026, 10, 13, 12), day: 'November 13, 2026', source, truncated: false, bodyPresent: true, results: [], arc: { complete: true, sets: arcSets(o || {}) } }, top);
const ARC_CASES = [
  ['forwarding record: checks out', ARC_TEXT, arcKc('file')],
  ['forwarding record: checks out today, failed on arrival', ARC_FAILED, arcKc('file')],
  ['forwarding record: text not included', ARC_TEXT, arcKc('paste', { ams2: 'no-body' })],
  ['forwarding record: a seal does not verify', ARC_FAILED, arcKc('file', { seal1: 'header-changed' })],
  ['forwarding record: newest message signature does not verify', ARC_FAILED, arcKc('file', { ams2: 'body-mismatch' })],
  ['forwarding record: passed on arrival, fails today, older signature stale', ARC_TEXT, arcKc('file', { seal2: 'key-mismatch', ams1: 'body-mismatch' })],
  ['forwarding record: a sealer key is gone', ARC_TEXT, arcKc('paste', { seal1: 'no-key' })],
  ['forwarding record: pasted text', ARC_TEXT, arcKc('paste', { seal2: 'header-changed' })],
  ['forwarding record: no answer', ARC_TEXT, arcKc('paste', { seal1: 'dns-failed' })],
  ['forwarding record: rsa-sha1 seal', ARC_TEXT, arcKc('paste', { seal1: 'sha1' })],
  ['forwarding record: sets incomplete', ARC_TEXT, arcKc('paste', {}, { arc: { complete: false, sets: [] } })],
];
for (const c of ARC_CASES) CASES.push(c);

// The record check, per outcome. The DMARC part is the real tree walk read
// from answers written here, and the SPF part is written out by hand in
// the shape src/dnsrecords.js returns, so nothing is looked up.
const DR = HA.dnsrecords;
const RC_DAY = { at: Date.UTC(2026, 11, 14, 12), day: 'December 14, 2026' };
// table: name without _dmarc. to a record, a list of records, or 'failed'.
function rcWalk(domain, table) {
  const names = DR.walkNames(domain);
  return DR.policyOf(DR.walkRead(domain, names, names.map((n) => {
    const a = table[n];
    return a === 'failed' ? { status: 'timeout', records: [], why: 'no response' } : a === undefined ? { status: 'nxdomain', records: [] } : { status: 'ok', records: [].concat(a) };
  })));
}
const rcSpf = (o) => Object.assign({ domain: 'shop.example', ip: '203.0.113.90', at: 'shop.example', path: [], lookups: 0, voids: 0, visited: [], record: 'v=spf1 include:_spf.mailer.example ip4:198.51.100.0/24 -all' }, o);
const SPF_LISTED = rcSpf({ result: 'pass', term: 'ip4:203.0.113.0/24', at: '_spf.mailer.example', path: ['shop.example'], lookups: 1 });
const SPF_NOT = rcSpf({ result: 'fail', term: '-all', lookups: 1 });
const RC_REC = 'v=DMARC1; p=reject; rua=mailto:reports@shop.example';
function rc(table, spf, o) {
  o = o || {};
  const dmarc = rcWalk(o.from || 'shop.example', table);
  const orgs = Object.assign({ [o.from || 'shop.example']: dmarc.org }, o.orgs);
  return Object.assign({ from: o.from || 'shop.example', dmarc, orgs, spf, bimi: o.bimi || null, ptr: o.ptr || null, age: o.age || null, queries: 4 }, RC_DAY);
}
const RC_AR = (spf, dmarc, d) => 'dkim=pass header.d=' + (d || 'shop.example') + ' header.s=s1; spf=' + spf + ' smtp.mailfrom=b-1@shop.example smtp.remote-ip=203.0.113.90; ' + dmarc;
const RC_DM_PASS = 'dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example';
const RC_PASS = rcv({ ar: RC_AR('pass', RC_DM_PASS), sigs: [['shop.example', 's1']] });
const RC_SPF_FAIL = rcv({ ar: RC_AR('fail', RC_DM_PASS), sigs: [['shop.example', 's1']] });
const RC_SUB = rcv({ ar: RC_AR('fail', RC_DM_PASS, 'mail.shop.example'), sigs: [['mail.shop.example', 's1']] });
const RC_NONE_THEN = rcv({ ar: RC_AR('pass', 'dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=shop.example'), sigs: [['shop.example', 's1']] });
const RC_NEWS = rcv({ ar: 'dkim=pass header.d=news.shop.example header.s=s1; spf=pass smtp.mailfrom=b-1@news.shop.example smtp.remote-ip=203.0.113.90; dmarc=pass (p=QUARANTINE sp=NONE dis=NONE) header.from=news.shop.example', sigs: [['news.shop.example', 's1']], from: 'Shop news <news@news.shop.example>' });
const RC_NO_IP = rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=b-1@shop.example; ' + RC_DM_PASS, sigs: [['shop.example', 's1']], received: false });
const spfErr = (why, o) => rcSpf(Object.assign({ result: 'permerror', why, lookups: 3 }, o));
const REC_CASES = [
  ['record check: matches, server listed', RC_PASS, rc({ 'shop.example': RC_REC }, SPF_LISTED)],
  ['record check: exact match asked for, server not listed', RC_SUB, rc({ 'shop.example': 'v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:reports@shop.example' }, SPF_NOT, { orgs: { 'mail.shop.example': 'shop.example' } })],
  ['record check: exact match asked for, and it matches exactly', RC_PASS, rc({ 'shop.example': 'v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:reports@shop.example' }, null)],
  ['record check: setting from the main domain', RC_NEWS, rc({ 'shop.example': 'v=DMARC1; p=quarantine; sp=none; rua=mailto:reports@shop.example' }, rcSpf({ domain: 'news.shop.example', at: 'news.shop.example', result: 'pass', term: 'ip4:203.0.113.90', record: 'v=spf1 ip4:203.0.113.90 -all' }), { from: 'news.shop.example' })],
  ['record check: setting changed since, test mode, pct, no reports address', RC_NONE_THEN, rc({ 'shop.example': 'v=DMARC1; p=quarantine; pct=20; t=y' }, null)],
  ['record check: p= written wrong', RC_NONE_THEN, rc({ 'shop.example': 'v=DMARC1; p=monitor; rua=mailto:reports@shop.example' }, null)],
  ['record check: no setting today, one on arrival', RC_PASS, rc({}, null)],
  ['record check: two DMARC records', RC_PASS, rc({ 'shop.example': [RC_REC, 'v=DMARC1; p=none'] }, null)],
  ['record check: no answer', RC_PASS, rc({ 'shop.example': 'failed' }, rcSpf({ result: 'temperror', why: 'dns', name: 'shop.example', record: '' }))],
  ['record check: a parent name gave no answer', RC_SUB, rc({ 'shop.example': RC_REC, example: 'failed' }, null, { orgs: { 'mail.shop.example': null } })],
  ['record check: organization begins elsewhere, so it fails today', RC_SUB, rc({ 'shop.example': RC_REC + '; psd=n' }, null, { orgs: { 'mail.shop.example': 'mail.shop.example' } })],
  ['record check: server not listed, failed on arrival', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, SPF_NOT)],
  ['record check: server not listed today, softfail, listed on arrival', RC_PASS, rc({ 'shop.example': RC_REC }, rcSpf({ result: 'softfail', term: '~all', record: 'v=spf1 ip4:198.51.100.0/24 ~all' }))],
  ['record check: server listed today, failed on arrival', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, SPF_LISTED)],
  ['record check: no SPF record', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, rcSpf({ result: 'none', why: 'no-record', record: '' }))],
  ['record check: two SPF records', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('multiple', { count: 2, record: '', lookups: 0 }))],
  ['record check: SPF record does not parse', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('syntax', { detail: 'ipv4:203.0.113.90 is not an SPF term' }))],
  ['record check: SPF over 10 lookups', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('lookups', { lookups: 11 }))],
  ['record check: SPF void lookups', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('voids', { voids: 3 }))],
  ['record check: SPF include with no record', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('include-none', { term: 'include:_spf.gone.example', name: '_spf.gone.example' }))],
  ['record check: SPF mx with too many servers', RC_SPF_FAIL, rc({ 'shop.example': RC_REC }, spfErr('mx-count', { term: 'mx' }))],
  ['record check: SPF macro not evaluated', RC_PASS, rc({ 'shop.example': RC_REC }, rcSpf({ result: 'unknown', why: 'macro', term: 'exists:%{i}._spf.shop.example', lookups: 1 }))],
  ['record check: SPF ptr not evaluated', RC_PASS, rc({ 'shop.example': RC_REC }, rcSpf({ result: 'unknown', why: 'ptr', term: 'ptr', lookups: 1 }))],
  ['record check: no sending address in the headers', RC_NO_IP, rc({ 'shop.example': RC_REC }, rcSpf({ ip: '', result: 'not-evaluated', why: 'no-ip' }))],
  ['record check: brand logo set up with a certificate, server name matches', RC_PASS, rc({ 'shop.example': RC_REC }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, {}), ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, {}) })],
  ['record check: brand logo without a certificate, DMARC watch only, from the main domain', RC_PASS, rc({ 'shop.example': 'v=DMARC1; p=none; rua=mailto:reports@shop.example' }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, { a: '', record: 'v=BIMI1; l=https://shop.example/logo.svg', fallback: true, first: 'default._bimi.mail.shop.example' }) })],
  ['record check: no brand logo setting', RC_PASS, rc({ 'shop.example': RC_REC }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, { status: 'none', record: '', l: '', a: '' }) })],
  ['record check: brand logo turned off', RC_PASS, rc({ 'shop.example': RC_REC }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, { status: 'declined', record: 'v=BIMI1; l=; a=', l: '', a: '' }) })],
  ['record check: two brand logo settings', RC_PASS, rc({ 'shop.example': RC_REC }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, { status: 'multiple', record: '', l: '', a: '' }) })],
  ['record check: brand logo lookup got no answer', RC_PASS, rc({ 'shop.example': RC_REC }, null, { bimi: Object.assign({ name: 'default._bimi.shop.example', domain: 'shop.example', status: 'record', record: 'v=BIMI1; l=https://shop.example/logo.svg; a=https://shop.example/vmc.pem', l: 'https://shop.example/logo.svg', a: 'https://shop.example/vmc.pem', selector: 'default', fromField: false, selSrc: [] }, { status: 'failed', record: '', l: '', a: '' }) })],
  ['record check: server has no name', RC_PASS, rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, { status: 'none', names: [], confirmed: false }) })],
  ['record check: server name does not lead back', RC_PASS, rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, { names: [{ name: 'host-90.isp.example', status: 'nxdomain', back: false }], confirmed: false }) })],
  ['record check: receiver recorded iprev=pass, server has no name today', rcv({ ar: 'iprev=pass policy.iprev=203.0.113.90 (o1.sender.example); ' + RC_AR('pass', RC_DM_PASS), sigs: [['shop.example', 's1']] }), rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, { status: 'none', names: [], confirmed: false }) })],
  ['record check: receiver recorded iprev=fail, server name matches today', rcv({ ar: 'iprev=fail policy.iprev=203.0.113.90; ' + RC_AR('pass', RC_DM_PASS), sigs: [['shop.example', 's1']] }), rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, {}) })],
  ['record check: receiver recorded iprev=temperror, server name matches today', rcv({ ar: 'iprev=temperror policy.iprev=203.0.113.90; ' + RC_AR('pass', RC_DM_PASS), sigs: [['shop.example', 's1']] }), rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, {}) })],
  ['record check: server name lookup got no answer', RC_PASS, rc({ 'shop.example': RC_REC }, null, { ptr: Object.assign({ name: '90.113.0.203.in-addr.arpa', ip: '203.0.113.90', status: 'record', names: [{ name: 'o1.sender.example', status: 'ok', back: true }], confirmed: true }, { status: 'failed', names: [], confirmed: false }) })],
  ['record check: From domain registered six days before the message arrived', RC_PASS, rc({ 'shop.example': RC_REC }, null, { age: { domain: 'shop.example', registered: '2026-10-17' } })],
];
for (const c of REC_CASES) CASES.push([c[0], c[1], undefined, c[2]]);

// The bulk sender rules card, row by row.
const UNSUB = ['List-Unsubscribe: <https://shop.example/u/1>, <mailto:leave@shop.example>', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'];
const UNSUB_SIG = 'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=shop.example; s=s1; h=from:to:subject:date:message-id:list-unsubscribe:list-unsubscribe-post; bh=SyntheticBh=; b=s1SyntheticValue';
const RULES_OK = 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=orders@shop.example; dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=shop.example';
CASES.push(
  ['rules: every rule is met', rcv({ ar: 'iprev=pass policy.iprev=203.0.113.90 (o1.sender.example); ' + RULES_OK, above: [UNSUB_SIG], extra: UNSUB })],
  ['rules: one-click unsubscribe the signature does not cover', rcv({ ar: RULES_OK, sigs: [['shop.example', 's1']], extra: UNSUB })],
  ['rules: unsubscribe by email only, and no DMARC record', rcv({ ar: 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=orders@shop.example; dmarc=none header.from=shop.example', sigs: [['shop.example', 's1']], extra: ['List-Unsubscribe: <mailto:leave@shop.example>'] })],
  ['rules: nothing passes, sent unencrypted, no server name, no message ID', block([
    'Received: from o1.sender.example (o1.sender.example [203.0.113.90]) by mx.receiver.example with ESMTP id c1 for <pat@receiver.example>; ' + DATE,
    'Authentication-Results: mx.receiver.example; iprev=fail policy.iprev=203.0.113.90; spf=softfail smtp.mailfrom=orders@shop.example; dkim=none; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=shop.example',
    'From: ' + FROM, 'To: pat@receiver.example', 'Subject: Synthetic case', 'Date: ' + DATE])],
  ['rules: not written for a mailbox provider\'s own domain, so the delivery line speaks', rcv({ ar: 'dkim=pass header.d=gmail.com header.s=g1; spf=pass smtp.mailfrom=pat@gmail.com; dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com', sigs: [['gmail.com', 'g1']], from: 'Pat <pat@gmail.com>' })],
);

// Where each entry of src/platform-setup.js was read, on 2026-12-20.
const SETUP_SOURCES = {
    'SendGrid': 'https://www.twilio.com/docs/sendgrid/ui/account-and-settings/how-to-set-up-domain-authentication',
    'Amazon SES': 'https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dkim-easy.html and https://docs.aws.amazon.com/ses/latest/dg/mail-from.html',
    'Mailchimp': 'https://mailchimp.com/help/set-up-email-domain-authentication/',
    'Mandrill': 'https://mailchimp.com/developer/transactional/docs/authentication-delivery/',
    'HubSpot': 'https://knowledge.hubspot.com/domains-and-urls/connect-your-email-sending-domain and https://knowledge.hubspot.com/marketing-email/understand-email-sending-in-hubspot',
    'Klaviyo': 'https://help.klaviyo.com/hc/en-us/articles/115000357752',
    'Constant Contact': 'https://knowledgebase.constantcontact.com/articles/KnowledgeBase/5865-overview-of-what-is-involved-in-the-authentication-process',
    'Marketo': 'https://experienceleague.adobe.com/en/docs/marketo/using/product-docs/email-marketing/deliverability/set-up-a-custom-dkim-signature and https://experienceleague.adobe.com/en/docs/experience-cloud-kcs/kbarticles/ka-29420',
    'Postmark': 'https://postmarkapp.com/support/article/setting-up-dkim-for-your-domain and https://postmarkapp.com/support/article/910-how-do-i-add-a-custom-return-path',
    'Mailjet': 'https://documentation.mailjet.com/hc/en-us/articles/360049641733 and https://documentation.mailjet.com/hc/en-us/articles/360047253194',
    'Campaign Monitor': 'https://help.campaignmonitor.com/s/article/manage-your-own-authentication',
    'Customer.io': 'https://docs.customer.io/journeys/authentication/',
    'Zendesk': 'https://support.zendesk.com/hc/en-us/articles/4408822303386-Digitally-signing-your-email-with-DKIM',
    'Intercom': 'https://www.intercom.com/help/en/articles/9744849-connect-your-email-support-channel',
    'Microsoft 365': 'https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure',
    'Google Workspace': 'https://knowledge.workspace.google.com/admin/security/set-up-dkim',
    'ActiveCampaign': 'https://help.activecampaign.com/hc/en-us/articles/360015584680-Set-up-your-sending-domain',
  };

// The fixes in a sending service's own words (src/platform-setup.js).
// A platform header makes the name high confidence.
const UNAL = (d, s) => 'dkim=pass header.d=' + d + ' header.s=' + s + '; spf=pass smtp.mailfrom=b@bounce.' + d + '; ' + REJECT;
const OWN_DKIM = (rp) => 'dkim=pass header.d=shop.example header.s=s1; spf=pass smtp.mailfrom=b@' + rp + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example';
CASES.push(
  ['setup names: SendGrid, where one setup covers the signature and the return address', rcv({ ar: UNAL('sendgrid.net', 'smtpapi'), sigs: [['sendgrid.net', 'smtpapi']], extra: ['X-SG-EID: SyntheticEid'] })],
  ['setup names: Amazon SES, where the return address is its own setting', rcv({ ar: UNAL('amazonses.com', 'ses1'), sigs: [['amazonses.com', 'ses1']], extra: ['X-SES-Outgoing: 2026.10.23-198.51.100.7'] })],
  ['setup names: Mailjet with no signature, where support sets the return address', rcv({ ar: 'spf=pass smtp.mailfrom=b@bnc3.mailjet.com; dkim=none; ' + REJECT, extra: ['X-MJ-Mid: SyntheticMid'] })],
  ['setup names: Constant Contact pass, which offers no custom return address', rcv({ ar: OWN_DKIM('in.constantcontact.com'), sigs: [['shop.example', 's1']], extra: ['X-Roving-ID: 1234.5678'] })],
  ['setup names: Postmark pass, signed by the sender, return address not yet set', rcv({ ar: OWN_DKIM('pm.mtasv.net'), sigs: [['shop.example', 's1']], extra: ['X-PM-Message-Id: 00000000-synthetic'] })],
  ['setup names: Klaviyo pass, where finishing the domain setup sets the return address', rcv({ ar: 'dkim=pass header.d=klaviyomail.com header.s=kl; ' + OWN_DKIM('send.klaviyomail.com'), sigs: [['shop.example', 's1'], ['klaviyomail.com', 'kl']], above: ['Return-Path: <b@send.klaviyomail.com>'] })],
  ['setup names: HubSpot, where the return address needs a paid extra', rcv({ ar: UNAL('hubspotemail.net', 'hs1'), sigs: [['hubspotemail.net', 'hs1']], extra: ['X-HS-Cid: synthetic'] })],
);

function run(name, text, check, rec) {
  const r = HA.analyze(text, check || rec ? { keyCheck: check, recordCheck: rec } : undefined);
  if (!r.finding) throw new Error(name + ': no finding');
  return r.finding;
}

// Every Sentence a case shows, labelled, in page order.
// The rules card. The answer shows for every case; the rows only where
// full is set, for the cases that are there for them.
function ruleLines(f, full) {
  const out = [];
  const pair = (label, s) => out.push([label + ', plain', s.plain], [label + ', technical', s.technical]);
  if (!f.rules) return [['Bulk sender rules', 'none written']];
  pair('Bulk sender rules', f.rules.answer);
  if (!full) return out;
  f.rules.rows.forEach((r) => { out.push(['Rule ' + r.label + ' label, plain', r.word]); pair('Rule ' + r.label, r.line); });
  pair('Bulk sender rules, who they apply to', f.rules.scope);
  pair('Bulk sender rules, outside the headers', f.rules.outside);
  return out;
}
const RULES_FULL = (name) => /^rules: /.test(name) || name === 'record check: server has no name' || name === 'record check: brand logo set up with a certificate, server name matches';

function lines(f, full) {
  const out = [];
  const pair = (label, s) => { if (s) out.push([label + ', plain', s.plain], [label + ', technical', s.technical]); };
  out.push(['Plain headline', f.headline.plain], ['Technical headline', f.headline.technical]);
  pair('Cause', f.cause);
  if (f.consequence) pair('Policy', f.consequence); else out.push(['Policy', 'none written']);
  if (f.delivery) pair('Delivery', f.delivery); else out.push(['Delivery', 'none written']);
  ruleLines(f, full).forEach(x => out.push(x));
  pair('Delay', f.wait);
  f.details.forEach((s, i) => pair('Detail ' + (i + 1), s));
  f.fixes.forEach((s, i) => pair('Fix ' + (i + 1), s));
  f.flags.forEach((s, i) => pair('Flag ' + (i + 1), s));
  f.limits.forEach((s, i) => pair('Limit ' + (i + 1), s));
  if (f.signals) {
    for (const [q, x] of [['Sender', f.signals.sender], ['Spam', f.signals.spam]]) {
      pair(q + ' signals', x.answer);
      x.items.forEach((s, i) => pair(q + ' signal ' + (i + 1) + (s.technicalOnly ? ', in Technical details only' : ''), s));
    }
    if (f.signals.scope) pair('Signals, nothing fired', f.signals.scope);
  }
  if (f.keyCheck) {
    pair('Signature check', f.keyCheck.intro);
    f.keyCheck.results.forEach((x) => {
      out.push(['Signature check label, plain', x.word]);
      pair('Signature check, on arrival', x.recorded);
      pair('Signature check, today', x.line);
      if (x.who) pair('Signature check, who fixes it', x.who);
      x.steps.forEach((s, i) => pair('Signature check step ' + (i + 1), s));
      x.notes.forEach((s, i) => pair('Signature check note ' + (i + 1), s));
    });
    if (f.keyCheck.arc) {
      const x = f.keyCheck.arc;
      out.push(['Forwarding record label, plain', x.word]);
      pair('Forwarding record, on arrival', x.recorded);
      pair('Forwarding record, today', x.line);
      x.notes.forEach((s, i) => pair('Forwarding record note ' + (i + 1), s));
    }
  }
  if (f.recordCheck) {
    pair('Record check', f.recordCheck.intro);
    f.recordCheck.results.forEach((x) => {
      const n = 'Record check, ' + ({ dmarc: 'DMARC', spf: 'SPF', bimi: 'BIMI', ptr: 'reverse DNS' }[x.key] || x.key);
      out.push([n + ' label, plain', x.word]);
      pair(n + ' on arrival', x.recorded);
      pair(n + ' today', x.line);
      if (x.who) pair(n + ', who fixes it', x.who);
      x.notes.forEach((s, i) => pair(n + ' note ' + (i + 1), s));
    });
  }
  return out;
}

// Each filter code driven through providers.js with a synthetic field,
// so the line is what the page shows. One line per code.
function meanings() {
  const T = HA.providers.TABLES;
  const out = [];
  const decode = (hdrs, compauth) => {
    const fields = HA.parse.parseHeaders(block(hdrs.concat(message(FROM)))).fields;
    const auth = { compauth: compauth ? { result: compauth[0], reason: compauth[1], src: [] } : null };
    return [HA.providers.decodeMicrosoft(fields, auth)].concat(HA.providers.decodeGateways(fields)).filter(Boolean);
  };
  const emit = (vendor, groups) => { for (const g of groups) for (const it of g.items) out.push([vendor + ' ' + it.key + ' ' + it.raw + ' (' + it.level + ')', it.technical, it.plain]); };
  const ff = (k, v) => decode(['X-Forefront-Antispam-Report: ' + k + ':' + v]);
  // The card note, said once for every CAT, SCL and BCL value.
  const card = decode(['X-Forefront-Antispam-Report: CAT:NONE;SCL:1;BCL:0'])[0].note;
  out.push(['Microsoft card note', card.technical, card.plain]);
  for (const k of Object.keys(T.MS_CAT)) emit('Microsoft', ff('CAT', k));
  for (const k of Object.keys(T.MS_SFV)) emit('Microsoft', ff('SFV', k));
  for (const k of ['-1', '0', '1', '2', '5', '6', '7', '9', '10']) emit('Microsoft', ff('SCL', k));
  for (let n = 0; n <= 9; n++) emit('Microsoft', ff('BCL', String(n)));
  for (const k of ['1', '4', '9']) emit('Microsoft', decode(['X-MS-Exchange-Organization-PCL: ' + k]));
  for (const k of ['CAL', 'NLI', 'XYZ']) emit('Microsoft', ff('IPV', k));
  emit('Microsoft', ff('SRV', 'BULK'));
  for (const k of Object.keys(T.MS_SFTY)) emit('Microsoft', ff('SFTY', k));
  for (const k of Object.keys(T.MS_DIR)) emit('Microsoft', ff('DIR', k));
  for (const [k, v] of [['CIP', '198.51.100.44'], ['CTRY', 'US'], ['H', 'o1.sender.example'], ['PTR', 'o1.sender.example'], ['SFS', '(13230040)']]) emit('Microsoft', ff(k, v));
  for (const k of ['Internal', 'Anonymous', 'External', 'Partner']) emit('Microsoft', decode(['X-MS-Exchange-Organization-AuthAs: ' + k]));
  emit('Microsoft', decode(['X-MS-Exchange-Organization-AuthSource: BN3PEPF0000B077.namprd04.prod.outlook.com']));
  const codes = Object.keys(T.COMPAUTH).concat(['701', '702', '703', '704', '299', '399', '499', '699', '799', '999', '801']);
  // The result Microsoft writes with each hundreds class; 8xx is not in its table.
  const CA = { 0: 'fail', 1: 'pass', 2: 'softpass', 3: 'none', 4: 'none', 5: 'pass', 6: 'fail', 7: 'pass', 8: 'fail', 9: 'none' };
  for (const k of codes) emit('Microsoft', decode([], [CA[k[0]], k]));
  emit('Proofpoint', decode(['X-Proofpoint-Spam-Details: rule=notspam policy=default score=0 spamscore=0 phishscore=0 bulkscore=0 malwarescore=0 suspectscore=0 impostorscore=0 adultscore=0 mlxscore=0 clxscore=0']));
  emit('Proofpoint', decode(['X-Proofpoint-Spam-Details: rule=spam']));
  emit('Proofpoint', decode(['X-Proofpoint-Spam-Details: rule=custom_rule']));
  emit('Mimecast', decode(['X-Mimecast-Spam-Score: 4', 'X-Mimecast-Impersonation-Protect: Policy=Default;Similar Internal Domain=false;Similar Monitored External Domain=true', 'X-Mimecast-Bulk-Signature: yes']));
  emit('Mimecast', decode(['X-Mimecast-Impersonation-Protect: Policy=Default;Similar Internal Domain=false']));
  emit('Mimecast', decode(['X-Mimecast-Impersonation-Protect: opaque']));
  emit('Mimecast', decode(['X-Mimecast-Spam-Signature: x']));
  emit('Cisco', decode(['X-IronPort-Anti-Spam-Filtered: true', 'X-IronPort-Anti-Spam-Result: A0ABCD', 'X-IPAS-Result: A0ABCD', 'X-IronPort-Reputation: -3.1', 'X-IronPort-AV: E=Sophos;i="6.00"']));
  emit('Cisco', decode(['X-IronPort-MID: 12345']));
  emit('Barracuda', decode(['X-Barracuda-Spam-Status: Yes, SCORE=7.1 using global scores of TAG_LEVEL=3.5 QUARANTINE_LEVEL=1000.0 KILL_LEVEL=6.0']));
  emit('Barracuda', decode(['X-Barracuda-Spam-Status: No, SCORE=0.2 using global scores of TAG_LEVEL=3.5 KILL_LEVEL=6.0']));
  emit('Barracuda', decode(['X-Barracuda-Spam-Status: Maybe']));
  emit('Barracuda', decode(['X-Barracuda-Spam-Score: 1.5', 'X-Barracuda-Spam-Flag: YES']));
  emit('Barracuda', decode(['X-Barracuda-Spam-Flag: NO']));
  emit('SpamAssassin', decode(['X-Spam-Status: Yes, score=6.2 required=5.0 tests=BAYES_99,URIBL_BLOCKED']));
  emit('SpamAssassin', decode(['X-Spam-Status: No, score=0.1 required=5.0']));
  emit('SpamAssassin', decode(['X-Spam-Status: Unclear']));
  emit('SpamAssassin', decode(['X-Spam-Flag: YES', 'X-Spam-Score: 6.2']));
  emit('SpamAssassin', decode(['X-Spam-Flag: NO']));
  for (const k of Object.keys(T.RSPAMD_ACTIONS).concat(['quarantine'])) emit('Rspamd', decode(['X-Rspamd-Action: ' + k]));
  emit('Rspamd', decode(['X-Spamd-Result: default: True [16.20 / 15.00]']));
  emit('Rspamd', decode(['X-Spamd-Result: default: False [2.10 / 15.00]']));
  emit('Rspamd', decode(['X-Spamd-Result: unreadable']));
  return out;
}

// What the Delivery lines and the bulk sender rules card rest on. The
// three provider pages were read again on 2026-12-20 for the card. A
// line that none of these covers is not written.
const SOURCES = [
  ['RFC 9989, DMARC, section 4.7', 'what p=quarantine and p=reject ask of a receiver. Section 1 says a receiver is not required to honor the request. https://www.rfc-editor.org/rfc/rfc9989'],
  ['RFC 7960, sections 2.2 and 3.2.3', 'forwarding breaks SPF, and a mailing list that modifies a message breaks its DKIM signature. https://www.rfc-editor.org/rfc/rfc7960'],
  ['RFC 8301, section 3.1', 'rsa-sha1 signatures are not accepted. https://www.rfc-editor.org/rfc/rfc8301'],
  ['Google, Email sender guidelines', 'all senders need SPF or DKIM. Senders of 5,000 or more messages a day to Gmail accounts need SPF and DKIM, a DMARC record (p=none is enough), and a From domain aligned with the SPF or DKIM domain. Mail that falls short might be marked as spam or rejected with a 5.7.26 error. Every sender also needs valid forward and reverse DNS records, TLS for transmitting email, RFC 5322 format with a valid Message-ID, and a spam rate under 0.3%. Bulk senders need one-click unsubscribe (RFC 8058) on marketing and subscribed messages and a visible unsubscribe link in the body. https://support.google.com/a/answer/81126'],
  ['Yahoo, Sender Best Practices', 'all senders need SPF or DKIM. Bulk senders need both, a DMARC record of at least p=none that passes, and an aligned From domain. Every sender also needs valid forward and reverse DNS records, RFC 5321 and 5322 compliance, and a spam rate under 0.3%. Bulk senders need a working List-Unsubscribe that supports one-click for marketing and subscribed messages (the RFC 8058 method is highly recommended and mailto is acceptable), a visible unsubscribe link in the body, and unsubscribes honored within two days. The page does not mention TLS. Yahoo gives no number for bulk. https://senders.yahooinc.com/best-practices/'],
  ['Microsoft, Outlook\'s New Requirements for High Volume Senders (April 2025)', 'domains sending more than 5,000 messages a day to outlook.com, hotmail.com, and live.com need SPF and DKIM to pass and a DMARC record of at least p=none aligned with one of them. The post says both junk and rejection (550 5.7.515), so the lines say either. It does not mention TLS, reverse DNS, or one-click unsubscribe, and lists working unsubscribe links as a recommendation. https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730'],
];

// Where each bounce reading comes from (src/bounce.js SOURCES), read 2026-12-16.
const BOUNCE_SOURCES = [
  ['IANA, SMTP Enhanced Status Codes registry', 'the name of each X.subject.detail code (RFC 3463 and the RFCs that add to it). https://www.iana.org/assignments/smtp-enhanced-status-codes/'],
  ['RFC 5321, section 4.2.3', 'the three digit reply codes, with 556 from RFC 7504. https://www.rfc-editor.org/rfc/rfc5321'],
  ['RFC 3464', 'the delivery status notification: Final-Recipient, Action, Status, Remote-MTA, Diagnostic-Code. https://www.rfc-editor.org/rfc/rfc3464'],
  ['Google, Gmail SMTP errors and codes', 'https://support.google.com/a/answer/3726730'],
  ['Microsoft, Email nondelivery reports and SMTP errors in Exchange Online', 'https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online'],
  ['Microsoft, Outlook\'s New Requirements for High Volume Senders', 'the 550 5.7.515 refusal at outlook.com, hotmail.com, and live.com. https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730'],
  ['Microsoft, Outlook.com postmaster troubleshooting', 'https://sendersupport.olc.protection.outlook.com/pm/troubleshooting.aspx'],
  ['Yahoo Sender Hub, SMTP Error Codes', 'https://senders.yahooinc.com/smtp-error-codes/'],
];

// Every rule's sample reply, decoded: id, the reply, then both wordings.
function bounces() {
  const B = HA.bounce;
  return B.RULES.map((r) => {
    const x = B.decode(Object.assign(B.parseReply(r.eg), { provider: B.providerOf(r.eg, '') }));
    return [r.id + ' (' + r.family + ', ' + B.SOURCES[r.source] + ')', r.eg, x.says.technical, x.says.plain];
  });
}

// Invisible and direction control characters written as <U+200B>, as the page shows them.
const HIDDEN_G = new RegExp(HA.psl.HIDDEN.source, 'g');
const vis = (s) => String(s).replace(HIDDEN_G, c => '<U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + '>');

// Comparing two messages: the labels, then the summary for pairs of
// fixtures that cover each shape the summary takes.
const COMPARE_PAIRS = [
  ['The same message twice', 'dmarc-none.txt', 'dmarc-none.txt'],
  ['Same result, different senders', 'platform-sendgrid.txt', 'esp-unaligned.txt'],
  ['A forwarded failure beside a direct pass', 'forwarded.txt', 'gmail-show-original.txt'],
  ['Two passes that differ', 'subdomain-relaxed.txt', 'dmarc-pass-unaligned.txt'],
  ['Neither can be judged', 'two-from.txt', 'no-auth-results.txt'],
];
function compared() {
  const fx = (f) => HA.analyze(fs.readFileSync(path.join(__dirname, '..', 'test', 'fixtures', f), 'utf8'));
  let md = HA.compare.LABELS.map(([, t, p]) => '- ' + p + ' / ' + t).join('\n') + '\n\n' + Object.keys(HA.compare.UI).map(k => k + ': ' + HA.compare.UI[k]).join('\n\n') + '\n';
  for (const [name, a, b] of COMPARE_PAIRS) {
    const c = HA.compare.of(fx(a), fx(b));
    md += '\n### ' + name + '\n\nPlain: ' + c.summary.plain + '\n\nTechnical: ' + c.summary.technical + '\n';
  }
  md += '\nSecond paste unreadable. Plain: ' + HA.compare.of(fx('dmarc-none.txt'), HA.analyze('hello')).unread.plain + '\n';
  return md;
}

// The links from one message to the whole domain: one sentence, the same
// for every case but for the domain, and the link words.
function wholeDomain() {
  const n = run(CASES[0][0], CASES[0][1]).next;
  return [['Plain', n.intro.plain], ['Technical', n.intro.technical]].concat(Object.keys(HA.finding.NEXT_UI).map(k => [k, HA.finding.NEXT_UI[k]]));
}

function render() {
  let md = '# Sentence inventory\n';
  for (const [name, text, check, rec] of CASES) {
    md += '\n## ' + name + '\n\n';
    md += lines(run(name, text, check, rec), RULES_FULL(name)).map(([l, s]) => l + ': ' + vis(s)).join('\n\n') + '\n';
  }
  md += '\n## Delivery sources\n\n';
  md += SOURCES.map(x => x.join(': ')).join('\n\n') + '\n';
  md += '\n## Setup names by sending service\n\nRead from each service\'s own documentation on 2026-12-20. A service not listed gets the generic fix.\n\n';
  md += Object.keys(HA.platformSetup.SETUP).map((n) => { const x = HA.platformSetup.SETUP[n], r = x.rp; return n + ': ' + x.dkim + ', under ' + x.where + '. Return path: ' + (!r ? 'not stated' : r.kind === 'same' ? 'set by the same setup' : r.kind === 'none' ? 'no custom one offered' : (r.kind === 'addon' ? 'only with ' : '') + r.term + (r.kind === 'support' ? ', turned on by support' : '') + (r.where ? ', on ' + r.where : '')) + '. ' + SETUP_SOURCES[n]; }).join('\n\n') + '\n';
  md += '\n## Bulk sender rules labels\n\n';
  md += Object.keys(HA.finding.RULES_UI).map(k => k + ': ' + HA.finding.RULES_UI[k]).join('\n\n') + '\n';
  md += '\n## Signal questions\n\n';
  md += Object.keys(HA.finding.SIGNAL_UI).map(k => k + ': ' + HA.finding.SIGNAL_UI[k]).join('\n\n') + '\n';
  md += '\n## Signature check labels\n\n';
  md += Object.keys(HA.finding.KEY_UI).map(k => k + ': ' + HA.finding.KEY_UI[k]).join('\n\n') + '\n';
  md += '\n## Comparing two messages\n\n' + compared();
  md += '\n## Whole domain links\n\n';
  md += wholeDomain().map(([l, s]) => l + ': ' + s).join('\n\n') + '\n';
  md += '\n## Record check labels\n\n';
  md += Object.keys(HA.finding.REC_UI).map(k => k + ': ' + HA.finding.REC_UI[k]).join('\n\n') + '\n';
  md += '\n## On a sample\n\n';
  md += Object.keys(HA.finding.SAMPLE_UI).map(k => k + ': ' + HA.finding.SAMPLE_UI[k]).join('\n\n') + '\n';
  md += '\n## Returned message labels\n\n';
  md += Object.keys(HA.bounce.UI).map(k => k + ': ' + HA.bounce.UI[k]).join('\n\n') + '\n';
  md += '\n## Returned message readings\n\n';
  md += bounces().map(([id, eg, t, p]) => id + '. Reply: ' + eg + ' Technical: ' + t + ' Plain: ' + p).join('\n\n') + '\n';
  md += '\n## Returned message sources\n\n';
  md += BOUNCE_SOURCES.map(x => x.join(': ')).join('\n\n') + '\n';
  md += '\n## Filter code meanings\n\n';
  md += meanings().map(([code, t, p]) => code + '. Technical: ' + t + ' Plain: ' + p).join('\n\n') + '\n';
  return md;
}

const OUT = path.join(__dirname, '..', 'docs', 'sentences.md');
if (require.main === module) fs.writeFileSync(OUT, render());

module.exports = { SETUP_SOURCES, CASES, run, lines, ruleLines, meanings, wholeDomain, bounces, render, OUT };
