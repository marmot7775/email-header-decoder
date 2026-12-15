// compare.js: two analyzed messages, fact by fact.
//
// compare.of(A, B) takes two results of HA.analyze and returns
//   { summary: Sentence, rows: [{ key, label: { technical, plain },
//     a: { technical, plain }, b: { technical, plain }, differs }] }
// or { unread: Sentence } when the second paste holds no header block.
// compare.lines(c) gives the same comparison as lines of plain text,
// for the copied report.
//
// It lists what differs and stops there. Two messages rarely differ in
// one thing only, so the page never says which difference caused a
// different result. Nothing here is looked up: both sides are what each
// message's own headers recorded.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const say = HA.parse.sentence;

  const UI = { a: 'This message', b: 'The other message', differs: 'Differs', fact: 'What was compared', report: 'Compared with another message:' };
  const LABELS = [
    ['result', 'DMARC result', 'The sender check (DMARC)'],
    ['from', 'From domain', 'The sender\'s domain'],
    ['spf', 'SPF', 'The approved servers check (SPF)'],
    ['dkim', 'DKIM signatures', 'The signatures (DKIM)'],
    ['rp', 'Return-Path domain', 'The hidden return address (Return-Path)'],
    ['platform', 'Sending platform', 'The sending service'],
    ['origin', 'First relay', 'The server that handed the message over'],
    ['receiver', 'Receiver', 'The receiving system'],
    ['forwarded', 'Forwarding', 'Whether it was forwarded'],
  ];
  const SPF_PLAIN = { fail: 'Failed', softfail: 'Failed', none: 'No list published', neutral: 'No clear answer', permerror: 'Set up wrong', temperror: 'Couldn\'t be read' };
  const org = (d) => { const o = d ? HA.psl.lookup(String(d).toLowerCase()).orgKey : ''; return o || String(d || '').toLowerCase(); };
  const val = (key, technical, plain) => ({ key, technical, plain: plain === undefined ? technical : plain });

  // One message's facts. key is what two messages are compared on; the
  // two texts are what the page shows.
  function facts(R) {
    const f = R.finding, al = R.alignment, out = {};
    out.result = val(f.status, HA.finding.STATUS_WORD[f.status]);
    out.from = al.from.defined && al.from.domain ? val(al.from.key, al.from.domain) : val('', 'No single From domain', 'No single sender');
    const s = R.auth.spf;
    if (!s || s.absent || !s.result) out.spf = val('', 'Not recorded');
    else {
      const d = s.domain || '';
      out.spf = val([s.result, org(d), !!s.aligned].join('|'),
        s.result + (d ? ' for ' + d : '') + (s.result === 'pass' ? (s.aligned ? ', aligned' : ', not aligned') : ''),
        s.result === 'pass' ? 'Passed' + (d ? ' for ' + d : '') + (s.aligned ? ', which matches the sender\'s domain' : ', which isn\'t the sender\'s domain')
          : (SPF_PLAIN[s.result] || 'No clear answer') + (d ? ' for ' + d : ''));
    }
    const sigs = al.rows.filter(r => r.kind === 'dkim' && !r.absent && r.domain);
    if (!sigs.length) out.dkim = val('', 'None recorded', 'No signature recorded');
    else {
      const each = Array.from(new Map(sigs.map(r => [[r.domain, r.result, !!r.aligned].join('|'), r])).values()).sort((x, y) => x.domain < y.domain ? -1 : x.domain > y.domain ? 1 : 0);
      out.dkim = val(each.map(r => [org(r.domain), r.result, !!r.aligned].join('|')).sort().join(' '),
        each.map(r => r.domain + ' ' + (r.result || 'no result recorded') + (r.passed ? (r.aligned ? ', aligned' : ', not aligned') : '')).join('. '),
        each.map(r => r.domain + (r.passed ? ' passed' + (r.aligned ? ' and matches the sender\'s domain' : ' but isn\'t the sender\'s domain') : r.result ? ' failed' : ' has no result recorded')).join('. '));
    }
    const rp = R.message.returnPath;
    out.rp = rp && rp.domain ? val(org(rp.domain), rp.domain.toLowerCase()) : rp ? val('<>', 'Empty (<>)', 'Empty') : val('', 'Not present', 'Not shown');
    const p = R.decoded.platform;
    out.platform = p && p.name ? val(p.name, p.name + (p.confidence === 'high' ? '' : ' (' + p.confidence + ' confidence)'), p.name + (p.confidence === 'high' ? '' : ' (likely)')) : val('', 'Not named');
    const t = R.chain.trust || {};
    const helo = String(t.originHelo || '').toLowerCase(), ip = t.originIp || R.chain.originIp || '';
    out.origin = helo || ip ? val(helo.includes('.') ? org(helo) : ip, (helo ? helo + ' ' : '') + (ip ? '[' + ip + ']' : '').trim(), helo || ip) : val('', 'Not shown');
    out.receiver = t.operator ? val(String(t.operator).toLowerCase(), t.operator) : val('', 'Not named');
    const fw = f.forwarded || {};
    const by = (fw.by || []).join(', ');
    out.forwarded = fw.yes ? val('yes|' + by, 'Yes' + (by ? ', by ' + by : ''), 'Forwarded' + (by ? ' by ' + by : '')) : val('no', 'No', 'Not forwarded');
    return out;
  }

  const lower = (s) => s.charAt(0).toLowerCase() + s.slice(1);
  const list = (xs) => xs.length < 2 ? xs.join('') : xs.slice(0, -1).join(', ') + (xs.length > 2 ? ',' : '') + ' and ' + xs[xs.length - 1];

  function of(A, B) {
    if (!B || !B.input || !B.input.blockFound || !B.finding) return { unread: say('unknown', 'The second paste holds no header block this page can read.', 'The second paste holds nothing this page can read as a message.', []) };
    const fa = facts(A), fb = facts(B);
    const rows = LABELS.map(([key, technical, plain]) => ({ key, label: { technical, plain }, a: fa[key], b: fb[key], differs: fa[key].key !== fb[key].key }));
    const diff = rows.filter(r => r.differs && r.key !== 'result');
    const sameResult = !rows[0].differs;
    const wa = fa.result.plain, wb = fb.result.plain;
    let technical, plain;
    if (sameResult) {
      technical = 'Both messages have the same DMARC result: ' + wa + '.';
      plain = 'Both messages got the same result: ' + wa + '.';
    } else {
      technical = 'The DMARC results differ. This message: ' + wa + '. The other message: ' + wb + '.';
      plain = 'The two messages got different results. This message: ' + wa + '. The other message: ' + wb + '.';
    }
    if (diff.length) {
      const lead = sameResult ? ' They differ in ' : ' They also differ in ';
      // A protocol or field name keeps its capital inside the sentence.
      technical += lead + list(diff.map(r => /^(SPF|DKIM|DMARC|From|Return-Path)/.test(r.label.technical) ? r.label.technical : lower(r.label.technical))) + '.';
      plain += lead + list(diff.map(r => lower(r.label.plain))) + '.';
    } else {
      technical += sameResult ? ' They agree on every fact compared here.' : ' Nothing else compared here differs, so the reason lies in something these facts do not hold.';
      plain += sameResult ? ' They match on everything compared here.' : ' Nothing else compared here differs, so the reason is something this comparison doesn\'t cover.';
    }
    if (!sameResult && diff.length) {
      technical += ' The headers do not say which difference decided the result.';
      plain += ' This page can\'t tell which difference decided the result.';
    }
    if (rows[1].differs && fa.from.key && fb.from.key && org(fa.from.key) !== org(fb.from.key)) {
      technical += ' The From domains belong to different organizational domains, so each message was judged against a different DMARC record.';
      plain += ' The two messages come from different senders, so each was checked against its own sender\'s settings.';
    }
    return { summary: say(sameResult && !diff.length ? 'pass' : 'unknown', technical, plain, []), rows };
  }

  // The comparison for the copied report: the summary, then each fact
  // with both values under it, then the summary in technical words.
  // Nothing for a second paste that could not be read.
  function lines(c) {
    if (!c || c.unread) return [];
    const L = [UI.report + ' ' + c.summary.plain];
    for (const r of c.rows) L.push(r.label.plain + (r.differs ? ' (' + UI.differs.toLowerCase() + ')' : ''), '  ' + UI.a + ': ' + r.a.plain, '  ' + UI.b + ': ' + r.b.plain);
    L.push('Technical: ' + c.summary.technical);
    return L;
  }

  HA.compare = { of, lines, facts, UI, LABELS };
  // Node: require() returns this layer; the browser reads HA instead.
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.compare;
})(typeof globalThis !== 'undefined' ? globalThis : this);
