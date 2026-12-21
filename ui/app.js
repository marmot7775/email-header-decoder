// app.js: rendering only. Takes the analyze() result and writes the page.
// No parsing logic lives here; every value comes from the result object,
// and every value with a src can light its raw lines.
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  // Invisible and direction control characters show as <U+200B>, so what
  // the reader sees is what the string holds (issue 31).
  const HIDDEN_G = new RegExp(HA.psl.HIDDEN.source, 'g');
  const vis = (s) => String(s === null || s === undefined ? '' : s).replace(HIDDEN_G, c => '<U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + '>');
  const esc = (s) => vis(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtDur = HA.received.fmtDur;

  // Delay bands, upper bounds in seconds. The colors are the --delay-*
  // tokens in page.html. Tune both against real mail.
  const DELAY_BANDS = [[2, 'neutral'], [60, 'info'], [600, 'warn'], [Infinity, 'fail']];
  const band = (sec) => DELAY_BANDS.find(b => sec < b[0])[1];
  // Bars run on a log scale so a 2 second hop still shows next to a 2 hour one.
  const barPct = (sec, max) => sec > 0 && max > 0 ? Math.max(2, Math.round(Math.log1p(sec) / Math.log1p(max) * 100)) : 0;
  const bar = (sec, max) => '<div class="bar" aria-hidden="true"><i class="d-' + band(Math.max(0, sec)) + '" style="width:' + barPct(sec, max) + '%"></i></div>';

  const STATES = { pass: ['✓', 'Pass'], caveat: ['!', 'Caveat'], fail: ['✕', 'Fail'], unknown: ['?', 'Unknown'], info: ['i', 'Info'] };
  // Filter items carry a level; each maps to a chip class and its word.
  const LEVELS = { pass: ['pass', 'Pass'], info: ['info', 'Info'], warn: ['caveat', 'Warn'], fail: ['fail', 'Fail'] };
  const STATUS_WORD = HA.finding.STATUS_WORD;

  let R = null;
  let sample = '';
  // Plain first: the headline has to make sense to the person who owns the
  // domain. The technical line sits under it either way. Nothing is stored.
  // One output: the finding speaks plainly, the details and Full analysis
  // carry the technical wording.
  const voice = 'technical';

  // State chip: symbol and word carry the state, color repeats it.
  function chip(state, label) {
    const s = STATES[state] || STATES.unknown;
    const word = label || s[1];
    const sr = label && label !== s[1] ? '<span class="sr-only">' + s[1] + ': </span>' : '';
    return '<span class="st ' + state + '"><span class="sym" aria-hidden="true">' + s[0] + '</span>' + sr + esc(word) + '</span>';
  }

  function linesOf(src) {
    const ls = [];
    for (const i of src || []) { const f = R.fields[i]; if (f) ls.push(f.lines[0] + 1, f.lines[1] + 1); }
    if (!ls.length) return '';
    const lo = Math.min.apply(null, ls), hi = Math.max.apply(null, ls);
    return lo === hi ? 'L' + lo : 'L' + lo + ' to ' + hi;
  }
  function srcAttr(src) { return ' data-src="' + esc((src || []).join(',')) + '"'; }
  function srcBtn(src) {
    if (!src || !src.length) return '';
    const names = Array.from(new Set(src.map(i => R.fields[i] && R.fields[i].name))).join(', ');
    return '<button type="button" class="src"' + srcAttr(src) + ' aria-label="Show source lines: ' + esc(names) + ', ' + linesOf(src) + '">' + linesOf(src) + '</button>';
  }
  function prov(src, html) {
    if (!src || !src.length) return html;
    return '<button type="button" class="prov"' + srcAttr(src) + ' title="Show the raw lines this came from">' + html + '</button>';
  }

  function says(list, v) {
    if (!list || !list.length) return '';
    return '<ul class="says">' + list.map(s => '<li class="say">' + chip(s.state) + '<span class="txt">' + esc(s[v || voice]) + srcBtn(s.src) + '</span></li>').join('') + '</ul>';
  }

  function fmtUtc(ms) {
    if (ms === null || ms === undefined) return '';
    return new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
  }

  const cap = (x) => x ? x.charAt(0).toUpperCase() + x.slice(1) : '';
  const RANK = { pass: 0, caveat: 1, fail: 2, unknown: 3 };

  // The four checks at a glance. Each tile reads values already in the
  // result; none of them decides anything the finding does not.
  function tiles() {
    const rows = R.alignment.rows;
    const plain = true;
    const idWord = (x) => !x || x.absent ? 'Not recorded' : x.state === 'pass' ? (plain ? 'Passed' : 'Pass, aligned') : x.state === 'caveat' && x.sha1 && x.relaxed ? 'Passed, outdated signature' : x.state === 'caveat' ? (plain ? 'Passed for another domain' : 'Pass, not aligned') : x.result ? (plain && x.result === 'fail' ? 'Failed' : cap(x.result)) : 'Not reported';
    const idState = (x) => !x || x.absent ? 'unknown' : x.state;
    const spf = rows.find(x => x.kind === 'spf');
    const dkims = rows.filter(x => x.kind === 'dkim' && !x.absent).sort((a, b) => RANK[a.state] - RANK[b.state]);
    const dk = dkims[0];
    const out = [];
    const hopWord = (n) => n + (plain ? ' handoff' : ' hop') + (n === 1 ? '' : 's');
    out.push({ k: 'SPF', q: 'Was the sending server allowed?', state: idState(spf), v: idWord(spf), d: spf && !spf.absent ? (plain ? 'checked ' : '') + spf.domain : '', jump: 'alignment' });
    out.push({ k: 'DKIM', q: 'Was it signed by the sender?', state: idState(dk), v: dk ? idWord(dk) : 'No signature', d: dk ? (plain ? 'signed by ' : 'd=') + dk.domain + (dkims.length > 1 ? ' and ' + (dkims.length - 1) + ' more' : '') : '', jump: 'alignment' });
    const d = R.auth.dmarc, c = R.auth.computed;
    if (d.reported) {
      const pol = d.policy.p ? (plain ? ({ none: 'failures: watch only', quarantine: 'failures go to spam', reject: 'failures refused' }[d.policy.p] || 'setting: ' + d.policy.p) : 'p=' + d.policy.p) : d.policy.action && !plain ? 'action=' + d.policy.action : '';
      const mismatch = c.result !== 'none' && c.result !== d.result ? 'computed here: ' + c.result : '';
      out.push({ k: 'DMARC', q: 'Does it pass as the From domain?', state: mismatch && d.state === 'pass' ? 'caveat' : d.state, v: plain ? ({ pass: 'Passed', fail: 'Failed', none: 'No DMARC setting' }[d.result] || cap(d.result)) : cap(d.result), d: [pol, mismatch].filter(Boolean).join(', '), jump: 'auth' });
    } else if (c.result === 'none') out.push({ k: 'DMARC', q: 'Does it pass as the From domain?', state: 'unknown', v: 'Not reported', d: '', jump: 'auth' });
    else out.push({ k: 'DMARC', q: 'Does it pass as the From domain?', state: c.result === 'pass' ? 'pass' : 'fail', v: cap(c.result), d: 'computed here; the receiver reported none', jump: 'auth' });
    // A forward the finding already blamed: say what passed before it, from
    // the first ARC set's results, so the tiles agree with the headline.
    if (R.finding.status === 'forwarded') {
      const first = (R.auth.arc.instances || []).find(x => x.i === 1);
      const before = first ? first.preForward : [];
      for (const t of out) {
        const m = t.k.toLowerCase();
        if (t.state !== 'pass' && before.some(x => x.method === m && x.state === 'pass')) {
          t.state = 'caveat';
          t.v = t.v + ' after the forward';
          t.d = 'passed before it' + (t.d ? '; ' + t.d : '');
        }
      }
    }
    const ch = R.chain;
    if (ch.totalSec !== null && ch.totalSec >= 0) {
      const b = band(ch.totalSec);
      out.push({ k: 'Delivery', q: 'How long did it take?', state: b === 'fail' ? 'fail' : b === 'warn' ? 'caveat' : 'pass', v: fmtDur(ch.totalSec), d: hopWord(ch.count) + (ch.trust.operator ? ', received by ' + ch.trust.operator : ''), jump: 'path' });
    } else out.push({ k: 'Delivery', q: 'How long did it take?', state: 'unknown', v: 'Unknown', d: hopWord(ch.count), jump: 'path' });
    return out;
  }
  // A phone tile is narrow: let a domain break after a dot, never mid word.
  const breakable = (x) => esc(x).replace(/\./g, '.<wbr>');
  function tileHtml(t) {
    return '<button type="button" class="tile ' + t.state + '" data-jump="' + t.jump + '"><span class="tk">' + t.k + '</span><span class="tq">' + esc(t.q) + '</span>' +
      '<span class="tv"><span class="sym" aria-hidden="true">' + (STATES[t.state] || STATES.unknown)[0] + '</span>' + esc(t.v) + '</span>' + (t.d ? '<span class="td">' + breakable(t.d) + '</span>' : '') + '</button>';
  }

  // Two questions under the headline, answered from the result: is the
  // sender who it appears to be, and did the receiving system treat it as
  // spam. Each signal is listed with its reason. Words come from finding.js.
  const SIGNAL_UI = HA.finding.SIGNAL_UI;
  // An item marked technicalOnly repeats the headline or another item in
  // plain words. It stays in Technical details only.
  function plainItems(x) {
    return x.items.filter(i => !i.technicalOnly);
  }
  function signalsHtml(sg) {
    if (!sg) return '';
    const row = (q, x) => '<div class="sig ' + x.state + '"><p class="sig-q">' + esc(q) + '</p><p class="sig-a"><span class="sym" aria-hidden="true">' + (STATES[x.state] || STATES.unknown)[0] + '</span>' + esc(x.answer.plain) + '</p>' +
      (plainItems(x).length ? '<ul class="sig-items">' + plainItems(x).map(i => '<li>' + esc(i.plain) + '</li>').join('') + '</ul>' : '') + '</div>';
    return '<div class="signals">' + row(SIGNAL_UI.sender, sg.sender) + row(SIGNAL_UI.spam, sg.spam) + '</div>' + (sg.scope ? '<p class="fpara sig-scope">' + esc(sg.scope.plain) + '</p>' : '');
  }

  // The bulk sender rules, row by row: the answer, each rule with its
  // word and its reason, then what applies and what the headers leave out.
  const RULES_UI = HA.finding.RULES_UI;
  function rulesHtml(ru) {
    if (!ru) return '';
    const sym = (st) => '<span class="sym" aria-hidden="true">' + (STATES[st] || STATES.unknown)[0] + '</span>';
    return '<h3>' + esc(RULES_UI.head) + '</h3><div class="sig ' + ru.state + '"><p class="sig-q">' + esc(RULES_UI.question) + '</p><p class="sig-a">' + sym(ru.state) + esc(ru.answer.plain) + '</p></div>' +
      '<ul class="rules">' + ru.rows.map(r => '<li class="rule ' + r.state + '"><span class="rule-k">' + sym(r.state) + esc(r.label) + '</span> <span class="rule-w">' + esc(r.word) + '</span><span class="rule-t">' + esc(r.line.plain) + '</span></li>').join('') + '</ul>' +
      '<p class="fpara sig-scope">' + esc(ru.scope.plain) + '</p><p class="fpara sig-scope">' + esc(ru.outside.plain) + '</p>';
  }

  // The finding, top down: what happened, what to do, why, what the DMARC
  // setting did, what it means from here on, then the four checks and the
  // two lookups. Each part sits under a label that says what it is. The
  // evidence and the limits fold away under it.
  function renderFinding() {
    const f = R.finding;
    const para = (s) => s ? '<p class="fpara">' + esc(s.plain) + '</p>' : '';
    $('finding').className = 'card finding s-' + f.state;
    let h = '<h2 id="h-finding">Finding</h2><div class="fhead">' + chip(f.state, STATUS_WORD[f.status]) +
      '<p class="headline">' + esc(f.headline.plain) + '</p>' +
      '</div>';
    h += signalsHtml(f.signals);
    if (f.fixes.length) h += '<h3>What to do</h3><ol class="steps">' + f.fixes.map(x => '<li><span class="txt">' + esc(x.plain) + '</span></li>').join('') + '</ol>';
    else if (f.state === 'pass') h += '<h3>What to do</h3><p class="fpara">Nothing to fix.</p>';
    if (f.cause) h += '<h3>Why</h3>' + para(f.cause);
    if (f.consequence) h += '<h3>What the DMARC setting did</h3>' + para(f.consequence);
    if (f.delivery) h += '<h3>What this means from here on</h3>' + para(f.delivery);
    h += rulesHtml(f.rules);
    if (f.wait) h += '<h3>The delay</h3>' + para(f.wait);
    h += '<h3>The checks</h3><div class="tiles">' + tiles().map(tileHtml).join('') + '</div>';
    h += keyCheckHtml();
    h += recordCheckHtml();
    // From one message to the whole domain. Never for a built-in sample,
    // whose domains are made up.
    if (f.next && !sample) {
      h += '<h3>' + esc(HA.finding.NEXT_UI.head) + '</h3>' + para(f.next.intro) + nextLinks(f.next);
    }
    // A sample runs neither lookup: one line here, not two empty sections.
    if (sample && (hasKeyCheck() || hasRecordCheck())) h += '<p class="fpara note-line">' + esc(HA.finding.SAMPLE_UI.checks) + '</p>';
    // The same finding in the protocol's terms, with the lines it came from.
    const tp = (s) => s ? '<p class="fpara">' + esc(s.technical) + srcBtn(s.src) + '</p>' : '';
    h += '<details class="more" id="finding-more"><summary>Technical details</summary>';
    h += tp(f.headline) + tp(f.cause) + tp(f.consequence) + tp(f.delivery) + tp(f.wait);
    if (f.fixes.length) h += '<h3>Fixes</h3>' + says(f.fixes);
    if (f.details.length) h += '<h3>Evidence</h3>' + says(f.details);
    if (f.signals) h += '<h3>Sender and spam signals</h3>' + says([f.signals.sender.answer].concat(f.signals.sender.items, [f.signals.spam.answer], f.signals.spam.items));
    if (f.rules) h += '<h3>' + esc(RULES_UI.head) + '</h3>' + says([f.rules.answer].concat(f.rules.rows.map(r => r.line), [f.rules.scope, f.rules.outside]));
    if (f.limits.length) h += '<h3>What these headers cannot show</h3>' + says(f.limits);
    h += '</details>';
    $('finding').innerHTML = h;
  }

  // The signature check: a button, then what it found. Nothing is looked
  // up until the button is pressed, and never for a built-in sample. Every
  // word comes from finding.js; this only lays it out.
  const KEY_UI = HA.finding.KEY_UI;
  let keyBusy = false, lastCheck = null, fileOf = null;
  // The record check is held the same way as the signature check: for the
  // text it was run on, and no longer.
  let recBusy = false, lastRec = null;
  const analyzeNow = (text) => HA.analyze(text, lastCheck || lastRec ? { keyCheck: lastCheck ? lastCheck.check : undefined, recordCheck: lastRec ? lastRec.check : undefined } : undefined);
  const hasKeyCheck = () => R.auth.signatures.length > 0 || R.auth.arc.present;
  const hasRecordCheck = () => R.alignment.from.defined || (R.auth.spf && !R.auth.spf.absent);
  function keyCheckHtml() {
    const hasArc = R.auth.arc.present;
    if (!hasKeyCheck() || sample) return '';
    const kc = R.finding.keyCheck;
    let h = '<h3 id="h-keycheck">The signature</h3>';
    if (kc) {
      h += '<p class="fpara">' + esc(kc.intro.plain) + '</p>';
      for (const x of kc.results) {
        h += '<div class="kc s-' + x.state + '">' +
          '<p class="kc-id">' + chip(x.state, x.word) + '<span class="mono">' + esc(x.d) + '</span></p>' +
          '<dl class="kc-two"><dt>' + esc(KEY_UI.arrived) + '</dt><dd>' + esc(x.recorded.plain) + '</dd>' +
          '<dt>' + esc(KEY_UI.today) + '</dt><dd>' + esc(x.line.plain) + '</dd></dl>';
        if (x.who) h += '<p class="fpara"><strong>' + esc(KEY_UI.who) + ':</strong> ' + esc(x.who.plain) + '</p>';
        // Steps the finding already lists under What to do are not said twice.
        const listed = x.steps.length && x.steps.every(st => R.finding.fixes.some(fx => fx.plain === st.plain));
        if (x.steps.length && !listed) h += '<ol class="steps">' + x.steps.map(st => '<li><span class="txt">' + esc(st.plain) + '</span></li>').join('') + '</ol>';
        for (const n of x.notes) h += '<p class="fpara">' + esc(n.plain) + '</p>';
        h += '<details class="more"><summary>Technical details</summary><p class="fpara">' + esc(kc.intro.technical) + '</p>' + says([x.recorded, x.line].concat(x.who ? [x.who] : [], x.steps, x.notes)) +
          (x.facts.length ? '<dl class="meta kc-facts">' + x.facts.map(([k, v]) => '<dt>' + esc(k) + '</dt><dd class="mono">' + esc(v) + '</dd>').join('') + '</dl>' : '') + '</details></div>';
      }
    }
    // The ARC chain: every seal and the newest message signature, as one result.
    if (kc && kc.arc) {
      const x = kc.arc;
      h += '<div class="kc s-' + x.state + '">' +
        '<p class="kc-id">' + chip(x.state, x.word) + '<span>' + esc(KEY_UI.arc) + '</span></p>' +
        '<dl class="kc-two"><dt>' + esc(KEY_UI.arrived) + '</dt><dd>' + esc(x.recorded.plain) + '</dd>' +
        '<dt>' + esc(KEY_UI.today) + '</dt><dd>' + esc(x.line.plain) + '</dd></dl>';
      for (const n of x.notes) h += '<p class="fpara">' + esc(n.plain) + '</p>';
      h += '<details class="more"><summary>Technical details</summary><p class="fpara">' + esc(kc.intro.technical) + '</p>' + says([x.recorded, x.line].concat(x.notes)) +
        (x.facts.length ? '<dl class="meta kc-facts">' + x.facts.map(([k, v]) => '<dt>' + esc(k) + '</dt><dd class="mono">' + esc(v) + '</dd>').join('') + '</dl>' : '') + '</details></div>';
    }
    const failed = R.auth.dkim.some(k => k.result && k.result !== 'pass');
    h += '<div class="kc-go"><button type="button" class="btn' + (kc ? '' : ' primary') + '" id="key-check"' + (keyBusy ? ' disabled' : '') + '>' + esc(keyBusy ? KEY_UI.busy : kc ? KEY_UI.again : failed ? KEY_UI.failed : KEY_UI.check) + '</button>' +
      '<p class="note-line">' + esc(hasArc ? KEY_UI.underArc : KEY_UI.under) + '</p></div>';
    return h;
  }
  // The text the check verifies: the file's own bytes when the box still
  // holds what the file put there, else the box as it stands.
  function runKeyCheck() {
    if (!R || keyBusy || sample) return;
    const text = $('headers').value;
    const file = fileOf && fileOf.shown === text ? fileOf : null;
    keyBusy = true;
    renderFinding();
    const done = (check) => {
      keyBusy = false;
      if (!R) return;
      // The box changed while the lookup ran: its answer is for other text and
      // is dropped, and the button is drawn again so it does not stay on
      // Checking, disabled.
      if ($('headers').value !== text) { renderFinding(); return; }
      lastCheck = check ? { text, check } : null;
      R = analyzeNow(text);
      renderAll();
      const kc = R.finding.keyCheck;
      if (kc && (kc.results.length || kc.arc)) announce(kc.results.concat(kc.arc ? [kc.arc] : []).map(x => x.word + ': ' + x.line.plain).join(' '));
      const b = $('key-check');
      if (b) b.focus({ preventScroll: true });
    };
    const subtle = typeof crypto !== 'undefined' && crypto.subtle ? crypto.subtle : null;
    HA.dkimkey.checkAll(file ? file.exact : text, (u, o) => fetch(u, o), { source: file ? 'file' : 'paste', encoding: file ? 'latin1' : 'utf8', truncated: !!(file && file.truncated), subtle }).then(done, () => done(null));
  }

  // The record check: a button, then the DMARC setting and the SPF list as
  // they stand today, each beside what the receiver recorded. Nothing is
  // looked up until the button is pressed, and never for a built-in sample.
  // Every word comes from finding.js.
  const REC_UI = HA.finding.REC_UI;
  function recordCheckHtml() {
    if (!hasRecordCheck() || sample) return '';
    const rc = R.finding.recordCheck;
    let h = '<h3 id="h-reccheck">The DNS settings today</h3>';
    if (rc) {
      h += '<p class="fpara">' + esc(rc.intro.plain) + '</p>';
      for (const x of rc.results) {
        h += '<div class="kc s-' + x.state + '">' +
          '<p class="kc-id">' + chip(x.state, x.word) + '<span>' + esc(x.title) + '</span><span class="mono">' + esc(x.domain) + '</span></p>' +
          '<dl class="kc-two"><dt>' + esc(REC_UI.arrived) + '</dt><dd>' + esc(x.recorded.plain) + '</dd>' +
          '<dt>' + esc(REC_UI.today) + '</dt><dd>' + esc(x.line.plain) + '</dd></dl>';
        if (x.who) h += '<p class="fpara"><strong>' + esc(REC_UI.who) + ':</strong> ' + esc(x.who.plain) + '</p>';
        for (const n of x.notes) h += '<p class="fpara">' + esc(n.plain) + '</p>';
        h += '<details class="more"><summary>Technical details</summary><p class="fpara">' + esc(rc.intro.technical) + '</p>' + says([x.recorded, x.line].concat(x.who ? [x.who] : [], x.notes)) +
          (x.facts.length ? '<dl class="meta kc-facts">' + x.facts.map(([k, v]) => '<dt>' + esc(k) + '</dt><dd class="mono">' + esc(v) + '</dd>').join('') + '</dl>' : '') + '</details></div>';
      }
    }
    h += '<div class="kc-go"><button type="button" class="btn' + (rc ? '' : ' primary') + '" id="rec-check"' + (recBusy ? ' disabled' : '') + '>' + esc(recBusy ? REC_UI.busy : rc ? REC_UI.again : REC_UI.go) + '</button>' +
      '<p class="note-line">' + esc(REC_UI.under) + '</p></div>';
    return h;
  }
  function runRecordCheck() {
    if (!R || recBusy || sample) return;
    const text = $('headers').value;
    recBusy = true;
    renderFinding();
    const done = (check) => {
      recBusy = false;
      if (!R) return;
      // The box changed while the lookup ran: its answer is for other text and
      // is dropped, and the button is drawn ready again.
      if ($('headers').value !== text) { renderFinding(); return; }
      lastRec = check ? { text, check } : null;
      R = analyzeNow(text);
      renderAll();
      const rc = R.finding.recordCheck;
      if (rc && rc.results.length) announce(rc.results.map(x => x.title + ': ' + x.word + '. ' + x.line.plain).join(' '));
      const b = $('rec-check');
      if (b) b.focus({ preventScroll: true });
    };
    HA.dnsrecords.checkAll(R, (u, o) => fetch(u, o), { age: true }).then(done, () => done(null));
  }

  // A plain text report for a ticket or an email to a client.
  // hide: for a ticket or a client email. The subject is left out and the
  // part of each address before the @ is hidden; domains stay.
  function reportText(hide) {
    const f = R.finding, m = R.message, L = ['Email Header Decoder report (beta)' + (hide ? ', addresses hidden' : '')];
    // A returned message reads first; with no headers it is the whole report.
    if (R.bounce) {
      L.push('');
      HA.bounce.lines(R.bounce).forEach(l => L.push(l));
      if (!f) { const out = L.join('\n'); return vis(hide ? HA.parse.hideAddresses(out) : out); }
      L.push('');
    }
    if (m.subject) L.push('Subject: ' + (hide ? '(hidden)' : (m.subject.value || '(empty)')));
    // Hidden, the From line is built from the domain alone: an address in
    // an odd form (a space in it, a quoted part) never reaches the report.
    if (m.from) L.push('From: ' + (hide ? '[hidden]' + (m.from.domain ? '@' + m.from.domain : '') : m.from.address));
    if (m.date) L.push('Date: ' + m.date.text);
    L.push('', STATUS_WORD[f.status] + ': ' + f.headline.plain);
    if (f.headline.technical !== f.headline.plain) L.push('Technical: ' + f.headline.technical);
    if (f.signals) for (const [q, x] of [[SIGNAL_UI.sender, f.signals.sender], [SIGNAL_UI.spam, f.signals.spam]]) { L.push('', q + ' ' + x.answer.plain); plainItems(x).forEach(i => L.push('- ' + i.plain)); }
    if (f.signals && f.signals.scope) L.push('', f.signals.scope.plain);
    if (f.fixes.length) { L.push('', 'What to do:'); f.fixes.forEach(x => L.push('- ' + x.plain)); }
    else if (f.state === 'pass') L.push('', 'What to do: Nothing to fix.');
    if (f.cause) L.push('', 'Why: ' + f.cause.plain);
    if (f.consequence) L.push('', 'What the DMARC setting did: ' + f.consequence.plain);
    if (f.delivery) L.push('', 'What this means from here on: ' + f.delivery.plain);
    if (f.rules) { L.push('', HA.finding.RULES_UI.question + ' ' + f.rules.answer.plain); f.rules.rows.forEach(r => L.push('- ' + r.label + ': ' + r.word + '. ' + r.line.plain)); L.push(f.rules.scope.plain, f.rules.outside.plain); }
    if (f.wait) L.push('', 'The delay: ' + f.wait.plain);
    L.push('', 'The checks:');
    for (const t of tiles()) L.push(t.k + ': ' + t.v + (t.d ? ' (' + t.d + ')' : ''));
    if (f.keyCheck) {
      L.push('', 'The signature: ' + f.keyCheck.intro.plain);
      for (const x of f.keyCheck.results) {
        L.push(x.d + ', ' + KEY_UI.arrived.toLowerCase() + ': ' + x.recorded.plain, x.d + ', ' + KEY_UI.today.toLowerCase() + ' (' + f.keyCheck.day + '): ' + x.line.plain);
        if (x.who) L.push(KEY_UI.who + ': ' + x.who.plain);
        x.steps.forEach(st => L.push('- ' + st.plain));
        x.notes.forEach(n => L.push(n.plain));
        L.push('Technical: ' + x.line.technical);
      }
      if (f.keyCheck.arc) {
        const x = f.keyCheck.arc;
        L.push(KEY_UI.arc + ', ' + KEY_UI.arrived.toLowerCase() + ': ' + x.recorded.plain, KEY_UI.arc + ', ' + KEY_UI.today.toLowerCase() + ' (' + f.keyCheck.day + '): ' + x.line.plain);
        x.notes.forEach(n => L.push(n.plain));
        L.push('Technical: ' + x.line.technical);
      }
    }
    if (f.recordCheck) {
      L.push('', 'The DNS settings today: ' + f.recordCheck.intro.plain);
      for (const x of f.recordCheck.results) {
        L.push(x.title + ', ' + REC_UI.arrived.toLowerCase() + ': ' + x.recorded.plain, x.title + ', ' + REC_UI.today.toLowerCase() + ' (' + f.recordCheck.day + '): ' + x.line.plain);
        if (x.who) L.push(REC_UI.who + ': ' + x.who.plain);
        x.notes.forEach(n => L.push(n.plain));
        L.push('Technical: ' + x.line.technical);
      }
    }
    if (f.limits.length) { L.push('', 'What these headers cannot show:'); f.limits.forEach(x => L.push('- ' + x[voice])); }
    // The comparison on the page goes with the report; compare.js writes it.
    if (other) { const cl = HA.compare.lines(HA.compare.of(R, other.R)); if (cl.length) L.push('', ...cl); }
    L.push('', 'Decoded at headers.dns-audit.com.');
    // Addresses are hidden before hidden characters are spelled out, so a
    // <U+200B> inside an address does not cut it in two.
    const out = L.join('\n');
    return vis(hide ? HA.parse.hideAddresses(out) : out);
  }
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error('copy blocked'));
  }

  function itemRow(it) {
    const lv = LEVELS[it.level] || LEVELS.info;
    return '<li class="it"><div class="kv"><span class="k">' + esc(it.key) + '</span><span class="raw">' + esc(it.raw) + '</span></div>' +
      '<div class="txt">' + chip(lv[0], lv[1]) + '<span>' + esc(it[voice]) + '</span>' + srcBtn(it.src) + '</div></li>';
  }
  const items = (list) => '<ul class="items">' + list.map(itemRow).join('') + '</ul>';

  // Filter headers, then the sending platform, then list and sending headers.
  function renderFilters() {
    const d = R.decoded;
    let h = '<h2 id="h-filters">Filter headers <span class="count">' + d.filters.length + ' filter' + (d.filters.length === 1 ? '' : 's') + ' found</span></h2>';
    for (const g of d.filters) {
      h += '<div class="fgroup"><div class="arh"><span class="who">' + esc(g.name) + '</span>' +
        (g.side === 'before-custody' ? chip('caveat', 'Before custody') : g.side === 'receiver' ? chip('pass', 'Receiver') : '') + srcBtn(g.src) + '</div>';
      if (g.items.length) h += items(g.items);
      if (g.note) h += says([g.note]);
      h += '</div>';
    }
    h += says(d.notes);
    const p = d.platform;
    h += '<h3>Sending platform' + (p.name ? ' <span class="count">' + esc(p.confidence) + ' confidence</span>' : '') + '</h3>' + says([p.statement]);
    if (p.mailer) h += '<p class="raw-line"><span class="lbl">' + esc(p.mailer.name) + ':</span> <span class="mono">' + prov(p.mailer.src, esc(p.mailer.value)) + '</span> <span class="absent">the sender\'s own software label, not verified</span></p>';
    h += '<h3>List and sending headers</h3>' + (d.list.length ? items(d.list) : '<p class="absent">No unsubscribe, list, Reply-To, Sender, Precedence, Auto-Submitted or Feedback-ID fields that say something here.</p>');
    $('filters').innerHTML = h;
  }

  function renderMessage() {
    const m = R.message;
    const row = (label, html) => '<dt>' + esc(label) + '</dt><dd>' + html + '</dd>';
    const absent = (what) => chip('unknown', 'Absent') + ' <span class="absent">' + esc(what) + '</span>';
    let rows = '';
    if (m.from) {
      const who = m.from.display ? esc(m.from.display) + ' <span class="sub mono">&lt;' + esc(m.from.address) + '&gt;</span>' : '<span class="mono">' + esc(m.from.address) + '</span>';
      rows += row('From', prov(m.from.src, who) + (m.fromCount > 1 ? ' ' + chip('fail', m.fromCount + ' From fields') : ''));
    } else rows += row('From', absent('No From field in these headers.'));
    const addrList = (x) => esc(x.addresses.map(a => a.display ? a.display + ' <' + a.address + '>' : a.address).join(', ') || x.text);
    if (m.replyTo) rows += row('Reply-To', prov(m.replyTo.src, addrList(m.replyTo)));
    rows += row('To', m.to ? prov(m.to.src, esc(m.to.addresses.map(a => a.display ? a.display + ' <' + a.address + '>' : a.address).join(', ') || m.to.text)) : absent('No To field in these headers.'));
    rows += row('Subject', m.subject ? prov(m.subject.src, esc(m.subject.value || '(empty)')) : absent('No Subject field in these headers.'));
    if (m.date) {
      const utc = m.date.time !== null ? '<span class="sub mono">' + esc(fmtUtc(m.date.time)) + '</span>' : '';
      rows += row('Date', prov(m.date.src, esc(m.date.text)) + utc + (m.date.time === null ? ' ' + chip('unknown', 'Unreadable') : !m.date.tzKnown ? ' ' + chip('caveat', 'Zone unknown') : ''));
    } else rows += row('Date', absent('No Date field in these headers.'));
    rows += row('Message-ID', m.messageId ? prov(m.messageId.src, '<span class="mono">' + esc(m.messageId.value) + '</span>') : absent('No Message-ID field in these headers.'));
    if (m.returnPath) rows += row('Return-Path domain', prov(m.returnPath.src, m.returnPath.empty ? '<span class="mono">&lt;&gt;</span> <span class="sub">empty, the null sender that bounces use</span>' : '<span class="mono">' + esc(m.returnPath.domain || m.returnPath.address) + '</span>'));
    else rows += row('Return-Path domain', absent('No Return-Path field. The receiving server adds it at delivery, so a sent copy has none.'));
    const srs = m.returnPath && m.returnPath.srs;
    if (srs) rows += row('Forwarded for', prov(m.returnPath.src, '<span class="mono">' + esc(srs.local + '@' + srs.domain) + '</span> <span class="sub">rewritten by ' + esc(srs.first ? srs.first + ', then ' + srs.forwarder : srs.forwarder) + ' (SRS)</span>'));
    $('message').innerHTML = '<h2 id="h-message">Message</h2><dl class="meta">' + rows + '</dl>' + says(m.notes);
  }

  // Alignment picture: the From domain in the middle, DKIM d= on one
  // side, the SPF domain on the other, each connector styled by state.
  function alignNode(x) {
    let inner = '<span class="k">' + (x.kind === 'dkim' ? (x.dFromI ? 'DKIM i= domain, d= unknown' : 'DKIM signing domain') : 'SPF domain') + '</span>';
    if (x.absent) inner += '<span class="d absent">' + (x.kind === 'dkim' ? 'No DKIM signature' : 'No SPF domain') + '</span>';
    else {
      inner += '<span class="d mono">' + esc(x.domain) + '</span>';
      const sub = [];
      if (x.kind === 'dkim' && x.selector) sub.push('s=' + esc(x.selector));
      if (x.kind === 'spf' && x.identity) sub.push('from ' + esc(x.identity));
      if (sub.length) inner += '<span class="sub mono">' + sub.join(' · ') + '</span>';
      inner += '<span class="res">' + chip(HA.auth.resultState(x.result), x.result ? x.kind + '=' + x.result : 'Not reported') + '</span>';
    }
    return '<div class="anode">' + prov(x.src, inner) + '</div>';
  }
  function connector(x) {
    const state = x.absent ? 'unknown' : x.state;
    const word = x.absent ? 'Absent' : x.word;
    return '<div class="conn ' + state + '"><span class="wire" aria-hidden="true"></span>' + chip(state, word) + '</div>';
  }
  function renderAlignment() {
    const a = R.alignment;
    const f = a.from;
    const dkim = a.rows.filter(x => x.kind === 'dkim');
    const spf = a.rows.find(x => x.kind === 'spf');
    const st = (x) => x.absent ? 'unknown' : x.state;
    const left = (dkim.length ? dkim : [{ kind: 'dkim', absent: true, src: [] }]).map(x => '<div class="arow ' + st(x) + '">' + alignNode(x) + connector(x) + '</div>').join('');
    const right = '<div class="arow ' + st(spf) + '">' + connector(spf) + alignNode(spf) + '</div>';
    const showOrg = f.domain && a.rows.some(x => x.passed && x.relaxedOnly);
    let center = '<span class="k">From domain</span>';
    if (f.domain) {
      center += '<span class="d mono">' + esc(f.domain) + '</span>';
      if (showOrg) center += '<span class="org">organizational domain <span class="mono">' + esc(f.org) + '</span>' + (f.approximate ? ' ' + chip('caveat', 'Approximate') : '') + '</span>';
      else if (f.approximate) center += '<span class="org">' + chip('caveat', 'Approximate') + ' organizational domain</span>';
    } else center += '<span class="d absent">No From domain</span>';
    let h = '<h2 id="h-alignment">Alignment <span class="count">recomputed from the identifiers, not copied from the receiver</span></h2>';
    h += '<div class="apic' + (dkim.length > 1 ? ' multi' : '') + '"><div class="aside left">' + left + '</div><div class="acenter"><div class="anode from">' + prov(f.src, center) + '</div></div><div class="aside right">' + right + '</div></div>';
    h += '<p class="legend"><span class="lg pass">aligned</span><span class="lg caveat">passed, not aligned</span><span class="lg fail">failed</span><span class="lg unknown">absent or not reported</span></p>';
    h += says(a.notes);
    $('alignment').innerHTML = h;
  }

  const TRUST = { receiver: ['pass', 'Receiver'], 'sender-side': ['unknown', 'Before custody'], unverified: ['unknown', 'Unverified'] };
  const MATCHED = { host: 'named as a Received by host', operator: 'same operator as a receiving hop', position: 'no authserv-id; tied by position' };
  function idText(e) {
    return Object.keys(e.ids).map(k => k + '=' + e.ids[k]).join(' ');
  }
  function arBlock(rec) {
    const t = TRUST[rec.trust];
    let h = '<div class="arf' + (rec.primary ? ' primary' : '') + (rec.trust === 'unverified' ? ' unverified' : '') + '"><div class="arh">' +
      '<span class="who mono">' + esc(rec.writer || '(no host named)') + '</span>' +
      (rec.primary ? '<span class="badge">Primary</span>' : '') + chip(t[0], t[1]) +
      '<span class="how">' + esc(rec.matchedBy ? MATCHED[rec.matchedBy] + (rec.hopIdx >= 0 ? ', hop ' + (rec.hopIdx + 1) : '') : 'no Received by host matches') + '</span>' + srcBtn(rec.src) + '</div>';
    if (!rec.entries.length) h += '<p class="absent">' + (rec.none ? 'It reported none, so no methods were checked.' : 'No method results were readable.') + '</p>';
    else h += '<div class="ents">' + rec.entries.map(e => '<div class="ent"><span class="m">' + esc(e.method) + '</span>' + chip(e.state, e.result) +
      '<span class="id mono">' + esc(idText(e) || 'no identifiers') + '</span>' + (e.reason ? '<span class="why">reason ' + esc(e.reason) + '</span>' : '') + '</div>').join('') + '</div>';
    return h + '</div>';
  }
  function cvState(set) { return (set.i === 1 && set.cv === 'none') || (set.i > 1 && set.cv === 'pass') ? 'pass' : set.cv ? 'fail' : 'unknown'; }
  function renderAuth() {
    const a = R.auth;
    let h = '<h2 id="h-auth">Authentication</h2>';
    // Authentication-Results, the primary first, the rest in header order.
    h += '<h3>Authentication-Results <span class="count">' + a.all.length + ' field' + (a.all.length === 1 ? '' : 's') + '</span></h3>';
    if (a.all.length) {
      const order = a.all.filter(r => r.primary).concat(a.all.filter(r => !r.primary));
      h += order.map(arBlock).join('');
    } else h += '<p class="absent">' + chip('unknown', 'Absent') + ' No Authentication-Results field in these headers.</p>';
    if (a.receivedSpf.length) {
      h += '<div class="arf"><div class="arh"><span class="who">Received-SPF</span>' + srcBtn(a.receivedSpf.flatMap(x => x.src)) + '</div><div class="ents">' +
        a.receivedSpf.map(x => '<div class="ent"><span class="m">spf</span>' + chip(HA.auth.resultState(x.result), x.result || 'unreadable') + chip(...(x.trusted ? TRUST.receiver : TRUST.unverified)) + '<span class="id mono">' +
          esc(['client-ip', 'envelope-from', 'helo', 'receiver'].filter(k => x.props[k]).map(k => k + '=' + x.props[k]).join(' ') || 'no details') + '</span></div>').join('') + '</div></div>';
    }
    // ARC chain, one row per instance.
    const arc = a.arc;
    h += '<h3>ARC chain <span class="count">' + (arc.present ? arc.instances.length + ' set' + (arc.instances.length === 1 ? '' : 's') : 'none') + '</span></h3>';
    if (arc.present) {
      h += '<ol class="arc">' + arc.instances.map(set => '<li><span class="i mono">i=' + set.i + '</span><div class="body"><div class="arh">' +
        '<span class="who mono">' + esc(set.sealer.domain || '(no d=)') + '</span>' + (set.sealer.host ? '<span class="how">at ' + esc(set.sealer.host) + (set.hopIdx >= 0 ? ', hop ' + (set.hopIdx + 1) : ', not in the Received chain') + '</span>' : '') +
        chip(cvState(set), 'cv=' + (set.cv || 'missing')) + srcBtn(set.src) + '</div>' +
        '<div class="pre"><span class="lbl">Before this hop:</span>' + (set.preForward.length ? set.preForward.map(x => chip(x.state, x.method + '=' + x.result)).join('') : '<span class="absent">no ARC-Authentication-Results</span>') + '</div></div></li>').join('') + '</ol>';
      h += '<p class="arc-sum">' + chip(arc.state === 'pass' ? 'pass' : 'fail', arc.state === 'pass' ? 'Chain intact' : 'Chain broken') +
        (a.arcResult ? ' <span>receiver reported</span> ' + chip(HA.auth.resultState(a.arcResult.result), 'arc=' + a.arcResult.result) + srcBtn(a.arcResult.src) : ' <span class="absent">the receiver reported no arc= result</span>') + '</p>';
    } else if (a.arcResult) {
      h += '<p class="arc-sum"><span>No ARC set; receiver reported</span> ' + chip(HA.auth.resultState(a.arcResult.result), 'arc=' + a.arcResult.result) + srcBtn(a.arcResult.src) + '</p>';
    } else h += '<p class="absent">No ARC headers. The message carries no record of being forwarded.</p>';
    // Reported DMARC beside computed DMARC.
    const d = a.dmarc, c = a.computed;
    h += '<h3>DMARC</h3><div class="dm">';
    let rep = '<span class="k">Reported by the receiver</span>';
    if (d.reported) {
      const pol = [d.policy.p && 'p=' + d.policy.p, d.policy.sp && 'sp=' + d.policy.sp, d.policy.dis && 'dis=' + d.policy.dis, d.policy.action && 'action=' + d.policy.action].filter(Boolean).join(' ');
      rep += chip(d.state, 'dmarc=' + d.result) + (d.headerFrom ? '<span class="sub mono">header.from=' + esc(d.headerFrom) + '</span>' : '') + (pol ? '<span class="sub mono">' + esc(pol) + '</span>' : '') + srcBtn(d.src);
    } else rep += chip('unknown', 'Not reported') + '<span class="sub">No dmarc= result in the receiver\'s Authentication-Results.</span>';
    let cmp = '<span class="k">Computed here</span>';
    const NONE_WHY = { 'no-from': 'There\'s no From domain to align with.', 'two-from': 'There\'s more than one From field, so there\'s no single domain to align with.', 'multi-domain': 'The From field names addresses in more than one domain, so there\'s no single domain to align with.', 'no-trusted-results': 'No Authentication-Results field here was written by the receiver.' };
    if (c.result === 'none') cmp += chip('unknown', 'Can\'t compute') + '<span class="sub">' + (NONE_WHY[c.why] || 'The receiver reported no SPF or DKIM results to combine.') + '</span>';
    else if (c.differ) cmp += '<span class="modes">' + chip('pass', 'relaxed: pass') + chip('fail', 'strict: fail') + '</span><span class="sub">The DMARC record decides: ' + esc(c.tags.join(' and ')) + ' (relaxed when absent).</span>' + srcBtn(c.src);
    else cmp += chip(c.result, 'dmarc=' + c.result) + '<span class="sub">' + (c.result === 'pass' ? 'Aligned pass from ' + esc((c.by.strict.length ? c.by.strict : c.by.relaxed).join(', ')) + '.' : 'No method that passed aligns with the From domain.') + '</span>' + srcBtn(c.src);
    h += '<div class="dmt">' + rep + '</div><div class="dmt">' + cmp + '</div></div>';
    if (d.disagreement) h += says([d.disagreement]);
    if (a.compauth) h += '<p class="raw-line"><span class="lbl">Microsoft compauth, raw:</span> <span class="mono">' + prov(a.compauth.src, esc(a.compauth.raw)) + '</span> <span class="absent">The reason code is decoded under Filter headers.</span></p>';
    const shown = (n) => (d.disagreement && n.technical === d.disagreement.technical) || /^Microsoft composite authentication/.test(n.technical);
    h += says(a.notes.filter(n => !shown(n)));
    $('auth').innerHTML = h;
  }

  // The protocol chip carries the TLS version when the stamp records one.
  // With no evidence it says so; the page does not claim the hop was plain.
  function tlsChip(h) {
    const proto = h.protocol ? h.protocol + ' ' : '';
    if (h.tls.state === 'pass' || h.tls.state === 'caveat') return chip(h.tls.state, proto + h.tls.label);
    if (h.tls.state === 'fail') return chip('fail', proto + 'plain');
    return chip('unknown', h.tls.label === 'No connection' ? 'No connection' : 'TLS not recorded');
  }

  function hopRow(h, maxDelay, numberLabel) {
    const from = h.from ? esc(h.fromHost || '(unnamed)') + (h.fromIp && h.fromHost.indexOf(h.fromIp) === -1 ? ' <span class="ip">' + esc(h.fromIp) + '</span>' : '') +
      (h.fromIp && HA.received.isPrivateIp(h.fromIp) ? ' <span class="tag">private</span>' : '') : '<span class="ip">(handoff inside the server)</span>';
    const route = from + '<span class="arrow" aria-label="to">→</span>' + esc(h.byHost || '(unnamed)');
    const facts = [];
    facts.push(tlsChip(h));
    if (h.authenticated) facts.push(chip('pass', 'Authenticated'));
    // The stated HELO name, when it says something the route line does not.
    const norm = (x) => (x || '').toLowerCase().replace(/\.$/, '');
    if (h.helo && norm(h.helo) !== norm(h.fromHost) || h.helo && h.rdns && norm(h.helo) !== norm(h.rdns)) {
      facts.push('<span>said HELO <span class="mono">' + esc(h.helo) + '</span>' + (h.rdns && norm(h.rdns) !== norm(h.helo) ? ', reverse DNS <span class="mono">' + esc(h.rdns) + '</span>' : '') + '</span>');
    }
    if (h.internal) facts.push('<span title="' + esc(h.internalReason) + '">internal</span>');
    if (h.time !== null) facts.push('<span class="time">' + esc(fmtUtc(h.time)) + (h.tzKnown ? '' : ' (zone unknown)') + '</span>');
    else facts.push(chip('unknown', 'No readable date'));
    facts.push(srcBtn(h.src));
    let delay = '';
    if (h.delaySec !== null) {
      // Clock skew shows as 0s with a chip, never as a negative bar.
      delay = '<div class="delay">' + bar(h.skew ? 0 : h.delaySec, maxDelay) + '<span class="val">' + esc(fmtDur(h.skew ? 0 : h.delaySec)) + '</span></div>';
      if (h.skew) delay += '<div class="facts">' + chip('caveat', 'Clock skew') + '<span>stamped ' + esc(fmtDur(-h.delaySec)) + ' earlier than the hop before it</span></div>';
    } else if (h.index === 0) delay = '<div class="facts"><span class="absent">First stamp, so no delay to measure.</span></div>';
    const forgeable = R.chain.trust.boundaryIdx > h.index;
    return '<li class="hop' + (h.slowest ? ' slowest' : '') + (forgeable ? ' sender-side' : '') + '"><span class="n">' + numberLabel + '</span><div class="body">' +
      '<div class="route">' + prov(h.src, route) + (h.slowest ? ' <span class="slow-word">slowest</span>' : '') + '</div>' +
      '<div class="facts">' + facts.join('') + '</div>' + delay + '</div></li>';
  }

  // The trust line: where the receiver took custody. Hops above it were
  // written by the sender's side.
  function trustRow(c) {
    const t = c.trust;
    const origin = t.originPrivate
      ? '<span>inside ' + esc(t.operator) + '\'s own network' + (t.originIp ? ', from private address <span class="mono">' + esc(t.originIp) + '</span>' : '') + '</span>'
      : '<span>' + esc(t.operator) + ' took it from <span class="mono ip-o">' + esc(t.originIp || 'an unrecorded address') + '</span>' + (t.originHelo ? ' <span class="sub">which called itself <span class="mono">' + esc(t.originHelo) + '</span></span>' : '') + '</span>';
    const above = t.boundaryIdx ? '<span class="sub">Above this line: ' + t.boundaryIdx + ' hop' + (t.boundaryIdx === 1 ? '' : 's') + ' written by the sender\'s side, which can be forged.</span>' : '';
    return '<li class="trust" aria-label="Trust line"><span class="tl" aria-hidden="true"></span><div class="tt"><strong>Receiver took custody here</strong>' + origin + srcBtn(t.src) + above + '</div></li>';
  }

  function renderPath() {
    const c = R.chain;
    const slow = c.slowestIdx >= 0 ? ', slowest is hop ' + (c.slowestIdx + 1) + ' at ' + fmtDur(c.hops[c.slowestIdx].delaySec) : '';
    const total = c.totalSec !== null && c.totalSec >= 0 ? ', ' + fmtDur(c.totalSec) + ' end to end' : '';
    let h = '<h2 id="h-path">Path <span class="count">' + c.count + ' hop' + (c.count === 1 ? '' : 's') + ' oldest first' + total + slow + '</span></h2>';
    if (!c.count) { $('path').innerHTML = h + says(c.notes); return; }
    const maxDelay = Math.max.apply(null, [0].concat(c.hops.map(x => x.delaySec || 0), c.groups.map(g => g.delaySec || 0)));
    h += '<div class="summary"><span class="big">' + (c.totalSec !== null && c.totalSec >= 0 ? esc(fmtDur(c.totalSec)) : 'Unknown') + '</span><span class="lbl">end to end, ' + c.count + ' hop' + (c.count === 1 ? '' : 's') + '</span>' +
      (c.clockSkew ? chip('caveat', 'Clock skew') : '') + (c.trust.boundaryIdx >= 0 && !c.trust.originPrivate && c.originIp ? '<span class="lbl">origin <span class="mono">' + esc(c.originIp) + '</span></span>' : '') + '</div>';
    h += '<ol class="hops">';
    const t = c.trust;
    for (const g of c.groups) {
      if (t.boundaryIdx >= 0 && g.hops.includes(t.boundaryIdx)) h += trustRow(c);
      if (g.kind === 'hop') { h += hopRow(c.hops[g.hops[0]], maxDelay, String(g.hops[0] + 1)); continue; }
      const hs = g.hops.map(i => c.hops[i]);
      const states = hs.map(x => x.tls.state);
      const worst = ['fail', 'caveat', 'unknown', 'pass'].find(s => states.includes(s));
      const slow = hs.some(x => x.slowest);
      h += '<li class="hop group' + (slow ? ' slowest' : '') + '"><span class="n">' + (g.hops[0] + 1) + ' to ' + (g.hops[g.hops.length - 1] + 1) + '</span><div class="body"><details data-group="' + g.hops[0] + '"><summary>' +
        '<span class="grp-title">' + hs.length + ' internal hops inside ' + esc(g.operator) + (slow ? ' <span class="slow-word">slowest</span>' : '') + ' <span class="chev"><span class="closed">Show hops</span><span class="open">Hide hops</span></span></span>' +
        '<span class="facts">' + chip(worst, worst === 'pass' ? 'TLS on every hop' : worst === 'unknown' ? 'TLS not recorded on every hop' : worst === 'caveat' ? 'TLS with caveats' : 'Plain on a hop') + srcBtn(g.src) + '</span>' +
        (g.delaySec !== null ? '<span class="delay">' + bar(g.delaySec, maxDelay).replace(/div/g, 'span') + '<span class="val">' + esc(fmtDur(Math.max(0, g.delaySec))) + '</span></span>' : '') +
        '</summary><ol class="inner">' + hs.map(x => hopRow(x, maxDelay, String(x.index + 1))).join('') + '</ol></details></div></li>';
    }
    h += '</ol>';
    h += says(c.notes);
    if (t.boundaryIdx > 0) h = h.replace('<ol class="hops">', '<ol class="hops has-trust">');
    h += '<p class="note-line">A delay is the time between the previous stamp and this one. Hops inside one operator (mapi, private addresses, two hosts of one company) are grouped; open a group to see each hop.</p>';
    $('path').innerHTML = h;
  }

  function renderRaw() {
    const fields = R.fields;
    const b = R.input.block;
    let h = '<details class="raw" id="raw-details"><summary>Raw headers <span class="count">' + fields.length + ' field' + (fields.length === 1 ? '' : 's') + (b ? ', lines ' + (b[0] + 1) + ' to ' + (b[1] + 1) + ' of the paste' : '') + '</span></summary>' +
      '<div class="raw-tools"><label class="sr-only" for="raw-filter">Search the headers</label><input id="raw-filter" type="search" placeholder="Search names and values" autocomplete="off"><button class="btn" type="button" id="raw-clear-hl">Clear highlight</button><span class="status" id="raw-status"></span></div>' +
      '<div class="rawbox" id="rawbox"></div></details>';
    if (R.input.bodyPresent) h += '<p class="note-line">A message body followed the headers. Only the signature check reads it.</p>';
    $('raw').innerHTML = h;
    rawLimit = RAW_CHUNK; rawFull = new Set(); rawDrawn = false;
    $('raw-details').addEventListener('toggle', (e) => { if (e.target.open && !rawDrawn) drawRaw($('raw-filter').value); });
    $('raw-filter').addEventListener('input', (e) => drawRaw(e.target.value));
    $('raw-clear-hl').addEventListener('click', () => highlight([]));
  }

  // A real paste can carry thousands of fields or a value of hundreds of
  // kilobytes. The list is drawn when opened, RAW_CHUNK fields at a time,
  // and a field longer than RAW_CLIP characters shows clipped until expanded.
  const RAW_CHUNK = 200, RAW_CLIP = 2000;
  let lit = [], rawLimit = RAW_CHUNK, rawFull = new Set(), rawDrawn = false;
  function drawRaw(q) {
    rawDrawn = true;
    q = (q || '').trim().toLowerCase();
    const mark = (t) => { if (!q) return esc(t); const i = t.toLowerCase().indexOf(q); return i < 0 ? esc(t) : esc(t.slice(0, i)) + '<mark>' + esc(t.slice(i, i + q.length)) + '</mark>' + esc(t.slice(i + q.length)); };
    const matched = R.fields.filter(f => !q || f.raw.toLowerCase().includes(q));
    const shown = matched.slice(0, rawLimit);
    const n = (x) => x.toLocaleString('en-US');
    $('rawbox').innerHTML = shown.map(f => {
      const clip = f.raw.length > RAW_CLIP && !rawFull.has(f.index);
      const raw = clip ? f.raw.slice(0, RAW_CLIP) : f.raw;
      return '<div class="f' + (lit.includes(f.index) ? ' hl' : '') + '" data-field="' + f.index + '">' + raw.split('\n').map((t, k) => {
        const body = k === 0 ? '<span class="nm">' + mark(t.slice(0, f.name.length + 1)) + '</span>' + mark(t.slice(f.name.length + 1)) : mark(t);
        return '<div class="l"><span class="ln">' + (f.lines[0] + k + 1) + '</span><span class="tx">' + body + '</span></div>';
      }).join('') + (clip ? '<button type="button" class="link-btn raw-more" data-expand="' + f.index + '">Show all ' + n(f.raw.length) + ' characters of ' + esc(f.name) + '</button>' : '') + '</div>';
    }).join('') + (matched.length > shown.length ? '<button type="button" class="link-btn raw-more" data-more>Show the next ' + n(Math.min(RAW_CHUNK, matched.length - shown.length)) + ' of ' + n(matched.length - shown.length) + ' more fields</button>' : '') ||
      '<p class="empty-raw">No header matches that search.</p>';
    $('raw-status').textContent = q ? matched.length + ' of ' + R.fields.length + ' fields match' : '';
  }

  function highlight(src) {
    lit = src.slice();
    document.querySelectorAll('.prov.on, .src.on').forEach(el => el.classList.remove('on'));
    document.querySelectorAll('#rawbox .f').forEach(el => el.classList.toggle('hl', lit.includes(+el.dataset.field)));
    if (!lit.length) { $('live').textContent = 'Highlight cleared.'; return; }
    $('analysis').open = true;
    const det = $('raw-details');
    det.open = true;
    const filter = $('raw-filter');
    if (!lit.every(i => document.querySelector('#rawbox .f[data-field="' + i + '"]'))) {
      filter.value = '';
      rawLimit = Math.max(rawLimit, Math.max.apply(null, lit) + 1);
      drawRaw('');
    }
    const firstEl = document.querySelector('#rawbox .f[data-field="' + Math.min.apply(null, lit) + '"]');
    if (firstEl) firstEl.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' });
    const names = lit.map(i => R.fields[i].name + ' (' + linesOf([i]) + ')');
    $('live').textContent = 'Highlighted ' + names.join(', ') + ' in the raw headers.';
  }

  document.addEventListener('click', (e) => {
    if (e.target.closest('#key-check')) { runKeyCheck(); return; }
    if (e.target.closest('#rec-check')) { runRecordCheck(); return; }
    const jump = e.target.closest('[data-jump]');
    if (jump && R) { if ($('analysis').contains($(jump.dataset.jump))) $('analysis').open = true; $(jump.dataset.jump).scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' }); return; }
    const more = e.target.closest('[data-more], [data-expand]');
    if (more && R) {
      const from = rawLimit;
      if (more.dataset.expand) rawFull.add(+more.dataset.expand); else rawLimit += RAW_CHUNK;
      drawRaw($('raw-filter').value);
      // The button is gone after the redraw; keyboard focus moves to the field it revealed.
      const to = more.dataset.expand ? document.querySelector('#rawbox .f[data-field="' + more.dataset.expand + '"]') : document.querySelectorAll('#rawbox .f')[from];
      if (to) { to.tabIndex = -1; to.focus({ preventScroll: true }); }
      return;
    }
    const el = e.target.closest('[data-src]');
    if (!el || !R) return;
    if (el.closest('summary')) e.preventDefault(); // a source button inside a group row should not also toggle it
    const src = el.dataset.src.split(',').filter(Boolean).map(Number);
    highlight(src);
    el.classList.add('on');
  });

  // The audit and Sendermap links for one domain, for the finding and the
  // bounce reading alike.
  function nextLinks(n) {
    const NU = HA.finding.NEXT_UI;
    return '<ul class="next-links">' +
      '<li><a href="' + esc(n.audit) + '" target="_blank" rel="noopener">' + esc(NU.audit) + ' <span class="mono">' + esc(n.domain) + '</span> ' + esc(NU.auditAt) + '</a></li>' +
      '<li><a href="' + esc(n.map) + '" target="_blank" rel="noopener">' + esc(NU.map) + ' <span class="mono">' + esc(n.domain) + '</span></a></li></ul>';
  }

  // A returned message: each refusal, what the server said, who fixes it,
  // and what to do. bounce.js writes every word.
  function renderBounce() {
    const b = R.bounce, box = $('bounce');
    box.hidden = !b;
    if (!b) { box.innerHTML = ''; return; }
    const BU = HA.bounce.UI;
    const worst = b.items.some(x => x.state === 'fail') ? 'fail' : b.items.some(x => x.state === 'caveat') ? 'caveat' : 'unknown';
    box.className = 'card finding bounce s-' + worst;
    // One refusal speaks for itself; the summary line counts several.
    let h = '<h2 id="h-bounce">' + esc(BU.head) + '</h2>' + (b.items.length > 1 || b.dropped ? '<div class="fhead"><p class="headline">' + esc(b.intro.plain) + '</p></div>' : '');
    for (const x of b.items) {
      const word = x.delayed ? BU.delayed : x.temp ? BU.temporary : BU.refused;
      h += '<div class="bitem"><div class="fhead">' + chip(x.state, word) + '<p class="headline">' + esc(x.says.plain) + '</p></div>';
      h += '<h3>' + esc(BU.said) + '</h3><p class="said">' + esc([x.code, x.enh, x.text].filter(Boolean).join(' ')) + '</p>';
      if (x.recipients.length) h += '<p class="fpara">' + esc(BU.to) + ': <span class="mono">' + esc(x.recipients.join(', ')) + '</span></p>';
      h += '<p class="fpara">' + esc(x.kind.plain) + '</p>';
      if (x.who) h += '<h3>' + esc(BU.who) + '</h3><p class="fpara">' + esc(x.who.plain) + '</p>';
      if (x.steps.length) h += '<h3>' + esc(BU.todo) + '</h3><ol class="steps">' + x.steps.map(s => '<li><span class="txt">' + esc(s.plain) + '</span></li>').join('') + '</ol>';
      h += '<details class="more"><summary>' + esc(BU.tech) + '</summary>' + (x === b.items[0] ? '<p class="fpara">' + esc(b.intro.technical) + '</p>' : '') + says([x.says, x.kind].concat(x.registry ? [x.registry] : [], x.who ? [x.who] : [], x.steps)) +
        (x.source ? '<p class="fpara note-line">Reading from ' + esc(x.source) + '.</p>' : '') + (x.remote ? '<p class="fpara note-line">Remote-MTA: <span class="mono">' + esc(x.remote) + '</span></p>' : '') + '</details></div>';
    }
    if (b.dropped) h += '<p class="fpara note-line">' + esc(b.dropped + ' ' + BU.more + '.') + '</p>';
    if (b.next && !sample) {
      h += '<h3>' + esc(BU.next) + '</h3><p class="fpara">' + esc(b.next.intro.plain) + '</p>' + nextLinks(b.next);
    }
    if (b.scope) h += '<p class="fpara note-line">' + esc(b.scope.plain) + '</p>';
    box.innerHTML = h;
  }

  function renderAll() {
    const open = $('raw-details') && $('raw-details').open;
    const moreOpen = $('finding-more') && $('finding-more').open;
    const openGroups = Array.from(document.querySelectorAll('#path details[open]')).map(d => d.dataset.group);
    // One line above the cards: what the paste was read as.
    const c = R.chain;
    $('read-as').textContent = (sample ? 'Sample: ' + sample + '. ' : '') + 'Read ' + R.fields.length + ' header' + (R.fields.length === 1 ? '' : 's') + ' and ' + c.count + ' handoff' + (c.count === 1 ? '' : 's') + ' between servers.';
    renderBounce();
    renderFinding();
    renderFilters();
    renderMessage();
    renderAlignment();
    renderAuth();
    renderPath();
    renderRaw();
    if (R.input.notes.length) $('raw').insertAdjacentHTML('beforeend', says(R.input.notes));
    if (open) $('raw-details').open = true;
    if (moreOpen && $('finding-more')) $('finding-more').open = true;
    openGroups.forEach(g => { const d = document.querySelector('#path details[data-group="' + g + '"]'); if (d) d.open = true; });
    if (lit.length) highlight(lit);
  }

  // Where the visitor came from, host only; a link within the site is not a source
  // Compare with another message. The second paste is read the same way
  // as the first and nothing is looked up for it; compare.js writes every
  // word. It is held until cleared, and compared again when the first
  // message changes.
  let other = null;
  function compareTable(c, v) {
    const CU = HA.compare.UI;
    return '<table class="cmp"><thead><tr><th scope="col">' + esc(CU.fact) + '</th><th scope="col">' + esc(CU.a) + '</th><th scope="col">' + esc(CU.b) + '</th></tr></thead><tbody>' +
      c.rows.map(r => '<tr class="' + (r.differs ? 'differs' : 'same') + '"><th scope="row">' + esc(r.label[v]) + (r.differs ? ' <span class="st caveat"><span class="sym" aria-hidden="true">' + STATES.caveat[0] + '</span>' + esc(CU.differs) + '</span>' : '') + '</th>' +
        '<td data-l="' + esc(CU.a) + '">' + esc(r.a[v]) + '</td><td data-l="' + esc(CU.b) + '">' + esc(r.b[v]) + '</td></tr>').join('') + '</tbody></table>';
  }
  function renderCompare(tell) {
    const box = $('compare');
    box.hidden = !(R && R.input.blockFound);
    if (box.hidden || !other) { $('compare-out').innerHTML = ''; return; }
    const c = HA.compare.of(R, other.R);
    if (c.unread) { $('compare-out').innerHTML = '<p class="fpara">' + esc(c.unread.plain) + '</p>'; if (tell) announce(c.unread.plain); return; }
    $('compare-out').innerHTML = '<p class="fpara">' + esc(c.summary.plain) + '</p>' + compareTable(c, 'plain') +
      '<details class="more"><summary>Technical details</summary><p class="fpara">' + esc(c.summary.technical) + '</p>' + compareTable(c, 'technical') + '</details>';
    if (tell) announce(c.summary.plain);
  }
  function runCompare() {
    const text = $('headers-b').value;
    if (!text.trim() || !R) { other = null; renderCompare(false); return; }
    let B = null;
    try { B = HA.analyze(text); } catch (e) { B = null; }
    const fresh = !other || other.text !== text;
    other = { text, R: B };
    renderCompare(true);
    // One note per new second message, the same four facts as any read.
    if (fresh && B && B.input.blockFound && B.finding) send({ tool: 'header-decoder', status: B.finding.status || 'unknown', sample: false, ref: referrerHost() });
  }

  function referrerHost() {
    try { const h = new URL(document.referrer).hostname; if (h && h !== location.hostname) return h; } catch (e) { /* no referrer */ }
    return undefined;
  }

  // Usage notes to dns-audit.com, so its maker can see the page is used; never
  // header text. text/plain needs no CORS preflight; the reply is not read and a
  // failure is ignored.
  function send(body) {
    try {
      fetch('https://dns-audit.com/api/usage', { method: 'POST', mode: 'no-cors', keepalive: true, headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(body) }).catch(() => {});
    } catch (e) { /* never let the note break the page */ }
  }

  // One note per new read: tool, finding status, sample or not, and the linking host.
  let noted = null;
  function note(text) {
    if (text === noted) return;
    noted = text;
    send({ tool: 'header-decoder', status: (R.finding && R.finding.status) || 'unknown', sample: !!sample, ref: referrerHost() });
  }

  // Screen readers hear each new result without focus moving (WCAG 2.2
  // 4.1.3). The region is emptied first so a repeat of the same text is
  // still announced (issue 41).
  let liveTimer = null;
  function announce(text) {
    const live = $('live');
    live.textContent = '';
    clearTimeout(liveTimer);
    liveTimer = setTimeout(() => { live.textContent = vis(text); }, 60);
  }

  function run(scroll) {
    const text = $('headers').value;
    if (!text.trim()) { $('results').hidden = true; R = null; return; }
    lit = [];
    if (lastCheck && lastCheck.text !== text) lastCheck = null;
    if (lastRec && lastRec.text !== text) lastRec = null;
    try { R = analyzeNow(text); } catch (e) {
      // Never leave the previous result on screen for a paste that failed.
      R = null;
      $('results').hidden = false;
      $('read-as').textContent = '';
      $('finding').innerHTML = '<h2 id="h-finding">Could not read these headers</h2><p>Something in this paste stopped the page from reading it.</p>';
      ['filters', 'message', 'alignment', 'auth', 'path', 'raw'].forEach(id => { $(id).innerHTML = ''; $(id).hidden = true; });
      announce('Could not read these headers.');
      renderCompare(false);
      return;
    }
    $('results').hidden = false;
    if (!R.input.blockFound && R.bounce) {
      // A pasted refusal with no headers: the bounce reading is the result.
      $('read-as').textContent = sample ? 'Sample: ' + sample + '.' : '';
      renderBounce();
      $('finding').innerHTML = ''; $('finding').hidden = true;
      ['filters', 'message', 'alignment', 'auth', 'path', 'raw'].forEach(id => { $(id).innerHTML = ''; $(id).hidden = true; });
      announce(R.bounce.intro.plain);
      note(text);
      renderCompare(false);
      return;
    }
    $('finding').hidden = false;
    if (!R.input.blockFound) {
      $('bounce').hidden = true;
      $('read-as').textContent = '';
      $('finding').innerHTML = '<h2 id="h-finding">Nothing to read</h2>' + says(R.input.notes);
      ['filters', 'message', 'alignment', 'auth', 'path', 'raw'].forEach(id => { $(id).innerHTML = ''; $(id).hidden = true; });
      announce('Nothing to read. ' + R.input.notes.map(n => n.plain).join(' '));
      renderCompare(false);
      return;
    }
    ['filters', 'message', 'alignment', 'auth', 'path', 'raw'].forEach(id => { $(id).hidden = false; });
    renderAll();
    renderCompare(false);
    announce(STATUS_WORD[R.finding.status] + ': ' + R.finding.headline.plain);
    note(text);
    if (scroll) $('results').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  }

  // Theme switch, as dns-audit.com's static/theme.js: a click sets
  // data-theme on <html> and saves it under the localStorage key theme. The
  // head script applies a saved choice before first paint. When storage is
  // blocked the choice lasts for the visit.
  const toggle = $('theme-toggle');
  if (toggle) {
    const root = document.documentElement;
    const light = matchMedia('(prefers-color-scheme: light)');
    const current = () => root.getAttribute('data-theme') || (light.matches ? 'light' : 'dark');
    const relabel = () => { const next = current() === 'dark' ? 'light' : 'dark'; toggle.setAttribute('aria-label', 'Switch to ' + next + ' theme'); toggle.title = 'Switch to ' + next + ' theme'; };
    relabel();
    toggle.addEventListener('click', () => {
      const next = current() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('theme', next); } catch (e) { /* storage blocked */ }
      relabel();
    });
    if (light.addEventListener) light.addEventListener('change', () => { if (!root.getAttribute('data-theme')) relabel(); });
  }

  $('go').addEventListener('click', () => run(true));
  $('compare-go').addEventListener('click', runCompare);
  $('compare-clear').addEventListener('click', () => { $('headers-b').value = ''; runCompare(); $('headers-b').focus(); });
  $('headers-b').addEventListener('paste', () => setTimeout(runCompare, 0));
  $('headers-b').addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') runCompare(); });
  const copyButton = (id, hide) => {
    const b = $(id), label = b.textContent;
    b.addEventListener('click', () => {
      if (!R || !R.input.blockFound) return;
      copyText(reportText(hide)).then(() => { b.textContent = 'Copied'; b.classList.add('done'); $('live').textContent = hide ? 'Report copied with addresses hidden.' : 'Report copied.'; },
        () => { b.textContent = 'Copy blocked'; $('live').textContent = 'The browser blocked the copy.'; });
      setTimeout(() => { b.textContent = label; b.classList.remove('done'); }, 2000);
    });
  };
  copyButton('copy-report', false);
  copyButton('copy-hidden', true);
  $('clear').addEventListener('click', () => { $('headers').value = ''; sample = ''; batch = null; renderBatch(); run(false); $('headers').focus(); });
  const loadSample = (key, scroll) => {
    const b = document.querySelector('[data-sample="' + key + '"]');
    $('headers').value = window.SAMPLES[key];
    sample = b ? b.textContent : key;
    run(scroll);
  };
  document.querySelectorAll('[data-sample]').forEach(b => b.addEventListener('click', () => loadSample(b.dataset.sample, true)));
  $('headers').addEventListener('input', () => { sample = ''; });
  $('headers').addEventListener('paste', () => { sample = ''; setTimeout(() => run(true), 0); });
  $('headers').addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') run(true); });

  // One reader for a dropped file and a chosen one (issue 40). Only the
  // header block is shown and read, so the box takes the first 2 MB and a
  // large attachment cannot freeze the tab. The signature check needs the
  // body byte for byte, so the file's own bytes are kept beside it, one
  // character per byte, up to 25 MB.
  const MAX_READ = 2 * 1024 * 1024, MAX_VERIFY = 25 * 1024 * 1024;
  // A file that gave nothing to read: say why, and clear the last result.
  function fileProblem(text) {
    R = null;
    $('results').hidden = false;
    $('bounce').hidden = true;
    $('read-as').textContent = '';
    $('finding').hidden = false;
    $('finding').className = 'card finding';
    $('finding').innerHTML = '<h2 id="h-finding">Nothing to read</h2><p class="fpara">' + esc(text) + '</p>';
    ['filters', 'message', 'alignment', 'auth', 'path', 'raw'].forEach(id => { $(id).innerHTML = ''; $(id).hidden = true; });
    announce('Nothing to read. ' + text);
    renderCompare(false);
  }
  function loadFile(f, scroll) {
    if (!f) return;
    const go = scroll !== false;
    const reader = new FileReader();
    reader.onload = () => {
      let bytes = new Uint8Array(reader.result);
      // An Outlook .msg is not text: its headers sit in one stream of a
      // compound file, and src/msg.js reads that stream and nothing else.
      // The file is not the message as sent, so no bytes are kept for
      // the signature check.
      if (HA.msg.isMsg(bytes)) {
        const m = HA.msg.read(bytes);
        fileOf = null; sample = '';
        if (!m.ok) { $('headers').value = ''; fileProblem(HA.msg.UI[m.why] || HA.msg.UI.damaged); return; }
        $('headers').value = m.headers;
        run(go);
        if (R && R.input.blockFound) $('read-as').textContent = ($('read-as').textContent + ' ' + HA.msg.UI.read).trim();
        return;
      }
      if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) bytes = bytes.subarray(3);
      let exact = '';
      for (let i = 0; i < bytes.length; i += 32768) exact += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
      $('headers').value = new TextDecoder().decode(bytes.subarray(0, MAX_READ));
      fileOf = { shown: $('headers').value, exact, truncated: f.size > MAX_VERIFY };
      sample = '';
      run(go);
    };
    reader.readAsArrayBuffer(f.size > MAX_VERIFY ? f.slice(0, MAX_VERIFY) : f);
  }
  // Several files at once: one row each (src/batch.js), then the first
  // one opened in full. A row's file is read again when it is opened, the
  // same way a single file is, so nothing but the rows is kept. Opening a
  // row is a read like any other and sends the same usage note.
  const BT = HA.batch;
  let batch = null;
  function headersOf(f) {
    return new Promise((resolve) => {
      const reader = new FileReader();
      reader.onerror = () => resolve('');
      reader.onload = () => {
        let bytes = new Uint8Array(reader.result);
        if (HA.msg.isMsg(bytes)) { const m = HA.msg.read(bytes); resolve(m.ok ? m.headers : ''); return; }
        if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) bytes = bytes.subarray(3);
        resolve(new TextDecoder().decode(bytes.subarray(0, MAX_READ)));
      };
      reader.readAsArrayBuffer(f.size > MAX_VERIFY ? f.slice(0, MAX_VERIFY) : f);
    });
  }
  function renderBatch() {
    const box = $('batch');
    $('batch-wrap').hidden = !batch;
    if (!batch) { box.innerHTML = ''; return; }
    const sum = BT.summary(batch.rows);
    let h = '<h2 id="h-batch">' + esc(BT.UI.head) + '</h2><p class="fpara">' + esc(sum.plain) + '</p><p class="note-line">' + esc(BT.UI.hint) + (batch.over ? ' ' + esc(BT.UI.over) : '') + '</p>';
    h += '<table class="cmp batch"><thead><tr>' + BT.COLS.map(c => '<th scope="col">' + esc(c[1]) + '</th>').join('') + '</tr></thead><tbody>';
    batch.rows.forEach((r, i) => {
      const on = i === batch.open;
      h += '<tr' + (on ? ' class="on"' : '') + '><th scope="row"><button class="link-btn" type="button" data-batch="' + i + '"' + (on ? ' aria-current="true"' : '') + '>' + esc(r.name) + '</button></th>' +
        BT.COLS.slice(1).map(c => '<td data-l="' + esc(c[1]) + '">' + (c[0] === 'result' ? chip(r.state, r.result) : c[0] === 'rules' && r.rules ? '<span class="' + r.rulesState + '">' + esc(r.rules) + '</span>' : esc(r[c[0]]) || '<span class="absent">' + esc(BT.UI.none) + '</span>') + '</td>').join('') + '</tr>';
    });
    h += '</tbody></table><p class="tools"><button class="btn small" type="button" id="batch-copy">' + esc(BT.UI.copy) + '</button></p>';
    box.innerHTML = h;
    box.querySelectorAll('[data-batch]').forEach(b => b.addEventListener('click', () => openBatch(Number(b.dataset.batch), true)));
    const cb = $('batch-copy');
    cb.addEventListener('click', () => {
      copyText(BT.tsv(batch.rows)).then(() => { cb.textContent = 'Copied'; $('live').textContent = 'Table copied.'; }, () => { cb.textContent = 'Copy blocked'; $('live').textContent = 'The browser blocked the copy.'; });
      setTimeout(() => { cb.textContent = BT.UI.copy; }, 2000);
    });
  }
  function openBatch(i, scroll) {
    if (!batch || !batch.files[i]) return;
    batch.open = i;
    renderBatch();
    loadFile(batch.files[i], scroll);
  }
  function loadFiles(list) {
    const all = Array.from(list || []);
    if (all.length < 2) { batch = null; renderBatch(); loadFile(all[0], true); return; }
    const files = all.slice(0, BT.MAX);
    Promise.all(files.map(headersOf)).then((texts) => {
      const rows = texts.map((t, i) => { let r = null; try { r = t ? HA.analyze(t) : null; } catch (e) { r = null; } return BT.row(r, files[i].name); });
      batch = { files, rows, open: 0, over: all.length > files.length };
      openBatch(0, false);
      $('batch-wrap').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    });
  }
  const panel = $('input-panel');
  panel.addEventListener('dragover', (e) => { e.preventDefault(); panel.classList.add('drop'); });
  panel.addEventListener('dragleave', () => panel.classList.remove('drop'));
  panel.addEventListener('drop', (e) => {
    e.preventDefault(); panel.classList.remove('drop');
    loadFiles(e.dataTransfer && e.dataTransfer.files);
  });
  const picker = $('eml-file');
  picker.addEventListener('change', () => { const fs = Array.from(picker.files || []); picker.value = ''; loadFiles(fs); });

  // One visit note per page load, before anything is read, so a visitor who
  // leaves without pasting headers still shows. Tool and linking host only.
  send({ tool: 'header-decoder', visit: true, ref: referrerHost() });

  // A browser restoring form state can refill the box; read it if so.
  run(false);
})();
