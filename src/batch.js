// batch.js: several messages side by side, one row each. For a folder
// of samples from an audit or a seed test: which passed, which failed,
// and on what. batch.row(R, name) reads one analyzed message into a row,
// batch.summary(rows) counts the results in a sentence, and
// batch.tsv(rows) is the table as tab separated text for a spreadsheet.
// Nothing here is looked up, and no row holds an address: file names,
// domains, result tokens, and the sending service only.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const say = HA.parse.sentence;
  const MAX = 50;
  const UI = { head: 'Several messages', open: 'Open', copy: 'Copy table', shown: 'Shown below', unread: 'Not read', none: 'none', notWritten: 'not checked', meets: 'meets all', over: 'Only the first ' + MAX + ' files were read.',
    hint: 'Select a file name to read that message in full below.' };
  const COLS = [['name', 'File'], ['result', 'Result'], ['from', 'From domain'], ['spf', 'SPF'], ['dkim', 'DKIM'], ['dmarc', 'DMARC'], ['service', 'Sent through'], ['rules', 'Bulk sender rules']];
  const numWord = (n) => ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'][n] || String(n);

  function row(R, name) {
    const f = R && R.finding;
    if (!f) return { name, read: false, status: 'unread', state: 'unknown', result: R && R.bounce ? HA.bounce.UI.head : UI.unread, from: '', spf: '', dkim: '', dmarc: '', service: '', rules: '', rulesState: 'unknown' };
    const a = R.auth;
    const dk = Array.from(new Set(a.dkim.map(k => k.result).filter(Boolean)));
    const short = f.rules ? f.rules.rows.filter(r => r.state === 'fail' || r.state === 'caveat') : null;
    return { name, read: true, status: f.status, state: f.state, result: HA.finding.STATUS_WORD[f.status],
      from: R.alignment.from.defined && R.alignment.from.domain ? R.alignment.from.domain : '',
      spf: a.spf.result || UI.none, dkim: dk.length ? dk.join(', ') : UI.none, dmarc: a.dmarc.reported ? a.dmarc.result : UI.none,
      service: R.decoded.platform.name || '',
      rules: !short ? UI.notWritten : short.length ? short.map(r => r.label).join(', ') : UI.meets,
      rulesState: !short ? 'unknown' : f.rules.state };
  }

  // How many ended each way, most common first.
  const WORDS = { pass: 'passed', fail: 'failed', forwarded: 'broken by a forward', none: 'with no DMARC setting', error: 'with a DMARC error', unknown: 'that cannot be judged', unread: 'not read as headers' };
  function summary(rows) {
    const counts = new Map();
    for (const r of rows) counts.set(r.status, (counts.get(r.status) || 0) + 1);
    const parts = Array.from(counts.entries()).sort((x, y) => y[1] - x[1]).map(([st, n]) => numWord(n) + ' ' + WORDS[st]);
    const short = rows.filter(r => r.rulesState === 'fail' || r.rulesState === 'caveat').length;
    const t = numWord(rows.length).replace(/^./, c => c.toUpperCase()) + ' message' + (rows.length === 1 ? '' : 's') + ': ' + HA.finding.joinList(parts) + '.' + (short ? ' ' + numWord(short).replace(/^./, c => c.toUpperCase()) + ' fall' + (short === 1 ? 's' : '') + ' short of a bulk sender rule.' : '');
    const bad = rows.some(r => r.state === 'fail'), soft = rows.some(r => r.state === 'caveat');
    return say(bad ? 'fail' : soft ? 'caveat' : rows.every(r => r.state === 'pass') ? 'pass' : 'unknown', t, t, []);
  }

  const cell = (v) => String(v).replace(/[\t\r\n]+/g, ' ');
  function tsv(rows) {
    return [COLS.map(c => c[1]).join('\t')].concat(rows.map(r => COLS.map(c => cell(r[c[0]])).join('\t'))).join('\n');
  }

  HA.batch = { row, summary, tsv, UI, COLS, MAX };
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.batch;
})(typeof globalThis !== 'undefined' ? globalThis : this);
