// dnsrecords.js: the record check the reader starts with a button. Looks
// up, as they stand today, the DMARC record that covers the From domain
// (RFC 9989 4.10, the DNS tree walk), the organizational domain of each
// identifier the same way, and the SPF record of the domain SPF checked,
// which it evaluates for the address the receiver saw (RFC 7208). fetch is
// passed in, so the tests make no network calls. Nothing here runs on
// paste, on page load, or for a built-in sample; the page calls checkAll
// only when the button is pressed. Every query carries a DNS name and a
// record type, nothing else. A name with a macro in it is never built, so
// no address and no part of one goes into a query.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const P = HA.parse;
  const K = HA.dkimkey;

  // An address as { v, n }: the family and the value as a BigInt.
  // An IPv4-mapped IPv6 address is read as IPv4 (RFC 7208 5).
  function ipParse(text) {
    const s = String(text || '').trim().replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '');
    const v4 = (x) => {
      const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(x);
      if (!m) return null;
      let n = 0n;
      for (let i = 1; i <= 4; i++) { if (+m[i] > 255) return null; n = (n << 8n) | BigInt(+m[i]); }
      return n;
    };
    const a = v4(s);
    if (a !== null) return { v: 4, n: a };
    if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s)) return null;
    let head = s, tail = null;
    const dbl = s.indexOf('::');
    if (dbl >= 0) { if (s.indexOf('::', dbl + 1) >= 0) return null; head = s.slice(0, dbl); tail = s.slice(dbl + 2); }
    const groups = (part) => {
      if (part === '') return [];
      const out = [];
      const bits = part.split(':');
      for (let i = 0; i < bits.length; i++) {
        const g = bits[i];
        if (g.includes('.')) {
          if (i !== bits.length - 1) return null;
          const n = v4(g);
          if (n === null) return null;
          out.push(Number(n >> 16n), Number(n & 0xffffn));
        } else if (/^[0-9a-f]{1,4}$/i.test(g)) out.push(parseInt(g, 16));
        else return null;
      }
      return out;
    };
    const h = groups(head), t = tail === null ? [] : groups(tail);
    if (!h || !t) return null;
    const fill = 8 - h.length - t.length;
    if (tail === null ? fill !== 0 : fill < 1) return null;
    const all = h.concat(new Array(fill).fill(0), t);
    let n = 0n;
    for (const g of all) n = (n << 16n) | BigInt(g);
    if (n >> 32n === 0xffffn) return { v: 4, n: n & 0xffffffffn };
    return { v: 6, n };
  }
  function inNet(ip, net, len) {
    if (!ip || !net || ip.v !== net.v) return false;
    const size = ip.v === 4 ? 32 : 128;
    const l = len === null || len === undefined ? size : len;
    if (l < 0 || l > size) return false;
    const shift = BigInt(size - l);
    return (ip.n >> shift) === (net.n >> shift);
  }

  // One SPF record into terms (RFC 7208 4.6 and 12). A term that does not
  // parse makes the whole record a permerror before anything is evaluated.
  const QUAL = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };
  const SPF_START = /^v=spf1( |$)/i;
  function spfParse(record) {
    const out = { terms: [], redirect: '', error: '' };
    const words = String(record || '').trim().split(/ +/).slice(1).filter(Boolean);
    for (const w of words) {
      const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(w);
      if (mod) {
        if (mod[1].toLowerCase() === 'redirect') { if (out.redirect) { out.error = 'redirect= appears twice'; return out; } out.redirect = mod[2].toLowerCase().replace(/\.$/, ''); }
        continue;
      }
      const m = /^([+\-~?])?(all|include|a|mx|ptr|ip4|ip6|exists)(?::(.+))?$/i.exec(w);
      if (!m) { out.error = w + ' is not an SPF term'; return out; }
      const t = { text: w, result: QUAL[m[1] || '+'], kind: m[2].toLowerCase(), arg: m[3] || '', len4: null, len6: null, net: null };
      if (t.kind === 'all') { if (t.arg) { out.error = w + ' is not an SPF term'; return out; } }
      else if (t.kind === 'ip4' || t.kind === 'ip6') {
        const c = /^(.*?)(?:\/(\d{1,3}))?$/.exec(t.arg);
        t.net = ipParse(c[1]);
        const len = c[2] === undefined ? null : +c[2];
        // An ip4 term holds an IPv4 network, an ip6 term an IPv6 one. A
        // mapped address written under ip6 is read as IPv4 by ipParse.
        if (!t.net || (t.kind === 'ip4' && (t.net.v !== 4 || !/^[\d.]+$/.test(c[1]))) || (len !== null && len > (t.kind === 'ip4' ? 32 : 128))) { out.error = w + ' does not hold a valid network'; return out; }
        if (t.kind === 'ip6' && t.net.v === 4 && len !== null) t.len4 = Math.max(0, len - 96); else if (t.net.v === 4) t.len4 = len; else t.len6 = len;
      } else {
        const c = /^(.*?)(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/.exec(t.arg);
        t.arg = c[1].toLowerCase().replace(/\.$/, '');
        t.len4 = c[2] === undefined ? null : +c[2];
        t.len6 = c[3] === undefined ? null : +c[3];
        if ((t.len4 !== null && t.len4 > 32) || (t.len6 !== null && t.len6 > 128) || ((t.kind === 'include' || t.kind === 'exists') && !t.arg)) { out.error = w + ' is not an SPF term'; return out; }
      }
      out.terms.push(t);
    }
    return out;
  }

  const DNS_DOWN = ['servfail', 'timeout', 'error'];

  // check_host() of RFC 7208 4 for one address. st carries the limits of
  // 4.6.4 across the whole evaluation: 10 terms that query DNS, and two
  // void lookups. Resolves to { result, why, term, at, path } where result
  // is pass, fail, softfail, neutral, none, permerror, temperror, or
  // unknown when a term this page does not evaluate (a macro, or ptr)
  // decides it.
  async function spfEval(domain, ip, q, st, path) {
    const here = { at: domain, path: path.slice() };
    const r = await q(domain, 'TXT');
    if (DNS_DOWN.includes(r.status)) return Object.assign(here, { result: 'temperror', why: 'dns', name: domain });
    const recs = r.records.filter(t => SPF_START.test(t.trim()));
    if (!recs.length) return Object.assign(here, { result: 'none', why: r.status === 'nxdomain' ? 'nxdomain' : 'no-record' });
    if (recs.length > 1) return Object.assign(here, { result: 'permerror', why: 'multiple', count: recs.length });
    const record = recs[0].trim();
    st.visited.push({ domain, record });
    const parsed = spfParse(record);
    if (parsed.error) return Object.assign(here, { result: 'permerror', why: 'syntax', detail: parsed.error });
    const spend = () => { st.lookups++; return st.lookups > 10; };
    const over = () => Object.assign(here, { result: 'permerror', why: 'lookups' });
    const voided = (a) => { if (a.status === 'nxdomain' || a.status === 'nodata') st.voids++; return st.voids > 2; };
    const addrs = async (name, t) => {
      const a = await q(name, ip.v === 4 ? 'A' : 'AAAA');
      if (DNS_DOWN.includes(a.status)) return { down: true };
      return { a, hit: a.records.some(x => inNet(ip, ipParse(x), ip.v === 4 ? t.len4 : t.len6)) };
    };
    for (const t of parsed.terms) {
      const hit = () => Object.assign(here, { result: t.result, term: t.text });
      if (t.kind === 'all') return hit();
      if (t.kind === 'ip4' || t.kind === 'ip6') { if (inNet(ip, t.net, t.net.v === 4 ? t.len4 : t.len6)) return hit(); continue; }
      if (spend()) return over();
      if (t.kind === 'ptr') return Object.assign(here, { result: 'unknown', why: 'ptr', term: t.text });
      if (t.arg.includes('%')) return Object.assign(here, { result: 'unknown', why: 'macro', term: t.text });
      const name = t.arg || domain;
      if (t.kind === 'include') {
        const c = await spfEval(name, ip, q, st, path.concat([domain]));
        if (c.result === 'pass') return Object.assign(c, { result: t.result, via: t.text });
        if (c.result === 'none') return Object.assign(here, { result: 'permerror', why: 'include-none', term: t.text, name });
        if (['permerror', 'temperror', 'unknown'].includes(c.result)) return c;
        continue;
      }
      if (t.kind === 'a') {
        const x = await addrs(name, t);
        if (x.down) return Object.assign(here, { result: 'temperror', why: 'dns', name });
        if (voided(x.a)) return Object.assign(here, { result: 'permerror', why: 'voids' });
        if (x.hit) return hit();
        continue;
      }
      if (t.kind === 'exists') {
        const a = await q(name, 'A');
        if (DNS_DOWN.includes(a.status)) return Object.assign(here, { result: 'temperror', why: 'dns', name });
        if (voided(a)) return Object.assign(here, { result: 'permerror', why: 'voids' });
        if (a.records.length) return hit();
        continue;
      }
      // mx: each exchange's addresses, at most 10 of them (RFC 7208 4.6.4).
      const mx = await q(name, 'MX');
      if (DNS_DOWN.includes(mx.status)) return Object.assign(here, { result: 'temperror', why: 'dns', name });
      if (voided(mx)) return Object.assign(here, { result: 'permerror', why: 'voids' });
      const hosts = mx.records.map(x => x.replace(/^\d+\s+/, '').replace(/\.$/, '').toLowerCase()).filter(h => h && h !== '.');
      if (hosts.length > 10) return Object.assign(here, { result: 'permerror', why: 'mx-count', term: t.text });
      for (const h of hosts) {
        const x = await addrs(h, t);
        if (x.down) return Object.assign(here, { result: 'temperror', why: 'dns', name: h });
        if (x.hit) return hit();
      }
    }
    if (parsed.redirect) {
      if (spend()) return over();
      if (parsed.redirect.includes('%')) return Object.assign(here, { result: 'unknown', why: 'macro', term: 'redirect=' + parsed.redirect });
      const c = await spfEval(parsed.redirect, ip, q, st, path.concat([domain]));
      if (c.result === 'none') return Object.assign(here, { result: 'permerror', why: 'include-none', term: 'redirect=' + parsed.redirect, name: parsed.redirect });
      return c;
    }
    return Object.assign(here, { result: 'neutral', why: 'no-match' });
  }

  // A DMARC record's tags (RFC 9989 4.7). pct, rf and ri are gone from RFC
  // 9989 and are kept only so the page can say so.
  const DMARC_START = /^v\s*=\s*DMARC1\s*(;|$)/i;
  const POLICIES = ['none', 'quarantine', 'reject'];
  function parseDmarc(txt) {
    const { tags } = P.parseTagList(txt);
    const low = (k) => (tags[k] || '').toLowerCase();
    const pol = (k) => POLICIES.includes(low(k)) ? low(k) : '';
    const mode = (k) => low(k) === 's' ? 's' : 'r';
    const d = { raw: txt, p: pol('p'), sp: pol('sp'), np: pol('np'), adkim: mode('adkim'), aspf: mode('aspf'), adkimSet: 'adkim' in tags, aspfSet: 'aspf' in tags, psd: ['y', 'n'].includes(low('psd')) ? low('psd') : 'u', t: low('t') === 'y' ? 'y' : 'n', pct: 'pct' in tags ? tags.pct : '', rua: tags.rua || '', pBad: false };
    // RFC 9989 4.7: a record whose p= is missing or unknown is read as
    // p=none when it names a place for reports, and is no policy otherwise.
    if (!d.p) { d.pBad = true; d.pWas = tags.p || ''; if (d.rua) d.p = 'none'; }
    return d;
  }

  // The names the tree walk asks about, in order (RFC 9989 4.10): the
  // domain, then the name with seven labels when it has eight or more, or
  // its parent, then each parent down to the top level domain.
  function walkNames(domain) {
    const out = [domain];
    let labels = domain.split('.');
    if (labels.length < 2) return out;
    labels = labels.length >= 8 ? labels.slice(-7) : labels.slice(1);
    while (labels.length) { out.push(labels.join('.')); labels = labels.slice(1); }
    return out.slice(0, 8);
  }

  // The tree walk from one domain. Resolves to { domain, steps, org, how,
  // incomplete }: each step is { domain, status, record, tags }, status is
  // record, none, multiple or failed. org is the organizational domain
  // (RFC 9989 4.10.2), and null when a lookup the answer needs got no
  // answer. how is psd-n, psd-y, fewest-labels or no-record.
  async function walk(domain, q) {
    const names = walkNames(domain);
    return walkRead(domain, names, await Promise.all(names.map(n => q('_dmarc.' + n, 'TXT'))));
  }
  // The walk read from its answers, one per name. No network.
  function walkRead(domain, names, answers) {
    const steps = [];
    for (let i = 0; i < names.length; i++) {
      const a = answers[i];
      const recs = a.records.filter(t => DMARC_START.test(t.trim()));
      const step = { domain: names[i], status: DNS_DOWN.includes(a.status) ? 'failed' : recs.length === 1 ? 'record' : recs.length > 1 ? 'multiple' : 'none', record: recs.length === 1 ? recs[0].trim() : '', tags: recs.length === 1 ? parseDmarc(recs[0].trim()) : null, nxdomain: a.status === 'nxdomain', why: a.why || '' };
      steps.push(step);
      // A record that says whether its domain is a public suffix ends the walk.
      if (step.tags && step.tags.psd !== 'u') break;
    }
    const out = { domain, steps, org: null, how: '', incomplete: steps.some(s => s.status === 'failed') };
    const found = steps.filter(s => s.status === 'record');
    const n = found.find(s => s.tags.psd === 'n');
    const y = found.find(s => s.tags.psd === 'y' && s.domain !== domain);
    if (n) Object.assign(out, { org: n.domain, how: 'psd-n' });
    else if (y) Object.assign(out, { org: domain.split('.').slice(-(y.domain.split('.').length + 1)).join('.'), how: 'psd-y' });
    else if (out.incomplete) return out;
    else if (found.length) Object.assign(out, { org: found[found.length - 1].domain, how: 'fewest-labels' });
    else Object.assign(out, { org: domain, how: 'no-record' });
    return out;
  }

  // The record that sets the policy for the domain a walk started at: its
  // own, else its organizational domain's, else a public suffix's (RFC
  // 9989 4.10.1). Below its own record sp= applies when present, and np=
  // when the domain does not exist. Adds source, applied, policy, tags,
  // record and ownStatus to the walk.
  function policyOf(w) {
    const from = w.domain, own = w.steps[0];
    const usable = (s) => s && s.status === 'record' && !!s.tags.p;
    const orgStep = w.org && w.org !== from ? w.steps.find(s => s.domain === w.org) : null;
    const psdStep = w.steps.find(s => s.status === 'record' && s.tags.psd === 'y' && s.domain !== from);
    const src = usable(own) ? own : own.status === 'failed' ? null : usable(orgStep) ? orgStep : usable(psdStep) ? psdStep : null;
    const applied = !src ? '' : src === own ? 'p' : own.nxdomain && src.tags.np ? 'np' : src.tags.sp ? 'sp' : 'p';
    return Object.assign(w, { source: src ? src.domain : '', applied, policy: src ? src.tags[applied] : '', tags: src ? src.tags : null, record: src ? src.record : '', ownStatus: own.status });
  }

  const ascii = (d) => HA.psl.lookup(d).key;

  // The record check for one analysis result. opts: { now, day, timeoutMs }.
  // Resolves to { at, day, from, dmarc, orgs, spf }: dmarc is the walk from
  // the From domain with the record that sets the policy; orgs maps each
  // identifier domain to its organizational domain; spf is the evaluation,
  // or null when the headers name no domain for SPF.
  // The reverse DNS name of an address: d.c.b.a.in-addr.arpa, or 32
  // nibbles under ip6.arpa (RFC 3596 2.5).
  function reverseName(ip) {
    if (!ip) return '';
    if (ip.v === 4) return [24n, 16n, 8n, 0n].map(s => String((ip.n >> s) & 255n)).reverse().join('.') + '.in-addr.arpa';
    const hex = ip.n.toString(16).padStart(32, '0');
    return hex.split('').reverse().join('.') + '.ip6.arpa';
  }
  const sameIp = (a, b) => !!a && !!b && a.v === b.v && a.n === b.n;

  // Reverse DNS for the address the receiver saw: the PTR names, then each
  // name's A or AAAA records, to see whether one leads back (forward
  // confirmed reverse DNS). At most three names are followed.
  async function ptrCheck(ip, q) {
    const name = reverseName(ip);
    const r = await q(name, 'PTR');
    if (DNS_DOWN.includes(r.status)) return { name, status: 'failed', names: [], confirmed: false };
    const names = r.records.map(x => x.replace(/\.$/, '').toLowerCase()).filter(Boolean);
    if (!names.length) return { name, status: 'none', names: [], confirmed: false };
    const follow = await Promise.all(names.slice(0, 3).map(async (n) => {
      const f = await q(n, ip.v === 4 ? 'A' : 'AAAA');
      return { name: n, status: DNS_DOWN.includes(f.status) ? 'failed' : f.status, back: f.records.some(x => sameIp(ipParse(x), ip)) };
    }));
    return { name, status: 'record', names: follow, confirmed: follow.some(x => x.back), incomplete: follow.some(x => x.status === 'failed') };
  }

  // BIMI (draft-brand-indicators-for-message-identification): the record
  // at selector._bimi.<From domain>, else at its organizational domain.
  // The selector is the message's BIMI-Selector s=, else default. The logo
  // and the certificate are never fetched.
  const BIMI_START = /^v\s*=\s*BIMI1\s*(;|$)/i;
  const LABEL = /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/;
  function bimiSelector(fields) {
    const f = (fields || []).find(x => x.lower === 'bimi-selector');
    const s = f ? (P.parseTagList(f.value).tags.s || '').trim() : '';
    return { selector: LABEL.test(s) ? s : 'default', fromField: !!f && LABEL.test(s), src: f ? [f.index] : [] };
  }
  async function bimiCheck(from, org, sel, q) {
    const read = async (d) => {
      const name = sel + '._bimi.' + d;
      const r = await q(name, 'TXT');
      const recs = r.records.filter(t => BIMI_START.test(t.trim()));
      const status = DNS_DOWN.includes(r.status) ? 'failed' : recs.length === 1 ? 'record' : recs.length > 1 ? 'multiple' : 'none';
      const tags = recs.length === 1 ? P.parseTagList(recs[0]).tags : null;
      return { name, domain: d, status, record: recs.length === 1 ? recs[0].trim() : '', l: tags ? (tags.l || '').trim() : '', a: tags ? (tags.a || '').trim() : '' };
    };
    let b = await read(from);
    if (b.status === 'none' && org && org !== from) b = Object.assign(await read(org), { fallback: true, first: b.name });
    if (b.status === 'record' && !b.l && !b.a) b.status = 'declined';
    return Object.assign(b, { selector: sel });
  }

  const AGE_URL = 'https://dns-audit.com/api/domain-age?domain=';
  // { domain, registered: 'YYYY-MM-DD' } or null. A plain GET with no
  // custom headers, so the browser sends no preflight.
  async function domainAge(name, fetchFn, timeoutMs) {
    let timer;
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timeout = new Promise(resolve => { timer = setTimeout(() => { if (ctl) ctl.abort(); resolve(null); }, timeoutMs || 8000); });
    try {
      const req = fetchFn(AGE_URL + encodeURIComponent(name), { signal: ctl ? ctl.signal : undefined, credentials: 'omit', referrerPolicy: 'no-referrer' })
        .then(r => r.ok ? r.json() : null);
      const res = await Promise.race([req, timeout]);
      if (!res || res.status !== 'ok' || typeof res.registered !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(res.registered) || typeof res.domain !== 'string' || !K.NAME_OK.test(res.domain)) return null;
      return { domain: res.domain.toLowerCase(), registered: res.registered };
    } catch (e) {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  async function checkAll(R, fetchFn, opts) {
    opts = opts || {};
    const cache = new Map();
    let queries = 0;
    const q = (name, type) => {
      const key = type + ' ' + name;
      if (!cache.has(key)) { queries++; cache.set(key, K.lookup(name, fetchFn, { type, timeoutMs: opts.timeoutMs })); }
      return cache.get(key);
    };
    const from = R.alignment && R.alignment.from && R.alignment.from.defined ? ascii(R.alignment.from.domain) : '';
    const rows = ((R.alignment && R.alignment.rows) || []).filter(r => r.domain);
    const spfRow = R.auth && R.auth.spf && !R.auth.spf.absent ? R.auth.spf : null;
    const ipText = (spfRow && spfRow.ip) || (R.chain && R.chain.originIp) || '';
    const ip = ipParse(ipText);

    const dmarcJob = from ? walk(from, q).then(policyOf) : Promise.resolve(null);

    // The organizational domain of each identifier, at most six of them.
    const others = Array.from(new Set(rows.map(r => ascii(r.domain)).filter(d => d && d !== from && K.NAME_OK.test(d)))).slice(0, 6);
    const orgJob = Promise.all(others.map(d => walk(d, q).then(w => [d, w.org])));

    const spfDomain = spfRow ? ascii(spfRow.domain) : '';
    const st = { lookups: 0, voids: 0, visited: [] };
    const spfJob = !spfDomain ? Promise.resolve(null)
      : !ip ? q(spfDomain, 'TXT').then((r) => {
        const recs = r.records.filter(t => SPF_START.test(t.trim()));
        return { result: DNS_DOWN.includes(r.status) ? 'temperror' : !recs.length ? 'none' : recs.length > 1 ? 'permerror' : 'not-evaluated', why: DNS_DOWN.includes(r.status) ? 'dns' : !recs.length ? 'no-record' : recs.length > 1 ? 'multiple' : 'no-ip', at: spfDomain, path: [], record: recs.length === 1 ? recs[0].trim() : '' };
      })
        : spfEval(spfDomain, ip, q, st, []);

    const sel = bimiSelector(R.fields);
    const bimiJob = from ? dmarcJob.then(w => bimiCheck(from, w && w.org, sel.selector, q).then(b => Object.assign(b, { fromField: sel.fromField, selSrc: sel.src }))) : Promise.resolve(null);
    // The address the receiver saw, when it is public. Not the SPF address:
    // for a forward that is the forwarder, and so is this.
    const origin = R.chain && !R.chain.trust.originPrivate ? ipParse(R.chain.originIp) : null;
    const ptrJob = origin ? ptrCheck(origin, q).then(p => Object.assign(p, { ip: R.chain.originIp })) : Promise.resolve(null);

    // When the From domain was registered, from dns-audit.com, which reads
    // it from the registry by RDAP. Only the From domain is sent. Anything
    // short of a date is null: the page says nothing rather than guess.
    // Only when the caller asks (opts.age): the page does, and the terminal
    // tool and the MCP server do not, so they still ask only the resolver.
    const ageJob = opts.age && from && K.NAME_OK.test(from) ? domainAge(from, fetchFn, opts.timeoutMs) : Promise.resolve(null);

    const [dmarc, orgList, spfRes, bimi, ptr, age] = await Promise.all([dmarcJob, orgJob, spfJob, bimiJob, ptrJob, ageJob]);
    const orgs = {};
    if (dmarc) orgs[from] = dmarc.org;
    for (const [d, o] of orgList) orgs[d] = o;
    const spf = spfRes ? Object.assign(spfRes, { domain: spfDomain, ip: ipText, lookups: st.lookups, voids: st.voids, visited: st.visited, record: spfRes.record || (st.visited[0] ? st.visited[0].record : '') }) : null;
    const at = opts.now !== undefined ? opts.now : Date.now();
    return { at, day: opts.day || K.dayOf(at), from, dmarc, orgs, spf, bimi, ptr, age, queries };
  }

  HA.dnsrecords = { ipParse, inNet, spfParse, spfEval, parseDmarc, walkNames, walk, walkRead, policyOf, reverseName, ptrCheck, bimiSelector, bimiCheck, domainAge, checkAll };
  // Node: require() returns this layer; the browser reads HA instead.
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.dnsrecords;
})(typeof globalThis !== 'undefined' ? globalThis : this);
