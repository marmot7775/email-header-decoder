// psl.js: organizational domain from an abbreviated public suffix list,
// the method of RFC 7489, which RFC 9989 obsoletes. The full PSL is about
// 250 KB; this carries the multi-label suffixes that show up in mail,
// plus a rule that any unknown two-label name under a ccTLD with a known
// second level is a suffix. RFC 9989 receivers find the organizational
// domain with a DNS tree walk instead; that needs DNS, so this file is the
// first release approximation and the UI says so.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});

  const MULTI = `
ac.uk co.uk gov.uk ltd.uk me.uk net.uk nhs.uk org.uk plc.uk sch.uk police.uk
asn.au com.au edu.au gov.au id.au net.au org.au
ac.nz co.nz govt.nz net.nz org.nz school.nz
ac.jp ad.jp co.jp ed.jp go.jp gr.jp lg.jp ne.jp or.jp
com.br net.br org.br gov.br edu.br
ac.in co.in edu.in firm.in gen.in gov.in ind.in net.in nic.in org.in res.in
ac.za co.za edu.za gov.za net.za org.za web.za
com.mx edu.mx gob.mx net.mx org.mx
ac.cn com.cn edu.cn gov.cn net.cn org.cn
ac.kr co.kr go.kr ne.kr or.kr re.kr
com.tw edu.tw gov.tw net.tw org.tw
com.hk edu.hk gov.hk net.hk org.hk
com.sg edu.sg gov.sg net.sg org.sg
com.my edu.my gov.my net.my org.my
ac.id co.id go.id my.id or.id web.id
com.ph edu.ph gov.ph net.ph org.ph
ac.th co.th go.th in.th or.th
com.vn edu.vn gov.vn net.vn org.vn
com.tr edu.tr gov.tr net.tr org.tr
com.ar edu.ar gob.ar net.ar org.ar
com.co edu.co gov.co net.co org.co
com.pe edu.pe gob.pe net.pe org.pe
com.ve com.ec com.uy com.bo com.py com.gt com.sv com.hn com.ni com.pa com.do com.cu com.pr
com.pl edu.pl gov.pl net.pl org.pl
com.ru net.ru org.ru
com.ua edu.ua gov.ua in.ua net.ua org.ua
ac.il co.il gov.il muni.il net.il org.il
com.eg edu.eg gov.eg org.eg
com.sa edu.sa gov.sa org.sa
ac.ae co.ae gov.ae net.ae org.ae
com.pk edu.pk gov.pk net.pk org.pk
com.bd edu.bd net.bd org.bd
com.ng edu.ng gov.ng net.ng org.ng
ac.ke co.ke go.ke ne.ke or.ke
com.gh edu.gh gov.gh org.gh
co.tz co.ug co.zw co.bw com.na com.et
com.kw com.qa com.om com.bh com.jo com.lb com.cy com.mt
com.es edu.es gob.es nom.es org.es
asso.fr gouv.fr nom.fr
ac.at co.at gv.at or.at
co.hu org.hu
com.ro nom.ro org.ro
com.hr from.hr
com.pt edu.pt gov.pt org.pt
com.gr edu.gr gov.gr net.gr org.gr
act.gov.au nsw.gov.au nt.gov.au qld.gov.au sa.gov.au tas.gov.au vic.gov.au wa.gov.au
act.edu.au nsw.edu.au nt.edu.au qld.edu.au sa.edu.au tas.edu.au vic.edu.au wa.edu.au
ab.ca bc.ca mb.ca nb.ca nf.ca nl.ca ns.ca nt.ca nu.ca on.ca pe.ca qc.ca sk.ca yt.ca gc.ca
`.split(/\s+/).filter(Boolean);

  // The fifty states and the District of Columbia are public suffixes under us.
  const US_STATES = 'al ak az ar ca co ct de dc fl ga hi id il in ia ks ky la me md ma mi mn ms mo mt ne nv nh nj nm ny nc nd oh ok or pa ri sc sd tn tx ut vt va wa wv wi wy'.split(' ').map(c => c + '.us');
  const SUFFIXES = new Set(MULTI.concat(US_STATES));
  // US state locality rules: k12.ca.us, cc.ca.us, lib.ca.us, state.ca.us
  const US_STATE = /^(k12|cc|lib|state)\.[a-z]{2}\.us$/;
  // Private-section suffixes relevant to mail and hosting.
  const PRIVATE = new Set(['github.io', 'herokuapp.com', 'blogspot.com', 'appspot.com', 'azurewebsites.net', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'myshopify.com']);

  // Two-letter TLDs whose second-level suffixes the list above covers, or
  // whose registry sells names directly at the second level. ca, us, it, jp
  // and au are left out on purpose: their public suffixes go deeper than
  // this file lists (on.ca, il.us, mi.it, tokyo.jp, vic.gov.au), so a name
  // of three labels under them is an approximation. Generic TLDs
  // (three letters or more) register at the second level by policy. A
  // ccTLD outside this set may have second-level suffixes this file does
  // not know, so a name under it is an approximation.
  const KNOWN_CC = new Set(`
uk nz br in za mx cn kr tw hk sg my id ph th vn tr ar co pe ve ec uy bo py gt sv hn ni pa do cu pr
pl ru ua il eg sa ae pk bd ng ke gh tz ug zw bw na et kw qa om bh jo lb cy mt es fr at hu ro hr pt gr
de nl be ch li lu se no dk fi is ie cz sk si ee lv lt bg rs eu io ai me tv cc ws fm am gg je im
`.split(/\s+/).filter(Boolean));

  function clean(domain) { return String(domain || '').toLowerCase().replace(/\.$/, ''); }

  // Invisible and direction control characters. IDNA processing drops some
  // of them, so a domain holding one is never mapped to the domain it looks
  // like; parse.js and finding.js read the same set.
  const HIDDEN = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;

  // The A-label form receivers compare (RFC 9989 5.3.1: a U-label is
  // converted to an A-label before further processing). The WHATWG URL
  // parser does the IDNA conversion in browsers and Node without a
  // dependency (ws: is a special scheme, so its host goes through IDNA like
  // any web address). A name is left as written when the conversion would change
  // more than its encoding: hidden characters, compatibility forms that
  // NFKC folds (mathematical bold, fullwidth, which no registry allows), or
  // anything the URL parser reads as a delimiter.
  function ascii(domain) {
    const d = clean(domain);
    if (!/[^\x00-\x7f]/.test(d)) return d;
    if (HIDDEN.test(d) || /[\/?#@:\\[\]%\s\u3002\uff0e\uff61]/.test(d) || d.normalize('NFKC') !== d.normalize('NFC')) return d;
    try {
      const h = new URL('ws://' + d + '/').hostname.replace(/\.$/, '');
      return /^[\x00-\x7f]+$/.test(h) && h.split('.').length === d.split('.').length ? h : d;
    } catch (e) { return d; }
  }

  // RFC 3492 decoding, so an A-label (xn--) reads as the letters a
  // mail client shows. Returns null for a label that does not decode.
  function punyDecode(s) {
    const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
    const adapt = (delta, n, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / n);
      let k = 0;
      while (delta > 455) { delta = Math.floor(delta / 35); k += base; }
      return k + Math.floor(36 * delta / (delta + skew));
    };
    const cut = s.lastIndexOf('-');
    const out = cut > 0 ? Array.from(s.slice(0, cut)) : [];
    if (out.some(c => c.charCodeAt(0) > 0x7f)) return null;
    let n = 128, bias = 72, i = 0;
    for (let p = cut > 0 ? cut + 1 : 0; p < s.length;) {
      const old = i;
      for (let w = 1, k = base; ; k += base) {
        if (p >= s.length) return null;
        const c = s.charCodeAt(p++);
        const d = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (d >= base) return null;
        i += d * w;
        const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
        if (d < t) break;
        w *= base - t;
        if (i > 0x10ffff * 64) return null;
      }
      bias = adapt(i - old, out.length + 1, old === 0);
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return null;
      out.splice(i++, 0, String.fromCodePoint(n));
    }
    return out.join('');
  }

  // The domain as a mail client shows it: each xn-- label decoded.
  function unicode(domain) {
    return clean(domain).split('.').map(l => {
      if (!/^xn--/i.test(l)) return l;
      const u = punyDecode(l.slice(4).toLowerCase());
      return u ? u.normalize('NFC') : l;
    }).join('.');
  }

  // Letters in the Cyrillic, Greek, and Armenian blocks that read as a
  // Latin letter in lowercase, from the Unicode confusables data
  // (UTS 39). A letter outside this table has no Latin twin here.
  const TWIN = {
    'а': 'a', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'һ': 'h', 'і': 'i', 'ј': 'j', 'ӏ': 'l', 'о': 'o', 'р': 'p', 'ԛ': 'q', 'ѕ': 's', 'ԝ': 'w', 'х': 'x', 'у': 'y', 'ү': 'y', 'ɡ': 'g',
    'α': 'a', 'ϲ': 'c', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'υ': 'u', 'χ': 'x', 'γ': 'y',
    'օ': 'o', 'ս': 'u', 'հ': 'h', 'ո': 'n', 'ց': 'g', 'զ': 'q', 'ա': 'w'
  };
  const SCRIPT = [['Cyrillic', /[Ѐ-ԯᲀ-᲏ⷠ-ⷿꙀ-ꚟ]/], ['Greek', /[Ͱ-Ͽἀ-῿]/], ['Armenian', /[԰-֏]/]];
  const scriptOf = (ch) => /[a-zÀ-ɏ]/i.test(ch) && ch !== 'ɡ' ? 'Latin' : ((SCRIPT.find(([, re]) => re.test(ch)) || [ch === 'ɡ' ? 'Latin' : ''])[0]);

  // A registrable domain that imitates a Latin one (an IDN homograph).
  // A label that mixes Latin with Cyrillic, Greek, or Armenian letters, or
  // mixes two of those, fails the Highly Restrictive profile of UTS 39.
  // A label written wholly in one of them is flagged only when every
  // letter has a Latin twin and the top level label is Latin, as in a
  // Cyrillic name under .com that reads as an English word. Returns null,
  // or the name as shown, the Latin it reads as (when every odd letter has
  // a twin), and the scripts it mixes.
  function homograph(domain) {
    const shown = unicode(domain).toLowerCase();
    if (!/[^\x00-\x7f]/.test(shown) || HIDDEN.test(shown)) return null;
    const labels = shown.split('.');
    const tld = labels[labels.length - 1];
    let hit = false, whole = true;
    const scripts = new Set();
    for (const l of labels.slice(0, -1)) {
      const seen = new Set(Array.from(l).map(scriptOf).filter(Boolean));
      const odd = ['Cyrillic', 'Greek', 'Armenian'].filter(s => seen.has(s));
      if (!odd.length) continue;
      odd.forEach(s => scripts.add(s));
      if (seen.has('Latin') || odd.length > 1) { hit = true; whole = false; scripts.add('Latin'); continue; }
      const letters = Array.from(l).filter(c => !/[0-9-]/.test(c));
      if (letters.every(c => TWIN[c]) && /^[a-z]+$/.test(tld)) hit = true;
    }
    if (!hit) return null;
    const read = Array.from(shown).map(c => TWIN[c] || c).join('');
    return { shown, reads: /^[\x00-\x7f]+$/.test(read) ? read : '', scripts: Array.from(scripts), whole };
  }

  function publicSuffix(domain) {
    const labels = clean(domain).split('.');
    if (labels.length < 2) return labels[0] || '';
    const last3 = labels.slice(-3).join('.');
    const last2 = labels.slice(-2).join('.');
    if (US_STATE.test(last3) || SUFFIXES.has(last3)) return last3;
    if (SUFFIXES.has(last2) || PRIVATE.has(last2)) return last2;
    return labels[labels.length - 1];
  }

  // Organizational domain: public suffix plus one label, the RFC 7489 3.2
  // method. RFC 9989 replaces it with a DNS tree walk, which needs DNS.
  // approximate is true when the name has three or more labels and its
  // suffix is outside this list, so a longer suffix could exist.
  // domain and org keep the name as written, for display; key and orgKey
  // are the A-label forms that alignment compares.
  function lookup(domain) {
    const d = clean(domain);
    if (!d) return { domain: '', org: '', key: '', orgKey: '', suffix: '', approximate: false };
    const key = ascii(d);
    const labels = d.split('.'), keyLabels = key.split('.');
    const suffix = publicSuffix(key);
    const n = suffix.split('.').length;
    const cut = (ls) => ls.length <= n ? ls.join('.') : ls.slice(-(n + 1)).join('.');
    const tld = keyLabels[keyLabels.length - 1];
    const listed = n > 1 || tld.length !== 2 || KNOWN_CC.has(tld);
    return { domain: d, org: cut(labels), key, orgKey: cut(keyLabels), suffix, approximate: keyLabels.length >= 3 && !listed };
  }

  function orgDomain(domain) { return lookup(domain).org; }

  // Two hosts run by one operator share an organizational domain.
  function sameOperator(a, b) { const x = orgDomain(a), y = orgDomain(b); return !!x && x === y; }

  HA.psl = { orgDomain, organizationalDomain: orgDomain, sameOperator, publicSuffix, lookup, ascii, unicode, homograph, HIDDEN };
  // Node: require() returns this layer; the browser reads HA instead.
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.psl;
})(typeof globalThis !== 'undefined' ? globalThis : this);
