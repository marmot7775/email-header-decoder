#!/usr/bin/env node
// build.js: inline src and ui into self-contained pages.
// dist/index.html is a full document that opens from disk. Its
// Content-Security-Policy lets the page connect only to dns-audit.com, for
// the usage note after each read, and to cloudflare-dns.com, for the DKIM
// key lookup and the DMARC and SPF record lookup the reader starts, and
// script-src allows only the hashes of
// the two inline scripts: the theme script in the head and the page script.
// dist/artifact.html is the same body without the document shell, for
// hosts that wrap the page themselves (the claude.ai preview).
// The rest of dist is what the static host serves beside the page:
// robots.txt, sitemap.xml, _headers, and the share card.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const SITE = 'https://headers.dns-audit.com/';
// Where the page sends its usage note (POST /api/usage on the dns-audit.com server)
const USAGE_ORIGIN = 'https://dns-audit.com';
// Where the signature check looks up a DKIM key (src/dkimkey.js) and the
// record check looks up DMARC and SPF records (src/dnsrecords.js), each
// only when the reader presses its button. A request carries a DNS name
// and a record type.
const DOH_ORIGIN = 'https://cloudflare-dns.com';
// Load order matters: each module reads the HA namespace the one before it filled.
const SRC = ['parse.js', 'msg.js', 'psl.js', 'received.js', 'auth.js', 'platform-catalog.js', 'providers.js', 'platform-setup.js', 'dkimverify.js', 'dkimkey.js', 'dnsrecords.js', 'finding.js', 'bounce.js', 'analyze.js', 'compare.js', 'batch.js'];
// Fixtures shown as samples on the page. Synthetic only; never real headers.
const SAMPLES = { gmail: 'gmail-show-original.txt', esp: 'esp-unaligned.txt', forwarded: 'forwarded.txt', exchange: 'exchange-online-inbound.txt', arc: 'arc-forwarded-i2.txt', twodkim: 'two-dkim.txt', bounce: 'bounce-gmail-dmarc.txt' };
// Runs in the head so a saved theme applies before first paint, as
// dns-audit.com's static/theme.js does. ui/app.js saves the choice.
const THEME_SCRIPT = "try{var t=localStorage.getItem('theme');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t)}catch(e){}";
// script-src names the sha256 of each inline script, so no other script runs.
const sha = (s) => "'sha256-" + crypto.createHash('sha256').update(s, 'utf8').digest('base64') + "'";
const cspFor = (...scripts) => "default-src 'none'; script-src " + scripts.map(sha).join(' ') + "; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src " + USAGE_ORIGIN + ' ' + DOH_ORIGIN + "; form-action 'none'; base-uri 'none'";
// Links the page may carry: dns-audit.com with its headers. and aprf.
// hosts, Neil's LinkedIn profile, and his GitHub account. A link sends
// nothing until someone follows it; the CSP still blocks every request the
// page itself could make. Every URL is parsed and its host compared whole,
// so a look-alike host, another account, a protocol-relative URL, or an
// upper-case scheme does not pass on a matching prefix.
const OWN_HOSTS = new Set(['dns-audit.com', 'headers.dns-audit.com', 'aprf.dns-audit.com', 'sendermap.dns-audit.com']);
function linkAllowed(raw) {
  const u = String(raw).trim();
  if (u === '' || u.startsWith('#')) return true;
  let url;
  try { url = new URL(u, SITE); } catch (e) { return false; }
  if (url.protocol === 'data:') return true;
  if (url.protocol === 'mailto:') return /^[^@\s]+@dns-audit\.com$/i.test(decodeURIComponent(url.pathname));
  if (url.protocol !== 'https:' || url.username || url.password || url.port) return false;
  if (OWN_HOSTS.has(url.hostname)) return true;
  if (url.hostname === 'www.linkedin.com') return /^\/in\/neilanuskiewicz\/?$/.test(url.pathname);
  if (url.hostname === 'github.com') return url.pathname === '/marmot7775' || url.pathname.startsWith('/marmot7775/');
  return false;
}
// Every URL an attribute carries, and every absolute http(s) URL in the
// text, except the XML namespace and schema.org context names, which are
// identifiers and fetch nothing.
function badLinks(html) {
  const found = [];
  const attrRe = /(?:^|[\s"'])(?:href|src|action|formaction|poster|data|xlink:href|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let m;
  while ((m = attrRe.exec(html))) {
    const v = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3];
    // srcset holds a comma separated list; the other attributes hold one URL.
    for (const part of (/^\s*srcset/i.test(m[0].trim()) ? v.split(',').map(x => x.trim().split(/\s+/)[0]) : [v])) if (!linkAllowed(part)) found.push(part);
  }
  const absRe = /(?:https?:)?\/\/[^\s"'<>)\\]+/gi;
  const text = html.replace(/data:[^"')\s]*/gi, 'data:');
  while ((m = absRe.exec(text))) {
    if (!/^https?:/i.test(m[0]) && text[m.index - 1] !== '"' && text[m.index - 1] !== "'") continue;
    if (/^http:\/\/www\.w3\.org\/|^https:\/\/schema\.org\/?$/i.test(m[0])) continue;
    if (m[0].replace(/\/$/, '') === USAGE_ORIGIN + '/api/usage' || m[0].replace(/\/$/, '') === USAGE_ORIGIN) continue;
    if (!linkAllowed(m[0])) found.push(m[0]);
  }
  return Array.from(new Set(found));
}

const TITLE = 'Email Header Decoder: why SPF, DKIM, or DMARC failed';
const DESCRIPTION = 'This free email header analyzer shows in one sentence why a message passed or failed SPF, DKIM, and DMARC, and what to fix.';
const ICON = "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#2f5fcc"/><path d="M7 10h18v12H7z" fill="none" stroke="#fff" stroke-width="2.2" stroke-linejoin="round"/><path d="m7 10 9 7 9-7" fill="none" stroke="#fff" stroke-width="2.2" stroke-linejoin="round"/></svg>');

function read(p) { return fs.readFileSync(path.join(ROOT, p), 'utf8'); }
// dns-audit.com's two typefaces, latin subset, embedded so the page fetches
// no font. Both are variable fonts, so one file covers every weight used.
// Licenses: ui/fonts/DMSans-OFL.txt and ui/fonts/JetBrainsMono-OFL.txt.
const FONTS = [['DM Sans', 'dm-sans-normal-latin.woff2'], ['JetBrains Mono', 'jetbrains-mono-latin.woff2']];
const fontFaces = () => FONTS.map(([family, file]) => "@font-face { font-family: '" + family + "'; font-style: normal; font-weight: 400 700; font-display: swap; src: url(data:font/woff2;base64," + fs.readFileSync(path.join(ROOT, 'ui/fonts', file)).toString('base64') + ") format('woff2'); }").join('\n');
const attr = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
const stripTags = (h) => { let p; do { p = h; h = h.replace(/<[^>]*>/g, ''); } while (h !== p); return h.replace(/</g, ''); };
const text = (html) => stripTags(html).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();

// The FAQ structured data is read from the page's own FAQ, so the two
// cannot drift apart.
function faqFrom(page) {
  const block = (/<div class="faq">([\s\S]*?)<\/div>/.exec(page) || [])[1] || '';
  const out = [];
  const re = /<details><summary>([\s\S]*?)<\/summary><p>([\s\S]*?)<\/p><\/details>/g;
  let m;
  while ((m = re.exec(block))) out.push({ '@type': 'Question', name: text(m[1]), acceptedAnswer: { '@type': 'Answer', text: text(m[2]) } });
  return out;
}

function jsonLd(page) {
  const graph = [
    {
      '@type': 'WebApplication',
      '@id': SITE + '#app',
      name: 'Email Header Decoder',
      alternateName: 'Email header analyzer',
      url: SITE,
      description: DESCRIPTION,
      applicationCategory: 'SecurityApplication',
      operatingSystem: 'Web',
      isAccessibleForFree: true,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      featureList: [
        'SPF, DKIM, and DMARC results with alignment against the From domain',
        'DMARC result computed independently beside the receiver\'s',
        'Forwarded mail read through the ARC chain, with every ARC seal verified on request',
        'DKIM signature check against the published key, naming why a signature failed',
        'Live DMARC and SPF lookup: the policy and alignment modes today, and SPF evaluated for the sending address',
        'Hop timeline with delays, TLS, and the receiver custody point',
        'Spam filter headers decoded for Microsoft 365, Google, Proofpoint, Mimecast, Cisco, Barracuda, SpamAssassin, and Rspamd',
      ],
      author: { '@id': 'https://dns-audit.com/about#neil' },
      isPartOf: { '@type': 'WebSite', name: 'dns-audit.com', url: 'https://dns-audit.com/' },
    },
    {
      '@type': 'Person',
      '@id': 'https://dns-audit.com/about#neil',
      name: 'Neil Anuskiewicz',
      jobTitle: 'Email Deliverability and DNS Consultant',
      url: 'https://dns-audit.com/about',
      sameAs: ['https://www.linkedin.com/in/neilanuskiewicz/', 'https://github.com/marmot7775'],
    },
  ];
  const faq = faqFrom(page);
  if (faq.length) graph.push({ '@type': 'FAQPage', '@id': SITE + '#faq', mainEntity: faq });
  return JSON.stringify({ '@context': 'https://schema.org', '@graph': graph }, null, 2).replace(/</g, '\\u003c');
}

function head(page, csp) {
  return [
    '<meta charset="utf-8">',
    '<meta http-equiv="Content-Security-Policy" content="' + csp + '">',
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">',
    '<script>' + THEME_SCRIPT + '</script>',
    '<title>' + attr(TITLE) + '</title>',
    '<meta name="description" content="' + attr(DESCRIPTION) + '">',
    '<link rel="canonical" href="' + SITE + '">',
    '<link rel="icon" href="' + attr(ICON) + '">',
    '<meta name="theme-color" content="#0b1220" media="(prefers-color-scheme: dark)">',
    '<meta name="theme-color" content="#f4f6f9" media="(prefers-color-scheme: light)">',
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="dns-audit.com">',
    '<meta property="og:url" content="' + SITE + '">',
    '<meta property="og:title" content="' + attr(TITLE) + '">',
    '<meta property="og:description" content="' + attr(DESCRIPTION) + '">',
    '<meta property="og:image" content="' + SITE + 'og-card.png">',
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    '<meta property="og:image:alt" content="Email Header Decoder: one sentence on why a message failed, and the fix">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<script type="application/ld+json">\n' + jsonLd(page) + '\n</script>',
  ].join('\n');
}

// What the static host serves beside the page. The CSP goes out as a real
// header too, where frame-ancestors works; the meta copy keeps the page
// safe when it is opened from disk.
const headers = (csp) => '/*\n  Content-Security-Policy: ' + csp + "; frame-ancestors 'none'\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n";
const ROBOTS = 'User-agent: *\nAllow: /\n\nSitemap: ' + SITE + 'sitemap.xml\n';
const sitemap = (day) => '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>' + SITE + '</loc><lastmod>' + day + '</lastmod></url>\n</urlset>\n';

function build() {
  const page = read('ui/page.html').replace('/* FONTS */', fontFaces);
  const appJs = read('ui/app.js');
  for (const [name, text] of [['ui/page.html', page], ['ui/app.js', appJs]]) {
    const bad = badLinks(text);
    if (bad.length) throw new Error(name + ' references a URL outside the allowed links: ' + bad.join(', '));
  }
  const samples = {};
  for (const [k, f] of Object.entries(SAMPLES)) samples[k] = read('test/fixtures/' + f);
  const js = SRC.map(f => read('src/' + f)).join('\n') + '\n' +
    'window.SAMPLES = ' + JSON.stringify(samples).replace(/</g, '\\u003c') + ';\n' +
    appJs;
  if (js.includes('</script')) throw new Error('script text contains </script');
  const script = '\n' + js + '\n';
  const csp = cspFor(THEME_SCRIPT, script);
  const body = page.replace('<!-- SCRIPTS -->', () => '<script>' + script + '</script>');
  const dist = path.join(ROOT, 'dist');
  fs.mkdirSync(dist, { recursive: true });
  // The preview has no head of ours, so the theme script goes in just
  // before the header, still ahead of anything painted.
  fs.writeFileSync(path.join(dist, 'artifact.html'), body.replace('<header class="site-header">', () => '<script>' + THEME_SCRIPT + '</script>\n<header class="site-header">'));
  // The full document takes the title and preview meta out of the body
  // and puts a real head in front.
  const inner = body.replace(/^<title>[^<]*<\/title>\n/, '').replace(/^<meta name="claude:[^>]*>\n/m, '');
  const full = '<!doctype html>\n<html lang="en">\n<head>\n' + head(page, csp) + '\n</head>\n<body>\n' + inner + '\n</body>\n</html>\n';
  // The check runs again over the head, with the JSON-LD, and the page body.
  // The script text is ours and was checked above, so it is left out by
  // building the text to scan without it, not by filtering the HTML.
  const bad = badLinks(head(page, '') + '\n' + page.replace('<!-- SCRIPTS -->', ''));
  if (bad.length) throw new Error('the assembled page references a URL outside the allowed links: ' + bad.join(', '));
  fs.writeFileSync(path.join(dist, 'index.html'), full);
  fs.writeFileSync(path.join(dist, '_headers'), headers(csp));
  fs.writeFileSync(path.join(dist, 'robots.txt'), ROBOTS);
  // artifact.html is for the claude.ai preview, not the public site.
  fs.writeFileSync(path.join(dist, '.assetsignore'), 'artifact.html\n');
  fs.writeFileSync(path.join(dist, 'sitemap.xml'), sitemap(new Date().toISOString().slice(0, 10)));
  const card = path.join(ROOT, 'ui/og-card.png');
  if (fs.existsSync(card)) fs.copyFileSync(card, path.join(dist, 'og-card.png'));
  const old = path.join(dist, 'standalone.html');
  if (fs.existsSync(old)) fs.unlinkSync(old);
  return { bytes: Buffer.byteLength(full), csp };
}

if (require.main === module) {
  const r = build();
  console.log('dist/index.html (' + r.bytes + ' bytes, CSP, opens from disk), dist/artifact.html, and the host files written');
}
module.exports = { build, SRC, cspFor, faqFrom, THEME_SCRIPT, linkAllowed, badLinks };
