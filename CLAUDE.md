# Email Header Decoder

A single page email header analyzer. Paste raw headers, a full
.eml, or a copy of a Show original page, and the first thing you
read is the finding: one sentence naming what failed and why, then
the fix in plain words. Built first for Neil's own tickets, then
for clients and visitors.

The repo and directory are email-header-decoder. The display name
is Email Header Decoder. The one sentence result is the finding.
The word verdict is not used in the code, the page, or the docs;
two tests check for it on purpose.

## Hard rules

Everything runs in the visitor's browser, with no analytics
scripts. The page makes two kinds of network call, and the CSP's
connect-src names both hosts and no other.

The first is the usage note to dns-audit.com (Neil, 2026-10-28: he
wants to see the tool is used), posted by ui/app.js to
https://dns-audit.com/api/usage. A visit
note goes once per page load and holds two fields: tool and ref
(2026-11-09, so a visitor who reads nothing still shows). After each
new read a use note holds exactly four fields: tool ("header-decoder"), the finding
status, whether a built-in sample was read, and ref, the host name of
the site that linked to the page (never its path or query; absent for
a direct visit or a link from this site). Neil kept ref on 2026-11-02.
Never add header text, addresses, or domains to it. The signature
check and the record check add nothing to it.

The second is the DKIM key lookup (Neil, 2026-11-13). It runs only
when the reader presses the signature check button: never on paste,
on page load, or for a built-in sample. src/dkimkey.js sends a GET
from the browser to https://cloudflare-dns.com/dns-query with name
and type=TXT in the query and accept: application/dns-json. The only
thing sent is the name selector._domainkey.domain, read from a
DKIM-Signature field in the pasted text. No other header text,
address, or domain goes anywhere. A name that is not made of DNS
labels is not sent.

The same host answers the record check (Neil, 2026-12-14). It runs
only when the reader presses its own button, Look up the DNS
settings: never on paste, on page load, or for a built-in sample.
src/dnsrecords.js asks for the DMARC records of the tree walk from
the From domain (RFC 9989 4.10, at most eight names), the same walk
for the SPF domain and up to six DKIM d= domains, and the SPF record
of the domain SPF checked, with the TXT, A, AAAA and MX records its
terms name (RFC 7208). A query holds a DNS name and a record type.
The names come from domains in the headers and from the SPF records
themselves. An SPF term with a macro is never turned into a name, so
no address, local part, or client IP goes into a query that way.
Since 2026-12-16 the same button also asks for the BIMI record at
selector._bimi.<From domain>, then at its organizational domain
(the selector from BIMI-Selector, else default; the logo and the
certificate are never fetched), and for reverse DNS of the address
the receiver saw: one PTR query for its in-addr.arpa or ip6.arpa
name, then A or AAAA for at most three of the names it returns.
That PTR name is the one query that carries an IP address, the
sending server's, never the reader's or a private one. dns-audit's
privacy page says so.

Since 2026-12-20 the same button also asks dns-audit.com when the
From domain was registered (Neil: yes to the domain age warning, by
way of dns-audit.com so connect-src keeps its two hosts). One GET to
https://dns-audit.com/api/domain-age?domain=<From domain>, with no
custom headers so no preflight. The From domain is the only thing
sent, and only the page sends it: the terminal tool and the MCP
server do not ask (checkAll opts.age). dns-audit reads the date from the registry by RDAP and logs
nothing. Under 90 days before the message arrived is a caveat under
the sender question with the age in its words; older, unavailable,
or a date after arrival says nothing.

The page does not advertise any of this as a
privacy feature (Neil, 2026-10-28: not a selling point).

The header and footer are the canonical copy from dns-audit's
docs/site-chrome.html. Change them there first, then copy them here;
test/chrome.test.js holds the lists.

Standalone repo, not a dns-audit.com feature. Hosting comes in
step 4 as a static site; the droplet never serves it.

No guessing. Every sentence in the finding is built from
identifiers in the headers, until the reader runs the signature
check. That check looks up each DKIM key and verifies each
signature again in the browser (src/dkimverify.js: rsa-sha256 on
BigInt, ed25519-sha256 through WebCrypto, never rsa-sha1). Since
2026-12-14 it also verifies the ARC chain the way RFC 8617 5.2 has a
validator do it: every ARC-Seal, and the ARC-Message-Signature of
the newest set, with the same keys lookup at selector._domainkey.d.
Its result is marked as checked today and stands beside
what the receiver recorded at delivery, as two facts. Where they
disagree the page gives no reason. A verification failure on pasted
text reads as could not confirm, because copying can change
whitespace; only a message file supports a failure. A recorded pass
that fails today is unknown. The record check (2026-12-14) is the
other lookup: the DMARC record, adkim and aspf, the organizational
domain by the tree walk, and SPF evaluated for the address the
receiver saw, all as of today and beside what the receiver recorded.
Where the two differ the page says so and gives no reason. Without
it those are read from the headers alone.
Where the page cannot know something (adkim and aspf and the
organizational domain until the record check answers, Gmail's spam
decision, ARC seals until the signature check verifies them) it says so in the limits list under
the finding rather than defaulting silently. Unknown filter codes show raw, with no
meaning attached. Unnamed beats guessed, for platforms and for
codes alike.

Every sentence is `{ state, technical, plain, src }`: state is
pass, caveat, fail or unknown, and src lists the field indexes it
came from.

No CDN and no external images. Inline SVG for icons. The only
fonts are dns-audit.com's DM Sans and JetBrains Mono (latin,
ui/fonts, SIL OFL), which build.js embeds as data: URIs, so no
font is fetched (Neil, 2026-10-28: match the main site's font).
No color carries meaning alone. Touch targets are 44px; inline
source line chips are 24px, the WCAG 2.2 AA minimum. Works at
375px with no horizontal scroll.

Zero dependencies, Node 18 or later, plain JavaScript.

Samples and fixtures are synthetic. Never commit real mail.

No model name, plan, tier, or model version appears in any file
in the repo: not in docs, comments, commit messages, or the page.
Claude Code as the name of the tool is fine.

Links may point only at dns-audit.com (with headers., aprf. and
sendermap.),
Neil's LinkedIn, and his GitHub; build.js refuses any other host. The page loads
nothing from anywhere.

Commit each step locally. Publishing was approved on 2026-10-25:
the public GitHub repo, hosting at headers.dns-audit.com on
Cloudflare, and the nav link on dns-audit.com. Push and deploy only
work that passed tests, the build, and the browser check. The
droplet never serves this page.

## Layout

src/parse.js      Text in, field list out. Finds the header block
                  in a bare paste, an .eml, or a Show original
                  copy. Unfolds, repairs lost indentation, decodes
                  RFC 2047, parses addresses, dates, comments, and
                  tag=value lists. Nothing downstream re-reads raw
                  text.
src/msg.js        The internet headers out of an Outlook .msg file:
                  a Compound File Binary reader that takes the one
                  stream holding PR_TRANSPORT_MESSAGE_HEADERS from the
                  top of the file. No body, no attachment.
src/psl.js        Organizational domain from an abbreviated public
                  suffix list, RFC 7489 style.
src/received.js   Received fields into a chronological hop chain
                  with per hop delay, slowest hop, clock skew, TLS
                  evidence, internal relay detection, and the
                  trust line.
src/auth.js       Authentication-Results per RFC 8601 (Google form
                  with authserv-id, Exchange Online form without),
                  Received-SPF, DKIM-Signature, the ARC set per RFC
                  8617 with chain checks, identifier alignment, and
                  a computed DMARC result beside the reported one.
src/platform-catalog.js  Generated. Sending services and the domains
                  they send from, taken from Sendermap's vendor
                  catalog by scripts/platforms-import.js. Never edit
                  by hand.
src/providers.js  Filter header decode (Microsoft SCL, BCL, CAT,
                  SFV, IPV, compauth; Proofpoint; Mimecast; Cisco;
                  Barracuda; SpamAssassin; Rspamd), platform
                  fingerprint with a confidence, list and sending
                  headers including RFC 8058 one-click.
src/platform-setup.js  What each sending service calls its domain
                  setup and where it lives, with how its return path is
                  set, read from the vendor's own documentation.
                  finding.js adds it to a fix. The sources are
                  SETUP_SOURCES in scripts/sentences.js.
src/dkimverify.js Verifies a DKIM signature given the key. Pure,
                  no network: SHA-256, both canonicalizations, l=,
                  the RSA public key operation on BigInt with a look
                  inside the PKCS #1 v1.5 padding, Ed25519 through
                  a WebCrypto object passed in.
src/dkimkey.js    The signature check: the DKIM key lookup over DNS
                  over HTTPS, with fetch passed in, the key record
                  per RFC 6376 3.6.1, and checkAll(), which the page
                  calls only from the button.
src/dnsrecords.js The record check: the DMARC tree walk and policy
                  (RFC 9989 4.10), the organizational domain of each
                  identifier, an SPF evaluator (RFC 7208) for one
                  address, BIMI, and reverse DNS with forward
                  confirmation, with fetch passed in. checkAll(R, fetch)
                  is called only from the button.
src/finding.js    The sentence. Status, headline, cause, policy
                  consequence, details, fixes, flags, and limits.
                  Also every word of the signature check result
                  (keyCheckOf) and its button (KEY_UI), of the record
                  check (recordCheckOf, REC_UI), the two
                  questions under the headline (signalsOf), the
                  delivery sentence (deliveryOf), and the bulk sender
                  rules card (rulesOf, RULES_UI).
src/bounce.js     Returned messages: the refusals in a delivery
                  status notification (RFC 3464) or in pasted
                  notice text, each with what it means, who fixes
                  it, and what to do. Reads only the text parse.js
                  found outside the header block. No network.
src/analyze.js    analyze(text, opts) returns one plain result
                  object. The page renders it; the tests assert on
                  it. opts.keyCheck carries a signature check and
                  opts.recordCheck a record check.
ui/page.html      Markup and tokens. Site header, paste box, then
                  finding with the check tiles, message, alignment,
                  authentication, path, filter headers, raw headers
                  collapsed. Static guide and FAQ below the tool.
ui/app.js         Rendering only. No parsing logic lives here.
build.js          Builds dist/index.html (full document with a
                  CSP, title, description, canonical, share tags,
                  and JSON-LD; opens from disk) and
                  dist/artifact.html (body only, for the claude.ai
                  preview), plus _headers, robots.txt, sitemap.xml,
                  and the share card for the static host. dist is
                  gitignored.
ui/og-card.png    The share card, 1200 by 630.
ui/fonts/         DM Sans and JetBrains Mono, latin woff2 copied
                  from dns-audit.com, with their OFL licenses.
                  build.js embeds them; nothing fetches them.
test/             node:test suite over analyze() with synthetic
                  fixtures and hostile input. Fixtures are under
                  test/fixtures.
scripts/corpus-count.js  Counts unread field names and hops over an
                  mbox or a folder of .eml files. Prints counts
                  only; real mail is never committed.
bin/header-decoder.js  The same analysis from a terminal: files or
                  standard input in, the finding out as text, JSON
                  (--json), or one line per message (--table).
                  --lookup runs the page's two lookups. It writes its
                  own short report; the page's report stays in ui/app.js.
bin/header-decoder-mcp.js  A Model Context Protocol server over
                  standard input and output with one tool,
                  decode_headers. Newline delimited JSON-RPC, written
                  by hand to stay at zero dependencies.
src/compare.js    Two analyzed messages, fact by fact: what differs.
src/batch.js      Several messages, one row each: result, From domain,
                  SPF, DKIM, DMARC, the sending service, and the bulk
                  sender rules that fell short. Also the count sentence
                  and the table as tab separated text. The page and
                  the terminal tool's --table both use it.
scripts/platforms-import.js  Writes src/platform-catalog.js from
                  Sendermap's vendors.json.
scripts/sentences.js  Writes docs/sentences.md, every string the
                  finding and the filter decode can show, by case.
                  npm run sentences; commit the file with any
                  wording change.
wrangler.jsonc    Cloudflare static hosting: dist/ on
                  headers.dns-audit.com, workers.dev off.
README.md         The public face of the repo, with the Beta note.
docs/scope.md     What the first release does and what is parked.
docs/architecture.md  The module plan. Keep it true as the code
                  changes; it is the plan, not a snapshot.
docs/plan.md      The build log: decisions with dates, and each
                  step with its status and commit.

Each module is one file and a pure function layer over the one
below it, all under the HA namespace. Each src file attaches to
HA and sets module.exports under Node. build.js SRC lists what
ships; test/load.js loads the same list.

## Commands

Tests: node --test test/
Build: node build.js
Deploy: a merge to main deploys by itself since 2026-12-14. The
deploy job in .github/workflows/test.yml runs after the tests on a
push to main: it builds, runs wrangler deploy, and fails unless
headers.dns-audit.com then serves the page it built. It needs the
repository secret CLOUDFLARE_API_TOKEN and the repository variable
CLOUDFLARE_ACCOUNT_ID. After a merge, watch that run (gh run watch)
before calling the work live. By hand, when the job cannot run:
node build.js, then wrangler deploy (token and account in
~/.config/cloudflare/env; wrangler is in
~/.local/share/wrangler4/node_modules/.bin). Push to GitHub first.

Both must pass before every commit.

Browser check: Playwright from
/home/neil/projects/dns-security-auditor/.venv runs Chromium
headless on this machine; load dist/index.html as file://.

## Settled decisions

Origin IP is the address the receiver saw. X-Originating-IP is
kept separate as the stated origin. A hop via Frontend Transport
is the inbound hop at Exchange Online, not internal.

Statuses are pass, fail, forwarded, none, error, unknown. A
reported pass with nothing aligned is status pass with a caveat,
and the headline says why it passed.

Blame moves to a forward only when the earliest forwarder's
ARC-Authentication-Results show an aligned pass, the chain holds
together, and the receiver reported arc=pass (or Microsoft
compauth reason 130). A sender can write and seal an ARC set of its
own, so without the receiver's word it is not a forward. That holds
after the signature check verifies the seals too: a seal that
verifies shows who wrote a record, not that the record is true, so
it never moves blame, the status, or the headline. It only replaces
the limit that says seals are not verified. An ARC set the final receiver sealed itself is not a
forward. Nor is a set whose record holds no SPF, DKIM or DMARC
result (Gmail seals sent mail with arc=none alone), or an i=1 set
from the operator the message started at, where the first hop was
a login or stayed inside that operator (Microsoft 365 sealing a
tenant's outgoing mail).

A mailing list that ARC-seals what it forwards is still a list.
Unless the receiver vouched for the forward, the list explanation
wins, quoting the seal's record as unverified. A subject tag counts
as the list's only when it names the list; an author's [PATCH v2]
is not one.

A From domain in look-alike letters that NFKC folds to ASCII
(mathematical bold, fullwidth) is flagged as forged: IDNA rejects
those characters, so no registered domain is spelled that way. A
quoted display name split off by a stray comma is not an address.

A From domain in other alphabets that imitates a Latin one (an IDN
homograph, 2026-12-14) is flagged too, from psl.homograph(): Latin
mixed with Cyrillic, Greek, or Armenian in one label (UTS 39 Highly
Restrictive), or a whole label of Latin twins under a Latin top level
label. Such a domain can be registered, so it is called a different
domain, not forged, and DMARC can pass for it. When it reads as a
Latin name the flag is a fail, the fix is treat it as phishing, and
there is no delivery line or audit link. With no Latin reading it is
a caveat. The status and headline do not change.

A filter header below the receiver's first Received stamp is
marked before custody. Microsoft's own fields count as the
receiver's when Microsoft received.

Platform confidence: high for a platform header or two kinds of
evidence, medium for Return-Path or DKIM d= alone, low for the
relay name alone. A fix names the platform only at high
confidence. Platform matches are on label boundaries, not
substrings. Since 2026-12-14 the names this page did not have come
from Sendermap's catalog (src/platform-catalog.js), so the two tools
name a service the same way. Only vendors in its Marketing,
Transactional, Support and CRM, and Commerce and apps categories are
taken, by the registrable domain of their SPF includes and return
path hosts. Mailbox providers, security gateways, and DMARC
reporting or SPF hosting services are left out, and so is a domain
two vendors share. A name and a domain this page already had keep
their place, and catalog entries carry no header evidence, so one
alone is never above medium. To refresh: node
scripts/platforms-import.js path/to/sendermap/data/vendors.json
"sendermap <version>", then run the tests.

X-Microsoft-Antispam-Mailbox-Delivery is shown as written. Its
dest field alone gets a reading, I as the Inbox and J as the Junk
Email folder, and both voices say Microsoft does not document it
(Neil, 2026-10-29). Other values and fields get none.

The header and footer are the shared site chrome, copied verbatim
from docs/site-chrome.html in the dns-audit repo, with their CSS
from its static/style.css (Doc 106, 2026-11-01). Only three things
differ: Header Decoder carries nav-link-active and
aria-current="page", and the footer's GitHub, Security policy, and
MIT License links point at this repo. The footer brand and version
are dns-audit.com's. Change the chrome in dns-audit first, then copy
it here. The theme switch works as dns-audit.com's static/theme.js:
the choice is saved under the localStorage key theme, and a small
head script applies it before first paint (Doc 106b, 2026-11-01).
The CSP carries two sha256 sources, one per inline script.

SCL: Microsoft documents -1, 0, 1, 5, 6, and 9. Show 2 to 4 raw;
7 and 8 are a warning. BCL comes from X-Forefront-Antispam-Report
when present, else X-Microsoft-Antispam.

No move to p=quarantine fix when the From domain belongs to a
mailbox provider.

RFC 8058 one-click passes only when a passing DKIM signature
lists both List-Unsubscribe fields in h=.

The signals block (2026-11-13) sits under the headline and answers
two questions from results the page already has: is the sender who
it appears to be (the DMARC status and the flags), and did the
receiving system treat it as spam (warn and fail items from the
receiver's own filter). Each signal is named with its reason, and
there is no score. Filter fields written before custody and
Microsoft compauth are left out of the spam question. Gmail, or a
filter that left nothing this page rates, is cannot say, not a
clean result. When nothing fires the block says nothing in the
headers points to forgery or spam, and that it covers the headers
only. The flags show there and no longer under Also worth knowing.

The signature check (2026-11-13). The button reads Find out why the
signature failed when the receiver recorded a DKIM result that is
not a pass, and Check the signature otherwise. A dropped or chosen
file is verified from its own bytes, kept beside the text in the
box, for as long as the box holds what the file put there; anything
else is pasted text. A missing, revoked, malformed, or too short
key is a fact about DNS, so it is stated from pasted text too. A
cause replaces the finding's line that the headers cannot show
which only when the receiver recorded dkim=fail for that signature.
RSA keys under 1024 bits are not valid (RFC 8301 3.2), and 1024 to
2047 bits is a caveat on a result that otherwise checks out.

Comparing two messages (2026-12-14). A second paste box under the
finding compares the message on screen with another, row by row:
DMARC result, From domain, SPF, DKIM signatures, Return-Path domain,
sending platform, first relay, receiver, forwarding. A host or
address under the same registrable domain is not a difference. The
page lists what differs and never says which difference caused a
different result. Nothing is looked up for the second message; it
sends one usage note with the same four facts as any read.

The whole domain links (2026-12-14). Under the finding, two links
open the From domain's audit at dns-audit.com/?d= and its sender map
at sendermap.dns-audit.com/?d=. The ASCII form of the From domain is
the only thing in the link. None for a built-in sample, a mailbox
provider's own domain, a From domain that cannot exist, or no single
From domain.

The ARC part of the signature check (2026-12-14). One result for the
chain, The forwarding record in Simple. It rests on every ARC-Seal
and the newest ARC-Message-Signature. An older ARC-Message-Signature
that no longer verifies is a note, since a later hop may change the
message. A missing sealer key is a caveat, cannot be confirmed
today, because keys are rotated and old mail outlives them. The
button shows on a message with ARC sets and no DKIM-Signature. A
chain with a part missing, repeated, or out of order is not verified
and auth.js keeps naming the structural fault.

The record check (2026-12-14). Its own button, under the signature
check, on any message with a From domain or an SPF domain. The policy
comes from the From domain's record, else its organizational domain's
(sp= when present, np= when the From domain does not exist), else a
psd=y record. Alignment today uses the record's adkim and aspf and
each identifier's organizational domain from its own tree walk, over
the results the receiver recorded: the page does not re-run DKIM
here. A walk that got no answer leaves the suffix list's reading in
place and says so. SPF stops as not evaluated at a macro or a ptr
term unless an earlier term matched. A recorded SPF pass that is not
listed today, or the reverse, is a caveat with no reason given. Who
fixes it is written only for mail that was not forwarded or sent
through a list. t=y is described only as the test mode of RFC 9989
4.7, without saying what a receiver does with it. When the DMARC part
answers, the adkim and aspf limit and the suffix list limit leave the
limits list.

The delivery sentence (2026-11-13) says what the result means for
mail from here on, under What the DMARC setting did. It is written
only where a source covers it: RFC 9989 4.7 for what p=quarantine
and p=reject ask, RFC 7960 for forwards and lists, RFC 8301 for
rsa-sha1, and the published sender rules of Google, Yahoo, and
Microsoft's Outlook.com for SPF, DKIM, DMARC, and alignment.
docs/sentences.md lists the sources with their addresses and the
date they were read. Nothing is written for a temporary error, a
result the headers do not explain, a message with a forgery flag, a
list or forward claim nothing confirms, results the sender could
have written, or a status of unknown. Yahoo gives no number for
bulk, so the 5,000 a day line is credited to Google and Microsoft
only. Read the three provider pages again before changing a line
that rests on them.

The bulk sender rules card (2026-12-20) sets one message beside the
sender rules Google, Yahoo, and Microsoft's Outlook.com publish, in
eight rows: SPF, DKIM, a DMARC record, the From domain aligned,
one-click unsubscribe, TLS on the handoff to the receiver, reverse
DNS, and a valid Message-ID. A rule is credited only to a provider
whose page states it. The card is written for direct mail from a
domain the reader could own: never for a forward, a message through a
list, a mailbox provider's own domain, a message with a forgery flag,
or a status of unknown. No List-Unsubscribe field is unknown, not a
failure. There is no score, and the card never says the sender is a
bulk sender, since one message cannot show volume. Where the card
shows, the delivery sentence that only restates those rules is not
written. Read the three provider pages again before changing a row.

Outlook .msg files (2026-12-20). A dropped or chosen .msg is read by
src/msg.js, which puts its headers in the box as pasted text. A .msg
is not the message as sent, so no bytes are kept for the signature
check and a failure there reads as could not confirm. Headers of a
message attached inside the file are never read. A file with no
headers stream (a sent copy, a draft, internal Exchange mail) gets a
sentence saying so, not a finding. test/msg-build.js writes the
synthetic files; a real .msg is never committed.

Several files (2026-12-20). Choosing or dropping more than one file
gives a table above the results, one row per message, from
src/batch.js, and opens the first. At most 50 files are read. A row
holds no address. Only the rows are kept: a row's file is read again
when its name is selected, through the same reader as a single file,
and that is a read like any other with the same usage note. Building
the table sends none. Nothing is looked up for the table. Clear
removes it.

Setup names (2026-12-20). A fix names the service's own setting and
where it lives only when the platform is named with high confidence
and src/platform-setup.js has an entry read from the vendor's own
documentation. A service whose docs offer no custom return path is
never told to set one, and where one setup covers both the signature
and the return path no second step is asked. Mailgun, Brevo,
SparkPost, Salesforce Marketing Cloud, and Shopify have no entry: their
docs were unclear, split across two products, or account dependent.
No link to a vendor's page, since links leave only for dns-audit.com.
Read the vendor's page again before changing an entry.

The terminal tool and the MCP server (2026-12-20) load the same src
files as the page and add no reading of their own. Neither sends a
usage note, and neither looks anything up unless asked: --lookup on
the command line, lookup true in a tool call. Text that reaches the
MCP tool is pasted text, so a signature that does not verify there is
could not confirm, the same as on the page. The package stays
private and is not on npm; both run from a clone.

DKIM replay signs (2026-12-16) are sender flags, never a status:
a passing, aligned signature more than a day old at arrival, To or
Cc missing from h=, or a signed field present more often than h=
lists it. A From that is not oversigned joins only a sign that
counted. An SRS Return-Path is decoded and explains why SPF named
the forwarder; it never makes a message a forward on its own.

The receiver's iprev result (2026-12-18) is read from its own
Authentication-Results only. It shows as a detail, and on the record
check as what the receiver recorded for reverse DNS. A fail is a
caveat and never moves the status or the headline.

Palette and type use dns-audit.com's tokens and fonts. Dark and
light both work. No horizontal scroll at 375px.

### Settled by the step 2 check

- Primary Authentication-Results: the topmost field whose
  authserv-id shares an operator with the by host of the last
  Received hop, or, when X-MS-Exchange-Organization-* fields are
  present, the topmost one with no authserv-id. Never one a
  sender could have written.
- Untrusted: every other Authentication-Results field, whether its
  host is missing from the chain or sits on the sender's side. It
  is kept and shown, never used for reported results. RFC 8601
  section 5 only has a receiver strip fields that carry its own
  authserv-id. No trusted field means no primary and computed
  DMARC is none.
- An id-less field without Exchange Online headers is untrusted.
- The receiver's other Authentication-Results fields (same
  operator as the primary) count down to the Received field of the
  last hop before custody, the Received-SPF rule: Postfix filters
  write theirs just below Postfix's own stamp. With no hop before
  the receiver, only fields above its own stamp count, and a
  missing method is read from the ARC-Authentication-Results the
  receiver wrote above its stamp when it sealed the message, with
  a note saying so (2026-10-29, from kernel.org and sourceware.org
  list mail).
- The primary keeps its place below the receiver's only stamp. When
  it is the only trusted field, no hop came before the receiver, and
  it reports dkim=pass with no DKIM-Signature in the paste, a caveat
  limit says the sender could have written it (issue 14, 2026-11-02).
- Proton is the one named exception: its exported messages carry its
  Authentication-Results fields under the whole Received block, so
  fields with its authserv-id count wherever they sit, with a note
  saying a sender could write fields there too (2026-10-29).
- Exchange Online writes Authentication-Results as RFC 2047 encoded
  words when header.from holds non-ASCII text; it is decoded first.
- A line of spaces between two fields does not end the header block
  (Exchange keeps the fields after it); an empty line does.
- Received-SPF counts only when it sits above the last sender-side
  Received field, and is the SPF source only when the primary set
  has no spf= result.
- Alignment defaults to relaxed, with strict computed beside it.
  computed.result is pass, fail or none and follows relaxed; adkim
  and aspf are not in the headers, and alignment.modeNote says so.
- One From domain or none: two From fields, or one From field
  naming two domains, leave alignment undefined and nothing is
  computed.
- A DKIM result naming neither s= nor b= when two signatures share
  d= is marked ambiguous, not matched by order.
- Microsoft action=oreject and pct.* keep value empty in
  dmarc.disposition: Microsoft Learn pages contradict each other
  on what those did to the message. raw, policy and sampled are
  kept.

## Copy

Every sentence has two voices, `plain` and `technical` in code, and
the page shows both in one output with no switch (since
2026-10-28). The finding speaks plainly; Technical details under it
and the Full analysis carry the technical wording. These notes call
the plain voice Simple. Simple must never talk down: it names real
terms in brackets and keeps sentences short, not childish.

Simple is for the owner of a small business: someone who sells
coffee, knows what their website address is, and may have heard
the word DMARC from their email service. Each Simple sentence says
what happened, whether it matters, and what to do or whom to ask.
Short sentences, no semicolons, nothing they would have to look
up. Name the receiver (Gmail, Microsoft) and the sending service
when known. Fixed words, used the same way everywhere:

- DMARC: the sender check (DMARC), then DMARC.
- DKIM: the digital signature, signed by.
- SPF: the list of servers allowed to send for a domain.
- Return-Path, MAIL FROM: the hidden return address.
- p=: the domain's DMARC setting; none is watch only,
  quarantine is send failures to spam, reject is refuse failures.
- DNS record: a DNS setting for the domain, at the company that
  hosts its DNS (often where the domain was bought).
- TLS: encrypted. A Received hop: a handoff between servers.
- DKIM key: the published key (DKIM key), a DNS setting that lets
  anyone check the signature. After that, the key.
- Revoked key: switched off on purpose (revoked).
- Key size: too short, or shorter than recommended. The bit count
  goes in Technical.

Selector, canonicalization, body hash, and padding stay in
Technical.

Never in Simple: aligned, alignment, bounce, Return-Path,
envelope, HELO, EHLO, selector, d=, s=, header (one named
header; the headers, meaning the pasted text, is fine), field, authserv,
ARC, seal, compauth, SCL, BCL, PCL, organizational domain, relay,
hop, TLS, RFC, policy. A test enforces the list, and no
semicolons, over every fixture and every case in
docs/sentences.md. Contractions in Simple are applied in one place,
P.contract in parse.js, so write Simple strings either way.
A listed word may appear in Simple in brackets right after the
plain words that explain it, as in the sender check (DMARC) or the
hidden return address (Return-Path), so a reader learns the term
their email service uses. The test ignores bracketed text.

Technical is for a deliverability practitioner. Lead with the word
practitioners say, then the RFC identifier in brackets: the
Return-Path domain (RFC5321.MailFrom), the From domain
(RFC5322.From). Use the protocol's own terms exactly: RFC5322.From, RFC5321.MailFrom, the HELO
identity, DKIM d=, s= and i=, relaxed and strict alignment (adkim,
aspf), the organizational domain, p=, sp=, pct=, Gmail's dis=,
Microsoft's action= and compauth reason, ARC i= and cv=, the
authserv-id. Quote result tokens verbatim. Cite the RFC section
when it settles a point (RFC 7208, 6376, 8617, 8058; DMARC is RFC
9989 for the protocol, which obsoletes RFC 7489). Say what the
headers cannot show. Technical carries more detail than Simple,
never less.

Both voices follow Neil's house style (the neil-voice skill):
complete sentences under 25 words with varied length, contractions,
the reader addressed as you where the advice is theirs, AP numbers
(one to nine in words), Oxford comma, no dashes or quotation marks
as punctuation, no filler words (very, really, just, quite,
actually, basically), and none of the banned buzzwords. No em dashes anywhere, in code comments and
UI text included, and no hyphens as punctuation. No exclamation
marks, no emoji, no intensifiers. Oxford comma. Identifiers
verbatim in monospace. Say a thing once.

## Process

One build step per prompt. Finish the step, run tests and build,
commit, then report. The report is one fenced block and covers:
files new, changed, and deleted; test count before and after;
anything reused, dropped, or settled without being asked, each
with the reason; what is not done; the commit SHA. The report ends
with the Decisions and Steps sections of docs/plan.md copied in
full, after updating them for the step, so the next prompt can be
written from the report alone.

Update docs/architecture.md and docs/scope.md in the same commit
whenever a step changes what they describe.
