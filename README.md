# Email Header Decoder (beta)

Paste the headers of any email and read, in one sentence, why it
passed or failed SPF, DKIM, and DMARC, and what to fix.

It takes bare headers, a whole .eml (paste it, choose the file, or drop
it on the box), or a copy of Gmail's Show original
page.
Sample messages on the page show it working before you paste your own.

Live at https://headers.dns-audit.com, part of
[dns-audit.com](https://dns-audit.com).

![Email Header Decoder](ui/og-card.png)

## What it does that a header table doesn't

- **The finding comes first.** One sentence names the cause, then
  the fix follows as steps. A pass says there's nothing to fix.
- **Warnings sit under the headline.** Two questions are answered
  there from the headers: is the sender who it appears to be, and
  did the receiving system treat it as spam. A forged display name
  or a spam rating shows even when DMARC passed. There's no score,
  and each signal comes with its reason.
- **One output, two depths.** The finding is in everyday words and
  names each term it uses. Technical details under it give the same
  finding in the protocol's own terms, with the raw lines it came
  from. Nobody has to pick a mode.
- **Two DMARC results.** The page shows the receiver's result and
  one it works out from the identifiers, with the reason when they
  disagree.
- **Forwards and mailing lists read correctly.** The ARC chain shows
  what passed before a forward, so a message the sender set up
  correctly isn't blamed on the sender.
- **Trust comes before parsing.** Authentication-Results fields a
  sender could have written are shown but never used. The hop
  timeline marks where the receiver took custody.
- **Filter headers are decoded** for Microsoft 365, Google,
  Proofpoint, Mimecast, Cisco, Barracuda, SpamAssassin, and Rspamd,
  with the raw value beside each one. Codes a vendor doesn't
  document are shown raw, with no meaning attached.
- **Look-alike From domains are flagged.** A From domain written in
  look-alike letters, such as mathematical bold or fullwidth
  characters, is called forged, since no registered domain can be
  spelled that way. A From domain that mixes Latin with Cyrillic or
  Greek letters, such as paypal.com with a Cyrillic a, is shown as
  the letters it reads as and flagged even when DMARC passed, since
  whoever registered it set up the checks.
- **It can say why DKIM failed.** Select the signature check and
  the page looks up the sender's DKIM key, verifies the signature
  again in your browser, and names the cause: no key, a revoked or
  malformed key, a key that isn't the one that signed, a changed
  body, or a changed signed header. What the receiver recorded at
  delivery stays beside it as a separate fact.
- **It can look up the DNS records as they stand today.** Select
  the lookup and the page finds the DMARC record by the RFC 9989
  tree walk, reads the policy and the alignment modes, and says
  whether the message aligns under them. It evaluates the SPF record
  for the address the receiver saw and names the term that matched,
  or the error: two records, more than 10 lookups, a dead include.
- **It says when the sender's domain is new.** The same lookup asks
  when the From domain was registered. Under 90 days before the
  message arrived, the sender question says how many days, since new
  domains are common in scams as well as in new businesses. An older
  domain gets no line, because age alone proves nothing.
- **It names the sending service** from 93 it knows, most of them
  from Sendermap's catalog, and says how strong the evidence is. A
  service it can't place is left unnamed.
- **It compares two messages.** Paste one that passed beside one
  that failed and it lists what differs between them, row by row.
  Copy report carries the comparison too.
- **It hands the domain on.** Two links under the finding open the
  From domain's full audit at dns-audit.com and its sender map at
  Sendermap.
- **It says what the result means from here on.** Where an RFC or
  the published sender rules of Google, Yahoo, or Microsoft's
  Outlook.com cover the result, one sentence says what to expect
  for mail sent the same way. Where none does, the page says
  nothing.
- **It reads a folder of samples.** Choose or drop several files and
  a table gives one row for each: result, From domain, SPF, DKIM,
  DMARC, sending service, and the bulk sender rules that fell short.
- **It reads Outlook .msg files.** Drag a message out of Outlook and
  drop it on the page. No copying of headers needed.
- **Fixes use the sending service's own words.** For 17 services
  the fix names the setting and where to find it, as the service's
  documentation does.
- **It checks the bulk sender rules.** One card sets the message
  beside the sender rules Gmail, Yahoo, and Outlook.com publish, rule
  by rule, and names each one that falls short.
- **It says when a message sat somewhere.** When the longest wait
  on the way in reaches an hour, the finding names the server that
  held the message and the one that took it next. Only stamps the
  receiving system wrote count, and a clock that disagrees means
  nothing is said.
- **Evidence points at its source.** In Technical details, select a
  line reference and the raw header lines it came from light up.
- **It says what headers can't show** instead of guessing.
- **Copy report** gives a plain text summary for a ticket or a
  client email. **Copy without addresses** leaves out the subject
  and hides the part of each address before the @, keeping the
  domains the diagnosis rests on.

## Privacy

After each read the page sends dns-audit.com one usage note so its
maker can see the tool is used. The note holds the overall result
(pass, fail, and so on), whether a built-in sample was read, and the
host name of the site that linked to the page, if any. It holds no
header text, addresses, or domains from the paste. The
[privacy page](https://dns-audit.com/privacy) lists everything
dns-audit.com records with each note.

The light or dark theme you pick is saved in your browser's local
storage under the key `theme`, the same way dns-audit.com saves it.

## Limits

The finding reads the results the receiving server recorded at
delivery. The organizational domain comes from a short built-in
suffix list until you run the record lookup, which finds it by the
tree walk. ARC seals are checked for structure until you run the signature
check, which verifies every seal and the newest ARC message
signature. A seal that verifies shows who wrote a record, not that
the record is true.

Two parts look things up, each from its own button, both at
cloudflare-dns.com. The record lookup reads DMARC and SPF records
(TXT, A, AAAA, MX) and doesn't evaluate SPF macros or ptr. It also
reads the From domain's BIMI record, without fetching the logo or
the certificate, and the reverse DNS of the sending server's IP
address with a check that the name leads back to it. That PTR query
is the one lookup that carries an IP address. The
signature check runs
when you select its button, asks cloudflare-dns.com for the TXT
record at the DKIM key name, and verifies rsa-sha256 and
ed25519-sha256 signatures. It doesn't verify rsa-sha1, which RFC
8301 retired. It tells you what the key and the message look like
today, which can differ from what the receiver saw. From pasted
text a failed verification is reported as could not confirm,
because copying can change spaces; a message file gives a firm
answer. An Ed25519 failure can't be split into a changed message
or a wrong key. No other DNS record is looked up: the DMARC and SPF
records are not read.

Returned messages are read from the text you paste: a bounce
notice, a nondelivery report, or the server's reply on its own. The
reading comes from the IANA registry of status codes and the error
lists Google, Microsoft, and Yahoo publish. A reply none of them
covers is shown as the server wrote it, with no meaning attached.
Shareable result links are left out on purpose, because they would
need a server.

## Beta

It's tested against synthetic headers built from the RFCs and
vendor documentation, and against a growing set of real messages.
It will still get some real mail wrong. If it reads one wrong, open
an issue with what it said and what it should have said. Please
describe the problem rather than attaching someone else's headers.

## Run it

Node 18 or later, no dependencies.

    node --test test/      run the tests
    node build.js          build dist/
    npm run sentences      rewrite docs/sentences.md

`dist/index.html` is the whole tool in one file and opens from
disk. The build also writes the files the static host needs
(`_headers`, `robots.txt`, `sitemap.xml`, and the share card).
[docs/sentences.md](docs/sentences.md) lists every sentence the
finding and the filter decode can show, by case. The header and
footer are the shared dns-audit.com site chrome, and
`test/chrome.test.js` checks them against the canonical lists. The
fixtures in `test/fixtures` are synthetic, and no real mail is
committed.

## From a terminal

The same analysis runs without the page. From a clone of this repo:

    node bin/header-decoder.js message.eml           the finding, in plain words
    node bin/header-decoder.js --technical msg.eml   the protocol's terms, with the evidence
    node bin/header-decoder.js --json msg.eml        the whole analysis as JSON
    node bin/header-decoder.js --table samples/*.eml one line per message
    pbpaste | node bin/header-decoder.js             headers from standard input

Nothing is looked up unless you add `--lookup`, which sends the same
DNS queries as the page's two buttons to cloudflare-dns.com. The
terminal tool sends no usage note.

`bin/header-decoder-mcp.js` serves the same analysis to an AI
assistant over the Model Context Protocol, as one tool named
`decode_headers`. In Claude Code:

    claude mcp add header-decoder -- node /path/to/email-header-decoder/bin/header-decoder-mcp.js

## Author

Built by [Neil Anuskiewicz](https://dns-audit.com/about), email
deliverability and DNS consultant.

## License

MIT
