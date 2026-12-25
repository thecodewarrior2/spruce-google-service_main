# Architecture

```
Gmail (each watched mailbox)
   │  users.watch → "this mailbox changed" (historyId)
   ▼
Pub/Sub topic gmail-spruce ──push (OIDC: spruce-invoker)──▶ spruce-worker (Cloud Run, ROLE=worker)
                                                               │ history.list → new Inbox message ids,
                                                               │   and the Inbox label added back (user rescues)
                                                               │ messages.get (raw)          ┐ as the mailbox's user:
                                                               │ engine: MIME → facts →       │ domain-wide delegation,
                                                               │   extension checks + model  │ token signed by IAM for
                                                               │ policy → move / record      │ spruce-delegate (no key)
                                                               │ messages.modify (Spam)      ┘
                                                               ▼
                                                           Firestore (records, counters, state)
                                                               ▲
Admins and moderators ──Identity-Aware Proxy──▶ spruce-admin (Cloud Run, ROLE=admin): dashboard + /api/*
                                                  move back → messages.modify (Inbox)
                                                  ──▶ cloudflare-dns.com (and Cloudflare Security,
                                                      Safe Browsing, Spamhaus when on), for Health →
                                                      DMARC & reputation: your own domains' names

Cloud Scheduler ──(OIDC)──▶ worker /tasks/renew-watches (daily; a watch lasts 7 days)
                           ──▶ worker /tasks/sync-feeds (hourly: the health check, the phishing lists
                                once a day for everyone, re-checks of delivered mail, the cleanup of what
                                TTL doesn't delete)

worker ──▶ security.cloudflare-dns.com    host names (blocked = 0.0.0.0)
       ··▶ safebrowsing.googleapis.com    OFF by default (Settings → Google Safe Browsing): link addresses, no #part;
                                          its API key in Secret Manager (spruce-safe-browsing-key)
       ──▶ registries (RDAP, via IANA)    domain names, at most once a month each
       ──▶ cloudflare-dns.com             the look-alike watch: look-alike names of ORG_DOMAINS, a pass a day
       ··▶ crt.sh                         OFF by default (Settings → Policy → Certificate logs, 0.6.162): the label of
                                          ORG_DOMAINS (maple-schools), once a day per label, for certificates naming look-alikes
       ──▶ cloudflare-dns.com             the sender's mail records (0.6.162): outside senders' and Reply-To domains (MX, A),
                                          and a confirmed sender's default._bimi. and _dmarc. TXT records, kept a day
       ──▶ cloudflare-dns.com, RDAP       brand ownership (0.5.64): a domain whose sender's name claims a brand,
                                          and the brand's domains (DMARC records, name servers, registration)
       ··▶ *.dq.spamhaus.net (DNS)        OFF by default (Settings → Threat feeds → Spamhaus): domain and host names, with the DQS key
       ··▶ urlhaus-api / threatfox-api    OFF by default (Settings → Threat feeds → abuse.ch): the lists' downloads, with the key
       ··▶ defender.lumu.io               OFF by default (Settings → Threat feeds → Lumu): the district's open incidents, with the key
       ──▶ opendata.fcc.gov               Once a day, no key: the numbers in the last 30 days' unwanted-call complaints, counted
       ··▶ api.ftc.gov                    Only with a key (Settings → Reported numbers): past days' Do Not Call complaints
                                          (keys in Secret Manager: spruce-spamhaus-key, spruce-abusech-key, spruce-lumu-key,
                                          spruce-ftc-key)
       ◀── Firestore blobs/feed_*         the phishing lists, gzipped, shared by every instance
```

## An email, step by step

1. **Gmail says a mailbox changed.** Each watched mailbox has a Gmail watch (`users.watch`, renewed daily by the
   `spruce-renew-watches` job; a watch lasts 7 days). Gmail publishes `{ emailAddress, historyId }` to the
   Pub/Sub topic `gmail-spruce`, which pushes it to the worker's `/pubsub` with an OIDC token the worker
   verifies (`src/auth/verify.js`).
2. **What is new in that mailbox.** `handleNotification` reads the mailbox's history since its last position
   (`history.list`, `src/gmail/client.js`): messages added to the Inbox, and messages that got the Inbox label
   back (a user taking one out of Spam). The position only moves forward, once every message is done.
   (0.6.281) A watched mailbox without a notification for 3 days has its position read forward by the hourly job
   (`refreshQuietMailboxes`; `historyRefreshedAt`, state `quietRefresh`), before Gmail's week of history runs out.
3. **One instance claims each message** (`seen/{user|id}` in Firestore, `store.claim`), reads it raw
   (`messages.get`, format raw) and skips what isn't new Inbox mail: sent mail, drafts, what Gmail already put
   in Spam, the service's own weekly summary. A mailbox owner's own sent copy (Gmail's SENT label, or from the
   owner's own address with nothing showing it was ever delivered) is never judged, on arrival, on the
   re-checks or on Re-scan (`ownSentCopy` in `src/pipeline.js`, 0.6.3).
4. **The message is read** (`src/engine/mime.js`): the headers and Gmail's own DMARC, SPF and DKIM results,
   the sender and the other address lines, the links (with their text), the text a person sees and how the
   email is laid out (hidden filler, image-only bodies), the attachments (kept in memory only). When Gmail
   wrote no DMARC result for one of the organization's own domains, it is worked out from the SPF and DKIM
   results Gmail verified, as DMARC defines it (`deriveDmarc`, 0.6.3); other senders keep what Gmail wrote.
   (0.6.200) `arcForwarded`: when Gmail's result on this copy is `dmarc` not pass with `arc=pass`, the topmost
   `X-Forwarded-Encrypted` names one of the organization's domains (the last forwarding was its own), and the first ARC set
   below this delivery's is sealed by `d=google.com` with results by `mx.google.com` (one seal and one result for it) saying
   `dmarc=pass` for the same From domain, the earlier results are used (dmarc, spf, dkim, their domains) and `auth.arcForward`
   `{ i, by, gmail }` keeps what Gmail wrote on the copy (kept on the record; the email's page shows it).
   Gmail's results are read by the line's structure (`authResultsParts` in `vendor/spruce/shared.js`, 0.6.101): each
   result is the `method=result` that starts a `;` part, with comments and quoted strings taken out, so an address
   the sender chose and Gmail echoes in the line is never read as a result.
   (0.6.103) The HTML (`src/engine/html.js`) is read to 2 MB, nesting past 400 levels flattened (links and pictures
   kept); font-size and visibility are inherited and can be set back by a child (only display:none, the hidden
   attribute, opacity and a zero height hide a whole subtree; since 0.6.279 a tiny font-size hides text, never a
   picture: a picture, and a link made of one, in a font-size:0 cell is seen); quote markup counts only in a reply (In-Reply-To or
   References); hidden and quoted links are looked up like the others but count only for what the lookups find. The
   sender's name and the subject are read to 300 and 1,000 characters.
   (0.6.104) A link whose host a decoder read another destination out of is also judged by its own host (look-alike,
   IP address, a name before "@", punycode) and its domain's age; web links not written "https://" are read as a
   browser reads them; a phishing-training match needs every link (quoted ones, attachments' and QR codes' too) on the
   training domains, and a rule's sending address is the connecting address Gmail wrote, never the sender's HELO;
   name servers prove a domain is a brand's only when every one of them is the brand's.
   (0.6.105) Name servers are never proof of whose a domain is, only a hint (the registry, a corporate registrar and the
   brand's DMARC authorization prove it).
   (0.6.106) Quote markup sets a link apart as an earlier message's only when Gmail's thread really holds an earlier
   message (In-Reply-To and References are the sender's to write); (0.6.176) and the reader wrote in it (Gmail's SENT
   label): otherwise quoted text is read by the text checks and the AI like the rest of the email; the HTML limit counts tags the parser closes without
   a closing tag (`<p>`, `<td>`, `<li>`) as it does, and keeps hiding and skipped tags (`<style>`, `display:none`) past
   400 levels, to 800; a font size it doesn't understand keeps the parent's; Greek letters are folded to Latin ones
   only inside a word with a Latin letter; links found in attachments are judged apart from the email's own 300; a
   campaign dismissal keeps every link's domain of its copies (each record's `linkDomains`); the ownership answers are
   kept under a new name (`own2`), and company domains learned from name servers alone are dropped.
   (0.6.108) Links are read as a browser reads them (tabs and line breaks in them dropped, a host's trailing dot too) and
   to 8,192 characters from plain text as from HTML; the HTML reader keeps 500 links a reader sees, 300 hidden or quoted
   ones and 50 that go nowhere on the web (`#`, `mailto:`), each kind apart, and says when it left one out
   (`linksTruncated`); the visible ones are judged first. Cloudflare is asked about the sender's domain first. One email
   asks at most 8 ownership lookups, within 12 seconds. Gmail's verification line gives no result when it doesn't read
   cleanly (a comment or quoted string left open, a method twice). A campaign dismissal covers no platform notification,
   a personal mail provider's sender only by the dismissed copies' own addresses, and no copy whose link list isn't
   whole; Safe (false alarm) answers only waiting copies whose sender Gmail confirmed, with no strong evidence.
5. **A phishing-training email** matching Settings → Human Risk Management (`src/simulations.js`, 0.5.44) is let
   through here: counted, nothing else. (0.6.219) A match by the vendor's link domains alone is refused when the email
   gives another way to reach the sender (`otherContact`: a Reply-To, a phone number or an address in the text at a
   domain that is none of the sender's, the training domains or the recipients'); a header rule still matches.
6. **The checks** (`src/engine/analyze.js`, with the engine in `vendor/spruce/`) add up signs, each with a
   weight (below). The sum is the rules' score: 3 is amber (suspicious), 5 is flagged.
7. **The AI model** (phish-tiny, `src/engine/model.js`) scores the email from 0 to 100%, unless the sender is
   inside the organization (and "AI reads staff email" is off) or the email is clearly not in English.
   It is given the email's facts (`aiFacts` in `src/engine/analyze.js`): subject, sender, DMARC, links and what
   the link checks found, layout, header findings, the text; and, for the model's input format 2 (since
   phish-tiny 0.16.0; formats 3, 4 and 5 have them too; format 4 adds the facts beyond the email (`src/context-facts.js`) and the words of documents and pictures, format 5 (0.33.0, 0.6.254) takes the service's own fact phrases out of what the sender writes, and format 6 (0.34.0, 0.6.283; the current model, 0.35.0, reads it too) adds a `found:` line: whether a DMARC failure is the sender's usual one and which of the newer signs fired (`dmarcUsual`, `gapSigns`, the same values as `aiFacts5`); a format-1 model leaves them out), what the sender checks found: who the
   sender's name claims to be and whether the domain is theirs (`aiSenderIdentity`), Reply-To domains that
   aren't the sender's, the attached files' kinds (never their names) and failing SPF/DKIM. A long text is given as
   its first 6,000 and last 2,000 characters, and the model (since phish-tiny 0.20.0, `config.headTokens`) reads its
   first 192 and last 62 word pieces, because a long scam often asks at its end. Its text keeps 60 sentences of a
   longer one: since phish-tiny 0.21.0 (input format 3, 0.5.67) the first 40 and the last 20, so that end is the
   email's real ending (format 2 kept the first 60).
8. **The policy decides** (`src/policy.js`, `decide`): allowlisted and DMARC passing, nothing; the rules
   flagged it, or the AI scored it at the move threshold (90%; from outside, or inside with "AI alone moves
   inside mail"), move; a rules score of 3 or an AI score from the suspicious line (65%), suspicious; in
   monitor mode a move is recorded as "would move". (0.6.59; 0.6.65) Settings → Policy → Skip review (`strictWhy`,
   setting `strictSpam`): an outside email with a chosen sign (forged headers, spam headers, the sender on a threat
   list, a failed or missing DMARC check, a dangerous link; `result.strictSigns` from `analyze`) is moved with trigger
   `rules` and never waits for review; never a Trusted sender Gmail confirmed or mail from inside. (0.6.158) Adult content
   (`result.adult` from `analyze`, `src/adult.js`; "Adult content" below): from outside, whatever the DMARC result, moved
   with trigger `spam` (sextortion: `rules`), under `MOVE_ON_RULES`; from inside (or a Classroom notification or a Google
   share from one of your people), flagged. Then, in `judge`:
   Spam senders, promotional mail, and (0.6.59) Spam learning (`learnSpam`, below). (0.6.76) Then **sender standing**
   (`src/standing.js`, `applyStanding`; Settings → Policy → Sender standing, `SENDER_STANDING`: off, show (the default)
   or on): only where the AI's score is the only thing that objects (`whyNotEligible`: status clean, no flagged link,
   nothing confirming it from outside, no forged or spam headers, no list, no look-alike or imitation sign, DMARC passing
   for the sender, not a platform's notification), from an outside, non-free-mail sender domain with standing
   (`standingFor`: 30 days or more of clean mail on 5 days or more, 10 clean emails or more, and no Phishing answer; or an
   admin's Safe (false alarm) after any Phishing answer), whose email matches the domain's profile (the signing (DKIM) and SPF
   domains, the Reply-To domains, the link domains, attachments or none, as one-way hashes). On: a suspicious email isn't
   flagged (counted `standingCleared`), one the AI alone would move is flagged instead, with `standing.applied: 'review'`
   (`standingHeld`; Review → Suspicious lists it even with Ignore suspicious on). Show: the decision stands and its why
   says what standing would have done (`standingWouldClear`, `standingWouldReview`). The record keeps the note
   (`standing`: the sender's key, the email's profile, the standing found). Clean mail (decision none or promotional,
   DMARC passing, outside) adds to its domain's history and profile (`learnStanding`, added up per sender and day and
   written with the day's counters); Safe (false alarm) on an email with a standing note gives its sender standing and its profile,
   Phishing ends it (`standingAnswer`); Undo puts back what was there. The re-checks apply it the same way.
9. **The brakes** (`brakes`, below) may hold a move: an admin's decision on the campaign, the campaign
   pause on weak evidence (not for a sender an admin put on Spam senders, 0.6.63), the domain-wide brake. (0.6.63)
   Spam (trigger `spam`) has a brake of its own instead: its moves count against `spamBrakeLimit()`
   (`SPAM_BRAKE_PER_HOUR`, else the brake's number) in their own hourly counter (`moveCounts` bucket `spam|hour|resumed`),
   never the domain-wide one; over it, state `spamBrake` holds only spam (`held: 'spam-brake'`) until an admin resumes
   it (`resumeSpam`, `POST /api/resume` with `spam`). The domain-wide brake, on, still holds spam too.
10. **It is carried out:** `messages.modify` adds `SPAM` and takes `INBOX` off, with the Gmail labels that are on (0.6.266,
    `src/labels.js`, Settings → Policy → Gmail labels, all off by default): `SPRUCE/Moved` and the email's kind label
    (`kindOfDecision`: Phishing, Spam, Adult, Sextortion). Not moved, it gets its kind's label (Phishing or Spam when it would
    move, Suspicious when left for review, never while Ignore suspicious is on, Promotional), in monitor mode too, and
    `MONITOR_LABEL` if set. An answer, a re-check, Release and Undo make the kind label what the email is now
    (`Service.setKindLabel`; Safe takes it off). A label turned off is deleted from every watched mailbox
    (`startLabelRemoval`, then `labelRemovalStep` in the hourly job; Gmail's `labels.delete`).
11. **It is recorded** (`records/{user|id}`), only when something happened (moved, would move, suspicious):
    the sender, the subject (`STORE_SUBJECTS`), the signs, the flagged links, the AI score and its short
    quotes, the decision and why. The day's counters (`stats`) count every email.
12. **It is marked done** (`seen`), with, for an email left in the Inbox, up to 24 one-way hashes of its link
    sites and sender, to find it again when a phishing list later adds one (0.5.35, below).

## The checks

| Group | What it reads | Signs (weights) | Where |
|---|---|---|---|
| History from Gmail (0.6.98) | For an outside, DMARC-verified sender the service doesn't know (new, or first seen in the learning period): `users.messages.list` searches in the reader's mailbox (`from:` older than 1 day, 30 days, 1 year; `in:sent to:`), one result each, 2.5 s at most | Rules: `firstTime` from Gmail's answer; AI: `history` from it where the service's is missing, too new or "first" (0.6.285: only an answer that tells something; else the service's own stays) | `mailbox-history.js` (cache: memory 1 h, store `cache/mbhist|<sender hash>` 30 days known, 1 day unknown) |
| Staff names (0.6.94) | Mail from inside (DMARC passing) signed with another directory person's name; a share for a person inside | 3; quiet for the owner's name, unknown names and addresses, same-name staff, accounts in state `staffNameSenders` (Safe (false alarm) adds, Undo and Settings remove) | `staff-names.js insideNameSigns` (directory: `colleagueNames` → `staffDirectory`, names hashed, aliases read) |
| Headers | Gmail's DMARC, SPF and DKIM results; forged or spam headers (a Message-ID claiming a big mail provider with none of its signature, own headers or delivery record: Gmail, Outlook, Yahoo, iCloud since 0.6.56; AOL/Verizon/AT&T, Zoho, Proton, GMX/web.de/mail.com, Yandex, Mail.ru, Fastmail, Xfinity since 0.6.93; not on mail with List-Id, List-Post, Resent-* or Newsgroups); (0.6.91) a Message-ID Gmail wrote itself (`…SMTPIN_ADDED_MISSING` or `…SMTPIN_ADDED_BROKEN@mx.google.com`: none, or a broken one, from the sender) | DMARC failing, a forged inside address, spam headers (2 to 5); a Gmail-written Message-ID 0.5, outside mail only, not among the AI's mail checks nor Skip review's | `headerAnomalies`, `insideSpoofSigns`, `googleAddedIdSigns` |
| The sender's name | the display name against the address | a brand's name on another address (5; 3 when public records show an established company; none when that company passes DMARC and every link goes back to its own domain, 0.6.20), your own address in the name, a colleague's name from outside when the email claims to be from inside (3, 0.5.43; 2 when a personal email account is the only reason, 0.6.23; 1 then when the reader has written back in the conversation or the organization has written to the address, 0.6.99) | `nameAddressSigns`, `colleagueInContext`, `establishedSenderInContext` |
| The other address lines | Reply-To, Cc, To | replies to an outside address under a colleague's name (3), a colleague copied in at an outside (1) or look-alike (3) address; since 0.6.19 only together with another warning sign; since 0.6.255 never for an address no mail can reach (cut off, as in PayPal's receipts, or malformed) | `colleagueLineSigns`, `signsNeedingCompany` |
| The words | the subject and the visible text | scam phrases, requests for passwords, codes, money or remote access, claims to be safe, a fake reply chain (2 when its headers name no earlier email; 1 when the mailbox lacks it, 0.6.23) | `subjectScamSigns`, `bodyScamSigns`, `highRiskRequestSigns`, `fakeReplySigns` |
| The layout | how the email is built | hidden filler after a blank gap (since 0.6.19 only with another warning sign; in list or marketing mail with nothing else wrong: spam, moved as such, unless the sender is established: DMARC passing and its domain a year old or more, 0.6.27), an image-only body | `layoutSigns`, `signsNeedingCompany` |
| The sender | how new and how known | a new sender from outside, a young or look-alike domain, the look-alike watch's domains (2 to 5) | `senderContextSigns`, `src/engine/network.js`, `watchedLookalikeSigns` |
| The links | each link, unwrapped offline (redirects, security gateways, shorteners' known forms) | look-alike brand domains, text showing another site (not when it goes to the sender's own or another established company's proven domain, 0.6.17/0.6.19), hidden user names; then Cloudflare, Safe Browsing, the phishing lists (and abuse.ch's), site age, Spamhaus. One sign however many links (0.6.25): 5 blocked, listed or evidence on its own; 3 a new or Spamhaus-listed site; 2 text only | `detectLinkProblem`, `src/engine/network.js` |
| Attachments | pictures, PDFs, Office files, web pages and SVGs sent as files, archives (in memory) | a QR code's or a document's links (checked like the email's), a sign-in form or script in a file (4 to 5), double extensions, programs (0.6.217: by content too — a renamed program is 4, an old-format Office file's macros are read), password-protected archives, macros (2 to 3); (0.6.284) archives other than zip (RAR, 7-Zip, cabinet, ACE, ARJ, LZH: 2, 3 disguised under another name) and the names inside RAR, cabinet, gzip and tar files (a program inside: 3), read from their headers, never unpacked; (0.6.217) attached files' fingerprints against MalwareBazaar's recent files when abuse.ch is on (5, strong evidence); (0.6.244) each attached file's fingerprint asked of MalwareBazaar's API (its whole database: 5) and AlienVault OTX (4 with a malware family, 3 without) with their keys saved, `src/intel/hash-lookup.js` `arrival` (answers kept in `cache/hash|…`, 30 new a minute per service and instance, a 429 pauses it 15 minutes, an email waits at most 4 s) | `src/engine/attachments.js` |
| Platforms | Drive, Docs, Classroom, DocuSign… notifications | judged by the person behind them; mass shares from one outside account | `src/engine/notifications.js` |

What confirms a flag from outside the email (a blocked or listed link, a listed or blocked sender, a brand-new
look-alike domain, DMARC failing) makes it **strong evidence**: the campaign pause never holds it.

## What is stored where

Firestore, in your own project and region (`src/store/firestore.js`). Each document that expires carries
`expireAt`, and Firestore's TTL policies delete it then.

| Collection | Holds | Kept |
|---|---|---|
| `users` | each watched mailbox: its sync position, last notification, watch's end | while watched |
| `seen` | each message checked: claimed, done or failed; for one left in the Inbox, its re-check hashes and arrival time | `RETENTION_DAYS` |
| `records` | each email moved, would move or suspicious (above); an admin's or user's decisions; re-checks | `RETENTION_DAYS` |
| `stats` | the day's counters: checked, moved, would move, suspicious, moved back, training emails, errors | kept |
| `senders` | a 64-bit hash of each sender address and when it was first seen | kept |
| `standing` | (0.6.76) each outside sender domain's standing, under a one-way hash: when it first and last mailed, on how many days, how many clean emails, its profile (one-way hashes of its signing, SPF, Reply-To and link domains; attachments or none), an admin's Safe (false alarm) or Phishing answer (who, when) | 400 days after its last email |
| `campaigns` | the campaign pause and an admin's decision on a campaign | `RETENTION_DAYS` |
| `moveCounts` | the brake's hourly counters; the mass-share counters | 2 days |
| `events` | Activity: alerts, admins' actions, errors | `AUDIT_DAYS` |
| `blobs` | the phishing lists, gzipped, shared by every instance | replaced daily |
| `cache` | registry dates of domains; brand-ownership answers (0.5.64); Safe Browsing's answers (0.6.54: a hash of the link address, never the address, and the verdict); (0.6.77) Spamhaus's answers and Cloudflare's site checks (a hash of the domain or host, and the answer) | 30 days (an unknown answer: 1 day); Safe Browsing: a listed link 1 day, a clean one 2 hours (kept 3 days for a re-check after an update; 0.6.139), and the quota pause (`sbpause`, until Google resets the quota); Spamhaus: an hour (6 hours for that re-check); Cloudflare: a blocked site 1 day, others 6 hours |
| `state` | one document per setting or state: the policy changed on the dashboard (`policy-*`), the brake, the lists' health, each optional service's key metadata (never the key) and health, the re-check queue, the look-alike watch, the phishing-training rules (secret values as hashes), the last update, the weekly summary and retraining switches… (0.6.107) A large one is kept compressed in parts: `state/{name}` says how many and `state/{name}~{gen}~{i}` hold them (below) | until changed |

Secrets (the Safe Browsing, Spamhaus, abuse.ch, Lumu and FTC keys) are only in Secret Manager.

**Shared state in parts (0.6.107).** Firestore refuses a document over 1 MiB, or one with more than 20,000 index entries,
and indexes every field inside a map (about two entries each). The shared lists are one state each (company domains,
sender lists, the re-check and watch queues), so a few thousand entries took a list past the limit, and from then on
every write of it failed. A state whose JSON passes 32 KB, or that has more than 2,000 fields, is now gzipped and cut
into parts of 900 KB (`src/store/state-parts.js`), each one bytes field (a single index entry). The parts and the state's
own document are written in one batch, under a new generation, and the old generation's parts are deleted in the same
batch: a reader that meets a rewrite reads again. One list holds at most 8 parts (about 7 MB compressed, far more than
any cap); a list too large even then is refused and the one kept stays. Smaller states, and those written before
0.6.107, keep one document. Health warns when a list nears its cap or what it can hold (`src/shared-lists.js`;
docs/SCALING.md, "Firestore's limits for one document").

## Review's queues

(0.6.68, `src/review-queues.js`.) Each recorded email is in one of Review's queues or none, decided in one place and in one
order: answered (`markedBy`) → none; reported by its reader (`userReported`, 0.6.60) → Reported, even from a sender on a
Sender list; from a sender on a Sender list (`senderListTest`) → none; moved or would move by the checks (not a copy an
admin's search found) → Moved; flagged and still in the Inbox, unless a rules-only flag from a sender Gmail confirmed
(`rulesOnlyVerified`) → Suspicious; promotional, still in the Inbox, its company not kept → Promotional. Within the
records listed together, a suspicious copy of a campaign with a moved copy is in Moved (one email, one tab). `queuesOf`
classifies each record once (the pending count shares one classification between the period shown and the last 90
days); `GET /api/review`, `GET /api/pending` and the answers that also answer other waiting emails (`answerSameSender`,
`promoWaiting`, which leave a reported email alone: `waitingForAnswer`) all read it.

(0.6.152) `GET /api/pending` (Review's count, which every open dashboard asks for every 30 seconds) is worked out once per
period shown and shared: again after a change made on the dashboard (every POST clears it), or after 30 seconds (new
records, a setting or a Sender list changed by another instance). (0.6.153: not on every new record, as in 0.6.152: a
district's workers record emails all the time.) Each record's own queue is kept between counts in a `WeakMap` while the
Sender lists' test (`senderListTest`, kept while the lists are the same: its `sig`) and the settings it reads stay the same;
the record cache replaces a changed record, so it is classified again. The counts are taken without building Review's
items (`itemCount`, the same numbers as `itemCounts`), and the record cache sorts its records once per change
(`RecordCache.list`), not on every call. The dashboard instance works it out as it starts (`app.warm`, a second after it listens), so the first person
to look doesn't wait for 90 days of records to be read. (0.6.197) That first read took 20 to 50 seconds on one district's
new instances: one query for the start period, then a second for the older days Review's counts ask for. Now a first read
asked for from further back reads the whole period at once (`refresh(force, firstSince)`), and `readAll` splits any
period of more than two days into up to 8 periods read at the same time (`readRange` each, `SLICES`). The instance's log
says how many records it read and how long it took ("dashboard: read N records (D days) in S s").

## The hourly job

Cloud Scheduler calls the worker's `/tasks/sync-feeds` every hour (`syncFeeds` in `src/pipeline.js`), within
the worker's 120-second request time. (0.6.189) Outside school hours (before 6 AM or from 6 PM in the policy's time zone, and all
weekend) it does its work only when 3 hours have passed since its last full run; the other calls return at once. In order:

1. **The health check:** no notification from Gmail for `QUIET_HOURS`, watches about to end, errors in the
   hour; each an alert.
2. **The weekly summary**, on Monday from 7 AM, when it is on.
3. **The phishing lists:** downloaded once a day for everyone (and abuse.ch's, when on); a list that missed its
   download is tried again 3 hours later. A download with the same entries as the copy kept isn't written again
   (so the instances don't load it again), and still counts as downloaded (0.6.7). What a download adds is
   looked for in delivered mail (below).
4. **Re-checks:** suspicious mail an hour old (looked for up to 6 hours after it arrived) and a day old (up to
   30 hours) is queued (0.6.7), and (0.5.51) after an update that changes how email is checked, the next of the
   recent mail still in the Inbox; the queue is checked for up to 40 seconds (the rest the next hour).
5. **Link clicks** (when on): Gmail's logs for the re-checked mail, up to 15 seconds, read as `DIRECTORY_ADMIN` (0.6.62).
   (0.6.286) Then the same for the emails waiting in Review (`followReviewClicks`: Moved, Suspicious, Reported, and
   (0.6.287) answered Phishing, those first; the last 3 days, newest first, each copy up to 4 times 3 hours apart until a click; kept as `rec.clicks`, which the dashboard's
   slim records and `reviewGroups` carry), up to 15 seconds. Review's **Check now** is `POST /api/review-clicks`
   (`reviewClicks`, admins only, up to 25 copies).
   (0.6.293) Review's step runs alongside the re-checks (step 4), with up to 40 seconds of its own to the 85-second mark: it
   waits on Google's activity reports, they on Gmail. Before, it ran after them with what was left of 91 seconds, mostly
   nothing. Both steps keep the copies they follow in state (`clickWatchReview`, `clickWatchRecheck`: each copy's key,
   when it arrived or was re-checked, and how far its checks got; at most 6,000), and each run reads only the records
   changed since the run before (`listRecordsChangedSince`, from the cursor less 2 minutes, within half the step's time;
   the rest the next run). Before, each run read the newest 5,000 records of the last days: in a big district only the
   last hours, so the older copies of a campaign were never read again. A copy's three log reads go at once, 6 copies
   at a time, and an open already found isn't looked for again (Gmail logs only the first). Check now reads 50 copies
   a request and answers `read` (how many of the keys it took) and `more`; the dashboard sends the rest until every
   copy is read.
   (0.6.60) **User reports** (when on, `followUserReports`): the Alert Center's new "User reported phishing" alerts
   (`apps.alerts`, as `DIRECTORY_ADMIN`), oldest first from the last one read, up to 15 seconds; each reported email of a
   watched mailbox is found by its exact Message-ID (Spam and Trash included; 0.6.66: a Message-ID with spaces or quotes
   isn't searched) and its record marked `userReported`, or, for an email the checks let through, read, checked and
   recorded (`state: 'reported'` when out of the Inbox). Review → Reported lists them (`reportedUnreviewed`); nothing is
   moved. An alert is marked read only once all its messages are done.
6. **The look-alike watch:** the next 80 look-alike names, up to 12 seconds (a pass a day). (0.6.162) Then, with Settings →
   Policy → Certificate logs on, one crt.sh query (`certWatchStep`, up to 40 seconds, only with 15 seconds left to give).
7. **Updates:** an update from the dashboard that failed or stalled, an approved version that needs a manual
   install; each alerted once.
8. **Watches:** a renewal the daily job didn't finish (a whole domain) is continued (0.6.56: from the list the daily run
   saved, state `watchQueue`, up to 15,000 addresses and a day old, without reading the directory or every mailbox's record
   again; 25 watch requests at a time). A mailbox another watch of the same Google Cloud project holds (Gmail allows one
   per project; 400 "Only one user push notification client allowed per developer") is stopped and watched again once,
   recorded as a `watch-takeover` event (0.6.57). After `deploy/stop.sh`
   (0.6.7), Gmail is told to stop notifying for the mailboxes still left instead, and no watch is renewed
   while stopped.
9. **Cleanup** of what Firestore's TTL doesn't delete, with the time left (at most 30 seconds).

`spruce-renew-watches` runs daily: it reads the pilot group again and renews every watch. `deploy/stop.sh`
pauses it and calls `/tasks/stop-watches` (0.6.7): every mailbox stops counting as watched at once (its
notifications are ignored, `PILOT_USERS` too), then Gmail is told to stop notifying, 10 mailboxes at a time,
within the request's time; the hourly job finishes the rest. Any renewal (`install.sh`, the daily job, the
dashboard's "Read the directory again now") starts it again.

## Re-checking delivered mail

Phishing sites are often listed hours after their email arrived (0.5.35, `src/recheck.js`). A list's download
reports what it added since its previous copy; those entries are hashed the same way as the emails' link
sites and senders, and Firestore finds the `seen` markers holding any of them (`array-contains-any`, 30 at a
time). Each email found is read from Gmail again and checked in full, and the policy acts as on arrival
(through the brakes): moved, would move, or suspicious.

Since 0.5.51 the hashes also hold the sender's domain and its Reply-To domains (with the domains above
them; never a personal mailbox provider's or the organization's), so a look-alike of the district's domain
that the watch finds, or that an admin marks a threat, finds the mail from it, replying to it or linking to
it the same way. And an update that changes how email is checked re-checks recent mail: `package.json`'s
`checksLevel` is raised in a version that changes a rule, a sign, the AI model, how the lists are matched or
what the policy does (`src/checks-level.js`; `test/checks-level.test.js` keeps a fingerprint of the files that
judge email, so such a change can't go out without that decision: either the level raised or the change
recorded as cosmetic). The hourly job remembers the level it last ran (`state/checksLevel`); a higher one
starts a sweep (`state/updateRecheck`) of the `seen` markers of the mail delivered in the
`RECHECK_AFTER_UPDATE_HOURS` before this instance started (by `rx`, newest first, on its single-field index),
queued as the queue has room (1,500 an hour at most), up to `RECHECK_AFTER_UPDATE_MAX`. Mail that arrived
after the instance started was judged by the new version already and isn't taken. A version that changes
only the dashboard, wording or documentation keeps the level and re-checks nothing. An email its reader archived or deleted, or one an
admin decided on, is never moved. Mail → Found later lists them with who got each copy and whether they opened
it; with Link clicks on, Gmail's logs (Admin SDK Reports API) add who clicked a link in it.

(0.6.268.) **Mail → Moved back** (`GET /api/moved-back?days=&show=open|all`, moderators too; `aggregate.js movedBack`): the
records a reader took back (`state: 'released'` with `releasedByUser`, from `pipeline.js userReleased`) and flagged mail a
reader put in the Inbox (`userPlaced`, from `checkUnseenInbox`), with `risk` (high: the AI moved it as phishing or the rules
scored 5+; spam; low) and the `answer` since; unanswered high-risk first. `mark` with `move` now moves a reader-released
record out again in enforce mode (`moveRecord` checks the Inbox label first); `undoAnswer` puts it back (`state:
'released'`). A record an admin released stays.

(0.6.70.) **What limits the re-checks.** The queue (`state/recheckQueue`) holds at most 3,000 emails and stays under
700 KB, well inside Firestore's 1 MiB per document (each entry's site is cut to 100 characters); an email already
queued isn't queued twice. A list's download finds at most 3,000 emails, of the last `RECHECK_DAYS`; an update's
sweep at most `RECHECK_AFTER_UPDATE_MAX`, 1,500 an hour. Each hourly run checks 24 at a time (12 before 0.6.82; in slots of their own, `recheckSlots`) for at most 40
seconds, and (0.6.73) again with the time its other steps left, starting new emails until 95 s into the worker's 120-s
request (the rest at the next run); each slot takes the next email as soon as its own is done (before, a
batch of 12 waited for its slowest: about 24 emails an hour); an email at most 3 tries. Mail an admin answered, one its reader moved, and
one no longer in the Inbox are never judged again; moves go through the brakes. (0.6.92) Nor is an email an admin answered on another copy:
`earlierAnswerOf` (the same email's fingerprint answered in its campaign, or the campaign confirmed or released) gives a copy
the re-check finds the same Phishing or Spam answer (`markedBy`, `answeredFrom: 'another copy'`) and the move that answer
makes, or, answered safe, leaves it alone (outcome `answered`) unless the re-check found strong evidence; re-checked records
keep the fingerprint. Once after the update, `answerRecheckedCopies` does the same for re-checked copies already waiting
(state `answeredCopiesSweep`). A re-scan from the dashboard: one
email at a time, not again within 30 s; the lists' Re-check at most once a minute. The Sender lists (Trusted, Spam,
Brand senders) aren't re-checks: they apply to mail as it arrives. **Today** shows the re-checks under way
(`state/recheckProgress`, kept by `runRechecks`: since the queue last started filling, the emails checked, the
mailboxes, counted by a short hash and never kept readable, and what was found; when it started, the last run and how
long it took, the emails of the last hour's runs; ended when the queue is empty),
with what still waits and why, and for a day after they finish (`recheckStatus`, read at most every 15 s).

## The look-alike watch

`src/lookalike.js` (0.5.36) makes a fixed list of look-alikes of `ORG_DOMAINS`: letters left out, doubled,
swapped or replaced by look-alikes, other endings, a district's usual forms (`name-k12.org`,
`nameschools.com`), a role added. Each hour the next 80 are asked of Cloudflare's public resolver (does the
name exist, with mail servers, with a website); a pass a day. The first pass takes stock; a name that
appears later, or one registered in the last 30 days, is an alert and a strong sign in mail from it, replies
to it and links to it. Admins mark each one: the district's own, harmless, or a threat. (0.6.173) A mark imported from a
settings file for a domain the watch hadn't found yet stands only if the watch's first find shows it registered before the file
was made; registered since (or in the last 30 days), it is new, with its alert: a file can't silence a look-alike before it
exists.

### Certificate logs, a second source (0.6.162)

Settings → Policy → Certificate logs (`certWatch`, `CERT_WATCH`; off by default; needs `LOOKALIKE_WATCH` on;
`src/intel/certlog.js`, `pipeline.js certWatchStep`, state `certWatch`). Every web certificate is written in public Certificate
Transparency logs when it is issued, usually before the site is used, so a look-alike shows there early, and the logs find
names the DNS watch's fixed list doesn't make (your name with any word added, under any ending).

- **The query:** `https://crt.sh/?q=%25<label>%25&output=json&exclude=expired`, where the label is each organization domain's
  name before its ending (`labelsOf`: `maple-schools`, and `mapleschools` for a name with a hyphen), at least 5 letters
  (`MIN_LABEL`: a shorter one would match half the internet, and is never asked: the step says so). One label a run, at most
  one run an hour (`lastTryAt`), every label once a day (`roundStartedAt`); a fixed User-Agent naming no one; at most 40 s
  (crt.sh's substring searches take 5 to 40 s, and it often answers 502 when busy: tried again the next hour). Only the label
  is sent, nothing about any email or person.
- **What counts** (`lookalikesIn`): each certificate name (a wildcard's `*.` dropped) whose own registrable domain's name
  contains the label (or, without hyphens, the hyphen-less label), or is one of `labelEdits` (one change from it). A name
  that has the label only in a subdomain of another domain never counts (`maple-schools.vendor.example`: the way school
  platforms name a district's site), nor a platform's shared domain (`…web.app` reads as `web.app`), nor your own domains.
  At most 50 a query, the newest first.
- **What it does:** a domain not on the watch's list is checked with the DNS watch's own lookup (`dnsCheck`: left out when
  it doesn't exist any more) and its registry age, then added to `state/lookalikeWatch.found` with `source: 'ct'` and `ct: {
  first, issued, names }`: `new` when its latest certificate was issued (or it was registered) in the last 30 days, else
  `baseline` (there before). A domain already listed (from DNS) only gets the `ct` note; its status never changes. New ones
  go through `lookalikesFound`, the DNS watch's own path: the re-check of delivered mail and the `lookalike` alert (naming
  the certificate).
- **Judging is unchanged:** `analyze.js watchedLookalikeSigns` reads the same map (`lookalikeMap`, from the list), with the same
  weights; only the list grows, as it does each day with the DNS watch, and a newly listed look-alike's delivered mail is
  checked again by the existing re-check. So the checks level isn't raised for it.

## Spam senders

(0.6.35.) State `spamSenders`: senders (a registrable domain, or an address at a personal mail provider) an admin put on
Settings → Sender lists → Spam senders, from a Spam answer in Review or on the page. In `judge` (and Check an email),
after the policy's decision, a verified outside sender on it (`spamSenderFor`: DMARC passing, not allowlisted, not
taken back by this person, not suspended by the 30-day check) gets trigger `spam`: moved (enforce) or would be
(monitor), the brake holding it like any move.

(0.6.129.) Each entry has a `match`: none or `verified` (every entry before 0.6.129) covers mail whose DMARC passed;
`unverified` covers only mail whose DMARC didn't pass; `both` either (`spamMatchCovers`). A Spam answer on an unverified
email adds the sender only with Review's "Add it anyway" (`mark`'s `addUnverified`, also through `bulk` and
`answerCampaign`), as an `unverified` entry, or widens a `verified` one to `both`; Undo removes the entry it added or
gives a widened one back its match (`undo.spamSenderMatch`). An unverified entry never catches the real sender's verified
mail, so a forged From address can't send someone else's mail to Spam. Review's list test (`buildSenderListTest`) leaves
out unverified emails an `unverified` or `both` entry covers.

## DMARC exceptions

(0.6.130.) State `dmarcExceptions`: exact address → `{ pin: { kind: 'dkim' | 'spf', domain }, shared, by, at }`, made by
`addDmarcException(recordKey)` from a recorded email (`dmarcExceptionPlan`: refused for your own domains, a personal mail
provider, a platform's notification, a header-From mismatch, or no passing DKIM or SPF; `dmarcPinOf` prefers a DKIM domain
not on `SHARED_SENDING`, then SPF's). Records keep the proof (`auth.dkimDomains`, `auth.spfDomain`: `authProofOf`). Every
`readMessage` in the pipeline goes through `withDmarcException`: an email from that exact address whose DMARC didn't pass but
whose proof holds (`pinHolds`) gets `auth.dmarc = 'pass'` and `auth.dmarcException` (`was`, the pin, `shared`), so every
check treats it as verified. Trusted senders never apply through a shared pin (`viaSharedException` at each `allowedNow`).
The server's `POST /api/dmarc-exceptions` needs `understood`. (0.6.206.) From a record (`key`): admins and moderators (it and
`GET /api/dmarc-exception-plan` are in `MODERATOR_ROUTES`), no project ID; `addDmarcException(key, by, { role })` keeps `byRole`
and `email: { key, subject }` in the entry, and the event (`kind: 'settings'`) carries `by`, `role`, `address` and `email`. One a
moderator made is `toCheck` in `dmarcExceptionList` (and in `/api/overview`'s `dmarcToCheck`, the admins' Today) until
`keepDmarcException` (`keep: true`; `checkedBy`, `checkedAt`) or removal. Typed by hand (`address`), `keep` and `remove`:
admins only, typed still with the project ID (`projectCheck`).
(0.6.131.) Typed on Sender lists: `addDmarcExceptionByHand(address, { kind, domain })`, its proof typed or, without one, taken
from the newest recent record from that address that kept it (`dmarcProofFromRecords`, also `GET /api/dmarc-exception-find`);
the same refusals (`dmarcAddressRefusal`), never without a proof. The entry keeps `from: 'typed' | 'record'`.

(0.6.40.) Keys: a Spam answer adds `spamListKey(address)` (the sending subdomain, or the address at a main or personal
domain); the page adds a domain as typed. `spamListMatch` looks up the address, then its domain and each parent domain.
`answerSameSender` answers the same From address's other emails waiting for review (the server passes its record cache).
(0.6.124) Never a platform's notification domain (`isPlatformDomain`, notifications.js: `classroom.google.com`, `docusign.net`
and the other `PLATFORMS`): it sends every organization's notifications, so `addSpamSender` refuses it (a Spam answer says
`platform`), `spamSenderFor` ignores an entry added before, the list shows it as not used, and `answerSameSender` doesn't
answer the platform address's other emails.
`senderListTest` gives the server a test that leaves out of Review the emails of senders on Trusted, Spam or Brand
senders (DMARC passing). `rulesOnlyVerified` (`src/policy.js`) keeps a rules-only score of 3 or more from a verified
outside sender out of "suspicious" unless the AI agrees; the server applies it to waiting records from before too.

## The AI's spam answer

(0.6.55.) A model whose `model.json` has `spam` (phish-tiny 0.26.0 on) has a second output, `spam_logits` (genuine, spam,
among mail that isn't phishing): `src/engine/model.js` reads it beside `logits` in the same run and remembers its margin
with the phishing one (`spamMargins`, by the same hash); `analyze` and `reading` return `spam` = P(spam) = (1 - P(phishing))
x sigmoid(spam margin) (`spamOf`), null for a model without one. `engine/analyze.js` puts it in `ai.spam`; the record keeps
it (`aiRecord`), the list's brief as `aiSpam`. `policy.js aiSpamOf`: at or over `aiThreshold`, the phishing answer under
`aiSuspicious`, rules status `clean`, an outside sender **not** verified, not in Gmail's Promotions tab
(`result.gmailPromotions`: `CATEGORY_PROMOTIONS` among the message's labels, set by `judge`, the re-scan and the re-check;
kept on the record) → `{ why }`, which `decide` treats like the padded
list mail rule (`trigger: 'spam'`, `MOVE_ON_RULES`, monitor mode, the brake). A verified sender's is never moved for it:
`promotional.js aiMarketingSign` adds it to `promotionalOf`'s signs (Review → Promotional). Spam, by the model's
definition (TinyPhishLLM's changelog): a business's bulk marketing, wanted or not.

## Remembered answers

(0.6.56, `src/remember.js`.) Each recorded email carries `fingerprint`: 32 hex digits of a SHA-256 over the From address,
the subject and the whole visible text (lower case; the reader's mailbox name, the names the To line gives them,
"Re:"/"Fwd:" and numbers taken out), every link (on a document, file-share, form or link-shortener site the whole link
less `utm_` parameters; elsewhere host and path with long or random parts taken out, the query left out) and each
attachment's own SHA-256; and `verified` (Gmail's DMARC result for the From address). An admin's or moderator's Not
phishing (`mark`) on a verified, outside email remembers it (`rememberAnswer`, state `rememberedSafe`: fingerprint →
{ sender, label, by, at, last, hits, key }, 90 days, at most 3,000) and answers the identical copies of its campaign still
waiting for review. In `judge`, `autoAnswerOf` answers an email the checks would record (move, would-move, flag) when its
fingerprint is remembered and Gmail confirmed the sender, or its campaign was dismissed (`releaseCampaign`), and nothing
strong (`result.strong`), no dangerous link and no Spam senders entry is involved: recorded as `flag` with
`falseAlarm: true`, `markedBy` the one who answered and `autoAnswered: { kind: 'remembered' | 'campaign' }`; never moved,
no Suspicious label, counted as `autoAnswered`. Undo of the answer forgets it. `GET /api/remembered` (moderators too) and
`POST /api/remembered` (admins: forget) back Settings → Sender lists → Remembered answers. (0.6.59) The answer keeps `was`
(what the service had taken the email for). The fingerprint also leaves out the name a greeting gives at the start of the
text or a line ("Dear Pat,"; 0.6.66: only after dear, hi, hello, hey, greetings or good morning/afternoon/evening/day,
and only a form of address and one to three words) and a subject's leading "Name,"; the reader's own names are taken out
as whole words only (0.6.66).

(0.6.159, `src/near-copy.js`.) **Near-copy answers.** A recorded email also carries `nearPrint`: `{ h, x }`, a 128-bit
SimHash of its words (32 hex digits: the subject's words and each pair of neighbouring words of the visible text, each
counted once, every word with a digit made one placeholder, month and weekday names another, the reader's names and a
greeting's name taken out) and up to 24 8-digit hashes of where it leads (each link's registrable domain, each Reply-To
domain, each attachment's extension). The AI model gives only its answers (`logits`, `spam_logits`), no embedding, and the
model files are never changed here, so the fingerprint is the service's own. An admin's Safe (false alarm), Phishing or Spam
(`mark`, not `noRemember`) on a verified outside email (not inside, Classroom or a share, not a platform's notification)
keeps it (`rememberNear`, state `nearCopies`: "h:organization" → { org, h, x, sg, ai, a, by, at, last, hits, key, sender,
label, was }; `sg` the sign kinds it had, `ai` the AI's score; 90 days; at most 40 per sender organization and 2,000 in
all, the least recently seen dropped first), replacing the organization's kept answers it is a near copy of (the newest
answer counts), and answers the near copies of its campaign still waiting for review. The organization is the registrable
domain of the From address, or the address itself at a free-mail provider. `autoAnswerOf` asks `nearAnswerOf` after the
identical and campaign answers: the closest kept answer of the email's sender organization agreeing on 96 of the 128 bits
or more (75%; made-up near copies agreed on 97 or more, other emails of the same sender on 82 or fewer), Gmail confirming
the sender. A kept Safe (false alarm) answers only when `nearSafeBlock` finds nothing: no strong evidence, dangerous link, spam
trigger, incomplete link list or adult content; no sign kind the answered email didn't have, and none of the kinds a Mark
safe never carries (look-alikes, lists, blocked senders, `high-risk-request`: new bank details, a wire, a password…); no
new `x` hash; an AI score at most 15 points above the answered email's. A kept Phishing or Spam answer makes the email
`move` (enforce mode; the domain-wide brake and spam's own brake count it, the campaign hold doesn't) or `would-move`,
never one its reader put in the Inbox. The record gets `falseAlarm`, `spam`, `markedBy` (the admin whose answer it
repeats), `autoAnswered: { kind: 'near', at, answer, alike, answeredAt, answeredKey, id }` and an `undo` (Undo within the
hour puts it back in Review, and in the Inbox if it was moved); counted as `nearCopyAnswered` (and Health → Statistics'
"Of those, answered like a near-copy"). A re-check gives the same answers (Phishing and Spam as another copy's answer,
`answeredFrom: 'a near copy'`). Settings → Policy → Near-copy answers (`nearCopyAnswers`, `NEAR_COPY_ANSWERS`: `all`,
`not-safe`, `off`). Settings → Sender lists → Remembered answers lists them (a Safe (false alarm) kept both ways is one row; Remove
forgets both); Undo of the admin's answer forgets them.

## Spam learning

(0.6.59, `learnSpam`; Settings → Sender lists → Spam learning, `GET/POST /api/spam-learning`; starting it needs the
agreement and, since 0.6.66, the project ID.) State `spamLearning`: { days, startedAt, endsAt, by, stoppedAt, stoppedBy }.
While it runs, promotional mail and mail the AI is at least 99% sure is spam, from a verified outside sender, are moved as
spam (trigger `spam`) and the sender is added to Spam senders (`from: 'learning'`); the senders a run learned are kept in
state `spamLearned` (sender → { at, monitor }), apart from the run, so counting never rewrites a stop. Never mail from
inside, a Trusted sender, a platform's notification, a sender the person (or 3 people) took back out of Spam
(`spamKept`), an email an admin marked safe (its remembered answer, 0.6.66), or a sender an admin took off Spam senders
(state `spamSendersRemoved`, 0.6.66; an admin adding it again clears that). In monitor mode (0.6.66) nothing is added to
Spam senders: `spamLearned` records the senders it would have added (`monitor: true`). Whether the run is still on is read
fresh before each sender is learned, so Stop now applies at once.

## Promotional mail

(0.6.52, `src/promotional.js`.) `promotionalSigns(facts, labelIds)`: Gmail's `CATEGORY_PROMOTIONS` label on the message, or
(0.6.55) the AI's spam answer (`aiMarketingSign`, added by `promotionalOf`; 0.6.156: not for a `correspondent(extraFacts)`, mail in Gmail's Primary tab with no `List-Unsubscribe` from a sender whose history here has at least 5 clean emails over 30 days and no phishing answer; 0.6.157: nor `personalOneToOne(extraFacts, sender)`, a person's own mailbox at a personal mail provider (`isPersonalMailDomain`, not a shared mailbox there) writing to Primary or to a mailbox without Gmail's tabs, with no `List-Unsubscribe`, to at most `PERSONAL_MAX_COPIES` (50) people here, whatever its history; Spam learning's "AI is sure" path skips them too), or a signed one-click unsubscribe (`oneClickSigned`: `List-Unsubscribe` and `List-Unsubscribe-Post: List-Unsubscribe=One-Click`,
a `DKIM-Signature` whose `d=` is the From address's organization and whose `h=` covers both, and Gmail's DKIM result
passing). In `judge`, after the policy, Spam senders and the brake, an email whose decision is still `none` gets
`promotionalOf` (`src/pipeline.js`): with `PROMOTIONAL` on, a verified sender from outside, not allowlisted, not a platform's
share, its company (`spamSenderKey`: the From's registrable domain, or the address at a personal provider) not on state
`promoKept`, and not a sender this person or 3 people took back out of Spam (`spamKept`). Then the record is written with
action `promo`, trigger `promotional` and `promotional: { company, signs }`, counted as `promotional`, never moved; in
0.6.266 it gets `PROMOTIONAL_LABEL_NAME` only while the `promotional` label is on (`LABELS`), in either mode. Review's `promotional` queue (`GET /api/review?queue=promotional`) is
`promoUnreviewed` grouped by `aggregate.js promoGroups`. `POST /api/promotional` (admins): `spam` runs `bulk(keys, 'spam')`
on the company's waiting emails (Undo: `/api/undo`), and with `addSender` (0.6.90) adds the company to state `promoSpam`
(Undo: `undo: 'spam'`, `removePromoSpam`; `GET`/`POST /api/promotional-spam` list and remove): a later email `promotionalOf`
files under that company gets action `move` (monitor: `would-move`; the brake: `would-move`), trigger `spam` and
`promoSpam: company`, skips the campaign hold like an admin's Spam sender, and `senderListTest` keeps it out of Review →
Moved. Spam senders still hold only the addresses answered, so the company's receipts (no promotional signs) stay checked.
The first read after the update fills `promoSpam` once from the last 90 days' promotional records answered Spam whose sender
is on Spam senders (`backfillPromoSpam`). `keep` adds the company to `promoKept` and marks those records
`promoKept` (Undo: `undo: 'keep'`, `removePromoKept`). `aggregate.js` leaves `promo` records out of the summary counts, the
trend, campaigns, users and model health.

## Adult content

(0.6.158, `src/adult.js`.) `adultOf({ subject, text, pictureText, links })` runs in `analyze` (result `adult`): `null`, or
`{ kind: 'adult'|'sextortion', terms }`, `terms` at most 5 names of the rules that matched (never the email's words). The
text is the subject, the visible text (a notification's note too), the words read from a picture-only email
(`att.pictureText`), the links' text (a linked picture's alt text) and their paths; NFKC, invisible characters dropped,
lower case. `NEUTRAL` patterns are taken out first (sex education, sexual health, harassment, assault, orientation, breast
cancer, adult education and learners, a form's "Sex: M/F", pornography as a policy word…). Adult: one `STRONG` phrase, or
two different `WEAK` terms, an adult-site host (`adultHost`: an adult top-level domain, a known adult site's name, or the
token `sex`/`milf` in a host's labels) counting as one. `SUPPORT` (counseling, a health class, Title IX, prevention,
awareness, online safety, LGBTQ+…) or `FILTER` wording (a web filter's or parental controls' report), or a warning
about the scam: only an adult-site host with a strong phrase counts. `SCHOOL` wording (students, parents, teachers,
schools, the district): a strong phrase still counts, weaker terms alone don't. Sextortion (`SX_CLAIM`, `SX_PAY`, `SX_THREAT`): a
claim of a recording (recorded you, the webcam, adult sites visited; "a compromising video" only with a threat to share),
a payment (bitcoin, a wallet, an amount) and a deadline or a threat to send it to contacts; never with `SUPPORT` wording or
a warning about the scam. `policy.js decide`: from outside, `adultMove` (after the rules and the AI, before the spam signs
and Skip review), trigger `spam` (sextortion `rules`), its why from `adultWhy`; from inside or with `MOVE_ON_RULES` off,
`flag`. `standing.js whyNotEligible` refuses it. The record keeps `adult` and `adultTerms`; `adultLabel` and `gmailLabel` when
its Gmail label was added (0.6.266: `SPRUCE/Adult` or `SPRUCE/Sextortion` while that label is on, `src/labels.js`); `mark`
takes it off a false alarm. `aggregate.js`: `summary.adult`,
`filterRecords` action `adult` or `sextortion` (`CATEGORY`), `verdictKind` returns the kind first, and `statistics`'
Volume metrics `adult` and `sextortion`.

## The combined score (preview)

(0.6.195) `src/combined.js` `judge` weighs the sender's kind, the rules' proof and grouped clues, the change from the
sender's usual mail (the context facts' history breaks, how many of your people got it, a conversation the reader wrote
in) and the AI's log-odds times a trust that depends on those, into one score. `pipeline.recordOf` keeps it on every
record (`rec.shadow`); `noteShadow` puts one unrecorded email in 20, and every one it would flag, in a buffer written every
10 minutes to `state/shadow-<day>` (`store.addShadowRows`, array union, no read; a day older than 35 days is deleted).
(0.6.233) Written as mail is handled (`Combined.maybeFlush`, every 10 minutes or 300 rows; the timer alone ran late, as
Cloud Run gives CPU only during requests), each instance to its own documents `shadow/<day>-<instance>-<part>` (a new
part every 2,500 rows; 20,000 a day per instance), read with a query on `day` (and the old `state/shadow-<day>` until
it is 35 days old). A row that can't be kept (the buffer of 3,000 full, the day's limit, a write refused as too large)
is counted in the document's `dropped`, shown on the page and noted in Activity (kind `combined`) once a day per instance.
A record decided outside the checks' signs keeps what decided it (`rec.shadow.by`: `spam-senders`, `promotional`,
`learned`, `answer`; read from an older record's `why` and `autoAnswered`): the page counts those apart (`decided`),
since the combined score would apply your lists and answers as today's checks do. Promotional mail is compared too.
`GET /api/combined` (`src/dashboard/combined-view.js`) compares it with today's verdicts. (0.6.196) Verdicts: move, spam
(spam evidence, `SPAM`, only when nothing points at phishing; today's spam moves by `rec.trigger`), suspicious, none; a move
on one clue group alone is suspicious (`single`). Sample rows also keep `sg`, the signs' kinds and points (no text), which
`weights.js ordinaryOf` reads. (0.6.198) `pipeline.mark(…, { takeover })` (with Phishing only; Undo and other answers
restore or clear it) sets `rec.takeover`; the answers log keeps `tk: 1`; the view counts `answered.takeover` and lists
`takeovers`. It judges nothing (no checks
level), and `COMBINED_SCORE=off` turns it off.

## Proposed weights

(0.6.196) `todayPoints` reads each row with today's points (a sign one number at each checks level, `ver.checks`, takes the
newest; one that varies keeps each row's own); the fit leaves out the rows the AI's score moves alone (`aiMoves`) and has
no AI feature (the policy ORs them); `ordinaryOf` reads the combined score's sample (`opts.sample`) for each sign's rate
on unflagged mail and what the proposal would add there, which also counts in `verdictOf`. (0.6.198) `splitLevels`
renames each level of a sign that varies at one checks level to `kind@points`, a feature of its own (also in `ordinaryOf`).

(0.6.256) Level 0 (`ver.checks` missing) is no level: `todayPoints` reads today's points only from levels above 0, unless
no row has one. A sign "varies" when it has two points at one level above 0, or is in `ENGINE_LEVELS` (the engine's signs
whose points depend on the evidence; `test/weights.test.js` scans `vendor/spruce/` and `src/engine/` and fails on one
missing), or is a group (`other:…`). Such a sign is never remapped. Its `current` points are those seen within
`RECENT_LEVELS` (10) of its newest level. `unknown`: the signs seen only at level 0. A row with a sign that is `unknown`,
or at points not in `current`, gets `r.stale`. Unless `aiMoves`, such a row is left out of the fit and of
`crossValidate`, counted in `stale` (by sign). `aiLines` gets every answered row: before 0.6.256 it got the fit's rows,
which have no AI score at the line. `judgeRow` reads "flagged by something other than points" from `r.judged` (the score
when judged), not the remapped score. `verdictOf` (15 in the file's header) adds `mixed`. `byLevelOf` counts the answers by
level: recent, older, 0. `exportRows` (format 3) adds `status` and `model` (`ver.model`, else `ai.model`; the answers
log's `v.model`).

(0.6.257) `fitLogistic(…, { center })` penalizes the distance to `center`. `fitPoints` works out the scale, then fits
with `centerOf` (today's points ÷ s; 1 ÷ s for the rarer feature; 0 for the context), so a sign with little evidence
stays at today's points. Each row has a `group` (its answer, signs, AI score to 4 decimals and kind): `groupsOf`. The
bootstrap draws groups and works out `scaleOf` again per resample. `crossValidate` deals groups to stratified folds.
`aiLines` keeps only rows whose `model` is `opts.model` (the server passes today's `name version`); `modelsOf` counts the
answers with an AI score by model. `withOrdinary`: `ordinaryRowsOf` turns the combined score's sampled rows (`s: 1`)
into Safe rows, read with today's points and levels like `ordinaryOf`, each with weight `wt` = fit Safe ÷ sampled
(`classWeights(y, wt)`). It refits with them (`fitPoints`), runs `crossValidate(…, { extra })` (they train every fold,
and are never judged), then `ordinaryOf` and `verdictOf` on its points. Each sign carries `withOrdinary`.

(0.6.160, `src/dashboard/weights.js`; Health → Proposed weights, `GET /api/weights`, `POST /api/weights` to work it out
again, (0.6.167) `GET /api/weights.json` to download it (`exportFile`: the proposal without `by`, and `answers`, one row
per answered email: `y`, `signs` (kind → points), `score`, `ai`, `kind`, (0.6.234) `checks`, (0.6.256) `status`, `model`; sorted, so not in answer order); admins only.) (0.6.168) Signs that only say
where the sender is (`BASELINE_SIGNS`: `outside-org`, on every outside email) are left out of the fit and listed apart
(`excluded`): beside the intercept and the "inside" sender kind they carry nothing of their own, and the fit had loaded the
weight of all outside mail on them (one organization's answers proposed 9 points, which would have moved nearly all outside
mail). `verdict` (`verdictOf`): "worse" when the held-out effect moves or flags more answered Safe, or moves or flags fewer
answered Phishing, than today; the page then warns that the proposal isn't worth taking as a whole. A **proposal** of each rule sign's points learned from the organization's own answers; nothing that
judges email reads it (no fingerprinted file changed, the checks level stays), and new points reach mail only in a later
version, by the maintainer's hand.

- **Data** (`answeredRows`): the records an admin answered (`markedBy`): Phishing (`falseAlarm === false`, not `spam`,
  not `unclear`) = 1, Safe (`falseAlarm === true`) = 0. Left out and counted: Spam answers (spam isn't phishing; the lines
  are about phishing), `autoAnswered` (a remembered answer, a near copy, a dismissed campaign), Not sure, a reader's own
  move back with no admin answer (`releasedByUser`), promotional mail, and further copies of an email (the same `campaign`
  and answer count once). An undone answer is gone from the record. Read from the dashboard's cache (`cache.list` over the
  records of the last min(92, `RETENTION_DAYS`, `ANSWERS_LOG_DAYS`) days), whose slim record keeps, for an answered email only, every sign that counts as kind and
  points (`answerSigns`: weight above 0, or a measured `route-` sign; a sign without a kind as `other:<group>`), since the
  slim `signals` keep only those of 2 points or more. Read: the signs' kinds and points, `score`, `status`, `ai.probability`,
  `inside`/`classroomInside`/`shareInside`, `auth.dmarc`/`headerFrom`, `sender.domain`; never a subject, an address or a
  sign's words.
- **The answers log** (0.6.164, `src/answers-log.js`, Firestore `answers/{id}`): so that the proposal rests on the last
  `ANSWERS_LOG_DAYS` (Settings → Policy, 90 by default, 35 to 365) rather than the records' 35 days. One entry per
  answered email, id `sha256("spruce-answers-log|key|" + record key)` (32 hex digits), holding only what `answeredRows`
  reads: `a` (phishing / safe / spam), `at` (the answer's time: `undo.at`, else when written), `s` (`[{ k, w }]`, as
  `answerSigns`), `sc`, `st`, `ai` (the probability, 4 decimals), `kd` (`senderKind`, worked out when written: no domain
  kept), `c` (a one-way hash of `campaign || key`) and `v` (`ver`). Both stores keep it in step themselves: `saveRecord` of
  an answered record writes it; `updateRecord` with a patch touching `falseAlarm`, `spam`, `unclear`, `markedBy`,
  `autoAnswered`, `action` or `undo` writes it again from the merged record, or deletes it when the record is no longer an
  admin's answer (`answerOf`: not `markedBy`, `autoAnswered`, `unclear`, promotional). A failure is logged, never fails the
  answer. `purge(…, { answersBeforeMs })` deletes entries past the window (the hourly job; no TTL policy, so no
  `install.sh` change). `Service.seedAnswersLog` (the hourly job, once, `state/answersLogSeeded` keeps where it stopped)
  copies in the records answered before 0.6.164 that are still kept (`putAnswer(…, { onlyNew })`: an entry already
  written live stays). `answeredRows(records, { log })` adds each entry answered in the window whose record isn't among
  the records read (`kept`: the records' ids, answered or not, so an undone record's stale entry isn't counted), as a row
  (`asRecord`: `logKind` for the sender kind); copies count once by the campaign's hash for both. The proposal says what
  it rests on (`answers`, `days`, `recordDays`, `fromLog`, `oldestFromLog`).
- **Features:** an intercept; the AI score as log-odds (clipped to 1–99%), or "no AI score"; the sender kind (`senderKind`:
  inside; a personal free-mail domain, `isPersonalMailDomain`; a company, DMARC passing for the From domain's
  organization; otherwise unconfirmed), company the baseline; each sign seen on at least `MIN_SIGN` (10) answered emails
  (at most 40), present or not; the other signs' points summed into one feature.
- **Fit** (`fitLogistic`): logistic regression, L2 penalty `LAMBDA` = 1 (not on the intercept), classes weighted
  n / (2 × class count), Newton's method on sparse rows. Nothing at all below `MIN_CLASS` (30) answered Phishing and 30
  Safe.
- **Points:** coefficient ÷ b, where b is one of today's points in log-odds, from the same fit with today's `score` as
  one feature beside the AI and the sender kind (`scaleOf`). One proposed point is then the evidence one point carries
  today, so 3 and 5 keep their meaning. With b under 0.05, a fixed scale (5 points = log 19). Never below 0, rounded to
  half a point. Intervals: `BOOT` (200) bootstrap resamples, refitted from the fit's coefficients with the same scale,
  2.5th to 97.5th percentiles; "keep" when today's points are inside, else "raise" or "lower".
- **Expected effect** (`crossValidate`): 5 stratified folds; each held-out answered email judged with points fitted on
  the others (its signs with a proposal take the proposed points, the rest their own), by a simplification of
  `policy.decide` (`judgeRow`: moved from 5 points, a flag not from the points, or the AI at the move line from outside;
  suspicious from 3, not for a company Gmail confirmed with the AI under the suspicious line). Counts moved and at least
  suspicious, today and with the proposal, for Phishing and Safe.
- **The AI's line per sender kind** (`aiLines`, outside senders only; at least `MIN_KIND` (10) Phishing and 10 Safe with
  an AI score), by 5-fold cross-validation (stratified, seeded): in each fold, on its training part, the range of lines
  from the suspicious line to 99% with no more false alarms (Safe at or above it) and at least as many catches as today's
  line; the fold's line is the middle of that range (not its lowest edge, which sits right above a Safe answer), measured
  on the held-out part beside today's line. The proposal is the median of the folds' lines, rounded to a whole percent,
  with the held-out catches and false alarms of each fold's own line summed over the folds. A fold with no such line: "no line keeps today's
  catches without more false alarms" for that sender kind.
- **Kept** in `state/weightsProposal` (counts, sign kinds, points; no email, no address but the admin who asked); worked
  out again when the page asks and it is a day old, the AI lines, the version or `ANSWERS_LOG_DAYS` changed, or with **Work it out again**.
  The seeded resamples and folds give the same answer for the same answers. About a second for a few thousand answers.

## The same company's two domains

(0.6.56.) `ownership.js sameOwner(a, b)` proves two registrable domains the same company's, whichever company it is:
one's DMARC reports go to the other and the other publishes the RFC 7489 authorization (not a wildcard); every one of
one's name servers is under the other; both use the very same name servers (`sameOperatorNs` exact); both are registered
through corporate registrars to the very same, unredacted organization; or both report to the same account mailbox and
use corporate registrars. Kept in the shared cache like the brand answers. `network.js` drops a link-text mismatch
(`same-owner-link`, weight 0) when the sender is verified, one of the two domains is the sender's, the destination is clean
at Cloudflare and no share or storage site, and the two are proven; `analyze.js` leaves a Reply-To domain proven the
sender's company's out of the AI's input (`same-owner-reply-to`, weight 0), and gives the AI no identity line when
`establishedSenderInContext` accepted a brand's name as its issuer writing about its own product.

## Proven company domains

(0.6.46–0.6.48.) The brand list (`SENDER_NAME_BRANDS`, `vendor/spruce/shared.js`) keeps only each brand's main domain;
there is no other hand-kept company list. `src/intel/ownership.js` proves a domain a brand's from public records (name
servers, DMARC reporting, the registrant from RDAP or WHOIS, a corporate registrar), kept 60 days in the store
(refreshed after 50; no proof 7 days; a failure 6 hours). Every owned or likely answer is passed to
`src/intel/companies.js`, which keeps them for every instance (`state/provenDomains`, read at start and every 30
minutes) and loads them into the engine (`learnCompanyDomains`): owned counts everywhere, likely only for the link checks.
(0.6.107) Like every large shared list it is kept compressed in parts (below, "Shared state"), at most 5,000 domains,
the oldest dropped first; a dropped domain is proven again when it next matters.

## The allow lists' 30-day check

(0.6.30, `src/allowwatch.js`.) The hourly job looks up the domains on the allow lists that are due (never looked up, or
30 days since; at most 20 a run): the registry's record (`record` in `src/intel/rdap.js`: registered, expires, registrar,
name servers) and the reputation services (Cloudflare, the phishing lists, Spamhaus's DBL). The first look is a
snapshot; each later one is compared with it (`compareSnapshots`). Registered again, expired, gone, blocked or listed:
suspended (state `allowWatch`); a new registrar or all name servers new: flagged only. Either is noted in Activity (an
alert), emailed into every admin's Inbox (`adminMail`, as the weekly summary is) and shown on Today and Settings →
Allowlist. While suspended, `allowedNow`, `allowLinkDomainsNow`, `brandSenderSet` and `spamKept` treat the domain as not
listed, and each email from it is tagged (`allowSuspended`). "Still trusted" (`resolveAllowReview`) takes a new snapshot
and can answer the tagged emails as false alarms.

## Landing pages

(0.6.161) Settings → Policy → Landing page (`landingPage`, `LANDING_PAGE`; off by default; needs Follow links on:
`src/intel/landing.js`, wired by `pipeline.js linkFollower()` as `ctx.follow.landing`). After `followLinks` (analyze.js)
has followed a link of an outside email through its redirects (only links follow.js tried: `j.followTried`), the page
where it ends is asked for once, beside the network lookups (`readLandings`, at most 3 pages an email, at once). (0.6.163)
And a link follow.js refused at its first step only for its sign-in words (`ctx.follow.signInOnly`, below; nothing was
followed): its own address, read as a sign-in address.

- **What is fetched:** one GET of the final address, with tracking codes and any query value holding an email address left
  out (`sendable`), a fixed User-Agent (`Mozilla/5.0 (compatible; page-check)`), no cookies, no Referer, no keep-alive
  agent; at most 5 s in all (`PAGE_MS`) and 512 KB of a web page's text (`LANDING_MAX`); only `text/html` and XHTML are
  read, anything else is closed at its headers. http(s) on ports 80 and 443 only, never an address written as numbers or
  with a user name; each host's addresses are checked as the connection is made (follow.js `checkedLookup`): private,
  loopback, link-local and reserved addresses are refused. Only an address follow.js would request in `all` mode
  (`follower.eligible`): never unsubscribe, sign-in, password-reset or one-time links (`isSingleUseToken`), mailing
  services' click tracking, a verified sender's own links, the organization's or a big brand's sites. Never for Trusted
  senders or mail from inside.
- **Tracker links** (0.6.219): analyze.js `followLinks` also chooses a link flagged dangerous only because its text shows
  another site while it goes to a mail service's click tracker (`trackerMismatch`: a known tracker, or the email's
  third-party DKIM signer, `mailers.js sendingService`), at most `TRACKER_PER_EMAIL` (2) an email, only in `all` mode, and
  asks follow.js with `o.tracker` (which lifts only the click-tracking refusal). When it ends somewhere, the link's
  severity and reason are worked out again from its text and the destination, so network.js no longer softens it; the
  record's `followed.tracker` and the links-followed line say so.
- **The sign-in exception** (0.6.163, the maintainer's decision "Read only"): follow.js `refusal(url, text, o)` says why an
  address isn't requested: `null` (it may be), `'refused'`, or `'sign-in-words'` when the single-use rule refused it only
  for its sign-in words (`signInWordsOnly`: a host or path word login, log-in, signin, sign-in, verify, verification,
  validate or auth, or the link text's "log in", "sign in", "verify", and its address without query and fragment, those
  words taken out, no longer single-use). Every other refusal (private addresses, ports, click tracking, your own or a big
  brand's sites, a verified sender's own links, reset, password, one-time, unsubscribe, invite words, token parameters
  with no sign-in word) applies as before; `eligible()` is `refusal() === null`, so Follow links' own redirect following is
  unchanged and never follows such a link. landing.js `access()` reads a `'sign-in-words'` address with its query string
  and fragment removed (`signInAddress`), and refuses it when its path still looks like it carries a token
  (`tokenLikePath`: a segment of 20+ characters that looks random, hex or mixed letters and digits with high entropy and
  no word-like parts; a JWT-like `a.b.c`; reset, magic, token, otp, one-time, confirm…, unsubscribe, activate…, invite…,
  approve…, oauth…; a callback or authorize segment with an id). One GET, no redirect followed (an HTTP redirect is
  recorded as `redirect: true` with `redirectHost`, its target's host only), every other limit. The answer carries
  `signInWordsException: true` (its own cache key). `pipeline.js linkFollower()` gives `signInOnly(u, t)` (the setting's
  own mode: in Short links only, a non-short link is refused for that, not its words) only with Landing page on.
- **What never is:** its scripts (nothing runs), its forms (none sent), its pictures, scripts, style sheets, frames, links
  or redirects (nothing else on it is requested; a redirect is only noted).
- **What is read** (htmlparser2, in memory; `parsePage`): a password field; a form whose action is on another registrable
  domain than the page's (`formElsewhere`); the brand the page names (its title, site name, first headings or a picture's
  alt text, by the engine's `displayNameBrand`) and whether the site is that brand's (`senderDomainOwnedBy`: `yes`; its
  name under another ending: `unsure`; else `no`); a sign-in look (an email or user field with a password field or "sign
  in"/"log in", or "verify your account"); a meta refresh or a script setting the location (`redirect`, a hint); a parked,
  for-sale or error page (an HTTP error, "not found", "account suspended").
- **What is kept:** `{ host, status, password, formElsewhere, brand, brandOwner, signIn, parked, redirect }` (0.6.163: and
  `redirectHost`, `signInWordsException` when so; on the record, not in the retraining export), a day, in
  memory and the shared store (`cache/landing|<hash of host and path>`; a failure 30 minutes), so a campaign's copies cost
  one request. Nothing of the page's text, title or address beyond its host. At most 600 pages an hour per instance, 60 to
  one site. Each page read from the network adds to the day's counter `landingRead` (Health → Model health, Settings → About).
- **Signs, measured:** `landing-password-not-brand` (a password field under a brand's name on a site that isn't the brand's)
  and `landing-signin-form-elsewhere` (a sign-in page whose form sends to another site), and (0.6.235) `landing-paste-command` (a
  "paste this command" page: a script copying a command to the clipboard, or steps to paste into the Run box) and
  `landing-captcha` (a CAPTCHA in front of a page that isn't a brand's own; the page's `captcha` and `pasteCommand` facts), weight 0, added after the verdict
  (`landingSigns`): shown on the email, counted in Health → Model health, Signs on false alarms and Proposed weights (as the
  route signs of 0.6.145: `/^(route|landing)-/`), never in a near copy's carried Safe (false alarm) (`near-copy.js signKindsOf`).
  No email is judged differently: the checks level stays.

## The sender's mail records

(0.6.162) For every email from outside (never Trusted senders or mail from inside), `analyze.js` asks `ctx.mailRecords`
(`pipeline.js mailRecordsReader`, `src/intel/mailrecords.js`) beside the network checks, at most 4 s (`MAIL_RECORDS_WAIT_MS`;
unknown after that):

- **MX** (`mailOf`): the sender's domain and up to 2 Reply-To domains that differ from it (never the organization's own).
  MX records (`mx`); with none, an A or AAAA record (`address`: RFC 5321's implicit MX); a "null MX" (`0 .`, RFC 7505:
  `null-mx`), nothing (`none`) or no such domain (`nxdomain`) can't receive mail.
- **BIMI** (`bimiOf`), only when Gmail's DMARC passed for the sender: `default._bimi.<domain>` TXT, else its organizational
  domain's; `v=BIMI1` with an https `l=` (a logo) or `a=` (a Verified Mark Certificate; `l=` and `a=` both empty is a
  declination); and `_dmarc.<domain>` (else the organizational domain's `sp=`, then `p=`): `enforced` when p=quarantine or
  p=reject with no `pct` below 100 and not DMARCbis's testing mode (`t=y`, 0.6.183), as BIMI requires. (0.6.183) For a
  subdomain sender, `_dmarc.<organizational domain>` is always read too: its own `p=` must be at enforcement the same way
  and its `sp=` not `none`, whether or not the subdomain has a record of its own (`org` names that domain). The logo and
  the certificate are never fetched or validated.
- **Kept:** each answer a day per domain (memory, and the shared store: `cache/mx|…`, `cache/bimi|…`, keyed by a hash), a
  failure 30 minutes; one lookup at a time per domain; at most 3,000 domains an hour per instance. Through
  `src/intel/http.js` (3 s per request at most, 8 at a time to cloudflare-dns.com, backing off when it is busy).
- **Signs, measured** (`mailRecordSigns`, added after the verdict, weight 0): `sender-no-mx` (the sender's or a Reply-To
  domain exists but can't receive mail; one sign naming both; not for a domain that doesn't exist, which the engine's
  `sender-domain-missing` already counts) and `bimi-vmc` (a certificate and DMARC at enforcement). Shown on the email,
  counted in Health → Model health, Signs on false alarms and Proposed weights (the measured kinds:
  `/^(route-|landing-|bimi-vmc$|sender-no-mx$)/`), never in a near copy's carried Safe (false alarm) (`near-copy.js signKindsOf`).
- **On the record:** `mailRecords` (`cleanMailRecords`: `{ sender: { domain, mail, why }, replyTo: [..], bimi: { domain, record,
  vmc, dmarc, enforced } }`; the email's page shows it), and `aiFacts5.senderMx`. No email is judged differently: the
  checks level stays (analyze.js's plumbing recorded as cosmetic).

## Facts recorded for a future input format (not read by the model today)

(0.6.161) The model's input format is fixed (`vendor/spruce/ai.js modelInputParts`, format 4) and changes only with a new
model. So that the next model can learn from more than format 4 says, each recorded email keeps `aiFacts5`
(`src/context-facts.js facts5Of`, cleaned by `cleanFacts5`; `rec.aiFacts5`), as it was on arrival, and the retraining
export gives it (`facts.aiFacts5`). It is not part of `aiFacts`, so the model's input is the same with or without it; (0.6.283) except its `dmarcUsual` and `gapSigns`, which input format 6 (phish-tiny 0.34.0) reads: `analyze.js` gives the same values in `aiFacts.extra`.

| Part | What it is | Unknown (`null`) when |
|---|---|---|
| `landing` | up to 3 landing pages (above): `{ host, status, password, formElsewhere, brand, brandOwner, signIn, parked, redirect }` | no page was read (the setting off, mail from inside or Trusted senders) |
| `route` | `{ unrelatedServer, resentCopy, oldSignature, serverListed, listedTrainable }`: the route checks of 0.6.145 (the delivering server not the sender's nor in its SPF, a signed email re-sent to others, a signature days old, the server on a list; `listedTrainable`: on a list other than Spamhaus, abuse.ch or Lumu) | Gmail's record of the delivering server wasn't read, or the mail is from inside |
| `linkSitesNew` | up to 5 `{ site, first }`: each link site (registrable domain; never the organization's own, a big brand's or a free-mail service's) and whether no earlier email to the organization in the re-check window had it (`pipeline.js linkSitesNew`: one query of the re-check index, `seen.ix`, a site; the index holds the sender's and Reply-To domains too, so a site seen only as a sender counts as seen) | re-checking is off, the store can't say, or promotional mail |
| `senderMx` | (0.6.162) whether the sender's domain can receive mail: MX, or an address (A or AAAA) as the implicit MX; `false` for a null MX, none, or a domain that doesn't exist (the sender's mail records, below) | mail from inside or Trusted senders, or the lookup failed or took too long |
| `history` | (0.6.245) the sender's history as known when judged (`context-facts.js historyRecordOf`), whether or not the AI was given it: `given` (the history the AI read) and its `source` (`service` or `gmail`); `service`, the service's own history, also for a sender first seen in the learning period (`sinceInstall`: then only as old as the install; the AI is given it, since 0.6.285, only when Gmail confirmed the sender and its mailbox couldn't be asked, never as "first"); `gmail`, what the reader's mailbox said when asked, and `readerWrote`; `missing`, why the AI got none (`inside`, `no-sender`, `unverified`, `learning`, `unknown`). Each history is `{ first }` or `{ days, emails, activeDays, safe, phish, breaks }` | never: recorded for every judged email (its parts `null` when unknown) |
| `selfName` | (0.6.245) the sender is a verified personal account under the reader's own name (`analyze.js` self-personal) | mail from inside, or a platform's notification |

A history is a fact, never a verdict: an account taken over writes from the same long, clean history, so a model trained
on it is trained on taken-over twins too (TinyPhishLLM_Private_Training's generator, `--known-pairs`). Health →
Performance counts how often the AI was given one (`hist_given_<service|gmail>`, `hist_missing_<reason>`).

The export keeps the same, with the organization's domains replaced (`[OUR-DOMAIN]`), without `listedTrainable`, and
`route.serverListed` only when a list whose terms allow training has the server (`null` when only Spamhaus, abuse.ch or
Lumu do: their data is never exported for retraining). Nothing in it is content.

## Optional services

(0.6.272) **Ask the docs** (`src/ask.js`, off by default; no key: the service's own account with Vertex AI User): `POST
/api/ask` ranks every section of the Help docs, the README, the roadmap and the changelog (`rankSections` in
`src/help-search.js`: BM25 over the words of the question, common words left out, a heading's words counting more, the
changelogs weighted less), sends the best (up to 8, about 32,000 characters, long sections cut to their matching
paragraphs) with the question and the last 4 turns to `generateContent` of the model set (default `gemini-3.5-flash-lite`,
`global`), told to answer from them only and cite them as [n]. `state/askDocs`: the settings (on, model, location,
monthly and daily limits, prices); `state/askUsage`: the month's and the day's questions, tokens and estimated cost
(UTC), nothing of the questions. A question whose worst cost (its prompt and the longest answer allowed) would pass a
limit is refused (HTTP 429). Moderators may ask (`GET /api/ask/state`, `POST /api/ask`); the settings are admins'.

All the others are off by default, each turned on on its own Settings page with a key kept in Secret Manager:

- **Google Safe Browsing, Update API v4** (0.6.140, `src/intel/sbupdate.js`): Google's lists for phishing, malware,
  unwanted software and harmful apps (each for any platform, of addresses), as hash prefixes, kept in the store
  (`blobs/sbl_<type>_<platform>`, shared by every instance; `state/sbLists`: which lists, their state, the last update) and
  in each instance's memory (a sorted Uint32Array of the 4-byte prefixes, a Set of the few longer ones; at most 2^20 a
  list). `sbListsStep` (pipeline.js) asks Google what changed at most every 30 minutes (or Google's wait), first in the
  hourly job (so its re-checks use the new copy) and after Gmail notifications; only a list that changed is written, and
  a list that doesn't match Google's checksum is cleared and downloaded whole. Each instance looks for a newer copy every
  5 minutes. A link is put in Google's form (its published rules: escapes undone and redone, the host lowercased, an IPv4
  in any form as four numbers, `/../` resolved, no port or user) and up to 30 host-and-path expressions are hashed and
  looked for. No prefix (almost every link): clean, nothing sent. A prefix: `fullHashes:find` with the 4 bytes, and the
  link is listed only if one of the full hashes Google returns is its own (kept as long as Google says). The copy is used
  while every list is there and it was updated within 6 hours; otherwise the Lookup API below, as before.
- **Google Safe Browsing** (Lookup API v4): link addresses (no `#` part; one-time links without their query),
  the key in a header. Free for non-commercial use. (0.6.54) To spare its daily quota, answers are kept in the shared
  store (`cache`, a listed link a day, a clean one 2 hours (30 minutes before 0.6.139); under a one-way hash of the
  address, never the address), so an update, a restart or another instance doesn't ask again; copies arriving together
  share one lookup, and the addresses asked within 500 ms of each other (50 ms before 0.6.139) go in one request (up to
  500). A re-check after an update uses a clean answer up to 3 days old (6 hours before 0.6.139). (0.6.139) Google
  answering 429 (the quota used up) pauses every lookup, for every instance (`cache/sbpause`), until the quota resets:
  midnight Pacific time for the daily one, 2 minutes for a per-minute one; the links are "not checked" meanwhile.
- **Spamhaus** (the free Data Query Service): the DBL and ZRD, by DNS, `<name>.<key>.dbl.dq.spamhaus.net`,
  through Cloud Run's resolver; at most `SPAMHAUS_DAILY_MAX` lookups a day for every instance together, each
  name once an hour; a refused lookup asked again (a new key takes up to an hour to sync across Spamhaus's
  servers).
- **abuse.ch**: URLhaus's 30-day export (0.6.231: downloaded once in parts, one an hour, as abuse.ch sends its 31 MB slowly; then the API's 1,000 newest every 4 hours, older than 30 days dropped, a gap downloading the export in parts again; 0.6.240: the API every hour, a gap filled from the export in the background while the API keeps the list current, a newer version of the export continued from the same place, never started again: `createUrlhausPull` in src/intel/abusech.js), ThreatFox's last 7 days (its domains, links and, since 0.6.145, server addresses) and, since 0.6.217, MalwareBazaar's recent files (the SHA-256 fingerprints of the past 48 hours' malware, matched against attached files), downloaded daily like the phishing lists.
- **FTC reported numbers** (0.6.199, `src/intel/ftc.js`): with an api.data.gov key saved, the hourly job
  (`pipeline.js ftcStep`, up to 20 seconds a run) downloads the FTC's Do Not Call complaints of each past day
  (`GET https://api.ftc.gov/v0/dnc-complaints?created_date=…&items_per_page=50&offset=…`), the most recent incomplete day
  first, continuing where the last run stopped. Only valid 10-digit company numbers and their counts are kept (state
  `ftc-YYYY-MM-DD`: `s` "number:count,…", `offset`, `done`); days older than 30 are deleted. Each instance reads the 30
  days into memory every 3 hours; `phoneContext` (`src/engine/phones.js`) asks it for the numbers a callback email gives.
  **FCC reported numbers** (0.6.199, `src/intel/fcc.js`): once a day (20 hours; a failure 3 hours later), one request to
  the FCC's open data (`vakf-fz8e`, `$select=advertiser_business_phone_number, count(*)`, `$group` by number, issue dates
  of the last 30 days), kept as `fccNumbers` (`s` "number:count,…", at most 20,000 numbers; about 70 KB); read into memory
  every 3 hours. `pipeline.js reportedLookup` gives the callback check both lists: { ftc, fcc, count, days }.
  **Known phone numbers** (state `knownPhones`, number → { label, by, at }; `GET/POST /api/known-phones`, admins only;
  in the settings backup's Sender lists) and the built-in `KNOWN` list make the callback signs count 0 when every number
  an email gives is known. **Learned numbers** (state `learnedPhones`, "number@domain" → { number, domain, by, at, key };
  `pipeline.js learnPhones` on a safe answer, `unlearnPhonesOf` on Phishing or Spam, Undo through `undo.phones`; at most
  1,000): `phones.js learnablePhones` allows only toll-free numbers of a `callback-numbers` sign, from an outside domain
  with DMARC passing (`standing.js senderDomain`: no personal providers, not your own), not a platform or payment service,
  not reported to the FTC. `phoneContext` counts one as known only when the email's sender is confirmed and its domain is
  the one it was learned from.
  (0.6.267) **Learned from a company's own mail** (`pipeline.js notePhoneSightings`, `notePhoneFlag`, `flushPhones`,
  `blockPhonesOf`): a clean email (decision none or promotional, not moved by an earlier try or put back by its reader) from
  the same kind of sender notes the toll-free numbers its subject and visible text give (not known, not learned for that
  domain, not reported), once a day each, buffered and written with the statistics flush to state `phoneSightings`
  ({ seen: "number@domain" → { number, domain, days[], first, last }, blocked: domain or id → until, or true }, at most 3,000
  being counted). On 3 different days at least 7 days apart it is learned (`learnedPhones` with `from: 'mail'`, `by: 'its
  own mail'`, `days`, `since`) and an Activity event says so. A flagged email from the domain starts its count over; a
  Phishing or Spam answer on its email takes off its mail-learned numbers and blocks it for 30 days; an admin's Remove of a
  mail-learned number blocks that number@domain for good. Instances may race on the state: the loss is a day's sighting,
  which only delays learning.
- **Lumu** (0.6.132): the district's open Lumu Defender incidents (`POST /api/secops/incidents/open`, every page), at most
  every 10 minutes for the installation: after a Gmail notification and with the hourly job (`pipeline.js lumuStep`; no
  Scheduler job of its own). The domains of phishing, malware, C2C, DGA and mining incidents become a list; what a fetch
  adds (the first fetch too) is looked for in delivered mail, and the first re-checks run at once.
  (0.6.170) **History** (`src/intel/lumu-history.js`, state `lumuHistory`): every domain and server address an incident named
  (its `adversary` and `network-location` offenders; never a `network-endpoint`, the district's own device) is kept after
  the incident closes, until an admin removes it (Settings → Threat feeds → Lumu → History; `POST /api/lumu/history`, with the project ID);
  the lists are the history less what was removed. A removed entry comes back only with an incident it wasn't removed with
  (noted in Activity). Once, the last 175 days' incidents, open and closed, are asked for too (`POST
  /api/secops/incidents/all`, 30-day windows: Lumu answers at most 31 days per question and 180 days back), so what closed
  before the history existed is kept. **Headers** (`src/engine/header-intel.js`): Lumu's lists are matched against every
  domain and server address in an email's headers (Reply-To, Sender, Return-Path, envelope-from, DKIM d=, Message-ID,
  every Received hop's names and addresses, X-Originating-IP and the like, List-Unsubscribe): the sign `lumu-header`
  (5). The re-check index (`src/recheck.js`) keeps the headers' domains and server addresses too, so a domain or address
  Lumu names later finds delivered mail that has it there.
- **Link clicks**: Gmail's log events, as an admin with the Reports privilege.

Their data is never exported for retraining: their terms don't allow it to train an AI model.

## Security

- **Who can reach what.** The dashboard (`spruce-admin`) is behind Identity-Aware Proxy, and the server checks
  every request's signed IAP header against `ADMIN_EMAILS` and `ADMIN_GROUP` too (`MODERATOR_GROUP`: the review
  pages' routes only, `MODERATOR_ROUTES` in `src/server.js`). The worker is private: only
  `spruce-invoker`'s OIDC tokens (Pub/Sub, Cloud Scheduler) are accepted, their audience and account checked.
- **No key files.** Domain-wide delegation tokens are signed by IAM (`iamcredentials.signJwt`) for
  `spruce-delegate`, last an hour and stay in memory.
- **Changes need the project ID.** Every policy change, key, mark or update asks for the Google Cloud project
  ID (and enforce mode, or letting the AI alone move inside mail, a ticked agreement). Each wrong answer is
  noted (never what was typed); five lock the admin out for 10 minutes and are an alert.
- **The dashboard can't deploy.** Settings → Update only starts the fixed `spruce-update` job, which builds
  an approved commit of the installation's release repository (`RELEASES_REPO`) and checks it again. (0.6.9) An
  admin can change that repository on the dashboard (Settings → Update → Repositories): the job's steps stay fixed and
  read it from the update request; the change needs the project ID, a ticked box and the admin's own address, and is
  an alert, because the release repository decides what code an update installs.
- **A private release repository** (0.6.247, `src/release-token.js`): a read-only GitHub token in Secret Manager
  (`spruce-releases-token`). `spruce-run` may read, add and destroy versions of that secret (the page's Replace and
  Remove); `spruce-updater` may only read it (the build's download). The dashboard sends it to `api.github.com` only;
  the build gives it to git in its environment for `github.com` only and deletes the file after the download.
  Firestore holds only `state/releasesTokenKey` (saved, version, by, at) and `state/releasesTokenExpiry`. Replacing it
  needs the project ID and is an alert; so are its expiry (14 and 3 days before, and after) and GitHub refusing it,
  each once per token.
- **The page itself:** a strict Content Security Policy (no inline scripts, nothing from elsewhere), no
  framing, `no-store`; every change is a POST with a custom header, which a page on another site can't send.
- **Little kept.** No email bodies or attachments; subjects and the AI's quotes can be turned off; senders as
  hashes; secrets only in Secret Manager.

## Why these choices

- **After delivery (Gmail API), not in the mail path.** Nothing in mail routing changes, so the service
  can't delay or lose mail. The cost is a few seconds in which a new email is visible before it's moved.
  Real admin quarantine needs an inbound gateway; Google offers no API that puts messages there.
- **Two services, one image.** Pub/Sub and Scheduler can't sign in through Identity-Aware Proxy. So the
  worker is private (only `spruce-invoker` may call it) and has no dashboard, and the dashboard has no
  worker routes. The dashboard's "Read the directory again now" doesn't call the worker either: it asks
  Cloud Scheduler to run the daily `spruce-renew-watches` job at once (`src/scheduler.js`), which calls
  the worker as every day.
- **Updates from the dashboard, without giving it the right to deploy.** Settings → Update only records
  the request (a version and its exact commit) and runs the `spruce-update` job, whose build install.sh
  fixed. The build runs as `spruce-updater`, downloads the release repository the request names (else
  `settings.env`'s), takes its steps from there, passes the model repository to the image build, and checks
  everything again before building: a recent request, a commit on the release repository's main branch
  with that version, newer than what runs, and no higher `installLevel` than the one installed. So a
  dashboard admin, or someone who took over a dashboard session, can at most install an approved
  version that is newer, never their own code. A version that changes the installation (roles, jobs,
  settings) still needs `install.sh`, run by someone who can change the project.
- **The checks and the model, run as written for the browser.** `vendor/spruce/` began as the
  S.P.R.U.C.E+ extension's code; since 0.4.0 it is this project's own (changed here, with tests). It
  runs in a separate JavaScript context with a small stand-in for the browser, as the extension's own
  unit tests ran it.
- **No key files.** `spruce-run` asks IAM to sign each delegation token for `spruce-delegate`
  (`iamcredentials.signJwt`). Tokens last an hour and are kept in memory.
- **Safe to repeat.** Pub/Sub delivers at least once, and Gmail often sends several notifications for
  one email.
  - **One instance at a time judges a message.** It claims the message ID in Firestore first, and marks
    it done afterwards. A claim left by an instance that stopped is taken over after 5 minutes.
  - **A failed check is tried again, 3 times in all.** Until every message in a mailbox's notification is
    done, the mailbox's sync position stays where it was. The worker answers Pub/Sub with 503, and Pub/Sub
    delivers the notification again 30 s to 10 min later. After the third failed try the message is
    left where it is, with an alert, and the mailbox moves on.
  - **A Gmail call is tried again inside the check first** (`src/gmail/client.js`): busy answers after 1 s and 2 s, a
    read that hasn't started answering after 8 s (later tries 20 s), a write after 20 s. Since 0.6.239 the email's
    download has 20 s of its own once Gmail has started answering, and a stalled download is tried again like a hang.
  - **(0.6.241) Copies of one email from inside download their body once per instance** (`src/gmail/copy-bodies.js`): a
    district-wide email reaches hundreds of mailboxes at once. After an instance downloads one copy whole, another copy's
    headers are read alone (Gmail's `format=metadata`), and when they show the same signed body (Gmail's own topmost
    Authentication-Results with one DKIM pass for the copy's single DKIM-Signature, by one of the organization's domains,
    no `l=`; From inside; the same `bh=`, Message-ID, Content-Type and Content-Transfer-Encoding), the body kept in memory
    is put after them. The body was hashed when kept, so it is the one `bh=` names. Each copy is then judged on its own,
    exactly as if downloaded whole: no verdict is shared. Bodies of at least 32 KB, kept 20 minutes, at most 16 and 48 MB,
    in memory only; headers are read first only while one is kept. Outside bulk mail (a copy made for each reader) never
    matches. `COPY_BODIES=off` turns it off; a day's count of saved downloads is kept as the statistic `copyBodyReused`, shown on Health → Resources (0.6.242).
    (0.6.252) Headers are read first only while tries are left: 25 after a body is kept, 25 more after each copy found
    (`TRIES` in `src/gmail/copy-bodies.js`); bodies kept are counted as `copyBodyKept`.
  - **Health → Performance** (0.6.243, `src/dashboard/performance.js`, `GET /api/performance?days=7|14|35`; 0.6.250: its
    `about` says what the numbers were taken with, for the page's Download JSON): day counters written by the
    pipeline: `lat_0`…`lat_9` (arrival to verdict, `latBand`), `gmailTrouble_<hang|download|busy>` (the Gmail client's
    `onTrouble`), `checkFailed`/`checkGaveUp` (processMessage), `copyHeadersWasted`, (0.6.245) `hist_given_<service|gmail>` and `hist_missing_<reason>` (readAndJudge, from `aiFacts5.history`), and `reuse_<lookup>_<memory|store|fresh>`
    from `timing.note`'s source through `timing.setSink`, only inside `timing.counted` (an email's check or re-check), so an
    export or a dashboard page counts nothing. The threat lists' matches are read from the records' signs and links by
    each list's name; (0.6.292) with the domains each matched (`matchedDomains`: the sender's domain for a `sender-…` sign,
    the sites the `dangerous-links` sign names, the delivering server's name for a `route-…` sign; at most `LIST_DOMAINS_MAX`,
    false alarms first), as `lists[].domains`. (0.6.253) By hour of the day (`hourIn`, the organization's time zone): `lh_HH`, `lh2_HH`, `lh5_HH`
    (emails timed, over 2 and over 5 minutes, `countHour` in processMessage), `ws_HH` (a worker instance ready), `pw_HH`
    and `pr_HH` (notifications the startup ramp held, or answered "later"): `latency.hours` and `latency.dayHours`.
  - **A new worker gets ready before it takes email** (0.6.253). `server.js` starts the worker not ready (`warming`):
    `/healthz` answers 503, and Cloud Run's startup probe (`install.sh` and `cloud-update.sh`: `httpGet.path=/healthz`, every
    2 s, 45 tries) sends it nothing, until `Service.warm` has read the threat lists, the Safe Browsing and Tranco lists, the
    AI model and, by judging one made-up email from inside with `checkPasted`, the shared settings the first emails need
    (`WARM_MAX_MS`, a minute at most; a failure is ignored). Then `setReady`, and the startup ramp counts from there. Over
    the ramp's limit a notification waits for a place up to `RAMP_WAIT_MS` (20 s, first come first served; the limit rising
    with age is looked at every half second) before the 503: every 503 makes Pub/Sub pause deliveries to the whole
    subscription (0.1 to 60 s) and backs the refused one off further (up to the subscription's 600 s).
  - **A move whose record failed isn't lost.** Just before moving, the email's claim is marked (`noteMoving`, 0.6.266; if
    that can't be written, nothing is moved); the next try sees the mark (or, while it is on, the service's own
    `SPRUCE/Moved` label) on an email no longer in the Inbox, and writes the record without moving it again.
  - **The sync position only moves forward,** whichever notification finishes last. History is read
    4,000 messages at a time; a longer backlog is read in parts, never skipped.
- **Brakes for a whole district** (`brakes` in `src/pipeline.js`). A move first passes:
  - **an admin's decision on the campaign** (a false alarm: not moved; confirmed: moved);
  - **the campaign pause**, for weak evidence only (no outside confirmation): past `CAMPAIGN_HOLD_AFTER`
    copies of one campaign, moving the rest pauses. Strong evidence never pauses;
  - **the domain-wide brake**, a last resort: a slot is reserved in the hour's count before each move, in
    up to 32 Firestore shards whose limits add up to the limit exactly.

  Copies not moved meanwhile stay in the Inbox like any other email, recorded as "would move" (`held` on
  the record), and can be moved later: on **Resume, and move those to Spam**, or when the campaign is
  confirmed (`moveHeld`). A single recorded email an admin confirms as phishing on Review (or its own
  page) is moved the same way (`moveRecord`), in enforce mode only and only while it is still in the
  Inbox: the service's rules never move a suspicious email, an admin's decision can. Nothing is ever
  withheld from a mailbox. The counters are spread so one busy
  campaign doesn't make every move wait for one Firestore document; the daily stats are spread too.
- **Alerts.** An alert is a problem the admins are emailed about (0.5.28; docs/ALERTS.md says what each means
  and what to do). The service logs each one as a
  structured line (`spruceAlert`, `message`) and adds it to Activity → Alerts; Cloud Monitoring emails them,
  and any failed Cloud Scheduler job, to `ALERT_EMAIL` (log-based alert policies made by `deploy/install.sh`).
  They are: a phishing list that missed its download; Cloudflare Security or Safe Browsing whose every
  lookup failed for 30 minutes, or Google refusing the Safe Browsing key; the AI model not working in the
  worker; Gmail refusing the service (domain-wide delegation removed), an email left unchecked after three
  tries, or 25 errors in an hour (0.5.29); missed changes (Gmail's history ran out) 10 times in 24 hours, or 3
  times in 7 days for one mailbox (0.5.31; `GAPS_ALERT_DAY`, `GAPS_ALERT_MAILBOX`); an admin's account locked after five wrong project IDs (0.5.29); no notification from Gmail for `QUIET_HOURS`, or watches about to end; the directory not readable;
  the brake; a campaign whose moving paused, a large campaign, a mass share from one outside account; a
  user taking a flagged email out of Spam or into the Inbox; an update from the dashboard that failed or
  never finished; an approved version that needs a manual install. A problem that lasts is emailed at most
  once a day. An admin's own change (a policy change, an update started, a Safe Browsing key) is not an
  alert: it is noted in Activity → What admins did, and not emailed. With `PUBSUB_BACKLOG_ALERT=on` (off by
  default: Google charges for it), Cloud Monitoring also emails when Gmail's notifications wait in Pub/Sub over
  30 minutes.
- **Audit trail (0.5.29).** Activity is kept `AUDIT_DAYS` (a year by default), apart from the email records;
  admins' downloads of the email list or of Activity, their first visit to the dashboard each day, and every
  wrong project ID or email address (what it was for and which try, never what was typed; 0.5.30) are
  noted too. `GET /api/activity` takes any period kept, a kind and words to look for; `/api/activity.csv`
  downloads it (noted). With `AUDIT_LOG=on` (off by default) each entry is also a structured log line
  (`spruceAudit`), which a sink routes to the log bucket `spruce-audit`, kept `AUDIT_LOG_DAYS`. The hourly `spruce-sync-feeds` job runs a
  health check: no notification from Gmail for `QUIET_HOURS`, or watches about to end. It also downloads
  the phishing lists once a day, and a list whose download failed again 3 hours later
  (`state/feedHealth` keeps each list's last download); a list that newly fails, and once a day one that
  keeps failing, is an alert (`list-download`), on Today until it downloads again, and on Settings →
  About, whose Re-check (`POST /api/lists/recheck`) downloads it at once.
- **Mail that skipped the checks.** An email the user moves into the Inbox that the service never
  checked (it went to Spam first) is checked when its Inbox label shows in the history, and never moved.
  After a gap in a mailbox's history, its Inbox since the last notification is checked in batches of 25
  with the next notifications.
- **The weekly summary** (`src/digest.js`; off until an admin turns it on in Settings → Weekly summary) is put straight into
  each admin's Inbox with the Gmail API's `messages.insert`, which the `gmail.modify` scope already allows.
  Nothing is sent, nothing leaves Google, and no mailbox or new permission is needed. The hourly job sends
  it on Monday from 7 AM in `TIME_ZONE`, once a week whichever instance runs. The service never judges its
  own summary: it is marked as seen, and has the `X-SPRUCE-Summary` header with no `Received:` header,
  which mail from outside always has.
- **Settings → Backup** (`src/settings-backup.js`, 0.6.72). The export reads the saved settings: the policy's effective
  values, the Sender lists' state documents (`spamSenders`, `spamSendersRemoved`, `brandSenders`, `confirmedDomains`,
  `provenDomains`, `promoKept`, `spamRescued`), `rememberedSafe`, `phishTraining`, the marked entries of
  `lookalikeWatch`, and the switches' on or off. With the API keys ticked (project ID typed), the keys are read from
  Secret Manager and written only encrypted: AES-256-GCM, the key from scrypt (N 2^15, r 8, p 1) of the admin's
  passphrase and a random salt; the passphrase isn't kept. The import parses and checks the file (format, every section's
  shape, at most 50,000 entries and 900 KB a document), previews each section's changes, and applies the ticked ones:
  the keys through each key's own save (tested with its service), the policy through `setPolicy` (the Policy page's
  checks; a change that page asks to be agreed to is never made: `GATED`), the lists by replacing their documents,
  (0.6.173) each entry the file adds or changes checked as its list's page checks it (`checkedState`: a DMARC exception
  only for an outside address with a readable proof, its `shared` worked out again; no company, proven or trusted domain
  of your own or of a personal mail provider; dates never later than now; each list's cap) and left out otherwise, the
  switches through their own setters. Then the instance's caches of saved settings are forgotten; the others read
  them again within a minute. Each import and each export with keys is an alert.
- **The retraining export** (`src/training.js`; off until an admin allows it in Settings → Backup & retraining). The emails an
  admin marked are read from Gmail when an admin downloads them: one per campaign, the newest copy still
  in a mailbox. Each is judged again as on arrival, with `analyze(..., { keepAiFacts: true })`, to get
  what the model read. It is then written in the model's training format (`{ name, label, note, facts }`,
  as in TinyPhishLLM_Private_Training's `training/data/extra/`), with the people taken out:
  - the headers' names (`mime.readMessage`'s `people`);
  - titles, greetings and sign-offs;
  - the organization's domains;
  - the model's own redaction (`redactForAi`, `maskRecipient` from `vendor/spruce/ai.js`).

  Other possible names are marked ⟦like this⟧: common names (`src/names.js`) and words the model's
  vocabulary doesn't have, when they start a sentence; most capitalized words in the middle of one.
  Nothing is stored or counted. `tools/check-training-file.js` refuses a file with leftovers, and
  `docs/RETRAINING.md` covers the rest.
- **The policy, changed on the dashboard** (Settings → Policy, Settings → Sender lists).
  - **Which settings:** `MODE`, `AI_MOVE_THRESHOLD`, `AI_SUSPICIOUS_THRESHOLD`, `BRAKE_PER_HOUR`,
    `TIME_ZONE`, `ALLOW_DOMAINS`, `ALLOW_ADDRESSES` and `RETENTION_DAYS`, kept in Firestore as
    `state/policy-<key>`. Each document's expiry date (`expireAt`) is computed from the retention in
    force when it is written. The
    suspicious line is checked against the move threshold both ways (`policyValue`).
  - **How they apply:** in `loadConfig` these four are live values; everything else is frozen.
    `Service.refreshPolicy` reads them at least every 30 s (on each notification, each job, each
    dashboard request). Every check reads them when it runs, so a change applies everywhere within
    30 s.
  - **Settings.env:** a change records the settings.env value it replaced. If settings.env later has
    another value, that one is newer and applies.
  - **The installer:** `deploy/dashboard-policy.sh` (used by `install.sh`) takes the dashboard's value
    where settings.env is silent and asks which to keep where they differ. It writes the answer into
    settings.env, removes the dashboard's copy once the new build is deployed, and notes it in
    Activity.
  - **The server** checks the project ID against `GOOGLE_CLOUD_PROJECT`, and the agreement for enforce
    mode.
- **The dashboard reads little.** It keeps a copy of the records (`src/dashboard/cache.js`). After one full
  read, it asks only for records changed since (each record has `updatedAt`), at most every 15 s, however
  many dashboards are open. (0.6.249) An instance that starts reads the saved copy (`src/dashboard/saved-cache.js`: one
  gzip file in the private bucket `<project>-spruce-cache`, written at most every 10 minutes after a change and as the
  instance stops), then the records changed since it was written; without one, today's records, and older ones when a
  page shows them. A copy is read back only by instances started after the last `deploy/clear-data.sh` (`state/dataCleared`
  is written into it). (0.6.251) The copy is one JSON line per record after a first line saying what it holds (format
  2), written and read 500 records at a time with a pause between them (`setImmediate`), so a page never waits behind it
  and reading it needs little more memory than the records themselves. (0.6.249's own query for Review's emails is gone:
  nearly every record can wait in a queue, so it read them all, a page after another.)
- **Lookups that never block mail.** Every lookup has its own time limit and limits on requests at once,
  and answers are remembered (6 hours to a day; registry dates 30 days, shared). One that fails or is
  slow leaves the email "not checked". The verdict can only get stronger from a lookup, never weaker.
- **The user has the last word.** When a user takes a moved email back to the Inbox ("Not spam", or
  dragging it out of Spam), the history shows the Inbox label added back.
  - The record becomes "moved back by the user" and counts as a false alarm until an admin marks it
    otherwise. The service never moves that email again.
  - Only a label added after the service read the email counts. The label an email arrived with can show
    in the same history, and the two are told apart by their history IDs.
  - An admin's own move back is noted on the record first, so it isn't counted as the user's.
- **Records only for what matters.** Clean mail is counted per day, not recorded, which keeps Firestore
  small and private.
- **Re-checking delivered mail (0.5.35) without recording clean mail.** An email left in the Inbox keeps, on
  its `seen` marker (the write that marks it checked, so no extra write), up to 24 one-way hashes of its link
  sites and sender (`src/recheck.js`). A list's download reports what is new since its previous copy
  (`feeds.sync`); the hourly job hashes those entries and asks Firestore for the markers holding any of them
  (`array-contains-any`, 30 at a time, on Firestore's automatic single-field index), queues them
  (`state/recheckQueue`, at most 3,000), and checks them in full within its time (40 s; the rest the next
  hour), 24 at a time (0.6.82), through the same decision and brakes as on arrival. Suspicious records an hour and a
  day old are queued the same way. With Settings → Staff reports & clicks → Link clicks on, the Admin SDK Reports API's Gmail log
  events of each re-checked copy's recipient (opened, link clicked) are read as an admin with the Reports
  privilege, filtered by `event_info.mail_event_type`, and matched to the email by its Message-ID.

## Platform notifications and outside shares

A share or notification that a platform sends for a person (Google Classroom, Drive, Docs, Forms, Calendar;
DocuSign; Dropbox; Adobe Acrobat and Acrobat Sign; SharePoint; Box) carries the platform's address and passes the
platform's sender check, whoever the person is. `src/engine/notifications.js` recognizes one only when
Gmail's DMARC check passed for the platform's own domain, the sender is a notification mailbox, and (0.5.49) the
platform its name says it comes "via" belongs to the same company as the domain (`platformClaim`: "via Dropbox"
from google.com is no notification, and `platformClaimSigns` makes it red, as a platform named on a domain that
isn't any platform's while the brand check doesn't know it, such as Box), then
judges it by the person's own address: the Reply-To the platform set, or the "Name (address)" in its text
(none for Classroom: unknown). An outside share (such a notification for a person outside, or an outside
email linking a document, form or signature request) gets the colleague-name, sign-in and mass-share checks, and (0.6.288) the shared title's: pay business, and the
reader's organization's name or initials on it (`sharePayTitleSigns`);
`pipeline.js` counts each outside account's reach per hour (`store.shareReach`) and alerts at 10.

## Throughput

The model doesn't read mail from inside the organization (your domains, DMARC passing) unless
`AI_SCANS_INSIDE` (Settings → Policy) is on, or `AI_MOVES_INSIDE` ("Let the AI alone move staff email", which
needs it): the rules alone judge it (`src/engine/analyze.js`). The model reads English only: `src/engine/language.js` finds an email clearly in another language (its
writing system, or the commonest words of other languages), and then the model isn't run and the AI
gives no score, saying why (the rules run as always). (0.6.22) Neither for a big mail provider's own delivery report
(mailer-daemon or postmaster, DMARC passing, multipart/report; report-type=delivery-status: `providerBounce`).

The model runs in ONNX Runtime (`src/engine/model.js`, from `models/phish-tiny/model.onnx`). Since 0.5.50 it
is an ELECTRA-small network (phish-tiny 0.18.0, 0.19.0 since 0.5.54, 0.20.0 since 0.5.55, 0.21.0 since 0.5.67, 0.22.0 since 0.5.69, 0.25.0 since 0.6.53, 0.26.0 since 0.6.58, with a spam answer, 0.27.0 since 0.6.69, 0.28.0 since 0.6.74, 0.29.0 since 0.6.80, 0.30.0 (input format 4) since 0.6.89, 0.31.0 since 0.6.138, 0.32.0 since 0.6.166, 0.33.0 (input format 5, up to 512 word pieces) since 0.6.254, 0.34.0 (input format 6) since 0.6.283, and 0.35.0 since 0.6.294; 12 layers; 14 MB): about 68 ms for a full-length pass of 256 word pieces on one
Cloud Run CPU, one thread, at the "basic" graph optimization level (the higher levels turn the 8-bit weights
into 8-bit arithmetic, which changes the answers); the BERT-tiny models before it took about 6 ms. (0.6.254) phish-tiny 0.33.0
reads up to 512 word pieces: a long email's answer took 210 ms against 0.32.0's 121 ms on one CPU (measured, every pass). An email's
explanation passes (its sentences) run as one batch, and only for an email the model leans toward phishing.
An ordinary email takes about 50 ms of processor time; one the model flags, with its explanation, about
420 ms; the rest is waiting for Gmail and Firestore. So each worker instance takes 32 requests at a time
(`--concurrency=32`; 16 since 0.6.261, docs/SCALING.md, "The worker's capacity") and checks at most 12 emails at once, 2 of them large (over 4 MB): roughly 15 emails a
second per instance before its processor is full (it was about 28 with the old model). A district of 10,000
mailboxes (about 100,000 emails a day, about 1 a second on average) still needs one instance outside
campaigns; during one, Cloud Run adds instances up to `WORKER_MAX_INSTANCES`.
(0.6.102) Attachments (pictures, PDFs, Office files) are decoded off the event loop in up to 2 worker threads
(`src/engine/attachment-worker.js`): a worker still reading after 8 seconds (or the email's 10-second budget), or while
the instance's memory grows by 400 MB while it reads (`ATTACHMENT_MEMORY_GROWTH_MB`, 100 to 4,000; since 0.6.106 growth
only: the 900 MB total stopped every file on an instance busy with other mail), is stopped, and the file counts as unread.
(0.6.150) A picture cut into pieces is put back together in one of those threads too (it took the instance's own thread for
seconds), and while the instance uses more than 75% of its memory limit only one file is decoded at a time, no idle reader
thread is kept, and reading words in a picture (OCR) waits its turn with the decodes.
(0.6.179) A PNG's size is read from all its chunks (one size header, as the first chunk; pngjs used the last of several,
and a 1.5 MB file decoded at 20,000 by 20,000), and one whose decoding would take more than 80 MB is skipped; a JPEG's size
is read as jpeg-js reads it; cut-up pieces are put back together only at the sizes their headers gave. A stopped reader
keeps its turn until its thread has stopped. OCR always waits its turn with the decodes, and a cut-up picture read for
words counts as one picture read, not the whole budget.
The parsers themselves read in one pass with fixed limits (an Office file's directory, its text, its links; a PNG's
size before decoding; pdf.js's picture size).

Gmail API quota is per user and per project. Every call names its user (`quotaUser`), so a busy
mailbox can't use up everyone's quota.
