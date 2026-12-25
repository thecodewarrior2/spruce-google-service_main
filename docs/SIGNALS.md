# Signals and rules

Every sign the checks can give an email, its weight, and how the signs, the AI score and the policy become a decision.
It describes version 0.6.269 (checks level 159). The code is the source: where a code comment gives another weight,
the code's weight is the one in force (several comments still give the weights from before 0.6.169).

How to read it: an email's **rules score** is the sum of its signs' weights. **5 or more** is `flagged` (moved, with
`MOVE_ON_RULES` on); **3 or more** is `caution` (suspicious, for review). A sign of weight **0** is shown on the email
but not counted: it is being measured (Health → Model health, Signs on false alarms, Proposed weights) before it gets
a weight. Each email's own signs are on its page (Emails → the email → Why). For the story behind the checks, see
[How it decides](HOW-IT-DECIDES.md); for what each setting does, [DEPLOY.md](DEPLOY.md).

## How a sign is built and scored

- A sign is `{ weight, kind, text }` (some carry extra fields: `kinds`, `phones`, `address`, `brand`, `needsCompany`).
  `analyze()` stores them as `{ weight, kind: kind || null, text }` (`src/engine/analyze.js`).
- All signs are collected in one array in `analyzeOnce` (`src/engine/analyze.js`), then adjusted in place by the
  context passes (`colleagueWithTitle`, `colleagueInContext`, `selfPersonalNote`, `partnerNameInContext`,
  `establishedSenderInContext`, `phones.phoneContext`, `signsNeedingCompany`: `analyze.js`), then summed by the
  engine's `applyEmailSignals` (`vendor/spruce/shared.js`):
  - score = sum of weights; 5 or more (`SIGNAL_FLAG_SCORE`) → status `flagged`; 3 or more (`SIGNAL_CAUTION_SCORE`)
    → `caution`; else `clean`. A Trusted (allowlisted, DMARC-verified)
    sender is never flagged or cautioned (status `trusted`).
- Signs added **after** the verdict, so they never count: landing-page signs and mail-record signs (`analyze.js`),
  `same-owner-reply-to` (`analyze.js`).
- Weight-0 signs are "shown, not counted": most are being measured (Health → Model health / Signs on false alarms /
  Proposed weights) before getting a weight.
- Keyword rules read a cleaned text (`src/engine/keyword-text.js`, 0.6.220): invisible characters removed, Latin words
  mixed with Cyrillic/Greek folded to Latin, long dashes made plain. The AI input is unchanged.
- The same keyword rules (callback body, high-risk request, self-vouching) also run on: a long email's cut middle
  (`middleSigns`, analyze.js, suffix "(In the middle of a long email…)", 0.6.220) and, with the full picture check,
  on words read from pictures (`pictureWordSigns`, analyze.js, suffix "(in a picture)", 0.6.191). Same kinds and
  weights; a kind already found is not given twice. `math-letters` is kept once per email (analyze.js).

---

## 1. Sender & authentication

| kind | weight | fires when | version |
|---|---|---|---|
| (no kind) DMARC fail, strict policy | 5; 3 when ARC passed or a real List-ID | Gmail's DMARC result is fail and the From domain publishes p=quarantine/reject | — |
| (no kind) DMARC fail, p=none | 3; 2 with ARC pass / real list; **1** when it is the sender's usual failure (5 clean emails on 2 days failing the same way through the same, non-shared mail service; reset when DMARC is fixed, stricter or removed, after 60 quiet days, or on a Phishing answer: `src/standing.js` dmarcHabitFor; 0.6.289: at once on a Mark safe answer, `answerDmarcHabit`) | DMARC fail where the owner only monitors | 0.6.273 (usual failure) |
| `spoofed-inside` | 2 | From address is in the organization's domains but DMARC failed | — |
| `inside-name-outside-address` | 3 | Display name shows an organization address (e.g. `it@maple-schools.example`) on an outside address | — |
| `inside-name-mismatch` | 3 | Inside (verified) mail signed with another staff member's name than the account owner's (also for a share naming an inside person); admins can allow an account per name | 0.6.94 / 0.6.221 |
| (no kind) encoded sender address | 5 | From address contains an RFC 2047 encoded part | — |
| (no kind) two "@" in sender | 5 | Local part contains "@" | — |
| (no kind) local part > 64 chars | 5 | Address longer than allowed before "@" | — |
| (no kind) invalid sender domain | 5 | Sender domain isn't a valid domain name | — |
| (no kind) padded name | 2 | Display name padded with symbols/quotes/blank space, tabs/newlines, or > 90 chars | — |
| (no kind) invisible chars in name | 3 | ≥ 3 invisible filler characters in display name | — |
| `mixed-alphabets` | 2 | A name word mixes Latin with Cyrillic/Greek letters | — |
| (no kind) own mailbox as name | 5 | Display name is the reader's own address or mailbox name, sent from someone else's address | — |
| `self-personal-forged` | 5 | Reader's own name on a personal account and Gmail's checks failed (DMARC fail, or nothing passed) | 0.6.110 |
| `self-personal` | 0 | Reader's own name on a verified personal account (or a file share from it), replies not elsewhere; the policy never moves it on the checks alone | 0.6.109 / 0.6.127 / 0.6.128 |
| `google-added-message-id` | 0.5 | Gmail had to add/replace the Message-ID (SMTPIN_ADDED_MISSING/BROKEN); outside mail only | 0.6.91 |
| `forged-received` | 5 (records copied from mail to ≥ 2 other people, > 12 h apart); else 3 | Received lines dated > 7 days before the newest (or extra receiver hops > 2 days) | — |
| `duplicate-headers` | 4 | From/Subject/Date/Message-ID/MIME-Version repeated, or two different Content-Length | 0.6.169 (2→4) |
| `forged-message-id` | 2 | Message-ID claims a big mail provider (Gmail, Outlook, Yahoo, AOL, iCloud, Zoho, Proton, GMX, Yandex, Mail.ru, Fastmail, Xfinity) with no trace of having passed through it (not for relayed list mail) | service 0.6.56 / 0.6.93 |
| `fake-signature` | 3 | A DKIM signature in a personal-mail provider's name failed "no key" at the receiver | — |
| `broken-to` | 3 | A To address has two "@" | — |
| (no kind) To shows other address, same domain/name | 1 | To display name shows a different address of the same domain or local part | — |
| (no kind) To shows other domain | 2 | To display name shows an address at another domain than the real one | — |
| `markup` | 3 | HTML tags in From/To/Cc/Bcc/Reply-To | — |
| (no kind) malformed List-ID | 1 | List-ID present but not a real list id; not for Salesforce Marketing Cloud's own form (`<7–9 digits.xt.local>`) or an ID without its angle brackets, when the sender's DMARC passed (the copies phishing makes, with letters or 12 digits, still count) | 0.6.289 (Salesforce form, bare IDs) |
| (no kind) bad MIME-Version | 2 | MIME-Version isn't 1.0 | — |
| (no kind) bad transfer encoding | 2 | Content-Transfer-Encoding not one of the five standard ones | — |
| (no kind) misspelled Received | 2 | A "Recived"-type header | — |
| (no kind) In-Reply-To holds an address | 2 | In-Reply-To has an address instead of a message ID | — |
| (no kind) ≥ 3 sending services at once | 3 | Header markers of ≥ 3 unrelated email services | — |
| `fake-reply` | 2 (no In-Reply-To/References); 1 (mailbox has no earlier message in thread); 0 for a confirmed sender's help-desk ticket reply ("RE: [#48213]", "Ticket #48213", 0.6.274) | Subject starts with "RE:" (and other-language forms) from an outside or new sender; not for platform notifications | 0.5.33 / 0.6.23 |
| `dkim-copied` | 3 | Two copies of one DKIM signature (one changed) and no other aligned signature passed; sender not counted as confirmed | 0.6.180 / 0.6.213 |
| `dkim-appended` | 3 | DKIM l= covers only part of the body and more text follows (DMARC passed via DKIM alone) | 0.6.145 |
| `dkim-unsigned-header` | 0 | Subject/Reply-To not covered by the signature and nothing else confirms the sender | 0.6.169 (2–3→0) |
| `dkim-reply-to-sender-block` | 0 | Unsigned Reply-To that sits in the signer's own server's header block | — |
| `route-unrelated-server` | 0 | Delivering server isn't the sender's and SPF didn't pass | 0.6.145 (measured) |
| `route-resent-copy` | 0 | Signed for other recipients and delivered by a non-signer server (DKIM replay) | 0.6.145 (measured) |
| `route-old-signature` | 0 | Signature made days before arrival | 0.6.145 (measured) |
| `outside-org` | 1 (`SENDER_CONTEXT_WEIGHTS.outsideOrg`) | Sender outside the organization's domains | — |
| `first-time` | 1.5 (`SENDER_CONTEXT_WEIGHTS.firstTime`) | First email from this address to the organization (after the learning period) | — |
| `forged-check-text` | 5 outside; 0 inside | The service's own AI fact phrases written into the sender name or subject (to fool the AI) | 0.6.230 |
| `sender-no-mx` | 0 (after verdict) | Sender or Reply-To domain can't receive mail (no MX / null MX) | 0.6.162 |
| `bimi-vmc` | 0 (after verdict) | Verified sender publishes BIMI with a mark certificate and enforces DMARC | 0.6.162 |

Inside-mail notes: route signs are dropped for inside mail (`analyze.js`); route lookups, network checks, follow-links,
landing pages, mail records are skipped for Trusted senders and (mostly) inside mail.

## 2. Impersonation of staff, brands, platforms and the school

### Staff / colleague names

| kind | weight | fires when | version |
|---|---|---|---|
| *(no kind, then re-kinded)* colleague name on outside address | 3 initially, then re-weighed by `colleagueInContext` | Display name hashes to a person in the directory, address outside | 0.5.43 |
| `sender-colleague-name` | **2** when there is any reason (title/org name in name, impersonator request, failed DMARC, replies elsewhere, new/look-alike domain, look-alike of org domain); **0** when a personal account is the only reason (comment says "counts 1" when conversing, but the weight stays 0). Look-alike-domain-only → `needsCompany` | Colleague's name on an outside address with a reason it claims to be inside | 0.5.43 / 0.6.23 / 0.6.169 (3→2, 1–2→0) |
| `sender-name-shared` | 0 | Same name as a colleague, from a company's own address, nothing claims inside | 0.5.43 |
| `colleague-reply-to` | 3 | Reply-To an outside address under a colleague's name | 0.5.14 |
| `colleague-copied-lookalike` | 3 (needs company) | Colleague copied at an address imitating the org domain | 0.5.14 |
| `colleague-copied-outside` | 1 (needs company) | Colleague copied at an outside address | 0.5.14 |
| `relay-colleague-personal` | 3 | A platform notification (share) for someone with a colleague's name from a personal account | 0.5.16 |
| `relay-colleague-outside` | 5 | Same, from an account at another organization | 0.5.16 |
| `colleague-named-outside` | 2 | An outside share's subject/text names a colleague as sender/requester | — |

### Brands (display name claims a brand; `nameAddressSigns`, shared.js)

| kind | weight | fires when | version |
|---|---|---|---|
| `brand-name-other` | 5 | Name claims a brand; address isn't the brand's and none of the exceptions below apply | — |
| (no kind) GovDelivery forged | 5 | Name claims a government brand via GovDelivery, DMARC failed | — |
| (no kind) GovDelivery genuine | 0 | Same, DMARC not failed | — |
| `brand-sender-confirmed` | 0 | Reviewers confirmed this domain sends for the brand (an earlier false alarm) and Gmail verified it | — |
| `brand-billing-service` | 0 | Address belongs to the brand's billing service, DMARC verified | — |
| (no kind) billing service unverified | 5 | Same billing service, DMARC not verified | — |
| (no kind) ownership proven | 0 | Public records prove the domain is the brand's company | 0.5.64 |
| (no kind) "X via Platform" from personal mailbox | 3 | "Name via DocuSign…" style name, from a personal mailbox | — |
| (no kind) "X via Platform" own address | 0 | Same, from the business's own verified address | — |
| `brand-name-likely` | 0.5 with DMARC pass; else 3. Raised to 3 if sender domain young/listed; set to 0 when verified and all links go to the sender's own domain (`establishedSenderInContext`, analyze.js) | Ownership "likely" (corporate registrar + link) but not the brand's known domain | 0.6.20 / 0.6.46 |
| (no kind) name under another ending | 3 | Domain carries the brand's name under another TLD, not proven | 5.90-4 |
| (no kind) third-party name about the brand | 3 | Name speaks about a brand (settlement, lawsuit, "v.") | 5.92 |
| `brand-partner-name` | 0; raised to 5 when the sender domain is young or listed (`partnerNameInContext`, analyze.js) | Brand program run by a named partner from its own verified domain | 0.6.19 |
| `platform-mismatch` | 5 | Name says "via <platform>" but sent from another platform's domain | 0.5.49 |
| `platform-claim` | 5 | Name says "via <platform>" but domain isn't that platform's | 0.5.49 |
| `google-share-own-address` | 0 | Google Drive notice sent from the sharer's own verified address | 0.6.188 |

### Google Classroom and shares

| kind | weight | fires when | version |
|---|---|---|---|
| `classroom-invite-domain-not-allowed` | 3 | Invitation from one of your domains not allowed to run classes | 0.6.111 |
| `classroom-invite-not-teacher` | 3 | Invitation from your account not in a teacher group | 0.6.111 |
| `classroom-invite-outside` | 3; 5 when the reader is a student | Invitation from another organization's account not on the allowed list | 0.6.111 |
| `classroom-invite-unknown` | 3 | No account shown and the name isn't a teacher's/directory name | 0.6.111 / 0.6.220 |
| `classroom-personal` | 5 | Classroom invitation or email from a personal account | 0.5.17 |
| `share-lure` | 1 | Outside share asks to sign in / verify / confirm details | — |
| `share-pay-title` | 1.5 | Outside share of a document named as pay business (payroll, pay notice, salary, bonus, direct deposit, W-2, stipend, HR notice…): the shared item's title only | 0.6.288 |
| `share-title-org` | 1 (with `share-pay-title`) | That title also carries your organization's name or its initials (MSD, MCPS… from your domain's first letter), and the sharer's organization doesn't share the initial | 0.6.288 |
| `mass-share` | 2 | Same outside account shared with ≥ 10 (`MASS_SHARE`) of your people within the hour | — |

### Look-alikes of the organization, correspondents and school districts

| kind | weight | fires when | version |
|---|---|---|---|
| `watched-lookalike-sender` | 5 | Sender domain is a look-alike-watch domain marked strong (new or threat) | 0.5.36 |
| `known-lookalike-sender` | 3 | Same, weak (existed before the watch) | 0.5.36 |
| `watched-lookalike-reply-to` | 5 | Reply-To on a strong watched look-alike | 0.5.36 |
| `known-lookalike-reply-to` | 3 | Reply-To on a weak one | 0.5.36 |
| `watched-lookalike-link` | 4 | Link to a strong watched look-alike | 0.5.36 / 0.6.174 |
| `known-lookalike-link` | 2 | Link to a weak one | 0.5.36 |
| `org-domain-inside` | 5 | Org domain written inside another domain (e.g. `maple-schools-example.login.madeup-vendor.example`) in sender, Reply-To or a visible link | 0.6.32 |
| `young-lookalike-sender` | 5 | Sender domain imitates a protected brand and is < 90 days old | — |
| `correspondent-lookalike` | 5 (domain < 180 days or unverified); 3 (verified, age unknown or < 730 days); 1 (verified, ≥ 730 days) | Sender domain one change from a company with standing that mails you | 0.6.87 |
| `correspondent-lookalike-reply-to` | 3 | Reply-To imitates such a company | 0.6.87 |
| `correspondent-lookalike-link` | 0 | Link domain imitates such a company | 0.6.169 (2→0) |
| `school-lookalike` | min(5, base + 2 when it asks for a quote/account/credit/payment); base 5/3/1 as correspondent-lookalike | A district-style domain with a digit for a letter | 0.6.184 |
| `school-lookalike-reply-to` | 5 with such an ask; else 3 | Same, on the Reply-To | 0.6.184 |

## 3. Links & domains

| kind | weight | fires when | version |
|---|---|---|---|
| `dangerous-links` | **5** if any dangerous link is network-confirmed (blocked/listed) or its own evidence (code-running scheme, brand look-alike domain, user@ disguise); **3** if low reputation (domain < 90 days or on Spamhaus DBL/ZRD); **2** if flagged only by its text (a brand's address shown, link elsewhere) | One sign for all dangerous links (own links, written addresses; hidden/quoted links only by lookups) | 0.6.25 |
| `hidden-decoy-link` | 0 (sender's own site, tracker, or vetted platform, verified sender); 2 (same, unverified); 1 (to another site) | Invisible empty link beside a visible link to the same site | 0.6.32 / 0.6.41 / 0.6.82 / 0.6.125 / 0.6.169 (5→1) |
| `apps-script-link` | 3 | Link to a Google Apps Script web app not owned by the org | 0.6.111 |
| `google-form-asks` | 3 (`QR_FORM_WEIGHT`) | Linked Google Form (read with Landing page) asks for a password, code, sign-in or thief-useful numbers | 0.6.229 |
| `qr-code` | 1 when its link leads to a form asking for secrets, a dangerous link, or a destination not known safe; 0 when all links known safe or no link | QR code in a picture/attachment (outside mail) | 0.6.227 |
| `young-link-domain` | 3 (< 30 days and link/email about sign-in/payment/requests); 2 (< 30 days, weak sender; or < 90 days, about sign-in, weak sender) | Registry age of up to 6 unfamiliar link domains | — |
| `mailer-link` | 1 | Link text shows one site but goes through the sending mail service's clean click tracker | 0.5.18 |
| `same-owner-link` | 0 | Mismatched link, both domains proven same owner | — |
| `same-company-link` | 0 | Mismatched link, both a brand's (public records) | — |
| `brand-to-brand-link` | 0 | Brand text → another established company's own domain, verified sender | 0.6.33 |
| `own-brand-link` | 0 | Link text another site → sender's own proven domain | 0.6.17 |
| `allowed-link-domain` | 0 | Link site on a list but on Allowed link domains | 0.5.73 / 0.6.246 |
| `established-typo-link` | 0 | One-letter-from-a-brand domain settled as an established, vetted site | 0.6.125 / 0.6.128 |
| `links-followed` | 0 | Info: redirects followed (Follow links on) | 0.6.111 |
| `same-owner-reply-to` | 0 (after verdict) | Reply-To domain proven the sender's own company | 0.6.56 |
| `landing-password-not-brand` | 0 (after verdict) | Landing page asks for a password under a brand it isn't | 0.6.161 |
| `landing-signin-form-elsewhere` | 0 | Sign-in page posts to another site | 0.6.161 |
| `landing-paste-command` | 0 | Landing page is a ClickFix page | 0.6.235 |
| `landing-captcha` | 0 | Landing page behind a CAPTCHA, not a brand's own | 0.6.235 |

Link reasons that make a link dangerous/caution (feed `dangerous-links`; `judgeLinks` analyze.js,
`detectLinkProblem` shared.js, `lookalikeOf` shared.js, network checks network.js):
danger — `javascript:` (not one that does nothing: `javascript:void(0)`, `javascript:;`, 0.6.274)/`vbscript:`/`data:`/`file:` scheme; OS-program schemes that fetch/run files (`search-ms`, `ms-msdt`,
`ms-officecmd`, Office `ms-*`, `smb`, `ldap`… analyze.js.6.177); user/password prefix pretending to be a site or
brand (0.6.224); brand look-alike domain (starts with brand, look-alike characters, one letter away, brand + credential
word; 0.6.284: also Microsoft's sign-in and file domains microsoftonline.com, sharepoint.com and onedrive.com, by look-alike
letters only (i/l, rn/m, vv/w, 0/o), and any brand's name a letter off next to a sign-in word, as in `offlce365-login`; a
brand's own other domains such as t-mobile.com and wal-mart.com never; 0.6.278: not for an allowed link domain, which
a Safe answer on a look-alike link adds); sign-in redirect to another brand; text shows a protected brand's address but goes elsewhere; network findings
(Cloudflare unsafe, Safe Browsing, phishing lists, Spamhaus DBL danger, SSL-blacklist certificate, botnet C2 address).
caution — raw IP, punycode, text shows another site, unproven company name under another ending, single-company ending,
cloud-storage/user page, a decoder-only destination claim, community-report listing, other non-web schemes.

## 4. External intel lists

| kind | weight | fires when | version |
|---|---|---|---|
| `scam-sender-list` | 5 | Sender address on a scam-sender list | — |
| `sender-domain-listed` | 5 | Sender domain on Spamhaus DBL (phish/malware class) / on a phishing list | 0.5.37 |
| `sender-domain-spam` | 2 (DBL spam class); 1 (other DBL class) | Sender domain on Spamhaus DBL, non-danger class | 0.5.37 |
| `zrd-sender` | 3 | Sender domain on Spamhaus Zero Reputation Domains | 0.5.37 |
| `spamhaus-abused-link` | 3 | Link on DBL abused-legit class | — |
| `spamhaus-spam-link` | 2 | Link on DBL spam class | — |
| `zrd-link` | 2 | Link domain first seen hours ago (ZRD) | — |
| `sender-domain-blocked` | 5 | Cloudflare Security blocks the sender domain (or, with no DNS of its own, its parent) | — |
| `sender-domain-reported` | 2 | Sender domain on a community-report list | 0.5.21 |
| `sender-domain-c2` | 5 | Sender domain resolves to a botnet C2 address (SSL Blacklist) | 0.6.224 |
| `reported-link` | 2 | Link site on a community-report list (last 30 days) | 0.5.21 |
| `sender-subdomain-unlisted` | 0 | Sender subdomain has no DNS, parent exists / verified sender | — |
| `sender-domain-missing` | 3 | Sender domain (and parent) doesn't exist, unverified | — |
| `young-sender-domain` | 2 | Sender domain < 30 days old | — |
| `route-server-c2` | 5 | Delivering server is a botnet C2 (SSL Blacklist) | 0.6.224 |
| `route-server-listed` | 0 | Delivering server on Spamhaus ZEN/DBL, phishing lists, ThreatFox, Lumu | 0.6.145 (measured) |
| `lumu-header` | 5 (`HEADER_LUMU_WEIGHT`) | Any header domain/IP (Reply-To, Return-Path, DKIM d=, Message-ID, Received hops, X-Originating-IP, List-Unsubscribe) matches the district's Lumu incidents | 0.6.170 |
| `attachment-on-list` | 5 | Attachment SHA-256 on MalwareBazaar recent list (local match) | 0.6.217 |
| `attachment-malwarebazaar` | 5 | Attachment hash known to MalwareBazaar (lookup) | 0.6.244 |
| `attachment-otx` | 4 with a malware family named; else 3 | Attachment hash in AlienVault OTX pulses | 0.6.244 |
| `attachment-yara-malware` | 5 | YARA rule naming a malware family matches | 0.6.225 |
| `attachment-yaraify-known` | 5 | YARAify's earlier scan has ClamAV naming it | 0.6.225 |
| `attachment-yara-rule` | 0 | General YARA rule matches | 0.6.225 (measured) |
| `callback-number-reported` | 3 (FTC and FCC); 2 (one) | Number to call named in Do-Not-Call / unwanted-call complaints | 0.6.199 |

## 5. Attachments & pictures

| kind | weight | fires when | version |
|---|---|---|---|
| `attachment-login-form` | 5 | Attached HTML page asks for a password | — |
| `svg-active` | 4 | SVG with script, form or password field | — |
| `attachment-script` | 4 | Attached page builds itself from hidden data or redirects | — |
| `program-content` | 4 | File is a program by content though its name doesn't say so | 0.6.217 |
| `double-extension` | 3 | Name like `invoice.pdf.exe` | — |
| `risky-attachment` | 3 | Program, script, shortcut or disk image extension | — |
| `archive-risky-file` | 3 | ZIP holds a program, script or web page; (0.6.284) or a RAR, cabinet, gzip or tar whose readable names show one | — / 0.6.284 |
| `encrypted-pdf` | 2 | PDF needs a password | — |
| `pdf-script` | 2 | PDF runs JavaScript | — |
| `macro-document` | 2 | OOXML with macros or OLE with VBA | 0.6.217 (OLE) |
| `encrypted-archive` | 2 | Password-protected ZIP; (0.6.284) or a RAR with encrypted files or headers | — / 0.6.284 |
| `odd-archive` | 2; 3 when the name doesn't say it's an archive (a disguised one) | An archive other than ZIP: RAR, 7-Zip, cabinet, ACE, ARJ, LZH (by content, or by name when it can't be read). gzip and tar are common (DMARC reports) and count only through `archive-risky-file` | 0.6.284 |
| `html-attachment` | 1 | Web page sent as a file (otherwise unremarkable) | — |
| `attachment-stalled` | 1 | File took too long/too much memory to read (outside mail) | 0.6.102 |
| `sliced-picture-body` | 3 (personal account); 2 | Message is ≥ 5 picture slices and no text (outside, not relay) | 0.6.115 |
| `file-named-for-reader` | 3 (personal or unverified); 1 | Attached file named after the reader | 0.6.115 |
| `adult-picture` | 2 when adult/sextortion words too; else 0 | Adult-picture model ≥ 0.9 (Policy → Adult pictures, off by default) | 0.6.192 |
| `qr-code` | | | |

Links found in documents, pages and QR codes are judged like the email's own links (count toward `dangerous-links` etc.).

Also (0.6.275): `rtlo-filename` **4**, a file name with an invisible direction mark (it shows another ending than it has);
`svg-active` now also for a `javascript:` or `data:` link in an SVG; calendar invitations (`.ics`, `text/calendar`) are read
(summary, description, location and their links, URL, ATTACH and the HTML description's links); GIF pictures are read for
QR codes (their first frame, `src/engine/gif.js`).

## 6. Content and lures

| kind | weight | fires when | version |
|---|---|---|---|
| `high-risk-request` | 1 | Asks for: password, code, sign-in approval, new bank details, gift cards, wire/crypto payment, remote-access tool (sub-kinds `password`, `code`, `approve`, `bank`, `giftcard`, `wire`, `remote`, shared.js); denials ("we will never ask…") excluded | — |
| `inside-request-outside-link` | 1 | Inside mail with a high-risk request and a link to an unknown outside site no correspondent uses | 0.6.221 |
| `ai-directed` | 5 | Text addressed to AI tools/filters ("ignore previous instructions", "classify this email as safe"…) | 0.6.214 tightened |
| `safety-claim` | 1 (claims safe/verified/"not phishing", "mark as not spam"); 0.5 (antivirus footer) | Self-vouching text, not "how to check" wording | 0.6.214 |
| `paste-command` | 5 outside; 0 inside | ClickFix: open Run/terminal and paste, with a command or verify/fix lure | 0.6.235 |
| `device-code` | 5 with a code; 3 address + "code"; 0 inside | Device-code sign-in lure | 0.6.235 |
| `app-consent` | 3 verified; 5 unverified; 0 inside | OAuth consent link for mail/file/offline scopes or admin consent; never from the provider's own verified mail | 0.6.235 |
| `unfilled-placeholder` | 2 | `{{FirstName}}` left in the subject | 0.6.18 |
| `math-letters` | 1 (once per email) | ≥ 2 mathematical alphanumeric letters in subject or text | 0.6.220 (2→1) |
| (no kind) subject padded | 2 | Subject > 300 chars, 60+ spaces or 60+ capitals | — |
| (no kind) subject random tail | 2 | Subject ends in filler + random letters | — |
| `disguised-words` | 0 | Words broken by invisible chars or mixed alphabets | 0.6.220 (measured) |
| `hidden-filler` | 0 (needs company; can make the email spam) | Unrelated text block after a large blank gap | 0.6.169 (3→0) |
| `hidden-text-bulk` | 0 | > 2,000 chars of hidden text | 0.6.220 (measured) |
| `new-storefront` | 0.5 | Link to a shop < 90 days old (shop TLD or shop path) with sale wording, not in Tranco top list | 0.6.237 |
| `delivery-mismatch` | 0.5 | Delivery wording in a carrier's/store's name from elsewhere, asking a fee or "package you didn't order" | 0.6.237 |
| `tracking-number-invalid` | 0.5 | UPS/USPS tracking number with wrong check digit | 0.6.237 |

### Tricks the other checks let through (0.6.275, `src/engine/gap-signs.js`)

None counts for mail from inside or a platform's notification. Each one that fires is recorded with the email for the AI's
next input format (`aiFacts5.gapSigns`); (0.6.283) input format 6 (phish-tiny 0.34.0 and later) reads them, in its `found:` line.

| kind | weight | fires when | version |
|---|---|---|---|
| `user-page-lure` | 3 unconfirmed sender; 2 confirmed but first-time, or with no DMARC record and SPF passing | A link to a page anyone can put up (site builders, Pages/Workers/Firebase/Netlify/Vercel, cloud storage, Canva, Notion, Google Sites and Forms, Microsoft Forms, published Google Docs), not the sender's own, with document, sign-in or payment wording; not on a sharing service's own notice (`share-lure` counts that) | 0.6.275 |
| `high-risk-request` (raised) | 3 (from 1) | The request for money, bank details, payroll or a password comes from a free-mail account and isn't a reply to the reader | 0.6.275 |
| `sender-pattern-break` | 2 | A sender with standing writes unlike its usual mail (new Reply-To, link site, signing domain or mail service, attachment) and asks for something, links to a page anyone can put up or to a young site | 0.6.275 |
| `link-carries-reader` | 3 unconfirmed; 1 confirmed | A link holds the reader's address (plain, %-encoded or base64); not a mailing service's tracker, an unsubscribe link, a shared sending service or the confirmed sender's own site | 0.6.275 |
| `reply-to-personal` | 3 | A company's address with replies going to a free-mail account, and a request (not when `colleague-reply-to` fired) | 0.6.275 |
| `role-name-outside` | 2 | The sender's name is a department's ("Payroll Department", "IT Help Desk", "Superintendent") or the organization's own, on free mail or an unconfirmed sender; (0.6.284) or the organization's own name on a confirmed outside domain writing for the first time, with a link or a request (a cloned internal notice). (0.6.285) The organization's name is the first word of its domain only when used as its name: followed by a school-system word ("Maple Schools", "Maple County Schools", "Maple School District", "Maple ISD") or a department's ("Maple Payroll", "Maple HR"), or as "School District of Maple"; a domain of several words ("maple-schools") counts by itself. A shop named after the town or county ("Maple Ranch Supply") is not the organization | 0.6.275 / 0.6.284 / 0.6.285 |
| `it-notice-outside` | 2 | IT-notice wording (voicemail, fax, mailbox or storage full, password expiring, MFA to set up again, a document shared or waiting for a signature, held messages; (0.6.290) also "upgrade your mail quota", an email account's deactivation or shutdown, "mail delivery failed", "contact the IT service desk", "someone has your password", an unusual sign-in, and the same notices in Spanish, Portuguese, French, German, Russian and Chinese) from an unconfirmed, first-time or free-mail sender, linking away from its own site. Not "account will be deleted", "call the service desk", "migration" or "message blocked": vendors' own notices say those | 0.6.275 / 0.6.290 |
| `foreign-account-lure` | 2 | An account, membership or payment problem written in Spanish, Portuguese, French, German or Italian ("tu cuenta está suspendida", "el cobro ha sido rechazado", "multa no pagada", "obligaciones tributarias", "votre compte a été bloqué", "Ihr Konto wurde gesperrt", details to confirm), linking away from the sender's site, not a reply, from an unconfirmed, first-time or free-mail sender. The AI scores these near 0 | 0.6.290 |
| `address-in-subject` | 1 | The reader's own address in the subject, from an unconfirmed sender or a free-mail account, not a reply (a mass lure filling in each address). Not for confirmed senders: vendors do it too | 0.6.290 |
| `gov-registration-fee` | 4 when it says it isn't the government ("an independent firm", "not affiliated with", a service or filing fee); else 3 | A renewal or expiry notice for a registration the government keeps for free (SAM.gov's entity registration, its UEI or CAGE code, Grants.gov, a state's annual report or certificate of status, labor-law posters), from a sender that isn't a .gov or .mil address, not a reply, with a link; without the "independent firm" wording, only when it addresses the reader's own registration and links to no .gov site. Firms that charge for what the agency renews for free, written to look like its notice. Not the agency's own notice, a reminder pointing to SAM.gov, a supplier's signature with its own UEI, or news of SAM.gov contract opportunities. Not given to the AI | 0.6.291 |
| `job-scam` | 2; 3 with three of the marks | A job offer with two of: weekly pay, a move to WhatsApp/Telegram/text, a check, gift cards or purchases, a free-mail account | 0.6.275 |
| `unverified-urgent-ask` | 1 | DMARC missing or failed, urgency, and an account or payment action | 0.6.275 |
| `scareware` | 3 when it also presses to renew, pay or call; else 2 | Scareware wording ("5 viruses detected", "your computer is infected", "your protection has expired", "your files will be damaged") with a link, from an unconfirmed, first-time or free-mail sender. Not given to the AI (format 6 has no words for it) | 0.6.284 |
| `calendar-links` | 2 | A calendar invitation's links (description, location, URL) to another site than the sender's (not a meeting or scheduling service or its help pages: Zoom, Teams, Meet, Webex and cisco.com, GoTo, Calendly, Google's and Microsoft's support sites), with sign-in, document or account words (a meeting's own password and the lines carrying the meeting service's links don't count), from an unconfirmed, first-time or free-mail sender. Given to the AI (format 6: "links in a calendar invite") | 0.6.284 |
| `macro-lure` | 2 | `macro-document` fired and the email or file says to enable editing, content or macros, from an unconfirmed, first-time or free-mail sender. Not given to the AI | 0.6.284 |
| `qr-code` (lure) | 3 (from 1) | A QR code whose link isn't known to be safe, with sign-in, MFA, password, payroll or document wording, from an unconfirmed or first-time sender | 0.6.275 |

## 7. Callback ("call this number") scams

| kind | weight | fires when | version |
|---|---|---|---|
| `callback-subject` | 5 | Subject has phone + money word + "not you"/urgency wording | — |
| `callback-subject-number` | 3 | Subject has phone + money word + call/support | — |
| `callback-body` | 3 | Body: phone + money + "didn't make this purchase" (dropped if the subject sign fired or it's a verified pay-service receipt) | 0.6.182 / 0.6.214 |
| `callback-bill-free-mail` | 5 | Security-software (shared) or any common biller (callback.js) bill with amount + phone from a personal account | 0.6.18 / 0.6.111 |
| `callback-pay-note` | 5 | Payment-service invoice/request whose note gives a number about a charge you didn't make (not a verified receipt) | 0.6.111 / 0.6.182 |
| `callback-bill-other` | 3 verified; 5 unverified | Bill in a biller's name from another company's domain with "not you"/cancel wording | 0.6.111 |
| `callback-in-file` | 3 | Body < 200 chars; attachment/picture text carries the bill + number | 0.6.111 |
| `callback-numbers` | 0 | Info: the numbers it gives (inserted after the first callback sign) | 0.6.199 |
| (all callback signs) | set to 0 | When every number is a known one (built-in list, Settings → Known phone numbers, or learned from the sender's own verified mail) | 0.6.199 / 0.6.267 |
| `callback-number-reported` | 3 / 2 | See §4 | 0.6.199 |

Callback checks are outside-only and never for a platform's notification (callback.js).

## 8. Spam / promotional

| kind | weight | fires when | version |
|---|---|---|---|
| `spam-flag` | 3 | X-Spam-Flag/X-Spam-Status: yes from a mail system on the way | — |
| `local-tool` | 3 | Unsubscribe link or tracking image on localhost/private network | — |
| `placeholders` | 2 | ≥ 3 bulk-tool placeholders in headers | — |
| `hidden-filler` (spam path) | — | Alone (only context signs beside it) in list/marketing mail from outside, not an established verified sender (≥ 365 days): `result.spam`, moved as spam | 0.6.19 / 0.6.27 |

Spam is also decided outside the sign list: the AI's spam answer (`policy.js aiSpamOf`, 0.6.55), Promotional detection
(`src/promotional.js`: Gmail Promotions category or a DKIM-signed one-click unsubscribe; never moved, goes to Review →
Promotional), Spam senders and Spam learning (pipeline.js).

## 9. Adult content / sextortion (`src/adult.js`, 0.6.158; not signs but `result.adult`)

- `adult`: one STRONG phrase, or two different WEAK terms (an adult-site link counts as one). Neutral health/education
  wording is removed first; support/safety wording (counselor, health class, Title IX…) cancels all but an adult-site link
  with a strong phrase; school wording cancels WEAK-only matches.
  - STRONG rule names (adult.js): hot singles, women near you, nude pics, send nudes, sex cams, casual sex, sexting,
    cam girls, escort service, hookup tonight, adult dating, porn videos, xxx videos, barely legal, onlyfans leaks, strip
    show, erotic massage.
  - WEAK rule names (adult.js): porn, xxx, nudes, horny, hookup, erotic, nsfw, onlyfans, milf, 18+ only, uncensored,
    fetish, one-night stand, naughty.
  - Adult site link: adult TLD (adult.js) or a host part or word (adult.js).
- `sextortion`: all three of SX_CLAIM (recorded you, your webcam, compromising video, adult site visits), SX_PAY (bitcoin,
  wallet, payment demand), SX_THREAT (deadline, threat to share) (adult.js); never for a scam warning.
- Only rule names (≤ 5) are kept, never the email's words. The `adult-picture` sign (§5) weighs 2 only with these.

## 10. Context passes that change weights (in place)

| pass | effect |
|---|---|
| `colleagueWithTitle` | Adds the 3-point colleague sign for "Name, Principal" / "Name - District" forms |
| `colleagueInContext` | Re-kinds the colleague sign: `self-personal-forged` 5, `self-personal` 0, `sender-colleague-name` 2/0, `sender-name-shared` 0 |
| `selfPersonalNote` | Adds `self-personal` 0 for the reader's shorter own name on a verified personal account |
| `partnerNameInContext` | `brand-partner-name` 0 → 5 if any of young-sender-domain, young-lookalike-sender, zrd-sender, sender-domain-listed/-blocked/-reported, scam-sender-list |
| `establishedSenderInContext` | `brand-name-likely` → 3 if young/listed; → 0 if verified and every visible link goes to the sender's own domain |
| `phoneContext` | Callback signs → 0 for known numbers; adds `callback-numbers`, `callback-number-reported` |
| `signsNeedingCompany` | `hidden-filler`, `colleague-copied-lookalike`, `colleague-copied-outside`, look-alike-only colleague sign → 0 when no other counted sign besides `outside-org`/`first-time`; may set `result.spam` |
| `qrCodeSign` | Re-weighs `qr-code` 1/0 after links are judged |

---

## How the score becomes a decision

### Inputs from `analyze()` (analyze.js)
- `status` (`trusted`/`clean`/`caution`/`flagged`) and `score` from `applyEmailSignals`.
- `verified` = Gmail DMARC pass for the From domain (organization-aligned) (`senderVerified`, analyze.js).
  `inside` = sender in the org domains **and** verified (analyze.js). A forged staff or allowlisted address is
  treated as outside mail.
- `confirmedBy` (analyze.js): outside confirmation — watched look-alike sender/reply-to; a young
  correspondent/school look-alike sender; a link blocked/listed; an attachment on a malware list; sender on a list,
  blocked or a young brand look-alike; DMARC fail. `strong` = flagged **and** confirmedBy non-empty (analyze.js).
- `strictSigns` (analyze.js): dmarc fail/missing, forged-header kinds (`forged-message-id`, `forged-received`,
  `duplicate-headers`), spam-header kinds (`spam-flag`, `placeholders`, `local-tool`), senderListed, dangerousLinks.
- `ai` = `{ probability, spam }`; AI skipped for inside mail unless `AI_SCANS_INSIDE`, for Classroom/share notifications
  of your own people, provider bounces (analyze.js), non-English mail (analyze.js).
- `spam` (padded list mail), `adult`, `selfPersonal`, `classroomInside`, `shareInside`, `insideClaimed`.

### Thresholds and config (src/config.js; Settings → Policy)

| setting | env / key | default | meaning |
|---|---|---|---|
| Mode | `MODE` / `mode` (config.js) | `monitor` | monitor records "would move"; `enforce` moves |
| Move on rules | `MOVE_ON_RULES` / `moveOnRules` | true | status `flagged` (score ≥ 5) moves |
| AI move line | `AI_MOVE_THRESHOLD` / `aiThreshold` | 0.90 | AI phishing score that moves outside mail |
| AI suspicious line | `AI_SUSPICIOUS_THRESHOLD` / `aiSuspicious` (policy.js `AI_SUSPICIOUS`) | 0.65 | flagged for review below the move line; must be 0.5–1 and ≤ move line (config.js) |
| AI moves inside | `AI_MOVES_INSIDE` / `aiMovesInside` | false | only then can AI alone move inside mail |
| AI reads inside | `AI_SCANS_INSIDE` / `aiScansInside` | false | |
| Skip review | `STRICT_SPAM` / `strictSpam` | none | any of forged-headers, spam-headers, sender-listed, dmarc-fail, dmarc-missing, dangerous-links → straight to Spam (outside only) |
| Trash | `TRASH_AI_THRESHOLD` (0=off, never below move line), `TRASH_AI_KINDS` (phishing default), `TRASH_RULES` (0 or 5–100), `TRASH_KINDS` (lists, spam, adult) | all off | where a move goes, never whether |
| Allowlists | `ALLOW_DOMAINS`, `ALLOW_ADDRESSES` | empty | never moved (needs DMARC verified) |
| Allowed link domains | `ALLOW_LINK_DOMAINS` | empty | domain-wide list hits on these become 0-weight notes |
| Brake | `BRAKE_PER_HOUR` | 0 = half the watched mailboxes, at least 100; `off` = -1 (since 0.6.222) | moves per hour that stop moving |
| Spam brake | `SPAM_BRAKE_PER_HOUR` | 0 = same as brake | |
| Campaign hold | `CAMPAIGN_HOLD_AFTER` | 25 | copies moved without outside confirmation before a campaign is held |

### `decide(result, cfg, state)` (src/policy.js)
1. `trusted` → `none` (policy.js).
2. `ruleMove` = MOVE_ON_RULES and status `flagged` (score ≥ 5).
3. `aiMove` = AI ≥ `aiThreshold` and (outside, not classroomInside/shareInside, or `aiMovesInside`) — **the AI score
   alone never moves inside mail** (policy.js).
4. `adultMove` = MOVE_ON_RULES, adult/sextortion, not inside-like (policy.js); adult → trigger `spam`, sextortion →
   trigger `rules`.
5. `spamMove` = MOVE_ON_RULES and `result.spam` or `aiSpamOf` (AI spam ≥ move line, outside, **unverified**, not in Gmail
   Promotions, status clean, phishing AI < suspicious line) (policy.js).
6. `strict` = Skip review match (policy.js), outside only.
7. If none move: suspicious = rules caution (except `rulesOnlyVerified`: a 3–4 score from a verified outside sender with
   AI under the suspicious line is not flagged, policy.js, 0.6.40) or flagged, or AI ≥ move line (inside), or AI ≥
   suspicious line, or adult → `flag`; else `none`. Reader's own proven personal account: AI alone doesn't flag
   (policy.js).
8. `selfPersonal` (reader's own name, verified personal account) without outside confirmation: never moved; `flag`
   (or `none` when proven and only AI/spam/strict would move) (policy.js).
9. Trigger: `rules+ai`, `rules`, `ai`, `spam` (policy.js). Monitor mode → `would-move`; brake on → `would-move`,
   `braked`; else `move` (policy.js).

### After `decide` (src/pipeline.js)
- Spam senders list → move as spam; brake re-checked; a user-placed email is only flagged.
- `none` → Promotional check (never moved unless the company was answered Spam), Spam learning, sender
  standing learning, toll-free phone sightings learning (0.6.267).
- Remembered / campaign / near-copy admin answers: Safe answers → `flag`; Phishing/Spam near copies move.
- Sender standing (src/standing.js, 0.6.76): when the AI alone objects for a domain with standing (≥ 30 days, ≥ 5 active
  days, ≥ 10 clean emails, or a Safe answer) and the email matches its profile, it is cleared or sent to Review instead
  of moved; blocked by signs matching `BLOCKING_SIGNS` (standing.js).
- Campaign hold: copies not `strong`, not an admin decision, beyond `CAMPAIGN_HOLD_AFTER` → `would-move`.
  Strong evidence is never held.
- Domain-wide and spam brakes.
- Trash: `trashWhy` (policy.js) only for outside mail already moved, kinds/AI line/rules score as configured.

### Shadow "combined score" (src/combined.js, 0.6.195; changes no verdict)
Log-odds model: PRIOR by sender kind, PROOF kinds decide (combined.js: sender-domain-blocked/-listed, scam-sender-list,
lumu-header, org-domain-inside, watched-lookalike-sender/-reply-to, young-lookalike-sender, duplicate-headers), clue
GROUPS counted once (combined.js), SPAM kinds, MOVE_AT 3, SUSPICIOUS_AT 1. Shown in Health → Combined score.

## Counts

- **148 kinds of sign**, in the groups above, and **28 signs with no kind** (the dashboard and the combined score
  group those by their text).
- `campaign-copy` (weight 0) is only on a stand-in record for a campaign copy an admin confirmed; the checks never give
  it.
