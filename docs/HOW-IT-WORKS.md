# How it works

What the service does with each email, what keeps it careful, and how it decides; then how it is deployed. For a
step-by-step install see [QUICKSTART.md](QUICKSTART.md); for every feature in one list, [FEATURES.md](FEATURES.md); for
every sign and its weight, [SIGNALS.md](SIGNALS.md); for the dashboard page by page, [DASHBOARD.md](DASHBOARD.md).

S.P.R.U.C.E Mail Protection Service checks every new email in your Google Workspace domain with the same
checks and AI model as the S.P.R.U.C.E+ browser extension. It moves suspicious ones to Spam, or in
monitor mode only records them. An admin dashboard shows what was moved, why, which campaigns came in
and who was affected, and lets IT move an email back to the Inbox. Nothing is ever withheld: every email
reaches the user's mailbox, and the service only moves the suspicious ones to Spam (or not, in monitor
mode).

- **Runs in your own Google Cloud project** (Cloud Run, Pub/Sub, Firestore). Email is read through the
  Gmail API with domain-wide delegation and is not sent to any other service.
- **Its own checks, and the shared AI model.** `vendor/spruce/` holds the checks (`shared.js`,
  `decoders.js`) and the code that runs the phish-tiny model (`ai.js`). They began as the S.P.R.U.C.E+
  browser extension's; since 0.4.0 they are this project's own code, changed here. The model comes from
  **TinyPhishLLM**, the model's own public repository, which the extension uses too: each version pins
  one commit and every file's SHA-256 (`VENDOR.json`, by `tools/sync-model.js`), and every build of the
  image (install, update, Settings → Update) downloads the model from there and checks it
  (`tools/fetch-model.js`); the model's files are not in this repository. Since 0.5.0 the model runs in ONNX Runtime (the
  native engine, `src/engine/model.js`): about 25 times faster than the JavaScript that ran it, with
  the same answers.

## Careful by default

- **Monitor mode** (records, moves nothing) until you switch to enforce mode.
- **The AI doesn't read mail from inside the organization** (your domains, DMARC passing) unless
  you turn it on (Settings → Policy, "AI reads staff email"; `AI_SCANS_INSIDE`). The rule checks read it
  as any email (its links, its headers and the rest), and can move it, for example when a staff
  account is compromised and sends dangerous links. Even when the AI reads it, its score alone doesn't
  move inside mail unless you turn on **"Let the AI alone move staff email"** (Settings → Policy, with a ticked
  agreement; `AI_MOVES_INSIDE`), off by default.
- **Skip review** (0.6.65, its own section of Settings → Policy; Straight to Spam in 0.6.59; `STRICT_SPAM`), each item off
  by default and turned on with a ticked agreement: **forged headers** (a message ID claiming a mail program it never
  came through, Received lines copied from other emails, From or Subject repeated), **spam headers** (another mail
  system's spam flag, a bulk mailer's unfilled placeholders, a home-made mailer), **sender on a threat list**, **failed
  sender check** (Gmail's DMARC check: the From address isn't confirmed as the sending domain's: forged, or the sender's
  mail is set up badly), **no sender check** (no DMARC policy at all) and **dangerous links**. Outside mail with a sign
  turned on goes straight to Spam and never waits in Review (monitor mode: "would move"). Each says what can go wrong
  (mailing lists breaking DMARC, a business briefly listed, a newsletter tracker listed by mistake). Trusted senders
  Gmail confirms and mail from inside never are; the brake and a campaign's hold still apply.
- **Send to Trash** (0.6.264, its own section of Settings → Policy; `TRASH_AI_THRESHOLD`, `TRASH_RULES`, `TRASH_KINDS`),
  every part off by default and turned on with a ticked agreement: moved mail of the kinds chosen goes to its reader's
  Trash instead of Spam. **AI score** from its own line, which starts at the AI move line and can only be higher (a move
  line raised later raises it too), for the kinds the admin chooses (`TRASH_AI_KINDS`): phishing by the AI's phishing
  score (the default), spam by its spam score, adult content and sextortion by the higher of the two; **rules, high score** from a score of 5 or more; **threat lists and dangerous
  links**; **spam**; **sextortion and adult content**. It only changes where moved mail goes, never what is moved; mail
  from inside always goes to Spam; monitor mode records "would be trashed"; the brake and a campaign's hold apply as
  before. Gmail deletes the Trash after 30 days; Release takes an email out of it, back to the Inbox. Admins can also
  **Move to Trash** by hand (an email's page, several selected in Mail → Emails, or Trash all copies of a campaign), in
  monitor mode too, and **Restore** it; moderators can't. No new Gmail permission (`gmail.modify` allows both).
- **Mail dressed up as inside is outside mail:** a staff address that fails Gmail's DMARC check is read
  by the AI and gets a sign of its own ("claims to come from inside your organization"), and so does an
  outside sender whose name shows one of your addresses ("it@your-district.org" <x@elsewhere>).
- **Allowlisted senders and domains** are never moved (Settings → Sender lists, or `ALLOW_DOMAINS` and
  `ALLOW_ADDRESSES`). Your own domains can't be allowlisted, so a staff account taken over can still be
  caught.
- **Allowed link domains** (0.5.73, Settings → Sender lists, or `ALLOW_LINK_DOMAINS`) are link sites a phishing
  list flagged by mistake, such as a newsletter's click tracker: a list's listing of their whole domain no
  longer flags their links, in anyone's mail, and the email shows a note saying it wasn't counted. A listing
  of the exact page still does, and (0.6.246) so does a listing of another of its subdomains (allowing
  `site.example` passes over a listing of `site.example` or `www.site.example`, not of `login.site.example`,
  unless its "Also pass over listings of its subdomains" box is ticked, stored as `*.site.example`). Cloudflare, Safe Browsing and where each link leads
  are checked as before. Sites where anyone can put up a page, link shorteners and your own domains can't be added.
  (0.6.278) Their links aren't called a well-known brand's look-alike either (the other link checks still apply), and an
  admin's **Safe (false alarm)** answer on an email with a link called a look-alike adds that link's domain here by itself (Undo on the
  email takes it off).
- **Both need DMARC to pass.** The allowlist and "inside the organization" go by the From address,
  which anyone can write. They count only when Gmail's own DMARC check passed for its domain. A
  forged allowlisted or staff address is judged like any mail from outside, and the record says so.
  When Gmail writes no DMARC result at all for one of your own domains (it happens on mail between two
  accounts of one Workspace), it is worked out from the SPF and DKIM results Gmail did verify, as DMARC
  defines it (0.6.3). Other senders keep what Gmail wrote. (0.6.200) An outside email that passed on arrival and was then
  forwarded inside your organization (automatic forwarding or a rule's copy, often with a compliance rule's "[EXTERNAL]"
  added) counts as confirmed by the result Gmail kept from its first arrival, sealed by Google (ARC).
- **Brakes that still protect a whole district** (`src/pipeline.js`, `brakes`):
  - **Moving clear phishing is never paused.** "Strong evidence" means the rules flag it *and* something outside
    the email confirms it: a blocked or listed link, a listed or blocked sender, a brand-new look-alike
    domain, or DMARC failing. Every copy is moved, to every mailbox.
  - **On weaker evidence, moving pauses per campaign.** Once `CAMPAIGN_HOLD_AFTER` (25) copies of one
    campaign were moved without outside confirmation, the others are left in the Inbox, like any email
    not moved, and recorded, until an admin decides: **Confirm phishing** moves every copy to Spam,
    **False alarm** moves the moved ones back to the Inbox. Other mail keeps moving.
  - **A domain-wide brake as a last resort:** more than `BRAKE_PER_HOUR` moves in an hour (by default
    half the watched mailboxes, at least 100) stops moving everywhere. That is a misfire on many
    unrelated emails, not one campaign. Counted exactly. While it is on, emails are left in the Inbox;
    **Resume, and move those to Spam** moves them afterwards. (0.6.63) Spam (padded list mail, the AI's spam answer,
    Spam senders, Spam learning) is counted apart, against its own limit (`SPAM_BRAKE_PER_HOUR`, by default the same
    number): too much spam stops only spam, with its own Resume on Today, and never stops phishing from being moved.
    A sender an admin put on Spam senders isn't held by the campaign hold either; one Spam learning added is.
  - **(0.6.222) The brake can be turned off,** in Settings → Policy → Safety brake (Off), or with `BRAKE_PER_HOUR=off`.
    It is on by default. Someone could flood the district with mail that gets moved to trip it on purpose, so once the
    service has proven itself an admin may turn it off. **60 days in enforce mode are recommended first, not required:**
    the brake guards against the service itself misfiring, and 60 days usually show it doesn't, but someone tripping it
    on purpose can't be made to wait. Before then the page explains the recommendation and asks the admin to tick
    "I understand". The 60 days count from the switch to enforce mode, and going back to monitor mode starts them again;
    a brake trip does not. While the brake is off, nothing stops moving: the moves are still counted, and passing the
    automatic limit raises an alert (`brake-off-limit`, once an hour). Turning it off is an alert (`brake-off`) saying
    who did it and whether it was before the recommended 60 days; the weekly summary says it is off. Spam's own brake
    stays. A settings file never turns it off.
  - **Alerts by email** when a brake engages, moving a campaign pauses, a large campaign arrives, Gmail goes
    quiet, or a scheduled job fails (`ALERT_EMAIL`, Cloud Monitoring).
- **Every move can be undone** from the dashboard, and by the user: an email the user moves back
  out of Spam stays in the Inbox. It is recorded as moved back by the user (a false alarm unless an
  admin marks it phishing), and an alert asks an admin to check when the checks had flagged it, or (0.6.222) when the
  AI alone moved it as phishing. Spam taken back is not an alert (Spam people took back, below).

## How it decides

For each new Inbox message:

1. The raw message is read the way the extension reads an opened email:
   - the sender, and Gmail's own DMARC/SPF/DKIM results;
   - the links, unwrapped offline;
   - the text a person sees, plus how the email hides text: filler after a large blank gap, or a body
     that is only pictures;
     (0.6.103) Hiding is judged as a browser shows it: a font size or visibility a parent sets can be set back by
     its children, and (0.6.279) a tiny font size hides text, never a picture (a logo or store button in a font-size:0
     cell, and its link, is seen; 0.6.280: of an email with more than 8 links, the AI is told the flagged ones first, then
     each site not yet listed, in the email's order, so a template's header links don't crowd out the one the email is
     about); quote markup sets text apart only in a reply (0.6.106: one whose earlier message Gmail's thread really
     holds; 0.6.176: and the reader wrote in that conversation, else the quote is read like the rest), and links in a quote or in hidden text are still
     looked up (security services, phishing lists, site age). HTML over 2 MB is read to 2 MB, and nesting past 400
     levels is flattened;
   - its attachments and pictures (0.5.34): QR codes in pictures, PDFs and Office files (0.6.189: every picture shown in the
     email gets a quick look for a QR code's corner squares, and one found is read in full; the rest are read in full when the
     email is only pictures or turns out suspicious or worse; attached files always in full; 0.6.221: the words in an
     attached picture are read when an outside email's own text is under 200 characters, so a bill sent as a picture under
     a line or two of text reaches the "call this number" checks; 0.6.191: Settings → Policy →
     Picture checks, Full, reads every picture in full and the words in up to 6 pictures an email every time; 0.6.192: Adult
     pictures, off by default, a small picture model's look for explicit pictures, never counted alone), links in PDFs and
     Office files, web pages and SVG pictures sent as files (a sign-in form, a script that builds or
     redirects the page), double extensions, programs and disk images, archives or PDFs that need a password,
     documents with macros ((0.6.217) by content, not only by name: a program renamed "invoice.pdf" is caught by its
     own first bytes, an old-format Office file (.doc, .xls, .ppt) by its macro streams, and every macro-capable
     Office ending (.dotm, .xlsb, .ppsm…) is opened as an Office file). The links found are checked like the
     email's own. (0.6.102) Pictures, PDFs and Office
     files are decoded in separate worker threads with a time and memory limit, so a file built to stall or
     exhaust the service only goes unread (with a small sign) instead of holding up everyone's mail.
2. The checks add up their signs:
   - forged or spam headers;
   - a brand-name or look-alike sender, or one named after the recipient;
   - dangerous links (0.6.25: one weight however many: 5 for a blocked or listed site, a look-alike of a brand's
     domain, a name hidden before an "@" or code to run; 3 for a site registered in the last 90 days or on
     Spamhaus's lists; 2 for links flagged only because their text shows another, well-known site);
   - claims to be safe, and requests for passwords, codes, money or remote access;
   - a new sender from outside the organization;
   - a fake reply chain ("RE:" answering nothing this mailbox has, 0.5.33): 2 when its headers name no earlier email,
     1 (0.6.23) when they do but the mailbox doesn't have it (copied in partway, or the earlier mail deleted);
   - a QR code, a sign-in page or script sent as a file, a risky attachment (0.5.34). (0.6.227) A QR code counts only when
     where its link leads isn't known to be safe (1: a new or unknown site, a short link not followed, a page anyone can make,
     a dangerous link), or when it leads to a Google Form asking for a password, a sign-in code, a user name and sign-in or
     numbers a thief uses (1; 0.6.229: the form itself counts 3, whatever leads to it, a link, a written address or a QR
     code; the form is read only with Landing page on, which needs Follow links on; 0.6.231 fixed forms never being read). A QR code whose link leads to your own domain, an
     allowed link domain, the verified sender's own domain, a well-known site's own page or a site clean and registered a
     year or more, or that holds no web link, adds nothing.
   - "call this number" scams: a phone number to call about a purchase you didn't make (also "if this looks
     unfamiliar"), and (0.6.18) a bill or renewal for security software or a tech-support plan (McAfee, Norton,
     Geek Squad…) with an amount and a number to call, sent from a free mail account: flagged on its own;
     (0.6.111) the same for the other companies the scam bills under (PayPal, Venmo, Coinbase, Amazon, Apple, Microsoft…),
     an invoice sent through a real payment service whose note says to call about a charge (5), such a bill from another
     company's domain (3; 5 when Gmail couldn't confirm the sender; never from a company the checks know, so a bank's
     fraud alert naming a shop isn't one), the scam's text in an attached document or picture with the email all but empty
     (3), and numbers written to slip past filters (the letter O for a zero, invisible characters); (0.6.182) never a
     payment service's own receipt ("paid you", "you sent") confirmed by DMARC, whose footer gives its support number;
     and not when every number it gives is known (Settings → Sender lists → Known phone numbers), including a company's
     toll-free number learned from a safe answer or (0.6.267) from its own clean mail confirmed by Gmail, seen on 3 days at
     least a week apart with nothing from it flagged (counted only in that company's own mail);
   - (0.6.230) the service's own fact phrases ("(your organization)", "sender check: dmarc pass") written into the sender's
     name or the subject to fool the AI: 5 from outside (0 from inside), and they are taken out before the AI reads it;
   - (0.6.115) the picture-only lure: a message cut into picture pieces with no text (a fake invoice in a dozen slices,
     so that no one picture reads as a lure and filters that read text see nothing) counts 2, 3 from a personal account,
     and its pieces are put back together and read as one picture, so the other checks (the "call this number" scam, the
     AI) see its words; a file named after the reader (their name in the To line, or their address's name) counts 3 from
     a personal account or an unconfirmed sender, 1 from a company Gmail confirmed;
   - (0.6.111) a link to a Google Apps Script web app (`script.google.com/macros/…`): anyone with a Google account can
     publish one on Google's own address: 3, suspicious on its own; not your own Workspace's scripts;
   - (0.6.220) **Words written to slip past filters.** The scam, callback, request and self-vouching checks read the text
     with invisible characters taken out (zero-width spaces, soft hyphens) and each word that mixes Latin letters with
     Cyrillic or Greek look-alikes read as Latin ("pаssword" with a Cyrillic а); a word wholly in another alphabet is left
     alone. Such words are noted (`disguised-words`, 0: measured first). Phone numbers count also without separators
     (+18005550199, a toll-free 8005550199), with long or spaced dashes, or as (800)5550199. A long email's middle (past the
     first 15,000 characters and before the last 5,000) is read by those checks too, up to 200,000 characters; more than
     2,000 characters of hidden text is noted (`hidden-text-bulk`, 0). Bold "math" letters (𝗦𝗮𝗹𝗲) count 1, once an email
     (2 in the subject and 2 again in the text before).
   - (0.6.111; 0.6.113 **Settings → Google Classroom**) a Google Classroom invitation (to join a class or to co-teach)
     from someone the district doesn't expect, judged by the teacher groups, the student groups and the allowed Classroom
     domains set there (only Classroom's own invitation emails are): an account of your own domains that isn't in a
     teacher group (a student's "rogue" class), 3 (0.6.220: a name with a title, "Mrs. Jane Madeup", is that teacher's, and
     "Ms. Madeup" is when exactly one teacher in your groups has that surname); (0.6.116) an account of one of your own domains that isn't on the
     allowed list, once any of yours is (a students-only domain whose accounts shouldn't run classes), 3; an account at
     another organization that isn't an allowed Classroom
     domain, 3, or 5 when sent to someone in a student group; only a name shown, and not a teacher's (the teacher groups'
     names, or the directory's when none is set), 3. A personal account shown in it was already 5 (0.5.17). (0.6.121) A
     Classroom notification about someone in those groups, or from an allowed domain of yours, is your organization's:
     the AI reads "(your organization)", not "outside your organization", and its score alone never moves it. (0.6.124) It
     is inside mail in every way: with "AI reads staff email" off (the default) the AI doesn't read it at all, and neither
     the spam signs nor Skip review move it; a notification showing an account of any of your domains (a student's at a
     students-only domain too) counts, and a name only from the groups; only an invitation is asked who may run classes.
     A class run from a personal account (a student's own Gmail, or a stranger inviting staff) is never inside: 5 and read
     by the AI, as before. A platform's notification domain (`classroom.google.com`, `docusign.net`…) never goes on Spam senders. The groups are
     read every 12 hours as `DIRECTORY_ADMIN`, with the access the admin and moderator groups already use; their members
     are kept in memory only. (0.6.136) Likewise a Google share or notification (Drive, Docs, Sheets, Forms, Calendar)
     sent by one of your people (Gmail confirmed Google sent it, and the account it names is of your domains and in your
     directory; for a Google Meet call, which names only an address, always in your directory; for a Docs comment, which
     names only the person, a name in your directory) is inside mail: the AI doesn't read it by default, and only the rules move it
     ((0.6.218) except where the person is known only from the notification's own text or the account's name, which its sender
     can write: the AI reads those, and a high score leaves them for review);
   - a mass mailer's placeholder left unfilled in the subject ({{Offer_Code}}, 0.6.18).

   A score of 3 is amber, 5 is flagged.
3. The phish-tiny model scores the email (0–100%).
4. The policy acts:

| Situation | Action |
|---|---|
| The rules flag it (score 5+), from any sender | **Move to Spam** (with the Gmail labels turned on: `SPRUCE/Moved`, `SPRUCE/Phishing`) |
| The AI scores **90%** or more (`AI_MOVE_THRESHOLD`), sender outside the organization (or a staff address without DMARC passing): the AI score alone, no rule, link check or other sign needs to agree | **Move to Spam** |
| **Spam, not phishing** (0.6.19): list or marketing mail (an unsubscribe header or link) that hides a block of unrelated text below the message, with nothing else suspicious; not from an established sender (0.6.27: Gmail verified it and its domain is a year old or more, as real newsletters pad their emails too) | **Move to Spam** as spam (trigger "spam"; the user can take it back out) |
| (0.6.55) **The AI's spam answer** (a model that has one: phish-tiny 0.26.0 on) is **90%** or more (`AI_MOVE_THRESHOLD`): a business's bulk marketing, from an outside sender Gmail couldn't confirm (DMARC), not in Gmail's Promotions tab, the rules clean and the phishing answer under the suspicious line | **Move to Spam** as spam, by the same rules (`MOVE_ON_RULES`, monitor mode, the brake) |
| Same, in monitor mode, or while moving is paused (a campaign on weaker evidence, or the domain-wide brake) | Left in the Inbox, recorded as "would move" (a paused one can be moved later) |
| An admin dismissed the campaign as a false alarm | Recorded as suspicious, not moved |
| The user moved it into the Inbox themselves, and the service hadn't checked it | Checked and recorded, never moved (an alert if flagged) |
| Sender inside (your domains, DMARC passing), and the rules don't flag it | Nothing: the AI doesn't read it (with "AI reads staff email" on: a score of 90% or more is recorded as suspicious, not moved by the AI alone; with "Let the AI alone move staff email" on: moved, as from outside) |
| A rules score of 3 or more, or an AI score of **65%** or more (`AI_SUSPICIOUS_THRESHOLD`), below what moves it | Recorded as suspicious, not moved |
| (0.6.40) The same rules score of 3 or more from an outside sender Gmail confirmed (DMARC), with the AI under the suspicious line | Nothing: the rules alone are too weak to ask about (newsletters and notices trip them). Staff mail, a platform's notification (a share) and a link check's verdict still count |
| (0.6.56) An **identical email an admin marked safe** (the same sender, subject, text, links and attachments, by a one-way fingerprint), Gmail confirming the sender and nothing outside the email against it; or a copy of a campaign an admin dismissed | Answered the same way: recorded as Not phishing, never moved, not listed for review (Settings → Sender lists → Remembered answers, 90 days) |
| (0.6.159) A **near copy of an email an admin answered** (the same template with other numbers, amounts, dates or names, by a 128-bit fingerprint that keeps no text), from the **same sender organization**, Gmail confirming the sender (DMARC) on both; never mail from inside, a share, a forged or another sender. A Safe (false alarm) only when the copy has no sign the answered one didn't have (never a look-alike, a list, a dangerous link, a request for bank details, a wire or a password), leads to no new site, reply address or kind of attachment, and the AI finds it no more like phishing (Settings → Policy → Near-copy answers: all, the default; Phishing and Spam only; off) | Answered the same way: Safe as above; **Phishing or Spam: moved to Spam** (enforce mode, the brake counts it; monitor mode: "would move"). Its page says "Answered like a near-copy (N% alike) of an email answered … on … by …"; Undo within the hour; Settings → Sender lists → Remembered answers, 90 days |
| (0.6.158) **Adult content** (explicit sexual wording or an adult site's promotion: one explicit phrase, or two weaker terms together) or **sextortion** (a claimed compromising recording, a payment demand and a deadline or threat), from an outside sender, Gmail confirming it or not, promotional or not | **Move to Spam**: adult content as spam, sextortion as phishing (extortion); `MOVE_ON_RULES`, monitor mode and the brakes apply. From inside: recorded as suspicious, never moved for this alone |
| (0.6.52) **Promotional**: Gmail put it in its Promotions category, or the sender signed a one-click unsubscribe (bulk senders must add one to marketing mail), or (0.6.55) the AI's spam answer is 90% or more (0.6.156: not from a correspondent: a sender with at least 5 clean emails over 30 days writing to Gmail's Primary tab, with no unsubscribe header; 0.6.157: nor from a person's own mailbox at a personal mail provider, iCloud or Gmail, writing to Primary with no unsubscribe header to at most 50 people here); from an outside sender Gmail verified (DMARC), and nothing else found | Never moved for that: listed in **Review → Promotional** for an admin to answer once per company (Spam, or Keep); in enforce mode labeled `SPRUCE/Promotional` |
| Allowlisted sender, DMARC passing | Nothing |

(0.6.266) **Gmail labels** (Settings → Policy → Gmail labels; `LABELS`): every label the service adds in its readers'
mailboxes is optional, and all are **off by default**: one for each kind of email but Safe, `SPRUCE/Phishing`, `SPRUCE/Spam`,
`SPRUCE/Adult`, `SPRUCE/Sextortion`, `SPRUCE/Suspicious` (left for review) and `SPRUCE/Promotional`, and two for where the
service put it, `SPRUCE/Moved` and `SPRUCE/Moved back`. An email gets one kind label, the kind it is now: an admin's answer
replaces it, and Safe takes it off. Labels are added in monitor mode too (an email that would be moved gets its kind's
label). **Turning a label off takes it out of every watched mailbox** (Gmail removes it from every email that has it; the
emails stay where they are): the first mailboxes at once, the rest by the hourly job; an off label, or an old one, can be
taken out again with **Remove from mailboxes**. Before 0.6.266 `SPRUCE/Moved` (with a sub-label such as
`SPRUCE/Moved/Phishing`) and `SPRUCE/Moved back` were always added: after the update they stay in the mailboxes until
removed there; turning on the Suspicious label before 0.6.266 keeps `SPRUCE/Suspicious`, `SPRUCE/Adult` and
`SPRUCE/Sextortion` on until the labels are changed.

(0.6.258) **The dashboard's tag** beside each email (Mail, the email's page, Review; 0.6.259: first in Mail → Emails'
"What happened" column, where the tags line up) says what the service took it for:
**Phishing** only for mail moved, or that would be in monitor mode (rules 5 points or more, the AI's move line, a phishing
list); **Unknown** (grey) for mail left for review as suspicious, until it is answered; Spam, Adult, Sextortion and
Promotional as before. Beside Unknown, a note says when the AI and the rules disagree ("The AI reads it as genuine (1%);
the rules found 4 points."). The judging is unchanged. (0.6.260: Review's list rows too, which still said Phishing
until then; Review's Kind filter has Unknown.) (0.6.263) Once an admin or a moderator has answered it, Mail → Emails shows
the answer instead, with a check mark: ✓ Phishing, ✓ Spam or ✓ **Safe** (green); its tooltip says what it came in as.
The email's own page keeps what it came in as, with the answer under it. Not sure, and its reader moving it back,
change nothing.

It also looks things up (`src/intel/`; `docs/PRIVACY.md` says exactly what is sent where):

| Check | What is sent | What it adds |
|---|---|---|
| **Cloudflare Security DNS** | host names of link sites (0.6.228: and of web addresses written in the email, not linked), the sender's domain and its organization's domain | a blocked link is dangerous; a blocked or nonexistent sender domain is a sign (a sender subdomain with no DNS records of its own, common for newsletters and no-reply addresses, is judged by its organization's domain, and is never "made up" when that domain exists or Gmail verified the sender: 0.5.62) |
| **Google Safe Browsing**: optional, off by default. An admin adds the API key (kept in Secret Manager) and turns it on in Settings → Google Safe Browsing | link addresses (no `#…`; one-time links without their query); answers kept (a clean one 2 hours), and (0.6.139) nothing asked once Google's daily quota is used up, until it resets; (0.6.140) normally nothing at all: Google's lists are kept here (every 30 minutes) and links checked against them, Google asked only with the first 4 bytes of a hash that matches | a listed link is dangerous |
| **Phishing lists** (OpenPhish, Phishing Army, HaGeZi Threat Intelligence Feeds, TweetFeed, Sefinek) | nothing: downloaded once a day (a list that misses its download: tried again every 3 hours, a red banner on Today, an alert to the admins, and Settings → About, Threat feed downloads (0.6.211; was Phishing lists), shows it with a Re-check button), matched in the service. A download with the same entries as the day before isn't written again, and still counts as downloaded (0.6.7) | listed links are dangerous; a listed sender address or domain is a sign. TweetFeed (domains researchers reported in the last 30 days) is a community report: a reported link is amber and a sign of 2, never dangerous on its own. Your own domains count only as exact listed links and addresses, never as a whole site or domain. (0.6.215) The big platforms (Google, SharePoint, Dropbox…) likewise: a listed page there counts by its exact address, and nothing can list the platform whole. (0.6.281) Nor a link shortener's or a mailing service's click tracker's whole domain (hubs.ly, bit.ly, sendgrid.net…): every company using the service would match; its exact listed page still counts, and a short link is followed (Follow links) and its destination matched. List matching is canonical: an entry matches the same page written as http or https, with tracking parameters (utm_*, fbclid, gclid…) added, or percent-encoded differently |
| **Site age** (registries, RDAP) | domain names, to their own registry | brand-new link sites and sender domains are signs (stronger with sign-in or payment wording) |
| **Brand ownership** (0.5.64; DNS over HTTPS and RDAP) | when a sender's name claims a brand its domain isn't known to be, or (0.6.17) a link goes to the sender's own company-named domain behind another site's text: the domain names | whose the domain is, from public records (its name servers, DMARC reports, a corporate registrar and registrant; 0.6.45: a corporate registrar and DMARC reports sent to the very same company's mailbox as the brand's, as Capital One Shopping's are; 0.6.46: name servers both use under a third domain named after the company; 0.6.47: the registrant organization from WHOIS when RDAP leaves it blank, as Com Laude does for Microsoft's sharepoint.com), as in the extension; since 0.6.46 the brand list keeps only each brand's main domain, every other one is proven this way (kept 60 days; a failed lookup 6 hours), "likely" counts half a point when the sender check passed, and a link between a brand's own domain and one proven its isn't counted; since 0.6.48 there is no hand-kept company list at all: the domains proven a company's are learned and shared by every instance (60 days), "likely" is enough for a link, and a link between two of the sender's company's other domains is proven against that company: "Xoom by PayPal" from xoom.com (PayPal's name servers) is no sign; unproven, the sign stays. A government agency's name on GovDelivery (Granicus, the service agencies send bulletins through: "IRS Newswire" <irs@service.govdelivery.com>) is no sign unless its sender check failed (0.5.70). "Business via QuickBooks" (a brand only after "via") from the sender's own address, its DMARC passing, is no sign either, unless the domain carries the brand's name (0.5.74). A link whose text shows another site but which goes to the sender's own domain, its DMARC passing, Cloudflare finding nothing, and the domain named after one company (email-lakeviewhotels.example: Lakeviewhotels): when public records prove the domain is that company's, it is a note of no weight, not a dangerous link; a company's own click tracker, also behind a partner's text on a co-branded card (0.6.17). A brand's name from a domain the public records show is an established company's (a corporate registrar and long registration) but not the brand's (a bank sending mail about the card it issues in the brand's name): no sign when its DMARC passes, every link goes back to its own domain, none is flagged and the domain isn't new or listed (0.6.20). A brand's invoicing run by a payment company from its own domain (Walmart Business's Pay By Invoice from TreviPay): no sign when its DMARC passes, and the AI is told it is the brand's own sender (0.6.28). Any other such sender is learned: a reviewer's False alarm on an email whose only sign was a brand's name from another verified domain remembers that brand and domain (Settings → Sender lists → Brand senders your reviewers confirmed; 0.6.29) |
| **Spamhaus** (0.5.37): optional, off by default. An admin adds the district's free DQS key (Secret Manager) and turns it on in Settings → Threat feeds → Spamhaus | the sender's domain and up to 5 link sites' names, by DNS, at most `SPAMHAUS_DAILY_MAX` (90,000) lookups a day | a link site on the Domain Blocklist for phishing, malware or botnet control is dangerous (the sender's domain: strong evidence); low reputation or an abused site: a sign; a domain first seen in the last 24 hours (ZRD): a sign |
| **abuse.ch** (0.5.37): optional, off by default. An admin adds the district's free Auth-Key (Secret Manager) and turns it on in Settings → Threat feeds → abuse.ch | nothing (0.6.231: URLhaus's 30-day export, about 31 MB that abuse.ch sends slowly, is downloaded once in parts, one an hour, then its API's 1,000 newest addresses every hour (0.6.240; every 4 hours before), with the export filling in the background if they don't reach back far enough; rate-limited, it holds a client for 72 hours, so it isn't asked again for 73): URLhaus, ThreatFox and (0.6.217) MalwareBazaar's recent files (fingerprints of the past 48 hours' malware) are downloaded once a day and matched in the service | links spreading malware, malware sites and control servers are dangerous, as the phishing lists'; (0.6.145) ThreatFox's server addresses are matched against the server that delivered an email to Gmail (measured, not counted yet); (0.6.217) an attached file whose fingerprint (SHA-256) is on MalwareBazaar's recent list is known malware (5, strong evidence), whatever its name |
| **YARA scan of attachments** (0.6.225): optional, off by default (Settings → Policy, "Attached files"; `YARA_SCAN`) | nothing: YARAify's public rules (abuse.ch, CC0) are downloaded once a day and each attached file is scanned inside the service with YARA-X. With the abuse.ch key, a program, script, archive, Office file or PDF has only its SHA-256 fingerprint looked up in YARAify (the file is never sent) | a file matching a rule that names a malware family is a sign of 5 (likewise what YARAify already found on that fingerprint); other rules are shown, not counted yet |
| **SSL Blacklist** (abuse.ch, 0.6.224): on with the phishing lists, free, no key (`SSLBL_LISTS=off` turns it off) | nothing: its certificate fingerprints are downloaded once a day and matched in the service (0.6.231: its botnet control servers' address list is no longer downloaded: abuse.ch retired it on 2025-01-03 and it has no entries) | a link whose site is at a botnet control server's address, or whose server showed a certificate botnets use (with Follow links on), is dangerous (5); the sender's domain at such an address, or the server that delivered the email being one, is a sign of 5 |
| **Lumu** (0.6.132): optional, off by default. An admin adds the district's Lumu Defender API key (Secret Manager) and turns it on in Settings → Threat feeds → Lumu | nothing about email: the district's open Lumu incidents are asked for at most every 10 minutes (after Gmail's notifications, and hourly; since 0.6.170 also, once, the last 175 days' incidents, closed ones too) and their domains and server addresses matched in the service | a link to, sender from or reply asked to a domain of a phishing, malware, C2C, DGA or mining incident is dangerous; (0.6.170) a domain or server address of one anywhere in the headers (Return-Path, signatures, Message-ID, every server it passed through) counts 5; mail already delivered with it is checked again within minutes. (0.6.170) Kept after the incident closes, until an admin removes it (Settings → Threat feeds → Lumu → History). Spam and muted incidents aren't used |
| **FTC reported numbers** (0.6.199): optional. An admin adds a free api.data.gov key (Secret Manager) in Settings → Threat feeds → Reported numbers (FTC & FCC) | nothing about email: past days' Do Not Call complaints are downloaded by the hourly job; only the reported company numbers and their counts are kept (30 days) | a "call this number" email giving a number reported in the last 30 days gets 2 more points. Settings → Sender lists → Known phone numbers: numbers your admins know (a vendor's support line) never count |
| **FCC reported numbers** (0.6.199): always on, no key | nothing about email: once a day, the business numbers named in the last 30 days of the FCC's unwanted-call complaints (one request); only the numbers and their counts are kept | a "call this number" email giving a number it names gets 2 more points (3 when the FTC's list names it too) |
| **The look-alike watch** (0.5.36; `LOOKALIKE_WATCH`): a pass a day over look-alike names of your domains (a letter left out, swapped or replaced, other endings, `-k12`, `schools`…), Settings → Look-alikes | those names only, to Cloudflare's public resolver | a newly registered look-alike is an alert; mail from it, replies to it and links to it are strong signs (one there before the watch: a small sign; one marked as yours: none) |
| **Certificate logs** (0.6.162; Settings → Policy → Certificate logs, `CERT_WATCH`, off by default): a second source for the look-alike watch, crt.sh's search of the public Certificate Transparency logs, once a day | your domain's name (its label, `maple-schools`) only, to crt.sh | a domain whose own name contains yours (or is one change from it) and got a web certificate joins Settings → Look-alikes, "found in certificate logs": the same alert and sign as one the DNS watch finds (a vendor's site named after you, `yours.vendor.example`, never counts) |
| **The sender's mail records** (0.6.162; always, for outside mail) | the sender's and Reply-To domains (MX), and a confirmed sender's BIMI and DMARC records, to Cloudflare's public resolver, a day per domain | measured, not counted (weight 0): a sender or Reply-To domain that can't receive mail (`sender-no-mx`); a verified brand, BIMI with a Verified Mark Certificate and DMARC at enforcement (`bimi-vmc`, evidence toward genuine). The logo and certificate are never downloaded |

### Reputation check before a newsletter's link is called dangerous

A link whose text shows a well-known
site but goes somewhere else is dangerous, except when it goes through the click tracker of the mail
service that sent the email, and the lookups vouch for that service. The sending service needs no list:
it is the third party whose DKIM signature Gmail verified on the email (link.mail.beehiiv.com in an email
signed by mail.beehiiv.com for a podcast's own domain; never the sender's own domain). The lookups:
Cloudflare and the phishing lists checked its domain and found nothing (nor did Safe Browsing, when on),
and its registry date isn't recent (180 days or more; 0.6.177: a date the registry didn't give no longer
vouches, except for a known email service's tracker). (The engine's own click-tracker recognition, such
as Mailchimp's, SendGrid's and, since 0.6.24, Adobe Campaign's, still applies.) Then it is a warning: the link is amber,
and the email gets 1 point, never enough to move it alone. Blocked, listed, recently registered, or not
checked (a lookup that didn't answer): dangerous, as before. (0.6.219) With Follow links on **All links**, up
to 2 such tracker links an email are followed, so the link is judged by where it ends instead: not flagged when
it ends on the site its text shows, dangerous when it ends anywhere else. This catches a lure sent from a
hijacked mailing account. The mailing service counts that request as the reader's click. With Short links only
or Follow links off, nothing changes.

### Re-checking delivered mail

(0.5.35; Settings → Policy, on by default; `RECHECK`). Phishing sites are
often put on a list hours after their email arrived. Each email left in the Inbox keeps, with its "checked"
marker, short one-way hashes of its link sites and sender (never readable, never shown). When a phishing
list's daily download adds one, every email of the last 7 days (`RECHECK_DAYS`) that has it, in every
mailbox, is read again and checked in full, and the policy acts as on arrival: moved to Spam (enforce mode,
through the brakes) or recorded as "would move" (monitor mode). An email found suspicious on arrival is also
looked at again an hour and a day later (Safe Browsing or a list may know its site by then; 0.6.7: an hour later
is looked for up to 6 hours after it arrived, a day later up to 30 hours). Never moved by a
re-check: an email its reader already archived or deleted, or one an admin released or marked. Each is listed
on **Mail → Found later**, a red banner on Today and Messages says so, and the admins get an alert.

Since 0.5.51 two more things start a re-check:

- **A look-alike of your domain** that the look-alike watch finds, or that an admin marks a threat on Settings →
  Look-alikes: the delivered mail of the last 7 days sent from it, asking for replies to it or linking to it.
  (The hashes now include the sender's domain and Reply-To domains too, never a personal mailbox provider's.)
- **An update that changes how email is checked**: the mail delivered in the last 24 hours that is still in
  the Inbox (`RECHECK_AFTER_UPDATE_HOURS`), newest first, at most 5,000 emails (`RECHECK_AFTER_UPDATE_MAX`),
  over the next hourly runs. Only an update that changes the checks does this (a rule, a sign, the AI model,
  how the lists are matched, what the policy does with a score: `checksLevel` in `package.json` raised); one
  that changes only the dashboard, wording, documentation or installation re-checks nothing. Health →
  Activity says when it starts. (0.6.95) **How far back** is a Policy setting (Settings → Policy → Re-check delivered mail, since 0.6.191 one
  setting with the re-checks themselves: off, on but not after updates, or on and after updates looking back 6
  or 12 hours, 1, 2 or 3 days; `RECHECK_AFTER_UPDATE_HOURS` its default): each email is downloaded from Gmail again and
  the hourly job checks about 500 an hour, so a day of a large district's mail takes days. A new update drops an
  earlier update's emails still waiting that are older than its own window (they no longer pile up), and Today's
  **Stop the re-check after the update** drops the update's emails still waiting; the re-checks for the phishing
  lists, look-alikes and the second look go on either way. With nothing else waiting, Today's re-check card then goes
  (0.6.100); Recent activity says who stopped it, and Mail → Found later still lists what was found. (0.6.109) The stop
  stands even when an hourly run is under way at that moment, and a later update that changes how email is checked starts
  a new re-check of its own, counted from its start on Today (Settings → Policy → Re-check delivered mail: "On, not after updates"
  turns them off).

A lookup that fails leaves an email "not checked", never "safe". Links are **not** followed unless an admin chooses so in
**Settings → Policy → Follow links** (0.6.111, off by default), and the service then follows them itself (no outside
unshortening service or API): **Short links only** asks the short-link service (bit.ly, tinyurl, hubs.ly…) where a short link in an
outside email leads, never opening the page at the end; **All links** follows each link through its redirects as a
reader's click would, asking every site for its headers, and checks where it ends; since 0.6.135 a web page at the end is read as text (up to 64 KB, never run or kept) for a redirect written in it: a meta refresh or a script line with the address written out. (0.6.171) Each request has at most 5 seconds in all, each link 12 seconds and an email's links 20 seconds; (0.6.172) an email's links are followed at once.
(0.6.161) With **Settings → Policy → Landing page** on too (off by default), the page a followed link ends on is asked for once (one request, at most 5 seconds and 512 KB, no cookies, never run, no form sent, nothing else on it fetched) and read for a password field, a sign-in form sending elsewhere, the brand it names and whether the site is that brand's, and a parked page; only those answers are kept, and their signs weigh 0 (measured, not counted). (0.6.163) A sign-in address Follow links never follows (only because it says login, sign-in, verify or auth) may be read too, read-only, as a sign-in address: without its query string, never when its path looks like it carries a one-time code (a reset, magic or invite link, a long random token), one request, no redirect followed; the email's page says so. Each choice's risks and safeguards are on the setting's page and in `docs/PRIVACY.md`. Otherwise a short link is judged by its own host and by what decodes offline. (0.6.133) A short link that was followed is judged by where it ends: a list naming the short-link service's whole domain (`dub.sh`…) doesn't flag it, an entry for that exact short link still does. (0.6.134) Every site a followed link passes through on the way is checked too (the lists and Cloudflare), the destination is asked of Spamhaus first, and the sites on the way are kept for the re-checks. (0.6.111) Email
security gateways' link-protection hosts (`url.emailprotection.link`, `urldefense.com`, Safe Links…) are never taken
whole from a broad domain list such as HaGeZi's: one listed whole flagged every protected link.

### The AI model reads English only

(it was trained on English mail). An email clearly in another
language (its writing system, or the commonest words of Spanish, French, Vietnamese, Haitian Creole and
others) gets no AI score: the dashboard says so, the rule checks run as for any email, and the
retraining export leaves it out. A bilingual email with a real English part is read.

### Delivery reports from mail providers

(0.6.22): a "Delivery Status Notification (Failure)" or "Undeliverable"
from a big mail provider's own mail system (its mailer-daemon or postmaster address at google.com, googlemail.com,
gmail.com, outlook.com, hotmail.com, live.com, yahoo.com, aol.com, icloud.com or me.com), with Gmail's sender check
passing and written as a delivery report (multipart/report), gets no AI score: the model read its failure wording
as a lure. The rule checks read it as usual, the returned copy included. Forged or from anyone else, it is scored.

### The colleague-name check

the full names in your directory are read (by `DIRECTORY_ADMIN`, every 12
hours) and kept only as one-way hashes, in memory; an outside sender whose display name is one of them
("Jordan Exampleton" <someone@gmail.com>) gets a sign (3: amber; it moves mail only with
other signs, since staff sometimes write from a personal address), **when the email claims to be from inside**
(0.5.43): written from a personal email account, from an address imitating your domain or a brand-new domain,
with Gmail's sender check failing, with replies going elsewhere, with a title or your organization's name in
the sender's name ("Jordan Exampleton, Superintendent", also matched now), or asking what impersonators ask (a
favor, a phone number, gift cards, payment or payroll details, codes). A personal email account as the only reason
counts 2 (0.6.23: staff write from their own Gmail too), and 1 when the reader has written back in that conversation or
your organization has written to the address before (0.6.99); with any other reason, 3. (0.6.169) Since then: a personal
account as the only reason is shown but not counted (0), and any other reason counts 2 (on the emails one organization's
admins answered, the sign was on genuine mail 80 times in 81). People share names: a vendor's employee
with a colleague's name, writing a greeting from her company's own address, is shown but doesn't count. The same names are looked for in the
other address lines: **Reply-To** under a colleague's name going to an outside address (3: replies would
go to someone else), and a colleague **copied in** (Cc or To) at an outside address (1) or at an address
that imitates your domain (3: "I've copied our superintendent").

### A colleague's name on another staff account

(0.6.94, `src/staff-names.js`): mail from inside your domains that Gmail
confirmed (DMARC), signed with the name of someone else in the directory ("Jordan Exampleton" writing from
`sam.testwood@…`), counts 3: suspicious, listed in Review, never moved on it alone. An account taken over, or someone posing
as a colleague, writes like this; Gmail lets anyone change the name a reader sees. A platform's share for a person inside is
checked the same way. Names are compared loosely (order, case, accents, titles such as Dr. or Mrs., suffixes, initials and
brackets don't count), and the directory's aliases count as their owner's. Quiet for: the owner's own name; a name that is
nobody's (a nickname, a role, a group's name); an address that isn't a person's (a group, an alias the directory doesn't
list, a system account whose directory name is no person's name); two staff with the same name. **Safe (false alarm)** on such an
email allows its account (a school system, a merge tool or a shared office account that signs as staff): Settings → Sender
lists → **Accounts that send under staff names** lists them, Undo takes it back, and Remove checks it again. (0.6.221)
The allowance covers only the names it was marked safe for (the list's **Names allowed**, at most 20 an account): the same
account signing as someone else is checked again. One given before 0.6.221 covers every name, as before. The AI isn't
told (it doesn't read who sent inside mail).

### A staff account asking for credentials or payment

(0.6.221): mail from one of your own accounts (Gmail confirmed it)
that asks for a password, a code, a sign-in approval, new bank details, gift cards, a wire or remote access, and links to
a site outside your organization that isn't a well-known company's and that none of the companies with standing here use,
counts 1 (`inside-request-outside-link`). With the request's own 1 that is 2: not suspicious alone, suspicious with one more
sign. A taken-over staff account phishes colleagues this way, where most other checks are quiet.

### Lures the reader carries out

(0.6.235, `src/engine/lures.js`): their links pass every link check, because the reader
does the harm. "Paste this command" (ClickFix: open the Run box or a command line, paste, press Enter, with a command or "to
verify you are human") counts 5 (`paste-command`); a code to enter on Microsoft's or Google's device sign-in page
(microsoft.com/devicelogin, google.com/device) 5, the page with only the word "code" 3 (`device-code`); a Microsoft or
Google link asking you to let an app read your mail or files 3, 5 when Gmail couldn't confirm the sender (`app-consent`).
From one of your own accounts they are shown at 0, and the admins get the **taken-over account alert** (`account-takeover`,
docs/ALERTS.md): at once for these, and for the request with an unknown link above once it reached 3 of your mailboxes in a
day. Nothing is moved for the alert. With Landing page on, a "paste this command" page and a CAPTCHA in front of a page are
measured too (weight 0: `landing-paste-command`, `landing-captcha`).

### Shopping and delivery scams

(0.6.237, `src/engine/commerce.js`), half a point each, from outside only, so they add to
other signs rather than decide: a link to a shop registered in the last 90 days (a .shop, .store, .top, .online… address
or a shop page) with sale wording such as "80% off" or "store closing" (`new-storefront`; never a domain among the 100,000
most visited sites of the **Tranco list**, downloaded once a day, no key); a delivery in UPS's, USPS's, FedEx's, DHL's,
Amazon's or Walmart's name from a sender that isn't that company, whose links don't go to it, asking for a fee or a card,
or offering a package you didn't order (brushing) (`delivery-mismatch`); a UPS or USPS tracking number whose check digit
is wrong, in an email that names that carrier (`tracking-number-invalid`).

### Another school district's look-alike

(0.6.184, `src/school-lookalike.js`): a sender or reply domain written like a
school district's with a digit for a letter (`0akvaleschools.example`, `cedarva1eschools.example`) counts 5 when it is new
or Gmail couldn't confirm it, 3 when Gmail confirmed it (1 when over two years old), plus 2 (at most 5) when the email asks
for a quote, an account, credit or payment details; a reply address 3 (5 with such an ask). Never for your own domains or
their look-alikes (the look-alike watch's), a known company's, or a domain that has sent you clean mail. A district's own numbers (`district214`, `usd259`, `ps1schools`)
don't count.

### Look-alikes written inside other domains

(0.6.32): a sender, reply address or link that writes the district's own
domain inside someone else's (district-k12-example.mail.other.example) counts 5; a hidden, empty decoy link beside a
visible one counts 5 (0.6.33: flagged on its own; 1 since 0.6.169: answered genuine 55 times in 56) when it goes to another site than the sender's; to the sender's own site, nothing when Gmail's DMARC check passed for the sender's organization (0.6.34: newsletters do that), else 2 (0.6.41); (0.6.82) through a mailing service's own click tracking (Brevo, Klaviyo…: it wraps every link, the hidden one too), nothing when Gmail confirmed the sender, else 2. (0.6.125) To the site every visible link of the email goes to, when the lookups vouch for it (clean at Cloudflare Security, not blocked, listed or reported, registered 180 days ago or more: a sending platform's click tracking, such as a college's admissions system), nothing when Gmail confirmed the sender, else 2.

### A link domain one letter from a brand's

(0.6.125): the link check flags a domain one letter from a protected brand's (`targetq.example` beside target.com) as a look-alike, but the lookups decide: when the site is clean at Cloudflare Security, not blocked, listed or reported, registered at least two years ago, that link isn't about signing in or paying (its own text and address, each link on its own: 0.6.126), the sender's name doesn't claim that brand, and Gmail's DMARC check passed for the sender, it is another company's name, not a look-alike: one note, not counted. A new one-letter domain, or one the lookups couldn't check, stays dangerous (5), and its link says why (0.6.126). (0.6.128) Also still dangerous: an email that names that brand (its domain anywhere, or its name as a capitalized word: "Your Target order"), and a domain whose registry reports a registrar transfer in the last 90 days. One the lookups couldn't answer for (the registry or Cloudflare Security silent) is checked again an hour and a day later, as suspicious mail is, also when it would be moved in monitor mode. Look-alike characters (`paypa1`), a brand's name before another domain and a brand's name with sign-in words are never settled this way. A store's co-branded card mail from the bank that issues it (TD Bank, Synchrony, Citi…), linking to the bank's own site behind the store's address, isn't counted as dangerous links (0.6.33).

### Sender lists

(0.6.35; was Allowlist; 0.6.45: each list shows 8 entries, **Show all** opens the whole list, with its search, sorting and buttons, in a popup): Trusted senders (never moved), Spam senders (always to Spam: added with a Spam
answer in Review, ticked by default for admins, or on the page; verified mail only; up to 10,000 since 0.6.109, 2,000 before,
and an answer that couldn't add its sender says why: the list full, or Gmail's DMARC check not passing; (0.6.129) for a sender Gmail
couldn't verify, Review says why it isn't added by itself (its From address may be forged) and offers **Add it anyway**, unticked:
with a Spam answer, the sender goes on the list for its **unverified mail only** ("Unverified mail to Spam"), so a forged copy of
a real sender's address never sends that sender's verified mail to Spam), (0.6.130) **DMARC exceptions** (one exact address whose
mail fails Gmail's DMARC check, made deliberately from one of its emails, or (0.6.131) typed on Sender lists with its proof found
on a recorded email or typed from Gmail's "Show original", with a warning (typed: and the project ID; 0.6.206: made from an
email in Review, by an admin or a moderator, without it; Activity notes who, as what, when and from which email, and one a
moderator made waits on the admins' Today, **Keep it** or remove it on Sender lists, whose table shows who made each, when and
from which email), pinned to the DKIM
signature or SPF domain that email carried: its later mail with that proof counts as verified, a forged copy doesn't, and every
other check still runs; one on a shared sending service never makes the address a Trusted sender, and (0.6.171) never carries
a remembered, campaign or near-copy answer to its mail), brand senders your reviewers
confirmed, link sites, and spam people took back, each labeled with what it does. One search box looks through every list; each list has its own search and sorting (0.6.36).
**Spam learning** (0.6.59), off until an admin starts it on Sender lists: for the days chosen (1 to 30), promotional mail
(Gmail's Promotions tab, a signed one-click unsubscribe, the AI's spam answer) and mail the AI is at least 99% sure is
spam (0.6.156: never from a correspondent on the AI's word alone; 0.6.157: nor from a person's own mailbox at a personal mail provider writing one to one), from senders Gmail confirms (DMARC) outside the organization, go to Spam (monitor mode: "would move"), and each
sender goes on Spam senders ("by Spam learning"). A sender is trusted again only when someone takes its mail back out
of Spam: for that person at once, for everyone once 3 people did. The card shows when it last ran (start and end) and
how many senders it learned; Stop now ends it early, and the senders learned stay on Spam senders until removed.
Never mail from inside, a Trusted sender, a platform's notification, (0.6.66) an email an admin marked safe, or a sender an
admin took off Spam senders (it isn't added back). Starting it needs the agreement and (0.6.66) the project ID. In monitor
mode (0.6.66) it adds nothing to Spam senders: the card counts the senders it would have added.

### User reports

(0.6.60; Settings → Staff reports & clicks → User reports, off by default): when someone clicks Gmail's own **Report phishing**,
the email goes to **Review → Reported** within the hour (read from Google's Alert Center as the directory admin, `DIRECTORY_ADMIN`, whose role needs the Alert Center privilege; one more scope,
`apps.alerts`, and install.sh 0.6.60 or later, which turns on the Alert Center API). Each reported email of a watched
mailbox is listed there whatever the checks made of it, even from a Trusted sender (an account can be taken over); an
email the checks had let through is read and checked again and recorded. Phishing or Spam confirms the report and
trains the AI; Safe (false alarm) records a false report. Nothing is moved: Gmail already moved it to the reader's Spam folder.
The tab's count is in the browser tab's title. (0.6.61) The tab is shown only while User reports is on, or while
reports from before still wait.

### Company domains

(0.6.49) lists the domains proven a company's from public records, and lets an admin confirm one whose registry shows the owner only on its own website (EURid's .eu), saying where it was checked. Review leaves out the emails of senders on Trusted senders, Spam senders or Brand senders (0.6.40): someone already
decided about them.

### Which entry a Spam answer adds

(0.6.40): mail from a subdomain adds that subdomain (newsletters@em.bigstore.example
adds em.bigstore.example: a company's mailing host, all its mail alike); mail from a company's main domain adds the address
only (deals@bigstore.example), so the same company's receipts and support replies (help@bigstore.example) stay checked as
usual; an address at a personal mail provider adds that address. On the page you can still add a whole domain
(bigstore.example), which covers all its addresses and subdomains. Entries from before 0.6.40 (whole domains) stay as they
are. **A Spam answer also answers the same address's other emails waiting in Review** (moved, would move, or suspicious;
nobody answered them yet), and moves them like the answer did; Undo takes them back too.

### The allow lists' 30-day check

(0.6.30): every domain on an allow list is looked up again every 30 days (its registration
and reputation). A change flags it for review (Settings → Sender lists, Today, and an email to every admin); registered
again, expired, gone, or now blocked or listed suspends it: not trusted until an admin answers **Keep it on the list** (which
can also release the emails it got meanwhile) or removes it.

### Spam or phishing, at a glance

(0.6.27): Review, Mail and an email's page label each email **Spam** (purple) or
**Phishing** (red), from what the service took it for, so a padded newsletter moved as spam isn't mistaken for phishing.

### The AI's spam answer

(0.6.55): from phish-tiny 0.26.0 on, the model gives two answers: how likely an email is
phishing (the AI score, as before) and how likely it is **spam**, a business's bulk marketing, wanted or not (sales,
coupons, card offers, product newsletters, fundraising appeals; not a school's or a club's own newsletter, and not
receipts or account notices). An email can't show whether its reader signed up, so the spam answer never moves mail from
a sender Gmail confirmed: that company's marketing is listed in **Review → Promotional** (below), where an admin's
**Spam** answer moves its later mail. Mail Gmail put in its Promotions tab is never moved on the spam answer either,
confirmed sender or not: it is already out of the main inbox, and small businesses without DMARC send there too. From a
sender Gmail couldn't confirm, in the main inbox, with nothing else suspicious, 90% or more (`AI_MOVE_THRESHOLD`) moves it
as spam, like padded list mail: `MOVE_ON_RULES`, monitor mode and the brake apply, and the
user can take it back out. Mail from inside is never moved as spam. An email's page shows it under the AI score
("Spam: 97%", with what the rules do with it), the Messages list beside the AI score, Review among the signs. A model
without a spam answer gives none, and nothing changes.

### Promotional mail

(0.6.52): marketing and subscribed mail is told by what Gmail and the sender say, with no list of
platforms for anyone to keep: Gmail put it in its Promotions category (the Gmail API's `CATEGORY_PROMOTIONS`), or the
sender signed a one-click unsubscribe (RFC 8058: `List-Unsubscribe` and `List-Unsubscribe-Post`, both under a DKIM signature
of the sender's own organization, which Gmail checked; Gmail and Yahoo require it of bulk senders for marketing mail, not
for receipts or password resets). Only from an outside sender Gmail verified, and only when the checks found nothing else:
it is never moved for that. **Review → Promotional** (admins only) lists it one row per company, the sender's own domain
(never the platform it was sent through), most emails first; (0.6.55) each row shows the sender check (DMARC), the AI's
spam and phishing scores, and up to 5 of the emails, each opening its own page (the whole email under "…show more"). **Spam** answers the company's waiting emails Spam (moved to
the Spam folder in enforce mode; with the box ticked, their senders go on Spam senders, a mailing subdomain or the address,
so the company's receipts stay checked, and (0.6.90) the company goes on **Settings → Sender lists → Promotional senders sent
to Spam**: its later promotional mail goes straight to Spam from any of its addresses or mailing subdomains, while its
receipts and other mail without the promotional signs are checked as usual; Undo or Keep takes it off, and an admin removes
it there); from then on, people taking its mail back out of Spam and the 3-person rule below work as for any spam. **Keep** leaves them in the Inbox and puts the company on **Settings → Sender lists → Promotional
senders kept**: its later promotional mail isn't listed (it is still checked, and moved if it is phishing or spam); an
admin removes it there. Mail from your own domains (staff and school newsletters), Trusted senders, platform shares, and a
sender the reader took back out of Spam are never listed. While its label is on (Settings → Policy → Gmail labels, 0.6.266)
the email also gets the Gmail label `SPRUCE/Promotional` (`PROMOTIONAL_LABEL_NAME`); `PROMOTIONAL=off` turns it all off.

### Adult content

(0.6.158, `src/adult.js`): explicit sexual mail (adult spam, an adult site's promotion) and sextortion are
a category of their own, so they can be counted and found. The check is strict: one explicit phrase ("hot singles near
you", "nude pics", "sex cams"…), or two weaker terms together ("porn", "nudes", "xxx"…; a link to an adult site counts as
one); never a single ambiguous word, and never health, sex education, anatomy, reproductive health, LGBTQ+ support, abuse
prevention, Title IX or counseling wording ("sex education", "breast cancer", "adult education", a form's "Sex: M/F"). An
email about the subject (a counselor, a health class, a web filter's report, a warning about the scam) doesn't count.
Beside a school's words (students, parents, teachers), weaker terms alone don't count, but an explicit phrase does. Sextortion needs a claimed compromising recording, a payment demand (bitcoin, a wallet, an amount)
and a deadline or a threat to send it to the reader's contacts. From outside it is moved to Spam whatever Gmail's sender
check says, promotional or not (adult content as spam, sextortion as phishing); from inside it is only flagged for review.
Monitor mode, `MOVE_ON_RULES`, the brakes and Trusted senders work as for any move. The record keeps the category and up to
5 names of the rules that matched, never the email's words. While its label is on (Settings → Policy → Gmail labels, 0.6.266),
such an email gets the Gmail label `SPRUCE/Adult` (`ADULT_LABEL_NAME`), or `SPRUCE/Sextortion`, moved or not; marked safe, it
comes off. Today counts it, Mail → Emails filters by it (Adult content, Sextortion), and Health → Statistics counts both.

### Spam people took back

(0.6.26): when someone moves mail the service moved as spam (trigger `spam`) back out
of Spam, that sender's spam isn't moved for them again for 6 months: a sender is its organization's domain, or the
address itself at a personal mail provider, and only one Gmail verified (DMARC passing) counts, so a forged copy is
judged as usual. When 3 or more people took back the same sender's, it isn't moved as spam for anyone and is listed
in Settings → Sender lists → Spam people took back, where an admin can add it to the allowlist or keep moving it (each
person who took some back still keeps theirs). Phishing is never affected: mail moved as phishing and taken back
teaches nothing (it goes to the admins as a possible false alarm), and a remembered sender's mail is still checked
and moved if it is phishing. Kept as one-way hashes of the sender and the person, in the shared store's cache.

### Signs that need another sign

(0.6.19): text hidden far below the message after a blank space, a colleague's
name whose only reason to count is that the sender's domain resembles yours (a local group's domain with your
town's name in it), and a colleague copied in at an outside or resembling address count only together with
another warning sign. Alone, with only "it comes from outside" and "first email from this sender" beside them,
they are shown with no weight. A sender's name giving a brand's program and the sender's own organization
("Brand Future Coders - Sample Scholarship Fund" from samplescholarshipfund.example, DMARC passing) is a partner,
not an imitation (no weight; 5 again when the domain is new or listed). A link whose text shows a well-known
brand but which goes to another established company's own domain (a hotel chain's click tracker in a co-branded
offer) is not dangerous when public records prove that domain is the company's, it is old and clean, and the
sender passed DMARC; a page anyone can make (a form, a file share, cloud storage) never counts as one.

### Shares and notifications sent through a platform

(Google Classroom, Drive, Docs, Forms, Calendar;
DocuSign; Dropbox; Adobe Acrobat Sign; SharePoint): the sender's address, the sender check and your
routing rule's `[EXTERNAL]` tag are the platform's, for a colleague's share as much as for a stranger's.
Once Gmail's sender check proves the platform sent it, the email is judged by the **person's own address**:
the Reply-To the platform sets from their account (Drive shares, DocuSign, Adobe Acrobat Sign: since 0.6.21 its
adobesign@adobesign.com, and adobesign.com and echosign.com count as Adobe's own domains), or the "Name (address)" it
writes in the text (Classroom gives neither: the person is then unknown, and their name counts for nothing
either way). A colleague's own share or Classroom post gets no mark. (0.6.188) Google Drive sends a Google Workspace
account's share from that account's **own address** ("Dana Madeup (via Google Drive)" <dana.madeup@lakeside-isd.example>),
often through a mailing list (a Google Group). When Gmail proves Google's Drive sent it for that domain's account (SPF for
`doclist.bounces.google.com` and the domain's own or Google Workspace signature, directly or in the ARC set Google sealed
before the list), the "via Google Drive" name isn't counted as a lie; the email is still judged as one from that account by
every check (look-alikes, first time, the share checks, the AI). Without that proof the name stays 5. A share from Google's own
mailbox now also gets the look-alike checks on the account it names (3, for review). For a share from outside:
- **an account under a colleague's name**: at another organization 5 (flagged: moved in enforce mode), at a
  personal provider such as gmail.com 3;
- **a colleague named in its subject or text** ("Dana Madeup asked me to share…", a signature in their
  name): 2. Not a greeting ("Hi Dana Madeup"), not the reader's own name, not a quotation of the colleague's
  own email;
- **asking to sign in, verify an account or confirm details** (payroll, direct deposit) to see it: 1;
- **the same outside account reaching 10 or more of your people within the hour**: 2, and an alert (Health
  → Activity, emailed), once per account and hour.

### Google Classroom from a personal account

(gmail.com, outlook.com, yahoo.com and the other free
providers): 5, flagged (moved in enforce mode), whatever the name. A school's classes come from its own
domain; a class run from a personal account is the known way to send scams through Classroom's own
address. The account is known when the email shows it: the "Name (address)" next to the person's name, or,
for a class invitation, a personal address anywhere in its text. A Classroom email that shows no account
can't be told apart, and is judged by its links and the AI. To keep your people out of personal accounts'
classes altogether: Admin console → Apps → Google Workspace → Classroom → Class settings, "Which classes
can users in your domain join" (not "any").

With "outside" (1) and a first share from that person (1.5), the compromised-district campaign (a real
account elsewhere sharing a document "from" your colleague and asking to sign in) reaches 5.5: moved. A
partner you know sharing a document that mentions a colleague stays at 3: suspicious, not moved. An
outside email that links a document, form or signature request itself (not a notification) gets the same
three checks. The colleague-name checks need the **Users → Read**
privilege and one more delegation scope (docs/INSTALL.md, "The colleague-name check"); without them it is
off, and Health → Service status says how to turn it on. `COLLEAGUE_NAMES=off` (a setting of both services, docs/DEPLOY.md)
turns it off.

## Deploying

**To test in your own Workspace, limited to one security group:** `docs/INSTALL.md`. A script,
`deploy/install.sh`, sets everything up from Cloud Shell, and the others look after it:
- **Your repositories** (0.6.9): each installation names where it downloads from, `RELEASES_REPO` (the approved
  versions) and `MODEL_REPO` (the AI model's files), in `deploy/settings.env`; neither has a default. Both can be
  changed on the dashboard (Settings → Update → Repositories) without installing again: a change needs the project
  ID, a ticked box and your own address, and is emailed as an alert, because the release repository decides what
  code an update installs.
- **A private release repository** (0.6.247): save a read-only GitHub token on Settings → Update → Release repository
  token (or `bash deploy/set-releases-token.sh`). Kept in Secret Manager, never shown again; the admins are emailed
  14 and 3 days before it expires, when GitHub refuses it, and when it is replaced (`docs/INSTALL.md`).
- **The worker's capacity** (0.6.261, Settings → Policy → Worker capacity; `WORKER_CONCURRENCY`, `WORKER_MAX_INSTANCES`):
  16 emails per worker instance at once (32 before), and the most instances automatic: room for 960 emails at once or
  one instance per 50 watched mailboxes, whichever is more, at most 100 (30 before). An admin can choose either number;
  Save and apply changes only those on the worker in about a minute, through the update job (the dashboard gets no new
  permission). Installs and updates keep the choice, then settings.env's (docs/SCALING.md, "The worker's capacity").
- **`deploy/update.sh`** upgrades to the newest approved version (from your release repository), with no
  zip to upload. Each version brings its own AI model; the upgrade says when the model changes. Most
  versions can also be installed from the dashboard (Settings → Update), which runs
  `deploy/cloud-update.sh` in Cloud Build. The page links each AI model to its TinyPhishLLM repository
  (and the pinned commit) and the approved versions to `spruce-google-service_main`.
- **`deploy/upgrade.sh`** installs a version you unzipped over the installed one.
- **`deploy/rollback.sh`** goes back to the previous build.
- **`deploy/stop.sh`** stops it (0.6.7): every mailbox stops counting as watched at once (their notifications,
  `PILOT_USERS` too, are ignored from then on); Gmail is told to stop notifying, 10 mailboxes at a time, within the
  request's time, and the hourly job finishes the rest (it never renews watches while stopped). Running
  `deploy/install.sh` again, or **Read the directory again now** (Settings → Mailboxes), starts it again.
- **`deploy/doctor.sh`** checks the installation end to end and says what to run for each problem.
- **`deploy/dashboard-policy.sh`** (used by `install.sh` and `upgrade.sh`) compares the policy
  changed on the dashboard with settings.env.
- **`deploy/clear-data.sh`** clears what the dashboard shows (emails recorded, counts, campaign
  decisions, Activity) and keeps the watched mailboxes and settings, after you type the project ID.

Changing a setting is quick: edit `deploy/settings.env` and run `install.sh` again. It reuses the image
built from the same files, so it only redeploys, in about a minute. The policy settings can also be changed
on the dashboard: the mode, the AI move threshold and suspicious line, the AI on inside mail and "AI alone moves
inside mail", the brake, the time zone, how long records are kept and answers are kept for Proposed weights, the Suspicious label, Ignore suspicious, sender standing, re-checking delivered
mail (Settings → Policy), the allowlist and allowed link domains (Settings → Sender lists), Safe Browsing, Spamhaus
and abuse.ch (their Settings pages), and who is checked (Settings → Mailboxes). When the two differ,
`install.sh` asks which to keep, and writes the answer into settings.env.

See `docs/DEPLOY.md` (each piece, by hand) and `docs/PRIVACY.md` (what is read, kept and shown).
`docs/COSTS.md` is what it costs a month, by district size. `docs/SCALING.md` is what a district of
10,000 mailboxes and 100,000 emails a day asks of it, measured, and the plan beyond.
`docs/HOW-IT-DECIDES.md` shows, in three diagrams, how an email is judged phishing, spam or safe and how the AI reads it and learned (an overview to present). `docs/ARCHITECTURE.md` explains the pieces. `docs/ALERTS.md` says what each alert the admins can receive means
and what to do. `docs/WORKSPACE.md` lists Google Workspace settings that work alongside the service (an outbound
recipient limit for a staff account taken over, Gmail's own Safety settings, DMARC). `docs/RETRAINING.md` turns the emails admins and moderators marked into
training examples, and a better AI model.
