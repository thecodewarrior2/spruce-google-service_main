# S.P.R.U.C.E Mail Protection Service for Google Workspace

**Two repositories.** `spruce-google-service_testing` is where it's developed and tested.
`spruce-google-service_main` holds only the versions the maintainer has tried and approved, each copied there
unchanged. Which one you're reading: the repository's name on GitHub, or `git remote get-url origin`.
The version is in `package.json` and `CHANGELOG.md`.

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
- **Careful by default:**
  - **Monitor mode** (records, moves nothing) until you switch to enforce mode.
  - **The AI doesn't read mail from inside the organization** (your domains, DMARC passing) unless
    you turn it on (Settings → Policy, "AI on inside mail"; `AI_SCANS_INSIDE`). The rule checks read it
    as any email (its links, its headers and the rest), and can move it, for example when a staff
    account is compromised and sends dangerous links. Even when the AI reads it, its score alone doesn't
    move inside mail unless you turn on **"AI alone moves inside mail"** (Settings → Policy, with a ticked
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
     its children; quote markup sets text apart only in a reply (0.6.106: one whose earlier message Gmail's thread really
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
| Sender inside (your domains, DMARC passing), and the rules don't flag it | Nothing: the AI doesn't read it (with "AI on inside mail" on: a score of 90% or more is recorded as suspicious, not moved by the AI alone; with "AI alone moves inside mail" on: moved, as from outside) |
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
| **Google Safe Browsing**: optional, off by default. An admin adds the API key (kept in Secret Manager) and turns it on in Settings → Safe Browsing | link addresses (no `#…`; one-time links without their query); answers kept (a clean one 2 hours), and (0.6.139) nothing asked once Google's daily quota is used up, until it resets; (0.6.140) normally nothing at all: Google's lists are kept here (every 30 minutes) and links checked against them, Google asked only with the first 4 bytes of a hash that matches | a listed link is dangerous |
| **Phishing lists** (OpenPhish, Phishing Army, HaGeZi Threat Intelligence Feeds, TweetFeed, Sefinek) | nothing: downloaded once a day (a list that misses its download: tried again every 3 hours, a red banner on Today, an alert to the admins, and Settings → About, Threat feed downloads (0.6.211; was Phishing lists), shows it with a Re-check button), matched in the service. A download with the same entries as the day before isn't written again, and still counts as downloaded (0.6.7) | listed links are dangerous; a listed sender address or domain is a sign. TweetFeed (domains researchers reported in the last 30 days) is a community report: a reported link is amber and a sign of 2, never dangerous on its own. Your own domains count only as exact listed links and addresses, never as a whole site or domain. (0.6.215) The big platforms (Google, SharePoint, Dropbox…) likewise: a listed page there counts by its exact address, and nothing can list the platform whole. List matching is canonical: an entry matches the same page written as http or https, with tracking parameters (utm_*, fbclid, gclid…) added, or percent-encoded differently |
| **Site age** (registries, RDAP) | domain names, to their own registry | brand-new link sites and sender domains are signs (stronger with sign-in or payment wording) |
| **Brand ownership** (0.5.64; DNS over HTTPS and RDAP) | when a sender's name claims a brand its domain isn't known to be, or (0.6.17) a link goes to the sender's own company-named domain behind another site's text: the domain names | whose the domain is, from public records (its name servers, DMARC reports, a corporate registrar and registrant; 0.6.45: a corporate registrar and DMARC reports sent to the very same company's mailbox as the brand's, as Capital One Shopping's are; 0.6.46: name servers both use under a third domain named after the company; 0.6.47: the registrant organization from WHOIS when RDAP leaves it blank, as Com Laude does for Microsoft's sharepoint.com), as in the extension; since 0.6.46 the brand list keeps only each brand's main domain, every other one is proven this way (kept 60 days; a failed lookup 6 hours), "likely" counts half a point when the sender check passed, and a link between a brand's own domain and one proven its isn't counted; since 0.6.48 there is no hand-kept company list at all: the domains proven a company's are learned and shared by every instance (60 days), "likely" is enough for a link, and a link between two of the sender's company's other domains is proven against that company: "Xoom, a PayPal Service" from xoom.com (PayPal's name servers) is no sign; unproven, the sign stays. A government agency's name on GovDelivery (Granicus, the service agencies send bulletins through: "IRS Newswire" <irs@service.govdelivery.com>) is no sign unless its sender check failed (0.5.70). "Business via QuickBooks" (a brand only after "via") from the sender's own address, its DMARC passing, is no sign either, unless the domain carries the brand's name (0.5.74). A link whose text shows another site but which goes to the sender's own domain, its DMARC passing, Cloudflare finding nothing, and the domain named after one company (email-lakeviewhotels.example: Lakeviewhotels): when public records prove the domain is that company's, it is a note of no weight, not a dangerous link; a company's own click tracker, also behind a partner's text on a co-branded card (0.6.17). A brand's name from a domain the public records show is an established company's (a corporate registrar and long registration) but not the brand's (a bank sending mail about the card it issues in the brand's name): no sign when its DMARC passes, every link goes back to its own domain, none is flagged and the domain isn't new or listed (0.6.20). A brand's invoicing run by a payment company from its own domain (Walmart Business's Pay By Invoice from TreviPay): no sign when its DMARC passes, and the AI is told it is the brand's own sender (0.6.28). Any other such sender is learned: a reviewer's False alarm on an email whose only sign was a brand's name from another verified domain remembers that brand and domain (Settings → Sender lists → Brand senders your reviewers confirmed; 0.6.29) |
| **Spamhaus** (0.5.37): optional, off by default. An admin adds the district's free DQS key (Secret Manager) and turns it on in Settings → Spamhaus | the sender's domain and up to 5 link sites' names, by DNS, at most `SPAMHAUS_DAILY_MAX` (90,000) lookups a day | a link site on the Domain Blocklist for phishing, malware or botnet control is dangerous (the sender's domain: strong evidence); low reputation or an abused site: a sign; a domain first seen in the last 24 hours (ZRD): a sign |
| **abuse.ch** (0.5.37): optional, off by default. An admin adds the district's free Auth-Key (Secret Manager) and turns it on in Settings → abuse.ch | nothing (0.6.231: URLhaus's 30-day export, about 31 MB that abuse.ch sends slowly, is downloaded once in parts, one an hour, then its API's 1,000 newest addresses every hour (0.6.240; every 4 hours before), with the export filling in the background if they don't reach back far enough; rate-limited, it holds a client for 72 hours, so it isn't asked again for 73): URLhaus, ThreatFox and (0.6.217) MalwareBazaar's recent files (fingerprints of the past 48 hours' malware) are downloaded once a day and matched in the service | links spreading malware, malware sites and control servers are dangerous, as the phishing lists'; (0.6.145) ThreatFox's server addresses are matched against the server that delivered an email to Gmail (measured, not counted yet); (0.6.217) an attached file whose fingerprint (SHA-256) is on MalwareBazaar's recent list is known malware (5, strong evidence), whatever its name |
| **YARA scan of attachments** (0.6.225): optional, off by default (Settings → Policy, "Attached files"; `YARA_SCAN`) | nothing: YARAify's public rules (abuse.ch, CC0) are downloaded once a day and each attached file is scanned inside the service with YARA-X. With the abuse.ch key, a program, script, archive, Office file or PDF has only its SHA-256 fingerprint looked up in YARAify (the file is never sent) | a file matching a rule that names a malware family is a sign of 5 (likewise what YARAify already found on that fingerprint); other rules are shown, not counted yet |
| **SSL Blacklist** (abuse.ch, 0.6.224): on with the phishing lists, free, no key (`SSLBL_LISTS=off` turns it off) | nothing: its certificate fingerprints are downloaded once a day and matched in the service (0.6.231: its botnet control servers' address list is no longer downloaded: abuse.ch retired it on 2025-01-03 and it has no entries) | a link whose site is at a botnet control server's address, or whose server showed a certificate botnets use (with Follow links on), is dangerous (5); the sender's domain at such an address, or the server that delivered the email being one, is a sign of 5 |
| **Lumu** (0.6.132): optional, off by default. An admin adds the district's Lumu Defender API key (Secret Manager) and turns it on in Settings → Lumu | nothing about email: the district's open Lumu incidents are asked for at most every 10 minutes (after Gmail's notifications, and hourly; since 0.6.170 also, once, the last 175 days' incidents, closed ones too) and their domains and server addresses matched in the service | a link to, sender from or reply asked to a domain of a phishing, malware, C2C, DGA or mining incident is dangerous; (0.6.170) a domain or server address of one anywhere in the headers (Return-Path, signatures, Message-ID, every server it passed through) counts 5; mail already delivered with it is checked again within minutes. (0.6.170) Kept after the incident closes, until an admin removes it (Settings → Lumu → History). Spam and muted incidents aren't used |
| **FTC reported numbers** (0.6.199): optional. An admin adds a free api.data.gov key (Secret Manager) in Settings → FTC reported numbers | nothing about email: past days' Do Not Call complaints are downloaded by the hourly job; only the reported company numbers and their counts are kept (30 days) | a "call this number" email giving a number reported in the last 30 days gets 2 more points. Settings → Sender lists → Known phone numbers: numbers your admins know (a vendor's support line) never count |
| **FCC reported numbers** (0.6.199): always on, no key | nothing about email: once a day, the business numbers named in the last 30 days of the FCC's unwanted-call complaints (one request); only the numbers and their counts are kept | a "call this number" email giving a number it names gets 2 more points (3 when the FTC's list names it too) |
| **The look-alike watch** (0.5.36; `LOOKALIKE_WATCH`): a pass a day over look-alike names of your domains (a letter left out, swapped or replaced, other endings, `-k12`, `schools`…), Settings → Look-alikes | those names only, to Cloudflare's public resolver | a newly registered look-alike is an alert; mail from it, replies to it and links to it are strong signs (one there before the watch: a small sign; one marked as yours: none) |
| **Certificate logs** (0.6.162; Settings → Policy → Certificate logs, `CERT_WATCH`, off by default): a second source for the look-alike watch, crt.sh's search of the public Certificate Transparency logs, once a day | your domain's name (its label, `maple-schools`) only, to crt.sh | a domain whose own name contains yours (or is one change from it) and got a web certificate joins Settings → Look-alikes, "found in certificate logs": the same alert and sign as one the DNS watch finds (a vendor's site named after you, `yours.vendor.example`, never counts) |
| **The sender's mail records** (0.6.162; always, for outside mail) | the sender's and Reply-To domains (MX), and a confirmed sender's BIMI and DMARC records, to Cloudflare's public resolver, a day per domain | measured, not counted (weight 0): a sender or Reply-To domain that can't receive mail (`sender-no-mx`); a verified brand, BIMI with a Verified Mark Certificate and DMARC at enforcement (`bimi-vmc`, evidence toward genuine). The logo and certificate are never downloaded |

**Reputation check before a newsletter's link is called dangerous.** A link whose text shows a well-known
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

**Re-checking delivered mail** (0.5.35; Settings → Policy, on by default; `RECHECK`). Phishing sites are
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
unshortening service or API): **Short links only** asks the short-link service (bit.ly, tinyurl…) where a short link in an
outside email leads, never opening the page at the end; **All links** follows each link through its redirects as a
reader's click would, asking every site for its headers, and checks where it ends; since 0.6.135 a web page at the end is read as text (up to 64 KB, never run or kept) for a redirect written in it: a meta refresh or a script line with the address written out. (0.6.171) Each request has at most 5 seconds in all, each link 12 seconds and an email's links 20 seconds; (0.6.172) an email's links are followed at once.
(0.6.161) With **Settings → Policy → Landing page** on too (off by default), the page a followed link ends on is asked for once (one request, at most 5 seconds and 512 KB, no cookies, never run, no form sent, nothing else on it fetched) and read for a password field, a sign-in form sending elsewhere, the brand it names and whether the site is that brand's, and a parked page; only those answers are kept, and their signs weigh 0 (measured, not counted). (0.6.163) A sign-in address Follow links never follows (only because it says login, sign-in, verify or auth) may be read too, read-only, as a sign-in address: without its query string, never when its path looks like it carries a one-time code (a reset, magic or invite link, a long random token), one request, no redirect followed; the email's page says so. Each choice's risks and safeguards are on the setting's page and in `docs/PRIVACY.md`. Otherwise a short link is judged by its own host and by what decodes offline. (0.6.133) A short link that was followed is judged by where it ends: a list naming the short-link service's whole domain (`dub.sh`…) doesn't flag it, an entry for that exact short link still does. (0.6.134) Every site a followed link passes through on the way is checked too (the lists and Cloudflare), the destination is asked of Spamhaus first, and the sites on the way are kept for the re-checks. (0.6.111) Email
security gateways' link-protection hosts (`url.emailprotection.link`, `urldefense.com`, Safe Links…) are never taken
whole from a broad domain list such as HaGeZi's: one listed whole flagged every protected link.

**The AI model reads English only** (it was trained on English mail). An email clearly in another
language (its writing system, or the commonest words of Spanish, French, Vietnamese, Haitian Creole and
others) gets no AI score: the dashboard says so, the rule checks run as for any email, and the
retraining export leaves it out. A bilingual email with a real English part is read.

**Delivery reports from mail providers** (0.6.22): a "Delivery Status Notification (Failure)" or "Undeliverable"
from a big mail provider's own mail system (its mailer-daemon or postmaster address at google.com, googlemail.com,
gmail.com, outlook.com, hotmail.com, live.com, yahoo.com, aol.com, icloud.com or me.com), with Gmail's sender check
passing and written as a delivery report (multipart/report), gets no AI score: the model read its failure wording
as a lure. The rule checks read it as usual, the returned copy included. Forged or from anyone else, it is scored.

**The colleague-name check:** the full names in your directory are read (by `DIRECTORY_ADMIN`, every 12
hours) and kept only as one-way hashes, in memory; an outside sender whose display name is one of them
("Jordan Exampleton" <jordan.exampleton.office@gmail.com>) gets a sign (3: amber; it moves mail only with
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

**A colleague's name on another staff account** (0.6.94, `src/staff-names.js`): mail from inside your domains that Gmail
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

**A staff account asking for credentials or payment** (0.6.221): mail from one of your own accounts (Gmail confirmed it)
that asks for a password, a code, a sign-in approval, new bank details, gift cards, a wire or remote access, and links to
a site outside your organization that isn't a well-known company's and that none of the companies with standing here use,
counts 1 (`inside-request-outside-link`). With the request's own 1 that is 2: not suspicious alone, suspicious with one more
sign. A taken-over staff account phishes colleagues this way, where most other checks are quiet.

**Lures the reader carries out** (0.6.235, `src/engine/lures.js`): their links pass every link check, because the reader
does the harm. "Paste this command" (ClickFix: open the Run box or a command line, paste, press Enter, with a command or "to
verify you are human") counts 5 (`paste-command`); a code to enter on Microsoft's or Google's device sign-in page
(microsoft.com/devicelogin, google.com/device) 5, the page with only the word "code" 3 (`device-code`); a Microsoft or
Google link asking you to let an app read your mail or files 3, 5 when Gmail couldn't confirm the sender (`app-consent`).
From one of your own accounts they are shown at 0, and the admins get the **taken-over account alert** (`account-takeover`,
docs/ALERTS.md): at once for these, and for the request with an unknown link above once it reached 3 of your mailboxes in a
day. Nothing is moved for the alert. With Landing page on, a "paste this command" page and a CAPTCHA in front of a page are
measured too (weight 0: `landing-paste-command`, `landing-captcha`).

**Shopping and delivery scams** (0.6.237, `src/engine/commerce.js`), half a point each, from outside only, so they add to
other signs rather than decide: a link to a shop registered in the last 90 days (a .shop, .store, .top, .online… address
or a shop page) with sale wording such as "80% off" or "store closing" (`new-storefront`; never a domain among the 100,000
most visited sites of the **Tranco list**, downloaded once a day, no key); a delivery in UPS's, USPS's, FedEx's, DHL's,
Amazon's or Walmart's name from a sender that isn't that company, whose links don't go to it, asking for a fee or a card,
or offering a package you didn't order (brushing) (`delivery-mismatch`); a UPS or USPS tracking number whose check digit
is wrong, in an email that names that carrier (`tracking-number-invalid`).

**Another school district's look-alike** (0.6.184, `src/school-lookalike.js`): a sender or reply domain written like a
school district's with a digit for a letter (`0akvaleschools.example`, `cedarva1eschools.example`) counts 5 when it is new
or Gmail couldn't confirm it, 3 when Gmail confirmed it (1 when over two years old), plus 2 (at most 5) when the email asks
for a quote, an account, credit or payment details; a reply address 3 (5 with such an ask). Never for your own domains or
their look-alikes (the look-alike watch's), a known company's, or a domain that has sent you clean mail. A district's own numbers (`district214`, `usd259`, `ps1schools`)
don't count.

**Look-alikes written inside other domains** (0.6.32): a sender, reply address or link that writes the district's own
domain inside someone else's (district-k12-example.mail.other.example) counts 5; a hidden, empty decoy link beside a
visible one counts 5 (0.6.33: flagged on its own; 1 since 0.6.169: answered genuine 55 times in 56) when it goes to another site than the sender's; to the sender's own site, nothing when Gmail's DMARC check passed for the sender's organization (0.6.34: newsletters do that), else 2 (0.6.41); (0.6.82) through a mailing service's own click tracking (Brevo, Klaviyo…: it wraps every link, the hidden one too), nothing when Gmail confirmed the sender, else 2. (0.6.125) To the site every visible link of the email goes to, when the lookups vouch for it (clean at Cloudflare Security, not blocked, listed or reported, registered 180 days ago or more: a sending platform's click tracking, such as a college's admissions system), nothing when Gmail confirmed the sender, else 2.

**A link domain one letter from a brand's** (0.6.125): the link check flags a domain one letter from a protected brand's (`targetq.example` beside target.com) as a look-alike, but the lookups decide: when the site is clean at Cloudflare Security, not blocked, listed or reported, registered at least two years ago, that link isn't about signing in or paying (its own text and address, each link on its own: 0.6.126), the sender's name doesn't claim that brand, and Gmail's DMARC check passed for the sender, it is another company's name, not a look-alike: one note, not counted. A new one-letter domain, or one the lookups couldn't check, stays dangerous (5), and its link says why (0.6.126). (0.6.128) Also still dangerous: an email that names that brand (its domain anywhere, or its name as a capitalized word: "Your Target order"), and a domain whose registry reports a registrar transfer in the last 90 days. One the lookups couldn't answer for (the registry or Cloudflare Security silent) is checked again an hour and a day later, as suspicious mail is, also when it would be moved in monitor mode. Look-alike characters (`paypa1`), a brand's name before another domain and a brand's name with sign-in words are never settled this way. A store's co-branded card mail from the bank that issues it (TD Bank, Synchrony, Citi…), linking to the bank's own site behind the store's address, isn't counted as dangerous links (0.6.33).

**Sender lists** (0.6.35; was Allowlist; 0.6.45: each list shows 8 entries, **Show all** opens the whole list, with its search, sorting and buttons, in a popup): Trusted senders (never moved), Spam senders (always to Spam: added with a Spam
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

**User reports** (0.6.60; Settings → User reports, off by default): when someone clicks Gmail's own **Report phishing**,
the email goes to **Review → Reported** within the hour (read from Google's Alert Center as the directory admin, `DIRECTORY_ADMIN`, whose role needs the Alert Center privilege; one more scope,
`apps.alerts`, and install.sh 0.6.60 or later, which turns on the Alert Center API). Each reported email of a watched
mailbox is listed there whatever the checks made of it, even from a Trusted sender (an account can be taken over); an
email the checks had let through is read and checked again and recorded. Phishing or Spam confirms the report and
trains the AI; Safe (false alarm) records a false report. Nothing is moved: Gmail already moved it to the reader's Spam folder.
The tab's count is in the browser tab's title. (0.6.61) The tab is shown only while User reports is on, or while
reports from before still wait.

**Company domains** (0.6.49) lists the domains proven a company's from public records, and lets an admin confirm one whose registry shows the owner only on its own website (EURid's .eu), saying where it was checked. Review leaves out the emails of senders on Trusted senders, Spam senders or Brand senders (0.6.40): someone already
decided about them.

**Which entry a Spam answer adds** (0.6.40): mail from a subdomain adds that subdomain (newsletters@em.bigstore.example
adds em.bigstore.example: a company's mailing host, all its mail alike); mail from a company's main domain adds the address
only (deals@bigstore.example), so the same company's receipts and support replies (help@bigstore.example) stay checked as
usual; an address at a personal mail provider adds that address. On the page you can still add a whole domain
(bigstore.example), which covers all its addresses and subdomains. Entries from before 0.6.40 (whole domains) stay as they
are. **A Spam answer also answers the same address's other emails waiting in Review** (moved, would move, or suspicious;
nobody answered them yet), and moves them like the answer did; Undo takes them back too.

**The allow lists' 30-day check** (0.6.30): every domain on an allow list is looked up again every 30 days (its registration
and reputation). A change flags it for review (Settings → Sender lists, Today, and an email to every admin); registered
again, expired, gone, or now blocked or listed suspends it: not trusted until an admin answers "Still trusted" (which
can also release the emails it got meanwhile) or removes it.

**Spam or phishing, at a glance** (0.6.27): Review, Mail and an email's page label each email **Spam** (purple) or
**Phishing** (red), from what the service took it for, so a padded newsletter moved as spam isn't mistaken for phishing.

**The AI's spam answer** (0.6.55): from phish-tiny 0.26.0 on, the model gives two answers: how likely an email is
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

**Promotional mail** (0.6.52): marketing and subscribed mail is told by what Gmail and the sender say, with no list of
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

**Adult content** (0.6.158, `src/adult.js`): explicit sexual mail (adult spam, an adult site's promotion) and sextortion are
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
comes off. Today counts it, Mail → Messages filters by it (Adult content, Sextortion), and Health → Statistics counts both.

**Spam people took back** (0.6.26): when someone moves mail the service moved as spam (trigger `spam`) back out
of Spam, that sender's spam isn't moved for them again for 6 months: a sender is its organization's domain, or the
address itself at a personal mail provider, and only one Gmail verified (DMARC passing) counts, so a forged copy is
judged as usual. When 3 or more people took back the same sender's, it isn't moved as spam for anyone and is listed
in Settings → Sender lists → Spam people took back, where an admin can add it to the allowlist or keep moving it (each
person who took some back still keeps theirs). Phishing is never affected: mail moved as phishing and taken back
teaches nothing (it goes to the admins as a possible false alarm), and a remembered sender's mail is still checked
and moved if it is phishing. Kept as one-way hashes of the sender and the person, in the shared store's cache.

**Signs that need another sign** (0.6.19): text hidden far below the message after a blank space, a colleague's
name whose only reason to count is that the sender's domain resembles yours (a local group's domain with your
town's name in it), and a colleague copied in at an outside or resembling address count only together with
another warning sign. Alone, with only "it comes from outside" and "first email from this sender" beside them,
they are shown with no weight. A sender's name giving a brand's program and the sender's own organization
("Brand Future Coders - Sample Scholarship Fund" from samplescholarshipfund.example, DMARC passing) is a partner,
not an imitation (no weight; 5 again when the domain is new or listed). A link whose text shows a well-known
brand but which goes to another established company's own domain (a hotel chain's click tracker in a co-branded
offer) is not dangerous when public records prove that domain is the company's, it is old and clean, and the
sender passed DMARC; a page anyone can make (a form, a file share, cloud storage) never counts as one.

**Shares and notifications sent through a platform** (Google Classroom, Drive, Docs, Forms, Calendar;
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

**Google Classroom from a personal account** (gmail.com, outlook.com, yahoo.com and the other free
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

## The dashboard

**Screenshots of every screen** (demo mode, made-up data): [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md), in the repository.

The dashboard keeps itself up to date: the page you're on is fetched again every 30 seconds while
the tab is visible (not while you're typing in it, or using it otherwise). The bar at the top says
when it last updated, and **Pause updates** stops it. Since 0.6.7:

- Pages that rarely change (Help, the Settings pages except Mailboxes, About, Update) are fetched again every
  5 minutes instead.
- After 15 minutes with no key, click, touch or scroll, nothing is fetched: the bar says "Updates paused while you
  are away", and (0.6.70) a veil over the page says the dashboard is resting and when what you see was read.
  Updating starts again at your next key or click ("Bringing it up to date…" until the page is read again).
- Service status is checked at most once a minute, shared by every open dashboard.
- Large answers are sent compressed.

Anything you start that takes more than a second (an action, opening a page, the retraining download) shows a
loading bar across the top (0.6.5), and in the bottom corner what it is doing ("Saving your answer…", "Reading the
email from Gmail…"; 0.6.12), until it is done. Every email address shown has a copy button beside
it (0.5.72).

The dashboard (0.6.0) has a menu on the left: **Today**, **Review**, **Mail**, **Health** and
**Settings**, with **Help** at its foot, the signed-in admin, a **theme** switcher (System follows the computer's light
or dark setting; Light; Dark; 0.6.11, kept in that browser), and a card saying the mode (monitor or enforce) and
where to go from it. Above the menu: the logo, S.P.R.U.C.E and Google Workspace (the domains are on Health → DMARC &
reputation and Settings → Policy). The bar at the top has the period (7, 30 or 90 days), the live updates and
(0.6.203) **Show technical details**: off by default and kept in that browser, it shows the scores, thresholds, timings,
breakdowns and settings tables behind each page (folded sections open, the extra lines appear); off, each page says what
happened and what to do in plain words. (The mode is in the bar on a phone only; on a computer it is in the menu's card.) Mail, Health, Settings and Help each have their pages in a menu beside the page
(0.6.207: each group of it a panel, its name the panel's title bar, its pages rows with a › arrow, the page you are on
shaded with a bar on its left edge).
(0.6.205) **Mail** ends with **Google quarantine** (Google's Admin console, in a new window; it was in the main menu).
**Health** is in three groups: **Service** (Service status, Resources, Cloud billing, Performance, Activity), **Accuracy** (Ready for
Enforce?, Model health, Statistics, DMARC & reputation) and **Advanced tuning** (Proposed weights, Combined score,
Retraining examples). (0.6.232) A page's downloads sit at its top right, beside its title, named by the file's kind:
**Download CSV**, **Download JSON** (Messages, Statistics, Activity, Proposed weights, Resources, Combined score).
**Settings** opens on an **Overview**: each area as a tile with one line saying what it holds (the
mode and the AI's move line on Policy's). Then **Protection** (**Policy**, Sender lists, Look-alikes, **Threat feeds**:
Spamhaus, abuse.ch, Lumu, AlienVault OTX (0.6.210) and Reported numbers (FTC & FCC) on one page, each a row that opens to its own settings and
(0.6.208) starts with its state: On, Not working or Off), (0.6.211) **Google Services** (Google Classroom, **Staff
reports & clicks**: User reports and Link clicks, and Google Safe Browsing), **Organization** (Mailboxes, Weekly summary,
**Human Risk Management**: your phishing-training service's emails; until 0.6.211 Phishing training, joined with
Classroom) and **System** (**Backup & retraining**, Update, About). The old addresses (#/clicks, #/retraining,
#/training…) open the page or part they became. (0.6.211) Pages are made the same way: **Policy** is in groups
(Mode, AI, Suspicious mail, Skip review, Links & web pages, Pictures, Senders & look-alikes, Safety brake, Re-checks &
records, How it decides), each a folded row that says its current values and opens to its settings; **Sender lists**,
Staff reports & clicks and Backup & retraining are folded rows too, each with what it is for and how many entries it
holds (Needs review stays open). One status chip everywhere: ✓ On, ! Not working or – Off. The browser tab names the
page. (0.6.212) Each Policy row names its settings with chips (On green, Off grey, part-way amber, a value outlined), the
value that opens each setting's explanation is bold, and the overview's tiles start with their area's chip. On a phone the menu is a drawer, and a tab bar at the
bottom has Today, Review, Mail, Health and More. (Until 0.6.201 a **Threats** section held Campaigns and Found later (then Re-checked),
now in Mail, and Look-alikes, now in Settings → Protection.) **Help** (0.5.46) shows this version's own docs (how it works,
the dashboard, alerts, privacy, Google Workspace settings, install and troubleshooting, the settings reference,
costs, the architecture deep dive) and **About & credits**, with a Donate button (`DONATE_BUTTON=off` hides it).
The classic tabs (before 0.6.0) are kept in `ui-classic/` and can be put back: `docs/DASHBOARD-ROLLBACK.md`.

- **Today:** first **Needs you** (0.6.203; was Needs attention), one list of what needs an admin, each a short title, one
  line and one button (the rest with technical details): moving paused by
  the brake (resume, moving the held emails or not), campaigns paused for your decision, a phishing list that
  missed its download, phishing found after it was delivered, new look-alikes of your domain, Sender-list domains that
  changed, and the emails waiting for review. Then four tiles: **Emails checked**; **Would be moved** (monitor mode) or
  **Moved to Spam** (enforce); **People affected**; and, for admins in monitor mode, **Ready for Enforce?** with how many of
  its checks pass (otherwise **Campaigns**). The breakdowns (by trigger, moved back by whom, suspicious only) are with
  technical details. Then **Last N days** (the period chosen beside the chart); **Why mail was flagged**; largest
  campaigns; recent activity; and the re-check of delivered mail in one line, its full card folded below. The daily chart (0.5.45)
  shows every email checked behind the emails moved (or, in monitor mode, that would be moved), each colored by
  what triggered it: rules + AI, the AI score alone, the rules alone, an admin's confirmation; **Zoom in to the
  moved ones** fits the scale to them. In monitor mode the big number says how many would move by each trigger.
- **Review**, with the number of emails waiting for review beside it: every email nobody has reviewed, in one
  list, in two tabs: **Moved, or would be moved** (oldest first) and **Suspicious (not moved)** (newest first). The
  copies of one email (a campaign: the same email to many people) are one item, answered together, and in one tab
  only (0.6.39): when any copy is in the first tab, the copies that were only suspicious are there too, so an
  answer is never asked twice. (0.6.75) With **Settings → Policy → Ignore suspicious** on (off by default), the
  Suspicious tab is gone: suspicious emails that weren't moved are still recorded and looked at again an hour and a day
  later (and moved if they then should be), but not listed or counted as waiting, and they get no Suspicious label.
  (0.6.76) An email **sender standing** kept from being moved waits there even then.
  The keys P (Phishing), S (Spam), F (Safe (false alarm)), I (Not sure), N (Skip) and R (Check again) answer the open email.
  (0.6.202) **Keyboard shortcuts: on/off**, beside the list of keys, turns them off in this browser (for speech input, or
  anyone who presses a key by mistake); off hides the key letters too.
  (0.6.204) **Answered open:** a closed row has no answer buttons, only **Open** (tick rows to answer several at once). The
  open email starts with **Why it was flagged**, then the answers, which stay in view at the top while its evidence is read
  (on a phone they stay in place), with the options each answer can carry right under them: the Spam-senders tick, "Add it
  anyway", a DMARC exception, "a real account that was taken over". (0.6.208) The list starts with every email closed; after an answer to the open one the next email opens by itself, with
  Undo in the message. With nothing on the safe side, "Points to safe" is one line; the AI's bar, the scores and the key to
  the colors are with technical details. The ticked-items bar says how many of their senders a Spam answer can add.
- **Sender standing** (0.6.76; Settings → Policy, **show only** by default): fewer false alarms on companies' own mail
  without a list of brands. Where the AI's score is the only thing that objects to an email from an outside sender whose
  DMARC check passed, and the sender has standing (it has mailed you for 30 days or more, on 5 days or more, 10 emails or
  more the checks found nothing in, and nobody answered one of its emails Phishing; or an admin marked one of its emails
  safe), and the email mails the way the sender usually does (the same signing domain and mail service, no new Reply-To
  domain, no links to a site it hasn't used, no attachment if it never sends one), **on** doesn't mark it suspicious, and
  sends one the AI alone would move to Review → Suspicious instead. Every other check judges it as before: DMARC, forged
  headers and Message-IDs, spam headers, threat lists, look-alikes, flagged links, Skip review, Spam senders, the brakes.
  A Phishing answer ends a sender's standing. **Show only** changes nothing: each email it would have changed says so on
  its page, and the Policy row counts the last 7 days. Free-mail domains and your own never get standing; only one-way
  hashes are kept (docs/PRIVACY.md).
  - **Counts are items** (0.6.92): each tab, the sidebar's number and Today count items as Review lists them (all the
    copies of one email are one item; one company is one item in Promotional), not emails; the line above the list says both.
  - **Filter** (0.6.44): search by sender, domain or subject; filter by the sender check, the AI score and the kind;
    **Tick all shown**, then answer them at once. Each row shows its sender check, and ⌕ shows only that sender's mail.
  - **The same four answers everywhere** (0.6.39: Review, an email's page, Mail's ticked emails, a campaign's
    box): **Phishing**, **Spam**, **Safe (false alarm)** and **Not sure**. When an answer moves the email in enforce mode,
    the button says so ("Phishing: move to the Spam folder", "Safe (false alarm): move back to the Inbox"). **Spam**
    offers "also send future mail from this sender straight to Spam", ticked by default for admins. (0.6.198) Under an
    email from a sender Gmail confirmed, or one of your own people: **"With Phishing: from a real account that was taken
    over"**. The answer is Phishing in every way; the email is also counted apart in Health → Combined score (the sender
    checks pass for a taken-over account: only a change in how the sender writes, or the AI, can find it).
  - **The Review count** in the menu updates right after an answer, and is gone when nothing waits (0.6.40). It counts the
    period picked at the top, as the page does; an empty Review says how many older emails still wait (0.6.50). New emails
    to review appear on the open Review page by themselves: an empty queue reads them at once, a queue being answered
    gets them at its end.
  - **Undo:** the message after an answer has an **Undo** button (for about 10 seconds; the service accepts an
    undo for an hour): the earlier answer comes back, the email goes back where it was, and a sender the answer
    added to Spam senders or Brand senders is taken off again. One step only.
  - Each row shows the AI score, the subject, the sender, how many copies and people, when it arrived and its
    heaviest sign, with quick **Phishing**, **Spam**, **Safe (false alarm)** and **Not sure** buttons for the clear
    cases. Tick several to answer them all at once (more than 50 asks first).
  - **Open one** to weigh the evidence (0.6.42: each sign is a heat box holding its points, which add up to the rules
    score; its color, pale yellow to red, or blue for safe, is how strong it is): who sent it to whom (the first two, **…show more** for everyone), where
    the AI score and the rules score stand, the signs that **point to phishing** and those that **point to safe**
    (each weak, medium or strong), and, with the signs that point to phishing, the sentences that pushed the AI's score up most (0.6.144). Under the evidence, a note says when the
    sender check (DMARC) neither passed nor failed (no result from Gmail, a "none" policy, another result such as
    temperror): it is not counted either way (0.6.4). Its answers, with their keys:
    - **P Phishing**; **S Spam**; **F Safe (false alarm)** (0.6.59; was "Not phishing"): an email in Spam goes back to the Inbox too (0.6.1); **I Not sure** (0.5.60): for an email that is
      neither clearly phishing nor clearly safe, such as an outside request for access to a form, where only the
      reader can tell. It is left as it is (still in the Inbox, with its Suspicious label), counts as reviewed so it
      leaves the queue, is never used for retraining, and the later checks and the re-check after an update leave
      it alone. Marking it phishing or not phishing afterwards replaces it;
    - **N Skip for now (answer later)**: the next item opens, and this one stays in the queue, undecided;
    - **R Check again:** the email is read again from the mailbox and judged with today's checks and AI model (after
      a model update, say). Its scores, AI opinion, model and signs become the re-scan's, beside what they were on
      arrival; what happened to it (moved, flagged) stays. A re-scan never moves anything. Activity notes who
      re-scanned what. Its limits (0.6.6): one email is re-scanned again only 30 seconds after its last re-scan
      (kept on its record, so every instance knows), and the same email is refused while its re-scan runs; each
      instance runs 2 at a time, with up to 8 more waiting, then says to try again in a moment. The button is
      greyed out while it runs. A mailbox owner's own sent copy is never judged (0.6.3), and Check again says so;
    - **Details** (0.6.92, folded under the card; it replaced the separate "More details" page): the answer it has, how
      strong the evidence is, what the AI thought (with its spam answer and where its score stands), the sender check in
      full (DMARC, SPF, DKIM), what moved it, the mode when it arrived, the lookups, the attachments and what was found in
      them, the Message-ID (Copy, Copy for Vault, Investigate in Google Admin), the Gmail ID and when it was checked. **Show the email** reads it from Gmail at that
      moment and shows it as text only (0.6.6): who sent it to whom (with Cc and Reply-To), the date and subject,
      all its text, the earlier messages quoted below it and any text hidden from the reader (folded away), every
      link with where it really goes (not clickable), the attachments (name, type, size) and how many pictures
      (not loaded). (0.6.209) For an admin, **View original** (every header and part, as Gmail's "Show original":
      text, with Copy and Download TXT) and **Inspect the attachments** (each file and picture checked on the
      service for what makes it suspicious, and marked Dangerous, Suspicious or Nothing unusual found, with what was
      found and its SHA-256; nothing is opened, shown or downloaded; docs/PRIVACY.md; (0.6.210) with the abuse.ch key
      and an AlienVault OTX key saved, each fingerprint is also looked up in MalwareBazaar and OTX, and a file they know
      is Dangerous; since 0.6.244 every email's attached files are looked up as they arrive too, and a known file is a
      sign in the verdict: MalwareBazaar 5, OTX 4 with a malware family named, 3 without). Then what the AI reads, sentence by sentence (addresses keep only their domain), with what
      weighed most between the sentence of real text before and after it. When the whole email reads as genuine
      (under 50%), nothing is marked. Every sentence is shown; the first 40 are also scored on their own, and those
      the model's input leaves out (it keeps 60 sentences of a longer text: the first 40 and the last 20) are
      marked "not read by the model". Nothing is kept, and Activity notes that you looked.
  - Marking suspicious emails shows what the move rules miss, and gives the retraining export its best examples.
  - **In enforce mode, Phishing moves an email still in the Inbox to Spam** (the button then reads **Phishing:
    move to Spam**), with `SPRUCE/Moved` and `SPRUCE/Phishing` (`SPRUCE/Spam` for Spam) while those labels are on; Activity notes who. In monitor mode nothing is
    moved. An email no longer in the Inbox (archived, deleted) is left where it is.
- **Mail:**
  - **Emails:** search and filters (also by Message-ID), opening each email's decision; (0.6.204) 50 to a page, with who
    it was to under the sender and where it is now beside what happened, so the table fits (a card each on a phone). **Download
    CSV** gives the same list. The table (0.6.39) shows the email (subject and sender), who got it, what happened
    (with "in enforce mode" for an old move while the service is in monitor mode now), where it is now, its scores
    and when; every column sorts. On a phone each email is a card. An email found to be phishing after it was
    delivered has a red mark and "found later".
    - Tick several to answer them at once: **Phishing**, **Spam**, **Safe (false alarm)** or **Not sure**, with Undo.
    - Each email opens as Review's card (0.6.92: the same card, evidence, buttons and Details as in Review, open, with
      the answer it has said under its verdict; any answer can be given or changed there, and the keys P, S, F, I work).
      A campaign (Mail → Campaigns, Open every copy) is the same card for all its copies: Phishing and Safe (false alarm)
      decide the campaign (later copies too; with Phishing, every watched mailbox can be searched for copies not
      recorded), Spam and Not sure answer its copies; every copy is listed below. **Spam** (0.6.26: unwanted bulk mail,
      not phishing) is moved the same way as Phishing, and the retraining export says spam.
    - Each email also shows its **Message-ID** and Gmail ID, each with a **Copy** button. The Message-ID
      is what Google Workspace's Email log search and the security investigation tool look an email
      up by. **Copy for Vault** copies it as Google Vault's search writes it: `rfc822msgid:<Message-ID>`.
      **Investigate in Google Admin** (0.6.142) copies it and opens Google Admin's security investigation tool in a
      new tab; there, choose Gmail messages, then Message ID → Is, paste and press Search (Google publishes no link
      that fills the search in).
  - **Check an email:** paste a reported email's original (Gmail: Show original), or an `.eml` file, to
    see what the service would decide and why. Nothing is stored, moved or counted.
  - **Campaigns** (a timeline since 0.6.0; under Threats until 0.6.201): the newest 15 as bars from their first copy to their last across the
    period, colored by whether they were moved (or would be) or only suspicious; pick one to see its people,
    moved, would move, moved back, highest AI score, top reason, first and last seen, and **Open every copy**.
    Every campaign is in the table below; each opens the list of emails behind it, with **Confirm phishing: move
    every copy** (optionally searching every watched mailbox for copies the service didn't record), **Spam
    (every copy)**, **Not sure (every copy)**, **Safe (false alarm): move every copy back** (each copy marked safe, not
    phishing, as on its own page), and **Find other copies**.
  - **Found later** (0.5.35; called Re-checked until 0.6.203; under Threats until 0.6.201): emails already delivered and found later to be phishing or suspicious, one
    card per email (all its copies): why (which list added which site, or a second look), when it was first
    delivered and re-checked, and for each person who got it: when it arrived, whether they had opened it,
    whether they clicked a link in it (with **Settings → Link clicks** on; Gmail's logs), and what was done
    (moved to Spam and when; would move; it had already left the Inbox). **Mark as seen** on a card, or **Mark
    all as seen**, takes it off the page (a link shows the ones marked) and off the red banner on Today and
    Messages, until something new is found in it (0.6.17). Answering any of its emails in any way counts as seen too,
    and a seen listing is gone from the page 7 days later (0.6.43).
  - **Moved back** (0.6.268): the emails readers took back to the Inbox themselves (out of the Spam folder), and flagged
    mail they put in the Inbox, so an admin can check them: a reader who rescued real phishing may be about to click it.
    Shows the ones not checked yet by default (or all), risky ones first (the AI moved it as phishing, or the rules scored
    5 or more), with what it came in as, its scores, whether anyone answered it since, and when it was moved back. Tick
    several to answer them at once; **Phishing** or **Spam** moves an email its reader moved back to the Spam folder again
    (enforce mode; Undo puts it back), **Safe** confirms the reader was right. An email an admin moved back stays where it is.
  - **People** (called Users until 0.6.203): everyone who had mail moved, would have had it moved, or got suspicious mail; each opens
    the list of their emails.
- **Google quarantine** (0.6.109; the menu, under Mail): opens Google's own quarantine (Admin console → Moderation,
  `admin.google.com/ac/moderation`) in a new window. Google's Admin console can't be shown inside another page, so it
  isn't embedded; your Google admin role decides which quarantines you see there.
- **Health:**
  - **Resources** (0.6.146): each instance of the worker and the dashboard, its CPU, memory, heap and how late it
    answered, measured inside it while it handles requests, with the last hour drawn minute by minute and a warning
    when a service is under strain (docs/INSTALL.md, "Resources", says what to do). **Download JSON** (0.6.148; "Export (JSON)" before 0.6.232)
    downloads the page's figures and every instance's own minutes, to look into what it shows. (0.6.149) Also how busy
    the JavaScript thread was, memory outside the heap, and the slowest requests; CPU against the CPU an instance has now.
    (0.6.194) **Firestore reads**: the documents read by each service, request and store method, today and the last 7
    days (docs/COSTS.md).
  - **Cloud billing** (0.6.185): what this Google Cloud project costs, from Google's App Optimize API (Preview; no charge
    for it while in Preview), read once a day by the hourly job: the last 7 and 30 days, this month and last, the cost per
    day for 89 days, per product and per resource (its last 30 days; 0.6.186: the figures Google accepts), and each Cloud Run service's CPU and memory use over the last week
    (average and 95th percentile). **Refresh now** asks again (at most every 10 minutes). Gross cost, before discounts and
    credits, about a day behind; Pub/Sub, Cloud Scheduler and a few others are counted in the total as "Other". Needs
    `install.sh` from 0.6.185 (the API and the service account's roles: docs/INSTALL.md, "Cloud billing").
  - **Performance** (0.6.243): what is working and how well, over the last 14 days (0.6.250: or 7 or 35, and Download JSON
    of every number on it, with the version, checks level and AI models it was taken with, numbers only), from the day's counters and the
    emails' records: how long after Gmail received a new email its verdict came (half and 95 in 100 within, by time band
    and per day; 0.6.253: and by hour of the day, with the worker instances that started and the notifications held a
    moment or answered "later" that hour); Gmail's slow or busy answers and the checks that failed or were given up on; the copies of district-wide
    email whose body was reused against the headers read for nothing; each threat list's matches with how reviewers
    answered them (phishing, false alarm, not answered); and each lookup's answers reused from memory or the shared
    store against those asked fresh. Counted from 0.6.243 on; numbers only. (0.6.245) And how often the AI was given
    the sender's history with your organization, and why not (from inside, sender not confirmed, no sender tracked, the
    learning period): each email's history is recorded either way, for training a later model.
  - **Service status** (a status page since 0.6.0): one line on how it is, then whether the service works end to
    end, with what to do for each problem, and beside them the Readiness checks and the AI model in use, its
    reviews and false alarms:
    - Identity-Aware Proxy off on the worker, and who may call it;
    - both services on the same build, and the jobs reaching the worker;
    - notifications arriving and watches renewed;
    - the AI model in the dashboard and in the worker: its version, the native engine (ONNX Runtime),
      whether it loaded and how fast, and a self-check that scores two made-up emails each time an
      instance starts (the worker notes its own in Firestore, `state/engine-worker`);
    - the domains the worker counts as the organization's, compared with the dashboard's (0.6.2);
    - the phishing lists (each one that missed its download), alerts, errors, the brake.

    `deploy/doctor.sh` checks the rest from Cloud Shell.
  - **Model health:** recorded emails by AI score, and how often each kind of move was undone (and how
    often by users themselves). This is the number to tune the threshold with. **Signs on false alarms**
    (0.6.143) lists the rules' signs and link findings on the emails admins answered: on how many false alarms,
    and on how many confirmed phishing and spam. A sign found mostly on false alarms is the rules' doing, not the AI's. **Rules and AI together**
    counts the emails from outside senders that score in between on both (a rules score of 3 to under 5, an
    AI score from the suspicious line to under the move threshold), so neither moves them, and what admins
    marked them: whether moving such emails would be worth trying. It only measures. It names the model in use,
    and, after an upgrade, which models scored the period's emails (each keeps the score it got on arrival).
  - **Proposed weights** (0.6.160): what each rule sign's points would be if learned from your admins' answers (Phishing
    against Safe, the AI score and the kind of sender weighed beside the signs), as a **proposal only**: nothing changes
    until the maintainer applies new weights in a later version. For each sign seen on at least 10 answered emails: its
    points today, the proposed points with a 95% interval, and how many answers it rests on; the expected effect on the
    answered emails, measured on held-out answers (5-fold cross-validation); and, for each kind of sender, an AI move line
    that keeps false alarms and catches at least as they are, chosen by cross-validation (the median of the folds' lines)
    and shown with its held-out catches and false alarms. Nothing is shown before 30 answered Phishing and 30
    answered Safe. Worked out again each day the page is opened, or with **Work it out again**. Admins only.
    (0.6.164) It rests on the answers of the last 90 days (`ANSWERS_LOG_DAYS`, Settings → Policy → **Answers kept for
    Proposed weights**, 35 to 365), not only the records' 35: each admin answer keeps a short entry in an answers log
    (the answer, its date, the signs' kinds and points, the scores, the kind of sender, a one-way campaign code and the
    version; no text, address or domain: docs/PRIVACY.md). Longer gives steadier weights, but older answers may describe
    tricks no longer used. The page says how many days and answers it rests on.
    (0.6.196) Three corrections: today's points (an answer from before a sign's points changed is read with the new
    points), the points learned as the policy uses them (on the answered emails the AI's score doesn't move alone, without
    the AI's score added in), and how often each sign is on the mail today's checks leave alone (from the combined score's
    sample), with how much of that mail the proposal would flag or move that today's points don't. (0.6.198) A sign with
    several levels of evidence (dangerous links: 2, 3 or 5 points) gets a proposal for each level. (0.6.256) Answers from
    before checks levels were recorded no longer set today's points. An answer is left out when today's points for one
    of its signs aren't known (the page says how many and for which signs). The AI's line by sender uses every answered
    email. The verdict can be "mixed" (more genuine mail flagged somewhere, fewer elsewhere). The page shows which checks
    judged the answers, and the download adds each answer's status and AI model. (0.6.257) A sign with few answers stays
    near today's points instead of drifting towards 0. Copies of one email are resampled together, so they don't narrow
    the intervals. The AI's line uses only the answers today's model scored. A second fit also counts the mail nobody
    answers (the combined score's sample) as genuine, shown beside the first with its own effect and verdict.
  - **Combined score** (0.6.195, a preview that decides nothing): one judgment that weighs the rules, the AI and whether
    an email acts like its sender normally does (a known sender suddenly linking to a site it never used, a new Reply-To,
    many of your people at once: how a taken-over account of a school you deal with looks), shown beside today's verdicts
    on answered emails, on every recorded email and on a sample of ordinary mail. (0.6.196) Spam evidence leads to its own
    outcome, Spam, instead of phishing points, and one clue alone never moves an email (docs/HOW-IT-DECIDES.md,
    "The combined score"). `COMBINED_SCORE=off` turns it off. (0.6.232) **Download CSV** gives every email it counts, one
    row each (the sender's domain, both verdicts, the answer, the score and its parts, what changed; the flagged sample's
    rows with their mailbox), noted in Activity; **Download JSON** the page's numbers. (0.6.233) Mail your Spam senders,
    promotional senders answered Spam, spam learning or an earlier answer decided is counted apart ("Not compared"): the
    combined score would apply your lists and answers just as today's checks do. (0.6.248) A Trusted sender Gmail
    confirmed is never moved or flagged by it either, as today. Promotional mail is compared as left
    alone. The sample of ordinary mail is written as mail is handled, with no daily limit a district reaches; rows that
    couldn't be kept are counted on the page and noted in Activity. (0.6.234) A sender's new mail setup (another signing
    domain or mail service, with that service's links and Reply-To) counts once, not four times.
    (0.6.167) **Download JSON** saves the proposal and the answered emails it rests on, one row each (Phishing or Safe,
    the signs' kinds and points, the rule score, the AI score, the kind of sender and (0.6.234) the checks level; no text, subject, address, domain,
    date or who answered), so the maintainer can review the proposal and try other weights on the same answers.
    (0.6.168) "From outside the organization" (`outside-org`) is no longer given points of its own (the kind of sender
    counts it), and the page warns when the proposal as a whole would judge more answered Safe unwanted or catch fewer
    answered Phishing than today.
  - **Statistics** (0.6.137): every recorded number on one page, grouped by the version that judged each email on arrival
    (its checks level and AI model), by AI model, by checks level, by week or by day (30 to 365 days), with a Change column
    between the two newest versions and Download CSV / JSON. Beside the counts and answers it shows how much was reviewed
    (answered, by whom, how fast), accuracy both on the answered emails only and as decided (an unanswered email counted
    as the service decided it), and what was missed
    (caught later by a re-check, reported by readers, opened first, hours to catch, caught on arrival ÷ all phishing
    known), the AI's scores of answered phishing and false alarms, and the rules' share. Each record says what judged it;
    emails checked are counted by version with the daily counts, which outlive the records.
  - **Answered by day** (0.6.265, admins only): how many emails were answered each day, counted on the day the answer was
    given (not the day the email came): Phishing, Spam, Safe (moved back by an admin included) and Not sure, who answered
    (each admin or moderator, with their answers a day on the days they answered), and answers given by themselves
    (remembered or near-copy) apart. 7, 14 or 30 days, as far back as the records are kept; Download CSV (each day, and
    each person's counts that day).
  - **DMARC & reputation** (0.6.1): for each of your domains (`ORG_DOMAINS`), its DMARC record and SPF record exactly as published
    (with a Copy button), what they tell other mail servers to do with mail that pretends to come from you (policy,
    subdomains, the share it applies to, alignment, where reports go), a grade (strong, can be stronger, needs
    attention), and what would make them stronger. A subdomain with no record of its own shows its parent's. Read
    through Cloudflare's public resolver when the page is opened (only the domain names are sent), kept 10 minutes;
    **Check again** reads them now. Admins only. Changing them is done where the domains' DNS is managed.
    - **Reputation and blocklists:** whether Cloudflare Security DNS blocks the domain, whether Google Safe Browsing
      lists its home page (with Settings → Safe Browsing on), and whether the Spamhaus Domain Blocklist lists it (with
      Settings → Spamhaus on; 2 lookups a domain, counted against the day's limit). Each says clean, listed, off or
      not checked; a lookup that fails is never "clean".
    - **In the downloaded phishing lists:** every entry the lists the service downloads (Settings → About) have for
      the domain or any name under it: a link on a hacked school page, a listed site, a sender address, the first 5 of
      each shown. Mail is still judged as before (your own domains count only as exact listed links and addresses).
  - **Retraining examples** (its own page since 0.6.1; it was on Model health): marking emails doesn't train the AI
    model. **Download JSONL** ("Download for retraining" before 0.6.232) (allowed in Settings → Retraining, off by default) gives the emails admins and
    moderators marked, read from Gmail at that moment with the people taken out, as training examples in the
    extension's format. Nothing is stored. (0.6.236) Within each kind, the emails the AI got wrong on arrival come first,
    then those it was unsure of or the rules disagreed with: they teach it most. `docs/RETRAINING.md` says how to check the
    file and train the model with it.
  - **Readiness:** whether monitor mode has shown enough to switch to enforce mode, as checks:
    - time in monitor mode, emails reviewed, false alarms;
    - staff mail failing DMARC, and the busiest hour against the brake;
    - notifications arriving, and the group re-read reaching the service.
  - **Activity:** alerts (problems the admins are emailed about), what admins did (opening the dashboard and
    downloads included), errors and the watching of mailboxes. Kept a year (`AUDIT_DAYS`), apart from the email
    records; any period, a kind, words to look for, and a CSV download for audits. Optional (off by default,
    Google charges a little): a copy in a Cloud Logging bucket (`AUDIT_LOG`), and an alert when Gmail's
    notifications pile up in Pub/Sub (`PUBSUB_BACKLOG_ALERT`).
- **Settings:**
  - **Policy:** **Change** the mode, the AI move threshold, the AI suspicious line, the brake (automatic,
    a fixed number of moves an hour, or (0.6.222) off, with 60 days in enforce mode recommended first) or the time zone, and how the rest decides (read-only). The
    suspicious line is never above the move threshold.
    - At the top (0.6.0), **Monitor** and **Enforce** side by side (the one in force marked, Monitor as the safe
      default; choosing the other opens its form), and the AI's two lines on one scale, with a button for each.
      Each setting below says **On** or **Off**, and whether it is the default.
    - Each change needs the Google Cloud project ID; five wrong ones lock it for 10 minutes.
    - Switching to enforce mode also needs **I agree**, next to how many Readiness checks pass.
    - A change applies everywhere within 30 seconds and is noted in Activity (What admins did).
    - Each setting says where its value comes from: settings.env, or changed here, by whom and when.
  - **Allowlist:** the domains and addresses never moved (when Gmail's DMARC check passes for them), and the
    link domains a phishing list's listing of the whole domain doesn't flag (0.5.73), changed the same way, one
    per line. Your own domains can't be added; single addresses in them can.
  - **Look-alikes** (0.5.36; under Threats until 0.6.201): the look-alike watch's progress and each domain found that imitates yours
    (when, registered, whether it has mail servers or a website, how it counts in mail), with **It's ours**, **Harmless**, **A
    threat** and **Watch as found** (each with the project ID, noted in Activity). A new one is a red banner
    on Today and an alert.
  - **Mailboxes:** **who is checked**: the pilot (always the default: `PILOT_GROUP`, `PILOT_OU`,
    `PILOT_USERS`) or the whole domain (0.5.53: every active mailbox of `ORG_DOMAINS`, from the directory).
    Switching shows how many mailboxes each would watch, and needs a ticked box, the project ID and the
    signed-in admin's own address, either way; the directory is read again at once, and a large domain is
    watched (or, back to the pilot, the others stopped) over the next hours, each hourly run continuing. A mailbox
    another watch of the same Google Cloud project holds (an older installation, a second copy) is taken over: its watch
    stopped and started again for this service, noted in Activity (0.6.57). The
    whole domain needs the **Users → Read** privilege and the `admin.directory.user.readonly` scope
    (docs/INSTALL.md, "The whole domain"). Below, the watched mailboxes, 100 a page by address with a search,
    each with the last time Gmail notified the service about it, and **Read the directory again now**, which
    re-reads who is checked at once instead of waiting for the daily run, and says whether that reached the
    service.
  - **Weekly summary** (off by default): every Monday from 7 AM (`TIME_ZONE`), the week's numbers, what
    waits, and the largest campaigns go into each dashboard admin's Inbox. (0.6.222) It also counts the emails users took
    back from Spam though the checks or the AI flagged them (with those not reviewed yet under "Waiting for you"), and
    says when the brake is off, since when and by whom. **Preview** and **Send one
    now** are next to it.
  - **Retraining** (off by default): allows **Download JSONL** ("Download for retraining" before 0.6.232) on Health → Retraining examples.
  - **Backup** (0.6.72): **Download JSON** (under Export; "Export the settings" before 0.6.232) saves every setting saved on the dashboard in one file: the policy (with
    Trusted senders and the allowed link domains), the Sender lists, the remembered answers, the phishing-training rules,
    the look-alike marks and the switches (weekly summary, Link clicks, User reports, the retraining export). The API keys
    are in it only when you tick **Include the API keys**, and then encrypted with a passphrase you type (AES-256; never
    kept), with the project ID typed; the admins are alerted. **Import** reads a file first and shows what each section
    would change; the sections you tick become what the file holds (project ID typed; the admins are alerted). An import
    never switches to enforce mode, lets the AI alone move staff email, turns on Skip review, changes who is checked or
    where updates come from: it lists those, to be made on their pages. Not in the file: the emails' records, Activity,
    the statistics, `deploy/settings.env` and the AI model.
  - Each service's page (Safe Browsing, Spamhaus, abuse.ch, Lumu, Link clicks; Settings → Look-alikes) shows beside
    its title whether it is on: a green "Service is on", a red "Service is on, but not working", or a grey
    "Service is off" (0.5.40).
  - **Spamhaus** and **abuse.ch** (0.5.37; optional, off by default): what each adds, its key (tested, then
    kept in Secret Manager only; never shown again), on and off, and how its lookups or downloads go (Spamhaus:
    the day's lookups against its limit). Each change needs the project ID.
  - **Lumu** (0.6.132; optional, off by default): the same page for the district's Lumu Defender API key (tested with
    Lumu first: a refused key and a plan without the API are told apart), on and off, and how many domains and server
    addresses count and when they were last fetched. (0.6.170) **History**: every domain and server address Lumu's
    incidents have named, kept after the incident closes; an admin removes one (or puts it back), with the project ID.
  - **Human Risk Management** (0.5.44 as Phishing training; renamed in 0.6.211; off until set): your training service's test emails (KnowBe4, Wizer…) let
    through unchecked, recognized by the vendor's header with a secret token or its sending addresses, or by all
    their links going to the vendor's own domains; with step-by-step instructions. (0.6.219) Those link domains are
    public, so an email that also gives another way to reach the sender (a Reply-To at another domain, a phone number,
    an email address at another domain in its text) isn't matched by its links: a vendor's reply-to or callback
    exercise needs a header rule. A rule with a secret token but no sending addresses says that anyone who got one
    training email could copy its token. A rule can be edited in place
    (**Edit**, 0.5.61): its secret value is kept unless a new one is typed or it is removed. Each change needs the
    project ID. When an email has a rule's header but doesn't match it (sent from an address the rule doesn't list,
    say), the rule's row says so and why, as does Check an email (0.6.32).
  - **Link clicks** (0.5.35; optional, off by default): for each email found to be phishing after it was
    delivered, Gmail's own logs (Admin SDK Reports API) tell when each person first opened it and whether
    they clicked a link in it; a click is an alert. It needs Gmail log events in your Workspace edition, the
    `admin.reports.audit.readonly` scope on the domain-wide delegation, and an admin with the Reports
    privilege (docs/INSTALL.md, "Link clicks"). **Test** says what Google answers; turning it on or off
    needs the project ID.
  - **Update:** the version installed, the newest approved one (from your release repository, `RELEASES_REPO`), what's new
    since yours (its changelog), and the whole changelog. **Last checked** says when GitHub was asked (the answer
    is kept 10 minutes); **Check again** asks it now, at most once a minute for everyone and 10 times an hour per
    admin (0.5.38). **Update to …** works like
    `bash deploy/update.sh`:
    - it needs **I agree**, the Google Cloud project ID and the email address you are signed in with
      (five wrong answers lock it for 10 minutes);
    - both services are rebuilt from that version and redeployed with their settings as they are, by a
      Cloud Build the dashboard can only start (it can't deploy anything itself). It takes about
      10 minutes, and the page follows it: requested, building, done or failed;
    - its start is noted in Activity (What admins did); how it ended is in Activity and on the page, and a
      failure, or a build that never finished, is an alert: the admins are emailed.

    A version that changes the installation itself (new permissions, jobs or settings) is installed
    from Cloud Shell, `bash deploy/update.sh`: the page says so instead of offering the button. So is
    the first version with this page (0.3.9), which sets it up.
  - **About:** the version, the AI model, what is kept, and the network checks.
- **Moderators** (0.6.1): the members of `MODERATOR_GROUP` (`spruce-moderators@` your first domain unless set in
  `deploy/settings.env`; `off` for none) review and categorize emails without being admins. They see **Today**,
  **Review**, **Mail → Campaigns** and **Found later**, **Mail** (Emails, an email's page, Check an email, People)
  and **Help**. They can answer phishing, false alarm (which moves an email in Spam back to the Inbox), ignore or
  re-scan, one at a time or ticked together; read an email from Gmail to decide (**Show the email**); and confirm,
  dismiss or search for the copies of a whole campaign. (0.6.206) They can make a **DMARC exception** from an email in Review
  (no project ID; the admins are asked on Today to keep or remove it). They don't see **Health** or **Settings** (nor Look-alikes),
  and can't resume the brake, download the CSV, or move an email back without marking it a false alarm. The service
  refuses those to them whatever the page shows. Activity names who answered, and notes a moderator's
  sign-in "as a moderator". Someone in both groups is an admin.
- **The brake** (0.6.1): while it holds, a red banner across the top of every page, for admins and moderators,
  says moving is paused and to contact an administrator; an admin resumes it on Today.
- **The browser tab's title** counts what needs you: the brake, paused campaigns, users who took flagged
  mail back.

Each page keeps its own address (`#/review`, `#/health`…), so links to a page keep working.

The dashboard's numbers come from `src/dashboard/aggregate.js`. The clickable mockup
(`tools/build-mockup.js`) uses that same file with made-up data.

## Dependency updates

Dependabot proposes **security fixes** for the npm packages as pull requests on
`spruce-google-service_testing`. GitHub runs the tests and `npm audit` on each one (`.github/workflows/test.yml`).
A fix reaches the product like any change: merged in `spruce-google-service_testing`, installed, tried, then
approved for `spruce-google-service_main`.

- **Turn on** Settings → Code security → **Dependabot security updates** in `spruce-google-service_testing`.
- **Leave it off** in `spruce-google-service_main`. Nothing changes there except approved releases.
- **Routine version updates are off** (`.github/dependabot.yml`). The file is copied unchanged into
  `spruce-google-service_main` with each release, so they would open pull requests there too.

## Try it

**Before every commit and every push** the git hooks in `.githooks/` check the change for personal information (real
email addresses, phone, SSN and card numbers, street addresses, and your own private words in `.pii-terms`, which is
never committed), and people's names whose surname isn't one of the made-up ones in `tools/pii-names.txt`:
`tools/pii-check.js`. `npm install` turns them on; `npm run pii` checks the whole repository, as
`npm test` does. Data in this repository is always made up (`maple-schools.example`).

```bash
npm install
```

```bash
npm run demo
```

`npm run demo` and `npm test` first download the AI model from TinyPhishLLM, at the commit
`vendor/spruce/VENDOR.json` pins, into `vendor/spruce/models/` (once; `tools/fetch-model.js` checks every
file's SHA-256). Offline, with a TinyPhishLLM checkout at that commit:
`node tools/fetch-model.js --from ../TinyPhishLLM`.

Then open http://localhost:8080. The demo uses made-up data from an invented district
(`maple-schools.example`), and every record in it is produced by the real engine. Demo mode has no
sign-in and refuses to run on Cloud Run.

```bash
npm test
```

The tests include the deploy scripts against stand-ins for `gcloud` and `docker` (`test/install.test.js`).
The Firestore store's tests (`test/firestore.test.js`) run against Google's Firestore emulator when
`FIRESTORE_EMULATOR_HOST` is set, as in CI:

```bash
gcloud emulators firestore start --host-port=127.0.0.1:8786
```

```bash
FIRESTORE_EMULATOR_HOST=127.0.0.1:8786 npm test
```

```bash
node tools/build-mockup.js
```

The last command writes `build/mockup.html`, a single file to share the look and feel.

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

## Layout

| Path | What |
|---|---|
| `src/engine/` | MIME and HTML reading, the checks and the model (`spruce.js` loads `vendor/spruce/`; `model.js` runs the model in ONNX Runtime); `network.js` applies the lookups; `notifications.js` judges the person behind a platform's notification, and outside shares |
| `src/intel/` | Cloudflare Security DNS, Google Safe Browsing, the phishing lists, registry dates, brand ownership (`ownership.js`), Spamhaus, abuse.ch, Lumu (`lumu.js`); request limits |
| `src/policy.js` | What happens to an analyzed email |
| `src/pipeline.js` | Notifications → messages → decisions → actions → records; moving back, brake, watches, retention |
| `src/gmail/` | Keyless domain-wide delegation, Gmail and Directory API calls |
| `src/store/` | Firestore (production) and memory (demo, tests) |
| `src/auth/verify.js` | OIDC for Pub/Sub and Scheduler; Identity-Aware Proxy and ADMIN_EMAILS / ADMIN_GROUP (admins), MODERATOR_GROUP (moderators) for the dashboard |
| `src/scheduler.js` | Cloud Scheduler, for the dashboard's "Read the directory again now" (runs the daily re-read job) and Settings → Update (runs the spruce-update job) |
| `src/releases.js`, `src/update.js` | Settings → Update: the newest approved version and its changelog (read from GitHub), and the request |
| `src/settings-backup.js` | Settings → Backup: every saved setting in one file (the API keys only when ticked, encrypted with a passphrase), and its import |
| `src/training.js`, `src/names.js` | The retraining export: an email → a training example, with the people taken out |
| `src/digest.js` | The weekly summary email (put in admins' Inboxes; never judged by the service) |
| `src/cloudrun.js` | Cloud Run, read-only, for the Service status page |
| `src/dashboard/cache.js` | The dashboard's copy of the records: the saved copy (or today's records) first, older ones when a page shows them, then only what changed |
| `src/dashboard/saved-cache.js` | (0.6.249) The saved copy of the dashboard's records: one file in the project's private bucket `<project>-spruce-cache` |
| `src/dashboard/dmarc.js` | Health → DMARC & reputation: the domains' DMARC and SPF records, read and graded (not a judging file) |
| `src/dashboard/reputation.js` | Health → DMARC & reputation: the domains on Cloudflare Security, Safe Browsing and Spamhaus, and in the downloaded lists (not a judging file) |
| `src/server.js` | The HTTP service (`ROLE=worker` / `admin`) |
| `public/` | The dashboard (plain HTML, CSS and JavaScript; no build step) |
| `src/demo/seed.js` | Made-up demo data, judged by the real engine |
| `deploy/` | `install.sh`, `update.sh`, `upgrade.sh`, `rollback.sh`, `stop.sh`, `doctor.sh` and `clear-data.sh` (Cloud Shell), `dashboard-policy.sh` (theirs), `cloud-update.sh` (Settings → Update's Cloud Build), `settings.example.env` |
| `.githooks/` | `pre-commit`, `commit-msg`, `pre-push`: the personal-information check (`tools/pii-check.js`) on every commit and push; `npm install` turns them on (`core.hooksPath`) |
| `.github/` | Dependabot (`dependabot.yml`: security fixes as pull requests) and the tests on every pull request (`workflows/test.yml`) |
| `tools/` | `build-mockup.js`, `release.js` (the install zip); `sync-model.js` (pins a model of TinyPhishLLM), `fetch-model.js` (downloads it: the image build and `npm test` run it); `checks-level.js` (records a raised or cosmetic checks level); `pii-check.js`, `pii-allow.txt` and `pii-names.txt` (refuses personal information, people's names included, before every commit and push: CLAUDE.md, `npm run pii` for the whole repository); for retraining: `check-training-file.js`, `split-examples.js`, `score-examples.js` |
| `ui-classic/` | the classic dashboard (0.5.74, before the 0.6.0 redesign), kept to put back: not served (`docs/DASHBOARD-ROLLBACK.md`) |
| `vendor/spruce/` | The checks and the code that runs the model (this project's own since 0.4.0; they began as the extension's); `VENDOR.json` says from which commits, and pins the model (`modelSource`); `models/phish-tiny/` is where `fetch-model.js` puts the model (not committed) |
