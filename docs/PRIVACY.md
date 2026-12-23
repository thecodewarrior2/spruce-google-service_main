# Privacy: what the service reads, keeps and shows

Have your district's privacy officer and legal counsel review this before a pilot. It covers staff and
student email, which FERPA, state student-data law, and your Google Workspace for Education agreement
protect.

## What it reads

- **Every new message in the Inbox of each watched mailbox** (the pilot group or unit, or, with Settings →
  Mailboxes set to the whole domain, every active mailbox of `ORG_DOMAINS`: 0.5.53), through the Gmail API,
  within seconds of delivery.
  - The whole raw message is read **in memory only** while it is judged, then discarded.
  - (0.6.241) One exception, still in memory only: the body of a large email from inside the organization, signed by its own
    domain, is kept up to 20 minutes in the memory of the instance that read it, so the other mailboxes' copies of the same
    email don't download it again (each copy is still judged on its own). Never written to the database, a log or anywhere
    else; gone when the instance stops. `COPY_BODIES=off` turns it off.
  - Attachments and pictures are read in memory too (0.5.34): QR codes, links, forms and scripts in pictures,
    PDFs, Office files and archives. Then they are dropped; they are never stored.
- **Also read, the same way:**
  - an email a user moves into their Inbox themselves that the service never checked (from Spam, within 7
    days of arrival). It is checked and recorded, never moved;
  - after a gap in a mailbox's history (the service was unreachable for a while), that Inbox's mail since
    the last notification, at most a week.
- **When an admin confirms a campaign and asks for a search:** each watched mailbox's Inbox of the last 7
  days is searched for mail from the campaign's senders. Only the From and Subject of the matching emails
  are read, to tell whether they are copies.
- **Not read:** sent mail (a mailbox owner's own sent copy is never judged, 0.6.3), drafts, mail already in
  Spam, and mailboxes that aren't watched.
- **Who is in the pilot:**
  - read through the Admin SDK by an admin account with only read access (to groups, or to users for a
    unit);
  - only active accounts in the organization's own domains are watched, even if a group lists others.

- **The directory's full names** (the colleague-name check, when its permission is given): read through
  the Admin SDK every 12 hours, turned at once into one-way hashes (the extension's fingerprint: "Smith,
  John" and "Avery Notreal" give the same one) and kept only in the service's memory, then compared with the
  names in an email's From, Reply-To, Cc and To lines, and in the subject and text of a share from outside
  (hashed the same way). Each person's primary address is read with their name, only to know their own
  name's hash (their own name in their own mail is not "a colleague named"); kept in memory with it. No
  name is stored; Firestore keeps only how many there are and when they were read (`state/colleagueNames`).
- **Shares from outside, counted:** for the mass-share sign and alert, one counter per outside account and
  hour (in `moveCounts`, deleted after 2 days), holding only one-way hashes of the recipients' addresses.
- **An email again, when an admin or moderator asks:** Check again (called Re-scan before 0.6.39), and **Show the
  email** (also **…show more** under what the AI thought), read that one email from Gmail again.
  - Show the email (0.6.6) shows the email itself, as text only: the addresses (From, To, Cc, Reply-To), the
    date and subject, all its text (the earlier messages quoted in it and any text hidden from the reader
    included), its links with where they really go, and its attachments' names, types and sizes. Its HTML is
    never rendered, its pictures never loaded, its links not clickable.
  - (0.6.209) For an admin only, two buttons there. **View original**: every header and part of the email, as Gmail has
    it (Gmail's "Show original"), shown as text, with Copy and Download TXT (.txt; never an .eml, which a mail program
    would open with its attachments). **Inspect the attachments**: each attached file and each picture in the email is
    read on the service, in memory, and checked for what makes a file suspicious (a name that hides what it is, content
    that isn't what it says, a program, script or archive hidden inside, macros, a PDF that acts when opened, data after a
    picture's end, an archive that needs a password). The page gets only the findings, each file's size and its SHA-256;
    no file is opened, shown, run or downloaded, and none is sent anywhere. Both are read from Gmail when asked, kept
    nowhere, and noted in Activity with who looked.
  - Then what the AI model reads of it (addresses reduced to their domain, phone numbers and long numbers
    replaced), sentence by sentence, with each sentence that weighed most between the one before and after it.
  - Nothing of it is stored, and Activity notes who looked at which email.

- (0.6.113) For Settings → Google Classroom, the members of the teacher and student groups set there, read every 12
  hours as `DIRECTORY_ADMIN` (the same access as the admin and moderator groups): kept in memory only, to tell whether a
  Classroom invitation came from a teacher or went to a student. Only the groups' names and the counts are stored.

## What it keeps (Firestore, in your own project and region)

For emails the policy moved, would have moved, or found suspicious, it keeps:
- the recipient, and the sender's name and address;
- the subject (`STORE_SUBJECTS`);
- the time;
- the checks' findings (the extension's short texts and weights);
- (0.6.199) for a "call this number" email, up to 5 phone numbers it gives to call (the business line the scam asks the
  reader to call), with the findings. Settings → Sender lists → Known phone numbers keeps the numbers your admins add (with
  whose they are) and the toll-free numbers learned from safe answers (with the company's domain, who answered and which
  email) or (0.6.267) from the company's own clean mail (with its domain and the days it was seen; while being counted, at
  most 3,000 such numbers with their domain and days, never the email). Learned numbers are toll-free only, as those belong to businesses, never someone's own phone;
- (0.6.158) for adult content or sextortion, that category and up to 5 names of the rules that matched (such as "hot
  singles" or "bitcoin"), never the email's words;
- the flagged links;
- the AI score, and up to three short quotes (160 characters) the model weighed most (`STORE_AI_QUOTES`);
- Gmail's DMARC, SPF and DKIM results ((0.6.200) for an email forwarded inside your organization, the results Gmail kept from
  its first arrival, with which of your domains forwarded it and what Gmail wrote on the forwarded copy);
- (0.6.145) the server that delivered it to Gmail (its name and IP address, from Gmail's own record) and the lists it is on;
- (0.6.161) the facts recorded for a future AI input format (`aiFacts5`; since 0.6.283 the model reads two of them, `dmarcUsual` and `gapSigns`): for each landing page read
  (Settings → Policy → Landing page) its host, HTTP status, yes/no answers (a password field, a sign-in look, a form sending
  elsewhere, a parked page, a redirect) and the brand it names, never its text (0.6.163: and, on the record only, a redirect's
  target host and whether the page was read as a sign-in address); the route checks' yes/no answers; whether
  each of up to 5 link sites (domains) was new to the organization; (0.6.162) whether the sender's domain can receive mail;
  (0.6.245) the sender's history with the organization as known when the email was judged (days, emails, active days,
  whether its mail was confirmed safe or phishing before, what differs this time, whether the reader has written to it,
  and why the AI was given none), and whether the sender's name is the reader's own: counts, days and yes/no answers;
- (0.6.162) the sender's mail records: the sender's domain and any other Reply-To domain, whether each can receive mail
  (MX, an address, a null MX, none), and for a sender Gmail confirmed, whether its domain publishes a BIMI logo, with a
  Verified Mark Certificate or not, and its DMARC policy word (`mailRecords`);
- attachment names, and what the attachment checks found in them (a QR code's or a link's site, a sign such
  as "asks for a password"; 0.5.34), never the files;
- its Message-ID (the header Google Workspace's Email log search uses), and Gmail's ID of the copy;
- the decision, and who moved it back or marked it (including "moved back by the user" when a user takes a
  moved email out of Spam themselves).

**Never kept:** email bodies or attachments. Attachments and pictures are read in the worker's memory while the
email is checked (QR codes, links, forms and scripts in them; 0.5.34) and dropped; nothing of them is sent
anywhere except the sites their links point to, which are looked up like the email's own links.

For every other email it keeps only a daily count (emails checked; since 0.6.137 also counted by the service's checks
level and AI model, for Health → Statistics) and the message ID, so it doesn't
judge the same email twice. With **re-checking delivered mail** on (Settings → Policy, on by default; 0.5.35),
an email left in the Inbox also keeps, beside its message ID, up to 24 short **one-way hashes** (16 hex
characters each): of its link sites (each host and the domains above it, never your own domains or the big
brands' sites that lists never have), of the exact address of a link on shared hosting (a cloud-storage
page), of its sender's address, and (0.5.51) of its sender's domain and Reply-To domains (never a personal
mailbox provider's such as gmail.com, nor your own); and the time it arrived. They can't be turned back into
the sites or the address: they only let the service find the email again when a phishing list later adds one
of them or the look-alike watch finds one imitating your domain, in every mailbox that got it, and (with the
time it arrived) after an update that changes how email is checked. They are never shown. Turned off (`RECHECK=false`, or the dashboard), none are
kept; they are deleted with the message ID.

**Mail found later** (0.5.35; Mail → Found later): an email found to be phishing after it was delivered (a list added one of its
sites or its sender, a second look an hour or a day after it arrived, or since 0.5.51 a look-alike of your
domain found or marked a threat, or an update that changed how email is checked) is read again from Gmail and
checked in full, as on arrival, and gets a record like any flagged email, with when it was re-checked,
whether it was still in the Inbox, and whether it had been opened (Gmail's unread mark then). With
**Settings → Staff reports & clicks → Link clicks** on (off by default), the service also reads, for each re-checked email, Gmail's
own log events (Admin SDK Reports API, as the directory admin, `DIRECTORY_ADMIN`) of its recipient for the time since it
arrived: opened (first time) and link clicked. Only the events naming that email are used; its record keeps
whether and when it was first opened and a link clicked, nothing else from the logs. (0.6.286) The same is read, and
kept the same way, for the emails waiting in Review and (0.6.287) those answered Phishing (the last 3 days), so the
dashboard can say who clicked a link in each. (0.6.293) To know which copies to read next, the hourly job keeps the
list of the copies it follows (each copy's record key, which holds its recipient's address, and when it was last read), in
the service's own database, for the 3 days they are followed. (0.6.287) Settings → Link clicks → Test reads the last day of the log of
the admin who pressed it (counts only; nothing from it is kept but the counts).

With **Settings → Staff reports & clicks → User reports** on (off by default; 0.6.60), the service reads Google's Alert Center (as the directory
admin, `DIRECTORY_ADMIN`) for "User reported phishing" alerts: of each reported email, only its recipient and Message-ID are used,
to find it in that person's mailbox (watched mailboxes only). Its record is marked "reported by its reader" with the
time; an email the checks had let through is read and checked again, as a re-check would, and recorded like any
flagged email (no body kept). Nothing in the Alert Center is changed.

It also keeps, shared by every instance:
- **phishing-training rules** (0.5.44, Settings → Human Risk Management; Phishing training until 0.6.211): each rule's name, header and the vendor's
  sending addresses; its secret value only as a one-way hash (never shown again); the training link domains; who
  changed them and when; when each rule last matched. Training emails themselves are only counted;
- **the look-alike watch** (0.5.36): the look-alikes of your domains that exist (name, when found, mail
  servers and website yes or no, registry age, an admin's mark and who made it), and how far the day's pass
  has got (`state/lookalikeWatch`); (0.6.162) for one seen in the certificate logs, up to 3 of its certificate's names and
  the date it was issued, and how the day's query went (`state/certWatch`: when, which labels, the last error);
- (0.6.162) **the sender's mail records**, a day per domain (`cache/mx|…`, `cache/bimi|…`): whether a domain can receive mail,
  and its BIMI and DMARC answers (yes/no and the policy word), shared by every instance;
- **the phishing lists:** gzipped in Firestore, replaced daily (a download with the same entries isn't written again, 0.6.7), with each list's last download (when, and the error if it failed: `state/feedHealth`);
- **Google's Safe Browsing lists** (0.6.140, while Safe Browsing is on): the hash prefixes Google publishes (the first
  4 bytes of the SHA-256 of each listed address; no address, nothing from your mail), gzipped in Firestore (`blobs/sbl_…`),
  changed every 30 minutes, with each list's state and last update (`state/sbLists`); Google's answers about a prefix that
  matched (the prefix and the full hashes Google listed for it, never an address), in each instance's memory and, since
  0.6.244, in the shared database (`cache/sbfh|…`), for as long as Google says (minutes), so a restart, an update or another
  instance doesn't ask again;
- **registry dates of domains:** 30 days; an unknown one, a day;
- **Safe Browsing's answers** (0.6.54): a one-way hash of each link address looked up (never the address) and Google's
  verdict, a listed link a day, a clean one 2 hours (kept 3 days, for a re-check after an update only; 0.6.139), so an update or
  another instance doesn't ask again; (0.6.77) the same for **Spamhaus's answers** and **Cloudflare's site checks**: a
  one-way hash of the domain or host (never the name) and the answer, an hour (Spamhaus; 6 hours for that re-check) or 6
  hours (Cloudflare; a blocked site a day);
- **brand-ownership answers** (whose a domain is, 0.5.64): 30 days; an unknown one, a day. (0.6.56) Also whether two
  domains belong to the same company (a link's text and its destination, a sender and its Reply-To), the same way.
- **remembered answers** (0.6.56): each recorded email's **fingerprint**, a one-way hash (SHA-256) of its sender, subject,
  text, links and attachments, never the email itself; and, for an email an admin marked safe, that hash with its
  sender's address, its campaign's label (the subject line, when subjects are stored) and who answered, for 90 days
  (Settings → Sender lists → Remembered answers). (0.6.159) Each recorded email's **near-copy fingerprint** too: 128 bits
  worked out from its words (a SimHash: no word, number or name can be read back from it) and up to 24 short one-way
  hashes of its link domains, Reply-To domains and attachment kinds; and, for an email an admin answered (Safe, Phishing or
  Spam) from an outside sender Gmail confirmed, that fingerprint with its sender's address, its sender organization, the
  subject line (when subjects are stored), the names of the signs it had (the service's own words), its AI score and who
  answered, for 90 days.

And:
- **an update from the dashboard:** who asked for which version and when, and how it went
  (`state/updateRequest`, deleted when the build ends; `state/update`, the latest one);
- **an answer's Undo** (0.6.39): when an admin or moderator answers an email, its record keeps the answer it had
  before (phishing, spam, not phishing or not sure, and by whom), where the email was, and which sender the answer
  added to a list, so Undo (for an hour) can put them back; nothing of the email itself, and deleted with the record;
- **sender history:** a hash of each sender address, to tell "first email from this sender";
- **sender standing** (0.6.76; Settings → Policy → Sender standing, show only by default, off stops it): for each outside
  sender domain whose mail passed DMARC (never a free-mail domain), under a one-way hash of the domain: when it first and
  last mailed, on how many days, how many emails the checks found nothing in, and its profile, one-way hashes (SHA-256,
  16 hex digits) of the domains that sign its mail, send it (SPF), take its replies and its links go to, and whether it
  attaches files; and who marked one of its emails safe or answered one Phishing, and when. Never an address, a domain in
  the clear, a subject or any of an email's text. Deleted 400 days after the domain's last email;
- **the admins' lists** (Settings → Sender lists, Settings → Protection; all in Settings → Backup): Spam senders (0.6.35:
  a sender's address or mailing domain, who added it and when, and the senders whose spam a person took back out of Spam,
  kept 30 days); promotional companies kept or sent to Spam (0.6.52, 0.6.90: the company's domain, who answered and when);
  confirmed brand senders (0.6.29: a brand and its sender's domain); domains confirmed as a brand's and proven ownership
  (who checked, when, where); staff-name senders an admin allowed (0.6.94: the address, who and when); DMARC exceptions
  (0.6.130: an address and the domain its mail is pinned to). Addresses and domains of senders, never an email's text;
- (0.6.235) **the watch on staff accounts** (`state/insideWatch`): for the day, per inside sender whose mail carried a
  take-over sign, a one-way hash of the sender and up to 50 one-way hashes of the mailboxes it reached; no address or text;
- (0.6.113) **Google Classroom's groups** (`state/classroomGroups`, Settings → Google Classroom): how many teachers' and
  students' groups were read, when, and the last error; the members themselves only in each instance's memory;
- **mailbox state:** each watched mailbox's sync position;
- **a re-scan** (Review, Mail → Emails: Check again): the email's record takes what an admin's re-scan found (the
  scores, the AI's opinion and model, the rule findings' descriptions), with when and by whom, and keeps its
  scores from arrival beside them. The email is read again from Gmail for it, like on arrival, and its
  body isn't kept;
- (0.6.160) **the proposed weights** (Health → Proposed weights, `state/weightsProposal`): worked out from the answered
  emails' records (their signs' kinds and points, AI scores, sender checks and the answers; never a subject, an address or
  any of an email's text): counts and points only, and the admin who asked for it to be worked out again;
- (0.6.167) **the proposed weights' download** (Health → Proposed weights → Download JSON, admins only): made when an admin
  asks, never stored by the service: the proposal (without who worked it out) and one row per answered email with only the
  answer (Phishing or Safe), the signs' kinds and points, the rule score, the AI score, the kind of sender, (0.6.234) the
  checks level and (0.6.256) the status when judged (flagged, caution, clean) and the AI model's name and version. No text,
  subject, address, domain, date, campaign code or who answered. It is a file on the admin's computer once downloaded:
  share it only as your organization allows.
- (0.6.164) **the answers log** (`answers/{id}`, `src/answers-log.js`), so that Health → Proposed weights can learn from
  more answers than the records hold: for each email an admin answered Phishing, Safe or Spam (Review, Safe (false alarm), an
  email's page, a campaign's answer), exactly these fields and nothing else:
  - `a`, the answer (`phishing`, `safe` or `spam`) and `at`, when it was given; (0.6.198) `tk: 1` for a Phishing answer
    given as "from a real account that was taken over";
  - `s`, the signs that count (and the measured ones) as their kind and points only (`young-sender-domain`, 2), never a
    sign's words (a sign without a kind as its dashboard group, `other:Failed sender check`);
  - `sc` and `st`, the rule score and status (`flagged`, `caution`, `clean`); `ai`, the AI's phishing score (a number);
  - `kd`, the kind of sender: `company` (Gmail confirmed it, DMARC), `personal` (a free-mail account), `unconfirmed` or
    `inside`, worked out when the entry is written; the domain itself is not kept;
  - `c`, a one-way hash (SHA-256, 32 hex digits) of the campaign key, only to count copies of one email once;
  - `v`, the version that judged the email (the app's version, the checks level, the AI model's name and version);
  - its id, a one-way hash of the record's key (which holds the mailbox address).

  Never a subject, an address (sender's or reader's), a domain, a name, a link, an attachment, the AI's quotes, who
  answered, or any of an email's text. Answers given by themselves (a remembered answer, a near copy), Not sure, a reader's
  own move back and promotional mail get no entry; a changed answer rewrites it, an undone one or Not sure deletes it.
  **Kept `ANSWERS_LOG_DAYS` after the answer** (Settings → Policy → Answers kept for Proposed weights; 90 days by default,
  35 to 365), then deleted by the hourly cleanup, whatever `RETENTION_DAYS` says. Records answered before 0.6.164 and still
  kept are copied in once. Only Health → Proposed weights reads it (admins only); nothing that judges email does. Not in
  Settings → Backup (it is what the answers were, not a setting);
- **the worker's AI engine:** the model, engine version and self-check of the newest worker instance, and the
  domains it counts as the organization's (0.6.2) (`state/engine-worker`), for Health → Service status. Nothing
  about any email.

**Conversations:** for an email whose subject says it is a reply and that names an earlier email, the service asks
Gmail how many emails its conversation (thread) holds in that mailbox (0.5.33: a fake reply chain). Only the
number; nothing of the other emails is read.

**The dashboard's saved copy (0.6.249).** The dashboard keeps a copy of these records in memory, and writes it to one
compressed file in a Cloud Storage bucket of the same project and region (`<project>-spruce-cache`), so that a dashboard
that starts doesn't read them all from Firestore again. It holds the same fields as the records (no email bodies), only the
services' account may read or write it, public access is prevented on the bucket, a replaced file isn't kept, and a file
is deleted 7 days after it was written. Records past the retention period are left out when it is read and the next time it
is written. `deploy/clear-data.sh` deletes it with the records.

**Retention:** records and message IDs are deleted after `RETENTION_DAYS` (35 by
default, 14 to 365; also changed on the dashboard, Settings → Policy). Activity entries (alerts, admins'
actions, errors: mailbox addresses, sender domains and admins' addresses, never email text) are kept
`AUDIT_DAYS` (365 by default, 30 to 1,825; from 0.5.29), for audits; with `AUDIT_LOG=on` (off by default) a
copy of each also goes to Cloud Logging, in the project's own log bucket `spruce-audit`, kept
`AUDIT_LOG_DAYS`. Each is deleted on its own date,
that many days after its email arrived, by Firestore's TTL policies, so the oldest go first and the
rest stay; nothing is cleared all at once. Shortening it deletes the older ones within hours (the hourly
cleanup).
(0.6.164) The answers log (above) is kept `ANSWERS_LOG_DAYS` after each answer (90 by default, 35 to 365; Settings →
Policy), each entry deleted on its own date by the hourly cleanup; shortening it deletes the older entries within hours.
To delete what the dashboard shows sooner, all at once: `bash deploy/clear-data.sh` (docs/INSTALL.md,
"Clearing the dashboard's data"). It keeps the answers log, as it keeps sender history.


(0.6.243) For Health → Performance, the day's counters add: how many emails were checked within each time band of
their arrival, Gmail's slow or busy answers, the checks that failed, the headers read for nothing, and how many answers
each lookup gave from memory, the store or fresh. Counts only, by day: no address, domain or anything about any email.
(0.6.245) And how many new emails the AI was given the sender's history for, and why not (from inside, sender not
confirmed, no sender tracked, the learning period), again counts by day only.
(0.6.292) The page's threat-list table also names the domains each list matched (a sender's or a website's domain, the
server that delivered the email), read from the emails' records when the page is opened, not kept anywhere else: never an
address, a name or an email's text. The retraining export's "arrival" names, for a sign about the sender being on a list,
that list's name.

(0.6.185) For Health → Cloud billing, the project's costs are kept as totals per day, per product and per resource (the
service's own Cloud Run services, its database, buckets), with each Cloud Run service's CPU and memory use: numbers about
the project, nothing about any email or person. Asked of Google's App Optimize API, whose reports are deleted once read.

(0.6.146) For Health → Resources, each instance of the service keeps its own last hour of figures (CPU, memory, heap,
delays, request counts) in the store: numbers only, nothing about any email or person. Its export (0.6.148) holds the
same figures, with each instance's revision name and Node version. (0.6.149) The slowest requests are kept by their route
only (method and path, with any query or ID taken out), their time and answer code. (0.6.194) Its Firestore reads card
keeps, for each of the last 7 days, the number of documents read by route (the same shapes) and store method name: numbers
only.
(0.6.195) For Health → Combined score, each recorded email keeps the combined score worked out beside its verdict
(numbers, the sender's kind and short change codes). Of the mail nothing is recorded about, one email in 20 is kept as a
row of numbers only (the sender's kind, the AI score, the score, short change codes), and every one the combined score
would flag also keeps its mailbox, Gmail's message id and the sender's domain, as a record would, so an admin can look it
up; no subject, text or address of the sender. (0.6.196) Each row also keeps the kinds and points of the checks' signs
on it (such as `qr-code: 1`), never their text, for Health → Proposed weights. Kept 35 days. (0.6.233) Stored in the
Firestore collection `shadow` (before, in `state`), which `deploy/clear-data.sh` now deletes with the records; a record
also keeps what decided it when your lists or an earlier answer did (`spam-senders`, `promotional`, `learned`, `answer`).
## Who sees it

- **The dashboard:** only through Identity-Aware Proxy, and only for the addresses in `ADMIN_EMAILS` or
  the members of `ADMIN_GROUP` (accounts in your own domains); and, for the review pages only, the members of
  `MODERATOR_GROUP` (0.6.1). Moderators see the records (sender, recipients, subject, the checks' findings) and
  can read an email from Gmail to answer it: Show the email shows them the whole email (addresses, text, links,
  attachment names; nothing is kept, and Activity notes who looked). They can't download the CSV or the
  retraining file, or see Settings or Health.
  Every move back to the Inbox, mark and setting change records who did it.
- **The service's own accounts:** in your Cloud project, under IAM. Limit project access to the people
  who run the service.
- **The weekly summary** (off by default) goes into the Inbox of each dashboard admin. It has the week's
  counts, what waits for an admin, and the largest campaigns: each one's sender domain, and its subject
  if `STORE_SUBJECTS` keeps subjects. It names no recipient.
- **Check an email:** the pasted email is judged in memory and never stored. Its links and sender go to the
  same lookups as arriving mail. Activity notes who checked one, and the sender's domain.
- **Alert emails** go to `ALERT_EMAIL` (the admin group by default). They say what happened, with what
  the dashboard shows for it: a campaign's sender domain and subject, and for a user who took a flagged
  email into their Inbox, their address and the sender's.
- **The CSV export** (Mail → Emails → Download CSV) holds what the Messages page shows: keep the file as you
  would the dashboard.
- (0.6.232) **The combined score's CSV** (Health → Combined score → Download CSV, admins only) holds, for each recorded
  email with a combined score, the sender's domain, both verdicts, the admins' answer and the score's numbers, and for the
  sample's flagged emails their mailbox and Gmail's message id, as the page shows them: no subject, text or sender
  address. Downloading it is noted in Activity. Keep the file as you would the dashboard.
- **The settings file** (Settings → Backup, 0.6.72) holds the district's settings and Sender lists (sender addresses
  and domains, the remembered answers' subjects): keep it as you would the dashboard. It holds the API keys only when
  the admin ticks it, and then only encrypted with a passphrase they type, which the service never keeps; that export
  is an alert to every admin. No email body, record or Activity is in it.
- **The retraining export** (Health → Retraining examples → Download JSONL) is off until an admin allows it in
  Settings, and Activity notes who allowed it and every download.
  - It reads the emails admins marked from Gmail at the moment of the download: confirmed phishing, and
    false alarms only when asked.
  - The download holds what the AI model reads: the subject, the sender's name and domain, the DMARC
    result, up to 8 links, and the email's whole text (since 0.5.56) as the service reads it: all of it up to 20,000
    characters, else its first 15,000 and last 4,999 (since 0.5.57).
  - The people are taken out first: the recipient becomes "your name"; the other people in the headers,
    and names after titles, greetings and sign-offs, become [NAME]; the sender of genuine or inside mail
    becomes [SENDER]; your domains become [OUR-DOMAIN]; addresses, phone numbers and long numbers are
    replaced.
  - Other words that may be names are marked for a person to decide. The removal can miss things, so
    the file is read by a person before it goes anywhere (`docs/RETRAINING.md`).
  - Nothing of these emails is stored by the service: the file is the only copy. Keep it on one computer
    and delete it when done.
  - The examples are used for training only in TinyPhishLLM_Private_Training's `training/data/extra/` (the
    model's private training repository), which is never committed. Whether they may go to an outside AI service to be reworded is your district's decision.

## What is sent elsewhere

Never the email itself, its text, its recipients or who received it. Only these, for the checks (each
can be turned off):

| Service | Sent | Kept there | Setting |
|---|---|---|---|
| **Gemini on Vertex AI** (`aiplatform.googleapis.com`, in your own Google Cloud project, 0.6.272). **Off by default:** nothing is sent until an admin turns on Settings → Ask the docs | a question an admin or moderator types in the menu's box, the last few questions and answers of that conversation, and up to eight sections of this version's docs. Never an email, a list, an address or a setting | nothing kept by the service; under Google Cloud's terms Google doesn't train its models on what is sent | Settings → Ask the docs (Gemini) |
| **Cloudflare Security DNS** (`security.cloudflare-dns.com`, and `cloudflare-dns.com` to tell a block from a missing domain) | host names: the sites links point to (0.6.228: and web addresses written in the email's text, subject, attachments, pictures or QR codes without being links, looked up the same way), and the sender's domain. Never paths, addresses or anything else | Cloudflare's resolver privacy commitments (it doesn't sell or keep identifying query data) | `CLOUDFLARE_THREATS` |
| **Google Safe Browsing** (Update API v4 since 0.6.140; Lookup API v4). **Off by default:** nothing is sent until an admin saves an API key and turns it on (Settings → Google Safe Browsing; or `SAFE_BROWSING=true` with `SAFE_BROWSING_KEY`). The key is kept in Secret Manager only, never in Firestore, the logs or the dashboard's answers | (0.6.140) normally nothing about any email: Google's lists are downloaded (the requests carry only the service's name and version, and each list's state) and links are checked against them here; when a link's hash starts like a listed one, the first 4 bytes of that hash (never the link). Only while the lists can't be used (not downloaded yet, or not updated for 6 hours): link addresses, without the `#…` part, and for one-time links (password resets, sign-in, unsubscribe) without the query string, so tokens never leave | Google's API terms. The Update and Lookup APIs are for non-commercial use, as a district's own protection is; otherwise use Google's Web Risk API | Settings → Google Safe Browsing (`SAFE_BROWSING`, `SAFE_BROWSING_KEY`) |
| **Spamhaus's Data Query Service** (DBL and ZRD, by DNS through Google's resolver). **Off by default:** nothing is sent until an admin saves a DQS key and turns it on (Settings → Threat feeds → Spamhaus, 0.5.37). The key is in Secret Manager only | domain and host names: the sender's domain and up to 5 link sites per email (never your own domains or the big brands'), with the key, each at most once an hour, at most `SPAMHAUS_DAILY_MAX` lookups a day; (0.6.145) the IP address of the server that delivered an outside email to Gmail (ZEN), and its name's domain, each at most once an hour | Spamhaus's terms for the free service (non-commercial small organizations; no AI training on its data) | Settings → Threat feeds → Spamhaus |
| **abuse.ch** (URLhaus, ThreatFox and, since 0.6.217, MalwareBazaar's recent files, a list of SHA-256 fingerprints matched against attached files). **Off by default:** nothing is asked until an admin saves an abuse.ch Auth-Key and turns it on (Settings → Threat feeds → abuse.ch, 0.5.37). The key is in Secret Manager only | nothing about email: the lists are downloaded once a day with the key and matched in the service (0.6.226: URLhaus at most once a day, even after a failed download; after a rate limit, not for 73 hours) | downloads only (abuse.ch's terms: not-for-profit use; no AI training on its data) | Settings → Threat feeds → abuse.ch |
| **MalwareBazaar** (abuse.ch, `mb-api.abuse.ch`, 0.6.210). Uses the saved abuse.ch Auth-Key; nothing is asked until it is saved | (0.6.244) each email's attached files (not its inline pictures) as it arrives, at most 10 an email and 30 new fingerprints a minute per instance, and when an admin presses *Inspect the attachments*: each file's SHA-256 fingerprint, with the key. Never the file, its name or anything about the email; (0.6.211) each answer is kept in the service's database by fingerprint: 30 days when the file is known (0.6.244; a day before), an hour when not, so a campaign's copies are asked once | the fingerprint (abuse.ch's terms: no AI training on its data) | Settings → Threat feeds → abuse.ch |
| **AlienVault OTX** (`otx.alienvault.com`, 0.6.210). **Not used until** an admin saves an OTX key (Settings → Threat feeds → AlienVault OTX). The key is in Secret Manager only | (0.6.244) each email's attached files (not its inline pictures) as it arrives, at most 10 an email and 30 new fingerprints a minute per instance, and when an admin presses *Inspect the attachments*: each file's SHA-256 fingerprint, with the key. Never the file, its name or anything about the email; (0.6.211) each answer is kept in the service's database by fingerprint: 30 days when the file is known (0.6.244; a day before), an hour when not, so a campaign's copies are asked once | the fingerprint (OTX's terms) | Settings → Threat feeds → AlienVault OTX |
| **Lumu** (Defender API, defender.lumu.io). **Off by default:** nothing is asked until an admin saves the district's Lumu Defender API key and turns it on (Settings → Threat feeds → Lumu, 0.6.132). The key is in Secret Manager only | nothing about email: the key and the page of open incidents asked for, at most every 10 minutes (0.6.170: and once, the last 175 days' incidents) | the domains and server addresses of the district's phishing, malware, C2C, DGA and mining incidents, kept like a phishing list (never used to train the AI model); since 0.6.170 kept after the incident closes until an admin removes them (Settings → Threat feeds → Lumu → History), with when each was first and last named, its incidents' IDs and types; never the district's own devices Lumu names | Settings → Threat feeds → Lumu |
| **FTC Do Not Call complaints** (api.ftc.gov, through api.data.gov). **Not used until** an admin saves a free api.data.gov key (Settings → Threat feeds → Reported numbers (FTC & FCC), 0.6.199). The key is in Secret Manager only | nothing about email: the key and a past date, page by page, from the hourly job | each day's reported company phone numbers and how many times each was reported (state `ftc-YYYY-MM-DD`), the last 30 days; never the complaint's other fields (the consumer's city and state, the subject). Numbers in mail are matched here and never sent | Settings → Reported numbers |
| **FCC unwanted-call complaints** (opendata.fcc.gov, no key, 0.6.199). Always used | nothing about email: a 30-day date range, once a day from the hourly job (one request) | each business phone number named in the complaints and how many times (state `fccNumbers`), the last 30 days; never the complaints' other fields (the caller ID, ZIP code, state). Numbers in mail are matched here and never sent | Settings → Reported numbers |
| **The Tranco list** (tranco-list.eu, no key, 0.6.237; a research ranking of the most visited sites, free to use with credit to its authors: Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019). Always used | nothing about email: two fixed addresses once a day from the hourly job (the latest list's ID, then its top 100,000) | the top 100,000 domain names in rank order (blob `tranco`, about 0.7 MB gzipped) and the list's ID and date (state `trancoList`). Link domains are matched here and never sent | (none: it only keeps a new shop's sign from counting for a popular site) |
| **The sites links lead through**, for Settings → Policy → Follow links (0.6.111). **Off by default:** nothing is requested until an admin chooses **Short links only** or **All links**, agreeing to that choice's risks. No outside unshortening service or API is used: the service itself sends the request a click would | **Short links only:** the short link's address, to the short-link service (bit.ly, tinyurl, hubs.ly and the other public ones the engine knows), for its redirect; the page it leads to is never requested. **All links:** each link and each step of its redirects, to the sites themselves (the sender's own included), headers (HEAD; a GET only when HEAD is refused, closed at its headers); since 0.6.135, when a step answers with a web page (text/html), at most 64 KB of its text is read, in memory only, never kept, logged or sent anywhere, to find a redirect written in it (a meta refresh, or a script line with the address written out), at most 2 such steps a link: nothing on a page is ever run. Both: from Google Cloud, no cookies, no Referer, a generic User-Agent, nothing about the reader. Never for unsubscribe, sign-in, password-reset or one-time links, mailing services' per-reader click tracking (0.6.219: except, with All links, up to 2 tracker links an email whose text shows another site, which the checks could otherwise only call a warning; the mailing service counts that as the reader's click), a verified sender's own links, your own or big brands' sites, Trusted senders or mail from inside; at most 5 links an email; 300 (short) or 1,500 (all) requests an hour, 100 to any one site, none for a while to a site that answers "too many requests"; each answer kept a day (a failure 30 minutes), shared by every instance; tracking codes in a link (`utm_…`, `fbclid`…) are never sent; a host that resolves to a private address is refused. **Risk:** a sender may learn the email was delivered (with All links, from its own site's logs; with short links, from its short link's click count), and a site can answer the service differently than a reader | each site's own logs | Settings → Policy → Follow links (`FOLLOW_LINKS`: off, short, all) |
| **The page a followed link ends on**, for Settings → Policy → Landing page (0.6.161). **Off by default:** nothing is requested until an admin turns it on, agreeing to its risks, and only while Follow links is on | the final address of a link Follow links followed (only one it would request in its All links mode: never unsubscribe, sign-in, password-reset or one-time links, click tracking, a verified sender's own links, your own or big brands' sites, Trusted senders or mail from inside), with tracking codes and any query value holding an email address left out (0.6.163: or an address Follow links refuses only because it says login, sign-in, verify or auth, requested with its whole query string and `#` part left out, and never when its path looks like it carries a one-time code: a long random segment, a JWT, a reset, magic, token, one-time, confirm, unsubscribe, activate, invite or approve word, an OAuth callback with an id; no redirect followed, only its target's host noted): one GET, from Google Cloud, no cookies, no Referer, a fixed User-Agent naming no one, at most 5 seconds and 512 KB of a web page's text, read in memory and never run; no form is sent and nothing else on the page (pictures, scripts, frames, links) is requested; a host that resolves to a private address is refused; at most 3 pages an email, 600 an hour, 60 to one site, each answer kept a day. Kept: the host, the HTTP status, yes/no answers and the brand the page names, never its text. (0.6.227) And a Google Form a link leads to (0.6.229: any link or written web address in the email, not only a QR code's): its address only (docs.google.com/forms/…/viewform with no query, so no prefilled answer is sent; a forms.gle link's one redirect followed only to such a form), from Google Cloud, at most 2 an email; kept a day by a one-way hash of its address: only what it asks for (a password, a sign-in code, a user name and sign-in, a Social Security, bank, card, license or passport number), never its words. Nothing is ever typed into it or sent. **Risk:** the page's site learns the link was opened from Google Cloud (a sender may learn the email arrived), and a site can show the service something other than what a reader sees | each site's own logs | Settings → Policy → Landing page (`LANDING_PAGE`) |
| **Phishing lists** (OpenPhish, HaGeZi, TweetFeed and Sefinek on GitHub, Phishing Army) | nothing about email: the lists are downloaded once a day and matched in the service | downloads only | `PHISHING_LISTS` |
| **Cloudflare's public resolver** (`cloudflare-dns.com`), for the look-alike watch (0.5.36) | look-alike names of your own domains, made by the service (about 80 an hour, a pass a day): nothing from any email | Cloudflare's resolver privacy commitments | `LOOKALIKE_WATCH` |
| **Cloudflare's public resolver** (`cloudflare-dns.com`), for the sender's mail records (0.6.162) | for an email from outside (never Trusted senders or mail from inside): the sender's domain and up to 2 other Reply-To domains (their MX, A and AAAA records), and, when Gmail confirmed the sender, `default._bimi.<its domain>` and `_dmarc.<its domain>` (and its organizational domain's): domain names only, each at most once a day (a campaign's copies share it). Never an address, a name or anything of the email's content. The BIMI logo and certificate are never downloaded | Cloudflare's resolver privacy commitments | always, for outside mail (as the ownership check's lookups) |
| **crt.sh** (a public search of the Certificate Transparency logs, run by Sectigo), for Settings → Policy → Certificate logs (0.6.162). **Off by default:** nothing is asked until an admin turns it on (and the look-alike watch is on) | your domain's name before its ending (`maple-schools` for `maple-schools.example`; also without its hyphens), with `%` around it, one query an hour at most and each name once a day, a fixed User-Agent naming no one: nothing about any email or person. Your domain is public in DNS anyway | crt.sh's own logs | Settings → Policy → Certificate logs (`CERT_WATCH`) |
| **Cloudflare's public resolver** (`cloudflare-dns.com`), for Health → DMARC & reputation (0.6.1) | your own domains' names (`ORG_DOMAINS`, their `_dmarc.` names and, for a subdomain without a record, its parents'), when an admin opens the page (kept 10 minutes) | Cloudflare's resolver privacy commitments | always (only when the page is opened) |
| **Cloudflare Security DNS, Google Safe Browsing, Spamhaus**, for Health → DMARC & reputation (0.6.1) | your own domains' names (Safe Browsing: their home page, `https://<domain>/`), when an admin opens the page (kept 10 minutes); Safe Browsing and Spamhaus only when they are on | each service's terms, as for the email checks | `CLOUDFLARE_THREATS`, Settings → Google Safe Browsing, Settings → Threat feeds → Spamhaus |
| **Domain registries** (RDAP, found through IANA's list) | domain names: up to 6 unfamiliar link domains per email (3 before 0.6.175) and the sender's domain, each at most once a month for the whole district | public registration records | `SITE_AGE` |
| **Brand ownership** (0.5.64: Cloudflare's public resolver and the domain's registry and registrar, RDAP; 0.6.47: WHOIS on port 43, IANA's and the domain's registry's and registrar's servers, only when RDAP leaves the registrant blank) | only when a sender's name claims a brand (PayPal, Microsoft…) other than by its main domain, (0.6.17) a link goes to the sender's own company-named domain behind another site's text, or (0.6.46) a link's text and destination are a brand's main domain and another (0.6.48: or two others, in mail from that brand), (0.6.56) a link's text and destination are two domains, one of them the verified sender's, or a verified sender's Reply-To is on another domain: the domain names only (their DMARC records and name servers, the domain's registration record), each pair at most once every 60 days for the whole district (no proof: once a week; a lookup that failed: every 6 hours) | public DNS and registration records | always on |

**Not sent:**
- links to the organization's own domains;
- anything for allowlisted senders.

**Short links are not looked up** with any outside service.

**List licenses:**
- OpenPhish community feed: its terms of use.
- Phishing Army: CC BY-NC 4.0 (non-commercial, as a district's own protection is).
- HaGeZi Threat Intelligence Feeds: GPL-3.0 (the list is used by the service, not redistributed).
- TweetFeed: CC0 1.0.
- Sefinek: MIT.
- The SSL Blacklist (abuse.ch, 0.6.224, on with the phishing lists): CC0 for any use (abuse.ch terms of use, 3.4), no key;
  one file downloaded once a day (sslblacklist.csv; 0.6.231: sslipblacklist.csv, the servers' addresses, no longer, as
  abuse.ch retired it on 2025-01-03), nothing about any email sent. It is matched against the certificate a link's server shows when
  Follow links connects to it (its SHA-1 fingerprint, not kept beyond the link's Follow links answer). Like all abuse.ch
  data, not used for retraining.
- The YARA scan of attachments (0.6.225, off by default): YARAify's rules (abuse.ch, CC0) are one file downloaded once a
  day; the attached files are scanned inside the service by YARA-X (an open-source library: no network of its own) and
  **never sent anywhere**, never uploaded to YARAify or VirusTotal. With the abuse.ch Auth-Key, the SHA-256 fingerprint of
  a program, script, archive, Office file or PDF (nothing else about the file or the email) is looked up in YARAify. Each
  file's answer (the rules matched, by name) is kept by its fingerprint for a day; the file's bytes are dropped as soon as
  the email is checked. Like all abuse.ch data, not used for retraining.
- URLhaus, ThreatFox and MalwareBazaar's recent files (abuse.ch, 0.5.37 and 0.6.217, off by default): abuse.ch's
  terms of use, for not-for-profit use with a free Auth-Key; their data may not be used to train or improve an AI
  model, so the retraining export leaves out what they found (Spamhaus's data likewise).
- MalwareBazaar and AlienVault OTX (0.6.210; since 0.6.244 for every email's attached files too, with their keys saved):
  their terms of use; the district confirmed commercial use is allowed. Only fingerprints are sent. A file they know is a
  sign in the email's verdict, kept with its record as any sign is.
- Lumu (0.6.132, off by default): the district's own Lumu Defender data, under its Lumu subscription; never used to
  train the AI model (the retraining export leaves out what it found).

**Settings → Update** reads the approved versions from your release repository (`RELEASES_REPO`, 0.6.9: GitHub's
`api.github.com` and `raw.githubusercontent.com`, or GitLab's API and raw files): the newest commit on main, and
that commit's `package.json`, `CHANGELOG.md` and `VENDOR.json`. The dashboard does, when the page is
opened (kept 10 minutes), and from 0.5.24 the worker once an hour (its hourly job), to alert the admins when an
approved version needs a manual install. It is read anonymously: no token, a plain User-Agent
(`spruce-mail-protection`), nothing about your installation, users or mail. An update's build downloads
the same repository from Cloud Build. (0.6.247) For a private GitHub release repository an admin may save a read-only
token (Settings → Update → Release repository token): then these reads go to `api.github.com` with it (the files
through its contents API), and the update's download to `github.com`. It is kept in Secret Manager only and sent to
GitHub only; never shown again, logged, kept in Firestore or put in a settings backup. Firestore keeps that one is
saved, who saved it and when, its kind and when GitHub says it expires.

**The AI model** is downloaded when the image is built (install, `deploy/update.sh`, `deploy/upgrade.sh`,
Settings → Update; not while the service runs): its files come from `raw.githubusercontent.com`, the
public TinyPhishLLM repository, at the commit the version pins (`vendor/spruce/VENDOR.json`), and are
used only if each file's SHA-256 matches the pinned one (`tools/fetch-model.js`). The same anonymous
request: no token, nothing about your installation. TinyPhishLLM holds only the model and made-up
references; the training and its examples are in a private repository, and examples from your mail are
never committed anywhere.

The service's other network calls are to Google's own APIs (Gmail, Admin SDK, Firestore, Pub/Sub, IAM,
Cloud Scheduler, Cloud Build; with Settings → Staff reports & clicks → Link clicks on, the Admin SDK's Reports API for Gmail's logs).

## What users notice

- A moved email lands in Spam; one an admin moves back returns to the Inbox. The Gmail labels that say so (`SPRUCE/Moved`,
  `SPRUCE/Moved back`, and one for what an email is, such as `SPRUCE/Phishing`) are added only while an admin has turned them
  on (0.6.266; all off by default); turning one off deletes it from every watched mailbox (`gmail.modify` allows it).
  Nothing is withheld: every email reaches the mailbox, in the Inbox, in Spam, or (0.6.264) in the Trash.
- **Send to Trash** (0.6.264, Settings → Policy, every part off by default): moved mail of the kinds an admin chose goes to
  its reader's Trash instead of Spam, and **Gmail deletes the Trash after 30 days**, so such an email is gone for good unless
  someone takes it out before then (Release on its page, or the reader). Admins can also **Move to Trash** by hand, in
  monitor mode too; moderators can't. Mail from inside always goes to Spam, never the Trash. The record keeps who trashed it
  and when (`trashed`, `trashedBy`, `trashedAt`, `trashWhy`), as for any move.
- A user can always move a moved email back ("Not spam"). The service sees the Inbox label come back,
  never moves that email again, and shows admins that the user took it back.
- Monitor mode moves nothing. What it can still change in mailboxes: a Gmail label an admin turned on (Settings → Policy →
  Gmail labels, 0.6.266: an email that would be moved gets its kind label, promotional mail its label), `MONITOR_LABEL` if
  set, and an admin's own actions on the dashboard (Move to Trash, and in enforce mode only, Move to Spam).
- Consider telling staff before the pilot that suspicious mail may be moved to Spam, and who to ask.

## The credential

Domain-wide delegation with `gmail.modify` can read and change every mailbox in the domain. The
deployment keeps it as narrow as Google allows:
- no key file exists (IAM signs for the service account, and only the Cloud Run identity may ask);
- two scopes are required (`gmail.modify` and `admin.directory.group.member.readonly`); each optional feature
  adds one read-only scope: `admin.directory.user.readonly` for the colleague-name check and the whole domain,
  `admin.reports.audit.readonly` for Link clicks and `apps.alerts` for User reports (docs/INSTALL.md);
- only the pilot group's (or unit's) mailboxes are watched, or, when an admin switches Settings → Mailboxes to
  the whole domain (0.5.53), every active mailbox of `ORG_DOMAINS`.

Gmail API use by the service shows in the Workspace audit logs. Removing the delegation entry in the
Admin console switches all access off at once.
