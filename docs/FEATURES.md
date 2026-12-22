# Features

Every feature of S.P.R.U.C.E Mail Protection Service, in one list, grouped by what it does. Each line is a summary: the
doc named in brackets has the details, and [SIGNALS.md](SIGNALS.md) lists every sign the checks use. Features
marked **(off by default)** do nothing until an admin turns them on. To install: [QUICKSTART.md](QUICKSTART.md).

## Where it runs and what it reads

- **Your own Google Cloud project**: Cloud Run (a worker and a dashboard), Pub/Sub, Firestore, Cloud Scheduler. Email is
  read through the Gmail API with domain-wide delegation and is never sent to another service. ([How it works](HOW-IT-WORKS.md))
- **Who is checked**: one security group for a pilot (`PILOT_GROUP`, or an organizational unit), up to the whole domain
  (Settings → Mailboxes). ([The dashboard](DASHBOARD.md), Settings → Mailboxes)
- **What is checked**: every new email that reaches a watched Inbox, as Gmail announces it (push notifications), and
  emails a reader moves into the Inbox themselves. Your own sent mail isn't.
- **What is kept**: a record per email (the sender, the subject, the checks' findings, scores and what was done), never
  the email's body, deleted after 35 days by default (14 to 365). ([PRIVACY.md](PRIVACY.md))

## Detection

- **Rule checks** that add up signs into a score: headers, sender authentication (DMARC, SPF, DKIM, ARC), look-alike and
  brand senders, links, attachments, pictures and QR codes, the email's words, callback ("call this number") scams,
  impersonation of staff and of the school, shopping and delivery scams, adult content and sextortion, spam and
  promotional mail. ([How it works](HOW-IT-WORKS.md), How it decides; [SIGNALS.md](SIGNALS.md))
- **The AI model** (phish-tiny, from the public TinyPhishLLM repository, pinned by commit and SHA-256): a phishing score
  and a spam score for each English email, run in ONNX Runtime. ([How it works](HOW-IT-WORKS.md))
- **Links**: unwrapped offline, followed to where they lead (Settings → Policy → Follow links), checked against Google Safe
  Browsing, Cloudflare Security DNS, downloaded phishing lists, Spamhaus and abuse.ch (optional), site age, and brand
  look-alike domains. ([How it works](HOW-IT-WORKS.md), How it decides)
- **Attachments and pictures**: PDFs, Office files (macros found by content), web pages and SVGs sent as files, programs and
  disk images, password-protected archives, QR codes, the words in pictures, an optional YARA scan, and an optional look for
  explicit pictures. Decoded in separate threads with time and memory limits.
- **Context**: the sender's history with your district (sender standing), the conversation it belongs to, how many of your
  people got the same campaign, the sender's mail records (MX, BIMI).
- **Look-alike watch**: certificate logs and new registrations searched for domains imitating yours; mail from, replying to
  or linking to one is flagged, and delivered mail is checked again when one is found. (Settings → Look-alikes)
- **Staff impersonation**: a colleague's name on an outside or personal account (the colleague-name check, with the
  directory), a staff address failing DMARC, an outside sender whose name shows one of your addresses.
- **Taken-over staff accounts**: lures a compromised account sends colleagues (paste-this-command, device sign-in codes, app
  consent links, credential or payment asks reaching several mailboxes) raise an alert. (ALERTS.md, `account-takeover`)
- **Phone numbers**: reported unwanted callers (FCC, and the FTC with a free key) add a sign; known numbers (yours, built in,
  or learned from a Safe answer or, since 0.6.267, from a company's own clean mail) clear the "call this number" signs.
  (Settings → Sender lists → Known phone numbers)
- **Found later**: mail already delivered is checked again when a phishing list adds one of its sites, when a look-alike is
  found, an hour and a day after suspicious mail arrived, and after an update that changes how mail is judged.
  ([The dashboard](DASHBOARD.md), Mail → Found later)

## What it does with mail

- **Monitor mode (the default)**: nothing is moved; the dashboard shows what would have been.
- **Enforce mode**: phishing and spam go to the reader's Spam folder; mail left for review stays in the Inbox.
- **Send to Trash (off by default)**: moved mail of the kinds chosen goes to the reader's Trash instead of Spam: the AI from
  its own higher line (phishing, spam, adult), a high rules score, threat lists, spam, adult content.
- **Skip review (off by default)**: outside mail with forged or spam headers, a listed sender, a failed or missing sender
  check, or dangerous links goes straight to Spam.
- **Gmail labels (each off by default)**: `SPRUCE/Phishing`, `Spam`, `Adult`, `Sextortion`, `Suspicious`, `Promotional`,
  `Moved`, `Moved back`; turning one off removes it from every mailbox. (Settings → Policy → Gmail labels)
- **Safety defaults**: the AI alone never moves mail from inside your organization (unless turned on with an agreement);
  allowlisted senders are never moved; both count only when Gmail's DMARC check passes.
- **Brakes**: a campaign moved on weak evidence pauses after 25 copies until an admin decides; a domain-wide brake stops
  moving if far more mail than usual is moved in an hour (spam has its own); clear phishing is never paused. The brake can
  be turned off after a recommended 60 days in enforce mode.
- **Undo everywhere**: every move can be undone from the dashboard; a reader who moves an email back out of Spam keeps it.

## Review and answers

- **Review**: tabs for Moved, Suspicious, Promotional and Reported mail, with the same four answers everywhere
  (**Phishing**, **Spam**, **Safe (false alarm)**, **Not sure**), keyboard shortcuts, filters, Undo, and a campaign's copies
  answered together.
- **A company's usual DMARC failure** (watch-only DMARC, sent through its mail service) is learned from its clean mail and
  counts lightly; it resets when the company fixes, tightens or removes its DMARC. (0.6.289) Mark safe on one of its emails
  teaches it at once.
- **Tricks the other checks let through** (0.6.275): phishing pages on sites anyone can put up, links carrying the reader's
  address, replies sent to a free-mail account, a department's name on a personal account, IT notices and job offers from
  outside, QR codes with sign-in wording, calendar invitations and GIF pictures read like other attachments.
  (0.6.290) More IT-desk wording, also in Spanish, Portuguese, French, German, Russian and Chinese; account and payment
  lures in Spanish, Portuguese, French, German and Italian, which the AI misses; the reader's own address in the subject
  from an unconfirmed sender. (0.6.291) Paid firms' renewal notices for a registration the government keeps for free
  (SAM.gov, Grants.gov, a state's annual report, labor-law posters).
- **Answers teach the service**: a Safe answer remembers identical and near copies, gives the sender standing, and learns a
  company's toll-free number; a Spam answer can add the sender to Spam senders; Phishing moves the email out of the Inbox in
  enforce mode.
- **Promotional mail**: marketing from verified senders is never moved on its own; an admin answers once per company (Keep,
  or send its promotional mail to Spam). (Review → Promotional)
- **User reports (off by default)**: emails your people reported with Gmail's Report phishing. (Review → Reported)
- **Spam learning (off by default, for a set number of days)**: promotional and near-certain spam from verified senders
  goes to Spam and its sender to Spam senders, until a reader takes it back.
- **Spam people took back**: a sender a reader rescued isn't moved as spam for them again (or for anyone, once several did).

## Mail pages

- **Emails**: every recorded email, searchable by sender, recipient, subject or Message-ID, filtered by action, category,
  answer and where it is now; several answered or trashed at once; CSV download.
- **An email's page**: why it was flagged (each sign with its points), the AI's scores, where it is now, its history,
  answers, Release, Move to Spam or Trash, Check again, Inspect the attachments, and Investigate in Google Admin.
- **Check an email**: paste an email's original or drop an `.eml` file to see what the checks say.
- **Campaigns**: the same email to many people as one timeline, with Confirm phishing, False alarm, Find other copies and
  Trash all copies.
- **Found later**: mail found to be phishing after delivery, who got it, whether they opened it or clicked a link.
- **Moved back** (0.6.268): emails readers took back to the Inbox, the risky ones first, to check and answer.
- **People**: everyone who had mail moved or flagged, with their history.
- **Google quarantine**: a link to Google's own quarantine.

## Health

- **Service status**, **Readiness** (is monitor mode ready for enforce), **Activity** (alerts, what admins did, errors; a
  year, CSV), **Resources**, **Performance**, **Cloud billing**.
- **Accuracy**: **Model health** (scores and undone moves), **Statistics** (every number by version), **Answered by day**
  (per admin), **Proposed weights** (what the rules' points would be if learned from your answers), **Combined score** (a
  preview), **Retraining examples**.
- **DMARC & reputation**: each of your domains' DMARC and SPF records, delivery reports from mail providers, blocklists.

## Settings

- **Search** (also in Help): type a few words to find a setting, a Policy group or a Help section, and open it there.
- **Ask the docs** (off by default): a box in the menu where admins and moderators ask about the service; Gemini on
  Vertex AI answers from this version's docs, with its sources, under a monthly cost limit the admins set (Settings →
  Ask the docs). Off, the box isn't shown.
- **Policy**: mode, AI move and suspicious lines, the AI on inside mail, the brake, time zone, record retention, picture
  checks, follow links, landing pages, sender standing, re-checking delivered mail, Skip review, Send to Trash, Gmail
  labels, ignore suspicious, worker capacity. Each change needs the project ID and is noted in Activity.
- **Sender lists**: allowlist, allowed link domains, Spam senders, promotional senders, known phone numbers, company
  domains, DMARC exceptions, accounts that send under staff names, remembered answers. The allow lists are checked again
  every 30 days.
- **Organization**: Mailboxes, Weekly summary (off by default), Google Classroom, Human Risk Management (your phishing
  training service's test emails are let through and counted).
- **Integrations, each optional**: Google Safe Browsing, Spamhaus, abuse.ch, Lumu, FTC reported numbers, Link clicks, User
  reports.
- **Backup**: download and import every dashboard setting; **Retraining** export (off by default).
- **Update**: install a newer approved version from the dashboard when it needs no new setup.

## People and access

- **Dashboard** only behind Identity-Aware Proxy, for `ADMIN_GROUP` and `ADMIN_EMAILS`.
- **Moderators** (`MODERATOR_GROUP`): review and answer mail; never Settings or Health, never Trash.
- **Alerts by email** to the admin group, and Cloud Monitoring: each kind explained in [ALERTS.md](ALERTS.md).
- **Weekly summary** email (off by default).

## Operations

- **`deploy/install.sh`** installs or changes settings (run again at any time); **`update.sh`** upgrades to the newest
  approved version; **`upgrade.sh`** installs an unzipped version; **`rollback.sh`** goes back a build; **`stop.sh`** stops
  watching every mailbox; **`doctor.sh`** checks the installation end to end; **`clear-data.sh`** clears the dashboard's
  data. ([How it works](HOW-IT-WORKS.md), Deploying)
- **Two repositories**: development in `spruce-google-service_testing`; installations download only approved versions from
  the release repository (which may be private, with a read-only token).
- **No service-account key files**; Pub/Sub and Scheduler calls only with verified OIDC tokens.
