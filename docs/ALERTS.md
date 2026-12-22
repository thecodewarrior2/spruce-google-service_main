# Alerts: what each one means and what to do

An **alert** is a problem the admins are emailed about. Cloud Monitoring sends it to `ALERT_EMAIL` (the admin
group by default) with the subject **"SPRUCE Mail Protection Service: an alert from the service"**. The
email shows which alert it is (`alert`) and its message (`message`), which says what happened, what it
means for mail, and what to do. Each alert is also listed in the dashboard, **Health → Activity → Alerts**,
marked "alert, emailed to the admins".

- A problem that lasts is emailed **at most once a day**, not every time it happens. Activity lists every
  occurrence.
- An admin's own action (a policy change, an update started, a Safe Browsing key saved) is **not** an alert.
  It is noted in Activity → What admins did, and not emailed.
- `ALERT_EMAIL=off` emails nothing; the alerts still show in Activity. Google charges about $0.70 a month
  for the two alert policies that send the emails (docs/INSTALL.md, Costs).

The alerts are grouped below by what they are about. The name in brackets is the `alert` value in the email.

## Mail protection stopped or fell behind

These matter most: while one lasts, some mail isn't checked.

### Gmail refused the service (`gmail-access`)
- **When:** Gmail refuses the service's access to a mailbox (an error 401 or 403, a token refused).
- **What it means for mail:** new mail in the mailboxes affected isn't checked, often in **every** mailbox
  at once. Gmail's notifications keep coming, so the "No notification from Gmail" alert doesn't fire.
- **Usually:** the domain-wide delegation was removed, or its scopes changed, in the Admin console.
- **What to do:**
  1. Admin console → Security → Access and data control → API controls → Manage Domain Wide Delegation: is
     the service's client ID there, with every scope from docs/INSTALL.md, step 3?
  2. In Cloud Shell: `bash deploy/doctor.sh`.
  3. Once fixed, checking resumes by itself. Mail that arrived meanwhile is caught up the same way as after
     "The service fell behind".

### No notification from Gmail (`quiet`)
- **When:** no notification from Gmail for any watched mailbox for `QUIET_HOURS` (12 by default).
- **What it means for mail:** probably none is being checked. Gmail's notifications may be refused before
  they reach the service.
- **What to do:** docs/INSTALL.md, Troubleshooting, "The jobs and notifications are refused", or
  `bash deploy/doctor.sh`. Over a weekend or holiday with little mail, it can be a false alarm: send a test
  email to a watched mailbox.

### Watches ending (`watch-expiring`)
- **When:** some mailboxes' watches end within a day and weren't renewed.
- **What it means for mail:** once a watch ends, Gmail stops notifying the service about that mailbox, and
  its new mail isn't checked.
- **What to do:** Settings → Mailboxes → **Read the directory again now**. If it keeps happening, the daily
  renewal job (`spruce-renew-watches`) is failing: Health → Service status, or `bash deploy/doctor.sh`.

### The service fell behind (`gaps`)
- **When:** the service fell behind on 10 or more mailboxes within 24 hours (`GAPS_ALERT_DAY`).
- **What happened:** Gmail keeps a list of what changed in each mailbox for about a week. When the service
  reads a mailbox after that list has run out, it can't see which emails arrived in between. It then starts
  again from that moment, and checks the mail still in the Inbox from the time it last looked, a batch at a
  time ("Caught up on …" in Activity when done).
- **What it means for mail:** new mail reached those Inboxes **before** it was checked. Mail still in the
  Inbox is checked now, and moved if it is phishing (in enforce mode; recorded in monitor mode). Mail the user already deleted or moved out of the Inbox
  meanwhile isn't checked.
- **Why:** once in a while is normal, after an outage. (Before 0.6.281 a mailbox whose Inbox didn't change for a week,
  over a holiday or a leave, fell behind on its next email; since then the hourly job reads a mailbox's position forward
  after 3 days without a notification, so a quiet mailbox no longer does.) Ten in a day usually means Gmail's notifications
  weren't being processed for days (the worker stopped or kept failing, Pub/Sub backed up), or a bug.
- **What to do:**
  1. Health → Service status: are the worker, the jobs and the notifications all right now?
  2. Health → Activity → Errors and gaps: since when?
  3. In Cloud Shell: `bash deploy/doctor.sh`.
  4. If you know why (an outage, a long upgrade), nothing more is needed: the service catches up by itself.

### The service fell behind on one mailbox (`gaps-mailbox`)
- **When:** the service fell behind on the same mailbox 3 or more times within 7 days
  (`GAPS_ALERT_MAILBOX`). The alert names the mailbox; each mailbox has its own.
- **What it means for mail:** as above, for that mailbox only. Other mailboxes aren't affected unless they
  have their own alert.
- **Why:** this often for one mailbox usually means Gmail stops notifying the service about it, a problem
  with that account, or a bug.
- **What to do:**
  1. Settings → Mailboxes: when did Gmail last notify the service about it?
  2. Settings → Mailboxes → **Read the directory again now** (it renews every watch).
  3. Admin console → Users: is the account active and licensed, with Gmail on?
  4. If it goes on, it may be a bug: note the mailbox and the times (Health → Activity, search for the
     mailbox) and report it.

### An email left unchecked (`unchecked-mail`)
- **When:** an email couldn't be checked after 3 tries, and was left in the mailbox unchecked.
- **What it means for mail:** that email (and any others listed under Activity → Errors and gaps that day)
  wasn't checked or moved.
- **What to do:** the message says why. A Gmail error points to "Gmail refused the service"; a one-off
  usually needs nothing. If it comes back every day, look at Activity → Errors and gaps for a pattern.

### Many errors (`errors`)
- **When:** 25 or more errors within an hour.
- **What it means for mail:** something stopped working (Gmail, Firestore, the model…). Some mail may be
  waiting to be checked; it is retried.
- **What to do:** Health → Activity → Errors and gaps says what failed; Health → Service status and
  `bash deploy/doctor.sh` check the rest.

### The AI model doesn't work (`ai-model`)
- **When:** the worker couldn't load the AI model, or the model's self-check failed, when an instance
  started.
- **What it means for mail:** emails are judged by the rule checks alone meanwhile (they still move clear
  phishing; the AI's score is missing).
- **What to do:** install the version again (`bash deploy/update.sh`, or `upgrade.sh` from the folder).
  Health → Service status shows the model's state.

### Who is in the pilot couldn't be read (`error`)
- **When:** the daily re-read of the pilot group or organizational unit failed.
- **What it means for mail:** the mailboxes already watched still are; people added or removed since aren't
  picked up.
- **What to do:** check `DIRECTORY_ADMIN`'s admin role and the domain-wide delegation scopes (docs/INSTALL.md,
  step 3).

### Gmail's notifications are waiting (optional, `PUBSUB_BACKLOG_ALERT=on`)
- **When:** Gmail's notifications have waited in Pub/Sub over 30 minutes (off by default; Google charges
  about $0.40 a month for it). Its email has its own subject: "SPRUCE Mail Protection Service: Gmail's
  notifications are waiting".
- **What it means for mail:** the worker isn't taking the notifications, so new mail isn't checked.
- **What to do:** Health → Service status and Activity → Errors; `bash deploy/doctor.sh`.

### A scheduled job failed (Cloud Monitoring)
- **When:** one of the service's scheduled jobs (`spruce-renew-watches`, `spruce-sync-feeds`,
  `spruce-update`) couldn't reach the worker. Its own subject: "SPRUCE Mail Protection Service: a scheduled
  job failed".
- **What to do:** if it says 401 or 403, docs/INSTALL.md, Troubleshooting, "The jobs and notifications are
  refused".

## Checks weaker for a while

Mail is still checked; one source of evidence is missing until it comes back.

### A phishing list missed its download (`list-download`)
- **When:** a phishing list couldn't be downloaded. Emailed when it first fails, then once a day while it
  keeps failing.
- **What it means for mail:** the checks use that list's previous copy. A banner on Today says so.
- **What to do:** Settings → About shows what went wrong, and has **Re-check the lists now**. It is tried
  again every 3 hours. A day's outage at the list's host is common; days of it usually mean the list moved.
  (0.6.231) **URLhaus** is the exception: its export (about 31 MB, sent slowly by abuse.ch) is downloaded in parts, one an
  hour, shown as "Not complete yet" (not a missed download) until it is whole; then its API is asked every hour (0.6.240;
  every 4 hours before). A part that fails is tried the next hour; 12 in a row count as a missed download. (0.6.240) A gap
  (more new addresses than the API's 1,000 newest) no longer stops the list: the API's are added at once and the export
  fills the gap in the background, a part an hour, continuing when abuse.ch publishes a newer version of the file instead
  of starting again (before, it started again each time, so it could never finish and URLhaus stopped being updated). When it rate-limits the service (it then holds
  a client for 72 hours), it isn't asked again for 73 hours; Settings → About says until when.

### A lookup service is down (`cloudflare-down`, `safeBrowsing-down`)
- **When:** every Cloudflare Security (or Google Safe Browsing) lookup has failed for 30 minutes.
- **What it means for mail:** links are "not checked" with that service (never "safe"); the other checks
  still run.
- **What to do:** usually nothing: it comes back by itself. Health → Service status shows how it is going.

### Google refuses the Safe Browsing key (`safe-browsing-key`)
- **When:** Google refuses the saved API key (revoked, restricted), or (0.6.139: said as such) its lookup quota is used up.
- **What it means for mail:** links aren't looked up with Google until it works again ("not checked", never "safe";
  the other checks still run). For the quota, nothing is asked of Google until it resets (midnight Pacific time for
  the daily quota), and lookups start again by themselves.
- **What to do:** a refused key: Settings → Google Safe Browsing shows what Google said, and lets you save a new key. The
  quota: nothing; to raise it, the Google Cloud console, APIs & Services → Safe Browsing API → Quotas.

### Gmail's logs couldn't be read (`click-logs`)
- **When:** Settings → Staff reports & clicks → Link clicks is on (off by default), and Google refused the service's request for
  Gmail's logs about re-checked mail, or (0.6.286) about the emails waiting in Review.
- **What it means for mail:** nothing for the checks. Mail → Found later can't say who clicked a link in
  mail found to be phishing after delivery; it still says who got it and whether it was opened.
- **Usually:** the directory admin (`DIRECTORY_ADMIN`, which Link clicks reads the logs as) doesn't have the Reports
  privilege (Google: "not authorized to read activity records"; tick Reports on its SPRUCE group reader role), the scope `https://www.googleapis.com/auth/admin.reports.audit.readonly` isn't on the service's
  domain-wide delegation entry, or the Workspace edition has no Gmail logs in the Reports API. The alert says
  which, and what to do.
- **What to do:** Settings → Staff reports & clicks → Link clicks → Test says what Google answered. docs/INSTALL.md, "Link clicks".
  Emailed at most once a day.

### User reports couldn't be read (`user-reports`)
- **When:** Settings → Staff reports & clicks → User reports is on (off by default; 0.6.60), and Google refused the service's request for the
  Alert Center's "User reported phishing" alerts.
- **What it means for mail:** nothing for the checks. Emails people report with Gmail's own "Report phishing" still go
  to their Spam folder and to Google, as always; they just don't reach Review → Reported until it works again (the
  reports wait in the Alert Center, and the next good run reads the last 30 days of them it missed).
- **Usually:** the scope `https://www.googleapis.com/auth/apps.alerts` isn't on the service's domain-wide delegation
  entry, the Alert Center API isn't turned on in the project (install.sh 0.6.60 or later turns it on), or the directory
  admin (`DIRECTORY_ADMIN`) has no Alert Center privilege (tick Security → Alert Center → View access on its SPRUCE group
  reader role). The alert says which, and what to do.
- **What to do:** Settings → Staff reports & clicks → User reports → Test says what Google answered. docs/INSTALL.md, "User reports".
  Emailed at most once a day.

### Spamhaus refused the key or the lookups (`spamhaus-key`)
- **When:** Settings → Threat feeds → Spamhaus is on (off by default) and Spamhaus answers the service's lookups with an
  error: its servers refusing the key (REFUSED: not active yet, disabled, replaced or mistyped), the key
  disabled, the key used in a way its terms don't allow, or a mistyped zone. Emailed at most once a day.
- **What it means for mail:** domains aren't looked up with Spamhaus meanwhile (they are "not checked",
  never "clean"); every other check still runs.
- **What to do:** Settings → Threat feeds → Spamhaus shows Spamhaus's answer. Check the key in Spamhaus's portal (a free
  account must stay within its fair use: non-commercial, under 100,000 lookups a day), or save a new one.
  abuse.ch refusing its key shows as a list that missed its download (`list-download`, above): URLhaus or
  ThreatFox, with "the key was refused"; Settings → Threat feeds → abuse.ch. Lumu likewise (0.6.132): "Lumu incidents" with HTTP 401
  (the key was refused) or 403 (the Lumu plan doesn't include the Defender API); Settings → Threat feeds → Lumu.

## Phishing that needs a decision

### Moving is paused: the brake (`brake`)
- **When:** far more emails were moved within an hour than the limit (`BRAKE_PER_HOUR`, or automatic).
- **What it means for mail:** nothing is moved in any mailbox until an admin resumes; emails that would be
  moved stay in the Inbox.
- **What to do:** look at Mail → Emails, then on Today **Resume**, moving the held emails to Spam or
  leaving them (docs/INSTALL.md, "In enforce mode, the brakes").

### The brake was turned off (`brake-off`)
- **When:** (0.6.222) an admin chose Off for the brake (Settings → Policy → Safety brake). The alert says who, and whether
  it was before the recommended 60 days in enforce mode.
- **What it means for mail:** moving never stops on its own; an alert (below) says when moves pile up.
- **What to do:** if nobody in your team did this, turn it back on and check who has access to the dashboard.

### Many moves while the brake is off (`brake-off-limit`)
- **When:** (0.6.222) the brake is off and more emails were moved within an hour than the automatic limit. Once an hour.
- **What it means for mail:** they were all moved; nothing stopped.
- **What to do:** look at Mail → Moved. If the moves look wrong, turn the brake back on or switch to monitor mode.

### Moving spam is paused: spam's own brake (`spam-brake`)
- **When:** (0.6.63) more emails were moved as spam within an hour than spam's own limit (`SPAM_BRAKE_PER_HOUR`, or the
  same number as the brake's). Spam is padded list mail, the AI's spam answer, Spam senders and Spam learning.
- **What it means for mail:** only spam stops: it stays in the Inbox until an admin resumes. Phishing is still moved as
  usual (spam isn't counted toward the domain-wide brake).
- **What to do:** if a sender on Spam senders or Spam learning sent that much, it may be expected; if the AI's spam
  answer did, look at what it moved first (Mail → Emails). Then on Today **Resume** spam, moving the held spam to Spam
  or leaving it.

### Moving a campaign is paused (`campaign-held`)
- **When:** many copies of one campaign were moved on evidence nothing outside the email confirms.
- **What to do:** Mail → Campaigns → open it → **Confirm phishing** (every copy to Spam) or **False alarm**
  (the moved ones back to the Inbox).

### A large campaign (`campaign`)
- **When:** many copies of one campaign were moved to Spam.
- **What to do:** nothing needed. Mail → Campaigns lists who received it, if you want to warn them.

### One outside account shared with many of your people (`mass-share`)
- **When:** the same outside account sent a document share or signature request to 10 or more of your
  people within an hour (the usual sign of an account taken over elsewhere).
- **What to do:** if it's phishing, Mail → Campaigns → open it → **Confirm phishing** moves every copy.

### Mail found later to be phishing (`recheck`)
- **When:** an email already delivered to an Inbox is found to be phishing on a re-check: a phishing list
  added one of its link sites or its sender after it arrived, a second look an hour or a day after it
  arrived found more (a site Safe Browsing or a list has by then), or (0.5.51) the look-alike watch found a
  domain imitating yours that it came from, replies to or links to (or an admin marked one a threat), or an
  update changed how email is checked (the mail of the last 24 hours still in the Inbox is checked again).
  One alert per hourly run, for every email found in it; it says which of these it was.
- **What it means for mail:** people had the email in their Inbox for a while. The re-check did what a
  check on arrival would have: moved each copy still in an Inbox to Spam (enforce mode, through the
  brakes), or recorded it as "would move" (monitor mode). A copy its reader had already archived or
  deleted is left where it is.
- **What to do:** dashboard, **Mail → Found later**: every copy, who got it, when it was delivered,
  whether it had been opened, and (Settings → Staff reports & clicks → Link clicks on) whether a link in it was clicked. Warn the
  people who opened it; for anyone who may have typed a password, see "A link was clicked" below. "Mark as
  seen" on a card, or "Mark all as seen", takes it off that page and the banner on Today and Messages (0.6.17).

### A link was clicked (`recheck-click`)
- **When:** Settings → Staff reports & clicks → Link clicks is on, and Gmail's logs show that someone clicked a link (in the email,
  or in its attachment's preview) in an email found to be phishing after it was delivered.
- **What it means:** that person may have given their password, or downloaded something, on the
  phishing site.
- **What to do:** in the Admin console, for that user: reset the password, sign them out of every session
  (Users → the user → Security), check their recent sign-ins and any mail-forwarding rule or app access
  added since (Security → Investigation tool, or Reporting → Audit and investigation). Talk to them: what
  did they type in? Mail → Found later shows when they clicked.

### A look-alike of your domain (`lookalike`)
- **When:** the look-alike watch (0.5.36) finds a newly registered domain that imitates yours: a letter left
  out, doubled, swapped or replaced (`maple-schoo1s.org`), another ending, or a district's usual forms
  (`maple-k12.org`, `mapleschools.com` for a district at `maple.k12.fl.us`, made up). One alert per hourly run, for every one found in it. Not for those
  that existed before the watch's first pass (listed, no alert), unless registered in the last 30 days. (0.6.162) With
  Settings → Policy → Certificate logs on, also a domain whose own name contains yours (or is one change from it) that got a
  web certificate in the last 30 days, found in the public certificate logs (crt.sh): the alert says "found in certificate
  logs" and names the certificate; one with an older certificate is listed without an alert.
- **What it means:** someone may be preparing payroll, vendor or "the superintendent asks" fraud. From now
  on, mail from it, replies sent to it and links to it are strong signs of phishing (they move mail with the
  rules).
- **What to do:** dashboard, **Settings → Look-alikes**: whether it has mail servers or a website, and when it
  was registered. If your district registered it (a defensive registration), mark it **It's ours**. Otherwise
  warn the business office and payroll; consider reporting it to the registrar, and blocking it in Gmail
  (Admin console → Apps → Gmail → Spam, phishing and malware → Blocked senders).

### A user moved a flagged email to the Inbox (`user-inbox`, `user-release`)
- **When:** a user took an email the checks flag into their Inbox, or back out of Spam; (0.6.222) also one the AI alone
  moved as phishing.
- **What to do:** make sure it's safe, or confirm it as phishing and warn them. (0.6.268) **Mail → Moved back** lists every
  email readers took back (alerted or not), the risky ones first; answering Phishing or Spam there moves it back to the
  Spam folder (enforce mode).

### A staff account may be taken over (`account-takeover`)
- **When:** (0.6.235) an email from one of your own accounts carries a lure a taken-over account sends colleagues: it tells
  them to paste a command into the Run box or a command line (the "paste this command" lure), sends them to a device
  sign-in page with a code to enter, or links to a page approving an app's access to their mail or files; or it asks for a
  password, a code or bank details with a link to an unknown outside site and has reached 3 or more of your mailboxes that
  day. Once a day per sender.
- **What it means for mail:** nothing is moved. Mail from inside is never moved for these signs (an IT colleague's
  instructions can read alike), so the alert is how you hear of it.
- **What to do:** ask the person by phone or in person, not by email. If it wasn't them: in Google Admin reset the
  password, sign the account out of all sessions, remove app access they didn't grant (Security → API controls → App
  access, or the user's Security page), check its mail forwarding and filters, and delete the email from the mailboxes that
  got it (Google Admin's investigation tool, or Mail → Emails to find them). If it was them, nothing to do.

### A domain on your Sender lists needs review (`allowlist-review`)
- **When:** (0.6.30) every domain on your Sender lists (the allowlist, allowed link domains and the other lists that let
  mail or links through) is checked every 30 days. When its registration or reputation changed (it may have expired and
  been registered by someone else, or been sold), it is flagged; the bigger changes also **suspend** it. Besides the alert,
  every admin gets an email.
- **What it means for mail:** while a domain is suspended (registered again, expired, gone, or now blocked or listed), its
  list doesn't count for it: its mail is judged like any other sender's, and the emails it got while waiting are tagged so
  you can find and release them. A domain only flagged keeps counting.
- **What to do:** Settings → Sender lists: check the domain (who owns it now, its site), then **Keep it on the list** or
  remove it.

## The service and its updates

### An update failed, or never finished (`update-failed`)
- **When:** an update started from Settings → Update failed, or didn't finish within 45 minutes.
- **What it means for mail:** nothing changed, unless the deploy stopped half-way; mail is checked by the
  version that was running.
- **What to do:** Cloud Build's history (tag `spruce-update`) has the log. If a deploy stopped half-way,
  `bash deploy/rollback.sh` goes back.

### An approved version needs a manual install (`update-manual`)
- **When:** the newest approved version changes the installation itself.
- **What to do:** in Cloud Shell, from the folder you installed or last upgraded from, `bash deploy/update.sh`.
  Until then, Settings → Update installs nothing.

### The release repository token (`release-token`)

- **When:** (0.6.247) an admin replaced or removed the read-only GitHub token for a private release repository
  (Settings → Update → Release repository token); the token expires in 14 days, in 3 days, or has expired; or GitHub
  refused it or it doesn't cover the release repository. Each warning once per token.
- **What it means:** without a working token, Settings → Update can't read the versions of a private release
  repository, and updates can't download them. A replacement nobody in your team made is a warning: the token decides
  nothing about what is installed (the release repository does), but check who has access to the dashboard.
- **What to do:** make a new fine-grained token on GitHub (the release repository alone, Contents: Read-only, an expiry
  date) and save it on Settings → Update → Release repository token, or with `bash deploy/set-releases-token.sh` in
  Cloud Shell.

### Where updates come from was changed (`repos`)

- **When:** an admin changed the release repository (where Settings → Update and the update job get new versions) or
  the model repository (where the AI model is downloaded from) on the dashboard (Settings → Update → Repositories,
  0.6.9). Each change needs the project ID, a ticked box and the admin's own address, and is noted in Activity.
- **What it means:** whoever controls the release repository decides what code an update installs in your project,
  and that code reads and moves mail. Expected when your team moved its repositories; anything else is a warning.
- **What to do:** if nobody in your team did it, set it back (Settings → Update → Repositories), check who is in
  `ADMIN_GROUP` / `ADMIN_EMAILS`, and don't press Update until you know what the new repository holds.

### The settings were exported with the API keys (`settings-export`)

- **When:** an admin exported the settings (Settings → Backup, 0.6.72) and ticked "Include the API keys". The keys
  (Safe Browsing, Spamhaus, abuse.ch, Lumu) are in the file encrypted with a passphrase the admin typed, which isn't kept;
  the project ID was typed too. An export without the keys is only noted in Activity.
- **What it means:** a copy of the keys now exists outside Secret Manager, readable by whoever has both the file and
  the passphrase.
- **What to do:** expected when someone in your team is backing up or moving the service. If nobody did it, replace
  the keys (Settings → Google Safe Browsing, Spamhaus, abuse.ch, Lumu: save a new key, and delete the old one where it was made)
  and check who is in `ADMIN_GROUP` / `ADMIN_EMAILS`.

### Settings were imported (`settings-import`)

- **When:** an admin imported a settings file (Settings → Backup, 0.6.72), with the project ID typed. The alert names
  the file's date and who made it, and the sections imported; each ticked section became what the file holds.
  (0.6.173) For each list, the entries it gained (the first 10 by name) and how many the lists' checks left out: an entry a
  list's own page would refuse (a DMARC exception for one of your own addresses, your own or a personal mail provider's
  domain as a company's or a trusted sender) is never imported.
- **What it means:** the Sender lists, the remembered answers, the policy and the other sections imported decide what
  is moved and what is trusted. An import never switches to enforce mode, lets the AI alone move staff email, turns on
  Skip review, changes who is checked or where updates come from: those are made on their own pages.
- **What to do:** expected after a restore or a move. If nobody did it, look at Settings → Sender lists and Policy, and
  import your own last export to put them back.

### An admin's account was locked (`lockout`)
- **When:** an account typed a wrong project ID or email address 5 times within 10 minutes.
- **What to do:** ask the admin. If it wasn't them, someone may be using their signed-in session: sign them
  out of Google (Admin console → Users → Sign out). Activity → What admins did lists each try.
