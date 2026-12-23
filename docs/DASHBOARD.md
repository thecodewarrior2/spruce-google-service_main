# The dashboard

Every page of the dashboard, what it shows and what it lets admins and moderators do. Screenshots of every screen
(demo mode, made-up data): [SCREENSHOTS.md](SCREENSHOTS.md). How each email is judged: [HOW-IT-WORKS.md](HOW-IT-WORKS.md).

## Finding your way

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
Enforce?, Model health, Statistics, Answered by day, DMARC & reputation) and **Advanced tuning** (Proposed weights, Combined score,
Retraining examples). (0.6.232) A page's downloads sit at its top right, beside its title, named by the file's kind:
**Download CSV**, **Download JSON** (Emails, Statistics, Activity, Proposed weights, Resources, Combined score).
**Settings** opens on an **Overview**: each area as a tile with one line saying what it holds (the
mode and the AI's move line on Policy's). Then **Protection** (**Policy**, Sender lists, Look-alikes, **Threat feeds**:
Spamhaus, abuse.ch, Lumu, AlienVault OTX (0.6.210) and Reported numbers (FTC & FCC) on one page, each a row that opens to its own settings and
(0.6.208) starts with its state: On, Not working or Off), (0.6.211) **Google Services** (Google Classroom, **Staff
reports & clicks**: User reports and Link clicks, and Google Safe Browsing), **Organization** (Mailboxes, Weekly summary,
**Human Risk Management**: your phishing-training service's emails; until 0.6.211 Phishing training, joined with
Classroom) and **System** (**Backup & retraining**, Update, About). The old addresses (#/clicks, #/retraining, #/training…) open the page or part they became. (0.6.211) Pages are made the same way: **Policy** is in groups
(Mode, AI, Suspicious mail, Skip review, Links & web pages, Pictures, Senders & look-alikes, Safety brake, Re-checks &
records, How it decides), each a folded row that says its current values and opens to its settings; **Sender lists**,
Staff reports & clicks and Backup & retraining are folded rows too, each with what it is for and how many entries it
holds (Needs review stays open). One status chip everywhere: ✓ On, ! Not working or – Off. The browser tab names the
page. (0.6.212) Each Policy row names its settings with chips (On green, Off grey, part-way amber, a value outlined), the
value that opens each setting's explanation is bold, and the overview's tiles start with their area's chip. On a phone the menu is a drawer, and a tab bar at the
bottom has Today, Review, Mail, Health and More. (Until 0.6.201 a **Threats** section held Campaigns and Found later (then Re-checked),
now in Mail, and Look-alikes, now in Settings → Protection.) **Help** (0.5.46) shows this version's own docs ((0.6.269) a quickstart, how it works, every feature, how it decides, every
signal and rule, the dashboard, alerts, privacy, Google Workspace settings, install and troubleshooting, the settings
reference, costs, the architecture deep dive) and **Credits & license**, with a Donate button (`DONATE_BUTTON=off` hides it).
(0.6.272) Below the menu, **Ask the docs**: with Settings → Ask the docs on, Gemini answers questions from the docs (with
its sources); off (0.6.276), the box isn't shown: Help and Settings have their own search. Help also shows the AI models' own docs (phish-tiny, Adult pictures,
TinyPhishLLM, the model's changelog, Retraining), Scaling and the Changelog, in four groups.
(0.6.271) **Search** in Help and Settings: a box above their menu. Help's finds every section of every Help doc holding
all the words typed (a word in a section's heading ranks it higher), with a line of its text, and opens the doc at that
heading. Settings' finds the Settings pages, each Policy group (by its settings' names too: "follow links" finds Links &
web pages), each threat feed and the folded parts of the joined pages, and this guide's Settings chapter and the
Settings reference, and opens the page with that row unfolded. Results update as you type; Enter opens the first, the
arrow keys move through them, Escape clears the box. The list stays while you open one after another.
The classic tabs (before 0.6.0) are kept in `ui-classic/` and can be put back: `docs/DASHBOARD-ROLLBACK.md`.

## Today

first **Needs you** (0.6.203; was Needs attention), one list of what needs an admin, each a short title, one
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

## Review

, with the number of emails waiting for review beside it: every email nobody has reviewed, in one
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
  - **Who clicked a link** (0.6.286; Settings → Staff reports & clicks → Link clicks on): the hourly job reads Gmail's
    logs for the emails waiting here and (0.6.287) those answered Phishing, first (the last 3 days; each copy up to 4
    times, 3 hours apart, until a click is found). The email's own page and its campaign's show the same box (0.6.287).
    A row where someone clicked a link carries a red **⚠ Clicked** tag. The open email says who clicked and when, how
    many copies were checked and how many opened it; **Check now** (admins) reads every copy's log at once (the
    copies not checked yet first). (0.6.293) It reads every copy, however many, 50 at a time, and the button shows how
    far it is ("Reading Gmail's logs… 100 of 300"); before, it read 25 a press. The hourly job reads the copies of every
    email waiting here, however much mail came after them (before 0.6.293, a big district's older copies could be missed).
    A click on a phishing email: reset that person's password, end their sessions and check their sign-ins.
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

## Mail

### Emails

search and filters (also by Message-ID), opening each email's decision; (0.6.204) 50 to a page, with who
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

### Check an email

paste a reported email's original (Gmail: Show original), or an `.eml` file, to
see what the service would decide and why. Nothing is stored, moved or counted.

### Campaigns

(a timeline since 0.6.0; under Threats until 0.6.201): the newest 15 as bars from their first copy to their last across the
period, colored by whether they were moved (or would be) or only suspicious; pick one to see its people,
moved, would move, moved back, highest AI score, top reason, first and last seen, and **Open every copy**.
Every campaign is in the table below; each opens the list of emails behind it, with **Confirm phishing: move
every copy** (optionally searching every watched mailbox for copies the service didn't record), **Spam
(every copy)**, **Not sure (every copy)**, **Safe (false alarm): move every copy back** (each copy marked safe, not
phishing, as on its own page), and **Find other copies**.

### Found later

(0.5.35; called Re-checked until 0.6.203; under Threats until 0.6.201): emails already delivered and found later to be phishing or suspicious, one
card per email (all its copies): why (which list added which site, or a second look), when it was first
delivered and re-checked, and for each person who got it: when it arrived, whether they had opened it,
whether they clicked a link in it (with **Settings → Staff reports & clicks → Link clicks** on; Gmail's logs), and what was done
(moved to Spam and when; would move; it had already left the Inbox). **Mark as seen** on a card, or **Mark
all as seen**, takes it off the page (a link shows the ones marked) and off the red banner on Today and
Messages, until something new is found in it (0.6.17). Answering any of its emails in any way counts as seen too,
and a seen listing is gone from the page 7 days later (0.6.43).

### Moved back

(0.6.268): the emails readers took back to the Inbox themselves (out of the Spam folder), and flagged
mail they put in the Inbox, so an admin can check them: a reader who rescued real phishing may be about to click it.
Shows the ones not checked yet by default (or all), risky ones first (the AI moved it as phishing, or the rules scored
5 or more), with what it came in as, its scores, whether anyone answered it since, and when it was moved back. Tick
several to answer them at once; **Phishing** or **Spam** moves an email its reader moved back to the Spam folder again
(enforce mode; Undo puts it back), **Safe** confirms the reader was right. An email an admin moved back stays where it is.

### People

(called Users until 0.6.203): everyone who had mail moved, would have had it moved, or got suspicious mail; each opens
the list of their emails.

### Google quarantine

(0.6.109; the menu, under Mail): opens Google's own quarantine (Admin console → Moderation,
`admin.google.com/ac/moderation`) in a new window. Google's Admin console can't be shown inside another page, so it
isn't embedded; your Google admin role decides which quarantines you see there.

## Health

### Resources

(0.6.146): each instance of the worker and the dashboard, its CPU, memory, heap and how late it
answered, measured inside it while it handles requests, with the last hour drawn minute by minute and a warning
when a service is under strain (docs/INSTALL.md, "Resources", says what to do). **Download JSON** (0.6.148; "Export (JSON)" before 0.6.232)
downloads the page's figures and every instance's own minutes, to look into what it shows. (0.6.149) Also how busy
the JavaScript thread was, memory outside the heap, and the slowest requests; CPU against the CPU an instance has now.
(0.6.194) **Firestore reads**: the documents read by each service, request and store method, today and the last 7
days (docs/COSTS.md).

### Cloud billing

(0.6.185): what this Google Cloud project costs, from Google's App Optimize API (Preview; no charge
for it while in Preview), read once a day by the hourly job: the last 7 and 30 days, this month and last, the cost per
day for 89 days, per product and per resource (its last 30 days; 0.6.186: the figures Google accepts), and each Cloud Run service's CPU and memory use over the last week
(average and 95th percentile). **Refresh now** asks again (at most every 10 minutes). Gross cost, before discounts and
credits, about a day behind; Pub/Sub, Cloud Scheduler and a few others are counted in the total as "Other". Needs
`install.sh` from 0.6.185 (the API and the service account's roles: docs/INSTALL.md, "Cloud billing").

### Performance

(0.6.243): what is working and how well, over the last 14 days (0.6.250: or 7 or 35, and Download JSON
of every number on it, with the version, checks level and AI models it was taken with, numbers only), from the day's counters and the
emails' records: how long after Gmail received a new email its verdict came (half and 95 in 100 within, by time band
and per day; 0.6.253: and by hour of the day, with the worker instances that started and the notifications held a
moment or answered "later" that hour); Gmail's slow or busy answers and the checks that failed or were given up on; the copies of district-wide
email whose body was reused against the headers read for nothing; each threat list's matches with how reviewers
answered them (phishing, false alarm, not answered); and each lookup's answers reused from memory or the shared
store against those asked fresh. Counted from 0.6.243 on; numbers only. (0.6.245) And how often the AI was given
the sender's history with your organization, and why not (from inside, sender not confirmed, no sender tracked, the
learning period): each email's history is recorded either way, for training a later model.

### Service status

(a status page since 0.6.0): one line on how it is, then whether the service works end to
end, with what to do for each problem, and beside them the Readiness checks and the AI model in use, its
reviews (since 0.6.282 split into Phishing and Spam answers; before, Spam answers counted as phishing) and false alarms:
- Identity-Aware Proxy off on the worker, and who may call it;
- both services on the same build, and the jobs reaching the worker;
- notifications arriving and watches renewed;
- the AI model in the dashboard and in the worker: its version, the native engine (ONNX Runtime),
  whether it loaded and how fast, and a self-check that scores two made-up emails each time an
  instance starts (the worker notes its own in Firestore, `state/engine-worker`);
- the domains the worker counts as the organization's, compared with the dashboard's (0.6.2);
- the phishing lists (each one that missed its download), alerts, errors, the brake.

`deploy/doctor.sh` checks the rest from Cloud Shell.

### Model health

recorded emails by AI score, and how often each kind of move was undone (and how
often by users themselves). This is the number to tune the threshold with. **Signs on false alarms**
(0.6.143) lists the rules' signs and link findings on the emails admins answered: on how many false alarms,
and on how many confirmed phishing and spam. A sign found mostly on false alarms is the rules' doing, not the AI's. **Rules and AI together**
counts the emails from outside senders that score in between on both (a rules score of 3 to under 5, an
AI score from the suspicious line to under the move threshold), so neither moves them, and what admins
marked them: whether moving such emails would be worth trying. It only measures. It names the model in use,
and, after an upgrade, which models scored the period's emails (each keeps the score it got on arrival).

### Proposed weights

(0.6.160): what each rule sign's points would be if learned from your admins' answers (Phishing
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

### Combined score

(0.6.195, a preview that decides nothing): one judgment that weighs the rules, the AI and whether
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

### Statistics

(0.6.137): every recorded number on one page, grouped by the version that judged each email on arrival
(its checks level and AI model), by AI model, by checks level, by week or by day (30 to 365 days), with a Change column
between the two newest versions and Download CSV / JSON. Beside the counts and answers it shows how much was reviewed
(answered, by whom, how fast), accuracy both on the answered emails only and as decided (an unanswered email counted
as the service decided it), and what was missed
(caught later by a re-check, reported by readers, opened first, hours to catch, caught on arrival ÷ all phishing
known), the AI's scores of answered phishing and false alarms, and the rules' share. Each record says what judged it;
emails checked are counted by version with the daily counts, which outlive the records.

### Answered by day

(0.6.265, admins only): how many emails were answered each day, counted on the day the answer was
given (not the day the email came): Phishing, Spam, Safe (moved back by an admin included) and Not sure, who answered
(each admin or moderator, with their answers a day on the days they answered), and answers given by themselves
(remembered or near-copy) apart. 7, 14 or 30 days, as far back as the records are kept; Download CSV (each day, and
each person's counts that day).

### DMARC & reputation

(0.6.1): for each of your domains (`ORG_DOMAINS`), its DMARC record and SPF record exactly as published
(with a Copy button), what they tell other mail servers to do with mail that pretends to come from you (policy,
subdomains, the share it applies to, alignment, where reports go), a grade (strong, can be stronger, needs
attention), and what would make them stronger. A subdomain with no record of its own shows its parent's. Read
through Cloudflare's public resolver when the page is opened (only the domain names are sent), kept 10 minutes;
**Check again** reads them now. Admins only. Changing them is done where the domains' DNS is managed.
- **Reputation and blocklists:** whether Cloudflare Security DNS blocks the domain, whether Google Safe Browsing
  lists its home page (with Settings → Google Safe Browsing on), and whether the Spamhaus Domain Blocklist lists it (with
  Settings → Threat feeds → Spamhaus on; 2 lookups a domain, counted against the day's limit). Each says clean, listed, off or
  not checked; a lookup that fails is never "clean".
- **In the downloaded phishing lists:** every entry the lists the service downloads (Settings → About) have for
  the domain or any name under it: a link on a hacked school page, a listed site, a sender address, the first 5 of
  each shown. Mail is still judged as before (your own domains count only as exact listed links and addresses).

### Retraining examples

(its own page since 0.6.1; it was on Model health): marking emails doesn't train the AI
model. **Download JSONL** ("Download for retraining" before 0.6.232) (allowed in Settings → Backup & retraining, off by default) gives the emails admins and
moderators marked, read from Gmail at that moment with the people taken out, as training examples in the
extension's format. Nothing is stored. (0.6.236) Within each kind, the emails the AI got wrong on arrival come first,
then those it was unsure of or the rules disagreed with: they teach it most. `docs/RETRAINING.md` says how to check the
file and train the model with it. (0.6.285) 100 campaigns a file: **Download the next 100** gives the next part, and the
**Part** box any part again, so that a few downloads hold every marked email of the period.

### Ready for Enforce?

(Readiness): whether monitor mode has shown enough to switch to enforce mode, as checks:
- time in monitor mode, emails reviewed, false alarms;
- staff mail failing DMARC, and the busiest hour against the brake;
- notifications arriving, and the group re-read reaching the service.

### Activity

alerts (problems the admins are emailed about), what admins did (opening the dashboard and
downloads included), errors and the watching of mailboxes. Kept a year (`AUDIT_DAYS`), apart from the email
records; any period, a kind, words to look for, and a CSV download for audits. Optional (off by default,
Google charges a little): a copy in a Cloud Logging bucket (`AUDIT_LOG`), and an alert when Gmail's
notifications pile up in Pub/Sub (`PUBSUB_BACKLOG_ALERT`).

## Settings

### Policy

**Change** the mode, the AI move threshold, the AI suspicious line, the brake (automatic,
a fixed number of moves an hour, or (0.6.222) off, with 60 days in enforce mode recommended first) or the time zone, and how the rest decides (read-only). The
suspicious line is never above the move threshold.
- At the top (0.6.0), **Monitor** and **Enforce** side by side (the one in force marked, Monitor as the safe
  default; choosing the other opens its form), and the AI's two lines on one scale, with a button for each.
  Each setting below says **On** or **Off**, and whether it is the default.
- Each change needs the Google Cloud project ID; five wrong ones lock it for 10 minutes.
- Switching to enforce mode also needs **I agree**, next to how many Readiness checks pass.
- A change applies everywhere within 30 seconds and is noted in Activity (What admins did).
- Each setting says where its value comes from: settings.env, or changed here, by whom and when.

### Sender lists

(called Allowlist before 0.6.201): the allowlist, the domains and addresses never moved (when Gmail's DMARC check passes for them), and the
link domains a phishing list's listing of the whole domain doesn't flag (0.5.73), changed the same way, one
per line. Your own domains can't be added; single addresses in them can. (0.6.278) A link domain here isn't called a
well-known brand's look-alike either, and an admin's Safe (false alarm) answer on an email with a link called a look-alike adds that
link's domain here (the answer's message and Activity say so; Undo on the email takes it off; a moderator's answer doesn't).

### Look-alikes

(0.5.36; under Threats until 0.6.201): the look-alike watch's progress and each domain found that imitates yours
(when, registered, whether it has mail servers or a website, how it counts in mail), with **It's ours**, **Harmless**, **A
threat** and **Watch as found** (each with the project ID, noted in Activity). A new one is a red banner
on Today and an alert.

### Mailboxes

**who is checked**: the pilot (always the default: `PILOT_GROUP`, `PILOT_OU`,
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

### Weekly summary

(off by default): every Monday from 7 AM (`TIME_ZONE`), the week's numbers, what
waits, and the largest campaigns go into each dashboard admin's Inbox. (0.6.222) It also counts the emails users took
back from Spam though the checks or the AI flagged them (with those not reviewed yet under "Waiting for you"), and
says when the brake is off, since when and by whom. **Preview** and **Send one
now** are next to it.

### Retraining

(off by default): allows **Download JSONL** ("Download for retraining" before 0.6.232) on Health → Retraining examples.

### Backup

(0.6.72): **Download JSON** (under Export; "Export the settings" before 0.6.232) saves every setting saved on the dashboard in one file: the policy (with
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

### Spamhaus

and **abuse.ch** (0.5.37; optional, off by default): what each adds, its key (tested, then
kept in Secret Manager only; never shown again), on and off, and how its lookups or downloads go (Spamhaus:
the day's lookups against its limit). Each change needs the project ID.

### Lumu

(0.6.132; optional, off by default): the same page for the district's Lumu Defender API key (tested with
Lumu first: a refused key and a plan without the API are told apart), on and off, and how many domains and server
addresses count and when they were last fetched. (0.6.170) **History**: every domain and server address Lumu's
incidents have named, kept after the incident closes; an admin removes one (or puts it back), with the project ID.

### Human Risk Management

(0.5.44 as Phishing training; renamed in 0.6.211; off until set): your training service's test emails (KnowBe4, Wizer…) let
through unchecked, recognized by the vendor's header with a secret token or its sending addresses, or by all
their links going to the vendor's own domains; with step-by-step instructions. (0.6.219) Those link domains are
public, so an email that also gives another way to reach the sender (a Reply-To at another domain, a phone number,
an email address at another domain in its text) isn't matched by its links: a vendor's reply-to or callback
exercise needs a header rule. A rule with a secret token but no sending addresses says that anyone who got one
training email could copy its token. A rule can be edited in place
(**Edit**, 0.5.61): its secret value is kept unless a new one is typed or it is removed. Each change needs the
project ID. When an email has a rule's header but doesn't match it (sent from an address the rule doesn't list,
say), the rule's row says so and why, as does Check an email (0.6.32).

### Link clicks

(0.5.35; optional, off by default): for each email found to be phishing after it was
delivered, Gmail's own logs (Admin SDK Reports API) tell when each person first opened it and whether
they clicked a link in it; a click is an alert. (0.6.286) The emails waiting in Review get the same look (no alert:
Review shows who clicked). It needs Gmail log events in your Workspace edition, the
`admin.reports.audit.readonly` scope on the domain-wide delegation, and an admin with the Reports
privilege (docs/INSTALL.md, "Link clicks"). **Test** (0.6.287: reads your own mailbox's log of the last day, as the
directory admin) says what Google answers; turning it on or off
needs the project ID.

### Update

the version installed, the newest approved one (from your release repository, `RELEASES_REPO`), what's new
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

### Ask the docs (Gemini)

(0.6.272) Under Google Services. On or off (off by default), the monthly cost limit in US dollars and an optional daily
one, and, folded, the model, its location and its prices per million tokens; changed with the project ID. **This
month** shows the estimated cost against the limit, the questions this month and today, and the tokens. With it on, the
box in the menu (below Settings, admins and moderators) answers questions with Gemini from this version's docs, naming
the sections it used as links into Help; off, the box isn't shown (0.6.276; before, it searched the docs). **Wider** opens the box in a larger panel
beside the menu; **Clear** starts a new conversation (nothing of it is kept). How it works and what it costs:
[INSTALL.md](INSTALL.md), "Ask the docs".

### About

the version, the AI model, what is kept, and the network checks.

## Moderators

(0.6.1): the members of `MODERATOR_GROUP` (`spruce-moderators@` your first domain unless set in
`deploy/settings.env`; `off` for none) review and categorize emails without being admins. They see **Today**,
**Review**, **Mail → Campaigns** and **Found later**, **Mail** (Emails, an email's page, Check an email, Moved back, People)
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
