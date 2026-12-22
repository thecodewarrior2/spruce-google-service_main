# Installing for a test, limited to one security group

This sets up S.P.R.U.C.E Mail Protection Service in a Google Cloud project of your own. Only the mailboxes of
the members of **one security group** are watched. It starts in **monitor mode**, so nothing is moved:
the dashboard shows what *would* have been moved. Plan on 30 to 45 minutes.

One script, `deploy/install.sh`, does the Google Cloud part from Cloud Shell. Three steps happen in the
Admin console, because only a Workspace admin can do them. `docs/DEPLOY.md` explains each piece, if you
would rather do it by hand.

**Before you start:**
- Get your district's approval to read the pilot members' mail (see `docs/PRIVACY.md`).
- Tell the pilot members what is being tested.
- You need:
  - a **super admin** account in the Admin console;
  - permission to create a Google Cloud project with billing in your organization.
- **Cost: a pilot should cost nothing,** but Google requires a billing account on the project (see
  "Costs" below).

## 1. The pilot security group (Admin console)

1. In [admin.google.com](https://admin.google.com) go to **Directory → Groups → Create group**.
2. Fill it in:
   - **Name:** `SPRUCE Pilot`.
   - **Group email:** for example `spruce-pilot@yourdomain`.
   - **Labels:** tick **Security**. This makes it a security group. A label, once added, can't be
     removed.
3. Set the access settings:
   - **Who can join the group:** only invited users;
   - **Who can view members:** group managers;
   - **Allow members outside your organization:** off.
4. Add the members: start with yourself and two or three IT staff.
5. **For the dashboard**, create a second security group the same way, for example
   `spruce-admins@yourdomain`. Add the people who may open the dashboard. Keep it small: they see who
   received which suspicious email.
6. **For moderators** (optional, 0.6.1), a third one the same way: `spruce-moderators@yourdomain`. Its members
   can review and categorize emails on the dashboard, but never see Settings or Health. It may stay empty;
   another name goes in `MODERATOR_GROUP` in `deploy/settings.env`, and `off` there means no moderators.

What counts as a member:
- **Groups inside the group count:** their members are watched too.
- **Only active accounts in your own domains are watched.** Suspended accounts and outside addresses
  are skipped.
- **Changes apply once a day** (03:17 UTC), or at once with the command in step 7.

## 2. The directory admin (Admin console)

The service needs to read who is in the group. It does that by acting as a dedicated admin account that
can only read groups. It never uses that account's password.

1. Create the role. Go to **Account → Admin roles → Create new role**:
   - name it `SPRUCE group reader`;
   - under **Admin API privileges**, tick only **Groups → Read**;
   - save it.
2. Create a user, for example `spruce-directory@yourdomain`:
   - give it a long random password, and 2-Step Verification if your policy requires it;
   - nobody signs in with it.
3. Assign it the new role: open the user, then **Admin roles and privileges → Assign roles**.

### The colleague-name check (optional, recommended)

The service can also recognize **an outside sender using the name of someone in your directory** (counted
when the email claims to be from inside: HOW-IT-WORKS.md, "The colleague-name check"), a
common phishing trick, and the same names in the Reply-To, Cc and To lines (replies going to an outside
address under a colleague's name; a colleague copied in at an outside or look-alike address). For that, the same directory admin reads the users' names (kept only as one-way
hashes):

1. Edit the `SPRUCE group reader` role: under **Admin API privileges**, also tick **Users → Read**.
2. At step 5 (and on an installation already running: **Security → API controls → Manage Domain Wide
   Delegation**, edit the service's entry), add this scope to the line:

   ```
   https://www.googleapis.com/auth/admin.directory.user.readonly
   ```

Without them the check is off and **Health → Service status** says so; nothing else changes. To turn it off on purpose,
set `COLLEAGUE_NAMES=off` on both services (docs/DEPLOY.md, the settings table).

### The whole domain (optional; Settings → Mailboxes, 0.5.53)

The service always starts with the pilot. To check every mailbox of `ORG_DOMAINS` instead, an admin switches
**Settings → Mailboxes → Who is checked** to the whole domain: it shows how many active mailboxes the
directory has, and needs a ticked box, the project ID and the admin's own address (the one they are signed in
with). It needs the same two things as the colleague-name check above: **Users → Read** in the
`SPRUCE group reader` role, and the `admin.directory.user.readonly` scope in the domain-wide delegation; without
them the switch says so and changes nothing. The directory is read again at once; a domain of 10,000 is
watched over the next hours (each hourly run continues the renewal). Switching back to the pilot (the same
three confirmations) stops the other mailboxes' watches the same way. Before switching, look at
Health → Ready for Enforce? and Help → Costs: everyone's mail is checked in the current mode.

### Link clicks (optional, off by default)

For each email found to be phishing **after** it was delivered (Mail → Found later, 0.5.35), the service can
read Gmail's own logs to tell who opened it and who **clicked a link** in it: the people whose password may
have been given away. (0.6.286) It also reads them for the emails waiting in Review and (0.6.287) those answered
Phishing, which then show who clicked a link in each. Not needed to run the service; without it, Mail → Found later still says who got each
email and whether it had been opened.

1. Your Google Workspace edition must have Gmail log events (Admin console → Reporting → Audit and
   investigation → Gmail log events; not every edition has them).
2. Add this scope to the service's domain-wide delegation line (step 5; on an installation already running:
   **Security → API controls → Manage Domain Wide Delegation**, edit the service's entry):

   ```
   https://www.googleapis.com/auth/admin.reports.audit.readonly
   ```

3. The service reads the logs as the directory admin (step 2, `DIRECTORY_ADMIN`; 0.6.62: no address is typed on the
   page). Give its role the **Reports** privilege: Admin console → Account → Admin roles → **SPRUCE group reader** →
   Privileges → Admin console privileges → tick **Reports** → Save. Without it, Google answers "not authorized to read
   activity records", and Test says so. The service only reads with it.
4. On the dashboard, **Settings → Staff reports & clicks → Link clicks**: **Test**, then **Turn on** with the project ID.

Logs can take a few hours to show a click: each re-checked email is looked at again every 3 hours, 4 times.
A click found is an alert (docs/ALERTS.md, "A link was clicked").

### User reports (optional, off by default)

When someone clicks Gmail's own **Report phishing** on an email, Gmail moves it to their Spam folder and Google's Alert
Center raises a "User reported phishing" alert. Turned on (0.6.60), the service reads those alerts every hour and puts
each reported email of a mailbox it checks in **Review → Reported**, so an admin sees and answers what people report.
No new button for anyone; nothing is moved by a report or its answer.

1. The Alert Center API must be on in the service's project: `deploy/install.sh` (0.6.60 or later) turns it on.
   Settings → Update can't: run install.sh once from Cloud Shell (the update says so: its installation level is higher).
2. Add this scope to the service's domain-wide delegation line (**Security → API controls → Manage Domain Wide
   Delegation**, edit the service's entry):

   ```
   https://www.googleapis.com/auth/apps.alerts
   ```

3. Give the directory admin (step 2, `DIRECTORY_ADMIN`: the service reads the alerts as that account, and changes
   nothing there) the Alert Center privilege: Admin console → Account → Admin roles → **SPRUCE group reader** →
   Privileges → Admin console privileges → **Security → Alert Center** → tick **View access** → Save. Without it,
   Test says the account isn't allowed to read the Alert Center.
4. On the dashboard, **Settings → Staff reports & clicks → User reports**: **Test**, then **Turn on** with the project ID. The first run also
   reads the last day's reports.

### Spamhaus and abuse.ch (optional, off by default)

Two more free services can add to the checks once the service runs; neither is needed (0.5.37). Each is
turned on on its own Settings page with a key the district gets itself, kept in Secret Manager only:

- **Spamhaus** (Settings → Threat feeds → Spamhaus): its free Data Query Service looks up each email's sender domain and link
  sites in the Domain Blocklist and Zero Reputation Domains. Ask for a free DQS account at
  https://www.spamhaus.com/data-access/free-data-query-service/ (for non-commercial small organizations, at
  most 100,000 lookups a day; Spamhaus checks who you are: confirm the district qualifies, with its own key).
  The service stops for the day at `SPAMHAUS_DAILY_MAX` (90,000). A new key can take up to an hour to sync
  across Spamhaus's servers: until then Test may say "Spamhaus refused the lookup: its servers don't know this
  key yet", which is expected; wait and try again (a refused lookup is asked again a few times). Paste a key only
  into the dashboard, never into email or chat (if one was, make a new one in Spamhaus's portal).
- **abuse.ch** (Settings → Threat feeds → abuse.ch): URLhaus, ThreatFox and MalwareBazaar's recent files (0.6.217), downloaded once
  a day (0.6.231: URLhaus's first download takes about half a day, in parts; then its newest addresses every hour, 0.6.240).
  Get a free Auth-Key at https://auth.abuse.ch/ (not-for-profit use).
- **Lumu** (Settings → Threat feeds → Lumu, 0.6.132): for a district with Lumu Defender, the domains and server addresses of its own Lumu
  incidents (phishing, malware, C2C, DGA, mining), fetched at most every 10 minutes, kept after an incident closes until an
  admin removes them (0.6.170), and matched against links, senders and every email's headers. Copy the company's Defender API key from the
  Lumu Portal (the Defender menu, or Integrations). It needs `install.sh` (or `deploy/upgrade.sh`) from 0.6.132 once:
  that makes the secret `spruce-lumu-key`.

Paste the key with the project ID: it is tested first, then saved. An installation from before 0.5.37 runs
`bash deploy/upgrade.sh` once to set up the two secrets.

## 3. A Google Cloud project

1. In [console.cloud.google.com](https://console.cloud.google.com), create a **new project** in your
   organization, for example `spruce-mail-test`.
2. Link a billing account to it. Google requires one for Cloud Run even when nothing is charged; the
   installer stops if none is linked. See "Costs" below.
3. Write down its **project ID**. It's shown under the name and is not always the same as the name.

## 4. Upload and configure (Cloud Shell)

1. In the Cloud console, select the project, then open **Cloud Shell** (the `>_` button, top right).
2. In Cloud Shell, click **⋮ → Upload** and upload `spruce-mail-protection-0.4.1.zip`.
3. Unzip it and go into its folder:

   ```bash
   unzip spruce-mail-protection-0.4.1.zip
   ```

   ```bash
   cd spruce-mail-protection-0.4.1
   ```

4. Make your settings file:

   ```bash
   cp deploy/settings.example.env deploy/settings.env
   ```

   ```bash
   nano deploy/settings.env
   ```

5. Fill it in, then save (Ctrl+O, Enter) and close (Ctrl+X):

   | Setting | Put in |
   |---|---|
   | `PROJECT` | the project ID from step 3 |
   | `REGION` | `us-central1` (Iowa) or `us-west1` (Oregon), among the cheapest for Firestore. Avoid `us-east1` (South Carolina): Firestore costs twice as much there, the only US region that does. Cloud Run costs the same everywhere in the US. It can't be changed once installed |
   | `ORG_DOMAINS` | your email domain(s), separated by semicolons |
   | `PILOT_GROUP` | the security group from step 1 |
   | `DIRECTORY_ADMIN` | the account from step 2 |
   | `ADMIN_GROUP` | the dashboard group from step 1 |
   | `ADMIN_EMAILS` | optional: more people who may open the dashboard, separated by semicolons |
   | `MODERATOR_GROUP` | leave empty for `spruce-moderators@` your first domain (step 1), another group, or `off` |
   | `MODE` | leave `monitor` |
   | `BUDGET_ALERT` | leave `1`: an email at the first charge (see "Costs") |
   | `TIME_ZONE` | your time zone, for example `America/New_York`: the dashboard's days, the nightly jobs and the weekly summary use it (empty = UTC) |
   | `RETENTION_DAYS` | leave empty: each email's record is kept 35 days (14 to 365; also changeable on the dashboard, Settings → Policy) |
   | `ALERT_EMAIL` | leave empty: alerts go to `ADMIN_GROUP`. That group must accept email from outside the domain (alerts come from Google Cloud); otherwise put a person's address. `off` for none |

## 5. Install

```bash
bash deploy/install.sh
```

It goes through nine steps and can be run again at any time. It builds the service from the files you
uploaded and deploys two Cloud Run services. (It builds with Docker in Cloud Shell. If Docker can't
upload the result, which sometimes happens in Cloud Shell, it says so and builds with Cloud Build
instead, which takes a few minutes.)
- **`spruce-worker`** reads the pilot mailboxes. Only Gmail's notifications and the daily jobs can
  reach it.
- **`spruce-admin`** is the dashboard, behind Identity-Aware Proxy.

At **step 4/9** it stops and shows a **Client ID**. Leave Cloud Shell open and do this in the Admin
console:

1. Go to **Security → Access and data control → API controls → Manage Domain Wide Delegation → Add
   new**.
2. Paste the Client ID.
3. Paste these two scopes, exactly, as one comma-separated line:

   ```
   https://www.googleapis.com/auth/gmail.modify,https://www.googleapis.com/auth/admin.directory.group.member.readonly
   ```

   For the colleague-name check (step 2), add a third:
   `,https://www.googleapis.com/auth/admin.directory.user.readonly`.

4. Click **Authorize**, then go back to Cloud Shell and press Enter.

When it finishes, it prints the **dashboard address**.

## 6. Check that it works

1. **Open the dashboard address** and sign in as a member of `ADMIN_GROUP`. The first time,
   Identity-Aware Proxy can take a few minutes to let you in.
2. **Settings → Mailboxes** should show the number of people in the group, and list each
   mailbox with the last time Gmail notified the service about it.
   - **Today → Recent activity** has a "Watching … mailboxes" line after each re-read of the group.
     It says how many entries the group has, and why any were left out.
   - If it shows fewer than you expect, see "Troubleshooting" below.
   - Delegation changes can take a few minutes to apply. Then rerun the job from step 7.
3. **Send a test email** from an account outside your domain (a personal Gmail) to a pilot member:
   - A normal email shows up only in **Emails checked**.
   - Mail you send from a watched mailbox to itself isn't checked: it's your own sent mail.
   - An email whose text includes the link `http://malware.testcategory.com/` should be recorded. That
     address is Cloudflare's own test site for its malware block. The email should show in
     **Mail → Emails** as *Would be moved*, or at least *Suspicious*. In monitor mode it stays in the Inbox.
   - If Gmail puts the test email in Spam on its own, the service never sees it. It only reads mail
     that reaches the Inbox.
4. **The worker's log:**

   ```bash
   gcloud run services logs read spruce-worker --region=REGION --limit=50
   ```

   Each notification from Gmail adds a line such as `notification: 1 new in the Inbox, 1 checked`. Each
   re-read of the group adds `renew-watches: Watching …`. The log can lag a minute behind.

## 7. Running the test

- **Changing a setting:** edit `deploy/settings.env` and run `bash deploy/install.sh`. It doesn't rebuild
  when the files are the same as last time (about a minute). `FORCE_BUILD=1 bash deploy/install.sh`
  rebuilds anyway.
- **The policy settings** can also be changed on the dashboard: the mode, the AI move threshold and
  suspicious line, "AI reads staff email" and "Let the AI alone move staff email", the brake, the time zone, how long
  records are kept, the Suspicious label and re-checking delivered mail on **Settings → Policy → Change**; the
  allowlist and allowed link domains on **Settings → Sender lists**; Safe Browsing, Spamhaus and abuse.ch on their
  own Settings pages; who is checked on **Settings → Mailboxes** (`POLICY_KEYS` in `src/config.js`).
  - Each change needs the Google Cloud project ID, and switching to enforce mode also needs **I agree**.
  - A change applies everywhere within 30 seconds and is noted in Health → Activity → What admins did.
  - The next `install.sh` (or `upgrade.sh`, `update.sh`) compares the dashboard with
    `deploy/settings.env`:

    | settings.env | The dashboard | The installer |
    |---|---|---|
    | doesn't set it (empty or missing) | changed it | uses the dashboard's |
    | sets it | didn't change it | uses settings.env's |
    | the same value | the same value | nothing to choose |
    | one value | another | asks which to keep (the dashboard's by default, since it is in force) |

  - Without a terminal to ask in, the installer keeps the dashboard's; `SPRUCE_SETTINGS=file bash
    deploy/install.sh` uses settings.env's instead.
  - The choice is written into `deploy/settings.env`. Once the new build is deployed, the dashboard's
    copy is removed and Activity notes what was chosen, so the two say the same thing again.
- **Add or remove people** in the security group. It applies daily, or at once with **Settings →
  Mailboxes → Read the directory again now** in the dashboard, or with:

  ```bash
  gcloud scheduler jobs run spruce-renew-watches --location=REGION
  ```

  Removed members stop being watched.
- **Monitor for two to three weeks.**
  - Open the *Would be moved* emails: **Review**.
  - Use **Safe (false alarm)**, **Phishing** or **Spam** (keys **F**, **P** and **S**); **Undo** in the message after each answer takes it back.
  - Optional (all off by default): **Settings → Policy → Gmail labels** puts labels in readers' Gmail, such as
    `SPRUCE/Suspicious` on those emails or `SPRUCE/Phishing`, so they see what was found, in monitor mode too; nothing is
    moved by a label, and turning one off takes it out of every mailbox again.
  - **Mail → Found later** lists mail found to be phishing after it was delivered (a list added its site
    later): in monitor mode it is recorded as "would move", like any email.
  - Also go through **Review → Suspicious, not moved** now and then: phishing among them is what the
    move rules miss. In enforce mode, **P** there moves the email to Spam. (Settings → Policy → **Ignore suspicious**,
    off by default, hides that tab when there are too many to go through; they are still recorded and looked at again.)
  - Watch **Health → Model health**.
  - **Health → Ready for Enforce?** turns these into checks; switch when they are all green.
- **To move mail for real**, either:
  - on the dashboard: **Settings → Policy → Mode → Change**, choose **Enforce**, tick **I agree**, type
    the project ID and **Save** (within 30 seconds, everywhere); or
  - set `MODE=enforce` in `deploy/settings.env`, and run `bash deploy/install.sh` again.

  Moved mail goes to Spam (with `SPRUCE/Moved` and its kind's label, such as `SPRUCE/Phishing`, if those Gmail labels are
  on). A user can always move it back, and the dashboard records that.
- **In enforce mode, the brakes** (HOW-IT-WORKS.md, "Careful by default"):
  - **Moving a campaign paused for your decision** (an alert, and a banner on Today). Many copies were
    moved on evidence nothing outside the email confirms, so the others are left in the Inbox, like any
    email not moved. Open it:
    - **Confirm phishing** moves every copy to Spam, optionally searching every watched mailbox for more;
    - **False alarm** moves the moved ones back to the Inbox, and later copies aren't moved.
  - **The domain-wide brake** (an alert, and a red banner). Far more moves in an hour than a campaign
    makes: something may be wrong. Look at Mail → Emails, then:
    - **Resume, and move those to Spam** moves the emails left in the Inbox while it was on;
    - **Resume, and leave them in the Inbox** doesn't.
    - (0.6.222) Once the service has run 60 days in enforce mode (recommended, not required), an admin may turn the brake
      off (Settings → Policy → Safety brake → Off) so nobody can stop moving by tripping it on purpose; an alert then says
      when moves pile up, and nothing stops.
  - Moving clear phishing (rules plus outside confirmation) never pauses for a campaign.
- **A phishing list that missed its download** (an alert, and a red banner on Today). The checks keep
  using its previous copy, and it is tried again every 3 hours. **Settings → About** highlights it with
  what went wrong and since when; **Re-check the lists now** downloads it again at once. A list host that
  is down for a day is common and harmless; one failing for days usually means the list moved (its
  project's page says where), which needs a new version of the service.
- **Optional: Google Safe Browsing** (Settings → Google Safe Browsing; off by default). The service works fully
  without it. Turned on, every link's address is also looked up in Google's list of phishing, malware and
  unwanted-software pages, which catches single bad pages on otherwise good sites and malware downloads;
  the page lists what it adds and what is sent to Google.
  1. Get a free API key in this project (the page lists the steps: enable the Safe Browsing API, create an
     API key, restrict it to that API).
  2. Paste it on the page with the project ID. It is tried with Google first, then kept in Secret Manager
     only (never shown again); tick **Turn Safe Browsing on** to start at once.
  3. **Turn off** stops it; **Remove the key** destroys it. Each change is noted in Activity; Google refusing
     the key, or Safe Browsing not answering for 30 minutes, is an alert (the admins are emailed).

  From 0.5.23. An existing installation upgrades to it from Cloud Shell, once: `bash deploy/update.sh` once
  it is approved, or `bash deploy/upgrade.sh` from an unzipped copy (see "Upgrading to a new version"). The
  upgrade runs `install.sh`, which sets up Secret Manager for the key.
- **Audits: Health → Activity.** Every alert, every admin's action (policy and allowlist changes, decisions on
  emails and campaigns, updates, the Safe Browsing key, downloads of the email list or of Activity, opening the
  dashboard, once a day each; every wrong project ID or email address, with which try it was) and every error, kept a year (`AUDIT_DAYS`, 30 to 1,825 days; the email records
  themselves are kept `RETENTION_DAYS`). Choose the period, a kind, words to look for, and **Download CSV**
  for an auditor. Two options Google charges for, both **off by default** (`deploy/settings.env`, then
  `bash deploy/upgrade.sh` or `install.sh`; the installer says what each costs):
  - `PUBSUB_BACKLOG_ALERT=on`: an email when Gmail's notifications have waited over 30 minutes in Pub/Sub
    (the worker isn't taking them). About $0.40 a month.
  - `AUDIT_LOG=on`: a copy of Activity in Cloud Logging, in its own log bucket (`spruce-audit`) kept
    `AUDIT_LOG_DAYS` (365 by default), where a Firestore wipe or `clear-data.sh` can't reach it. A few cents
    a year. Turning it off stops the copies; the bucket keeps what it has until its retention ends.
- **A new version:** see "Upgrading to a new version" below.

## Upgrading to a new version

Your settings, records and the Admin console steps carry over.

### A private release repository (0.6.247)

The release repository can be private, with a read-only GitHub token (a public one needs none):

1. Install 0.6.247 or later from Cloud Shell first, while the repository is still public (`bash deploy/update.sh`): it
   makes the secret `spruce-releases-token` and lets the update job read it.
2. On GitHub: Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → Generate new token.
   Repository access: **Only select repositories**, the release repository alone. Permissions: **Contents: Read-only**.
   Give it an expiry date.
3. Save it on **Settings → Update → Release repository token** (with the project ID), or in Cloud Shell:

   ```bash
   bash deploy/set-releases-token.sh
   ```

   It is tested with GitHub first; only a token that works is saved (in Secret Manager), and the old one is destroyed.
4. Only then make the release repository private. The admins are emailed 14 and 3 days before the token expires (and
   when GitHub refuses it): replace it the same way. `bash deploy/set-releases-token.sh --remove` destroys every copy.

`bash deploy/update.sh` uses the token too (read with your own Cloud Shell sign-in). The model repository
(`MODEL_REPO`) stays public: the image build downloads the model without a password.

### Upgrading to 0.6.9 (your repositories)

From 0.6.9 each installation names the two repositories it downloads from, in `deploy/settings.env`:
`RELEASES_REPO` (the approved versions) and `MODEL_REPO` (the AI model's files). Neither has a default: use your
own copies (a fork of the maintainer's, say), public so they download without a password. As examples, the
maintainer's are `https://github.com/thecodewarrior2/spruce-google-service_main` and
`https://github.com/thecodewarrior2/tinyphishllm`.

Installations before 0.6.9 can't reach it from Settings → Update (it changes the installation, and those before
0.6.8 download from `google_service_main`, which no longer exists). Once, in Cloud Shell, take a fresh copy of your
release repository and upgrade from it, giving it the folder you installed or last upgraded from (it copies your
settings and asks for the two repositories):

```bash
git clone https://github.com/OWNER/YOUR-RELEASE-REPOSITORY.git ~/spruce-mail-protection-release
```

```bash
cd ~/spruce-mail-protection-release && bash deploy/upgrade.sh ~/YOUR-OLD-FOLDER
```

From then on, Settings → Update and `bash deploy/update.sh` read your release repository, and both can be changed on
the dashboard (Settings → Update → Repositories) without installing again. Delete the old folders afterwards: those
from before 0.6.8 hold the repositories' old history.

**The quick way: from the approved releases.** In Cloud Shell, from the folder you installed or last
upgraded from:

```bash
bash deploy/update.sh
```

It downloads the newest approved version from `spruce-google-service_main`, unpacks it next to your folder, and
runs its `upgrade.sh` (below). That shows what changes, including the AI model's version, and asks first.
The AI model (phish-tiny) is pinned by each version (one commit of TinyPhishLLM, the model's public
repository, and every file's SHA-256): building the image downloads it from there and checks it, so a new
model arrives only with an approved version. The build needs to reach `raw.githubusercontent.com`, as it
does `github.com` for the update itself.

**From the dashboard: Settings → Update.** It shows the newest approved version and its changelog,
and **Update to …** installs it like `update.sh` does, without Cloud Shell:

1. Read what's new since your version (the page lists it).
2. Tick **I agree**, type the Google Cloud project ID and the email address you are signed in with.
3. Click **Update to …**. Both services are rebuilt from that version and redeployed with their
   settings as they are, in about 10 minutes. Mail keeps being checked meanwhile. The page shows
   requested, building, then done or failed; meanwhile the loading bar and the bottom corner say it is updating, on
   any page, and when it is done the dashboard reloads by itself with the new version (0.6.31). Activity notes who started it and how it ended; a failure,
   or a build that never finished, is an alert (the admins are emailed).

- **Set it up once from Cloud Shell:** the first version with this page (0.3.9) is installed with
  `bash deploy/update.sh` or `upgrade.sh`, which creates what it needs (below). Until then the page
  says it isn't set up.
- **Some versions need Cloud Shell anyway:** one that changes the installation itself (new
  permissions, jobs or settings) has a higher `installLevel` than the installation (the
  `spruce-install-level` label `install.sh` puts on the services; the page shows it as **Installation
  level**). The page then shows **Manual install required**: which version, why, and the steps. The update
  form stays on the page, switched off, and nothing is installed from the page, neither that version nor any
  later one, until it is installed from Cloud Shell:

  ```bash
  bash deploy/update.sh
  ```

  From the folder you installed or last upgraded from. The admins get an alert once per such version (the
  hourly job notices it too). Once it is installed, the page installs updates again by itself.
- **From before 0.6.272:** 0.6.272 raised `installLevel` to 15 (Ask the docs: `install.sh` enables the Vertex AI API
  and gives the service the Vertex AI User role). From Cloud Shell, `bash deploy/update.sh` once it is approved.
- **From before 0.6.1:** 0.6.1 raised `installLevel` to 6 (the moderator group: `install.sh` passes
  `MODERATOR_GROUP` to the dashboard and lets the group through Identity-Aware Proxy). Settings → Update can't
  install it: create the group first (step 1; it may stay empty), then from Cloud Shell `bash deploy/update.sh`
  once it is approved, or `bash deploy/upgrade.sh` from an unzipped copy. Both run `install.sh`.
- **What it uses:** a Cloud Scheduler job, `spruce-update`, which starts a Cloud Build as the
  `spruce-updater` service account. The dashboard can only record the request and run that job; it
  can't build or deploy anything itself. The build checks the request again: asked for in the last
  30 minutes, a commit on `spruce-google-service_main`'s main branch with that version, newer than the one
  running, and not changing the installation. The job also runs by itself once a year, and then does
  nothing.
- **If it fails,** nothing changed, unless the deploy stopped half-way: then `bash deploy/rollback.sh`
  goes back. The log is in Cloud Build's history (Console → Cloud Build → History, tag
  `spruce-update`).
- **Your settings.env isn't changed** by an update from the dashboard, since it lives in Cloud Shell.
  The next `update.sh` or `upgrade.sh` from that folder still works: it starts from the folder you ran
  it in and compares versions as usual.

**From a zip:**

1. In Cloud Shell, upload the new zip, then unzip it **next to the old folder** (both in your home
   folder):

   ```bash
   unzip spruce-mail-protection-NEW.zip
   ```

   ```bash
   cd spruce-mail-protection-NEW
   ```

2. Run the upgrade:

   ```bash
   bash deploy/upgrade.sh
   ```

What it does:
- **Settings:** it finds your `deploy/settings.env` in the old folder and copies it. Settings new in
  this version are added empty, which means their defaults. To name the old folder yourself:
  `bash deploy/upgrade.sh ../spruce-mail-protection-OLD`.
- **Before changing anything,** it shows the installed version and the new one, what's new (from
  `CHANGELOG.md`), and the delegation scopes this version uses. It asks before going on.
- **Then it runs `install.sh`** without stopping at the delegation step. Mode stays as set. If
  `deploy/stop.sh` had stopped the service, it stays stopped.

**Going back:** to return both services to the build that ran before, run:

```bash
bash deploy/rollback.sh
```

- It's quick: nothing is rebuilt, and the earlier build comes back with the settings it had.
- Run it again to go back one more. Only the newest 3 builds are kept, so you can go back 2.
- The next upgrade or install moves forward again.

## Turning it off

| How | What it does |
|---|---|
| `MODE=monitor` in `deploy/settings.env`, then `bash deploy/install.sh` | Nothing is moved from then on. Emails are still checked and recorded |
| `bash deploy/stop.sh` | Stops watching every mailbox: no email is read from then on. Since 0.6.7 every mailbox stops counting as watched at once (its notifications, `PILOT_USERS` too, are ignored); Gmail is told to stop notifying 10 mailboxes at a time within the request's time, and the hourly job finishes the rest (it never renews watches while stopped). Running `install.sh`, or Settings → Mailboxes → **Read the directory again now**, starts it again |
| Remove the domain-wide delegation entry in the Admin console | All access to mail ends at once |
| Delete the Cloud project | Removes the service and every record |

## Clearing the dashboard's data

To start counting again, for example after a trial and before going live, run this in Cloud Shell
from the folder you installed or last upgraded from:

```bash
bash deploy/clear-data.sh
```

It shows what it deletes and what it keeps, and asks you to type the project ID first.
- **Deleted:**
  - every recorded email (Today, Review; under Mail: Messages, Campaigns, Users; under Health:
    Model health, Readiness);
  - the daily counts;
  - campaign pauses and admins' campaign decisions;
  - Health → Activity.
- **Kept:**
  - the watched mailboxes;
  - which emails were already checked, so none is judged twice;
  - your Settings switches and the brake's state;
  - sender history and the phishing lists.
- **Gmail:** nothing in it changes.
- **Afterwards:** Activity starts with one entry saying who cleared it, and the dashboard restarts so
  it drops its copy of the records.

It can't be undone.

| Option | What it does |
|---|---|
| `--keep-activity` | Keeps Health → Activity (what admins did, alerts) |
| `--reset-clock` | Also restarts the monitor-mode clock: Readiness counts days again, and senders are learned for 14 days again |
| `--even-if-paused` | Clears even when the brake or a campaign pause is on. The emails they left in the Inbox are no longer tracked, so decide on them on the dashboard first (`--even-if-held` still works) |
| `--yes` | No question (for scripts) |

It needs the same access as `install.sh`, and nobody can clear the data from the dashboard.

## Costs

Google requires a billing account on the project before it runs Cloud Run, Cloud Scheduler, Cloud
Build or Artifact Registry, even when nothing is charged. A pilot of a few dozen mailboxes should stay
within the free monthly allowances. The table shows about what a 50-mailbox pilot uses (Google's free
amounts change; check its pricing pages):

| Piece | Free each month | A 50-mailbox pilot uses about |
|---|---|---|
| Cloud Run | 2 million requests, 180,000 CPU-seconds | 60,000 requests, 30,000 CPU-seconds |
| Firestore | 50,000 reads and 20,000 writes a day, 1 GB | a few thousand writes a day |
| Pub/Sub | 10 GB | well under 1 GB |
| Cloud Scheduler | 3 jobs per billing account | 3 jobs (one runs hourly: the health check and cleanup) |
| Cloud Monitoring alerts | none: Google charges $0.35 a month for each alert policy (its published price) | 2 alert policies: about $0.70 a month (`ALERT_EMAIL=off`: none) |
| Optional, off by default | none | `PUBSUB_BACKLOG_ALERT=on`: about $0.40 a month more; `AUDIT_LOG=on`: a few cents a year (logs kept past 30 days, $0.01 per GiB a month) |
| Cloud Build (only when Docker can't upload) | 2,500 build-minutes | a few minutes per install |
| Cloud Storage (only with Cloud Build) | 5 GB in `us-east1`, `us-central1` and `us-west1` | about 5 MB per install (the uploaded source) |
| Artifact Registry | 0.5 GB | 3 builds (the installer deletes older ones) |

The installer keeps it there:
- **A budget alert** (`BUDGET_ALERT`, 1 by default, in your billing account's currency). Google emails
  the billing account's admins as soon as this project is charged anything, then again at half and all
  of the amount. It warns, it doesn't stop the service.
  - Creating it needs the **Billing Account Administrator** or **Costs Manager** role on the billing
    account. Without that, the installer says so and carries on; ask the billing admin to add it in
    **Billing → Budgets & alerts**, scoped to this project.
- **Only the newest 3 builds are kept** in Artifact Registry. Google applies the cleanup about once a
  day.
- **Instance limits:** at most 3 dashboards running at once, and a limit on workers so a burst of mail can't run up the
  bill. (0.6.261) The worker limit is automatic: room for 960 emails at once (60 instances of 16) or one instance per 50
  watched mailboxes, whichever is more, at most 100; or your own number (Settings → Policy → Worker capacity, or
  `WORKER_MAX_INSTANCES`). Instances cost only while they run.

**A whole district** (estimates, about 10 emails a mailbox a day, in `us-central1`; `us-east1` costs
about twice as much for Firestore). The breakdown, the free allowances and what the estimates assume are
in `docs/COSTS.md`:

| Mailboxes | Emails a day | About a month |
|---|---|---|
| 500 | 5,000 | $0 (within the free allowances) |
| 2,000 | 20,000 | about $4 |
| 5,000 | 50,000 | about $16 |
| 10,000 | 100,000 | about $57, of which $20 keeps the dashboard always on |

Cloud Run bills an instance for all the time it has a request open, waiting for Gmail included; the
estimates before 0.5.0 counted only processor time, and were too low (about $14 for Cloud Run at 10,000
mailboxes, where it is about $21-26).

What keeps it low:
- **The region.** Firestore in `us-east1` costs twice what it does in any other US region
  (`us-central1`, `us-west1`: $0.03 per 100,000 reads and $0.09 per 100,000 writes, against $0.06 and
  $0.18). It is chosen at install and can't be changed: a district moving out of `us-east1` installs in a
  new project.
- **Close the dashboard when you're done.** An open page refreshes every 30 seconds (it reads little,
  but not nothing), and a dashboard that has gone idle reads its records again when it is next opened.
- **`RETENTION_DAYS`** (35 by default, also in Settings → Policy): storage costs little. At 10,000
  mailboxes, about $0.50 a month for 35 days and $6–7 for a year (`docs/COSTS.md`); below 2,000 mailboxes
  35 days fit in Firestore's free GiB. So this is about privacy more than cost.
- **The dashboard is always on only from 10,000 watched mailboxes** (about $20 a month). Below that it
  starts when opened and stops after, at no cost; it then reads its saved copy of the records (0.6.249: one file in the
  private bucket `<project>-spruce-cache` that install.sh makes) and only the records changed since. Without one it reads
  today's records, and older ones when a page shows them.

To turn the alert off, set `BUDGET_ALERT=off`.

## Investigating an email in Google Workspace

Every recorded email shows its **Message-ID**, with a **Copy** button (Mail → Emails → open the email →
Details).
- In the Admin console, go to **Reporting → Email log search** and paste it into **Message ID**: you see
  every delivery of that email in the domain.
- Or use Google Admin's **security investigation tool**, where your edition has it: press **Investigate in Google
  Admin** (next to Copy). It copies the Message-ID and opens the tool in a new tab; there, choose **Gmail messages**,
  then **Message ID → Is**, paste and press **Search**. Google publishes no link that fills the search in, so the
  pasting is yours; your admin role needs access to the tool.
- In **Google Vault**, press **Copy for Vault** (next to Copy) and paste it into a Gmail search's terms: it
  copies `rfc822msgid:<Message-ID>`, which finds that email in every mailbox the search covers.
- For an email someone reported but the service didn't record: **Mail → Emails → Check an email**. Paste its
  original (in Gmail: ⋮ → Show original → Copy to clipboard). You see what the service would decide, and
  its Message-ID.

## Resources (Health → Resources, 0.6.146)

Each instance of the worker and the dashboard measures itself while it handles requests and keeps its last hour: CPU (its
share of the CPU Cloud Run gives it), memory (against the instance's limit), the JavaScript heap, and how late it answered
(a blocked or hanging instance answers late). The page draws the busiest instance's figures minute by minute and says when
a service is under strain:

- **The JavaScript thread busy 90% of the time or more for 5 minutes or more** (0.6.149): one thread runs every check of
  an instance, so it can be full while the CPU share looks half used (the rest of the CPU serves the AI model, picture
  reading and Node's own helpers). Emails wait for it. More instances share the work, as for CPU below; a smaller number of
  emails at once per instance (the worker's concurrency) helps too.
- **CPU at 90% or more for 5 minutes or more:** each instance is busy all the time and emails wait. More instances share
  the work: raise the most instances (Settings → Policy → Worker capacity, Save and apply; or `WORKER_MAX_INSTANCES` and
  `bash deploy/update.sh`), or give each instance more CPU
  (below). If it reaches the maximum number of instances, Cloud Run's page for spruce-worker shows the instance count at
  its limit.
- **Memory at 85% or more:** near 100% Cloud Run stops the instance ("Memory limit exceeded" in its logs) and its emails
  are retried. Give it more memory: Cloud Run → spruce-worker (or spruce-admin) → Edit and deploy new revision →
  Container → Memory (the worker has 1.5 GiB since 0.6.155; 2 GiB is the next step), and CPU beside it.
- **A delay of 1 s or more** (5 s or more: a hang): something blocked the instance; with high CPU it is the load, with low
  CPU one slow piece of work (the email's details, a large attachment). Health → Service status and the logs say more.

Settings → Update keeps a memory or CPU you set this way for the worker (it raises the worker only when it has less than
1.5 GiB); `bash deploy/install.sh` sets the worker back to 1.5 GiB and the dashboard to 2 GiB, so set it again after a reinstall. Only instances that ran in the last 15 minutes are
shown; a stopped instance (Cloud Run stops idle ones) drops off the page.

**Firestore reads** (0.6.194), below the services: the documents each service read, by the request it was serving and
the store method that read, counted as Firestore bills them, today and the last 7 days, the largest first. "No request"
is start-up and timers (caches refreshed in the background). Each instance adds its counts every 10 minutes and when it
stops, so the last minutes aren't in yet. The largest share is where reads (and money) can be saved; docs/COSTS.md has
the prices.

What 0.6.149 changed in the figures: CPU is measured against the CPU the instance has at that moment (Cloud Run's startup
boost gives an instance twice its CPU for its first seconds; until 0.6.149 an instance measured its whole life against the
boosted figure, so its CPU read half what it was). A late answer counts only as far as the instance used CPU meanwhile:
once its last request ends, Cloud Run stops giving it CPU and its timers wait ("frozen", in the export, not a hang). The
memory column says how much of it is outside the JavaScript heap (pictures being read, emails' raw bytes, the AI model's
buffers), and the page lists the slowest requests of the hour (their route, with no query or ID).

What 0.6.153 changed: a late answer counts only as far as the JavaScript thread itself was busy meanwhile (the CPU of the
other threads, such as garbage collection, the attachment readers and the AI model, no longer counts as a delay). The
JS thread column adds the time spent collecting garbage that minute (GC). The memory column splits what is outside the
JavaScript heap: buffers (pictures and emails being read; 0.6.149 to 0.6.152 counted part of them twice), the attachment
readers' heaps, and native memory (the AI model's runtime, the picture reader's, and memory freed but kept by the
allocator). The image now limits the allocator to two memory pools (`MALLOC_ARENA_MAX=2`), so memory a thread frees can
be used again by the others instead of the process holding more and more of it.

What 0.6.154 added: a new worker instance takes Gmail notifications gradually (4 at once in its first minute, 8 in its
second, 16 in its third and fourth, then 32: `PUSH_RAMP`, docs/DEPLOY.md); the others are answered "later" and Pub/Sub
delivers them again, usually to an instance already running. The Requests column counts them ("answered later").
What 0.6.253 changed: a new worker instance first reads the threat lists and the other shared settings, and checks one
made-up email from inside (at most a minute; the instance list shows how long, "ready in"); Cloud Run's startup probe
sends it no email until then, so the first emails no longer wait 30 to 40 seconds with it. A notification over the
ramp's limit waits up to 20 seconds for a place before it is answered "later" (every "later" makes Pub/Sub slow its
deliveries to every mailbox a little). Health → Performance → By hour shows the delays next to the worker's starts.
The picture reader (OCR) is stopped after each picture while an instance is over 75% of its memory, so its memory goes
back; the Memory column says when it was running.

What 0.6.155 changed: the image runs with jemalloc, a memory allocator that gives memory freed by the attachment
readers back to the system after a few seconds (glibc's kept it: a worker running for hours held 600 to 700 MB of
native memory and reached 96% of 1 GiB). The line under each service's name says which allocator its instances use. The
worker gets 1.5 GiB (1 GiB before), from Settings → Update as from install.sh; more memory set by hand is kept.

Since 0.6.150 a worker above 75% of its memory decodes one picture or file at a time instead of two, and keeps no idle
reader thread: it should stay further from its limit, at the cost of a little waiting for emails with pictures while it is
that full.

**Download JSON** (0.6.148; "Export (JSON)" before 0.6.232), at the top of the page, downloads what the page shows and every instance's own minutes as
stored: CPU, memory, heap, delays, requests, how many samples each minute holds (all, and those taken while it served a
request), the instance's revision and Node version, and where its CPU and memory limits were read from (the container's
cgroup, or the machine's when none was found: then the percentages are of the machine, not of what Cloud Run gives it).
Numbers only, nothing about any email.

## Performance (Health → Performance, 0.6.243)

Read from the day's counters (kept with the other statistics) and the emails' records, over the last 14 days (0.6.250:
or 7 or 35, the page's **Days**); nothing to set up. **Download JSON** (0.6.250) saves every number on the page with what
it was taken with (version, checks level, mode, period, how many emails each AI model judged): numbers (and, 0.6.292, the
threat lists' matched domains) only, to compare
periods or versions. **From arrival to verdict**: the time from Gmail receiving a new email (its `internalDate`) to the end of its
check, counted in bands (under 5 s, 15 s, 30 s, 1, 2, 5, 10, 30 min, 1 h, over 1 h). Over 5 minutes is usually a
backlog, a slow lookup or mail caught up after a gap. **Gmail trouble**: answers that didn't start in time, downloads that
stalled and busy answers (429/5xx), each tried again at once; checks that failed (tried again later) and emails given up
on (Activity → Errors and gaps). **Copies of district-wide email**: bodies kept for copies (0.6.252), bodies reused (0.6.241)
against headers read for nothing (a small extra request each; since 0.6.252 only for the next 25 emails after a body is
kept or a copy is found). **Threat lists**: emails a list or lookup matched, by its name in the signs, and
the reviewers' answers: a list with many false alarms is worth a look. (0.6.292) Under the table, each list's **domains it
matched** (the sender's domain, a link's site, or the server that delivered the email), false alarms first: which entries
cause the false alarms. Download JSON includes them (`lists[].domains`); only domains, never an address or a name. **Answers reused**: each lookup's answers from the
instance's memory or the shared store against those asked or computed fresh, counted only while email is checked.

## Cloud billing (Health → Cloud billing, 0.6.185)

The page shows what this project costs, from Google's App Optimize API (in Preview: Google charges nothing for it while it
is in Preview, and may change it before it is generally available). Once a day the hourly job asks for two reports on
this project, reads them when they are ready (a minute or so; at the latest the next hour) and deletes them; only the
totals are kept.

`install.sh` (from 0.6.185, `installLevel` 10) enables `appoptimize.googleapis.com` and grants the service account
`spruce-run`:

- **App Optimize Admin** (`roles/appoptimize.admin`): create, read and delete the reports;
- **Monitoring Viewer** (`roles/monitoring.viewer`): the CPU and memory figures;
- **Cloud Hub Operator** (`roles/cloudhub.operator`): `billing.resourceCosts.get`, each resource's cost, as Google's
  App Optimize guide names it.

If Google doesn't offer the API or a role, the install goes on and the page says what is missing. The figures are gross
(before committed-use and sustained-use discounts and credits, education credits too), so your invoice can be lower; they
arrive within about a day. Exact net figures are in the Cloud console (Billing → Reports).

## Ask the docs (Settings → Ask the docs, 0.6.272)

A box in the dashboard's menu where admins and moderators ask about the service in their own words. Off by default:
until an admin turns it on, the box isn't shown (0.6.276) and nothing is sent anywhere; Help and Settings have their own
search.

- **How it answers:** the question's words find the sections of this version's docs that fit it best (the Help docs,
  the changelog, the AI model's own docs); up to eight of them and the question go to **Gemini on Vertex AI, in your own
  Google Cloud project**, told to answer from them only and to name the sections it used. The answer shows those as
  links into Help. The service calls Vertex AI as itself: no key.
- **Cost limits:** a monthly limit in US dollars (5 by default) and, if you want, a daily one. The cost of each question
  is estimated from the tokens Gemini reports and the prices on the page. A question that could pass a limit is refused,
  and the box says so. Google's bill (Health → Cloud billing) is the real figure.
- **What a question costs:** about 8,000 tokens sent (the question and the doc sections) and a few hundred answered,
  reasoning included. With the default model, Gemini 3.5 Flash-Lite at the global endpoint ($0.30 per million tokens
  sent, $2.50 per million answered, Google's Vertex AI price list in December 2026, standard tier), that is about
  $0.003 to $0.004 a question: the $5 default monthly limit is roughly 1,200 to 1,600 questions. There is no free
  allowance for Gemini tokens on Vertex AI. Other choices, same list (sent / answered per million tokens): Gemini 3.1
  Flash-Lite $0.25 / $1.50 (a little cheaper, kept until May 2027 or later); Gemini 3.8 Flash $0.75 / $3.75 until
  December 31, 2026, then $1.50 / $7.50 (better answers, about three times the cost); Gemini 3.5 Flash $1.50 / $9.00. A
  regional location instead of `global` costs about 10% more for Gemini 3 and later. Google changes these: check
  [its price list](https://cloud.google.com/vertex-ai/generative-ai/pricing) and set the page's prices to the model you
  choose, or the limits are measured wrongly.
- **Turning it on:** Settings → Google Services → Ask the docs (Gemini) → Change…: tick On, set the limits, confirm with
  the project ID. Noted in Health → Activity.
- **What it needs:** `install.sh` (from 0.6.272, `installLevel` 15) enables `aiplatform.googleapis.com` and grants the
  service account `spruce-run` **Vertex AI User** (`roles/aiplatform.user`). Settings → Update can't install that: from
  Cloud Shell, `bash deploy/update.sh` (or `bash deploy/upgrade.sh` from an unzipped copy). If Google refuses, the box
  says why (a missing role, a model not offered in that location).
- **Model:** `gemini-3.5-flash-lite` at `global` by default (generally available since July 2026; Google keeps it until
  July 2027 or later). Google retires each model about a year after its release (Gemini 2.5 Flash on October 20, 2026):
  when the box says the model isn't found, choose the successor Google's
  [model lifecycle page](https://cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions) names, with its
  prices.
- **What is kept:** nothing of the questions or answers; only the month's and the day's counts, tokens and estimated
  cost. Nothing about any email is sent ([PRIVACY.md](PRIVACY.md), "What is sent elsewhere").

## Troubleshooting

**An alert email:** each alert's message says what happened, what it means for mail and what to do;
[docs/ALERTS.md](ALERTS.md) explains every one, with more detail. Two that are easy to misread:
- **"The service fell behind on N mailboxes"** (or on one mailbox): Gmail's list of what changed in a
  mailbox ran out (it keeps about a week) before the service read it, so the service started again and is
  checking the mail still in the Inbox. Mail that arrived meanwhile reached the Inbox before it was checked.
  Once in a while is normal (after an outage); the alert comes only when it happens often: 10 times in 24
  hours across the organization, or 3 times in 7 days for one mailbox (`GAPS_ALERT_DAY`,
  `GAPS_ALERT_MAILBOX`).
- **"Gmail refused the service"**: usually the domain-wide delegation was removed or changed; until it is
  back, new mail isn't checked.

- **Start with Health → Service status** in the dashboard. In Cloud Shell, `bash deploy/doctor.sh` checks the
  rest (the subscription, Gmail's permission to publish, the jobs, the alert policies, recent errors)
  and says what to run.

- **"Gmail couldn't be allowed to publish" (step 5/9).** An organization policy, *Domain restricted
  sharing* (`iam.allowedPolicyMemberDomains`), allows only your own domain's accounts. Gmail's
  notifications come from Google's own `gmail-api-push@system.gserviceaccount.com`.
  1. An organization admin opens **IAM & Admin → Organization policies → Domain restricted sharing**
     for this project only.
  2. They choose **Manage policy → Override parent's policy**, and allow all.
  3. Run `install.sh` again.

  The exception covers this project alone.
- **Recent activity: "Couldn't read who is in the pilot …".** Check, in this order:
  1. the group address in `PILOT_GROUP`;
  2. the `SPRUCE group reader` role (Admin API privileges → Groups → Read) and that it's assigned to
     `DIRECTORY_ADMIN`;
  3. the delegation entry's second scope.

  Then rerun the job from step 7.
- **Fewer mailboxes watched than people in the group.** Read the latest "Watching … mailboxes" line in
  Recent activity. It says what was left out:
  - **not active:** suspended or archived accounts are never watched;
  - **outside your domains:** the address's domain isn't in `ORG_DOMAINS` (it must match exactly). If
    it's one of yours, add it to `ORG_DOMAINS` in `deploy/settings.env` and run `install.sh` again;
  - **an "all users in the organization" entry:** it isn't expanded. Add the people, or a group of
    them, instead;
  - **couldn't be watched:** an error for that mailbox is listed too, usually an account without Gmail.

  No "Watching" line at all after you run the job means the job didn't reach the service: look for
  `tasks/renew-watches` in the worker's log.
- **A mailbox that gets mail shows "None yet" under Last notification** (Settings): Gmail isn't
  notifying the service about it. Run `install.sh` again: step 5 lets Gmail publish to the topic, and
  step 9 starts the watches again.
- **"Alerts couldn't be set up from here" (step 9/9).** The alerts still show on the dashboard (Today,
  Health → Activity). Setting them up needs the Monitoring Editor role, or Owner, on the project. Run `install.sh`
  again with it.
- **No alert emails arrive.** The address in `ALERT_EMAIL` (or the admin group) must accept email from
  outside the domain: alerts come from Google Cloud (`alerting-noreply@google.com`). For a group, allow
  external senders, or put a person's address in `ALERT_EMAIL`.
- **Recent activity: "A message couldn't be checked (try 1 of 3 …)".** A Gmail or Firestore error. It is
  tried again within a few minutes, up to 3 times; nothing needs doing unless the same message ends in
  "after 3 tries", which is then left where it is (the reason follows the colon). Before 0.6.239, many of these
  ending in "The operation was aborted due to timeout" were large emails whose download outlasted the first try's 8
  seconds; since then a download has 20 seconds of its own and is tried again at once if it stalls.
- **Recent activity: "Couldn't watch …'s mailbox".**
  - That account may have no Gmail (no license, or Gmail turned off for it).
  - Or the delegation entry lacks `gmail.modify`.
  - Or (it says "Only one user push notification client allowed per developer") another watch from the same Google
    Cloud project held the mailbox: an older installation with another topic, a second copy of the service, or another
    tool in the project. Since 0.6.57 the service stops that watch and watches the mailbox again by itself ("Took over
    watching …'s mailbox" in Activity); if that appears again every day, two installations are taking the same
    mailboxes from each other: remove the other one (its `deploy/stop.sh`, or delete it).
- **"Identity-Aware Proxy could not be set up from here" (step 8/9).** The dashboard stays closed to
  everyone until you finish it in the console:
  1. Open **Cloud Run → spruce-admin → Security** and tick **Identity-Aware Proxy (IAP)**. Only on
     `spruce-admin`, **never on `spruce-worker`**: Gmail's notifications and the daily jobs can't sign
     in through IAP, so nothing would reach the worker (see "The jobs and notifications are refused").
  2. In **Security → Identity-Aware Proxy**, give the admin group (or each admin) and, if you use one, the
     moderator group (`MODERATOR_GROUP`) the **IAP-secured Web App User** role on `spruce-admin`.

  IAP needs the project to be inside your Google Cloud organization.
- **The jobs and notifications are refused.** `install.sh` stops with "spruce-renew-watches couldn't
  reach the worker (UNAUTHENTICATED … 401)". Or Settings → Mailboxes says the group's last read
  "didn't reach the service", or shows a "Watch renews by" date that doesn't move after a re-read and an
  old "Last notification".
  - **Identity-Aware Proxy is on for `spruce-worker`.** This is the usual cause. `install.sh` turns it
    off there (from 0.2.11). By hand:

    ```bash
    gcloud beta run services update spruce-worker --region=REGION --no-iap
    ```

  - **Otherwise:** `gcloud run services get-iam-policy spruce-worker --region=REGION` must list
    `spruce-invoker` with `roles/run.invoker`. Run `install.sh` again to add it.

  Gmail's notifications refused meanwhile are delivered again by Pub/Sub (it keeps them 7 days), so the
  mail in between is checked once they get through.
- **The dashboard says you are not an administrator or moderator.** IAP let you in, but you aren't in
  `ADMIN_GROUP`, `ADMIN_EMAILS` or `MODERATOR_GROUP`.
  - Someone just added to the group gets in within a minute.
  - Accounts outside your domain never get in through the group.
- **"Couldn't check the admin group"** (or the moderator group). Check:
  - the group address in `ADMIN_GROUP` (or `MODERATOR_GROUP`);
  - the directory admin's **Groups → Read** role;
  - the delegation entry's second scope (the same ones the pilot group needs).
- **Firestore: unsupported location.** Pick another `REGION` that Firestore supports (for example
  `us-east1` or `us-central1`), then run `install.sh` again.
- **Step 6/9: "dial tcp …:443: connect: connection refused"** after `The push refers to repository`.
  Docker in Cloud Shell couldn't reach Artifact Registry. This is a Cloud Shell network problem, not
  your settings. The installer goes on with Cloud Build by itself. Versions before 0.2.7 stopped here.
- **Step 6/9: Cloud Build fails.** Its log is printed above the message.
  - **A permission error about `spruce-build`** right after it was created: new permissions take a
    minute or two to apply. Run `install.sh` again.
  - **A region error:** Cloud Build runs in `REGION`. Pick a region it supports, for example `us-central1`.
