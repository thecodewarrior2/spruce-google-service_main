# Quickstart

The shortest path from nothing to a working pilot, then to protecting mail, and what to look at each day. Each step links
to the full guide; this page leaves out the options. Plan on about 45 minutes for the install and 2 to 4 weeks of
monitor mode before you move mail.

**What it does, in one paragraph.** S.P.R.U.C.E Mail Protection Service runs in your own Google Cloud project. It reads
each new email that reaches a watched Inbox (Gmail API, domain-wide delegation), judges it with rule checks and a small AI
model, and moves phishing and spam to the reader's Spam folder, or, in **monitor mode** (the default), only records what it
would have moved. Nothing is ever deleted or withheld: every email reaches its mailbox first. An admin dashboard shows
what was found and why, and lets you answer, release or move mail. The full picture: [How it works](HOW-IT-WORKS.md); every
signal it uses: [SIGNALS.md](SIGNALS.md); every feature: [FEATURES.md](FEATURES.md).

## Before you start

- **Approval** from your district to read the pilot members' mail ([PRIVACY.md](PRIVACY.md) explains what is kept: never
  email bodies).
- A Google Workspace **super admin** account, and permission to create a Google Cloud project **with billing linked** (a
  pilot normally costs nothing: [COSTS.md](COSTS.md)).
- The release zip, `spruce-mail-protection-<version>.zip` (from the release repository, or your maintainer).

## 1. Admin console (about 10 minutes)

Full steps: [INSTALL.md §1 and §2](INSTALL.md#1-the-pilot-security-group-admin-console).

1. Create three **security groups** (Directory → Groups, label **Security**):
   - `spruce-pilot@yourdomain`: the mailboxes to watch. Start with yourself and two or three IT staff.
   - `spruce-admins@yourdomain`: who may open the dashboard. Keep it small.
   - `spruce-moderators@yourdomain` (optional, may stay empty): who may review mail but never see Settings or Health.
2. Make a **directory admin**: a role `SPRUCE group reader` with only **Groups → Read**, assigned to a new user such as
   `spruce-directory@yourdomain` that nobody signs in with. The service acts as it to read who is in the groups
   (INSTALL.md §2).

## 2. Google Cloud project (about 5 minutes)

1. [console.cloud.google.com](https://console.cloud.google.com) → **New project** (for example `spruce-mail-test`).
2. Link a **billing account**. Write down the **project ID**.

## 3. Install from Cloud Shell (about 25 minutes)

Full steps: [INSTALL.md §4 and §5](INSTALL.md#4-upload-and-configure-cloud-shell).

1. Open **Cloud Shell** (`>_`, top right) with the project selected, and **⋮ → Upload** the release zip.
2. Unpack it and make your settings file:

   ```bash
   unzip spruce-mail-protection-<version>.zip
   ```

   ```bash
   cd spruce-mail-protection-<version>
   ```

   ```bash
   cp deploy/settings.example.env deploy/settings.env
   ```

   ```bash
   nano deploy/settings.env
   ```

3. Fill in at least: `PROJECT` (the project ID), `REGION` (`us-central1` or `us-west1`; not `us-east1`), `ORG_DOMAINS`,
   `PILOT_GROUP`, `DIRECTORY_ADMIN`, `ADMIN_GROUP`, and `TIME_ZONE` (for example `America/New_York`). Leave `MODE` as
   `monitor`. Every other setting: [DEPLOY.md](DEPLOY.md).
4. Run the installer:

   ```bash
   bash deploy/install.sh
   ```

5. At **step 4/9** it shows a **Client ID**. In the Admin console: **Security → Access and data control → API controls →
   Manage Domain Wide Delegation → Add new**, paste the Client ID and these scopes as one line, then **Authorize** and press
   Enter in Cloud Shell:

   ```
   https://www.googleapis.com/auth/gmail.modify,https://www.googleapis.com/auth/admin.directory.group.member.readonly
   ```

   (Add `,https://www.googleapis.com/auth/admin.directory.user.readonly` for the colleague-name check: INSTALL.md §2.)
6. It ends by printing the **dashboard address**.

## 4. Check that it works (about 5 minutes)

Full steps: [INSTALL.md §6](INSTALL.md#6-check-that-it-works).

1. Open the dashboard address as a member of the admin group (the first sign-in can take a few minutes).
2. **Settings → Mailboxes** lists the pilot members, each with when Gmail last notified the service.
3. From an account outside your domain, send a pilot member an email containing `http://malware.testcategory.com/`
   (Cloudflare's own test address). Within a minute it shows in **Mail → Emails** as **Would be moved** (monitor mode: it
   stays in the Inbox).

If something is missing: [INSTALL.md, Troubleshooting](INSTALL.md#troubleshooting).

## 5. Monitor mode: the first weeks

Nothing is moved; the service records what it would do. Each day or two:

- **Today**: the overview, and anything that needs you (a brake, an alert, an email found later).
- **Review**: answer what the service flagged: **Phishing**, **Spam**, **Safe (false alarm)** or **Not sure** (keyboard:
  P, S, F, I). Your answers measure its accuracy and teach it which senders and numbers are fine.
- Widen the pilot by adding people to the pilot group (applies daily, or at once from Settings → Mailboxes), up to the
  whole domain when you're ready (Settings → Mailboxes).

Optional extras, each off by default: Google Safe Browsing, Spamhaus and abuse.ch, user reports, link clicks, the weekly
summary, Gmail labels (INSTALL.md §2 and [DASHBOARD.md](DASHBOARD.md)).

## 6. Switch to enforce mode

1. **Health → Ready for Enforce?** checks whether monitor mode has shown enough: time in monitor mode, emails reviewed, false
   alarms, staff mail failing DMARC, the busiest hour against the brake, and that notifications arrive.
2. **Settings → Policy → Enforce**, with the project ID and **I agree**. It applies within 30 seconds.
3. Keep the safety defaults: the AI alone never moves mail from inside your organization, allowlisted senders are never
   moved, and the **brake** stops moving if far more mail than usual is being moved (keep it on for at least 60 days of
   enforce mode).

Going back is the same form: **Monitor**. Every move can be undone from the dashboard, and a reader who moves an email back
out of Spam keeps it.

## 7. Day to day in enforce mode

- **Review** and **Mail → Moved back** (the emails readers took back out of Spam: check the risky ones first; answering
  Phishing moves one back to Spam).
- **Mail → Campaigns** when a campaign is held for your decision, and **Mail → Found later** for mail found to be phishing
  after it was delivered.
- **Alerts** come by email to the admin group ([ALERTS.md](ALERTS.md) says what each one means and what to do).
- **Updates**: Settings → Update installs a newer approved version from the dashboard when it needs no new setup; otherwise
  run `install.sh` again from Cloud Shell ([INSTALL.md, Upgrading](INSTALL.md#upgrading-to-a-new-version)).

## Where to read more

| You want | Read |
|---|---|
| Every feature in one list | [FEATURES.md](FEATURES.md) |
| Every signal and rule, with its weight | [SIGNALS.md](SIGNALS.md) |
| How a score becomes a decision | [HOW-IT-DECIDES.md](HOW-IT-DECIDES.md) |
| The full install, upgrades, troubleshooting | [INSTALL.md](INSTALL.md) |
| Every setting | [DEPLOY.md](DEPLOY.md) |
| What each alert means | [ALERTS.md](ALERTS.md) |
| What is stored, and for how long | [PRIVACY.md](PRIVACY.md) |
| Costs and scaling | [COSTS.md](COSTS.md), [SCALING.md](SCALING.md) |
| How it is built | [ARCHITECTURE.md](ARCHITECTURE.md) |
