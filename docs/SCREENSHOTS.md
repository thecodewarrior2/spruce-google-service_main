# Dashboard screenshots

Every screen of the dashboard, in demo mode: **all made-up data** (the `maple-schools.example` district, its people and
its email). The dashboard is open only to the admins in `ADMIN_EMAILS`, behind Identity-Aware Proxy; these show what they see.
[DASHBOARD.md](DASHBOARD.md) and [HOW-IT-DECIDES.md](HOW-IT-DECIDES.md) explain what each part means.

Taken at 1280 × 800 (the top of each page), the phone at 390 × 844. To take them again after a dashboard change:
`npm run demo` in one terminal, then `node tools/screenshots.js` (it needs Playwright, which the service itself doesn't).
They are for this documentation only, not part of the service's image (`.dockerignore`).

## Today and Review

### Today

![Today, in demo mode with made-up data](images/screens/today.png)

### Review

![Review, in demo mode with made-up data](images/screens/review.png)

## Mail

### Mail → Emails

![Mail → Emails, in demo mode with made-up data](images/screens/mail-emails.png)

### Mail → one email

![Mail → one email, in demo mode with made-up data](images/screens/mail-email.png)

### Mail → Check an email

![Mail → Check an email, in demo mode with made-up data](images/screens/mail-check.png)

### Mail → Campaigns

![Mail → Campaigns, in demo mode with made-up data](images/screens/mail-campaigns.png)

### Mail → Found later

![Mail → Found later, in demo mode with made-up data](images/screens/mail-found-later.png)

### Mail → People

![Mail → People, in demo mode with made-up data](images/screens/mail-people.png)

## Health

### Health → Service status

![Health → Service status, in demo mode with made-up data](images/screens/health-status.png)

### Health → Resources

![Health → Resources, in demo mode with made-up data](images/screens/health-resources.png)

### Health → Cloud billing

![Health → Cloud billing, in demo mode with made-up data](images/screens/health-billing.png)

### Health → Activity

![Health → Activity, in demo mode with made-up data](images/screens/health-activity.png)

### Health → Ready for Enforce?

![Health → Ready for Enforce?, in demo mode with made-up data](images/screens/health-readiness.png)

### Health → Model health

![Health → Model health, in demo mode with made-up data](images/screens/health-model.png)

### Health → Statistics

![Health → Statistics, in demo mode with made-up data](images/screens/health-statistics.png)

### Health → DMARC & reputation

![Health → DMARC & reputation, in demo mode with made-up data](images/screens/health-dmarc.png)

### Health → Proposed weights

![Health → Proposed weights, in demo mode with made-up data](images/screens/health-weights.png)

### Health → Combined score

![Health → Combined score, in demo mode with made-up data](images/screens/health-combined.png)

### Health → Retraining examples

![Health → Retraining examples, in demo mode with made-up data](images/screens/health-retraining-examples.png)

## Settings

### Settings → Overview

![Settings → Overview, in demo mode with made-up data](images/screens/settings-overview.png)

### Settings → Policy

![Settings → Policy, in demo mode with made-up data](images/screens/settings-policy.png)

### Settings → Sender lists

![Settings → Sender lists, in demo mode with made-up data](images/screens/settings-sender-lists.png)

### Settings → Look-alikes

![Settings → Look-alikes, in demo mode with made-up data](images/screens/settings-lookalikes.png)

### Settings → Threat feeds

![Settings → Threat feeds, in demo mode with made-up data](images/screens/settings-threat-feeds.png)

### Settings → Google Classroom

![Settings → Google Classroom, in demo mode with made-up data](images/screens/settings-classroom.png)

### Settings → Staff reports & clicks

![Settings → Staff reports & clicks, in demo mode with made-up data](images/screens/settings-staff-reports.png)

### Settings → Google Safe Browsing

![Settings → Google Safe Browsing, in demo mode with made-up data](images/screens/settings-safe-browsing.png)

### Settings → Mailboxes

![Settings → Mailboxes, in demo mode with made-up data](images/screens/settings-mailboxes.png)

### Settings → Weekly summary

![Settings → Weekly summary, in demo mode with made-up data](images/screens/settings-weekly-summary.png)

### Settings → Human Risk Management

![Settings → Human Risk Management, in demo mode with made-up data](images/screens/settings-human-risk.png)

### Settings → Backup & retraining

![Settings → Backup & retraining, in demo mode with made-up data](images/screens/settings-backup.png)

### Settings → Update

![Settings → Update, in demo mode with made-up data](images/screens/settings-update.png)

### Settings → About

![Settings → About, in demo mode with made-up data](images/screens/settings-about.png)

## Help

### Help → How it works

![Help → How it works, in demo mode with made-up data](images/screens/help.png)

## On a phone

### Today, on a phone

![Today, on a phone, in demo mode with made-up data](images/screens/phone-today.png)
