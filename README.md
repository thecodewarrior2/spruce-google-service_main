# S.P.R.U.C.E Mail Protection Service for Google Workspace

**Phishing and spam protection for a school district's Gmail, running in your own Google Cloud project.**
Every new email is checked by rule checks and a small AI model; suspicious mail is moved to Spam (or, in monitor mode,
only recorded), and an admin dashboard shows what was found, why, and lets IT answer, release or move mail.

**Two repositories.** `spruce-google-service_testing` is where it's developed and tested.
`spruce-google-service_main` holds only the versions the maintainer has tried and approved, each copied there
unchanged. Which one you're reading: the repository's name on GitHub, or `git remote get-url origin`.
The version is in `package.json` and `CHANGELOG.md`.

![The dashboard's Today page, in demo mode with made-up data](docs/images/screens/today.png)

## Start here

| I want to… | Read |
|---|---|
| Install it and get to enforce mode, step by step | [Quickstart](docs/QUICKSTART.md) |
| See everything it does, in one list | [Features](docs/FEATURES.md) |
| Understand how an email is judged | [How it works](docs/HOW-IT-WORKS.md) · [How it decides (diagrams)](docs/HOW-IT-DECIDES.md) · [Signals and rules](docs/SIGNALS.md) |
| Learn the dashboard, page by page | [The dashboard](docs/DASHBOARD.md) · [Screenshots](docs/SCREENSHOTS.md) |
| Know what it reads, keeps and sends | [Privacy](docs/PRIVACY.md) |

## What it does

- **Checks every new email** in the watched mailboxes as it arrives: the sender and Gmail's own DMARC, SPF and DKIM
  results, links (with threat lists, Cloudflare Security, Google Safe Browsing and more), attachments and QR codes,
  look-alike domains, impersonated colleagues and brands, callback scams, and the **phish-tiny** AI model's phishing
  and spam scores.
- **Moves what is clearly phishing or spam to Spam**, or with Send to Trash (off by default) to the Trash; marks the
  doubtful ones for **Review** and lists promotional mail apart. Nothing is ever withheld: every email reaches its
  reader's mailbox first.
- **An admin dashboard** behind Identity-Aware Proxy: Today, Review, Mail (every email, campaigns, mail found later,
  mail readers moved back), Health (service status, model health, statistics, readiness for enforce mode) and Settings.
  Moderators can review mail but never change settings.
- **Learns from your answers:** Safe, Phishing and Spam answers cover near copies, build sender lists and known
  phone numbers, and can be exported to retrain the model.
- **Alerts by email** when something needs an admin: a brake, a paused campaign, a staff account that may be taken
  over, a failed job.

## Safe by default

| Default | Why |
|---|---|
| **Monitor mode**: records, moves nothing, until you switch to enforce mode | Measure false alarms first ([Ready for Enforce?](docs/DASHBOARD.md#health)) |
| **The AI score alone never moves mail from inside** your organization | A staff email is only moved when the rule checks flag it |
| **Allowlisted senders are never moved**, and only when Gmail's DMARC check passed | A forged address is judged like any outside mail |
| **Brakes**: a campaign on weak evidence pauses after 25 copies; a domain-wide brake stops a misfire | Clear phishing is never paused |
| **Every move can be undone**, by an admin or by the reader | A reader's move back is listed under Mail → Moved back |
| **No email bodies stored**; no service-account key files; Pub/Sub and Scheduler calls need verified OIDC tokens | [Privacy](docs/PRIVACY.md) |

## How it works

![Decision map: an email arrives; phishing-training mail is let through; the rule checks and the AI score it; then in order: a confirmed Trusted sender is left alone, a move rule moves it as phishing, a spam rule moves it as spam, a suspicious sign keeps it in the Inbox for Review, confirmed marketing goes to Review's Promotional list, and anything else is safe.](docs/images/decision-map.svg)

1. **Gmail notifies** the service (Pub/Sub) of each new message in a watched mailbox.
2. **The worker reads it** through the Gmail API (domain-wide delegation, no key file) and runs the checks and the AI
   model inside your project: [Signals and rules](docs/SIGNALS.md).
3. **The policy decides**: leave it, mark it for Review, or move it, under the mode, the brakes and your settings.
4. **The dashboard** shows each decision and why, and lets admins answer. The full story:
   [How it works](docs/HOW-IT-WORKS.md).

The checks began as the S.P.R.U.C.E+ browser extension's and are this project's own code since 0.4.0
(`vendor/spruce/`). The AI model comes from **TinyPhishLLM**, its own public repository: each version pins one commit
and every file's SHA-256 (`vendor/spruce/VENDOR.json`), and every build downloads and checks it
(`tools/fetch-model.js`); the model's files are not in this repository. It runs in ONNX Runtime
(`src/engine/model.js`).

## All documentation

| Getting started | Running it | Understanding it | Reference |
|---|---|---|---|
| [Quickstart](docs/QUICKSTART.md) | [Alerts](docs/ALERTS.md) | [How it works](docs/HOW-IT-WORKS.md) | [Settings (environment variables)](docs/DEPLOY.md) |
| [Install, upgrade & troubleshooting](docs/INSTALL.md) | [The dashboard](docs/DASHBOARD.md) | [How it decides](docs/HOW-IT-DECIDES.md) | [Architecture](docs/ARCHITECTURE.md) |
| [Google Workspace settings](docs/WORKSPACE.md) | [Retraining the model](docs/RETRAINING.md) | [Signals and rules](docs/SIGNALS.md) | [Scaling](docs/SCALING.md) |
| [Costs](docs/COSTS.md) | [Screenshots](docs/SCREENSHOTS.md) | [Features](docs/FEATURES.md) | [Changelog](CHANGELOG.md) |
| [Privacy](docs/PRIVACY.md) | [Classic dashboard rollback](docs/DASHBOARD-ROLLBACK.md) | [Roadmap](docs/ROADMAP.md) | [Rules for contributors](CLAUDE.md) |

The dashboard's **Help** shows the installed version's own copy of these docs, with a search box that finds the section
holding every word you type (Settings has one too). (0.6.272) A box in the menu answers questions from these docs
with Gemini, when an admin turns on Settings → Ask the docs (off by default, with a monthly cost limit).

## Install

In Cloud Shell, in your own Google Cloud project, from the unpacked release zip, with a Google Workspace super admin at
hand: copy `deploy/settings.example.env` to `deploy/settings.env`, fill in your project, domains and pilot group, then:

```bash
bash deploy/install.sh
```
 Every step, the Workspace
side included: [Quickstart](docs/QUICKSTART.md); in depth: [INSTALL.md](docs/INSTALL.md). Later versions install from
the dashboard (Settings → Update) or with `bash deploy/update.sh`.

## Credits & license

**S.P.R.U.C.E Mail Protection Service** grew from the S.P.R.U.C.E+ browser extension (Spam & Phishing Risk URL Checker
Extension+). Lead developer and author: the S.P.R.U.C.E+ project
([thecodewarrior2](https://github.com/thecodewarrior2)); design, code, review and security hardening of the service:
Claude (Anthropic). It is built on open-source libraries, each used under its own license (ONNX Runtime, pdf.js, jsQR,
fflate, mailparser and Google Cloud's client libraries; the full list is on the dashboard's **Help → Credits &
license**). The service's own code has no open-source license yet (`UNLICENSED` in `package.json`); its third-party
components keep their own licenses. Provided as is, as a best-effort layer of protection, without any warranty: it works with your Google
Workspace's own email security and your people's care, never instead of them.

S.P.R.U.C.E is free, with no ads and no tracking. Donations support its development:

<a href="https://www.paypal.com/donate/?hosted_button_id=NA8SK5RBLWGW6"><img src="docs/images/donate-qr.svg" width="140" height="140" alt="QR code: donate to S.P.R.U.C.E with PayPal"></a>

**[♥ Donate with PayPal](https://www.paypal.com/donate/?hosted_button_id=NA8SK5RBLWGW6)**, or scan the code with your
phone's camera.

## Development

All work happens in `spruce-google-service_testing`; `CLAUDE.md` holds the rules (tests before every push, made-up data
only, a version and changelog entry for every behavior change, the checks level). The data in this repository is always
made up: the `maple-schools.example` district.

### Try it locally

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

### Dependency updates

Dependabot proposes **security fixes** for the npm packages as pull requests on
`spruce-google-service_testing`. GitHub runs the tests and `npm audit` on each one (`.github/workflows/test.yml`).
A fix reaches the product like any change: merged in `spruce-google-service_testing`, installed, tried, then
approved for `spruce-google-service_main`.

- **Turn on** Settings → Code security → **Dependabot security updates** in `spruce-google-service_testing`.
- **Leave it off** in `spruce-google-service_main`. Nothing changes there except approved releases.
- **Routine version updates are off** (`.github/dependabot.yml`). The file is copied unchanged into
  `spruce-google-service_main` with each release, so they would open pull requests there too.

## Repository layout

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
| `deploy/` | `install.sh`, `update.sh`, `upgrade.sh`, `rollback.sh`, `stop.sh`, `doctor.sh` and `clear-data.sh` (Cloud Shell), `dashboard-policy.sh` (theirs), `cloud-update.sh` (Settings → Update's Cloud Build), `set-releases-token.sh` (a private release repository's token, 0.6.247), sourced by the others: `repos.sh` (the two repositories an installation downloads from, 0.6.9) and `worker-scale.sh` (the worker's capacity, 0.6.261); `settings.example.env` |
| `.githooks/` | `pre-commit`, `commit-msg`, `pre-push`: the personal-information check (`tools/pii-check.js`) on every commit and push; `npm install` turns them on (`core.hooksPath`) |
| `.github/` | Dependabot (`dependabot.yml`: security fixes as pull requests) and the tests on every pull request (`workflows/test.yml`) |
| `tools/` | `build-mockup.js`, `release.js` (the install zip); `sync-model.js` (pins a model of TinyPhishLLM), `fetch-model.js` (downloads it: the image build and `npm test` run it); `checks-level.js` (records a raised or cosmetic checks level); `pii-check.js`, `pii-allow.txt` and `pii-names.txt` (refuses personal information, people's names included, before every commit and push: CLAUDE.md, `npm run pii` for the whole repository); for retraining: `check-training-file.js`, `split-examples.js`, `score-examples.js` |
| `ui-classic/` | the classic dashboard (0.5.74, before the 0.6.0 redesign), kept to put back: not served (`docs/DASHBOARD-ROLLBACK.md`) |
| `vendor/spruce/` | The checks and the code that runs the model (this project's own since 0.4.0; they began as the extension's); `VENDOR.json` says from which commits, and pins the model (`modelSource`); `models/phish-tiny/` is where `fetch-model.js` puts the model (not committed) |
