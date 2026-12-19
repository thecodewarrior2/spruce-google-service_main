# Deploying

**For a test limited to one security group, use `docs/INSTALL.md`:** `deploy/install.sh` does every step
below from Cloud Shell. This page explains the pieces, for doing it by hand or changing it.

Everything runs in **your own Google Cloud project**, ideally one created for this service, in your
Workspace organization. Commands use `gcloud`. Replace the placeholders in capitals:
- `PROJECT`: the project ID;
- `REGION`: for example `us-east1`;
- `ORG`: your email domain;
- `WORKER_URL`: the worker service's URL, shown after its deploy.

Google renames console pages and flags now and then. Where a step says "check", look it up in
Google's current documentation.

## 0. Before you start

- **Approval:** your district's approval (privacy and legal review, see `docs/PRIVACY.md`) for a
  service that reads staff and student mail.
- **Pilot:** who is watched. Choose one or more:
  - a **security group** (`PILOT_GROUP`; the easiest to grow and shrink, and groups inside it count);
  - an organizational unit, such as `/Staff/IT Pilot` (`PILOT_OU`);
  - a list of addresses (`PILOT_USERS`).

  Start with the IT team's own mailboxes.
- **Directory admin:** a dedicated admin account the service acts as to read who is in the pilot. Give
  it a custom admin role with only what it needs, under **Admin API privileges**:
  - **Groups → Read** for a group;
  - **Users → Read** for a unit.

## 1. Project and APIs

```bash
gcloud config set project PROJECT
```

```bash
gcloud services enable gmail.googleapis.com admin.googleapis.com pubsub.googleapis.com run.googleapis.com firestore.googleapis.com iamcredentials.googleapis.com cloudscheduler.googleapis.com iap.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
```

```bash
gcloud firestore databases create --location=REGION
```

### Optional: Google Safe Browsing (off by default)

The service works fully without it. From 0.5.23 an admin adds its API key and turns it on in the dashboard,
**Settings → Google Safe Browsing**, which also lists what it adds and the steps to get a key. `install.sh` sets up
what that needs:
- the Secret Manager and Safe Browsing APIs;
- the secrets `spruce-safe-browsing-key`, from 0.5.37 `spruce-spamhaus-key` and `spruce-abusech-key`, from 0.6.132 `spruce-lumu-key` from 0.6.199 `spruce-ftc-key` and from 0.6.210 `spruce-otx-key` (each empty until an admin saves a key), and on those secrets only, for
  `spruce-run`: `roles/secretmanager.secretAccessor`, `roles/secretmanager.secretVersionAdder` and
  `roles/secretmanager.secretVersionManager`;
- `SAFE_BROWSING_SECRET=projects/PROJECT/secrets/spruce-safe-browsing-key`, `SPAMHAUS_SECRET=…/spruce-spamhaus-key` and
  `ABUSECH_SECRET=…/spruce-abusech-key`, `LUMU_SECRET=…/spruce-lumu-key`, `FTC_SECRET=…/spruce-ftc-key`, `OTX_SECRET=…/spruce-otx-key` on both services; (0.6.247) `RELEASES_TOKEN_SECRET=…/spruce-releases-token`, which `spruce-updater` may read too (the update's download from a private release repository).

The key is tried with Google before it is saved, kept only in Secret Manager, and never shown again. To make
a key from Cloud Shell instead of the console (paste what it prints on Settings → Google Safe Browsing):

```bash
gcloud services api-keys create --display-name="SPRUCE Safe Browsing" --api-target=service=safebrowsing.googleapis.com
```

Safe Browsing's Lookup API is for non-commercial use. A district's own protection fits; check Google's
terms, or use the Web Risk API otherwise. Its daily quota shows in the Cloud console (APIs & Services →
Safe Browsing API → Quotas). The worker sends up to 500 links per request and remembers answers, and a
link the quota leaves unchecked is "not checked", never "safe". (0.6.139) Once Google says the quota is used up,
nothing is asked of it until the quota resets (midnight Pacific time).

## 2. Service accounts (no keys, ever)

The project uses three service accounts:
- `spruce-run`: what the Cloud Run services run as.
- `spruce-delegate`: the account with domain-wide delegation. Nothing runs as it: `spruce-run` asks
  IAM to sign for it, so **no key file exists**.
- `spruce-invoker`: what Pub/Sub and Cloud Scheduler use to call the worker.

`deploy/install.sh` adds a fourth, `spruce-build`, with the **Cloud Build Service Account** role
(`roles/cloudbuild.builds.builder`). Cloud Build runs as it when the installer builds the image there,
instead of the project's default build account, whose roles differ between projects. It never touches
mail. (`gcloud run deploy --source`, below, uses the default build account.)

It also adds a fifth, `spruce-updater`, for the dashboard's Settings → Update (see "Updating from the
dashboard" below). It never touches mail either.

```bash
gcloud iam service-accounts create spruce-run --display-name="SPRUCE Mail Protection Service (Cloud Run)"
```

```bash
gcloud iam service-accounts create spruce-delegate --display-name="SPRUCE Mail Protection Service (Gmail delegation)"
```

```bash
gcloud iam service-accounts create spruce-invoker --display-name="SPRUCE Mail Protection Service (Pub/Sub and Scheduler)"
```

```bash
gcloud iam service-accounts add-iam-policy-binding spruce-delegate@PROJECT.iam.gserviceaccount.com --member=serviceAccount:spruce-run@PROJECT.iam.gserviceaccount.com --role=roles/iam.serviceAccountTokenCreator
```

```bash
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:spruce-run@PROJECT.iam.gserviceaccount.com --role=roles/datastore.user
```

For the dashboard's Health → Service status: read the worker's Cloud Run settings (Identity-Aware Proxy, who may call
it, its build).

```bash
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:spruce-run@PROJECT.iam.gserviceaccount.com --role=roles/run.viewer
```

For the dashboard's "Read the directory again now": run the re-read job, and read when it last ran.

```bash
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:spruce-run@PROJECT.iam.gserviceaccount.com --role=roles/cloudscheduler.jobRunner
```

```bash
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:spruce-run@PROJECT.iam.gserviceaccount.com --role=roles/cloudscheduler.viewer
```

Consider an organization policy that forbids key creation for service accounts in this project
(`iam.disableServiceAccountKeyCreation`).

## 3. Domain-wide delegation (Workspace Admin console)

1. Get the delegate's client ID:

   ```bash
   gcloud iam service-accounts describe spruce-delegate@PROJECT.iam.gserviceaccount.com --format="value(oauth2ClientId)"
   ```

2. In the Admin console, go to **Security → Access and data control → API controls → Manage
   Domain Wide Delegation → Add new**. Enter that client ID with exactly these scopes:
   - `https://www.googleapis.com/auth/gmail.modify`: read messages, move to Spam, labels, watch;
   - `https://www.googleapis.com/auth/admin.directory.group.member.readonly`: read the pilot group's
     members (with `PILOT_GROUP`);
   - `https://www.googleapis.com/auth/admin.directory.user.readonly`: list the pilot unit's users (with
     `PILOT_OU`).

   Grant only the directory scope you use.

`gmail.modify` can read and change every mailbox in the domain. That is why the service account has no
key, only `spruce-run` may sign for it, and the role can be removed at any time to switch everything off.

## 4. Pub/Sub

```bash
gcloud pubsub topics create gmail-spruce
```

```bash
gcloud pubsub topics add-iam-policy-binding gmail-spruce --member=serviceAccount:gmail-api-push@system.gserviceaccount.com --role=roles/pubsub.publisher
```

The push subscription is created after the worker exists (step 6).

## 5. Deploy the two services (one image)

**The worker** answers only Pub/Sub and Scheduler (`ROLE=worker`). It is not public: only
`spruce-invoker` may call it.

```bash
gcloud run deploy spruce-worker --source . --region=REGION --service-account=spruce-run@PROJECT.iam.gserviceaccount.com --no-allow-unauthenticated --concurrency=16 --timeout=120 --memory=1536Mi --max-instances=60 --execution-environment=gen2 --cpu-boost --set-env-vars=ROLE=worker,MODE=monitor,ORG_DOMAINS=ORG,PILOT_OU=/Staff/IT\ Pilot,DIRECTORY_ADMIN=spruce-directory@ORG,DELEGATED_SA=spruce-delegate@PROJECT.iam.gserviceaccount.com,PUBSUB_TOPIC=projects/PROJECT/topics/gmail-spruce,PUSH_SERVICE_ACCOUNT=spruce-invoker@PROJECT.iam.gserviceaccount.com,PUSH_AUDIENCE=WORKER_URL
```

The first deploy prints `WORKER_URL`. Deploy again with `PUSH_AUDIENCE` set to it, then allow the
invoker:

```bash
gcloud run services add-iam-policy-binding spruce-worker --region=REGION --member=serviceAccount:spruce-invoker@PROJECT.iam.gserviceaccount.com --role=roles/run.invoker
```

(`deploy/install.sh` sets `PILOT_GROUP=…` instead of `PILOT_OU`, deploys from one built image with
`--image`, and passes the settings as a file, `--env-vars-file`.)

**The dashboard** (`ROLE=admin`) runs behind Identity-Aware Proxy.
- Enable IAP on the Cloud Run service directly (check Google's current "IAP for Cloud Run" steps). Grant
  **IAP-secured Web App User** only to your admin group and, if you use one, the moderator group
  (`MODERATOR_GROUP`, 0.6.1).
- **Never on `spruce-worker`.** Pub/Sub and Cloud Scheduler can't sign in through IAP, so every
  notification and job would be refused (401) before reaching the service. `deploy/install.sh` turns it
  off there if it finds it on.
- Set `IAP_AUDIENCE` to the audience the IAP settings show for the service. For IAP on Cloud Run it has
  the form `/projects/PROJECT_NUMBER/locations/REGION/services/spruce-admin`.

```bash
gcloud run deploy spruce-admin --source . --region=REGION --service-account=spruce-run@PROJECT.iam.gserviceaccount.com --no-allow-unauthenticated --memory=2Gi --cpu-boost --set-env-vars=ROLE=admin,NODE_OPTIONS=--max-old-space-size=1280,MODE=monitor,ORG_DOMAINS=ORG,DELEGATED_SA=spruce-delegate@PROJECT.iam.gserviceaccount.com,IAP_AUDIENCE=AUDIENCE,ADMIN_EMAILS=it.director@ORG;it.helpdesk@ORG
```

`ADMIN_EMAILS` (like every list setting) takes commas or semicolons. Use semicolons in
`--set-env-vars`, where commas separate the variables.

**From 10,000 watched mailboxes, keep one dashboard instance running** (`--min-instances=1`, about $20 a
month): its copy of the records stays in memory, so pages open at once instead of first reading the
last 32 days of records (about 96,000 reads at 3,000 recorded emails a day, each time it starts). (0.6.249) Below that, a
dashboard that starts reads its saved copy of the records (Cloud Storage, `<project>-spruce-cache`, made by
`deploy/install.sh`) and the records changed since, or without one today's records only.
`deploy/install.sh` and Settings → Update set it from the count of watched mailboxes (`state/watchedCount`,
written by each watch renewal): 1 from 10,000, 0 below. When the count can't be read yet (a first
install), they leave it as it is.

**A group of admins instead:** set `ADMIN_GROUP=spruce-admins@ORG` (and `DIRECTORY_ADMIN`) on the
dashboard service, and grant IAP to `group:spruce-admins@ORG`.
- The service asks Google whether each signed-in address is in the group (groups inside it count). It
  remembers the answer for 5 minutes ("no" for 1 minute).
- Only accounts in `ORG_DOMAINS` can get in through the group.
- If the check fails, nobody gets in through the group.
- `ADMIN_EMAILS` and `ADMIN_GROUP` can be used together.

Even someone IAP lets through is refused unless their address is in `ADMIN_EMAILS` or they are in
`ADMIN_GROUP` (or `MODERATOR_GROUP`, for the review pages only).

**Moderators (0.6.1):** set `MODERATOR_GROUP=spruce-moderators@ORG` on the dashboard service (with
`DIRECTORY_ADMIN`) and grant IAP to `group:spruce-moderators@ORG`; `deploy/install.sh` does both, with that name
unless `deploy/settings.env` says another (`off` for none). The group is checked the same way as `ADMIN_GROUP`; a
failed check lets nobody in as a moderator, and never keeps an admin out. A moderator can call only the review
pages' routes (with reading an email from Gmail and whole-campaign decisions) (`MODERATOR_ROUTES` in `src/server.js`); every other one answers 403. Removing the group later: set
`MODERATOR_GROUP=off`, run `install.sh`, and remove the group's IAP access in the console (Security →
Identity-Aware Proxy → spruce-admin).

Keep `MODE` the same on both services. The admin service shows the mode; the worker acts on it.

### Old documents (Firestore TTL)

The service writes `expireAt` (a Timestamp) on what expires: records and checked-message markers after
`RETENTION_DAYS`, Activity entries after `AUDIT_DAYS` (a year by default, 0.5.29; written earlier: after
`RETENTION_DAYS`), the brake's counters after 2 days, campaign states
after `RETENTION_DAYS` of quiet, remembered registry dates when they run out. Firestore deletes them by
itself, typically within a day (billed as deletes). `deploy/install.sh` sets the policies; by hand:

```bash
for g in seen records events moveCounts campaigns cache; do gcloud firestore fields ttls update expireAt --collection-group=$g --enable-ttl --async; gcloud firestore indexes fields update expireAt --collection-group=$g --disable-indexes --async; done
```

The hourly `spruce-sync-feeds` job also deletes what has no `expireAt` (written before 0.4.0), for up
to 30 seconds a run (since 0.4.1; before, a daily `spruce-purge` job did, which `install.sh` now
removes, keeping the installation to Cloud Scheduler's 3 free jobs). (0.6.164) It also deletes the answers log's entries
(`answers/`, no `expireAt`, no TTL policy: nothing to set up) once they are `ANSWERS_LOG_DAYS` old.

## 6. Notifications and daily jobs

```bash
gcloud pubsub subscriptions create gmail-spruce-push --topic=gmail-spruce --push-endpoint=WORKER_URL/pubsub/push --push-auth-service-account=spruce-invoker@PROJECT.iam.gserviceaccount.com --push-auth-token-audience=WORKER_URL --ack-deadline=120 --min-retry-delay=10s --max-retry-delay=600s
```

```bash
gcloud scheduler jobs create http spruce-renew-watches --location=REGION --schedule="17 3 * * *" --uri=WORKER_URL/tasks/renew-watches --http-method=POST --oidc-service-account-email=spruce-invoker@PROJECT.iam.gserviceaccount.com --oidc-token-audience=WORKER_URL
```

```bash
gcloud scheduler jobs create http spruce-sync-feeds --location=REGION --schedule="23 * * * *" --uri=WORKER_URL/tasks/sync-feeds --http-method=POST --oidc-service-account-email=spruce-invoker@PROJECT.iam.gserviceaccount.com --oidc-token-audience=WORKER_URL --attempt-deadline=300s
```

Run the list and renew jobs once by hand to start:

```bash
gcloud scheduler jobs run spruce-sync-feeds --location=REGION
```

```bash
gcloud scheduler jobs run spruce-renew-watches --location=REGION
```

(Projects created before April 2021: the Pub/Sub service agent also needs **Service Account Token
Creator** on `spruce-invoker`. Check Google's push-authentication docs.)

## Updating from the dashboard (Settings → Update)

`deploy/install.sh` sets this up; doing it by hand is possible but not needed. The pieces:

- **The dashboard** reads the newest commit on `spruce-google-service_main`'s main branch from GitHub,
  anonymously (`RELEASES_REPO`: GitHub's or GitLab's API; 0.6.247: with the release repository token when one is
  saved, for a private GitHub repository), with that commit's `package.json`, `CHANGELOG.md` and
  `vendor/spruce/VENDOR.json`. When an admin clicks **Update to …** (with I agree, the project ID and
  their own email address), it writes `state/updateRequest` (the version, the exact commit, who, when)
  and runs the `spruce-update` job (`UPDATE_JOB`). It needs no new role: `spruce-run` already has
  **Cloud Scheduler Job Runner** for "Read the directory again now". It can't change the job.
- **The `spruce-update` job** (Cloud Scheduler, HTTP) calls the Cloud Build API with a fixed build,
  signed as `spruce-updater`. Its schedule is once a year (it then does nothing): it is there to be run.
- **The build** runs as `spruce-updater` and logs to Cloud Logging (tag `spruce-update`). Its steps
  download `spruce-google-service_main` and run `deploy/cloud-update.sh` from it:
  1. **check:** there is a request from the last 30 minutes, for a version newer than the worker's
     `spruce-version` label; the commit is 40 hex characters; no other build is on it (the job run
     twice: a build that finds another one "building" in the last 45 minutes changes nothing);
  2. **pick:** the commit is on main (`git merge-base --is-ancestor`), its `package.json` has that
     version, and its `installLevel` isn't higher than the worker's `spruce-install-level` label;
  3. **image:** that commit's files built and pushed to Artifact Registry
     (`mail-protection:VERSION-cCOMMIT`);
  4. **deploy:** both services deployed with that image only (their settings, service account and
     environment as they are), labelled, all traffic to it;
  5. **finish:** `state/update` set to done or failed, the request deleted, and a line in Activity
     (failures are alerts).
- **`spruce-updater`'s roles:** Cloud Build Editor, Logs Writer and Cloud Datastore User on the project;
  Service Account User on itself and on `spruce-run` (Cloud Run needs it to deploy a service that runs
  as `spruce-run`); Artifact Registry Writer on the `spruce` repository; Cloud Run Developer on the two
  services. It can't change permissions, jobs, Pub/Sub or the delegation, which is why a version that
  needs those has a higher `installLevel` and is installed from Cloud Shell.

`installLevel` (in `package.json`) goes up with every version whose `install.sh` sets up something new
(a role, a job, a setting the services need). install.sh labels both services with the level it set up;
the dashboard offers only versions at that level or lower.

## 7. Pilot, measure, then enforce

1. **Monitor mode, at least 2–3 weeks.** Watch the dashboard's *Would be moved* list and *Model
   health*. Open the emails; mark false alarms and confirm phishing.
2. **Tune.** If AI-only moves get many false alarms, raise `AI_MOVE_THRESHOLD`, for example to `0.95`
   (or on the dashboard: Settings → Policy).
   Add allowlist entries (`ALLOW_DOMAINS`, `ALLOW_ADDRESSES`) for senders you trust. They apply only to
   mail whose DMARC check passed: a sender without DMARC can't be allowlisted.
3. **Enforce.** Deploy both services with `MODE=enforce`, or switch on the dashboard (Settings → Policy,
   with the project ID and **I agree**). Keep `BRAKE_PER_HOUR` at a value just above your largest
   normal campaign.
4. **Widen.** Add people to the pilot group, or grow `PILOT_OU` one unit at a time.

## Switching it off

- **Fast:** deploy the worker with `MODE=monitor`. Nothing is moved from then on.
- **Stop watching:** `bash deploy/stop.sh` does the next two steps.
- **Fully:**
  1. Pause the `spruce-renew-watches` job.
  2. Call `POST WORKER_URL/tasks/stop-watches` (with the invoker's token; for example, create a one-off
     Scheduler job for it).
  3. Remove the domain-wide delegation entry in the Admin console.
- **What stopping does** (0.6.7): every mailbox stops counting as watched at once, so its notifications are
  ignored (`PILOT_USERS` too). Gmail is then told to stop notifying, 10 mailboxes at a time, within the
  request's time; the hourly job finishes the rest, and never renews watches while stopped. Any renewal starts
  it again: `deploy/install.sh`, the daily job once resumed, or the dashboard's **Read the directory again now**.
- **Records** are in Firestore. Delete the collections, or the project.

## Settings (environment variables)

`MODE`, `AI_MOVE_THRESHOLD`, `AI_SUSPICIOUS_THRESHOLD`, `AI_SCANS_INSIDE`, `AI_MOVES_INSIDE`, `STRICT_SPAM`, `TRASH_AI_THRESHOLD`, `TRASH_AI_KINDS`, `TRASH_RULES`, `TRASH_KINDS`, `LABELS`, `SUSPICIOUS_LABEL`, `IGNORE_SUSPICIOUS`, `SENDER_STANDING`, `NEAR_COPY_ANSWERS`, `PICTURE_CHECKS`, `ADULT_PICTURES`, `FOLLOW_LINKS`, `LANDING_PAGE`, `CERT_WATCH`, `YARA_SCAN`,
`RECHECK`, `RECHECK_AFTER_UPDATE_HOURS`, `BRAKE_PER_HOUR`, `TIME_ZONE`, `RETENTION_DAYS` and `ANSWERS_LOG_DAYS` (Settings → Policy), `ALLOW_DOMAINS`,
`ALLOW_ADDRESSES` and `ALLOW_LINK_DOMAINS` (Settings → Sender lists), `SAFE_BROWSING`, `SPAMHAUS`, `ABUSECH` and `LUMU` (their
Settings pages), `WATCH_SCOPE` (Settings → Mailboxes) and `RELEASES_REPO` and `MODEL_REPO` (Settings → Update → Repositories) can also be changed on the dashboard, with the project ID,
which the dashboard checks against `GOOGLE_CLOUD_PROJECT`.
Those changes are kept in Firestore (`state/policy-<key>`) and read by both services at least every
30 seconds. A change stays in force until settings.env has another value for the same setting:
`deploy/install.sh` asks which to keep, then writes it into settings.env (docs/INSTALL.md).

| Variable | Default | What |
|---|---|---|
| `ROLE` | `all` | `worker` or `admin` on Cloud Run |
| `MODE` | `monitor` | `enforce` moves to Spam |
| `ORG_DOMAINS` | none | your own domains, comma-separated. Every one counts as your organization's (since 0.5.59 also in the checks that ask whether the sender is outside, or a colleague's name on an outside address); give each domain a DMARC record, or mail from it is not treated as inside |
| `PILOT_GROUP` | none | which mailboxes are watched: the members of this group (or groups, separated by semicolons), with the groups inside it; only active accounts in `ORG_DOMAINS` |
| `PILOT_OU` / `PILOT_USERS` | none | also watched: a unit with its sub-units, and/or addresses |
| `WATCH_SCOPE` | `pilot` | who is checked (0.5.53): `pilot` (`PILOT_GROUP`, `PILOT_OU`, `PILOT_USERS`; always the default) or `domain` (every active mailbox of `ORG_DOMAINS`, from the directory: needs the Users → Read privilege and the `admin.directory.user.readonly` scope). Also on the dashboard: Settings → Mailboxes → Who is checked (a ticked box, the project ID and the admin's own address) |
| `DIRECTORY_ADMIN` | none | admin the service acts as to read `PILOT_GROUP` or `PILOT_OU`, or the whole domain's users |
| `DELEGATED_SA` | none | the delegation service account |
| `PUBSUB_TOPIC` | none | `projects/PROJECT/topics/gmail-spruce` |
| `PUSH_AUDIENCE`, `PUSH_SERVICE_ACCOUNT` | none | the OIDC tokens the worker accepts (Pub/Sub and Scheduler) |
| `IAP_AUDIENCE` | none | the dashboard's Identity-Aware Proxy audience |
| `RENEW_JOB` (dashboard) | none | the job "Read the directory again now" runs: `projects/PROJECT/locations/REGION/jobs/spruce-renew-watches`. Without it the button isn't shown |
| `UPDATE_JOB` (dashboard) | none | the job Settings → Update runs: `projects/PROJECT/locations/REGION/jobs/spruce-update`. Without it the page says to run `deploy/update.sh` once |
| `RELEASES_REPO`, `MODEL_REPO` | none (required) | (0.6.9) where this installation downloads from: the approved versions (Settings → Update, `deploy/update.sh`, the update job) and the AI model's files (only those each version pins, by SHA-256). A GitHub or GitLab address (`https://github.com/OWNER/REPO`), or for the model another host's https address under which `COMMIT/FILE` downloads. No default: name your own copies (the maintainer's, as examples: `https://github.com/thecodewarrior2/spruce-google-service_main`, `https://github.com/thecodewarrior2/tinyphishllm`). Also on the dashboard: Settings → Update → Repositories (project ID, a ticked box and your own address; an alert) |
| `ADMIN_EMAILS`, `ADMIN_GROUP` | none | who may use the dashboard: addresses, and/or the members of a group (needs `DIRECTORY_ADMIN` on the dashboard too); at least one |
| `MODERATOR_GROUP` | none (install.sh: `spruce-moderators@` the first of `ORG_DOMAINS`) | 0.6.1: a group whose members may review emails on the dashboard, never Settings or Health (needs `DIRECTORY_ADMIN`); `off` for none |
| `AI_MOVE_THRESHOLD` | `0.9` | AI score that moves (outside senders); from `AI_SUSPICIOUS_THRESHOLD` to `1` |
| `AI_SUSPICIOUS_THRESHOLD` | `0.65` | AI score from which an email not moved is recorded as suspicious (for review); from `0.5` to `AI_MOVE_THRESHOLD` |
| `MOVE_ON_RULES` | `true` | the extension's "flagged" verdict moves; so does spam (0.6.19: padded list mail with nothing else suspicious; 0.6.55: the AI's spam answer at `AI_MOVE_THRESHOLD` or more for a sender Gmail couldn't confirm, outside Gmail's Promotions tab) |
| `AI_SCANS_INSIDE` | `false` | the AI model also reads mail from inside the organization (your domains, DMARC passing); off, the rule checks alone read it (links, headers, the rest). Also on the dashboard: Settings → Policy, "AI reads staff email" |
| `AI_MOVES_INSIDE` | `false` | let the AI score alone move mail from inside the organization (only mail from your domains with DMARC passing counts as inside); it needs the AI to read inside mail, so it turns `AI_SCANS_INSIDE` on too. Also on the dashboard: Settings → Policy, "Let the AI alone move staff email" (turning it on needs a ticked agreement) |
| `STRICT_SPAM` | (none) | (0.6.59; 0.6.65: Settings → Policy → Skip review) outside mail with any of these signs is moved to Spam without review, comma-separated from `forged-headers`, `spam-headers`, `sender-listed`, `dmarc-fail` (the failed sender check), `dmarc-missing` and `dangerous-links` (0.6.59's `forged-id` and `listed` still read). Never Trusted senders Gmail confirms or mail from inside; monitor mode, the brake and a campaign's hold apply |
| `TRASH_AI_THRESHOLD` | `0` (off) | (0.6.264, Settings → Policy → Send to Trash) moved mail the AI scores this high or higher (0.95…, at most 1) goes to its reader's Trash instead of Spam. Never below `AI_MOVE_THRESHOLD` in force: a lower value starts at the move line. Outside mail only |
| `TRASH_AI_KINDS` | `phishing` | (0.6.264) what `TRASH_AI_THRESHOLD` applies to, comma-separated: `phishing` (by the AI's phishing score), `spam` (by its spam score), `adult` (adult content and sextortion, by the higher of the two) |
| `TRASH_RULES` | `0` (off) | (0.6.264) moved mail the rule checks score this high or higher (5 to 100) goes to the Trash instead of Spam. Outside mail only |
| `TRASH_KINDS` | (none) | (0.6.264) moved mail of these kinds goes to the Trash instead of Spam, comma-separated from `lists` (a sender on a threat list, a link flagged dangerous), `spam` and `adult` (adult content and sextortion). Outside mail only; monitor mode records "would be trashed"; Gmail empties the Trash after 30 days |
| `ALLOW_DOMAINS`, `ALLOW_ADDRESSES` | none | never moved, when Gmail's DMARC check passed for the sender's domain (also on the dashboard: Settings → Sender lists). Your own domains can't be allowlisted |
| `ALLOW_LINK_DOMAINS` | none | link sites a phishing list's listing of their whole domain doesn't flag (0.5.73; a newsletter's click tracker listed by mistake), in every sender's mail; a listing of the exact page or (0.6.246) of another of their subdomains still does (unless the entry is `*.site.example`: its subdomains' listings passed over too), and the other link checks still apply. Not passed by `install.sh`: set on the dashboard (Settings → Sender lists, "Link domains") or in the services' environment. Shared hosting, link shorteners and your own domains are refused |
| `RECHECK` | `true` | re-check delivered mail (0.5.35): emails left in the Inbox keep one-way hashes of their link sites and sender; when a phishing list's daily download adds one, every copy still in an Inbox is checked again in full (and moved, or recorded in monitor mode, as on arrival); suspicious mail is looked at again an hour and a day after it arrived; since 0.5.51 also mail from, replying to or linking to a look-alike of your domain once found or marked a threat, and recent mail after an update that changes how email is checked (`RECHECK_AFTER_UPDATE_HOURS`). Also on the dashboard: Settings → Policy, "Re-check delivered mail" |
| `LOOKALIKE_WATCH` | `true` | the look-alike watch (0.5.36): look-alikes of `ORG_DOMAINS` asked of Cloudflare's public DNS resolver, a pass a day (Settings → Look-alikes); the new ones are alerts and strong signs in mail |
| `CERT_WATCH` | `false` | (0.6.162) with `LOOKALIKE_WATCH` on, crt.sh (a public search of the Certificate Transparency logs) is asked once a day, one query an hour at most, for certificates whose names contain your domain's name (its label, at least 5 letters); a domain whose own name imitates yours joins Settings → Look-alikes, "found in certificate logs", with the same alert, re-check and sign in mail as one the DNS watch finds. Only the label is sent, to crt.sh. Also on the dashboard: Settings → Policy, "Certificate logs" (a settings file never turns it on). Nothing to install: no new role, API or job |
| `YARA_SCAN` | `false` | (0.6.225) each attached file (up to 10 an email) is scanned inside the service with YARAify's public rules (abuse.ch), downloaded once a day; no file is sent anywhere. With the abuse.ch key, a risky kind of file's SHA-256 fingerprint is looked up in YARAify first. A rule naming a malware family is a sign of 5; other rules are shown, not counted yet. About 160 MB of the worker's memory once built (skipped when the worker is short of memory). Also on the dashboard: Settings → Policy, "YARA scan". Nothing to install: no new role, API or job |
| `DONATE_BUTTON` | `true` | the Donate button on Help → Credits & license (0.5.46); `off` hides it |
| `RECHECK_DAYS` | `7` | how far back (1 to 30 days) delivered mail is looked for when a list adds a site or sender, or (0.5.51) a look-alike of your domain is found or marked a threat |
| `RECHECK_AFTER_UPDATE_HOURS` | `24` | after an update that changes how email is checked (0.5.51; `checksLevel` in `package.json` raised), the mail delivered in this many hours (0 to 72; 0: none) that is still in the Inbox is checked again, newest first. An update that changes only the dashboard, wording or documentation re-checks nothing. Only with `RECHECK` on |
| `RECHECK_AFTER_UPDATE_MAX` | `5000` | at most this many emails (0 to 50,000) are checked again after such an update; about 1,500 are queued each hour, as the re-check queue has room |
| `BRAKE_PER_HOUR` | half the watched mailboxes, at least 100 | the domain-wide brake: more moves than this in an hour stops moving everywhere. (0.6.222) `off`: the brake is off (60 days in enforce mode recommended first); an alert still says when moves pile up past the automatic limit, and nothing stops |
| `SPAM_BRAKE_PER_HOUR` | the same number as the brake's | (0.6.63) spam's own brake: more moves of spam than this in an hour stop only spam (padded list mail, the AI's spam answer, Spam senders, Spam learning) until an admin resumes on Today. Spam isn't counted toward `BRAKE_PER_HOUR`, so a spam blast never stops phishing from being moved |
| `CAMPAIGN_HOLD_AFTER` | `25` | copies of one campaign moved on weaker evidence (nothing outside the email confirms it) before moving the rest pauses for an admin's decision (they stay in the Inbox meanwhile); strong evidence never pauses |
| `CAMPAIGN_ALERT_AFTER` | `50` | a campaign moved this many times sends an alert |
| `TIME_ZONE` | `UTC` | the time zone (IANA name) of the dashboard's days (charts and daily counts), the scheduled jobs (`--time-zone`) and the weekly summary (Monday from 7 AM) |
| `DASHBOARD_URL` | none | the dashboard's address, in the weekly summary (install.sh: `https://spruce-admin-NUMBER.REGION.run.app`) |
| `GOOGLE_CLOUD_PROJECT`, `CLOUD_RUN_REGION` | none | where the services run, for the dashboard's Health → Service status |
| `QUIET_HOURS` | `12` | no notification from Gmail for this long sends an alert (the hourly health check) |
| `ALERT_EMAIL` (installer; shown on the dashboard) | the `ADMIN_GROUP` | where Cloud Monitoring emails alerts; `off` for none (Google charges about $0.70 a month for the two alert policies) |
| `AUDIT_DAYS` | `365` | how long Health → Activity is kept, 30 to 1,825 days (0.5.29) |
| `GAPS_ALERT_DAY`, `GAPS_ALERT_MAILBOX` | `10`, `3` | missed changes that make an alert: across the organization within 24 hours, or for one mailbox within 7 days (0.5.31) |
| `PUBSUB_BACKLOG_ALERT` (installer) | off | on: an email when Gmail's notifications wait in Pub/Sub over 30 minutes; a metric alert policy Google charges about $0.40 a month for |
| `AUDIT_LOG`, `AUDIT_LOG_DAYS` (installer) | off, `365` | on: a copy of Activity in the log bucket `spruce-audit` (a sink on `jsonPayload.spruceAudit`), kept that long; Google charges a few cents a year |
| `LABELS` | (none) | (0.6.266) the Gmail labels added in readers' mailboxes, comma-separated: `phishing`, `spam`, `adult`, `sextortion`, `suspicious`, `promotional`, `moved`, `moved-back`. All off by default; unset, `SUSPICIOUS_LABEL=true` means `suspicious,adult,sextortion` (as before 0.6.266). Also on the dashboard: Settings → Policy → Gmail labels, where turning one off also takes it out of every watched mailbox |
| `PHISHING_LABEL_NAME`, `SPAM_LABEL_NAME`, `SEXTORTION_LABEL_NAME` | `SPRUCE/Phishing`, `SPRUCE/Spam`, `SPRUCE/Sextortion` | (0.6.266) those labels' names in Gmail (empty: that label can't be turned on) |
| `MOVED_LABEL`, `RELEASED_LABEL` | `SPRUCE/Moved`, `SPRUCE/Moved back` | the names of the labels on mail moved to Spam, and on mail an admin moved back to the Inbox (`SPRUCE/Released` before 0.3.7); since 0.6.266 added only while turned on (`LABELS`, `moved`, `moved-back`) |
| `MONITOR_LABEL` | none | optionally label would-move mail in monitor mode (users see it; Safe (false alarm) takes it off again, 0.6.109) |
| `FOLLOW_LINKS` | `off` | follow links in outside email through their redirects and check where they end (0.6.111): `off`, `short` (short links only: the short-link service is asked, the page at the end never opened) or `all` (every link, as a click would: headers, and since 0.6.135 the text of a web page at the end, never run, for a redirect written in it). Risks and safeguards in `docs/PRIVACY.md`. Also on the dashboard: Settings → Policy, "Follow links" |
| `LANDING_PAGE` | `false` | (0.6.161) with `FOLLOW_LINKS` on, the page a followed link in an outside email ends on is asked for once (one GET, at most 5 s and 512 KB, no cookies, nothing run, no form sent, nothing else on it fetched) and read for a password field, a sign-in form sending elsewhere, the brand it names and whether the site is that brand's, and a parked or error page (0.6.163: a sign-in address Follow links never follows, login, verify…, read without its query string, never one whose path looks like it carries a one-time code); only those answers are kept, a day, and its signs weigh 0 (measured, not counted). (0.6.227) Also a Google Form a link leads to (0.6.229: any link or written web address, not only a QR code's; docs.google.com/forms or forms.gle, at its own address with no query, at most 2 an email): what its questions ask for (a password, a sign-in code, a user name and sign-in, numbers a thief uses); such a form is a sign of 3. Risks and safeguards in `docs/PRIVACY.md`. Also on the dashboard: Settings → Policy, "Landing page" (a settings file never turns it on) |
| `SUSPICIOUS_LABEL`, `SUSPICIOUS_LABEL_NAME` | `false`, `SPRUCE/Suspicious` | a Gmail label on emails that are suspicious but not moved, so their readers see it, in monitor mode too (0.5.33). Nothing is moved by it. Since 0.6.266 `LABELS` (and Settings → Policy → Gmail labels) comes first; `SUSPICIOUS_LABEL=true` alone still turns on `suspicious`, `adult` and `sextortion` |
| `ADULT_LABEL_NAME` | `SPRUCE/Adult` | (0.6.158) a Gmail label on adult content and sextortion (`src/adult.js`) (0.6.266: moved or not), while its label is on (`LABELS`, `adult`; Settings → Policy → Gmail labels), in monitor mode too; empty for none. Marked safe, it comes off |
| `PROMOTIONAL` | `true` | (0.6.52) promotional mail (Gmail's Promotions category, or a signed one-click unsubscribe) from a verified outside sender the checks found nothing in is never moved for that and is listed in Review → Promotional for an admin to answer per company; `off` stops it |
| `PROMOTIONAL_LABEL_NAME` | `SPRUCE/Promotional` | the label's name on promotional mail; since 0.6.266 added only while the `promotional` label is on (`LABELS`; Settings → Policy → Gmail labels), in monitor mode too; empty for none |
| `SSLBL_LISTS` | `true` | (0.6.224) abuse.ch's SSL Blacklist, downloaded with the phishing lists: free, no key |
| `FIRESTORE_DATABASE` | `(default)` | the Firestore database the services keep their records in |
| `TASK_SERVICE_ACCOUNT` | `PUSH_SERVICE_ACCOUNT` | the service account whose OIDC token Cloud Scheduler's calls to the worker's `/tasks/*` must carry |
| `ATTACHMENTS_IN_WORKERS` | on | attachments are decoded in worker threads, so a large file doesn't hold up other email; `0` decodes them on the main event loop (for testing) |
| `DEMO`, `DEMO_ROLE` | off, `admin` | `DEMO=1` runs the dashboard on made-up records with no Google account (`npm run demo`); `DEMO_ROLE=moderator` shows it as a moderator sees it |
| `STORE` | `firestore` (`memory` in demo) | where records are kept; `memory` keeps them only while the process runs (tests and demo) |
| `PORT` | `8080` | the port the service listens on (Cloud Run sets it) |
| `NEAR_COPY_ANSWERS` | `all` | (0.6.159) `all`, `not-safe` or `off`: an admin's answer also answers the near copies of the email (the same template with other numbers, amounts, dates or names) from the same sender organization, Gmail confirming the sender (DMARC) on both. `all`: Safe (false alarm), Phishing and Spam (a Safe (false alarm) only when the copy has nothing new: no new sign, link site, reply address or attachment kind, no look-alike, list, dangerous link or request for bank details, a wire or a password, no much higher AI score); `not-safe`: Phishing and Spam only; `off`: identical copies only. Also on the dashboard: Settings → Policy, "Near-copy answers" |
| `PICTURE_CHECKS` | `quick` | (0.6.191) `quick` or `full`. `quick`: the pictures shown in an email get a quick look for a QR code's corner squares (a picture that has them is read and its link checked); all of them are read in full only when the email turns out suspicious or worse, or is only pictures. `full`: every picture in every email is read in full for QR codes, and the words in up to 6 pictures an email are read for the scam and request checks (more computer time). The AI's input is the same either way. Also on the dashboard: Settings → Policy, "Picture checks" |
| `ADULT_PICTURES` | `off` | (0.6.192) `off` or `on`: a small picture model (adult-pictures, from TinyPhishLLM's `model/adult-pictures/`, nsfwjs's MobileNetV2, MIT) looks at up to 6 pictures an email for explicit adult content; only its Porn and Hentai answers count, at 90% or more. Expect false alarms (much bare skin: beach photos, babies, art, health pictures): a picture alone is only a note (weight 0) and never makes an email suspicious; with the email's words also saying adult content or sextortion it weighs 2. Also on the dashboard: Settings → Policy, "Adult pictures" |
| `COMBINED_SCORE` | `show` | (0.6.195) `show` or `off`: the combined score in preview (Health → Combined score), worked out beside every verdict and kept on the email's record, with a sample of the mail nothing is recorded about (numbers only). It decides nothing. |
| `SENDER_STANDING` | `show` | (0.6.76) `off`, `show` or `on`: where only the AI objects to an email from an outside sender with standing (a month of clean mail sent the same way, or an admin's Safe (false alarm); no Phishing answer since), `on` doesn't mark it suspicious and sends one the AI would move to Review instead; `show` changes nothing and says on each email what it would have done. Every other check judges the email as before. Also on the dashboard: Settings → Policy, "Sender standing" |
| `IGNORE_SUSPICIOUS` | `false` | (0.6.75) emails that are suspicious but not moved are still recorded and looked at again an hour and a day later, but Review doesn't list them (no Suspicious tab) and they get no Suspicious label. Nothing is moved by it. Also on the dashboard: Settings → Policy, "Ignore suspicious" |
| `CLOUDFLARE_THREATS` | `true` | Cloudflare Security DNS for link sites and sender domains |
| `SAFE_BROWSING_SECRET` | set by install.sh | the Secret Manager secret holding the Safe Browsing API key that an admin saves on Settings → Google Safe Browsing (0.5.23) |
| `SAFE_BROWSING`, `SAFE_BROWSING_KEY` | `false`, none | Google Safe Browsing for links: off by default. Turned on and off on Settings → Google Safe Browsing; `SAFE_BROWSING=true` with `SAFE_BROWSING_KEY` is the older way, for an install without the secret |
| `RELEASES_TOKEN_SECRET` | set by install.sh | (0.6.247) the Secret Manager secret (`spruce-releases-token`) holding the read-only GitHub token for a private release repository (Settings → Update → Release repository token, or `deploy/set-releases-token.sh`) |
| `DASHBOARD_CACHE_BUCKET` | set by install.sh | (0.6.249) the dashboard's private bucket (`<project>-spruce-cache`) for its saved copy of the records; none: the dashboard reads Firestore when it starts |
| `SPAMHAUS_SECRET`, `ABUSECH_SECRET`, `LUMU_SECRET`, `FTC_SECRET`, `OTX_SECRET` | set by install.sh | the Secret Manager secrets holding the keys an admin saves on Settings → Threat feeds → Spamhaus, Settings → Threat feeds → abuse.ch (0.5.37), Settings → Threat feeds → Lumu (0.6.132), Settings → Threat feeds → Reported numbers (FTC & FCC) (0.6.199) and Settings → Threat feeds → AlienVault OTX (0.6.210) |
| `SPAMHAUS`, `ABUSECH`, `LUMU` | `false` | Spamhaus's DQS lookups, abuse.ch's lists and Lumu's incidents (0.6.132): off by default; turned on and off on their Settings pages (policy settings) once a key is saved |
| `SPAMHAUS_DAILY_MAX` | `90000` | Spamhaus lookups a day at most, for every instance together, 1,000 to 100,000 (the free service's fair use is 100,000) |
| `PHISHING_LISTS` | `true` | the phishing lists (daily `sync-feeds` job) |
| `SITE_AGE` | `true` | registry dates of link and sender domains |
| `RETENTION_DAYS` | `35` | days each email's record (and its checked-message marker, and Activity entries) is kept, 14 to 365; also on the dashboard (Settings → Policy). Each document gets its `expireAt` when written, from the value in force then, and Firestore's TTL policies delete it on that date: the oldest go first, never all at once. A lower value also reaches documents already written: the hourly cleanup deletes what is older (within 30 s a run). A higher one applies to documents written from then on |
| `ANSWERS_LOG_DAYS` | `90` | (0.6.164) days each admin answer (Phishing, Safe or Spam) is kept in the answers log behind Health → Proposed weights, from the answer, 35 to 365; also on the dashboard (Settings → Policy, "Answers kept for Proposed weights"). An entry holds only the answer, its date, the signs' kinds and points, the rule score and status, the AI score, the kind of sender, a one-way campaign code and the version (no text, address or domain: docs/PRIVACY.md), in Firestore `answers/`; the hourly cleanup deletes entries past it. Longer gives steadier proposed weights; older answers may describe tricks no longer used. Changes only the proposal: no email is judged differently. Outside 35 to 365 the services refuse to start |
| `ATTACHMENT_MEMORY_GROWTH_MB` | `400` | (0.6.106) how much a worker instance's memory may grow while one attachment is decoded, 100 to 4,000 MB; past it the file counts as unread (a small sign from outside). Set it on the worker service with `gcloud run services update`, for a worker given more memory than install.sh's 1.5 GiB |
| `PUSH_RAMP` | `4,8,16,16,32` | (0.6.154) the worker's startup ramp: how many Gmail notifications a new instance takes at once in its first minute, its second, and so on, the last number from then on (Cloud Run's concurrency stays the ceiling: 16 since 0.6.261, so the ramp reaches it in its third minute and its last step, 32, doesn't raise it). Over it, a notification waits up to 20 seconds for a place (0.6.253), then is answered "later" (503) and Pub/Sub delivers it again after the subscription's retry delay. The ramp counts from when the instance is ready (0.6.253: after it has read the threat lists and the rest, at most a minute; Cloud Run's startup probe on `/healthz` sends it no email until then). `off`: no ramp. Set it on the worker service with `gcloud run services update spruce-worker --update-env-vars PUSH_RAMP=…` |
| `COPY_BODIES` | on | (0.6.241) copies of one large email from inside the organization (a district-wide message): an instance that has just downloaded one copy reads only the headers of the others and reuses the body it holds in memory, when Gmail's verified DKIM signature shows the same body (docs/ARCHITECTURE.md). Each copy is still judged on its own. `off` turns it off: `gcloud run services update spruce-worker --update-env-vars COPY_BODIES=off` (0.6.252) The headers are read first only for the next 25 emails after a body is kept or a copy is found. |
| `WORKER_MAX_INSTANCES` (installer) | automatic | the most worker instances at once (1 to 100); they cost only while they work. (0.6.261) Empty: automatic, room for 960 emails at once or one instance per 50 watched mailboxes, whichever is more, at most 100 (30 before). Settings → Policy → Worker capacity comes first when an admin chose there (docs/SCALING.md). `install.sh` labels the worker with it (`spruce-scale-max=env-N`, or `auto`), so Settings → Update keeps it too |
| `WORKER_CONCURRENCY` (installer) | `16` | (0.6.261) how many Gmail notifications one worker instance takes at once (Cloud Run's concurrency), 4 to 64; 32 before. Below 10, the most instances (100) hold fewer than 960 emails at once. Settings → Policy → Worker capacity comes first when an admin chose there; labelled on the worker (`spruce-scale-conc`) for Settings → Update |
| `BUDGET_ALERT` (installer only) | `1` | budget alert amount for the project, in the billing account's currency; `off` for none |
| `STORE_SUBJECTS`, `STORE_AI_QUOTES` | `true` | keep subjects and the model's short quotes in records |
| `COLLEAGUE_NAMES` | `true` | the colleague-name check: the directory's names (one-way hashes, in memory) against the names on outside addresses (From, Reply-To, Cc, To); needs `DIRECTORY_ADMIN` with Users → Read and the `admin.directory.user.readonly` scope (off, and said on Health → Service status, without them) |
| `FIRST_SEEN_LEARNING_DAYS` | `14` | "first email from this sender" only counts after this |
