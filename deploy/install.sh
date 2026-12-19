#!/usr/bin/env bash
# S.P.R.U.C.E Mail Protection Service: install, or update, in your own Google Cloud project.
# Run it in Cloud Shell, from the folder you unzipped (docs/INSTALL.md):
#     bash deploy/install.sh
# Settings come from deploy/settings.env (copy deploy/settings.example.env). Safe to run again: it
# creates what is missing, updates the rest and deploys a fresh build. It never creates a key file.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mStopped:\033[0m %s\n' "$*" >&2; exit 1; }
# New service accounts take a few seconds to be usable in IAM bindings.
retry() { local i; for i in 1 2 3 4 5 6; do if "$@"; then return 0; fi; echo "  (retrying in $((i * 5)) s)"; sleep $((i * 5)); done; return 1; }

# --- Settings (read line by line: values hold semicolons, so the file is not run as shell) ---------
SETTINGS=deploy/settings.env
[ -f "$SETTINGS" ] || fail "copy deploy/settings.example.env to $SETTINGS and fill it in first."
PROJECT= REGION= ORG_DOMAINS= PILOT_GROUP= DIRECTORY_ADMIN= ADMIN_EMAILS= ADMIN_GROUP= MODERATOR_GROUP= MODE=monitor
AI_MOVE_THRESHOLD= AI_SUSPICIOUS_THRESHOLD= ALLOW_DOMAINS= ALLOW_ADDRESSES= BRAKE_PER_HOUR= BUDGET_ALERT= ALERT_EMAIL= CAMPAIGN_HOLD_AFTER= TIME_ZONE= WORKER_MAX_INSTANCES= WORKER_CONCURRENCY= RETENTION_DAYS=
AUDIT_DAYS= PUBSUB_BACKLOG_ALERT= AUDIT_LOG= AUDIT_LOG_DAYS= GAPS_ALERT_DAY= GAPS_ALERT_MAILBOX= RELEASES_REPO= MODEL_REPO=
while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in '' | \#*) continue ;; esac
    key="${line%%=*}"; val="${line#*=}"
    key="$(echo "$key" | tr -d '[:space:]')"; val="$(echo "$val" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    case "$val" in *'"'* | *'\'* | *'$'* | *'`'*) fail "$key: quotes, backslashes and \$ are not allowed in settings." ;; esac
    case "$key" in
        PROJECT | REGION | ORG_DOMAINS | PILOT_GROUP | DIRECTORY_ADMIN | ADMIN_EMAILS | ADMIN_GROUP | MODERATOR_GROUP | MODE | AI_MOVE_THRESHOLD | AI_SUSPICIOUS_THRESHOLD | ALLOW_DOMAINS | ALLOW_ADDRESSES | BRAKE_PER_HOUR | BUDGET_ALERT | ALERT_EMAIL | CAMPAIGN_HOLD_AFTER | TIME_ZONE | WORKER_MAX_INSTANCES | WORKER_CONCURRENCY | RETENTION_DAYS | AUDIT_DAYS | PUBSUB_BACKLOG_ALERT | AUDIT_LOG | AUDIT_LOG_DAYS | GAPS_ALERT_DAY | GAPS_ALERT_MAILBOX | RELEASES_REPO | MODEL_REPO) printf -v "$key" '%s' "$val" ;;
        *) fail "unknown setting '$key' in $SETTINGS." ;;
    esac
done < "$SETTINGS"
for k in PROJECT REGION ORG_DOMAINS PILOT_GROUP DIRECTORY_ADMIN; do [ -n "${!k}" ] || fail "$k is empty in $SETTINGS."; done
[ -n "$ADMIN_EMAILS$ADMIN_GROUP" ] || fail "set ADMIN_GROUP or ADMIN_EMAILS in $SETTINGS (who may open the dashboard)."
# (0.6.1) Moderators: review the emails, never Settings or Health. spruce-moderators@ the first of ORG_DOMAINS
# unless set; off = none. A group that doesn't exist yet only lets nobody in as a moderator.
[ -n "$MODERATOR_GROUP" ] || MODERATOR_GROUP="spruce-moderators@$(echo "$ORG_DOMAINS" | tr ',;' '  ' | awk '{print $1}')"
[ "$MODERATOR_GROUP" != off ] || MODERATOR_GROUP=
WHO="$(echo "$ADMIN_GROUP;$ADMIN_EMAILS" | tr ',' ';' | sed 's/;;*/;/g; s/^;//; s/;$//')"   # for messages
case "$MODE" in monitor | enforce) ;; *) fail "MODE must be monitor or enforce." ;; esac
BUDGET_ALERT="${BUDGET_ALERT:-1}"
# Where alerts are emailed: ALERT_EMAIL, else the dashboard's group, else its first address; off = none.
ALERT_TO="${ALERT_EMAIL:-$(echo "$ADMIN_GROUP;$ADMIN_EMAILS" | tr ',;' '  ' | awk '{print $1}')}"
[ "$ALERT_EMAIL" != off ] || ALERT_TO=
case "$ALERT_TO" in '' | *@*.*) ;; *) fail "ALERT_EMAIL must be an email address, or off." ;; esac
# The scheduled jobs (and the weekly summary) run in the district's time zone: an IANA name.
TZ_NAME="${TIME_ZONE:-UTC}"
[[ "$TZ_NAME" =~ ^(UTC|[A-Za-z_]+(/[A-Za-z0-9_+-]+)+)$ ]] || fail "TIME_ZONE must be a time zone name, like America/New_York (or empty for UTC)."
[[ "$BUDGET_ALERT" =~ ^(off|[0-9]+(\.[0-9]{1,2})?)$ ]] || fail "BUDGET_ALERT must be an amount (like 1 or 5) or off."
# (0.6.261) The worker's capacity (deploy/worker-scale.sh): emails per instance and the most instances; empty = automatic.
# Settings → Policy → Worker capacity comes first when an admin chose there (step 7).
[ -z "$WORKER_MAX_INSTANCES" ] || { [[ "$WORKER_MAX_INSTANCES" =~ ^[0-9]+$ ]] && [ "$WORKER_MAX_INSTANCES" -ge 1 ] && [ "$WORKER_MAX_INSTANCES" -le 100 ]; } || fail "WORKER_MAX_INSTANCES must be a number from 1 to 100 (or empty: automatic, from the mailboxes watched)."
[ -z "$WORKER_CONCURRENCY" ] || { [[ "$WORKER_CONCURRENCY" =~ ^[0-9]+$ ]] && [ "$WORKER_CONCURRENCY" -ge 4 ] && [ "$WORKER_CONCURRENCY" -le 64 ]; } || fail "WORKER_CONCURRENCY must be a number from 4 to 64 (or empty for 16)."
# 0.5.29: how long Activity is kept (AUDIT_DAYS), and the two options Google charges for (off by default).
# How long records are kept (RETENTION_DAYS, also on the dashboard, Settings → Policy; empty = 35) is checked
# by keep_days_ok below, again after the dashboard's policy is taken.
[ -z "$AUDIT_DAYS" ] || { [[ "$AUDIT_DAYS" =~ ^[0-9]+$ ]] && [ "$AUDIT_DAYS" -ge 30 ] && [ "$AUDIT_DAYS" -le 1825 ]; } || fail "AUDIT_DAYS must be a number of days from 30 to 1825 (or empty for 365)."
onoff() { case "$(echo "${1:-off}" | tr '[:upper:]' '[:lower:]')" in on | true | yes | 1) echo on ;; off | false | no | 0 | '') echo off ;; *) echo bad ;; esac; }
PUBSUB_BACKLOG_ALERT="$(onoff "$PUBSUB_BACKLOG_ALERT")"; AUDIT_LOG="$(onoff "$AUDIT_LOG")"
[ "$PUBSUB_BACKLOG_ALERT" != bad ] || fail "PUBSUB_BACKLOG_ALERT must be on or off (empty = off)."
[ "$AUDIT_LOG" != bad ] || fail "AUDIT_LOG must be on or off (empty = off)."
[ -z "$AUDIT_LOG_DAYS" ] || { [[ "$AUDIT_LOG_DAYS" =~ ^[0-9]+$ ]] && [ "$AUDIT_LOG_DAYS" -ge 30 ] && [ "$AUDIT_LOG_DAYS" -le 3650 ]; } || fail "AUDIT_LOG_DAYS must be a number of days from 30 to 3650 (or empty for 365)."
# 0.5.31: how many missed changes make an alert (empty = 10 in 24 hours, 3 for one mailbox in 7 days).
for v in GAPS_ALERT_DAY GAPS_ALERT_MAILBOX; do [ -z "${!v}" ] || { [[ "${!v}" =~ ^[0-9]+$ ]] && [ "${!v}" -ge 1 ] && [ "${!v}" -le 1000 ]; } || fail "$v must be a number from 1 to 1000 (or empty for the default)."; done
keep_days_ok() { [ -z "$RETENTION_DAYS" ] || { [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && [ "$RETENTION_DAYS" -ge 14 ] && [ "$RETENTION_DAYS" -le 365 ]; } || fail "RETENTION_DAYS must be a number of days from 14 to 365 (or empty for 35)."; }
keep_days_ok
KEEP_BUILDS=3   # images kept in Artifact Registry (the free tier is 0.5 GB; deploy/rollback.sh can go back 2)
if grep -v '^[[:space:]]*#' "$SETTINGS" | grep -q 'maple-schools.example\|my-spruce-project'; then fail "$SETTINGS still has the example values: put in your own."; fi
# (0.6.9) Where this installation downloads from: no default, each names its own (deploy/repos.sh).
. deploy/repos.sh
for k in RELEASES_REPO MODEL_REPO; do
    why="$(repo_problem "${!k}")"
    [ -z "$why" ] || fail "$k in $SETTINGS: $why. Set it to your own repository (deploy/settings.example.env says what it is; the maintainer's, as an example: $( [ "$k" = RELEASES_REPO ] && echo "$EXAMPLE_RELEASES_REPO" || echo "$EXAMPLE_MODEL_REPO"))."
done
RELEASES_REPO="$(repo_url "$RELEASES_REPO")"; MODEL_REPO="$(repo_url "$MODEL_REPO")"
command -v gcloud >/dev/null || fail "gcloud is not installed (use Cloud Shell)."

VERSION="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' package.json | head -1)"
SA_RUN="spruce-run@$PROJECT.iam.gserviceaccount.com"
SA_DELEGATE="spruce-delegate@$PROJECT.iam.gserviceaccount.com"
SA_INVOKER="spruce-invoker@$PROJECT.iam.gserviceaccount.com"
SA_BUILD="spruce-build@$PROJECT.iam.gserviceaccount.com"
SA_UPDATER="spruce-updater@$PROJECT.iam.gserviceaccount.com"
# Where the approved versions are: Settings → Update reads them, and its job installs from there.
RELEASES="${SPRUCE_RELEASES:-$RELEASES_REPO}"
INSTALL_LEVEL="$(sed -n 's/^ *"installLevel": *\([0-9]*\).*/\1/p' package.json | head -1)"; INSTALL_LEVEL="${INSTALL_LEVEL:-0}"
TOPIC=gmail-spruce
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

step "Project $PROJECT ($REGION), S.P.R.U.C.E Mail Protection Service $VERSION, mode $MODE"
gcloud config set project "$PROJECT" --quiet >/dev/null
# The policy settings changed on the dashboard (Settings → Policy): taken where settings.env doesn't set
# them, asked about where the two differ, and written into settings.env (deploy/dashboard-policy.sh).
. deploy/dashboard-policy.sh
. deploy/worker-scale.sh
dashboard_policy_read "$PROJECT" "$MODE" "$AI_MOVE_THRESHOLD" "$BRAKE_PER_HOUR" "$TIME_ZONE" "$ALLOW_DOMAINS" "$ALLOW_ADDRESSES" "$AI_SUSPICIOUS_THRESHOLD" "$RETENTION_DAYS"
dashboard_policy_reconcile "$SETTINGS"
case "$MODE" in monitor | enforce) ;; *) fail "MODE must be monitor or enforce." ;; esac
keep_days_ok
TZ_NAME="${TIME_ZONE:-UTC}"
NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')" || fail "can't read project $PROJECT (does it exist, and are you an owner?)."
# Google requires a billing account on the project for Cloud Run, Scheduler, Build and Artifact
# Registry, even when the use stays within the free tier (docs/INSTALL.md, "Costs").
[ "$(gcloud billing projects describe "$PROJECT" --format='value(billingEnabled)' 2>/dev/null)" = True ] \
    || fail "no billing account is linked to $PROJECT. Google requires one for Cloud Run, even at no cost: link it in the Cloud console (Billing), then run this again. A pilot should stay within the free tier, and a budget alert is set up below."
BILLING_ACCOUNT="$(gcloud billing projects describe "$PROJECT" --format='value(billingAccountName)')"; BILLING_ACCOUNT="${BILLING_ACCOUNT#billingAccounts/}"

step "1/9 APIs and the budget alert"
gcloud services enable gmail.googleapis.com admin.googleapis.com pubsub.googleapis.com run.googleapis.com \
    firestore.googleapis.com iamcredentials.googleapis.com cloudscheduler.googleapis.com iap.googleapis.com \
    cloudbuild.googleapis.com artifactregistry.googleapis.com billingbudgets.googleapis.com monitoring.googleapis.com \
    secretmanager.googleapis.com safebrowsing.googleapis.com alertcenter.googleapis.com storage.googleapis.com --quiet
# (0.6.185) Health → Cloud billing reads this project's costs from App Optimize (Preview). Not stopping the install if
# Google doesn't offer it here: the page says so.
gcloud services enable appoptimize.googleapis.com --quiet \
    || echo "  (The App Optimize API couldn't be enabled; Health → Cloud billing will say so. The rest of the install goes on.)"
# (0.6.272) Settings → Ask the docs: Gemini on Vertex AI answers questions from the docs. Off until an admin turns it on
# there, with a cost limit; enabling the API costs nothing by itself. Not stopping the install.
gcloud services enable aiplatform.googleapis.com --quiet \
    || echo "  (The Vertex AI API couldn't be enabled; Settings → Ask the docs will say so. The rest of the install goes on.)"

# A budget alert: Google emails the billing account's admins as soon as this project is charged at all
# (1% of the amount), and again at half and all of it. It warns; it doesn't stop the service.
budget() {
    # (Named "SPRUCE Mail Protection (…)" before 0.5.9: found under either name, and renamed.)
    local name="SPRUCE Mail Protection Service ($PROJECT)" old="SPRUCE Mail Protection ($PROJECT)" cur id
    cur="$(gcloud billing accounts describe "$BILLING_ACCOUNT" --format='value(currencyCode)' 2>/dev/null || true)"; cur="${cur:-USD}"
    id="$(gcloud billing budgets list --billing-account="$BILLING_ACCOUNT" --filter="displayName=\"$name\" OR displayName=\"$old\"" --format='value(name)' 2>/dev/null | head -1)" || return 1
    if [ -n "$id" ]; then
        gcloud billing budgets update "$id" --billing-account="$BILLING_ACCOUNT" --display-name="$name" --budget-amount="$BUDGET_ALERT$cur" --clear-threshold-rules \
            --add-threshold-rule=percent=0.01 --add-threshold-rule=percent=0.5 --add-threshold-rule=percent=1.0 --quiet >/dev/null || return 1
    else
        gcloud billing budgets create --billing-account="$BILLING_ACCOUNT" --display-name="$name" --budget-amount="$BUDGET_ALERT$cur" \
            --filter-projects="projects/$PROJECT" --threshold-rule=percent=0.01 --threshold-rule=percent=0.5 --threshold-rule=percent=1.0 --quiet >/dev/null || return 1
    fi
    echo "  Budget alert: $BUDGET_ALERT $cur for this project; the billing account's admins are emailed at the first charge."
}
if [ "$BUDGET_ALERT" = off ]; then echo "  Budget alert: off (BUDGET_ALERT=off)."
elif ! budget; then
    echo "  The budget alert couldn't be set: it needs the Billing Account Administrator or Costs Manager role on"
    echo "  billing account $BILLING_ACCOUNT. Ask its admin to add one in Billing > Budgets & alerts (docs/INSTALL.md, Costs)."
fi

step "2/9 Firestore (records, counters, state)"
if gcloud firestore databases describe --database='(default)' >/dev/null 2>&1; then echo "  exists"
else gcloud firestore databases create --location="$REGION" --quiet; fi
# Old documents are deleted by Firestore itself (TTL policies on expireAt, which the service writes on what
# expires: records and checked messages after RETENTION_DAYS, the brake's counters after 2 days…), typically
# within a day; the daily cleanup job only takes what has no expireAt. expireAt is never queried: not indexed.
TTL_FAILED=
for g in seen records events moveCounts campaigns cache; do
    gcloud firestore fields ttls update expireAt --collection-group="$g" --enable-ttl --async --quiet >/dev/null 2>&1 || TTL_FAILED=1
    gcloud firestore indexes fields update expireAt --collection-group="$g" --disable-indexes --async --quiet >/dev/null 2>&1 || true
done
if [ -n "$TTL_FAILED" ]; then echo "  (Old documents couldn't be set to expire by themselves; the daily cleanup job still deletes them.)"
else echo "  Old documents expire by themselves (Firestore TTL policies)."; fi

step "3/9 Service accounts (no keys)"
mk_sa() { gcloud iam service-accounts describe "$1@$PROJECT.iam.gserviceaccount.com" >/dev/null 2>&1 || gcloud iam service-accounts create "$1" --display-name="$2" --quiet; }
mk_sa spruce-run "SPRUCE Mail Protection Service (Cloud Run)"
mk_sa spruce-delegate "SPRUCE Mail Protection Service (Gmail delegation)"
mk_sa spruce-invoker "SPRUCE Mail Protection Service (Pub/Sub and Scheduler)"
mk_sa spruce-build "SPRUCE Mail Protection Service (Cloud Build)"
mk_sa spruce-updater "SPRUCE Mail Protection Service (updates from the dashboard)"
retry gcloud iam service-accounts add-iam-policy-binding "$SA_DELEGATE" --member="serviceAccount:$SA_RUN" --role=roles/iam.serviceAccountTokenCreator --quiet >/dev/null
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role=roles/datastore.user --condition=None --quiet >/dev/null
# Pub/Sub signs its push requests as spruce-invoker (needed explicitly in older projects).
retry gcloud iam service-accounts add-iam-policy-binding "$SA_INVOKER" --member="serviceAccount:service-$NUMBER@gcp-sa-pubsub.iam.gserviceaccount.com" --role=roles/iam.serviceAccountTokenCreator --quiet >/dev/null
# Google Safe Browsing's API key (0.5.23): kept in Secret Manager, saved and removed by an admin on the
# dashboard (Settings → Google Safe Browsing). The secret has no value until then. The services' account may read
# it, add a version and destroy old ones, on this secret only.
# 0.5.37: the same for the two other optional services' keys, Spamhaus's Data Query Service and abuse.ch
# (Settings → Threat feeds → Spamhaus, Settings → Threat feeds → abuse.ch; both off by default).
SB_SECRET=spruce-safe-browsing-key
SH_SECRET=spruce-spamhaus-key
AC_SECRET=spruce-abusech-key
# 0.6.132: and Lumu Defender's company key (Settings → Threat feeds → Lumu; off by default).
LU_SECRET=spruce-lumu-key
# 0.6.199: and the FTC's Do Not Call complaints (a free api.data.gov key; Settings → Threat feeds → Reported numbers).
FT_SECRET=spruce-ftc-key
# 0.6.210: and AlienVault OTX's key (Settings → Threat feeds → OTX: known-malware lookups of a file's fingerprint).
OT_SECRET=spruce-otx-key
# 0.6.247: and a read-only GitHub token for a private release repository (Settings → Update → Release repository
# token, or bash deploy/set-releases-token.sh). The update job's account (spruce-updater) may read it, on this
# secret only: the update build downloads the release with it.
RT_SECRET=spruce-releases-token
for sec in "$SB_SECRET" "$SH_SECRET" "$AC_SECRET" "$LU_SECRET" "$FT_SECRET" "$OT_SECRET" "$RT_SECRET"; do
    gcloud secrets describe "$sec" >/dev/null 2>&1 || retry gcloud secrets create "$sec" --replication-policy=automatic --quiet >/dev/null
    for r in roles/secretmanager.secretAccessor roles/secretmanager.secretVersionAdder roles/secretmanager.secretVersionManager; do
        retry gcloud secrets add-iam-policy-binding "$sec" --member="serviceAccount:$SA_RUN" --role="$r" --condition=None --quiet >/dev/null
    done
done
# The dashboard's "Read the directory again now" (Settings → Mailboxes) runs the spruce-renew-watches job, and
# shows its last run.
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role=roles/cloudscheduler.jobRunner --condition=None --quiet >/dev/null
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role=roles/cloudscheduler.viewer --condition=None --quiet >/dev/null
# The dashboard's Health → Service status reads the worker's Cloud Run settings (Identity-Aware Proxy, who may
# call it).
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role=roles/run.viewer --condition=None --quiet >/dev/null
# (0.6.185) Health → Cloud billing: create, read and delete App Optimize reports on this project's costs (App Optimize
# Admin), its resources' CPU and memory (Monitoring Viewer), and their costs (billing.resourceCosts.get, in Cloud Hub
# Operator, the role Google's App Optimize guide names). Read-only on everything but the reports; not stopping the install.
for r in roles/appoptimize.admin roles/monitoring.viewer roles/cloudhub.operator; do
    retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role="$r" --condition=None --quiet >/dev/null \
        || echo "  (Couldn't grant $r to $SA_RUN; Health → Cloud billing will say what is missing.)"
done
# (0.6.272) Settings → Ask the docs: call Gemini on Vertex AI (Vertex AI User: use models, not manage the project).
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_RUN" --role=roles/aiplatform.user --condition=None --quiet >/dev/null \
    || echo "  (Couldn't grant roles/aiplatform.user to $SA_RUN; Settings → Ask the docs will say Vertex AI refused.)"
# What Cloud Build runs as when it builds the image (step 6), instead of a default account whose roles
# differ from project to project.
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_BUILD" --role=roles/cloudbuild.builds.builder --condition=None --quiet >/dev/null
# Settings → Update: the spruce-update job starts a Cloud Build as spruce-updater (deploy/cloud-update.sh).
# It may start builds that run as itself, log them, read and write the update's state in Firestore,
# store images (step 6) and deploy new builds of the two services, running as spruce-run (step 8). It
# can't change permissions, jobs or anything else. The dashboard itself only runs the job.
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_UPDATER" --role=roles/cloudbuild.builds.editor --condition=None --quiet >/dev/null
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_UPDATER" --role=roles/logging.logWriter --condition=None --quiet >/dev/null
retry gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$SA_UPDATER" --role=roles/datastore.user --condition=None --quiet >/dev/null
retry gcloud iam service-accounts add-iam-policy-binding "$SA_UPDATER" --member="serviceAccount:$SA_UPDATER" --role=roles/iam.serviceAccountUser --quiet >/dev/null
retry gcloud secrets add-iam-policy-binding "$RT_SECRET" --member="serviceAccount:$SA_UPDATER" --role=roles/secretmanager.secretAccessor --condition=None --quiet >/dev/null
retry gcloud iam service-accounts add-iam-policy-binding "$SA_RUN" --member="serviceAccount:$SA_UPDATER" --role=roles/iam.serviceAccountUser --quiet >/dev/null
# (Cloud Scheduler signs the job's call to Cloud Build as spruce-updater: needed explicitly in older projects.)
retry gcloud iam service-accounts add-iam-policy-binding "$SA_UPDATER" --member="serviceAccount:service-$NUMBER@gcp-sa-cloudscheduler.iam.gserviceaccount.com" --role=roles/iam.serviceAccountTokenCreator --quiet >/dev/null
# (0.6.249) The dashboard's saved copy of its records (src/dashboard/saved-cache.js): one file in a private bucket of this
# project, so a dashboard that starts reads it instead of a month of records from Firestore. Public access is prevented
# (no setting or role can make it public), a replaced or deleted file isn't kept (no soft delete), a file is deleted 7 days
# after it was written, and only the services' account may read or write it (on this bucket only). Not stopping the
# install if it can't be made: the dashboard then reads Firestore when it starts, as before.
CACHE_BUCKET="$PROJECT-spruce-cache"
printf '{"rule":[{"action":{"type":"Delete"},"condition":{"age":7}}]}\n' > "$TMP/cache-lifecycle.json"
if { gcloud storage buckets describe "gs://$CACHE_BUCKET" >/dev/null 2>&1 \
        || retry gcloud storage buckets create "gs://$CACHE_BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0 --quiet >/dev/null; } \
    && retry gcloud storage buckets update "gs://$CACHE_BUCKET" --uniform-bucket-level-access --public-access-prevention --clear-soft-delete --lifecycle-file="$TMP/cache-lifecycle.json" --quiet >/dev/null \
    && retry gcloud storage buckets add-iam-policy-binding "gs://$CACHE_BUCKET" --member="serviceAccount:$SA_RUN" --role=roles/storage.objectUser --quiet >/dev/null; then
    echo "  The dashboard's saved copy of its records: gs://$CACHE_BUCKET (private)."
else
    CACHE_BUCKET=""
    echo "  (The bucket for the dashboard's saved copy couldn't be set up; the dashboard reads Firestore when it starts. The rest of the install goes on.)"
fi
CLIENT_ID="$(gcloud iam service-accounts describe "$SA_DELEGATE" --format='value(oauth2ClientId)')"

step "4/9 Domain-wide delegation (Admin console; you do this part)"
cat <<EOF
  In admin.google.com: Security > Access and data control > API controls >
  Manage Domain Wide Delegation > Add new (or edit the existing entry):
      Client ID:  $CLIENT_ID
      Scopes:     https://www.googleapis.com/auth/gmail.modify,https://www.googleapis.com/auth/admin.directory.group.member.readonly
  Also check that these groups exist: $(echo "$PILOT_GROUP;$ADMIN_GROUP;$MODERATOR_GROUP" | tr ',' ';' | sed 's/;;*/;/g; s/;$//; s/;/, /g')
  and that $DIRECTORY_ADMIN has an admin role with Groups > Read (docs/INSTALL.md, step 2).
EOF
if [ -n "${SPRUCE_UPGRADE:-}" ]; then echo "  (upgrade: not waiting; the entry is already there unless this version's notes say a scope was added)"
elif [ -t 0 ]; then read -r -p "  Press Enter when that is done (it can take a few minutes to apply)... " _; fi

step "5/9 Pub/Sub topic Gmail notifies"
gcloud pubsub topics describe "$TOPIC" >/dev/null 2>&1 || gcloud pubsub topics create "$TOPIC" --quiet
gcloud pubsub topics add-iam-policy-binding "$TOPIC" --member=serviceAccount:gmail-api-push@system.gserviceaccount.com --role=roles/pubsub.publisher --quiet >/dev/null \
    || fail "Gmail couldn't be allowed to publish to $TOPIC. If an organization policy limits members to your domain (iam.allowedPolicyMemberDomains), allow an exception for this project: docs/INSTALL.md, Troubleshooting."

step "6/9 Build the image"
gcloud artifacts repositories describe spruce --location="$REGION" >/dev/null 2>&1 \
    || gcloud artifacts repositories create spruce --repository-format=docker --location="$REGION" --description="S.P.R.U.C.E Mail Protection Service" --quiet
# (Settings → Update stores its builds here too, as spruce-updater.)
retry gcloud artifacts repositories add-iam-policy-binding spruce --location="$REGION" --member="serviceAccount:$SA_UPDATER" --role=roles/artifactregistry.writer --quiet >/dev/null
# Keep only the newest builds, so stored images stay within the free 0.5 GB (Google applies it about daily).
printf '%s\n' '[' \
  "  { \"name\": \"keep-newest\", \"action\": { \"type\": \"Keep\" }, \"mostRecentVersions\": { \"packageNamePrefixes\": [\"mail-protection\"], \"keepCount\": $KEEP_BUILDS } }," \
  '  { "name": "delete-older", "action": { "type": "Delete" }, "condition": { "tagState": "any", "olderThan": "1d" } }' \
  ']' > "$TMP/cleanup.json"
if gcloud artifacts repositories set-cleanup-policies spruce --location="$REGION" --policy="$TMP/cleanup.json" --no-dry-run --quiet >/dev/null; then
    echo "  Keeping the newest $KEEP_BUILDS builds."
else
    echo "  (Couldn't set the image cleanup policy; old builds stay until deleted.)"
fi
# The image is named after its source: a run with the same files (a change of settings only) uses the
# image already built and just redeploys, in a minute or so. FORCE_BUILD=1 builds again anyway. The AI
# model's files aren't counted (they may or may not have been downloaded here): VENDOR.json, which pins
# them, is.
SRC="$( { find src public vendor package.json package-lock.json Dockerfile tools/fetch-model.js -path vendor/spruce/models -prune -o -type f -print0 2>/dev/null || true; } | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-12)"
IMAGE="$REGION-docker.pkg.dev/$PROJECT/spruce/mail-protection:$VERSION-src$SRC"
MODEL="$(sed -n 's/.*"model": *"\([^"]*\)".*/\1/p' vendor/spruce/VENDOR.json 2>/dev/null | head -1 || true)"
# The build downloads the AI model from TinyPhishLLM at the commit VENDOR.json pins (Dockerfile).
MODEL_COMMIT="$(sed -n 's/.*"commit": *"\([0-9a-f]\{40\}\)".*/\1/p' vendor/spruce/VENDOR.json 2>/dev/null | head -1 || true)"
echo "  The AI model, phish-tiny ${MODEL:-unknown}, is downloaded from $MODEL_REPO (commit ${MODEL_COMMIT:0:7}) during the build, and used only if every file's SHA-256 matches."
# Cloud Build builds and stores the image inside Google Cloud, so it works where Docker can't upload.
# It runs as spruce-build; its source and logs go to buckets in this project and region.
cloud_build() {
    # (0.6.9) A build config, not --tag: the build is told where the model downloads from (MODEL_REPO).
    printf '{"steps":[{"name":"gcr.io/cloud-builders/docker","args":["build","--build-arg","MODEL_REPO=%s","-t","%s","."]}],"images":["%s"]}\n' "$MODEL_REPO" "$IMAGE" "$IMAGE" > "$TMP/image-build.json"
    gcloud builds submit --config="$TMP/image-build.json" --region="$REGION" --service-account="projects/$PROJECT/serviceAccounts/$SA_BUILD" \
        --default-buckets-behavior=regional-user-owned-bucket --quiet . \
        || fail "Cloud Build couldn't build the image (its log is above). If it says spruce-build lacks a permission, wait a minute (new permissions take a moment to apply) and run this again. If it couldn't download the AI model, check that the build can reach raw.githubusercontent.com."
}
if [ -z "${FORCE_BUILD:-}" ] && gcloud artifacts docker images describe "$IMAGE" >/dev/null 2>&1; then
    echo "  These files were built before: using that image, not building again (FORCE_BUILD=1 builds anyway)."
elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    gcloud auth configure-docker "$REGION-docker.pkg.dev" --quiet >/dev/null
    docker build --build-arg MODEL_REPO="$MODEL_REPO" -t "$IMAGE" . || fail "the image didn't build (the error is above; the build downloads the AI model from $MODEL_REPO)."
    if ! docker push "$IMAGE"; then
        echo "  Docker couldn't upload the image from here (Cloud Shell can't always reach Artifact Registry)."
        echo "  Building it with Cloud Build instead (a few minutes)."
        cloud_build
    fi
else
    cloud_build
fi
echo "  $IMAGE"

# Settings for both services, as YAML (no comma escaping).
# (0.6.123) The dashboard's JavaScript heap, of its 2 GiB: Node's own choice on 1 GiB was about 520 MB, and the retraining
# export ran out of it ("JavaScript heap out of memory"). The rest is for the AI model, pictures being read and Node itself.
ADMIN_HEAP_MB=1280
env_file() {
    local f="$TMP/$1.yaml"; shift
    : > "$f"
    while [ $# -gt 1 ]; do [ -n "$2" ] && printf '%s: "%s"\n' "$1" "$2" >> "$f"; shift 2; done
    echo "$f"
}
WORKER_AUD="https://spruce-worker-$NUMBER.$REGION.run.app"
IAP_AUD="/projects/$NUMBER/locations/$REGION/services/spruce-admin"
COMMON=(MODE "$MODE" ORG_DOMAINS "$ORG_DOMAINS" DELEGATED_SA "$SA_DELEGATE" AI_MOVE_THRESHOLD "$AI_MOVE_THRESHOLD" AI_SUSPICIOUS_THRESHOLD "$AI_SUSPICIOUS_THRESHOLD" ALLOW_DOMAINS "$ALLOW_DOMAINS" ALLOW_ADDRESSES "$ALLOW_ADDRESSES" BRAKE_PER_HOUR "$BRAKE_PER_HOUR" CAMPAIGN_HOLD_AFTER "$CAMPAIGN_HOLD_AFTER"
    RETENTION_DAYS "$RETENTION_DAYS" TIME_ZONE "$TZ_NAME" GOOGLE_CLOUD_PROJECT "$PROJECT" CLOUD_RUN_REGION "$REGION" DASHBOARD_URL "https://spruce-admin-$NUMBER.$REGION.run.app"
    SAFE_BROWSING_SECRET "projects/$PROJECT/secrets/$SB_SECRET" SPAMHAUS_SECRET "projects/$PROJECT/secrets/$SH_SECRET" ABUSECH_SECRET "projects/$PROJECT/secrets/$AC_SECRET" LUMU_SECRET "projects/$PROJECT/secrets/$LU_SECRET" FTC_SECRET "projects/$PROJECT/secrets/$FT_SECRET" OTX_SECRET "projects/$PROJECT/secrets/$OT_SECRET" RELEASES_TOKEN_SECRET "projects/$PROJECT/secrets/$RT_SECRET" AUDIT_DAYS "$AUDIT_DAYS" GAPS_ALERT_DAY "$GAPS_ALERT_DAY" GAPS_ALERT_MAILBOX "$GAPS_ALERT_MAILBOX" AUDIT_LOG "$([ "$AUDIT_LOG" = on ] && echo true || echo false)")
# Each service is labelled with its version and AI model's (deploy/upgrade.sh shows what changes).
LABELS="spruce-version=$(echo "$VERSION" | tr '.' '-'),spruce-model=$(echo "${MODEL:-unknown}" | tr '.' '-'),spruce-install-level=$INSTALL_LEVEL"

step "7/9 Worker (reads the pilot mailboxes; only Pub/Sub and Scheduler may call it)"
# Never behind Identity-Aware Proxy: Pub/Sub and Cloud Scheduler can't sign in through it, so every
# notification and job would be refused (401) before reaching the service. (Easy to tick by mistake in the
# console's Security tab; the dashboard, spruce-admin, keeps it.)
if grep -Eq '"run.googleapis.com/iap-enabled": "?true' <<<"$(gcloud run services describe spruce-worker --region="$REGION" --format=json 2>/dev/null)"; then
    echo "  Identity-Aware Proxy was on for spruce-worker: Gmail's notifications and the daily jobs can't pass it."
    echo "  Turning it off there (the dashboard keeps it)."
    gcloud beta run services update spruce-worker --region="$REGION" --no-iap --quiet >/dev/null
fi
gcloud run services remove-iam-policy-binding spruce-worker --region="$REGION" --member="serviceAccount:service-$NUMBER@gcp-sa-iap.iam.gserviceaccount.com" \
    --role=roles/run.invoker --quiet >/dev/null 2>&1 || true
WF="$(env_file worker ROLE worker "${COMMON[@]}" PILOT_GROUP "$PILOT_GROUP" DIRECTORY_ADMIN "$DIRECTORY_ADMIN" \
    PUBSUB_TOPIC "projects/$PROJECT/topics/$TOPIC" PUSH_SERVICE_ACCOUNT "$SA_INVOKER" PUSH_AUDIENCE "$WORKER_AUD" ADMIN_EMAILS "$ADMIN_EMAILS" ADMIN_GROUP "$ADMIN_GROUP")"
# (0.6.253) The startup probe: Cloud Run sends a new worker instance no email until /healthz answers 200, once it has read
# the threat lists and the rest the first emails would wait for (at most a minute). A gcloud too old for the flag (or a
# probe refused) deploys without it, as before.
WORKER_PROBE=(--startup-probe=httpGet.path=/healthz,initialDelaySeconds=0,periodSeconds=2,timeoutSeconds=2,failureThreshold=45)
# (0.6.261) Its capacity (deploy/worker-scale.sh): the dashboard's choice (Settings → Policy → Worker capacity), else
# settings.env's, else automatic: 16 emails per instance, and the most instances from the mailboxes watched (not known
# yet on a first install: room for as many emails at once as before).
WATCHED="$(dashboard_watched_count "$PROJECT")"
IFS=, read -r DASH_CONC DASH_MAX <<< "$(dashboard_fs "$PROJECT" "$(dashboard_base "$PROJECT")/state/workerScale" 2>/dev/null | worker_scale_parse)"
WORKER_CONC="${DASH_CONC:-${WORKER_CONCURRENCY:-$WORKER_SCALE_CONCURRENCY}}"
WORKER_MAX="${DASH_MAX:-${WORKER_MAX_INSTANCES:-$(worker_scale_auto_max "$WATCHED" "$WORKER_CONC")}}"
echo "  Worker capacity: $WORKER_CONC emails per instance ($( [ -n "$DASH_CONC" ] && echo 'Settings → Policy' || { [ -n "$WORKER_CONCURRENCY" ] && echo settings.env || echo automatic; } )), at most $WORKER_MAX instances ($( [ -n "$DASH_MAX" ] && echo 'Settings → Policy' || { [ -n "$WORKER_MAX_INSTANCES" ] && echo settings.env || echo "automatic, ${WATCHED:-an unknown number of} mailboxes watched"; } ))."
# settings.env's values (or none) as labels, so Settings → Update keeps to them the same way (deploy/cloud-update.sh).
SCALE_LABELS="spruce-scale-conc=$( [ -n "$WORKER_CONCURRENCY" ] && echo "env-$WORKER_CONCURRENCY" || echo auto ),spruce-scale-max=$( [ -n "$WORKER_MAX_INSTANCES" ] && echo "env-$WORKER_MAX_INSTANCES" || echo auto )"
worker_deploy() {
    gcloud run deploy spruce-worker --image="$IMAGE" --region="$REGION" --service-account="$SA_RUN" --no-allow-unauthenticated \
        --concurrency="$WORKER_CONC" --timeout=120 --memory=1536Mi --max-instances="$WORKER_MAX" --execution-environment=gen2 --cpu-boost \
        --env-vars-file="$WF" --update-labels="$LABELS,$SCALE_LABELS" "$@" --quiet
}
worker_deploy "${WORKER_PROBE[@]}" || { echo "  (deploying the worker without the startup probe)"; worker_deploy; }
# All traffic to this build, even after deploy/rollback.sh pinned an older one.
gcloud run services update-traffic spruce-worker --region="$REGION" --to-latest --quiet >/dev/null
WORKER_URL="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(status.url)')"
gcloud run services add-iam-policy-binding spruce-worker --region="$REGION" --member="serviceAccount:$SA_INVOKER" --role=roles/run.invoker --quiet >/dev/null

step "8/9 Dashboard (behind Identity-Aware Proxy, for ADMIN_GROUP and ADMIN_EMAILS, and MODERATOR_GROUP for the review pages)"
AF="$(env_file admin ROLE admin "${COMMON[@]}" IAP_AUDIENCE "$IAP_AUD" ADMIN_EMAILS "$ADMIN_EMAILS" ADMIN_GROUP "$ADMIN_GROUP" MODERATOR_GROUP "${MODERATOR_GROUP:-off}" DIRECTORY_ADMIN "$DIRECTORY_ADMIN" \
    RENEW_JOB "projects/$PROJECT/locations/$REGION/jobs/spruce-renew-watches" ALERT_EMAIL "$ALERT_TO" \
    UPDATE_JOB "projects/$PROJECT/locations/$REGION/jobs/spruce-update" RELEASES_REPO "$RELEASES" MODEL_REPO "$MODEL_REPO" \
    DASHBOARD_CACHE_BUCKET "$CACHE_BUCKET" \
    NODE_OPTIONS "--max-old-space-size=$ADMIN_HEAP_MB")"
# Always on from 10,000 watched mailboxes (deploy/dashboard-policy.sh); not known yet (a first install,
# before the first watch renewal): left as it is, and the next install or Settings → Update decides.
ADMIN_MIN=()
if [[ "$WATCHED" =~ ^[0-9]+$ ]]; then
    if [ "$WATCHED" -ge "$DASHBOARD_ALWAYS_ON_AT" ]; then ADMIN_MIN=(--min-instances=1); echo "  $WATCHED mailboxes watched: the dashboard stays on (one instance always running, about \$20 a month), so its pages open at once."
    else ADMIN_MIN=(--min-instances=0); echo "  $WATCHED mailboxes watched: the dashboard starts when opened (always on from $DASHBOARD_ALWAYS_ON_AT)."; fi
fi
gcloud run deploy spruce-admin --image="$IMAGE" --region="$REGION" --service-account="$SA_RUN" --no-allow-unauthenticated \
    --memory=2Gi --max-instances=3 "${ADMIN_MIN[@]}" --cpu-boost --env-vars-file="$AF" --update-labels="$LABELS" --quiet
gcloud run services update-traffic spruce-admin --region="$REGION" --to-latest --quiet >/dev/null
# Settings → Update deploys new builds of both services (deploy/cloud-update.sh), as spruce-updater.
for s in spruce-worker spruce-admin; do
    retry gcloud run services add-iam-policy-binding "$s" --region="$REGION" --member="serviceAccount:$SA_UPDATER" --role=roles/run.developer --quiet >/dev/null
done
ADMIN_URL="$(gcloud run services describe spruce-admin --region="$REGION" --format='value(status.url)')"
iap_setup() {
    gcloud beta run services update spruce-admin --region="$REGION" --iap --quiet >/dev/null || return 1
    gcloud beta services identity create --service=iap.googleapis.com --project="$PROJECT" --quiet >/dev/null 2>&1 || true
    retry gcloud run services add-iam-policy-binding spruce-admin --region="$REGION" --member="serviceAccount:service-$NUMBER@gcp-sa-iap.iam.gserviceaccount.com" --role=roles/run.invoker --quiet >/dev/null || return 1
    local e members=()
    for e in $(echo "$ADMIN_GROUP" | tr ';,' '  '); do members+=("group:$e"); done
    for e in $(echo "$ADMIN_EMAILS" | tr ';,' '  '); do members+=("user:$e"); done
    for e in "${members[@]}"; do
        gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service=spruce-admin --region="$REGION" \
            --member="$e" --role=roles/iap.httpsResourceAccessor --condition=None --quiet >/dev/null || return 1
    done
    # The moderators (0.6.1): a group that doesn't exist yet is said, not a failure (the admins still get in).
    for e in $(echo "$MODERATOR_GROUP" | tr ';,' '  '); do
        gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service=spruce-admin --region="$REGION" \
            --member="group:$e" --role=roles/iap.httpsResourceAccessor --condition=None --quiet >/dev/null \
            || echo "  The moderator group $e couldn't be let through Identity-Aware Proxy (does it exist?). Create it in the Admin console, then run this again; until then nobody gets in as a moderator."
    done
}
if ! iap_setup; then
    echo "  Identity-Aware Proxy could not be set up from here; the dashboard stays closed to everyone. Turn it on in the console: docs/INSTALL.md, Troubleshooting."
fi

step "9/9 Notifications and daily jobs"
if gcloud pubsub subscriptions describe gmail-spruce-push >/dev/null 2>&1; then
    gcloud pubsub subscriptions update gmail-spruce-push --push-endpoint="$WORKER_URL/pubsub/push" --push-auth-service-account="$SA_INVOKER" --push-auth-token-audience="$WORKER_AUD" --ack-deadline=120 --min-retry-delay=10s --max-retry-delay=600s --quiet >/dev/null
else
    gcloud pubsub subscriptions create gmail-spruce-push --topic="$TOPIC" --push-endpoint="$WORKER_URL/pubsub/push" --push-auth-service-account="$SA_INVOKER" --push-auth-token-audience="$WORKER_AUD" --ack-deadline=120 --min-retry-delay=10s --max-retry-delay=600s --quiet >/dev/null
fi
# An upgrade keeps a stopped service stopped (deploy/stop.sh paused the renewal); a plain install starts it.
STOPPED=
if [ -n "${SPRUCE_UPGRADE:-}" ] && [ "$(gcloud scheduler jobs describe spruce-renew-watches --location="$REGION" --format='value(state)' 2>/dev/null)" = PAUSED ]; then STOPPED=1; fi
job() { # name, schedule, path, extra flags...
    local name="$1" schedule="$2" path="$3"; shift 3
    local verb=create; gcloud scheduler jobs describe "$name" --location="$REGION" >/dev/null 2>&1 && verb=update
    gcloud scheduler jobs "$verb" http "$name" --location="$REGION" --schedule="$schedule" --uri="$WORKER_URL$path" --http-method=POST \
        --oidc-service-account-email="$SA_INVOKER" --oidc-token-audience="$WORKER_AUD" --time-zone="$TZ_NAME" "$@" --quiet >/dev/null
    echo "  $name ($schedule, $TZ_NAME)"
}
# Whether the job's run since $2 (UTC) reached the worker: waits up to a minute, then stops with the reason.
job_reached_worker() {
    local name="$1" since="$2" i t code why
    for i in $(seq 1 12); do
        sleep "${SPRUCE_WAIT_STEP:-5}"   # (the tests make it shorter)
        t="$(gcloud scheduler jobs describe "$name" --location="$REGION" --format='value(lastAttemptTime)' 2>/dev/null || true)"
        code="$(gcloud scheduler jobs describe "$name" --location="$REGION" --format='value(status.code)' 2>/dev/null || true)"
        if [[ "$t" > "$since" ]] && { [ -z "$code" ] || [ "$code" = 0 ]; }; then echo "  $name reached the service."; return 0; fi
    done
    [[ "$t" > "$since" ]] || { echo "  ($name hasn't run yet; check it later: docs/INSTALL.md, Troubleshooting.)"; return 0; }
    why="$(gcloud logging read "resource.type=\"cloud_scheduler_job\" AND resource.labels.job_id=\"$name\" AND severity>=ERROR" --freshness=10m --limit=1 --format='value[separator=": "](jsonPayload.status,jsonPayload.debugInfo)' 2>/dev/null || true)"
    fail "$name couldn't reach the worker (${why:-status code $code}). Gmail's notifications can't either, so no mail is checked. A 401 or 403 means a sign-in problem in front of the service: docs/INSTALL.md, Troubleshooting, \"The jobs and notifications are refused\"."
}
job spruce-renew-watches "17 3 * * *" /tasks/renew-watches
# (0.4.1: the cleanup runs with the hourly job, so the installation keeps to Cloud Scheduler's 3 free jobs.)
gcloud scheduler jobs delete spruce-purge --location="$REGION" --quiet >/dev/null 2>&1 || true
# Hourly: the health check (alerts when Gmail has gone quiet), the phishing lists once a day, and the
# cleanup of what Firestore's TTL policies don't delete.
job spruce-sync-feeds "23 * * * *" /tasks/sync-feeds --attempt-deadline=300s
# Settings → Update runs this job; it starts a Cloud Build as spruce-updater with these steps, fixed
# here: find where the update downloads from (0.6.9: the release repository the request names, which the
# dashboard's setting decides; else RELEASES_REPO from settings.env), download it, then deploy/cloud-update.sh
# (0.6.247: with the release repository token when one is saved, for a private GitHub repository: read from
# Secret Manager into a file only this build can read, given to git in its environment (never on a command line,
# in the address or in the log), sent to github.com only, and deleted right after the download; a token GitHub
# refuses is tried once without, so a public repository still updates)
# from it. It also runs by itself once a
# year, and then does nothing unless an admin asked for an update in the last 30 minutes.
cat > "$TMP/update-build.json" <<EOF
{
  "serviceAccount": "projects/$PROJECT/serviceAccounts/$SA_UPDATER",
  "options": { "logging": "CLOUD_LOGGING_ONLY" },
  "timeout": "2700s",
  "tags": ["spruce-update"],
  "steps": [
    { "id": "where", "name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash", "args": ["-c", "u=\$(curl -sS --max-time 20 -H \"Authorization: Bearer \$(gcloud auth print-access-token)\" \"https://firestore.googleapis.com/v1/projects/$PROJECT/databases/(default)/documents/state/updateRequest\" | python3 -c 'import json,sys,re; v=(json.load(sys.stdin).get(\"fields\",{}).get(\"value\") or {}).get(\"mapValue\",{}).get(\"fields\",{}); u=v.get(\"releases\",{}).get(\"stringValue\",\"\"); print(u if re.fullmatch(r\"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~%/-]+\", u) else \"\")' 2>/dev/null); echo \"\${u:-$RELEASES}\" > /workspace/releases-url; echo \"Downloading from \$(cat /workspace/releases-url)\"; (umask 077; gcloud secrets versions access latest --secret=$RT_SECRET --project=$PROJECT > /workspace/.releases-token 2>/dev/null) || true; [ -s /workspace/.releases-token ] && echo 'With the release repository token (Secret Manager: $RT_SECRET).' || rm -f /workspace/.releases-token"] },
    { "id": "download", "name": "gcr.io/cloud-builders/git", "entrypoint": "bash", "args": ["-c", "u=\$(cat /workspace/releases-url); f=/workspace/.releases-token; ok=; if [ -s \$f ]; then case \$u in https://github.com/*) GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader GIT_CONFIG_VALUE_0=\"AUTHORIZATION: basic \$(printf 'x-access-token:%s' \"\$(cat \$f)\" | base64 -w0)\" git clone -q \"\$u\" /workspace/release && ok=1 || { echo 'GitHub refused the release repository token, or it does not cover this repository: trying without it.'; rm -rf /workspace/release; } ;; esac; fi; rm -f \$f; [ -n \"\$ok\" ] || git clone -q \"\$u\" /workspace/release"] },
    { "id": "check", "name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash", "args": ["/workspace/release/deploy/cloud-update.sh", "check"], "env": ["PROJECT=$PROJECT", "REGION=$REGION", "BUILD=\$BUILD_ID"] },
    { "id": "pick", "name": "gcr.io/cloud-builders/git", "entrypoint": "bash", "args": ["/workspace/release/deploy/cloud-update.sh", "pick"], "env": ["PROJECT=$PROJECT", "REGION=$REGION"] },
    { "id": "image", "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash", "args": ["/workspace/release/deploy/cloud-update.sh", "image"], "env": ["PROJECT=$PROJECT", "REGION=$REGION"] },
    { "id": "deploy", "name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash", "args": ["/workspace/release/deploy/cloud-update.sh", "deploy"], "env": ["PROJECT=$PROJECT", "REGION=$REGION"] },
    { "id": "finish", "name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash", "args": ["/workspace/release/deploy/cloud-update.sh", "finish"], "env": ["PROJECT=$PROJECT", "REGION=$REGION", "BUILD=\$BUILD_ID"] }
  ]
}
EOF
gcloud scheduler jobs delete spruce-update --location="$REGION" --quiet >/dev/null 2>&1 || true
gcloud scheduler jobs create http spruce-update --location="$REGION" --schedule="7 5 1 1 *" --time-zone="$TZ_NAME" \
    --uri="https://cloudbuild.googleapis.com/v1/projects/$PROJECT/locations/$REGION/builds" --http-method=POST \
    --headers=Content-Type=application/json --message-body-from-file="$TMP/update-build.json" \
    --oauth-service-account-email="$SA_UPDATER" --oauth-token-scope=https://www.googleapis.com/auth/cloud-platform --quiet >/dev/null
echo "  spruce-update (when an admin presses Update in the dashboard's Settings → Update)"

# Alerts by email (Cloud Monitoring), from log lines: what the service reports (the brake, a held
# campaign, Gmail gone quiet, a user taking flagged mail into the Inbox) and any failed scheduled job.
# Google charges for alert policies (0.5.29: $0.35 a month for each, at its published price): these two are
# about $0.70 a month. ALERT_EMAIL=off makes none (the alerts still show on the dashboard).
policy() { # display name, log filter (JSON-escaped), label extractors (JSON), what to do, channel
    local f="$TMP/policy.json" id
    printf '%s\n' '{' \
        "  \"displayName\": \"$1\"," \
        "  \"documentation\": { \"content\": \"$4\", \"mimeType\": \"text/markdown\" }," \
        '  "combiner": "OR",' \
        "  \"conditions\": [ { \"displayName\": \"$1\", \"conditionMatchedLog\": { \"filter\": \"$2\", \"labelExtractors\": $3 } } ]," \
        '  "alertStrategy": { "notificationRateLimit": { "period": "300s" }, "autoClose": "1800s" },' \
        "  \"notificationChannels\": [ \"$5\" ]" \
        '}' > "$f"
    # (Named "SPRUCE Mail Protection: …" before 0.5.9: found under either name; the update renames it.)
    local old="${1/SPRUCE Mail Protection Service/SPRUCE Mail Protection}"
    id="$(gcloud monitoring policies list --filter="displayName=\"$1\" OR displayName=\"$old\"" --format='value(name)' 2>/dev/null | head -1)"
    if [ -n "$id" ]; then gcloud monitoring policies update "$id" --policy-from-file="$f" --quiet >/dev/null
    else gcloud monitoring policies create --policy-from-file="$f" --quiet >/dev/null; fi
}
alerts() {
    local channel
    channel="$(gcloud beta monitoring channels list --filter="type=\"email\" AND labels.email_address=\"$ALERT_TO\"" --format='value(name)' 2>/dev/null | head -1)"
    [ -n "$channel" ] || channel="$(gcloud beta monitoring channels create --display-name="SPRUCE Mail Protection Service alerts" --type=email --channel-labels=email_address="$ALERT_TO" --format='value(name)' --quiet)" || return 1
    [ -n "$channel" ] || return 1
    ALERT_CHANNEL="$channel"
    policy "SPRUCE Mail Protection Service: an alert from the service" 'resource.type=\"cloud_run_revision\" AND jsonPayload.spruceAlert:*' \
        '{ "alert": "EXTRACT(jsonPayload.spruceAlert)", "message": "EXTRACT(jsonPayload.message)" }' \
        "The service reported something to look at: the message says what happened, what it means for mail, and what to do. docs/ALERTS.md (in the folder you installed from, or the release repository) explains every alert. The dashboard lists them: Health → Activity → Alerts." "$channel" || return 1
    policy "SPRUCE Mail Protection Service: a scheduled job failed" 'resource.type=\"cloud_scheduler_job\" AND severity>=ERROR AND resource.labels.job_id:\"spruce-\"' \
        '{ "job": "EXTRACT(resource.labels.job_id)", "why": "EXTRACT(jsonPayload.debugInfo)" }' \
        "A scheduled job couldn't reach the worker. If it says 401 or 403, see docs/INSTALL.md, Troubleshooting, The jobs and notifications are refused." "$channel" || return 1
}
if [ -z "$ALERT_TO" ]; then echo "  Alerts: not emailed (ALERT_EMAIL=off); they show in the dashboard's Health → Activity."
elif alerts; then echo "  Alerts: emailed to $ALERT_TO (the brake, held campaigns, Gmail gone quiet, failed jobs). Google charges about \$0.70 a month for the two alert policies."
else echo "  (Alerts couldn't be set up from here; they still show in the dashboard's Health → Activity. docs/INSTALL.md, Troubleshooting.)"; fi

# --- Optional, OFF by default: Google Cloud charges for these (0.5.29) ---------------------------------------
# PUBSUB_BACKLOG_ALERT=on: an email when Gmail's notifications have waited in Pub/Sub over 30 minutes (the
# worker isn't taking them). A metric-based alert policy: about $0.40 a month at Google's published price.
BACKLOG_NAME="SPRUCE Mail Protection Service: Gmail's notifications are waiting"
backlog_alert() {
    local f="$TMP/backlog.json" id channel="${ALERT_CHANNEL:-}"
    # (the alerts' email channel, found or made just above)
    [ -n "$channel" ] || channel="$(gcloud beta monitoring channels list --filter="type=\"email\" AND labels.email_address=\"$ALERT_TO\"" --format='value(name)' 2>/dev/null | head -1)"
    [ -n "$channel" ] || return 1
    printf '%s\n' '{' \
        "  \"displayName\": \"$BACKLOG_NAME\"," \
        '  "documentation": { "content": "Gmail'"'"'s notifications have waited in Pub/Sub for over 30 minutes: the worker isn'"'"'t taking them, so new mail isn'"'"'t checked. Look at Health → Service status and Activity → Errors; bash deploy/doctor.sh checks the rest.", "mimeType": "text/markdown" },' \
        '  "combiner": "OR",' \
        '  "conditions": [ { "displayName": "Oldest waiting notification over 30 minutes", "conditionThreshold": {' \
        "    \"filter\": \"resource.type = \\\"pubsub_subscription\\\" AND resource.labels.subscription_id = \\\"gmail-spruce-push\\\" AND metric.type = \\\"pubsub.googleapis.com/subscription/oldest_unacked_message_age\\\"\"," \
        '    "aggregations": [ { "alignmentPeriod": "300s", "perSeriesAligner": "ALIGN_MAX" } ],' \
        '    "comparison": "COMPARISON_GT", "thresholdValue": 1800, "duration": "300s" } } ],' \
        '  "alertStrategy": { "autoClose": "86400s" },' \
        "  \"notificationChannels\": [ \"$channel\" ]" \
        '}' > "$f"
    id="$(gcloud monitoring policies list --filter="displayName=\"$BACKLOG_NAME\"" --format='value(name)' 2>/dev/null | head -1)"
    if [ -n "$id" ]; then gcloud monitoring policies update "$id" --policy-from-file="$f" --quiet >/dev/null
    else gcloud monitoring policies create --policy-from-file="$f" --quiet >/dev/null; fi
}
if [ "$PUBSUB_BACKLOG_ALERT" = on ]; then
    echo "  PUBSUB_BACKLOG_ALERT=on: Google Cloud charges for this alert policy (about \$0.40 a month at its published price)."
    if [ -z "$ALERT_TO" ]; then echo "  (Not set up: alerts aren't emailed, ALERT_EMAIL=off.)"
    elif backlog_alert; then echo "  Waiting notifications: emailed to $ALERT_TO when they wait over 30 minutes."
    else echo "  (The waiting-notifications alert couldn't be set up from here.)"; fi
else
    # Off: none left behind, so nothing is charged for it.
    id="$(gcloud monitoring policies list --filter="displayName=\"$BACKLOG_NAME\"" --format='value(name)' 2>/dev/null | head -1)"
    [ -z "$id" ] || { gcloud monitoring policies delete "$id" --quiet >/dev/null 2>&1 && echo "  PUBSUB_BACKLOG_ALERT is off: its alert policy was removed."; }
fi
# AUDIT_LOG=on: a copy of Health → Activity (what admins did, alerts, errors) in Cloud Logging, in its own log
# bucket kept AUDIT_LOG_DAYS (365 by default), where a Firestore wipe can't reach it. Google charges for log
# storage past 30 days ($0.01 per GiB a month at its published price): a few cents a year here. The services
# write the log lines only when it is on (AUDIT_LOG=true on both).
AUDIT_BUCKET=spruce-audit
if [ "$AUDIT_LOG" = on ]; then
    echo "  AUDIT_LOG=on: Google Cloud charges for keeping logs past 30 days (a few cents a year for this one)."
    if gcloud logging buckets describe "$AUDIT_BUCKET" --location=global >/dev/null 2>&1; then
        gcloud logging buckets update "$AUDIT_BUCKET" --location=global --retention-days="${AUDIT_LOG_DAYS:-365}" --quiet >/dev/null
    else
        gcloud logging buckets create "$AUDIT_BUCKET" --location=global --retention-days="${AUDIT_LOG_DAYS:-365}" --description="SPRUCE Mail Protection Service: Activity (what admins did, alerts)" --quiet >/dev/null
    fi
    AUDIT_FILTER='resource.type="cloud_run_revision" AND jsonPayload.spruceAudit:*'
    if gcloud logging sinks describe "$AUDIT_BUCKET" >/dev/null 2>&1; then
        gcloud logging sinks update "$AUDIT_BUCKET" "logging.googleapis.com/projects/$PROJECT/locations/global/buckets/$AUDIT_BUCKET" --log-filter="$AUDIT_FILTER" --quiet >/dev/null
    else
        gcloud logging sinks create "$AUDIT_BUCKET" "logging.googleapis.com/projects/$PROJECT/locations/global/buckets/$AUDIT_BUCKET" --log-filter="$AUDIT_FILTER" --quiet >/dev/null
    fi
    echo "  Activity is copied to the log bucket $AUDIT_BUCKET, kept ${AUDIT_LOG_DAYS:-365} days (Logs Explorer → Refine scope → Log bucket)."
elif gcloud logging sinks describe "$AUDIT_BUCKET" >/dev/null 2>&1; then
    # Off: no more copies. The bucket keeps what it has until its retention ends (delete it in the console to
    # remove it sooner).
    gcloud logging sinks delete "$AUDIT_BUCKET" --quiet >/dev/null 2>&1 && echo "  AUDIT_LOG is off: Activity is no longer copied; the log bucket $AUDIT_BUCKET keeps what it has until its retention ends."
fi
gcloud scheduler jobs run spruce-sync-feeds --location="$REGION" --quiet
if [ -n "$STOPPED" ]; then
    gcloud scheduler jobs pause spruce-renew-watches --location="$REGION" --quiet >/dev/null 2>&1 || true
    echo "  Watching stays stopped (deploy/stop.sh was run). To start it: bash deploy/install.sh"
else
    gcloud scheduler jobs resume spruce-renew-watches --location="$REGION" --quiet >/dev/null 2>&1 || true
    # Left by deploy/stop.sh: never kept around while the service is on.
    gcloud scheduler jobs delete spruce-stop-watches --location="$REGION" --quiet >/dev/null 2>&1 || true
    # Checked: the job must reach the worker (a refused job means Gmail's notifications are refused too).
    STARTED="$(date -u -d '5 seconds ago' +%Y-%m-%dT%H:%M:%S)"
    gcloud scheduler jobs run spruce-renew-watches --location="$REGION" --quiet
    job_reached_worker spruce-renew-watches "$STARTED"
fi

# Deployed with the policy now in settings.env: the dashboard's copies go, and Activity notes it.
dashboard_policy_finish "$PROJECT" "$VERSION"

step "Done"
cat <<EOF
  Dashboard:  $ADMIN_URL   (for: $WHO)
  Mode:       $MODE$( [ "$MODE" = monitor ] && echo " (nothing is moved; would-be moves are recorded)")
  Watching:   members of $PILOT_GROUP. Settings in the dashboard shows how many mailboxes are watched.
  Alerts:     $( [ -n "$ALERT_TO" ] && echo "emailed to $ALERT_TO" || echo "off (Health → Activity only)")

  The watches start within a minute. To see the worker's log:
      gcloud run services logs read spruce-worker --region=$REGION --limit=50
  After you change the group's members, apply it now (otherwise daily at 3:17 AM, $TZ_NAME), or press
  Settings → Mailboxes → Read the directory again now in the dashboard:
      gcloud scheduler jobs run spruce-renew-watches --location=$REGION
EOF
