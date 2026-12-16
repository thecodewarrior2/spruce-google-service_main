#!/usr/bin/env bash
# S.P.R.U.C.E Mail Protection Service (0.6.247): set the read-only GitHub token for a PRIVATE release repository
# (docs/INSTALL.md, "A private release repository"). Run in Cloud Shell from the folder you installed or last
# upgraded from:
#     bash deploy/set-releases-token.sh            # asks for the token (it isn't shown as you paste it)
#     bash deploy/set-releases-token.sh --remove   # destroys every copy of it
# The same as Settings → Update → Release repository token on the dashboard. The token is tested with GitHub first
# (it must read RELEASES_REPO's newest commit), then kept in Secret Manager (spruce-releases-token, made by
# install.sh) and nowhere else: older copies are destroyed. Firestore gets only that a token is saved, its version,
# who saved it, when, its kind and when GitHub says it expires (the dashboard shows these, and emails the admins
# 14 and 3 days before it expires). It is never written on a command line, in a file outside a private temporary
# folder (deleted at the end), on the screen or in a log.
#
# Make the token on GitHub: Settings → Developer settings → Personal access tokens → Fine-grained tokens →
# Generate new token: Repository access "Only select repositories" (the release repository alone), Permissions →
# Repository permissions → Contents: Read-only (Metadata: Read-only comes with it), and an expiry date. A classic
# token (ghp_…) works too, but it reads every repository its owner can: use a fine-grained one.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { printf '\n\033[31mStopped:\033[0m %s\n' "$*" >&2; exit 1; }
SETTINGS=deploy/settings.env
SECRET=spruce-releases-token
[ -f "$SETTINGS" ] || fail "no $SETTINGS here: run this from the folder you installed or upgraded from."
get() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$SETTINGS" | tr -d '\r"' | tail -1 | sed 's/[[:space:]]*$//'; }
PROJECT="$(get PROJECT)"
[ -n "$PROJECT" ] || fail "PROJECT must be set in $SETTINGS."
[ -f deploy/repos.sh ] && . deploy/repos.sh
RELEASES="$(get RELEASES_REPO)"; [ -z "$RELEASES" ] || RELEASES="$(repo_url "$RELEASES")"
command -v gcloud >/dev/null || fail "gcloud is not installed (use Cloud Shell)."
gcloud secrets describe "$SECRET" --project="$PROJECT" >/dev/null 2>&1 \
    || fail "Secret Manager has no $SECRET in $PROJECT yet: install 0.6.247 or later first (bash deploy/update.sh, or bash deploy/install.sh), then run this again."
ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
FS="https://firestore.googleapis.com/v1/projects/$PROJECT/databases/(default)/documents"
fs() { curl -sS --fail-with-body --max-time 20 -H "Authorization: Bearer $(gcloud auth print-access-token)" -H 'content-type: application/json' "$@"; }
now_ms() { date +%s%3N; }
# A Firestore value from JSON (python: booleans, numbers, null and strings as Firestore writes them).
doc() { python3 -c '
import json, sys
def v(x):
    if x is None: return {"nullValue": None}
    if isinstance(x, bool): return {"booleanValue": x}
    if isinstance(x, int): return {"integerValue": str(x)}
    return {"stringValue": str(x)}
d = json.loads(sys.argv[1])
print(json.dumps({"fields": {"value": {"mapValue": {"fields": {k: v(x) for k, x in d.items()}}}}}))' "$1"; }
destroy_others() {   # every enabled or disabled version but $1
    local v
    for v in $(gcloud secrets versions list "$SECRET" --project="$PROJECT" --filter='state:ENABLED OR state:DISABLED' --format='value(name)' 2>/dev/null); do
        v="${v##*/}"; [ "$v" = "${1:-}" ] || gcloud secrets versions destroy "$v" --secret="$SECRET" --project="$PROJECT" --quiet >/dev/null
    done
}
activity() {
    local body
    body="$(python3 -c 'import json,sys; print(json.dumps({"fields": {"at": {"integerValue": sys.argv[1]}, "kind": {"stringValue": "release-token"}, "admin": {"booleanValue": True}, "by": {"stringValue": sys.argv[3]}, "text": {"stringValue": sys.argv[2]}}}))' "$(now_ms)" "$1" "${ACCOUNT:-}")"
    fs -X POST "$FS/events" -d "$body" >/dev/null || echo "  (Couldn't add the entry to Activity; everything else is done.)"
}

if [ "${1:-}" = --remove ]; then
    destroy_others ""
    fs -X PATCH "$FS/state/releasesTokenKey" -d "$(doc "{\"set\": false, \"version\": \"\", \"by\": \"${ACCOUNT:-Cloud Shell}\", \"at\": $(now_ms)}")" >/dev/null || fail "every copy was destroyed, but Firestore couldn't be told (the dashboard notices within an hour)."
    activity "${ACCOUNT:-Someone in Cloud Shell} removed the release repository token (deploy/set-releases-token.sh): every copy in Secret Manager was destroyed. A private release repository can't be read until a token is set again."
    echo "Removed: every copy of the release repository token was destroyed."
    exit 0
fi

case "$RELEASES" in https://github.com/*) ;; "") fail "RELEASES_REPO isn't set in $SETTINGS." ;; *) fail "a token is only used with a GitHub release repository; RELEASES_REPO is $RELEASES." ;; esac
REPO_PATH="${RELEASES#https://github.com/}"; REPO_PATH="${REPO_PATH%.git}"; REPO_PATH="${REPO_PATH%/}"
if [ -t 0 ]; then
    echo "The release repository: $RELEASES"
    read -r -s -p "Paste the read-only GitHub token (it isn't shown), then press Enter: " TOKEN; echo
else
    IFS= read -r TOKEN || true
fi
TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
[[ "$TOKEN" =~ ^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{30,255})$ ]] || fail "that doesn't look like a GitHub token (github_pat_… or ghp_…). Nothing was changed."
KIND=classic; [[ "$TOKEN" == github_pat_* ]] && KIND=fine-grained
TMP="$(mktemp -d)"; chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
( umask 077; printf 'Authorization: Bearer %s\n' "$TOKEN" > "$TMP/auth" )

echo "Testing it with GitHub ($REPO_PATH) ..."
code="$(curl -sS --max-time 20 -D "$TMP/headers" -o "$TMP/body" -w '%{http_code}' -H @"$TMP/auth" -H 'accept: application/vnd.github+json' -H 'x-github-api-version: 2022-11-28' "https://api.github.com/repos/$REPO_PATH/commits/main" 2>/dev/null || true)"
rm -f "$TMP/auth"
case "$code" in
    200) ;;
    401) fail "GitHub refused the token (HTTP 401): it has expired, was revoked or was mistyped. Nothing was changed." ;;
    403|404) fail "GitHub accepted the token but it can't read $RELEASES (HTTP $code): give it read access to that repository (Repository access → that repository, Contents: Read-only). Nothing was changed." ;;
    *) fail "GitHub answered ${code:-nothing} (try again in a minute). Nothing was changed." ;;
esac
EXPIRES="$(sed -n 's/^[Gg]ithub-[Aa]uthentication-[Tt]oken-[Ee]xpiration:[[:space:]]*//p' "$TMP/headers" | tr -d '\r' | head -1)"
EXP_MS=null
if [ -n "$EXPIRES" ]; then
    EXP_MS="$(python3 -c '
import re, sys
from datetime import datetime, timezone, timedelta
m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})\s*(UTC|Z|[+-]\d{2}:?\d{2})?$", sys.argv[1].strip())
if not m: print("null"); sys.exit()
tz = m.group(3) or "UTC"
off = timedelta(0) if tz in ("UTC", "Z") else (1 if tz[0] == "+" else -1) * timedelta(hours=int(tz[1:3]), minutes=int(tz[-2:]))
t = datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone(off))
print(int(t.timestamp() * 1000))' "$EXPIRES")"
fi

VERSION="$(printf '%s' "$TOKEN" | gcloud secrets versions add "$SECRET" --project="$PROJECT" --data-file=- --format='value(name)' 2>/dev/null)" || fail "Secret Manager didn't take the token (do you have Secret Manager Admin on $PROJECT?). Nothing was changed."
TOKEN=""
VERSION="${VERSION##*/}"
[ -n "$VERSION" ] || fail "Secret Manager didn't say which version it added."
destroy_others "$VERSION"
AT="$(now_ms)"
fs -X PATCH "$FS/state/releasesTokenKey" -d "$(doc "{\"set\": true, \"version\": \"$VERSION\", \"by\": \"${ACCOUNT:-Cloud Shell}\", \"at\": $AT}")" >/dev/null || fail "the token was saved in Secret Manager, but Firestore couldn't be told: run this again."
fs -X PATCH "$FS/state/releasesTokenExpiry" -d "$(doc "{\"version\": \"$VERSION\", \"expiresAt\": $EXP_MS, \"kind\": \"$KIND\", \"at\": $AT}")" >/dev/null || true
WHEN="no expiry date"; [ "$EXP_MS" = null ] || WHEN="it expires on $(date -u -d "@$((EXP_MS / 1000))" +%Y-%m-%d 2>/dev/null || echo "$EXPIRES")"
activity "${ACCOUNT:-Someone in Cloud Shell} set the release repository token (deploy/set-releases-token.sh): a $KIND GitHub token that GitHub accepted for $RELEASES; $WHEN. It is kept in Secret Manager; older copies were destroyed."
echo "Saved: a $KIND token, accepted by GitHub for $RELEASES ($WHEN). Older copies were destroyed."
[ "$KIND" = fine-grained ] || echo "  (A classic token reads every repository its owner can: a fine-grained one, for the release repository alone, is safer.)"
echo "Settings → Update now reads the private repository with it, and updates download with it."
