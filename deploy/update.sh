#!/usr/bin/env bash
# S.P.R.U.C.E Mail Protection Service: upgrade to the newest approved version, without uploading a zip.
# In Cloud Shell, from the folder you installed or last upgraded from:
#     bash deploy/update.sh
# It downloads the repository of approved releases (spruce-google-service_main: only versions the maintainer
# tried and approved), unpacks the newest next to this folder, and runs its deploy/upgrade.sh. That
# copies your settings, shows what changes (the version, the AI model's version, what's new) and asks
# before changing anything. Each version pins its AI model (phish-tiny): one commit of TinyPhishLLM, the
# model's own public repository, and each file's SHA-256 (vendor/spruce/VENDOR.json). Building the image
# downloads it from there and checks it, so the model changes only when an approved version pins a new one.
set -euo pipefail
cd "$(dirname "$0")/.."
HERE="$(pwd -P)"
# (0.6.9) Where from: RELEASES_REPO in this folder's deploy/settings.env (no default; deploy/repos.sh).
[ -f deploy/repos.sh ] && . deploy/repos.sh
RELEASES="${SPRUCE_RELEASES:-}"
if [ -z "$RELEASES" ] && [ -f deploy/settings.env ]; then
    RELEASES="$(sed -n 's/^[[:space:]]*RELEASES_REPO[[:space:]]*=[[:space:]]*//p' deploy/settings.env | tr -d '\r' | tail -1 | sed 's/[[:space:]]*$//')"
    [ -z "$RELEASES" ] || RELEASES="$(repo_url "$RELEASES")"
fi
fail() { printf '\n\033[31mStopped:\033[0m %s\n' "$*" >&2; exit 1; }
version() { sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$1/package.json" | head -1; }

[ -f deploy/settings.env ] || fail "no deploy/settings.env here: run this from the folder you installed or upgraded from."
[ -n "$RELEASES" ] || fail "RELEASES_REPO isn't set in deploy/settings.env: set it to your release repository (the maintainer's, as an example: ${EXAMPLE_RELEASES_REPO:-https://github.com/thecodewarrior2/spruce-google-service_main}), then run this again."
command -v git >/dev/null || fail "git is not installed (use Cloud Shell)."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
echo "Getting the newest approved version from $RELEASES ..."
# (0.6.247) A private GitHub release repository: with the token kept in Secret Manager (spruce-releases-token; set on
# Settings → Update or with bash deploy/set-releases-token.sh), read with your own Cloud Shell sign-in. Given to git
# in its environment (never on a command line, in the address or on the screen) and sent to github.com only.
PROJECT_ID="$(sed -n 's/^[[:space:]]*PROJECT[[:space:]]*=[[:space:]]*//p' deploy/settings.env | tr -d '\r"' | tail -1 | sed 's/[[:space:]]*$//')"
TOKEN=""
case "$RELEASES" in https://github.com/*)
    if [ -n "$PROJECT_ID" ] && command -v gcloud >/dev/null; then TOKEN="$(gcloud secrets versions access latest --secret=spruce-releases-token --project="$PROJECT_ID" 2>/dev/null || true)"; fi ;;
esac
cloned=""
if [ -n "$TOKEN" ]; then
    echo "(with the release repository token from Secret Manager)"
    # (added after any git settings already in the environment; export is part of bash: nothing on a command line)
    if ( n="${GIT_CONFIG_COUNT:-0}"; export GIT_CONFIG_COUNT=$((n + 1)) "GIT_CONFIG_KEY_$n=http.https://github.com/.extraheader" \
            "GIT_CONFIG_VALUE_$n=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
         git clone --quiet --depth 1 "$RELEASES" "$TMP/release" 2>"$TMP/err" ); then cloned=1
    else echo "GitHub refused the release repository token, or it doesn't cover $RELEASES: trying without it. (Replace it: bash deploy/set-releases-token.sh)"; rm -rf "$TMP/release"; fi
fi
TOKEN=""
[ -n "$cloned" ] || git clone --quiet --depth 1 "$RELEASES" "$TMP/release" 2>"$TMP/err" || fail "couldn't download it: $(tail -1 "$TMP/err")$(case "$RELEASES" in https://github.com/*) echo " (a private repository needs a read-only token: bash deploy/set-releases-token.sh)";; esac)"
NEW="$(version "$TMP/release")" CUR="$(version .)"
[ -n "$NEW" ] || fail "the download has no version (no package.json)."
if [ "$NEW" = "$CUR" ]; then echo "This folder is already $CUR, the newest approved version. To deploy it again: bash deploy/install.sh"; exit 0; fi
[ "$(printf '%s\n%s\n' "$CUR" "$NEW" | sort -V | tail -1)" = "$NEW" ] || fail "the newest approved version ($NEW) is older than this folder's ($CUR): nothing to update."
DEST="$(dirname "$HERE")/spruce-mail-protection-$NEW"
[ ! -e "$DEST" ] || fail "$DEST already exists: run bash deploy/upgrade.sh from there, or remove it first."
mkdir -p "$DEST"
git -C "$TMP/release" archive HEAD | tar -x -C "$DEST"
echo "Unpacked $NEW in $DEST (commit $(git -C "$TMP/release" rev-parse --short HEAD))."
cd "$DEST"
# (0.6.14) exec replaces this script, so its EXIT trap would never run: the download is removed first.
rm -rf "$TMP"; trap - EXIT
exec bash deploy/upgrade.sh "$HERE"
