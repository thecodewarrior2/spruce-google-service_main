#!/usr/bin/env bash
# S.P.R.U.C.E Mail Protection Service: an update started on the dashboard (Settings → Update; src/update.js).
# Not run by hand: the spruce-update job (deploy/install.sh) starts a Cloud Build as spruce-updater, whose
# steps clone spruce-google-service_main into /workspace/release and run this file's phases in order:
#
#   check   (gcloud image)  an update was asked for in the last 30 minutes (state/updateRequest), for a
#                           version newer than the one running, and no other build is on it; noted as
#                           "building" (state/update)
#   pick    (git image)     the commit asked for is on spruce-google-service_main's main branch, has that version,
#                           and doesn't change the installation itself (installLevel); its files are put
#                           in /workspace/build (release stays as downloaded, so every phase runs this
#                           file from main's newest commit)
#   image   (docker image)  /workspace/build built and stored in Artifact Registry; the build downloads the
#                           AI model from TinyPhishLLM at the commit VENDOR.json pins, checking each SHA-256
#   deploy  (gcloud image)  both services deployed with it, their settings as they are (the dashboard always
#                           on from 10,000 watched mailboxes, as install.sh does); all traffic to it
#   finish  (gcloud image)  "done" or "failed" (state/update), and a line in Activity
#
# Nothing asked for (the job also runs by itself once a year): every phase does nothing. A failed phase
# leaves a reason in /workspace/failed, and the later phases skip their work, so finish can report it.
# A deploy that stops half-way leaves one service on the new build: bash deploy/rollback.sh goes back.
set -uo pipefail
W="${SPRUCE_WORKSPACE:-/workspace}"
R="$W/release"
B="$W/build"
phase="${1:-}"
FS="${SPRUCE_FIRESTORE_URL:-https://firestore.googleapis.com/v1}/projects/${PROJECT:-}/databases/(default)/documents"
fs() { curl -sS --fail-with-body --max-time 20 -H "Authorization: Bearer $(gcloud auth print-access-token)" -H 'content-type: application/json' "$@"; }
now_ms() { date +%s%3N; }
# A Cloud Run memory limit (512Mi, 1Gi, 1.5Gi, 2G…) in MiB; empty if it can't be read.
worker_mi() { python3 -c '
import re, sys
m = re.fullmatch(r"([0-9.]+)\s*(Ki|Mi|Gi|K|M|G)?", sys.argv[1].strip())
if m:
    f = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "K": 1000 / 1048576, "M": 1e6 / 1048576, "G": 1e9 / 1048576, None: 1 / 1048576}[m.group(2)]
    print(int(round(float(m.group(1)) * f)))' "${1:-}" 2>/dev/null || true; }
failed() { echo "$1" > "$W/failed"; echo "Stopped: $1"; exit 0; }
# (0.6.261) The worker's capacity (emails per instance, the most instances): deploy/worker-scale.sh, next to this file.
. "$(dirname "${BASH_SOURCE[0]}")/worker-scale.sh"
# The worker's capacity to deploy, as "--concurrency=N --max-instances=M" words: the dashboard's choice
# (state/workerScale: Settings → Policy → Worker capacity) as it is; else settings.env's, as install.sh last read it
# (the worker's labels spruce-scale-conc and spruce-scale-max: "env-N", or "auto"); else automatic, never lowering what
# runs: 16 emails per instance only where the old 32 (or nothing known) runs, and the most instances raised to the
# automatic number where it is lower (a number set by hand in Cloud Run stays).
worker_scale_args() {
    local want dc dm conc max watched auto lc lm
    want="$(fs "$FS/state/workerScale" 2>/dev/null | worker_scale_parse)"
    IFS=, read -r dc dm <<< "$want"
    conc="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(spec.template.spec.containerConcurrency)' 2>/dev/null || true)"
    max="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(spec.template.metadata.annotations."autoscaling.knative.dev/maxScale")' 2>/dev/null || true)"
    lc="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(metadata.labels.spruce-scale-conc)' 2>/dev/null || true)"
    lm="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(metadata.labels.spruce-scale-max)' 2>/dev/null || true)"
    if [ -n "$dc" ]; then conc="$dc"
    elif [[ "$lc" =~ ^env-([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" -ge "$WORKER_SCALE_CONC_MIN" ] && [ "${BASH_REMATCH[1]}" -le "$WORKER_SCALE_CONC_MAX" ]; then conc="${BASH_REMATCH[1]}"
    elif ! [[ "$conc" =~ ^[0-9]+$ ]] || [ "$conc" = 32 ] || [ "$conc" = 80 ] || [ "$conc" = 0 ]; then conc=$WORKER_SCALE_CONCURRENCY; fi
    watched="$(fs "$FS/state/watchedCount" 2>/dev/null | python3 -c '
import json, sys
v = json.load(sys.stdin).get("fields", {}).get("value", {})
n = v.get("integerValue", v.get("doubleValue"))
if n is not None: print(int(float(n)))' 2>/dev/null || true)"
    auto="$(worker_scale_auto_max "$watched" "$conc")"
    if [ -n "$dm" ]; then max="$dm"
    elif [[ "$lm" =~ ^env-([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" -ge 1 ] && [ "${BASH_REMATCH[1]}" -le "$WORKER_SCALE_MAX" ]; then max="${BASH_REMATCH[1]}"
    elif ! [[ "$max" =~ ^[0-9]+$ ]] || [ "$max" -lt "$auto" ]; then max="$auto"; fi
    printf -- '--concurrency=%s --max-instances=%s' "$conc" "$max"
}
# A Firestore document's fields from KEY=VALUE pairs (numbers stay numbers): {"fields":{"value":{"mapValue":…}}}
state_json() {
    python3 -c '
import json, sys
f = {}
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    f[k] = {"integerValue": v} if v.isdigit() and k == "at" else {"stringValue": v}
print(json.dumps({"fields": {"value": {"mapValue": {"fields": f}}}}))' "$@"
}
set_state() { local name="$1"; shift; fs -X PATCH "$FS/state/$name" -d "$(state_json "$@")" >/dev/null; }

# (0.6.261) Settings → Policy → Worker capacity, Save and apply: with no update asked for, only the worker's
# capacity is changed (state/scaleRequest, the last 30 minutes), its build left as it is; done or failed noted in
# state/workerScaleApplied and Activity. Returns when nothing was asked.
scale_only() {
    local doc req by at args text alert=false
    scale_event() { fs -X POST "$FS/events" -d "$(python3 -c 'import json, sys; print(json.dumps({"fields": {"at": {"integerValue": sys.argv[1]}, "kind": {"stringValue": "settings"}, "text": {"stringValue": sys.argv[2]}, "alert": {"booleanValue": sys.argv[3] == "true"}}}))' "$(now_ms)" "$1" "$2")" >/dev/null || true; }
    # Not changed: noted as failed (the page shows why), an alert in Activity when $2 is true.
    scale_not() { set_state workerScaleApplied phase=failed "by=${by:-}" "at=$(now_ms)" "build=${BUILD:-}" "message=$1"; scale_event "The worker's capacity wasn't changed: $1" "${2:-false}"; echo "The worker's capacity wasn't changed: $1"; }
    # No request (404) is the usual case. Any other answer (permissions, say): noted, so the page doesn't wait.
    if ! doc="$(fs "$FS/state/scaleRequest" 2>/dev/null)"; then
        grep -q 'NOT_FOUND' <<<"$doc" && return 0
        echo "Couldn't read the worker capacity request from Firestore (state/scaleRequest): ${doc:-no answer}" >&2
        scale_not "its request couldn't be read from Firestore (state/scaleRequest). Cloud Build's history has the log (tag spruce-update)." true
        return 0
    fi
    req="$(printf '%s' "$doc" | python3 -c '
import json, sys
v = (json.load(sys.stdin).get("fields", {}).get("value") or {}).get("mapValue", {}).get("fields", {})
print(v.get("by", {}).get("stringValue", "") + "\t" + str(v.get("at", {}).get("integerValue", "0")))' 2>/dev/null || true)"
    IFS=$'\t' read -r by at <<< "$req"
    fs -X DELETE "$FS/state/scaleRequest" >/dev/null 2>&1 || true
    [ -n "${by:-}" ] && [[ "${at:-}" =~ ^[0-9]+$ ]] || { scale_not "its request was unreadable. Save and apply again."; return 0; }
    [ $(( $(now_ms) - at )) -lt 1800000 ] || { scale_not "it was asked for more than 30 minutes ago (the job didn't start in time). Save and apply again."; return 0; }
    # After bash deploy/rollback.sh the traffic stays on an earlier revision: a new revision from this setting would get
    # none of it (and would carry the build rolled back from). Left to the next update or install, which moves the traffic.
    if lat="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(status.traffic[0].latestRevision)' 2>/dev/null)" && [ "${lat,,}" != true ]; then
        scale_not "the worker's traffic is held on an earlier build (bash deploy/rollback.sh). It applies at the next update (Settings → Update) or install."
        return 0
    fi
    args="$(worker_scale_args)"
    # (word splitting wanted: two --flag=number words)
    # shellcheck disable=SC2086
    if gcloud run services update spruce-worker --region="$REGION" $args --quiet >/dev/null; then
        text="The worker's capacity was changed (${args//--/}), asked for by $by on the dashboard (Settings → Policy → Worker capacity). Its build is unchanged."
        set_state workerScaleApplied phase=done "by=$by" "at=$(now_ms)" "build=${BUILD:-}" "args=$args"
    else
        text="The worker's capacity couldn't be changed (${args//--/}), asked for by $by on the dashboard: Cloud Build's history has the log (tag spruce-update). The worker runs as before."
        set_state workerScaleApplied phase=failed "by=$by" "at=$(now_ms)" "build=${BUILD:-}" "args=$args" "message=gcloud run services update failed"
        alert=true
    fi
    scale_event "$text" "$alert"
    echo "$text"
}

case "$phase" in
check)
    rm -f "$W/skip" "$W/request.env" "$W/failed" "$W/picked" "$W/built" "$W/deployed"; rm -rf "$B"
    # No request (404) is the usual case: nothing to do. Any other answer (permissions, say) fails the
    # build, so Cloud Build's history shows it, and the dashboard shows the update as not finished.
    if ! doc="$(fs "$FS/state/updateRequest" 2>/dev/null)"; then
        if grep -q 'NOT_FOUND' <<<"$doc"; then scale_only; echo "No update was asked for: nothing to do."; touch "$W/skip"; exit 0; fi
        echo "Couldn't read the update request from Firestore (state/updateRequest): ${doc:-no answer}" >&2; touch "$W/skip"; exit 1
    fi
    req="$(printf '%s' "$doc" | python3 -c '
import json, sys
v = (json.load(sys.stdin).get("fields", {}).get("value") or {}).get("mapValue", {}).get("fields", {})
s = lambda k: v.get(k, {}).get("stringValue", "")
print("\t".join([s("version"), s("commit"), s("by"), str(v.get("at", {}).get("integerValue", "0")), s("modelRepo") or "-"]))' 2>/dev/null || true)"
    IFS=$'\t' read -r VERSION COMMIT BY AT MODEL_REPO <<< "$req"
    [ "${MODEL_REPO:-}" != - ] || MODEL_REPO=""
    [ -n "${VERSION:-}" ] && [ -n "${COMMIT:-}" ] || { echo "No update was asked for: nothing to do."; touch "$W/skip"; exit 0; }
    # Another build already on it (the job run twice: by the button and by hand, say): this one leaves it
    # alone, and changes nothing. A build "building" for longer than the build's timeout (45 minutes) has stopped.
    cur="$(fs "$FS/state/update" 2>/dev/null | python3 -c '
import json, sys
v = (json.load(sys.stdin).get("fields", {}).get("value") or {}).get("mapValue", {}).get("fields", {})
print("\t".join([v.get("phase", {}).get("stringValue", ""), str(v.get("at", {}).get("integerValue", "0")), v.get("build", {}).get("stringValue", "") or "-"]))' 2>/dev/null || true)"
    IFS=$'\t' read -r CUR_PHASE CUR_AT CUR_BUILD <<< "$cur"
    if [ "${CUR_PHASE:-}" = building ] && [ $(( $(now_ms) - ${CUR_AT:-0} )) -lt 2700000 ] && [ "${CUR_BUILD:-}" != "${BUILD:-}" ]; then
        echo "An update is already under way (build ${CUR_BUILD}): this build leaves it to that one."; touch "$W/skip"; exit 0
    fi
    FROM="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(metadata.labels.spruce-version)' 2>/dev/null | tr '-' '.')"
    LEVEL="$(gcloud run services describe spruce-worker --region="$REGION" --format='value(metadata.labels.spruce-install-level)' 2>/dev/null)"
    refuse() {
        echo "Not updating: $1"
        set_state update phase=failed "version=$VERSION" "from=$FROM" "by=$BY" "at=$(now_ms)" "message=$1"
        fs -X DELETE "$FS/state/updateRequest" >/dev/null 2>&1 || true
        touch "$W/skip"; exit 0
    }
    [ $(( $(now_ms) - ${AT:-0} )) -lt 1800000 ] || refuse "it was asked for more than 30 minutes ago"
    [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || refuse "the commit asked for isn't one"
    [ -n "$FROM" ] && [ "$(printf '%s\n%s\n' "$FROM" "$VERSION" | sort -V | tail -1)" = "$VERSION" ] && [ "$FROM" != "$VERSION" ] || refuse "$VERSION isn't newer than the version running (${FROM:-unknown})"
    # (0.6.9) Where the build downloads the AI model from (the dashboard's model repository): an https address
    # only; none (a request from before 0.6.9) is the repository the version pins (VENDOR.json).
    if [ -n "${MODEL_REPO:-}" ] && ! [[ "$MODEL_REPO" =~ ^https://[A-Za-z0-9.-]+/[A-Za-z0-9._~%/-]+$ ]]; then failed "the model repository in the request isn't a usable https address"; fi
    printf 'VERSION=%q\nCOMMIT=%q\nBY=%q\nFROM=%q\nLEVEL=%q\nMODEL_REPO=%q\n' "$VERSION" "$COMMIT" "$BY" "$FROM" "${LEVEL:-0}" "${MODEL_REPO:-}" > "$W/request.env"
    set_state update phase=building "version=$VERSION" "from=$FROM" "by=$BY" "at=$(now_ms)" "build=${BUILD:-}"
    echo "Updating from $FROM to $VERSION (commit $COMMIT), asked for by $BY."
    ;;
pick)
    [ -f "$W/request.env" ] && [ ! -f "$W/skip" ] || exit 0
    . "$W/request.env"
    cd "$R" || failed "the release wasn't downloaded"
    git fetch -q origin main 2>/dev/null || true
    git merge-base --is-ancestor "$COMMIT" origin/main 2>/dev/null || failed "commit $COMMIT isn't on spruce-google-service_main's main branch"
    rm -rf "$B"; mkdir -p "$B"
    git archive "$COMMIT" | tar -x -C "$B" || failed "commit $COMMIT couldn't be unpacked"
    cd "$B" || failed "commit $COMMIT couldn't be unpacked"
    v="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' package.json | head -1)"
    [ "$v" = "$VERSION" ] || failed "commit $COMMIT is version ${v:-unknown}, not $VERSION"
    lvl="$(sed -n 's/^ *"installLevel": *\([0-9]*\).*/\1/p' package.json | head -1)"
    [ "${lvl:-0}" -le "${LEVEL:-0}" ] || failed "$VERSION changes the installation itself (installLevel ${lvl}): install it from Cloud Shell with bash deploy/update.sh"
    model="$(sed -n 's/.*"model": *"\([^"]*\)".*/\1/p' vendor/spruce/VENDOR.json 2>/dev/null | head -1)"
    # The AI model: the image build downloads it from TinyPhishLLM at this commit (Dockerfile, tools/fetch-model.js).
    mcommit="$(sed -n 's/.*"commit": *"\([0-9a-f]\{40\}\)".*/\1/p' vendor/spruce/VENDOR.json 2>/dev/null | head -1)"
    printf 'IMAGE=%q\nMODEL=%q\nMODEL_COMMIT=%q\nNEWLEVEL=%q\n' "$REGION-docker.pkg.dev/$PROJECT/spruce/mail-protection:$VERSION-c${COMMIT:0:12}" "${model:-unknown}" "${mcommit:-}" "${lvl:-0}" >> "$W/request.env"
    touch "$W/picked"
    ;;
image)
    [ -f "$W/picked" ] || exit 0
    . "$W/request.env"
    echo "The AI model, phish-tiny $MODEL, comes from TinyPhishLLM at ${MODEL_COMMIT:-?} (downloaded and checked by the build)."
    docker build --build-arg MODEL_REPO="${MODEL_REPO:-}" -t "$IMAGE" "$B" || failed "the image didn't build (it downloads the AI model from ${MODEL_REPO:-the repository the version pins}: the build's log says if that failed)"
    docker push "$IMAGE" || failed "the image couldn't be stored in Artifact Registry"
    touch "$W/built"
    ;;
deploy)
    [ -f "$W/built" ] || exit 0
    . "$W/request.env"
    labels="spruce-version=${VERSION//./-},spruce-model=${MODEL//./-},spruce-install-level=${NEWLEVEL}"
    # The dashboard always on from 10,000 watched mailboxes (as deploy/install.sh); unknown: left as it is.
    watched="$(fs "$FS/state/watchedCount" 2>/dev/null | python3 -c '
import json, sys
v = json.load(sys.stdin).get("fields", {}).get("value", {})
n = v.get("integerValue", v.get("doubleValue"))
if n is not None: print(int(float(n)))' 2>/dev/null || true)"
    admin_min=()
    if [[ "$watched" =~ ^[0-9]+$ ]]; then if [ "$watched" -ge 10000 ]; then admin_min=(--min-instances=1); else admin_min=(--min-instances=0); fi; fi
    for s in spruce-worker spruce-admin; do
        # (0.6.123) The dashboard 2 GiB (it reads emails for the retraining export, Check an email and an email's page): 1 GiB
        # ran out of memory. Set here too, so Settings → Update gives it without install.sh.
        extra=(); [ "$s" != spruce-admin ] || extra=("${admin_min[@]}" --memory=2Gi --update-env-vars=NODE_OPTIONS=--max-old-space-size=1280)
        # (0.6.155) The worker at least 1.5 GiB (as install.sh): a long-running instance reached 96% of 1 GiB. More set by
        # hand (Cloud Run → Edit) is kept; unknown: left as it is.
        if [ "$s" = spruce-worker ]; then
            mem="$(gcloud run services describe "$s" --region="$REGION" --format='value(spec.template.spec.containers[0].resources.limits.memory)' 2>/dev/null || true)"
            mi="$(worker_mi "$mem")"
            if [[ "$mi" =~ ^[0-9]+$ ]] && [ "$mi" -lt 1536 ]; then extra=(--memory=1536Mi); fi
        fi
        # (0.6.253) The worker's startup probe (as install.sh): no email to a new instance until /healthz answers 200 (it has
        # read the threat lists and the rest, at most a minute). Set here too, so Settings → Update gives it without
        # install.sh; a gcloud that refuses it deploys without it, as before.
        # (0.6.261) Its capacity: the dashboard's choice, else automatic (worker_scale_args); a capacity change asked for
        # meanwhile is applied with it.
        if [ "$s" = spruce-worker ]; then
            read -r -a scale <<< "$(worker_scale_args)"; extra+=("${scale[@]}")
            fs -X DELETE "$FS/state/scaleRequest" >/dev/null 2>&1 || true
            gcloud run deploy "$s" --image="$IMAGE" --region="$REGION" --update-labels="$labels" "${extra[@]}" \
                --startup-probe=httpGet.path=/healthz,initialDelaySeconds=0,periodSeconds=2,timeoutSeconds=2,failureThreshold=45 --quiet >/dev/null \
                || { echo "Deploying the worker without the startup probe."; gcloud run deploy "$s" --image="$IMAGE" --region="$REGION" --update-labels="$labels" "${extra[@]}" --quiet >/dev/null; } \
                || failed "$s couldn't be deployed"
        else
            gcloud run deploy "$s" --image="$IMAGE" --region="$REGION" --update-labels="$labels" "${extra[@]}" --quiet >/dev/null || failed "$s couldn't be deployed"
        fi
        gcloud run services update-traffic "$s" --region="$REGION" --to-latest --quiet >/dev/null || failed "$s's traffic couldn't be moved to the new build"
    done
    touch "$W/deployed"
    ;;
finish)
    [ -f "$W/request.env" ] || exit 0
    . "$W/request.env"
    if [ -f "$W/deployed" ]; then
        set_state update phase=done "version=$VERSION" "from=$FROM" "by=$BY" "at=$(now_ms)" "build=${BUILD:-}"
        text="The update from $FROM to $VERSION finished: both services run $VERSION, with the AI model phish-tiny ${MODEL:-unknown} from TinyPhishLLM${MODEL_COMMIT:+ (${MODEL_COMMIT:0:7})} (started by $BY on the dashboard)."
        alert=false
    else
        why="$(cat "$W/failed" 2>/dev/null || echo 'it stopped')"
        set_state update phase=failed "version=$VERSION" "from=$FROM" "by=$BY" "at=$(now_ms)" "build=${BUILD:-}" "message=$why"
        text="The update from $FROM to $VERSION failed: $why. Nothing changed, unless the deploy stopped half-way (then bash deploy/rollback.sh goes back). Cloud Build's history has the log (tag spruce-update)."
        alert=true
    fi
    fs -X DELETE "$FS/state/updateRequest" >/dev/null 2>&1 || true
    body="$(python3 -c 'import json, sys; print(json.dumps({"fields": {"at": {"integerValue": sys.argv[1]}, "kind": {"stringValue": "update"}, "text": {"stringValue": sys.argv[2]}, "alert": {"booleanValue": sys.argv[3] == "true"}}}))' "$(now_ms)" "$text" "$alert")"
    fs -X POST "$FS/events" -d "$body" >/dev/null || true
    echo "$text"
    [ -f "$W/deployed" ]   # (the build shows as failed when the update did)
    ;;
*) echo "Usage: deploy/cloud-update.sh check|pick|image|deploy|finish (run by the spruce-update Cloud Build)" >&2; exit 2 ;;
esac
