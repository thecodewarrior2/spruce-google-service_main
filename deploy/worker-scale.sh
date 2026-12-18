# S.P.R.U.C.E Mail Protection Service: the worker's capacity (0.6.261), for deploy/install.sh and
# deploy/cloud-update.sh (Settings → Update, and Settings → Policy → Worker capacity's Save and apply), which source
# this file (it isn't run on its own). src/worker-scale.js works out the same numbers for the dashboard.
#
# Two numbers:
#   - emails per instance (Cloud Run's --concurrency): how many Gmail notifications one worker instance takes at once.
#     The same for every district: it is what one instance can handle. Each checks at most 12 emails at once
#     (src/pipeline.js, EMAIL_SLOTS); above that the others wait inside it, so 16 leaves a few waiting, not 20.
#     Before 0.6.261: 32.
#   - the most instances (--max-instances): this one follows the district's size. Automatic: at least as many as hold
#     as many emails at once as 30 instances of 32 did (960), so no district has less room than before, and one
#     instance per 50 watched mailboxes above that; at most 100 (WORKER_SCALE_MAX).
# An admin's choice on the dashboard (state/workerScale) comes first; then settings.env's (WORKER_CONCURRENCY,
# WORKER_MAX_INSTANCES); then the automatic ones.
#
#   worker_scale_auto_max WATCHED CONCURRENCY    the automatic most instances (WATCHED empty: not known yet)
#   worker_scale_parse                           state/workerScale's Firestore document on stdin → "CONCURRENCY,MAX"
#                                                (each empty when automatic or not set; read with IFS=, : with a tab,
#                                                read would drop an empty first value and shift the second into it)

WORKER_SCALE_CONCURRENCY=16
WORKER_SCALE_ROOM=960
WORKER_SCALE_PER=50
WORKER_SCALE_MAX=100
WORKER_SCALE_CONC_MIN=4
WORKER_SCALE_CONC_MAX=64

worker_scale_auto_max() {
    local watched="${1:-}" conc="${2:-$WORKER_SCALE_CONCURRENCY}" floor by=0 m
    [[ "$conc" =~ ^[0-9]+$ ]] && [ "$conc" -ge 1 ] || conc=$WORKER_SCALE_CONCURRENCY
    floor=$(( (WORKER_SCALE_ROOM + conc - 1) / conc ))
    [[ "$watched" =~ ^[0-9]+$ ]] && by=$(( (watched + WORKER_SCALE_PER - 1) / WORKER_SCALE_PER ))
    m=$(( floor > by ? floor : by ))
    [ "$m" -le "$WORKER_SCALE_MAX" ] || m=$WORKER_SCALE_MAX
    [ "$m" -ge 1 ] || m=1
    printf '%s' "$m"
}

worker_scale_parse() {
    python3 -c '
import json, sys
try: v = (json.load(sys.stdin).get("fields", {}).get("value") or {}).get("mapValue", {}).get("fields", {})
except Exception: v = {}
def n(k, lo, hi):
    x = v.get(k, {})
    i, d = x.get("integerValue"), x.get("doubleValue")
    if isinstance(i, str) and i.isdigit(): x = int(i)
    elif isinstance(d, (int, float)) and not isinstance(d, bool) and float(d).is_integer(): x = int(d)
    else: return ""
    return str(x) if lo <= x <= hi else ""
print(n("concurrency", '"$WORKER_SCALE_CONC_MIN"', '"$WORKER_SCALE_CONC_MAX"') + "," + n("maxInstances", 1, '"$WORKER_SCALE_MAX"'))' 2>/dev/null || printf ',\n'
}
