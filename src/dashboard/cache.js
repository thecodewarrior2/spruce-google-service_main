'use strict';
// The dashboard's copy of the records (one per dashboard instance). The first use reads the records of
// the last startDays (32: the 30 days Today and the other pages show first, from the midnight
// before, with a day to spare); a page that shows
// more (Last 90 days) has the older ones read then, up to the retention period, and they are forgotten
// again after OLDER_KEPT_MS without such a page. After that, only records saved or changed since (each
// one has updatedAt), at most every refreshMs (from a minute before the newest change seen, so a record
// saved in the same millisecond, or by an instance whose clock is a little behind, isn't missed; seen
// twice is harmless). Without it, every page of every open dashboard (they update themselves every 30 s)
// read up to 20,000 records from Firestore, which a district's dashboard left open would pay for.
const DAY = 24 * 60 * 60 * 1000;
const OVERLAP_MS = 60 * 1000;
// (0.6.7) The records changed since the last look, read CHANGED_PAGE at a time from exactly where the last page
// ended (by updatedAt, then the document's id), at most CHANGED_PAGES pages per look. Before, a minute with more
// than 5,000 changes (a campaign to most of a district, or a whole campaign released) left the cache reading the
// same 5,000 records every 15 s, the newer ones never.
const CHANGED_PAGE = 5000, CHANGED_PAGES = 20;
const PAGE = 10000;                       // records read at a time when the cache starts
// (0.6.197) A first read of more than a day or two is split into SLICES periods read at the same time: one query of a
// month of a district's records took 20 to 50 seconds on a new instance (Review's counts and Campaigns waited for it).
const SLICES = 8, SLICE_MIN_MS = 2 * DAY;
const OLDER_KEPT_MS = 60 * 60 * 1000;
const zlib = require('zlib'), { promisify } = require('util');
const gzip = promisify(zlib.gzip), gunzip = promisify(zlib.gunzip);     // records older than startDays, kept this long after a page last used them
const INTERNED = 200000;                  // distinct strings shared between records (then started again)

// What the dashboard's pages use of a record (src/dashboard/aggregate.js, the lists, the CSV, the review
// queues), and nothing else: an email's own page reads the whole record from the store. The signs kept are
// those that count for "top reasons" (weight 2 or more). Strings that repeat (a campaign's sender, subject
// and signs) are shared, not copied. About a fifth of a full record's memory: a district's 60 days
// (180,000 records) fit in the dashboard's memory.
const verOf = (v, I) => Object.freeze({ app: I(v.app), checks: v.checks, model: I(v.model) });
function slimmer() {
    const pool = new Map();
    const I = (v) => {
        if (typeof v !== 'string') return v;
        const hit = pool.get(v);
        if (hit !== undefined) return hit;
        if (pool.size >= INTERNED) pool.clear();
        pool.set(v, v);
        return v;
    };
    const slim = (r) => Object.freeze({
        key: r.key, user: I(r.user), messageId: r.messageId, rfc822MessageId: r.rfc822MessageId, threadId: r.threadId,
        processedAt: r.processedAt, receivedAt: r.receivedAt, updatedAt: r.updatedAt,
        sender: r.sender ? Object.freeze({ name: I(r.sender.name), address: I(r.sender.address), domain: I(r.sender.domain) }) : r.sender,
        subject: I(r.subject), campaign: I(r.campaign), campaignLabel: I(r.campaignLabel),
        status: I(r.status), score: r.score, evidence: I(r.evidence), action: I(r.action), trigger: I(r.trigger), why: I(r.why), mode: I(r.mode),
        ai: r.ai ? Object.freeze({ probability: r.ai.probability, ...(typeof r.ai.spam === 'number' ? { spam: r.ai.spam } : {}), model: I(r.ai.model) }) : r.ai,
        signals: Object.freeze((r.signals || []).filter(x => x && (x.weight >= 2 || /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(String(x.kind || '')))).map(x => Object.freeze({ kind: I(x.kind), text: I(x.text), weight: x.weight }))),
        state: I(r.state), held: I(r.held), braked: r.braked, userPlaced: r.userPlaced, ownAddressUnverified: r.ownAddressUnverified,
        releasedBy: I(r.releasedBy), releasedAt: r.releasedAt, releasedByUser: r.releasedByUser, falseAlarm: r.falseAlarm, unclear: r.unclear, markedBy: I(r.markedBy), takeover: r.takeover === true ? true : undefined,
        heldMovedBy: I(r.heldMovedBy), heldMovedAt: r.heldMovedAt, inside: r.inside,
        // (0.6.44) The sender check (Review's tag and filter, the Sender lists' and the suspicious line's tests: 0.6.40),
        // a Spam answer and when an answer was given (Re-checked's "answered", 0.6.43), and why it went to Spam.
        auth: r.auth ? Object.freeze({ dmarc: I(r.auth.dmarc), headerFrom: I(r.auth.headerFrom) }) : r.auth, spam: r.spam, spamSender: I(r.spamSender), promoSpam: I(r.promoSpam),
        platformNote: r.platformNote, undo: r.undo && r.undo.at ? Object.freeze({ at: r.undo.at, ...(r.undo.falseAlarm === true || r.undo.falseAlarm === false ? { falseAlarm: r.undo.falseAlarm } : {}) }) : null,
        // (0.6.137) Health → Statistics' Review: an answer given by a remembered answer or another copy, and when.
        // (0.6.159) A near-copy answer's kind, answer and likeness too (Health → Statistics' count, the Mail list's words).
        autoAnswered: r.autoAnswered ? Object.freeze({ at: r.autoAnswered.at || null, ...(r.autoAnswered.kind ? { kind: I(r.autoAnswered.kind) } : {}),
            ...(r.autoAnswered.kind === 'near' ? { answer: I(r.autoAnswered.answer), alike: r.autoAnswered.alike, answeredAt: r.autoAnswered.answeredAt || null } : {}) }) : undefined, answeredFrom: I(r.answeredFrom),
        // (0.6.52) Review → Promotional: the company and why, and an admin's Keep.
        promotional: r.promotional ? Object.freeze({ company: I(r.promotional.company), signs: Object.freeze((r.promotional.signs || []).map(I)) }) : undefined,
        promoKept: r.promoKept ? Object.freeze({ by: I(r.promoKept.by), at: r.promoKept.at }) : undefined,
        // (0.6.158) Adult content or sextortion: the category (its count, filter and tag) and the rules' names that matched.
        adult: I(r.adult) || undefined, adultTerms: Array.isArray(r.adultTerms) ? Object.freeze(r.adultTerms.map(I)) : undefined,
        // (0.6.60) Reported by its reader with Gmail's Report phishing (Settings → User reports): Review → Reported.
        userReported: r.userReported ? Object.freeze({ at: r.userReported.at || null }) : undefined,
        // Re-checked after delivery (0.5.35): what was found, when, and what Gmail's logs say.
        recheck: r.recheck ? Object.freeze({ at: r.recheck.at, source: I(r.recheck.source), site: I(r.recheck.site), list: I(r.recheck.list), round: r.recheck.round, version: I(r.recheck.version),
            before: I(r.recheck.before), outcome: I(r.recheck.outcome), where: I(r.recheck.where), opened: r.recheck.opened, movedAt: r.recheck.movedAt,
            clicks: r.recheck.clicks ? Object.freeze(Object.assign({}, r.recheck.clicks)) : null }) : null,
        // (0.6.137) Health → Statistics: what judged it (this build, its checks level, the AI model), and what it was on arrival.
        ver: r.ver ? verOf(r.ver, I) : undefined,
        arrival: r.arrival ? Object.freeze({ at: r.arrival.at, action: I(r.arrival.action), score: r.arrival.score, status: I(r.arrival.status),
            ai: r.arrival.ai && typeof r.arrival.ai.probability === 'number' ? Object.freeze({ probability: r.arrival.ai.probability, model: I(r.arrival.ai.model) }) : null,
            ver: r.arrival.ver ? verOf(r.arrival.ver, I) : undefined }) : undefined,
        classroomInside: r.classroomInside || undefined, shareInside: r.shareInside || undefined, insideClaimed: r.insideClaimed || undefined,   // (0.6.218)
        // (0.6.195) The combined score in preview (src/combined.js): Health → Combined score.
        shadow: r.shadow && r.shadow.verdict ? Object.freeze({ verdict: I(r.shadow.verdict), L: r.shadow.L, kind: I(r.shadow.kind), ai: r.shadow.ai,
            parts: Object.freeze(Object.assign({}, r.shadow.parts)), changes: Object.freeze((r.shadow.changes || []).map(I)), proof: Object.freeze((r.shadow.proof || []).map(I)) }) : undefined,
        // (0.6.160) Health → Proposed weights (src/dashboard/weights.js): an email an admin answered keeps every sign that
        // counts, as its kind and points only (the signals above keep only those of 2 points or more), so the proposal can
        // weigh the 1-point signs too. A sign without a kind is kept as the dashboard's group for it.
        answerSigns: r.markedBy && r.action !== 'promo' ? Object.freeze((r.signals || []).filter(x => x && (x.weight > 0 || /^(route-|landing-|bimi-vmc$|sender-no-mx$|sender-colleague-name$|hidden-filler$|correspondent-lookalike-link$|dkim-unsigned-header$)/.test(String(x.kind || ''))))
            .map(x => Object.freeze({ k: I(x.kind || `other:${categoryOf(x)}`), w: Number(x.weight) || 0 }))) : undefined
    });
    // (0.6.249) The strings shared, for slim records read back from the saved copy (they are not slimmed again).
    slim.intern = I;
    return slim;
}
const categoryOf = (x) => require('./aggregate').signalCategory(x);

// (0.6.249) The emails Review may list: not answered, and reported by their reader, moved or flagged or promotional, or
// released (review-queues.js decides each one's queue; Review's count also counts the released ones a reader took back).
// The dashboard keeps these for the whole retention period (Review's counts look back 90 days), read with
// store.listWaitingRecords, instead of every record of that period.
const WAITING_ACTIONS = Object.freeze(['move', 'would-move', 'flag', 'promo']);
const waitingCandidate = (r) => !!r && !r.markedBy && (!!r.userReported || WAITING_ACTIONS.includes(r.action) || r.state === 'released');
// (0.6.249) The saved copy (src/dashboard/saved-cache.js): its format, how often it is written, and how old it may be.
const FILE_VERSION = 1;
const SAVE_EVERY_MS = 5 * 60 * 1000;
const FILE_MAX_AGE_MS = 7 * DAY;
const deepFreeze = (v) => {
    if (v && typeof v === 'object' && !Object.isFrozen(v)) { for (const k of Object.keys(v)) deepFreeze(v[k]); Object.freeze(v); }
    return v;
};

class RecordCache {
    // keepDays: how far back records are kept (a number, or a function for a setting that can change:
    // Settings → Policy, how long records are kept). startDays: the period kept once read (older records are
    // forgotten again after OLDER_KEPT_MS without a page that shows them). firstDays (0.6.249): what the first use
    // reads when there is no saved copy (the dashboard: 1, today's; a page that shows more has the rest read then).
    // saved (0.6.249): the saved copy (src/dashboard/saved-cache.js), read when the cache starts and written every
    // saveEveryMs while it changes. generation: when the records were last cleared (deploy/clear-data.sh: state
    // dataCleared); a copy written by an instance that started before then is never read back (it would bring back
    // what was cleared).
    constructor(store, { keepDays = 90, startDays = 32, firstDays = null, refreshMs = 30000, now = () => Date.now(), log = null, saved = null, saveEveryMs = SAVE_EVERY_MS,
        generation = null } = {}) {
        this.log = log;
        this.store = store; this.keepDays = keepDays; this.startMs = startDays * DAY; this.refreshMs = refreshMs; this.now = now;
        this.firstMs = Math.min(this.startMs, (firstDays === null ? startDays : firstDays) * DAY);
        this.saved = saved; this.saveEveryMs = saveEveryMs; this.restoreTried = false;
        this.generation = generation || (async () => { const v = typeof store.getState === 'function' ? await store.getState('dataCleared') : null; return Number(v) || 0; });
        this.gen = null;   // (the generation this instance started in: null until read; a copy is written only with it) this.savedVersion = -1; this.savedAt = 0; this.saving = null;
        // (0.6.249) The emails Review may list (waitingCandidate), key → slim record, for the whole retention period; null
        // until Review's count first asks (or the saved copy had them).
        this.waitingMap = null; this.waitingLoading = null; this.waitingSorted = null; this.waitingSortedVersion = -1;
        this.byKey = new Map(); this.cursor = 0; this.loadedAt = 0; this.loading = null; this.slim = slimmer();
        this.from = Infinity;     // every record processed since this is held (Infinity: none read yet)
        this.olderUsedAt = 0; this.extending = null;
        // (0.6.152) Goes up whenever what the cache holds may have changed (records read, dropped, or the dashboard changed
        // some): an answer worked out from the records is good while it stays the same (Review's count, GET /api/pending).
        this.version = 0;
        // (0.6.153) Every record held, newest first, as of version sortedVersion: list() sorted them all on every call.
        this.sorted = null; this.sortedVersion = -1;
    }
    get keepMs() { return (typeof this.keepDays === 'function' ? this.keepDays() : this.keepDays) * DAY; }
    // (0.6.197) Every record processed from sinceMs to before untilMs, in up to SLICES periods read at the same time
    // (newest first, as readRange).
    async readAll(sinceMs, untilMs = Number.MAX_SAFE_INTEGER) {
        const end = Math.min(untilMs, this.now() + 60 * 1000);
        const n = Math.max(1, Math.min(SLICES, Math.floor((end - sinceMs) / SLICE_MIN_MS)));
        if (n <= 1 || !(end > sinceMs)) return this.readRange(sinceMs, untilMs);
        const step = (end - sinceMs) / n, bounds = [];
        for (let i = 0; i < n; i++) bounds.push([Math.floor(sinceMs + i * step), i === n - 1 ? untilMs : Math.floor(sinceMs + (i + 1) * step)]);
        const parts = await Promise.all(bounds.map(([a, b]) => this.readRange(a, b)));
        return parts.reverse().flat();
    }
    // Every record processed from sinceMs to before untilMs, PAGE at a time (newest first).
    async readRange(sinceMs, untilMs = Number.MAX_SAFE_INTEGER) {
        const rows = [];
        let until = untilMs;
        for (;;) {
            const page = await this.store.listRecords({ sinceMs, untilMs: until, limit: PAGE });
            rows.push(...page);
            if (page.length < PAGE) return rows;
            const last = page[page.length - 1].processedAt;
            if (!(last < until)) return rows;        // (more than PAGE in one millisecond: never in practice)
            until = last + 1;                        // (the last millisecond is read again; kept once, by key)
        }
    }
    // The records changed since sinceMs (oldest first), every page of them.
    async readChanged(sinceMs) {
        const rows = [];
        let after = null;
        for (let i = 0; i < CHANGED_PAGES; i++) {
            const page = await this.store.listRecordsChangedSince(sinceMs, CHANGED_PAGE, after);
            rows.push(...page);
            if (page.length < CHANGED_PAGE) break;
            const last = page[page.length - 1];
            after = { updatedAt: last.updatedAt || last.processedAt || 0, id: last.key };
        }
        return rows;
    }
    // The first use reads the start period whole; each later one only the records changed since the newest
    // change seen (cursor), at most every refreshMs. Concurrent calls share one read (loading).
    // (0.6.197) firstSince: a first read asked for from further back than the start period (Review's counts read 90 days)
    // reads it all at once, instead of the start period and then the rest.
    async refresh(force = false, firstSince = null) {
        if (this.loading) return this.loading;
        if (!force && this.loadedAt && this.now() - this.loadedAt < this.refreshMs) return;
        this.loading = (async () => {
            let first = !this.loadedAt;
            const at = this.now(), keepMs = this.keepMs;
            // (0.6.249) The saved copy, when there is a recent one: then only what changed since it was written.
            if (first && this.saved && !this.restoreTried) { this.restoreTried = true; if (await this.restore(at, keepMs)) first = false; }
            const from = Math.min(at - Math.min(this.firstMs, keepMs), firstSince !== null ? Math.max(firstSince, at - keepMs) : Infinity);
            const t0 = Date.now();
            const rows = first ? await this.readAll(from)
                : await this.readChanged(this.cursor - OVERLAP_MS);
            if (first && this.log) this.log(`dashboard: read ${rows.length} records (${Math.round((at - from) / DAY)} days) in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
            if (first) this.from = from;
            // (0.6.249) Only a record new or changed since it was held counts as a change (the minute read again each time
            // doesn't: the saved copy isn't written again for it).
            let changed = false;
            for (const r of rows) {
                const held = this.byKey.get(r.key) || (this.waitingMap && this.waitingMap.get(r.key));
                const kept = r.processedAt >= this.from || (this.waitingMap && waitingCandidate(r));
                if (held ? held.updatedAt !== r.updatedAt || held.processedAt !== r.processedAt : kept) changed = true;
            }
            if (changed) this.version++;
            for (const r of rows) {
                let s = null;
                if (r.processedAt >= this.from) this.byKey.set(r.key, s = this.slim(r));   // (an older one changed: read when a page needs it)
                // (0.6.249) Review's emails follow every change, whatever its age (within the retention period).
                if (this.waitingMap) {
                    if (waitingCandidate(r) && r.processedAt >= at - keepMs) this.waitingMap.set(r.key, s || this.slim(r));
                    else this.waitingMap.delete(r.key);
                }
                this.cursor = Math.max(this.cursor, r.updatedAt || r.processedAt || 0);
            }
            // (no record at all yet: changes are looked for from now on)
            if (first && !rows.length) this.cursor = at - 1;
            // Past the retention period (it may have been shortened); and the older part, when no page has
            // needed it for OLDER_KEPT_MS.
            let floor = at - keepMs;
            if (this.from < at - this.startMs && at - this.olderUsedAt > OLDER_KEPT_MS) floor = Math.max(floor, at - this.startMs);
            if (this.from < floor) {
                for (const [k, r] of this.byKey) if (r.processedAt < floor) this.byKey.delete(k);
                this.from = floor;
                this.version++;
            }
            if (this.waitingMap) for (const [k, r] of this.waitingMap) if (r.processedAt < at - keepMs) { this.waitingMap.delete(k); this.version++; }
            this.loadedAt = at;
            this.maybeSave(at);
        })().finally(() => { this.loading = null; });
        return this.loading;
    }
    // (0.6.249) The saved copy read back: true when it was used (recent, readable, this format). Its records past the
    // retention period are left out; the records changed since it was written are read next (from its cursor).
    async restore(at, keepMs) {
        const t0 = Date.now();
        let d = null;
        try { this.gen = Number(await this.generation()) || 0; } catch (e) {
            if (this.log) this.log(`dashboard: couldn't tell when the records were last cleared (${String(e.message || e).slice(0, 200)}); the saved copy is neither read nor written`);
            return false;
        }
        try {
            const buf = await this.saved.load();
            if (!buf) return false;
            const I = this.slim.intern;
            d = JSON.parse((await gunzip(buf)).toString('utf8'), (k, v) => (typeof v === 'string' ? I(v) : v));
        } catch (e) {
            if (this.log) this.log(`dashboard: the saved copy of the records couldn't be read (${String(e.message || e).slice(0, 200)}); reading Firestore`);
            return false;
        }
        if (!d || d.v !== FILE_VERSION || d.gen !== this.gen || !Array.isArray(d.records) || !(Number(d.cursor) > 0) || !(Number(d.from) > 0)
            || !(d.savedAt > at - FILE_MAX_AGE_MS) || d.savedAt > at + 10 * 60 * 1000) return false;
        const floor = at - keepMs, from = Math.max(Number(d.from), floor);
        for (const r of d.records) if (r && r.key && r.processedAt >= from) this.byKey.set(r.key, deepFreeze(r));
        if (Array.isArray(d.waitingKeys) && Array.isArray(d.waitingMore)) {
            this.waitingMap = new Map();
            for (const k of d.waitingKeys) { const r = this.byKey.get(k); if (r && r.processedAt >= floor) this.waitingMap.set(k, r); }
            for (const r of d.waitingMore) if (r && r.key && r.processedAt >= floor) this.waitingMap.set(r.key, deepFreeze(r));
        }
        this.from = from; this.cursor = Number(d.cursor); this.version++;
        this.savedVersion = this.version; this.savedAt = at;
        if (this.log) this.log(`dashboard: started from the saved copy of the records (${this.byKey.size} records, ${Math.round((at - from) / DAY)} days, written ${Math.round((at - d.savedAt) / 60000)} min ago) in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
        return true;
    }
    // (0.6.249) The saved copy written again, at most every saveEveryMs and only when something changed (in the background).
    maybeSave(at) {
        if (!this.saved || this.saving || this.version === this.savedVersion || at - this.savedAt < this.saveEveryMs) return;
        this.saving = this.write().catch(() => {}).finally(() => { this.saving = null; });
    }
    // Written now, if anything changed since the last copy (an instance that stops: server.js).
    async saveNow() {
        if (this.saving) await this.saving;
        return this.write();
    }
    async write() {
        if (!this.saved || this.gen === null || !Number.isFinite(this.from) || this.version === this.savedVersion) return;
        const version = this.version, at = this.now();
        this.savedAt = at;   // (a failed write is tried again saveEveryMs later, not at every look)
        const waitingKeys = [], waitingMore = [];
        if (this.waitingMap) for (const [k, r] of this.waitingMap) { if (this.byKey.get(k) === r) waitingKeys.push(k); else waitingMore.push(r); }
        const body = { v: FILE_VERSION, gen: this.gen, savedAt: at, from: this.from, cursor: this.cursor, records: [...this.byKey.values()],
            ...(this.waitingMap ? { waitingKeys, waitingMore } : {}) };
        try {
            await this.saved.save(await gzip(Buffer.from(JSON.stringify(body))));
            this.savedVersion = version;
        } catch (e) {
            if (this.log) this.log(`dashboard: the saved copy of the records couldn't be written (${String(e.message || e).slice(0, 200)})`);
            throw e;
        }
    }
    // (0.6.249) Review's emails (waitingCandidate) processed since sinceMs, within the retention period, newest first: read
    // once with the store's own query (the emails that may wait only, not every record of 90 days), then kept up to date
    // with every change the cache reads. A store without that query: from the records themselves.
    async waiting(sinceMs = 0) {
        await this.refresh();
        if (!this.waitingMap) await this.loadWaiting();
        if (!this.waitingSorted || this.waitingSortedVersion !== this.version) {
            this.waitingSorted = [...this.waitingMap.values()].sort((a, b) => b.processedAt - a.processedAt);
            this.waitingSortedVersion = this.version;
        }
        const s = Math.max(sinceMs, this.now() - this.keepMs);
        let lo = 0, hi = this.waitingSorted.length;
        while (lo < hi) { const mid = (lo + hi) >> 1; if (this.waitingSorted[mid].processedAt >= s) lo = mid + 1; else hi = mid; }
        return this.waitingSorted.slice(0, lo);
    }
    async loadWaiting() {
        if (this.waitingLoading) return this.waitingLoading;
        this.waitingLoading = (async () => {
            const at = this.now(), floor = at - this.keepMs, cursor = this.cursor;
            let rows = null;
            if (this.from > floor && typeof this.store.listWaitingRecords === 'function') {
                try { rows = await this.store.listWaitingRecords(floor); }
                catch (e) { if (this.log) this.log(`dashboard: Review's emails couldn't be read on their own (${String(e.message || e).slice(0, 200)}); reading every record`); }
            }
            const m = new Map();
            if (rows) {
                for (const r of rows) {
                    if (!waitingCandidate(r) || !(r.processedAt >= floor)) continue;
                    const own = this.byKey.get(r.key);
                    m.set(r.key, own && (own.updatedAt || 0) >= (r.updatedAt || 0) ? own : this.slim(r));
                }
            } else for (const r of await this.list(floor)) if (waitingCandidate(r)) m.set(r.key, r);
            this.waitingMap = m; this.version++;
            // What changed while they were read is read again now (every change since then reaches both).
            if (rows) { this.cursor = Math.min(this.cursor, cursor); if (this.loading) await this.loading.catch(() => {}); this.cursor = Math.min(this.cursor, cursor); await this.refresh(true); }
        })().finally(() => { this.waitingLoading = null; });
        return this.waitingLoading;
    }
    // The records from sinceMs to the oldest held, read when a page first shows a longer period.
    async extend(sinceMs) {
        while (this.extending) await this.extending;
        if (sinceMs >= this.from) return;
        this.extending = (async () => {
            const until = this.from;
            const rows = await this.readAll(sinceMs, until);
            for (const r of rows) if (!this.byKey.has(r.key)) this.byKey.set(r.key, this.slim(r));
            this.from = Math.min(this.from, sinceMs);
            this.version++;
        })().finally(() => { this.extending = null; });
        return this.extending;
    }
    // Records processed since sinceMs (within the retention period), newest first (as store.listRecords):
    // the cache's own (frozen) slim records, not copies: the pages only read them.
    async list(sinceMs = 0, limit = Infinity) {
        // (marked used before the read: a first read that reaches past the start period keeps what it read)
        if (sinceMs < this.now() - this.startMs) this.olderUsedAt = this.now();
        await this.refresh(false, this.loadedAt ? null : sinceMs);
        const at = this.now(), s = Math.max(sinceMs, at - this.keepMs);
        if (s < at - this.startMs) this.olderUsedAt = at;
        if (s < this.from) await this.extend(s);
        if (!this.sorted || this.sortedVersion !== this.version) {
            this.sorted = [...this.byKey.values()].sort((a, b) => b.processedAt - a.processedAt);
            this.sortedVersion = this.version;
        }
        // (the first record older than s: newest first, so a binary search)
        let lo = 0, hi = this.sorted.length;
        while (lo < hi) { const mid = (lo + hi) >> 1; if (this.sorted[mid].processedAt >= s) lo = mid + 1; else hi = mid; }
        return this.sorted.slice(0, Math.min(lo, limit));
    }
    // After the dashboard itself changed records (a release, a mark): seen at the next look, not 15 s later.
    stale() { this.loadedAt = Math.min(this.loadedAt, 1); this.version++; }
}

// (0.6.7) The dashboard's copy of Activity's events (they are only ever added, never changed): read once for the
// period a page first asks for, then only the newer ones, at most every refreshMs. Before, Activity read up to
// 10,000 events on every live refresh of every open dashboard (every 30 s), Today 500 to show 10, Service
// status 500 to count the errors, and each admin's first visit of the day 2,000.
const EVENT_OVERLAP_MS = 30 * 1000;
class EventCache {
    constructor(store, { refreshMs = 30000, maxEvents = 50000, now = () => Date.now() } = {}) {
        this.store = store; this.refreshMs = refreshMs; this.maxEvents = maxEvents; this.now = now;
        this.events = []; this.seen = new Set(); this.from = Infinity; this.newest = 0; this.loadedAt = 0;
        this.loading = null; this.extending = null;
    }
    // An event's identity (events have no id here): two reads that overlap keep it once.
    static sig(e) { return `${e.at}|${e.kind || ''}|${e.by || ''}|${e.user || ''}|${e.text || ''}`; }
    // New events in, newest first; past maxEvents the oldest are dropped, and the period held (from) starts later.
    add(rows) {
        let added = 0;
        for (const e of rows) {
            const k = EventCache.sig(e);
            if (this.seen.has(k)) continue;
            this.seen.add(k); this.events.push(Object.freeze(e)); added++;
            if (e.at > this.newest) this.newest = e.at;
        }
        if (!added) return;
        this.events.sort((a, b) => b.at - a.at);
        if (this.events.length > this.maxEvents) {
            for (const e of this.events.splice(this.maxEvents)) this.seen.delete(EventCache.sig(e));
            this.from = this.events[this.events.length - 1].at;
        }
    }
    // The events added since the newest held (from EVENT_OVERLAP_MS before it: another instance's event can carry
    // an earlier time), at most every refreshMs; nothing before the first read (extend makes it).
    async refresh(force = false) {
        if (this.loading) return this.loading;
        if (this.from === Infinity || (!force && this.now() - this.loadedAt < this.refreshMs)) return;
        this.loading = (async () => {
            const at = this.now();
            // Newest first, a page at a time down to where the last look ended (more than a page of events between two
            // looks: none skipped; the page's last millisecond is read again, kept once).
            const since = Math.max(this.from, this.newest - EVENT_OVERLAP_MS);
            let until = null;
            for (let i = 0; i < 20; i++) {
                const page = await this.store.listEvents(since, until === null ? { limit: 5000 } : { limit: 5000, untilMs: until });
                this.add(page);
                if (page.length < 5000) break;
                const last = page[page.length - 1].at;
                if (until !== null && last + 1 >= until) break;     // (more than a page in one millisecond: never in practice)
                until = last + 1;
            }
            this.loadedAt = at;
        })().finally(() => { this.loading = null; });
        return this.loading;
    }
    // The events from sinceMs to the oldest held: the first read, or a page asking for a longer period. When
    // maxEvents are already held, the period held isn't lowered (the older events didn't fit).
    async extend(sinceMs) {
        while (this.extending) await this.extending;
        if (sinceMs >= this.from) return;
        this.extending = (async () => {
            const at = this.now(), first = this.from === Infinity;
            this.add(await this.store.listEvents(sinceMs, first ? { limit: this.maxEvents } : { limit: this.maxEvents, untilMs: this.from }));
            if (this.events.length < this.maxEvents) this.from = Math.min(this.from, sinceMs);
            if (first) this.loadedAt = at;
        })().finally(() => { this.extending = null; });
        return this.extending;
    }
    // The events since sinceMs, newest first, at most limit (as store.listEvents; the cache's own frozen events).
    async list(sinceMs = 0, { limit = Infinity } = {}) {
        if (sinceMs < this.from) await this.extend(sinceMs);
        await this.refresh();
        const out = [];
        for (const e of this.events) { if (e.at < sinceMs || out.length >= limit) break; out.push(e); }
        return out;
    }
    // After the dashboard itself added events: seen at the next look.
    stale() { this.loadedAt = 0; }
}

module.exports = { RecordCache, EventCache, slimmer, OLDER_KEPT_MS, waitingCandidate, WAITING_ACTIONS, FILE_VERSION };
