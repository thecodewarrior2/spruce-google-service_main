'use strict';
// Records in Firestore (native mode), in the organization's own Google Cloud project. Same interface
// as MemoryStore. Collections:
//   users/{email}           historyId, watchExpiration, lastNotification, watched (stopped mailboxes: false)
//   seen/{user|messageId}   messages being or already analyzed: state working (claimed by one instance),
//                           retry (a try failed) or done (also an older document with no state); for an
//                           email left in the Inbox, ix (re-check hashes, src/recheck.js) and rx (received)
//   records/{key}           see store/memory.js
//   stats/{yyyy-mm-dd}~{i}  counters: scanned, moved, wouldMove, flagged, released, falseAlarms, errors, in
//                           STAT_SHARDS documents a day (each document takes about one write a second; a
//                           district's mail is more), summed when read. stats/{yyyy-mm-dd} (before 0.3.0) too.
//   senders/{hash}          firstSeen (sender addresses as a 64-bit hash only, as in the extension)
//   standing/{hash}         (0.6.76) a sender domain's standing (src/standing.js): first, last, days, count, prof (hashes),
//                           safe, phishAt; one-way hashes only. Deleted a year and a month after its last mail (purge)
//   state/{name}            brake, installedAt, watchedCount, …; (0.6.107) a large one in parts, state/{name}~{gen}~{i}
//   moveCounts/{hour|resume}~{i} moves in a clock hour (the domain-wide brake; a slot reserved before each
//                           move), in up to 32 shards whose limits add up to the brake's limit exactly
//   campaigns/{key}         the campaign brake: weak moves, held, an admin's decision; moves (alerts)
//   events/{auto}           Activity: alerts, errors, what admins did, the watching of mailboxes (AUDIT_DAYS)
//   blobs/{name}, ~{i}      the phishing lists (gzip, in chunks), shared by every instance
//   cache/{kind|key}        remembered answers shared by every instance (registry dates)
//   answers/{hash}          (0.6.164) the answers log (src/answers-log.js): per answered email, the answer, its date, the sign
//                           kinds and points, the scores, the sender kind, the campaign as a one-way hash, the version; no
//                           text, address or domain. Deleted ANSWERS_LOG_DAYS after the answer (purge; no TTL policy)
// Documents that expire carry expireAt (a Timestamp): Firestore's TTL policies (deploy/install.sh) delete
// them by themselves, typically within a day after it, at no request's cost. purge() removes what has no
// expireAt (written before 0.4.0) and what a shorter RETENTION_DAYS has made old. Reads leave it out.
// Queries use only single-field indexes (processedAt, updatedAt, campaign, rx, ix, at…), which Firestore
// creates by itself; filtering by user, action or state is done on the (bounded) result. That is enough for a pilot and a
// mid-sized district; a large one would add composite indexes (docs/ROADMAP.md).
const { Firestore, FieldValue, FieldPath, Timestamp } = require('@google-cloud/firestore');
const { movesForward } = require('./history');
const Parts = require('./state-parts');
const AnswersLog = require('../answers-log');

const COPY_PARTS = 64;
const copyPart = (key) => parseInt(String(key).slice(0, 2), 16) % COPY_PARTS || 0;
const safeId = (s) => String(s).replace(/[/\s]/g, '_').slice(0, 1400);
// Shards of each day's counters (each email adds to one at random): a campaign to every mailbox writes
// about 2 a second to each, not 7. getStats reads them all, and the dashboard keeps past days.
const STAT_SHARDS = 30;
const DAY = 24 * 60 * 60 * 1000;
const ALREADY_EXISTS = 6;   // (gRPC status: create() on a document that exists)
// A document's fields without expireAt (only Firestore's TTL policies use it).
const clean = (v) => { if (!v || !('expireAt' in v)) return v; const { expireAt, ...rest } = v; return rest; };
const shuffled = (n) => { const a = [...Array(n).keys()]; for (let i = n - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };

const SHADOW_KEEP_DAYS = 35;
class FirestoreStore {
    constructor(cfg) {
        this.db = new Firestore({ databaseId: cfg.firestoreDatabase, ignoreUndefinedProperties: true });
        this.cfg = cfg;
    }
    // How long records are kept: RETENTION_DAYS, or what Settings → Policy says (cfg reads the setting in
    // force when the record is written).
    get keepMs() { return (Number(this.cfg.retentionDays) || 35) * DAY; }
    // When a document written at ms expires (TTL), after keepMs by default: each on its own date.
    expiry(ms, keepMs = this.keepMs) { return Timestamp.fromMillis(ms + keepMs); }
    col(n) { return this.db.collection(n); }
    async getUser(email) { const d = await this.col('users').doc(safeId(email)).get(); return d.exists ? d.data() : null; }
    async putUser(email, patch) { await this.col('users').doc(safeId(email)).set(Object.assign({ email }, patch), { merge: true }); }
    async listUsers() { return (await this.col('users').get()).docs.map(d => d.data()); }
    // What the dashboard and the hourly health check need about the mailboxes, without reading them all
    // (a district has 10,000): how many are watched (a count: one read per 1,000), the latest notification
    // (one read), how many watches end before untilMs (a count). Stopped mailboxes have no watchExpiration.
    async mailboxSummary(untilMs = Date.now() + 24 * 3600 * 1000) {
        const users = this.col('users');
        const [watched, latest, ending] = await Promise.all([
            users.where('watched', '==', true).count().get(),
            users.orderBy('lastNotification', 'desc').limit(1).get(),
            users.where('watchExpiration', '<', untilMs).count().get()
        ]);
        return { watched: watched.data().count, lastNotification: latest.empty ? null : (Number(latest.docs[0].data().lastNotification) || null), ending: ending.data().count };
    }
    // (0.5.53) A page of the watched mailboxes for Settings → Mailboxes (a district has 10,000): by address, after
    // `after`, those starting with `prefix` only. Ordered by the address alone (its automatic single-field index;
    // "watched" is filtered here, so no composite index is needed): a few more are read than shown.
    async listWatchedPage({ after = '', prefix = '', limit = 100 } = {}) {
        const items = [];
        let cursor = after, more = true;
        for (let round = 0; round < 10 && items.length <= limit && more; round++) {
            let q = this.col('users').orderBy('email');
            if (prefix) q = q.where('email', '>=', prefix).where('email', '<', `${prefix}\uf8ff`);
            if (cursor) q = q.startAfter(cursor);
            const got = (await q.limit(limit * 2).get()).docs.map(d => d.data());
            more = got.length === limit * 2;
            for (const u of got) if (u.watched && items.length <= limit) items.push(u);
            if (got.length) cursor = String(got[got.length - 1].email);
        }
        const page = items.slice(0, limit);
        return { items: page, next: items.length > limit ? String(page[page.length - 1].email) : null };
    }
    // Watched mailboxes, at most limit, by address (GET /api/settings?mailboxes=1; Settings → Mailboxes pages
    // through listWatchedPage).
    async listWatched(limit = 500) {
        return (await this.col('users').where('watched', '==', true).limit(limit).get()).docs.map(d => d.data()).sort((a, b) => String(a.email).localeCompare(String(b.email)));
    }
    // The mailbox's sync position, only ever moved forward (two notifications can finish in any order).
    // extra: fields written with it (the time of the notification), so a notification costs one write.
    async raiseHistoryId(email, historyId, extra = {}) {
        const ref = this.col('users').doc(safeId(email));
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            const cur = d.exists ? d.data().historyId : null;
            if (!movesForward(historyId, cur)) return cur;
            t.set(ref, Object.assign({}, extra, { email, historyId: String(historyId) }), { merge: true });
            return String(historyId);
        });
    }
    seenRef(user, id) { return this.col('seen').doc(safeId(`${user}|${id}`)); }
    async seen(user, id) { const d = await this.seenRef(user, id).get(); return d.exists && (d.data().state || 'done') === 'done'; }
    // One instance at a time judges a message: { tries } when this one has it, { done } when it was
    // judged, { busy } when another instance took it less than leaseMs ago (a claim older than that was
    // left by an instance that stopped, and is taken over).
    async claim(user, id, now, leaseMs) {
        const ref = this.seenRef(user, id);
        // The usual case, a message no instance has had: created, with no read and no lock.
        try { await ref.create({ at: now, state: 'working', tries: 1, expireAt: this.expiry(now) }); return { tries: 1 }; }
        catch (e) { if (e.code !== ALREADY_EXISTS) throw e; }
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            const v = d.exists ? d.data() : null;
            if (v && (v.state || 'done') === 'done') return { done: true };
            if (v && v.state === 'working' && now - v.at < leaseMs) return { busy: true };
            const tries = ((v && v.tries) || 0) + 1;
            t.set(ref, { at: now, state: 'working', tries, expireAt: this.expiry(now) });
            return { tries };
        });
    }
    async unclaim(user, id) { await this.seenRef(user, id).set({ state: 'retry' }, { merge: true }); }
    async markSeen(user, id, extra = {}) { const at = Date.now(); await this.seenRef(user, id).set(Object.assign({ at, state: 'done', expireAt: this.expiry(at) }, extra), { merge: true }); }
    // (0.5.51) The emails with re-check hashes (seen markers with rx) delivered between sinceMs and untilMs,
    // newest first, at most limit: the sweep after an update that changed the checks (pipeline.js
    // checksUpdate). One field's range and order: Firestore's automatic single-field index serves it.
    async listIndexedSince(sinceMs, untilMs, limit = 1000) {
        const q = await this.col('seen').where('rx', '>=', sinceMs).where('rx', '<=', untilMs).orderBy('rx', 'desc').limit(limit).get();
        return q.docs.map(d => { const k = d.id.lastIndexOf('|'), v = d.data(); return { user: d.id.slice(0, k), id: d.id.slice(k + 1), receivedAt: Number(v.rx) || 0 }; });
    }
    // The emails whose re-check hashes (seen.ix, src/recheck.js) include any of these, received since
    // sinceMs: [{ user, id, receivedAt, ix }], at most limit. Firestore's own single-field index on ix
    // (array-contains-any, 30 values a query), 5 queries at once.
    async findIndexed(hashes, sinceMs = 0, limit = 5000) {
        const out = new Map(), parts = [];
        for (let i = 0; i < hashes.length; i += 30) parts.push(hashes.slice(i, i + 30));
        for (let i = 0; i < parts.length && out.size < limit; i += 5) {
            const got = await Promise.all(parts.slice(i, i + 5).map(p => this.col('seen').where('ix', 'array-contains-any', p).limit(limit).get()));
            for (const q of got) for (const d of q.docs) {
                const v = d.data(), rx = Number(v.rx) || Number(v.at) || 0;
                if (rx < sinceMs || out.has(d.id) || out.size >= limit) continue;
                const k = d.id.lastIndexOf('|');
                out.set(d.id, { user: d.id.slice(0, k), id: d.id.slice(k + 1), receivedAt: rx, ix: v.ix || [] });
            }
        }
        return [...out.values()];
    }
    // A record, whole (updatedAt for the dashboard's cache; it expires RETENTION_DAYS after it was processed).
    async saveRecord(rec) {
        await this.col('records').doc(safeId(rec.key)).set(Object.assign({}, rec, { updatedAt: Date.now(), expireAt: this.expiry(Number(rec.processedAt) || Date.now()) }));
        if (rec && rec.markedBy) await AnswersLog.sync(this, rec, { onlySave: true });   // (0.6.164)
    }
    // Records saved or changed after a time, oldest change first (the dashboard's cache).
    // after (0.6.7): { updatedAt, id } of the last record of the page before (its key): the page after it, in
    // (updatedAt, document id) order, so a page boundary inside one millisecond loses nothing.
    async listRecordsChangedSince(ms, limit = 5000, after = null) {
        let q = this.col('records').where('updatedAt', '>', ms).orderBy('updatedAt').orderBy(FieldPath.documentId());
        if (after) q = q.startAfter(after.updatedAt, safeId(after.id));
        return (await q.limit(limit).get()).docs.map(d => clean(d.data()));
    }
    // A campaign's records since sinceMs (Firestore's own single-field index on campaign).
    async listCampaignRecords(key, sinceMs = 0, limit = 50000) {
        const q = await this.col('records').where('campaign', '==', key).limit(limit).get();
        return q.docs.map(d => clean(d.data())).filter(r => r.processedAt >= sinceMs).sort((a, b) => b.processedAt - a.processedAt);
    }
    async getRecord(key) { const d = await this.col('records').doc(safeId(key)).get(); return d.exists ? clean(d.data()) : null; }
    // Fields merged into a record (updatedAt raised); null when there is no such record.
    async updateRecord(key, patch) {
        const ref = this.col('records').doc(safeId(key));
        const d = await ref.get();
        if (!d.exists) return null;
        const p = Object.assign({}, patch, { updatedAt: Date.now() });
        await ref.set(p, { merge: true });
        const out = Object.assign(d.data(), p);
        if (AnswersLog.touches(patch)) await AnswersLog.sync(this, out);   // (0.6.164) the answers log follows the answer
        return out;
    }
    // (0.6.164) The answers log (src/answers-log.js): answers/{id}, id a one-way hash of the record's key. onlyNew: create()
    // only, an entry already there left as it is (the seeding of records answered before 0.6.164).
    async putAnswer(id, entry, { onlyNew = false } = {}) {
        const ref = this.col('answers').doc(safeId(id));
        if (!onlyNew) { await ref.set(entry); return true; }
        try { await ref.create(entry); return true; } catch (e) { if (e.code === ALREADY_EXISTS) return false; throw e; }
    }
    async deleteAnswer(id) { await this.col('answers').doc(safeId(id)).delete(); }
    // The entries answered at or after sinceMs, each with its id (Firestore's own single-field index on at), PAGE at a time.
    async listAnswers(sinceMs = 0) {
        const out = [], PAGE = 5000;
        let last = null;
        for (let i = 0; i < 40; i++) {
            let q = this.col('answers').where('at', '>=', sinceMs).orderBy('at').orderBy(FieldPath.documentId());
            if (last) q = q.startAfter(last.at, last.id);
            const page = (await q.limit(PAGE).get()).docs;
            for (const d of page) out.push(Object.assign({ id: d.id }, d.data()));
            if (page.length < PAGE) break;
            last = { at: page[page.length - 1].data().at, id: page[page.length - 1].id };
        }
        return out;
    }
    // Records processed from sinceMs to before untilMs, newest first, at most limit.
    // (0.6.249) The records Review may list (src/dashboard/cache.js waitingCandidate), processed since sinceMs: three queries
    // on Firestore's own single-field indexes (action, state, userReported.at), instead of every record of the retention
    // period. Answered ones come too (an absent markedBy can't be asked for): the cache leaves them out. A page at a time,
    // by document id.
    async listWaitingRecords(sinceMs = 0) {
        const out = new Map(), col = this.col('records'), PAGE = 5000;
        const take = (docs) => { for (const d of docs) { const r = clean(d.data()); if (r && r.processedAt >= sinceMs) out.set(r.key, r); } };
        const paged = async (q) => {
            let last = null;
            for (;;) {
                let p = q.orderBy(FieldPath.documentId()).limit(PAGE);
                if (last) p = p.startAfter(last);
                const snap = await p.get();
                take(snap.docs);
                if (snap.docs.length < PAGE) return;
                last = snap.docs[snap.docs.length - 1].id;
            }
        };
        await Promise.all([paged(col.where('action', 'in', ['move', 'would-move', 'flag', 'promo'])), paged(col.where('state', '==', 'released')),
            col.where('userReported.at', '>', 0).limit(50000).get().then(s => take(s.docs))]);
        return [...out.values()];
    }
    async listRecords({ sinceMs = 0, untilMs = Number.MAX_SAFE_INTEGER, limit = 5000 } = {}) {
        const q = await this.col('records').where('processedAt', '>=', sinceMs).where('processedAt', '<', untilMs).orderBy('processedAt', 'desc').limit(limit).get();
        return q.docs.map(d => clean(d.data()));
    }
    async incStat(day, field, n = 1) { await this.incStats(day, { [field]: n }); }
    // Several counters of a day in one write ({ scanned: 40, moved: 2 }).
    async incStats(day, counts) {
        const v = { day };
        for (const [k, n] of Object.entries(counts)) v[k] = FieldValue.increment(n);
        await this.col('stats').doc(`${day}~${Math.floor(Math.random() * STAT_SHARDS)}`).set(v, { merge: true });
    }
    // The days' counters, each day's shards added up: [{ day, scanned, moved, … }], oldest first.
    async getStats(fromDay, toDay) {
        const q = await this.col('stats').where('day', '>=', fromDay).where('day', '<=', toDay).orderBy('day').get();
        const byDay = new Map();
        for (const d of q.docs) {
            const v = d.data(), s = byDay.get(v.day) || { day: v.day };
            for (const [k, x] of Object.entries(v)) if (k !== 'day' && typeof x === 'number') s[k] = (s[k] || 0) + x;
            byDay.set(v.day, s);
        }
        return [...byDay.values()];
    }
    // Created if new (no read, no lock); the first one's time if it exists (two instances racing: one
    // creates it, the other reads it).
    // (0.6.76) A sender domain's standing (src/standing.js), or null; and a change to it, in a transaction (fn: old → new).
    async getStanding(hash) {
        const d = await this.col('standing').doc(safeId(hash)).get();
        return d.exists ? d.data() : null;
    }
    // (0.6.87) The keys of the senders with at least minCount clean emails, or an admin's Mark safe, and no Phishing answer
    // after it (src/correspondents.js). Two queries, only the fields needed.
    async listStandingKeys({ minCount = 3 } = {}) {
        const [a, b] = await Promise.all([this.col('standing').where('count', '>=', minCount).select('phishAt', 'safe').get(),
            this.col('standing').where('safe.at', '>', 0).select('phishAt', 'safe').get()]);
        const out = new Set();
        for (const d of [...a.docs, ...b.docs]) {
            const v = d.data(), phish = v.phishAt || 0;
            if (!phish || (v.safe && v.safe.at > phish)) out.add(d.id);
        }
        return [...out];
    }
    async updateStanding(hash, fn) {
        const ref = this.col('standing').doc(safeId(hash));
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            const next = fn(d.exists ? d.data() : null);
            if (next) t.set(ref, next);
            return next;
        });
    }
    // (0.6.85) How many copies of each campaign the organization got in a day (src/context-facts.js recipients): one
    // document per day and part (COPY_PARTS, by the campaign key's first characters), a field per campaign key.
    // addCopies(day, { key: n }, at): added in one write per part; getCopies(day, key): the count, 0 when none.
    async addCopies(day, counts, at) {
        const parts = new Map();
        for (const [k, n] of Object.entries(counts)) {
            const id = `${day}~${copyPart(k)}`;
            const v = parts.get(id) || { day, at };
            v[`c_${k}`] = FieldValue.increment(n);
            parts.set(id, v);
        }
        await Promise.all([...parts].map(([id, v]) => this.col('copies').doc(safeId(id)).set(v, { merge: true })));
    }
    async getCopiesPart(day, key) {
        const d = await this.col('copies').doc(safeId(`${day}~${copyPart(key)}`)).get();
        return d.exists ? d.data() : {};
    }
    async senderFirstSeen(hash, now) {
        const ref = this.col('senders').doc(hash);
        try { await ref.create({ firstSeen: now }); return now; }
        catch (e) { if (e.code !== ALREADY_EXISTS) throw e; }
        const d = await ref.get();
        return d.exists ? d.data().firstSeen : now;
    }
    // How many of the organization's people the same outside account shared with this hour (0.5.16): one
    // document per account and hour, in moveCounts (which expire after 2 days, as the brake's counters: no
    // new collection to set up), with the recipients as hashes; crossed: the threshold reached now, once.
    async shareReach(key, userKey, now, threshold) {
        const ref = this.col('moveCounts').doc(safeId(`share~${key}~${Math.floor(now / 3600000)}`));
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            const v = d.exists ? d.data() : {};
            const users = Array.isArray(v.users) ? v.users : [];
            if (!users.includes(userKey) && users.length < 5000) users.push(userKey);
            const crossed = !v.alerted && users.length >= threshold;
            t.set(ref, { users, alerted: !!v.alerted || crossed, at: now, expireAt: this.expiry(now, 2 * DAY) }, { merge: true });
            return { count: users.length, crossed };
        });
    }
    // The domain-wide brake: a slot is reserved before each move, in one transaction on one of up to 32
    // shards (tried in random order), each with its share of the limit, so the shares add up to the limit
    // exactly and instances moving at the same moment rarely wait for each other.
    async reserveMove(bucket, limit, now = Date.now()) {
        const n = Math.max(1, Math.min(32, limit));
        const cap = (i) => Math.floor(limit / n) + (i < limit % n ? 1 : 0);
        for (const i of shuffled(n)) {
            const ref = this.col('moveCounts').doc(safeId(`${bucket}~${i}`));
            const got = await this.db.runTransaction(async (t) => {
                const d = await t.get(ref);
                const count = d.exists ? d.data().count || 0 : 0;
                if (count >= cap(i)) return false;
                t.set(ref, { count: count + 1, at: now, expireAt: this.expiry(now, 2 * DAY) }, { merge: true });
                return true;
            });
            if (got) return { ok: true };
        }
        return { ok: false, count: limit };
    }
    // The campaign hold: a transaction only while the campaign is under its limit (at most holdAfter of
    // them, plus the one that marks it held); copies after that only read it.
    async campaignHold(key, holdAfter, now = Date.now(), label = '') {
        const ref = this.col('campaigns').doc(safeId(key));
        const seen = await ref.get();
        const v = seen.exists ? seen.data() : {};
        if (v.decision) return { decision: v.decision, held: false };
        if ((v.weakMoves || 0) >= holdAfter && v.heldAt) return { held: true, first: false };
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            const c = Object.assign({ key, label, weakMoves: 0, heldAt: null, decision: null }, d.exists ? d.data() : {});
            if (c.decision) return { decision: c.decision, held: false };
            if (c.weakMoves >= holdAfter) {
                const first = !c.heldAt;
                if (first) t.set(ref, { key, label, heldAt: now, at: now, expireAt: this.expiry(now) }, { merge: true });
                return { held: true, first };
            }
            t.set(ref, { key, label, weakMoves: c.weakMoves + 1, at: now, expireAt: this.expiry(now) }, { merge: true });
            return { held: false, count: c.weakMoves + 1 };
        });
    }
    // A moved copy of a campaign, counted (an increment, no transaction) until its alert is sent: true once,
    // for the move that reached alertAt first (the "large campaign" alert, in a transaction). alerted() is
    // called once it has been: the caller then stops counting (a campaign to 10,000 mailboxes writes ~50
    // times, not 10,000 times, to its one document).
    async campaignMoved(key, alertAt, now = Date.now(), alerted = () => {}) {
        const ref = this.col('campaigns').doc(safeId(key));
        await ref.set({ key, moves: FieldValue.increment(1), at: now, expireAt: this.expiry(now) }, { merge: true });
        const v = (await ref.get()).data() || {};
        if (v.alertedAt) { alerted(); return false; }
        if ((v.moves || 0) < alertAt) return false;
        const sent = await this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            if (d.data().alertedAt) return false;
            t.set(ref, { alertedAt: now }, { merge: true });
            return true;
        });
        alerted();
        return sent;
    }
    async getCampaign(key) { const d = await this.col('campaigns').doc(safeId(key)).get(); return d.exists ? clean(d.data()) : null; }
    async setCampaign(key, patch) { const at = Date.now(); await this.col('campaigns').doc(safeId(key)).set(Object.assign({ key }, patch, { at, expireAt: this.expiry(at) }), { merge: true }); }
    // Only the campaigns ever held (the dashboard asks at most every 15 s: a few documents, not every campaign).
    async listHeldCampaigns() { return (await this.col('campaigns').where('heldAt', '>', 0).limit(500).get()).docs.map(d => clean(d.data())); }
    // Every campaign's state document of the last 90 days, at most 2,000.
    async listCampaignStates() { return (await this.col('campaigns').where('at', '>=', Date.now() - 90 * 24 * 3600 * 1000).limit(2000).get()).docs.map(d => clean(d.data())); }
    // Sets a state only when it isn't set yet (the brake: one alert when instances trip it together).
    async setStateIfUnset(name, value) {
        const ref = this.col('state').doc(name);
        return this.db.runTransaction(async (t) => {
            const d = await t.get(ref);
            if (d.exists && (d.data().value || d.data().parts)) return false;
            t.set(ref, { value });
            return true;
        });
    }
    // (0.6.107) A large state is kept in parts (src/store/state-parts.js): state/{name} then holds { parts, gen, … } and
    // state/{name}~{gen}~{i} the gzipped parts. A reader that meets a rewrite (a part already gone) reads again.
    // (0.6.194) Health → Resources → Firestore reads (src/read-count.js): an instance's counts added to the day's totals
    // (state/reads-<day>, increments: no read), and the last days' totals (one read a day). A day older than a week is
    // deleted by the first instance to write the next day.
    async addReadCounts(day, rows) {
        const crypto = require('crypto');
        const counts = {};
        for (const r of rows) {
            const id = crypto.createHash('sha1').update(`${r.role}|${r.route}|${r.method}`).digest('hex').slice(0, 16);
            counts[id] = { role: r.role, route: r.route, method: r.method, docs: FieldValue.increment(r.docs), calls: FieldValue.increment(r.calls) };
        }
        await this.col('state').doc(`reads-${day}`).set({ day, counts }, { merge: true });
        if (this._readsPruned !== day) {
            this._readsPruned = day;
            const old = new Date(Date.parse(`${day}T00:00:00Z`) - 8 * DAY).toISOString().slice(0, 10);
            await this.col('state').doc(`reads-${old}`).delete().catch(() => {});
        }
    }
    // (0.6.195) Health → Combined score (src/combined.js): the sample of mail nothing was recorded about, as rows of numbers,
    // one document a day (state/shadow-<day>), added to (no read). A day older than SHADOW_KEEP_DAYS is deleted by the first
    // instance to write the next day.
    async addShadowRows(day, rows, { doc = null, dropped = 0 } = {}) {
        if (!rows.length && !dropped) return;
        // (0.6.233) Each instance writes its own documents (shadow/<day>-<instance>-<part>, src/combined.js); before, every
        // instance added to state/shadow-<day> (still read until it is 35 days old).
        const data = { day };
        if (rows.length) data.rows = FieldValue.arrayUnion(...rows);
        if (dropped) data.dropped = FieldValue.increment(dropped);
        await this.col('shadow').doc(doc || `${day}-x-0`).set(data, { merge: true });
        if (this._shadowPruned !== day) {
            this._shadowPruned = day;
            const old = new Date(Date.parse(`${day}T00:00:00Z`) - (SHADOW_KEEP_DAYS + 1) * DAY).toISOString().slice(0, 10);
            await this.col('state').doc(`shadow-${old}`).delete().catch(() => {});
            const stale = await this.col('shadow').where('day', '<=', old).limit(200).get().catch(() => null);
            if (stale) await Promise.all(stale.docs.map(d => d.ref.delete().catch(() => {})));
        }
    }
    async shadowRows(days = 14, nowMs = Date.now()) {
        const dayIds = Array.from({ length: days }, (_, i) => new Date(nowMs - i * DAY).toISOString().slice(0, 10));
        const since = dayIds[dayIds.length - 1];
        const [legacy, parts] = await Promise.all([this.db.getAll(...dayIds.map(d => this.col('state').doc(`shadow-${d}`))), this.col('shadow').where('day', '>=', since).get()]);
        const by = new Map();
        for (const x of [...legacy.filter(d => d.exists).map(d => d.data()), ...parts.docs.map(d => d.data())]) {
            if (!x || !x.day || x.day < since) continue;
            const o = by.get(x.day) || { day: x.day, rows: [], dropped: 0 };
            o.rows.push(...(x.rows || [])); o.dropped += Number(x.dropped) || 0;
            by.set(x.day, o);
        }
        return [...by.values()].sort((a, b) => (a.day < b.day ? 1 : -1));
    }
    async readCounts(days = 7, nowMs = Date.now()) {
        const ids = Array.from({ length: days }, (_, i) => `reads-${new Date(nowMs - i * DAY).toISOString().slice(0, 10)}`);
        const docs = await this.db.getAll(...ids.map(id => this.col('state').doc(id)));
        return docs.filter(d => d.exists).map(d => ({ day: d.data().day, rows: Object.values(d.data().counts || {}) }));
    }
    async getState(name) {
        for (let attempt = 0; attempt < 4; attempt++) {
            const d = await this.col('state').doc(name).get();
            if (!d.exists) return null;
            const v = d.data();
            if (!v.parts) return v.value ?? null;
            const refs = Array.from({ length: v.parts }, (_, i) => this.col('state').doc(Parts.partId(name, v.gen, i)));
            const docs = await this.db.getAll(...refs);
            if (docs.every(x => x.exists)) return Parts.decode(docs.map(x => x.data().data));
        }
        throw new Error(`the shared list ${name} kept changing while it was read`);
    }
    async setState(name, value) {
        const enc = Parts.encode(value);
        const ref = this.col('state').doc(name);
        const before = await ref.get();
        const old = before.exists && before.data().parts ? before.data() : null;
        const batch = this.db.batch();
        if (enc.inline) batch.set(ref, { value });
        else {
            const gen = Parts.newGen();
            enc.parts.forEach((p, i) => batch.set(this.col('state').doc(Parts.partId(name, gen, i)), { data: p }));
            batch.set(ref, { parts: enc.parts.length, gen, bytes: enc.bytes, count: enc.count, at: Date.now() });
        }
        if (old) for (let i = 0; i < old.parts; i++) batch.delete(this.col('state').doc(Parts.partId(name, old.gen, i)));
        await batch.commit();
    }
    // (0.6.107) How large a shared list is, for Health: { entries, bytes, inParts }, or null when it isn't set.
    async stateSize(name) {
        const d = await this.col('state').doc(name).get();
        if (!d.exists) return null;
        const v = d.data();
        if (v.parts) return { entries: Number(v.count) || 0, bytes: Number(v.bytes) || 0, inParts: true };
        return { entries: Parts.entriesOf(v.value), bytes: Buffer.byteLength(JSON.stringify(v.value ?? null)), inParts: false };
    }
    // Activity is kept AUDIT_DAYS (0.5.29; a year by default), not RETENTION_DAYS like the email records.
    async addEvent(ev) { const e = Object.assign({ at: Date.now() }, ev); await this.col('events').add(Object.assign(e, { expireAt: this.expiry(Number(e.at) || Date.now(), (Number(this.cfg.auditDays) || 365) * DAY) })); if (this.onEvent) this.onEvent(e); }
    // Activity's events from sinceMs (to before untilMs), newest first, at most limit.
    async listEvents(sinceMs = 0, { limit = 500, untilMs = null } = {}) {
        let q = this.col('events').where('at', '>=', sinceMs);
        if (untilMs !== null && untilMs !== undefined) q = q.where('at', '<', untilMs);
        q = await q.orderBy('at', 'desc').limit(limit).get();
        return q.docs.map(d => clean(d.data()));
    }
    // Files shared by every instance (the phishing lists), split into chunks under Firestore's 1 MiB
    // document limit: blobs/{name} holds the information, blobs/{name}~{i} the chunks.
    async putBlob(name, bytes, info) {
        const buf = Buffer.from(bytes), size = 900 * 1024, n = Math.ceil(buf.length / size) || 1;
        const old = await this.blobInfo(name);
        for (let i = 0; i < n; i++) await this.col('blobs').doc(`${safeId(name)}~${i}`).set({ data: buf.subarray(i * size, (i + 1) * size) });
        await this.col('blobs').doc(safeId(name)).set({ info: Object.assign({}, info, { chunks: n, bytes: buf.length }) });
        for (let i = n; old && i < (old.chunks || 0); i++) await this.col('blobs').doc(`${safeId(name)}~${i}`).delete();
    }
    async blobInfo(name) { const d = await this.col('blobs').doc(safeId(name)).get(); return d.exists ? d.data().info : null; }
    async getBlob(name) {
        const info = await this.blobInfo(name);
        if (!info) return null;
        const parts = [];
        for (let i = 0; i < info.chunks; i++) { const d = await this.col('blobs').doc(`${safeId(name)}~${i}`).get(); if (!d.exists) return null; parts.push(Buffer.from(d.data().data)); }
        return { bytes: Buffer.concat(parts), info };
    }
    // Remembered answers shared by every instance (registry dates of domains): cache/{kind|key}.
    async getCached(kind, key) { const d = await this.col('cache').doc(safeId(`${kind}|${key}`)).get(); const v = d.exists ? d.data() : null; return v && v.exp > Date.now() ? v.value : null; }
    async setCached(kind, key, value, ttlMs) { await this.col('cache').doc(safeId(`${kind}|${key}`)).set({ value, exp: Date.now() + ttlMs, expireAt: this.expiry(Date.now(), ttlMs) }); }
    // (0.6.216) How many remembered answers whose key starts with this prefix are still live (exp in the future),
    // for the dashboard's "Remembered now". Read by a document-ID range (no extra index), only the exp field,
    // capped at 2,001 documents: more than 2,000 reads as 2,001 ("2,000+" on the dashboard).
    async countCached(prefix) {
        const p = safeId(String(prefix));
        const q = await this.col('cache').where(FieldPath.documentId(), '>=', p).where(FieldPath.documentId(), '<', `${p}`).select('exp').limit(2001).get();
        const t = Date.now();
        return q.docs.reduce((n, d) => n + (((d.data() || {}).exp || 0) > t ? 1 : 0), 0);
    }
    // How many of the newest 5,000 records since sinceMs have this action.
    async countActions(sinceMs, action) {
        const q = await this.col('records').where('processedAt', '>=', sinceMs).orderBy('processedAt', 'desc').limit(5000).get();
        return q.docs.filter(d => d.data().action === action).length;
    }
    // What is older than beforeMs, 400 at a time, until budgetMs is spent (the rest at the next run): with
    // TTL policies on, only documents written before 0.4.0, or made old by a shorter RETENTION_DAYS.
    async purge(beforeMs, { budgetMs = 90 * 1000, eventsBeforeMs = beforeMs, answersBeforeMs = null } = {}) {
        let n = 0;
        const started = Date.now();
        for (const name of ['records', 'seen', 'events', 'moveCounts', 'campaigns']) {
            const field = name === 'records' ? 'processedAt' : 'at';
            const before = name === 'events' ? eventsBeforeMs : beforeMs;   // (Activity: AUDIT_DAYS)
            for (;;) {
                if (Date.now() - started > budgetMs) return n;
                const q = await this.col(name).where(field, '<', before).limit(400).get();
                if (q.empty) break;
                const batch = this.db.batch();
                q.docs.forEach(d => batch.delete(d.ref));
                await batch.commit();
                n += q.size;
            }
        }
        // (0.6.85) The campaign copy counts are needed for a day: kept three.
        for (;;) {
            if (Date.now() - started > budgetMs) return n;
            const q = await this.col('copies').where('at', '<', Date.now() - 3 * 24 * 60 * 60 * 1000).limit(400).get();
            if (q.empty) break;
            const batch = this.db.batch();
            q.docs.forEach(d => batch.delete(d.ref));
            await batch.commit();
            n += q.size;
        }
        // (0.6.164) The answers log past its window (ANSWERS_LOG_DAYS, from the answer's date).
        while (answersBeforeMs !== null) {
            if (Date.now() - started > budgetMs) return n;
            const q = await this.col('answers').where('at', '<', answersBeforeMs).limit(400).get();
            if (q.empty) break;
            const batch = this.db.batch();
            q.docs.forEach(d => batch.delete(d.ref));
            await batch.commit();
            n += q.size;
        }
        // (0.6.76) Sender standing nobody has mailed for over 400 days.
        for (;;) {
            if (Date.now() - started > budgetMs) return n;
            const q = await this.col('standing').where('last', '<', Date.now() - 400 * 24 * 60 * 60 * 1000).limit(400).get();
            if (q.empty) break;
            const batch = this.db.batch();
            q.docs.forEach(d => batch.delete(d.ref));
            await batch.commit();
            n += q.size;
        }
        return n;
    }
}

module.exports = { FirestoreStore };
