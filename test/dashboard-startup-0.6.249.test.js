'use strict';
// 0.6.249: the dashboard reads less from Firestore when an instance starts. Today's records first (older days when a page
// shows them), and a saved copy of the cache in Cloud Storage that a
// new instance reads instead of a month of records. Every address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { MemoryStore } = require('../src/store/memory');
const { RecordCache } = require('../src/dashboard/cache');
const { memorySavedCache, createSavedCache } = require('../src/dashboard/saved-cache');
const { loadConfig } = require('../src/config');

const DAY = 24 * 60 * 60 * 1000;
const ORG = 'maple-schools.example';
let n = 0;
const rec = (ageDays, over = {}) => Object.assign({ key: `sk${++n}`, user: `robin.madeup@${ORG}`, messageId: `sm${n}`, processedAt: Date.now() - ageDays * DAY,
    sender: { name: 'Parcel desk', address: `desk${n}@unlisted-${n}.example`, domain: `unlisted-${n}.example` }, subject: `Your parcel ${n}`,
    auth: { dmarc: 'fail' }, status: 'flagged', score: 7, ai: { probability: 0.9 }, action: 'would-move', state: 'inbox', campaign: `sc${n}`,
    signals: [{ kind: 'lookalike-domain', text: 'A look-alike domain', weight: 4 }, { kind: 'new-sender', text: 'First email', weight: 1 }] }, over);
// A store that counts what the cache reads.
function counting(store) {
    const seen = { ranges: [], changed: 0 };
    const listRecords = store.listRecords.bind(store), changed = store.listRecordsChangedSince.bind(store);
    store.listRecords = async (o) => { seen.ranges.push(o.sinceMs); return listRecords(o); };
    store.listRecordsChangedSince = async (...a) => { seen.changed++; return changed(...a); };
    return seen;
}
const mixed = async (store) => {
    const recs = [rec(0.2), rec(0.3, { action: 'none', status: 'clean', state: 'inbox' }), rec(3, { action: 'flag' }), rec(10, { action: 'promo', promotional: { company: 'Sample Outlet', signs: ['unsubscribe'] } }),
        rec(20, { action: 'move', state: 'spam' }), rec(40, { action: 'move', state: 'released', releasedByUser: true, trigger: 'ai' }),
        rec(50, { action: 'none', status: 'clean', userReported: { at: Date.now() - 49 * DAY } }), rec(60, { action: 'would-move', markedBy: `lee.samplefield@${ORG}`, falseAlarm: true }),
        rec(70, { action: 'none', status: 'clean' }), rec(80, { action: 'flag', campaign: 'shared-c' }), rec(81, { action: 'would-move', campaign: 'shared-c' })];
    for (const r of recs) await store.saveRecord(r);
    return recs;
};

test('the first read is today\'s records only; a page that shows 30 days has the rest read then, and they are kept', async () => {
    const store = new MemoryStore();
    await mixed(store);
    const seen = counting(store);
    const cache = new RecordCache(store, { keepDays: 92, firstDays: 1 });
    await cache.refresh();
    assert.ok(seen.ranges.every(s => s >= Date.now() - 1.01 * DAY), `only today read: ${seen.ranges.map(s => ((Date.now() - s) / DAY).toFixed(2))}`);
    assert.equal(cache.byKey.size, 2, 'the two records of today');
    const month = await cache.list(Date.now() - 30 * DAY);
    assert.equal(month.length, 5, 'the 30 days, read when the page asked');
    assert.equal(cache.from <= Date.now() - 30 * DAY, true);
    // Without firstDays: the 32 days as before.
    const old = new RecordCache(store, { keepDays: 92 });
    await old.refresh();
    assert.equal(old.byKey.size, 5);
});

test('the saved copy: a new instance reads it, not the records, gets the same records, and reads what changed since', async () => {
    const store = new MemoryStore();
    await mixed(store);
    const saved = memorySavedCache();
    const a = new RecordCache(store, { keepDays: 92, firstDays: 1, saved, refreshMs: 0 });
    const listA = await a.list(Date.now() - 61 * DAY);
    await a.saveNow();
    const written = saved.saves;
    assert.ok(written >= 1 && a.version === a.savedVersion);
    await a.saveNow();
    assert.equal(saved.saves, written, 'nothing changed: not written again');
    // A change after the copy was written.
    await new Promise(res => setTimeout(res, 5));
    const changed = listA.find(r => r.action === 'flag');
    await store.updateRecord(changed.key, { markedBy: `lee.samplefield@${ORG}`, falseAlarm: true });
    const seen = counting(store);
    const logs = [];
    const b = new RecordCache(store, { keepDays: 92, firstDays: 1, saved, log: (m) => logs.push(m) });
    const listB = await b.list(Date.now() - 61 * DAY);
    assert.deepEqual(seen.ranges, [], 'no record read by period');
    assert.ok(seen.changed >= 1, 'only the changes since');
    assert.match(logs.join('\n'), /started from the saved copy of the records \(\d+ records, \d+ days/);
    const plain = (l) => JSON.parse(JSON.stringify(l));
    const expect = plain(await new RecordCache(store, { keepDays: 92 }).list(Date.now() - 61 * DAY));
    assert.deepEqual(plain(listB), expect, 'the same records as read from Firestore, the change included');
    assert.ok(listB.find(r => r.key === changed.key).markedBy, 'the change');
    assert.ok(Object.isFrozen(listB[0]) && Object.isFrozen(listB[0].sender), 'read only, as the cache\'s own');
    // The 1-point signs of an answered email (Proposed weights) survive the copy: it is not slimmed again.
    const answeredA = listA.find(r => r.markedBy);
    assert.deepEqual(plain(listB.find(r => r.key === answeredA.key).answerSigns), plain(answeredA.answerSigns));
});

test('the saved copy is not used when it is too old, unreadable, from before the records were cleared, or past the retention period', async () => {
    const store = new MemoryStore();
    await mixed(store);
    let t = Date.now();
    const saved = memorySavedCache();
    const a = new RecordCache(store, { keepDays: 92, firstDays: 1, saved, now: () => t });
    await a.list(t - 31 * DAY);
    await a.saveNow();
    const fresh = (over = {}) => new RecordCache(store, Object.assign({ keepDays: 92, firstDays: 1, saved }, over));
    // Eight days later: too old (read from Firestore instead).
    let seen = counting(store);
    let c = fresh({ now: () => t + 8 * DAY });
    await c.refresh();
    assert.ok(seen.ranges.length > 0, 'read from Firestore');
    // Cleared since (deploy/clear-data.sh: state dataCleared): never read back, and the new copy carries the new mark.
    await store.setState('dataCleared', t + 1000);
    const s2 = new MemoryStore();
    const seen2 = counting(s2);
    c = new RecordCache(s2, { keepDays: 92, firstDays: 1, saved, generation: async () => t + 1000 });
    assert.equal((await c.list(Date.now() - 31 * DAY)).length, 0, 'what was cleared stays cleared');
    assert.ok(seen2.ranges.length > 0);
    // An instance started before the clearing writes its copy as it stops: still never read back.
    a.stale(); await a.list(t - 31 * DAY); await a.saveNow();
    c = new RecordCache(s2, { keepDays: 92, firstDays: 1, saved, generation: async () => t + 1000 });
    assert.equal((await c.list(Date.now() - 31 * DAY)).length, 0);
    // Unreadable: read from Firestore, said in the log.
    const broken = { async load() { return Buffer.from('not a copy'); }, async save() {} };
    const logs = [];
    c = new RecordCache(store, { keepDays: 92, firstDays: 1, saved: broken, log: (m) => logs.push(m) });
    assert.equal((await c.list(Date.now() - 31 * DAY)).length, 5);
    assert.match(logs.join('\n'), /wasn't used \(/);
    // Retention shortened to 15 days: the copy's older records are left out.
    const b = new RecordCache(store, { keepDays: 92, firstDays: 1, saved: memorySavedCache() });
    await b.list(Date.now() - 31 * DAY); await b.saveNow();
    const short = new RecordCache(store, { keepDays: 15, firstDays: 1, saved: b.saved });
    const kept = await short.list(0);
    assert.ok(kept.length > 0 && kept.every(r => r.processedAt >= Date.now() - 15 * DAY - 1000));
    // A failing clear-date read: the copy is neither read nor written.
    const s3 = new MemoryStore(); await mixed(s3);
    const sv = memorySavedCache();
    c = new RecordCache(s3, { keepDays: 92, firstDays: 1, saved: sv, generation: async () => { throw new Error('unavailable'); } });
    await c.list(Date.now() - 31 * DAY); await c.saveNow();
    assert.equal(sv.saves, 0);
});

test('the saved copy is written in the background at most every 10 minutes, and only after a change', async () => {
    const store = new MemoryStore();
    await mixed(store);
    let t = Date.now();
    const saved = memorySavedCache();
    const c = new RecordCache(store, { keepDays: 92, firstDays: 1, saved, refreshMs: 0, now: () => t });
    await c.refresh(); await c.saving;
    assert.equal(saved.saves, 1, 'the first read: written');
    await store.saveRecord(rec(0.001, { processedAt: t }));
    t += 60 * 1000; await c.refresh(); await c.saving;
    assert.equal(saved.saves, 1, 'a minute later: not yet');
    t += 5 * 60 * 1000; await c.refresh(); await c.saving;
    assert.equal(saved.saves, 1, '6 minutes: not yet');
    t += 5 * 60 * 1000; await c.refresh(); await c.saving;
    assert.equal(saved.saves, 2, 'after 10 minutes');
    t += 11 * 60 * 1000; await c.refresh(); await c.saving;
    assert.equal(saved.saves, 2, 'nothing changed: not written');
});

test('the Cloud Storage client: the file read and written in the bucket with the services\' own sign-in; none yet is no copy', async () => {
    const calls = [];
    let stored = null;
    const fetch = async (url, o = {}) => {
        calls.push({ url, method: o.method || 'GET', auth: o.headers && o.headers.authorization });
        if ((o.method || 'GET') === 'POST') { stored = o.body; return { ok: true, status: 200, text: async () => '{}' }; }
        if (!stored) return { ok: false, status: 404, text: async () => '{"error":{"message":"No such object"}}' };
        return { ok: true, status: 200, arrayBuffer: async () => stored };
    };
    const googleAuth = { getClient: async () => ({ getAccessToken: async () => ({ token: 'tok' }) }) };
    const s = createSavedCache({ bucket: 'demo-project-spruce-cache', fetch, googleAuth });
    assert.equal(await s.load(), null);
    await s.save(Buffer.from('abc'));
    assert.equal((await s.load()).toString(), 'abc');
    assert.equal(calls[0].url, 'https://storage.googleapis.com/storage/v1/b/demo-project-spruce-cache/o/dashboard-cache.json.gz?alt=media');
    assert.equal(calls[1].url, 'https://storage.googleapis.com/upload/storage/v1/b/demo-project-spruce-cache/o?uploadType=media&name=dashboard-cache.json.gz');
    assert.ok(calls.every(c => c.auth === 'Bearer tok' && c.url.startsWith('https://storage.googleapis.com/')));
    const refused = createSavedCache({ bucket: 'b-spruce-cache', googleAuth, fetch: async () => ({ ok: false, status: 403, text: async () => '{"error":{"message":"denied"}}' }) });
    await assert.rejects(refused.load(), /HTTP 403 to a read: denied/);
    // The setting: only a bucket name.
    assert.equal(loadConfig({ DASHBOARD_CACHE_BUCKET: 'p-spruce-cache' }).dashboardCacheBucket, 'p-spruce-cache');
    assert.equal(loadConfig({ DASHBOARD_CACHE_BUCKET: 'gs://x/y' }).dashboardCacheBucket, '');
    assert.equal(loadConfig({}).dashboardCacheBucket, '');
});

test('(0.6.251) a district\'s month: the copy is written and read in small steps (the dashboard never waits long), and read back whole', async () => {
    const store = new MemoryStore();
    const now = Date.now(), N = 40000;
    for (let i = 0; i < N; i++) store.records.set(`d${i}`, Object.assign(rec(0, { key: `d${i}`, processedAt: now - (i / N) * 30 * DAY, action: i % 10 ? 'promo' : 'flag' }), { updatedAt: now - 1000 }));
    const saved = memorySavedCache();
    const a = new RecordCache(store, { keepDays: 35, firstDays: 1, saved, generation: async () => 0 });
    await a.list(now - 31 * DAY); await a.saving;
    const blocked = async (fn) => {
        let worst = 0, last = Date.now();
        const iv = setInterval(() => { const t = Date.now(); worst = Math.max(worst, t - last); last = t; }, 2);
        try { await fn(); } finally { clearInterval(iv); }
        return worst;
    };
    a.stale();
    const w = await blocked(() => a.saveNow());
    assert.ok(w < 300, `writing: at most ${w} ms at once`);
    const b = new RecordCache(store, { keepDays: 35, firstDays: 1, saved, generation: async () => 0 });
    const r = await blocked(() => b.refresh());
    assert.ok(r < 300, `reading: at most ${r} ms at once`);
    assert.equal(b.byKey.size, a.byKey.size);
    // A copy cut short: not used.
    const whole = await saved.load();
    const cut = new RecordCache(store, { keepDays: 35, firstDays: 1, saved: { load: async () => whole.subarray(0, Math.floor(whole.length / 2)), save: async () => {} }, generation: async () => 0, log: () => {} });
    await cut.refresh();
    assert.ok(cut.byKey.size < 10000, 'read from Firestore instead (today only)');
});
