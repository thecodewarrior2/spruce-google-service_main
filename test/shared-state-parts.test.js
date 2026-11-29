'use strict';
// 0.6.107: a shared list that has grown large is kept compressed in parts, so Firestore's limits for one document (1 MiB,
// 20,000 index entries) never stop it being written; Health warns when a list nears its cap. Every value here is made up.
const test = require('node:test');
const assert = require('node:assert');
const P = require('../src/store/state-parts');
const { FirestoreStore } = require('../src/store/firestore');
const { MemoryStore } = require('../src/store/memory');
const { sharedListSizes, LISTS } = require('../src/shared-lists');

const bigMap = (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`company-${i}-madeup.example`, { name: 'Microsoft', state: 'owned', at: 1700000000000 + i, how: 'registered to Madeup Holdings through MarkMonitor Inc.', v: 2 }]));

// A stand-in for Firestore with what the store uses for shared state: documents, batches, getAll, transactions.
function fakeDb() {
    const docs = new Map();
    const store = (id, v) => docs.set(id, Object.fromEntries(Object.entries(v).map(([k, x]) => [k, Buffer.isBuffer(x) ? Buffer.from(x) : x])));
    const ref = (col, id) => ({ id: `${col}/${id}`, get: async () => db.snap(`${col}/${id}`), set: async (v) => store(`${col}/${id}`, v), delete: async () => docs.delete(`${col}/${id}`) });
    const db = {
        docs,
        snap: (id) => ({ exists: docs.has(id), data: () => docs.get(id) }),
        collection: (col) => ({ doc: (id) => ref(col, id) }),
        batch: () => { const ops = []; return { set: (r, v) => ops.push(() => store(r.id, v)), delete: (r) => ops.push(() => docs.delete(r.id)), commit: async () => { db.batches++; ops.forEach(f => f()); } }; },
        getAll: async (...refs) => { if (db.beforeGetAll) { const f = db.beforeGetAll; db.beforeGetAll = null; f(); } return refs.map(r => db.snap(r.id)); },
        runTransaction: async (f) => f({ get: (r) => r.get(), set: (r, v) => store(r.id, v) }),
        batches: 0
    };
    return db;
}
function fakeStore() { const s = Object.create(FirestoreStore.prototype); s.db = fakeDb(); s.cfg = {}; return s; }

test('a small list stays one document; a large one is kept compressed in parts and read back whole', () => {
    assert.equal(P.encode({ a: 1, b: [1, 2] }).inline, true);
    const big = bigMap(5000);
    const enc = P.encode(big);
    assert.equal(enc.inline, false);
    assert.equal(enc.count, 5000);
    assert.ok(enc.parts.every(p => p.length <= P.PART_BYTES));
    assert.deepEqual(P.decode(enc.parts), big);
    assert.equal(P.encode(Object.fromEntries(Array.from({ length: 2500 }, (_, i) => [`k${i}`, 1]))).inline, false, 'many fields, even if small');
    assert.equal(P.fieldCount(Array.from({ length: 3000 }, () => 'x')) > P.INLINE_MAX_FIELDS, true, 'list items count as fields');
});

test('a list too large even compressed is refused, and the one kept is unchanged', async () => {
    const crypto = require('crypto');
    const huge = Array.from({ length: 160 }, () => crypto.randomBytes(48 * 1024).toString('base64'));   // ~10 MB that doesn't compress
    assert.throws(() => P.encode(huge), /too large to keep/);
    const m = new MemoryStore();
    await m.setState('spamSenders', { 'kept-madeup.example': { at: 1 } });
    await assert.rejects(m.setState('spamSenders', huge), /too large to keep/);
    assert.deepEqual(await m.getState('spamSenders'), { 'kept-madeup.example': { at: 1 } });
});

test('the Firestore store: parts written in one batch, read back, the old parts deleted; a read during a rewrite reads again', async () => {
    const s = fakeStore();
    await s.setState('brake', { at: 5 });
    assert.deepEqual(s.db.docs.get('state/brake'), { value: { at: 5 } }, 'a small state as before');
    assert.deepEqual(await s.getState('brake'), { at: 5 });
    const big = bigMap(5000);
    await s.setState('provenDomains', big);
    const head = s.db.docs.get('state/provenDomains');
    assert.ok(head.parts >= 1 && head.gen && head.count === 5000 && !('value' in head));
    assert.deepEqual(await s.getState('provenDomains'), big);
    assert.deepEqual(await s.stateSize('provenDomains'), { entries: 5000, bytes: head.bytes, inParts: true });
    // Rewritten: a new gen, and the old gen's parts gone in the same batch.
    const oldParts = [...s.db.docs.keys()].filter(k => k.startsWith(`state/provenDomains~${head.gen}~`));
    const bigger = bigMap(5200);
    const batches = s.db.batches;
    await s.setState('provenDomains', bigger);
    assert.equal(s.db.batches, batches + 1, 'one batch');
    assert.ok(oldParts.every(k => !s.db.docs.has(k)));
    // A reader that read the state's document just before a rewrite finds its parts gone, and reads again.
    s.db.beforeGetAll = () => { const h = s.db.docs.get('state/provenDomains'); for (let i = 0; i < h.parts; i++) s.db.docs.delete(`state/provenDomains~${h.gen}~${i}`); const enc = P.encode(big); enc.parts.forEach((p, i) => s.db.docs.set(`state/provenDomains~g2~${i}`, { data: p })); s.db.docs.set('state/provenDomains', { parts: enc.parts.length, gen: 'g2', bytes: enc.bytes, count: 5000 }); };
    assert.deepEqual(await s.getState('provenDomains'), big);
    // Small again: one document, the parts deleted.
    await s.setState('provenDomains', { 'one-madeup.example': { name: 'Microsoft', state: 'owned', at: 1 } });
    assert.ok(![...s.db.docs.keys()].some(k => k.startsWith('state/provenDomains~')));
    assert.equal(await s.setStateIfUnset('provenDomains', { x: 1 }), false);
});

test('Health: a list nearly at its cap is named; the caps are the code\'s', async () => {
    const m = new MemoryStore();
    await m.setState('provenDomains', bigMap(4600));
    await m.setState('spamSenders', { 'x-madeup.example': { at: 1 } });
    const r = await sharedListSizes(m);
    assert.equal(r.lists.length, 2);
    assert.equal(r.warnings.length, 1);
    assert.match(r.warnings[0], /Company domains proven by public records: 4600 of at most 5000/);
    const cap = (n) => LISTS.find(l => l.name === n).cap;
    const pipeline = require('../src/pipeline');
    assert.equal(cap('provenDomains'), require('../src/intel/companies').MAX);
    assert.equal(cap('promoKept'), pipeline.PROMO_KEPT_MAX);
    assert.equal(cap('brandSenders'), pipeline.BRAND_SENDERS_MAX);
    assert.equal(cap('spamRescued'), pipeline.SPAM_RESCUED_MAX);
});
