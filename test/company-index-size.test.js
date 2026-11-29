'use strict';
// 0.6.107: the learned company domains are one Firestore document, which Firestore refuses past 1 MiB or 20,000 index
// entries. The index stays well under both, the newest proofs kept. Every domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { createCompanyIndex, MAX, MAX_BYTES } = require('../src/intel/companies');
const { MemoryStore } = require('../src/store/memory');

// Firestore's single-field indexes: an ascending and a descending entry for every field and every field inside a map.
function indexEntries(v) {
    if (v && typeof v === 'object' && !Array.isArray(v)) return Object.values(v).reduce((n, x) => n + 2 + indexEntries(x), 0);
    return 0;
}

test('thousands of proven domains: the stored index stays under Firestore\'s limits, the newest kept', async () => {
    const store = new MemoryStore();
    let t = Date.now() - 2 * 24 * 60 * 60 * 1000;
    const idx = createCompanyIndex({ store, engine: E, now: () => t, log: { error() {} } });
    const how = `registered to Madeup Holdings through MarkMonitor Inc.; ${'a long registry note '.repeat(12)}`.slice(0, 300);
    for (let i = 0; i < 2500; i++) { t += 1000; idx.learn(`company-${i}-madeup.example`, 'Microsoft', 'owned', how); }
    await idx.write();
    const doc = await store.getState('provenDomains');
    const n = Object.keys(doc).length;
    assert.ok(n <= MAX, `${n} entries`);
    assert.ok(Buffer.byteLength(JSON.stringify(doc)) <= MAX_BYTES, 'under the size limit');
    assert.ok(indexEntries({ value: doc }) < 20000, `${indexEntries({ value: doc })} index entries`);
    assert.ok(doc['company-2499-madeup.example'], 'the newest kept');
    assert.ok(!doc['company-0-madeup.example'], 'the oldest dropped');
    E.learnCompanyDomains([], true);
});
