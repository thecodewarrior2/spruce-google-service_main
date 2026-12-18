'use strict';
// 0.6.266: Settings → Policy → Gmail labels: each label optional (all off by default); turning one off takes it out of every
// watched mailbox; an email's kind label follows an admin's answer.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service, policyValue } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example', ADMIN = `it.helpdesk@${ORG}`;
const READERS = [`pat.madeup@${ORG}`, `lee.samplefield@${ORG}`, `sam.testwood@${ORG}`];

function fakeGmail() {
    const boxes = new Map(READERS.map(u => [u, new Map([['SPRUCE/Phishing', `p-${u}`], ['SPRUCE/Moved', `m-${u}`], ['SPRUCE/Moved/Spam', `ms-${u}`], ['Teachers', `t-${u}`]])]));
    const g = { modified: [], deleted: [],
        labelId: async (u, n, { create = true } = {}) => { const b = boxes.get(u) || new Map(); if (!b.has(n) && create) b.set(n, `new-${n}`); return b.get(n) || null; },
        existingLabels: async (u) => new Map(boxes.get(u) || []),
        deleteLabel: async (u, id) => { const b = boxes.get(u); for (const [n, i] of b) if (i === id) b.delete(n); g.deleted.push([u, id]); },
        modify: async (u, id, add, remove) => { g.modified.push({ u, id, add, remove }); return {}; },
        labels: async () => ['INBOX'] };
    return { g, boxes };
}
async function make(env = {}) {
    const store = new MemoryStore();
    for (const u of READERS) await store.putUser(u, { watched: true });
    const { g, boxes } = fakeGmail();
    const cfg = loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: READERS.join(','), MODE: 'enforce' }, env));
    const svc = new Service({ cfg, store, gmail: g, log: { error() {}, warn() {} } });
    return { svc, store, g, boxes };
}

test('0.6.266: the labels are set on the dashboard: known ones only, any number (none included)', () => {
    assert.deepEqual(policyValue('labels', ['moved', 'phishing'], {}), ['phishing', 'moved']);
    assert.deepEqual(policyValue('labels', [], {}), []);
    assert.throws(() => policyValue('labels', ['safe'], {}), /Gmail labels are/);
});

test('0.6.266: a label turned off leaves every watched mailbox (with SPRUCE/Moved\'s old sub-labels); the others stay', async () => {
    const { svc, store, g, boxes } = await make({ LABELS: 'phishing,moved' });
    await svc.setPolicy('labels', ['phishing'], ADMIN);
    assert.deepEqual(g.deleted.map(([, id]) => id.split('-')[0]).sort(), ['m', 'm', 'm', 'ms', 'ms', 'ms'], 'SPRUCE/Moved and SPRUCE/Moved/Spam, in each mailbox');
    for (const u of READERS) { assert.ok(boxes.get(u).has('SPRUCE/Phishing'), 'a label still on stays'); assert.ok(boxes.get(u).has('Teachers'), 'never a label of the reader\'s own'); }
    const st = await store.getState('labelRemoval');
    assert.ok(st.finishedAt); assert.equal(st.removed, 6); assert.equal(st.left.length, 0);
    const events = await store.listEvents(0, { limit: 20 });
    assert.ok(events.some(e => /no longer added, and is being taken out of every watched mailbox/.test(e.text)));
    assert.ok(events.some(e => /out of the watched mailboxes is done: 6 labels deleted/.test(e.text)));
});

test('0.6.266: the removal goes on in the hourly job when it runs out of time, and leaves a label turned back on alone', async () => {
    const { svc, store, g } = await make({ LABELS: 'moved' });
    await svc.setPolicy('labels', [], ADMIN);
    // as if it had stopped after the first mailbox
    await store.setState('labelRemoval', Object.assign(await store.getState('labelRemoval'), { left: READERS.slice(1), finishedAt: null }));
    g.deleted.length = 0;
    await svc.setPolicy('labels', ['moved'], ADMIN);
    const r = await svc.labelRemovalStep();
    assert.equal(g.deleted.length, 0, 'turned back on: not removed');
    assert.equal(r.left, 0);
});

test('0.6.266: Remove from mailboxes takes an off label out (an old SPRUCE/Moved too); an on label is refused by the server', async () => {
    const { svc, g } = await make();
    const out = await svc.startLabelRemoval(['moved'], ADMIN);
    assert.equal(out.left, 0);
    assert.equal(g.deleted.length, 6);
    const on = await make({ LABELS: 'moved' });
    assert.equal(await on.svc.startLabelRemoval(['moved'], ADMIN), null, 'never a label that is on');
    const server = require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'server.js'), 'utf8');
    assert.match(server, /'POST \/api\/labels\/remove'/);
    assert.equal(require('../src/server').moderatorMay('POST /api/labels/remove'), false, 'admins only');
});

test('0.6.266: an answer changes the kind label: Phishing to Spam swaps them, Safe takes it off; nothing when every label is off', async () => {
    const { svc, store, g } = await make({ LABELS: 'phishing,spam', MODE: 'monitor' });
    const rec = { key: `${READERS[0]}|m1`, user: READERS[0], messageId: 'm1', processedAt: Date.now(), action: 'would-move', trigger: 'rules', state: 'inbox', falseAlarm: null, gmailLabel: 'phishing', sender: { address: 'billing@harbor-supply-invoices.example', domain: 'harbor-supply-invoices.example' }, signals: [] };
    await store.saveRecord(rec);
    await svc.mark(rec.key, false, ADMIN, { spam: true });
    const swap = g.modified.find(m => m.id === 'm1');
    assert.deepEqual(swap.add, ['new-SPRUCE/Spam']);
    assert.ok(swap.remove.includes(`p-${READERS[0]}`), 'SPRUCE/Phishing off');
    assert.equal((await store.getRecord(rec.key)).gmailLabel, 'spam');
    g.modified.length = 0;
    await svc.mark(rec.key, true, ADMIN);
    const safe = g.modified.find(m => m.id === 'm1');
    assert.deepEqual(safe.add, []);
    assert.equal((await store.getRecord(rec.key)).gmailLabel, null);
    const off = await make({ MODE: 'monitor' });
    await off.store.saveRecord(Object.assign({}, rec, { gmailLabel: null }));
    await off.svc.mark(rec.key, false, ADMIN, { spam: true });
    assert.equal(off.g.modified.length, 0, 'every label off: Gmail isn\'t touched');
});
