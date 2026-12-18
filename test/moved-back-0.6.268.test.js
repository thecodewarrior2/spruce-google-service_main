'use strict';
// 0.6.268: Mail → Moved back. The emails readers took back to the Inbox themselves, listed for an admin to check; a Phishing
// or Spam answer moves one out again (enforce mode), and Undo puts it back. Made-up addresses only.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const A = require('../src/dashboard/aggregate');

const USER = 'reader.madeup@maple-schools.example';
const ADMIN = 'it.samplefield@maple-schools.example';
const now = Date.now();
const rec = (id, o = {}) => Object.assign({ key: `${USER}/${id}`, user: USER, messageId: id, processedAt: now - 3600e3, action: 'move', state: 'released',
    releasedByUser: true, releasedBy: USER, releasedAt: now - 600e3, trigger: 'rules', score: 3, status: 'suspicious', why: 'moved',
    sender: { address: `billing@madeup-${id}.example`, domain: `madeup-${id}.example` }, auth: { dmarc: 'pass' }, signals: [] }, o);

test('movedBack: readers\' moves back and flagged mail they put in the Inbox; risky ones first; answered ones only with all', () => {
    const records = [
        rec('a', { releasedAt: now - 100e3 }),
        rec('b', { trigger: 'ai', score: 0, releasedAt: now - 900e3 }),
        rec('c', { trigger: 'spam', score: 1, markedBy: ADMIN, falseAlarm: true }),
        rec('d', { releasedByUser: false, releasedBy: ADMIN }),                       // an admin's release: not listed
        rec('e', { state: 'inbox', action: 'flag', userPlaced: true, releasedByUser: undefined, releasedAt: undefined, score: 6 }),
        rec('f', { state: 'moved', releasedByUser: undefined })                        // still in Spam: not listed
    ];
    const open = A.movedBack(records);
    assert.equal(open.total, 4); assert.equal(open.open, 3); assert.equal(open.openHigh, 2);
    assert.deepEqual(open.list.map(x => x.r.messageId), ['b', 'e', 'a'], 'risky first (newest first among them), then the rest');
    assert.deepEqual(open.list.map(x => x.kind), ['released', 'placed', 'released']);
    const all = A.movedBack(records, { show: 'all' });
    assert.equal(all.list.length, 4);
    assert.equal(all.list.find(x => x.r.messageId === 'c').answer, 'safe');
    assert.equal(all.list.find(x => x.r.messageId === 'c').risk, 'spam');
});

function make(mode) {
    const store = new MemoryStore();
    const g = { modified: [], labels: async () => ['INBOX'], labelId: async (u, n) => `L_${n}`, modify: async (user, id, add, remove) => { g.modified.push({ id, add, remove }); return {}; } };
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', MODE: mode }), store, gmail: g, log: { error() {}, warn() {} } });
    return { store, g, svc };
}

test('a Phishing answer moves an email its reader moved back to Spam again (enforce mode); Undo puts it back in the Inbox', async () => {
    const { store, g, svc } = make('enforce');
    const r = rec('p', { trigger: 'ai' });
    await store.saveRecord(r);
    const out = await svc.mark(r.key, false, ADMIN, { move: true });
    assert.equal(out.moved, 'moved');
    assert.ok(g.modified.some(m => m.id === 'p' && m.add.includes('SPAM') && m.remove.includes('INBOX')));
    assert.equal((await store.getRecord(r.key)).state, 'moved');
    assert.equal(A.movedBack([await store.getRecord(r.key)], { show: 'all' }).list.length, 0, 'no longer moved back');
    await svc.undoAnswer(r.key, ADMIN);
    const back = await store.getRecord(r.key);
    assert.equal(back.state, 'released'); assert.equal(back.releasedByUser, true);
    assert.ok(g.modified.some(m => m.id === 'p' && m.add.includes('INBOX') && m.remove.includes('SPAM')));
});

test('not moved: one an admin moved back (that decision stands), and anything in monitor mode', async () => {
    const e = make('enforce');
    const r = rec('q', { releasedByUser: false, releasedBy: ADMIN });
    await e.store.saveRecord(r);
    assert.equal((await e.svc.mark(r.key, false, ADMIN, { move: true })).moved, 'not-in-inbox');
    const m = make('monitor');
    const r2 = rec('s');
    await m.store.saveRecord(r2);
    assert.equal((await m.svc.mark(r2.key, false, ADMIN, { move: true })).moved, 'monitor');
    assert.equal(m.g.modified.length, 0);
});
