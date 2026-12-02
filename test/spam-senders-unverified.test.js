'use strict';
// 0.6.129: "Add it anyway" on a Spam answer for a sender Gmail couldn't verify (DMARC): the sender goes on Spam senders for its
// unverified mail only, so a forged copy of a real sender's address never sends that sender's verified mail to Spam. Without
// the box, the answer says why the sender wasn't added. Every sender, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');

const ORG = 'maple-schools.example';
const PAT = `pat.fakewell@${ORG}`;
const ADMIN = `it.madeup@${ORG}`;
const FROM = 'promo@hot-singles-madeup.example';
let n = 0;
const raw = (to, { dmarc = 'none', from = FROM } = {}) => Buffer.from([
    `From: "Late Night Offers" <${from}>`, `To: ${to}`, `Subject: Tonight only, part ${++n}`, `Message-ID: <u${n}@${from.split('@')[1]}>`,
    `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; spf=${dmarc === 'pass' ? 'pass' : 'softfail'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/plain', '', 'Meet people near you tonight. Sign up free on our site. Unsubscribe.'].join('\r\n'));
const make = (mode = 'enforce') => new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: mode }), store: new MemoryStore(),
    gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {} } });
const judge = async (svc, opts) => svc.judge(PAT, { id: `m${n}`, threadId: `t${n}`, internalDate: Date.now() }, await readMessage(raw(PAT, opts)));
// Which Spam senders entry moved it (the AI's own spam answer can move an unverified one too: that isn't the list).
const listed = async (svc, opts) => { const r = await judge(svc, opts); return ((await svc.store.getRecord(r.key)) || {}).spamSender || null; };

test('an unverified sender: not added by itself, and the answer says why', async () => {
    const svc = make();
    const r = await judge(svc);
    const m = await svc.mark(r.key, false, ADMIN, { spam: true, addSender: true });
    assert.deepEqual([m.spamSenderAdded, m.spamSenderNotAdded], [null, 'unverified']);
    assert.deepEqual(await svc.spamSenderList(), []);
});

test('"Add it anyway": its unverified mail goes straight to Spam; its verified mail (the real sender\'s) is checked as usual', async () => {
    const svc = make();
    const first = await judge(svc);
    const m = await svc.mark(first.key, false, ADMIN, { spam: true, addSender: true, addUnverified: true });
    assert.equal(m.spamSenderAdded, FROM, 'the address itself (its main domain)');
    assert.equal(m.spamSenderUnverified, true);
    const [entry] = await svc.spamSenderList();
    assert.deepEqual([entry.key, entry.match, entry.from], [FROM, 'unverified', 'review']);
    const again = await judge(svc);
    assert.deepEqual([again.action, again.trigger], ['move', 'spam'], 'unverified again: straight to Spam');
    assert.equal((await svc.store.getRecord(again.key)).spamSender, FROM, 'by the list');
    const verified = await judge(svc, { dmarc: 'pass' });
    assert.equal(((await svc.store.getRecord(verified.key)) || {}).spamSender || null, null, 'verified: never caught by an unverified entry (judged as usual: recorded or not, as the checks find)');
    assert.notEqual(verified.action, 'move');
    // Review leaves out the sender's unverified emails (already decided), not its verified ones.
    const listTest = await svc.buildSenderListTest();
    assert.equal(listTest({ sender: { address: FROM }, auth: { dmarc: 'none' } }), 'Spam senders');
    assert.equal(listTest({ sender: { address: FROM }, auth: { dmarc: 'pass' } }), null);
    // Undo takes it off again.
    await svc.undoAnswer(first.key, ADMIN);
    assert.deepEqual(await svc.spamSenderList(), []);
    assert.equal(await listed(svc), null);
});

test('a verified entry widened by "Add it anyway" covers both; undo makes it verified only again; never for inside mail', async () => {
    const svc = make();
    await svc.addSpamSender(FROM, ADMIN);
    assert.equal(await listed(svc), null, 'a verified entry: unverified mail judged as usual (as before 0.6.129)');
    assert.equal(await listed(svc, { dmarc: 'pass' }), FROM);
    const r = await judge(svc);
    const m = await svc.mark(r.key, false, ADMIN, { spam: true, addUnverified: true });
    assert.equal(m.spamSenderAdded, FROM);
    assert.equal((await svc.spamSenderList())[0].match, 'both');
    assert.equal(await listed(svc), FROM);
    assert.equal(await listed(svc, { dmarc: 'pass' }), FROM);
    await svc.undoAnswer(r.key, ADMIN);
    assert.equal((await svc.spamSenderList())[0].match, 'verified', 'back to what it matched');
    assert.equal(await listed(svc), null);
    // Inside: never, box or not.
    const inside = await svc.judge(PAT, { id: 'in1', threadId: 'tin', internalDate: Date.now() }, await readMessage(raw(PAT, { from: `office@${ORG}` })));
    const mi = await svc.mark(inside.key, false, ADMIN, { spam: true, addUnverified: true });
    assert.equal(mi.spamSenderAdded, null);
});

test('monitor mode: an unverified entry is recorded as would-move only', async () => {
    const svc = make('monitor');
    const r = await judge(svc);
    await svc.mark(r.key, false, ADMIN, { spam: true, addUnverified: true });
    const again = await judge(svc);
    assert.equal(again.action, 'would-move');
    assert.equal((await svc.store.getRecord(again.key)).spamSender, FROM);
});
