'use strict';
// 0.6.287: emails answered Phishing get Gmail's logs read too (first), the email's own page and a campaign's know whether
// Link clicks is on and what was found, and Settings → Link clicks's Test reads the tester's own mailbox. Made-up data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { loadConfig } = require('../src/config');
const { MemoryStore } = require('../src/store/memory');
const { Service } = require('../src/pipeline');
const { createApp } = require('../src/server');

const ORG = 'maple-schools.example';
const HOUR = 3600e3;
const H = { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' };
const silent = { error() {}, warn() {}, info() {} };
const ev = (type, at, mid) => ({ id: { time: new Date(at).toISOString() }, events: [{ name: 'delivery', parameters: [
    { name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: String(type) }] } },
    { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: `<${mid}>` }] } }] }] });

function setup(env = {}) {
    let now = Date.UTC(2026, 11, 10, 15);
    const store = new MemoryStore();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', DIRECTORY_ADMIN: `spruce-directory@${ORG}`, ...env });
    const gmail = {
        reads: [], logs: {},
        labelId: async (u, n) => `L_${n}`, modify: async () => ({}),
        gmailEvents: async (a, mailbox, q) => { gmail.reads.push({ as: a, mailbox }); return (gmail.logs[mailbox] || []).filter(e => !q.filters || q.filters === `event_info.mail_event_type==${e.type}`).map(e => ev(e.type, e.at, e.mid)); }
    };
    const svc = new Service({ cfg, store, gmail, now: () => now, log: silent });
    const rec = (user, n, extra = {}) => Object.assign({ key: `${user}|m${n}`, user, messageId: `m${n}`, rfc822MessageId: `share${n}@docs-share.example`, campaign: 'c1', campaignLabel: 'Document shared with you',
        processedAt: now - 2 * HOUR, receivedAt: now - 2 * HOUR, action: 'flag', state: 'inbox', score: 4.5, sender: { address: 'share@docs-share.example', domain: 'docs-share.example' } }, extra);
    return { store, cfg, gmail, svc, rec, clock: { get: () => now } };
}

test('0.6.287: an email answered Phishing has its readers\' logs read too, before the others; one answered Spam or safe does not', async () => {
    const t = setup();
    await t.svc.setClickLogs(true, `it@${ORG}`);
    const ph = `reader.madeup@${ORG}`, sp = `clerk.samplefield@${ORG}`, safe = `coach.testwood@${ORG}`, waiting = `nurse.madeup@${ORG}`;
    await t.store.saveRecord(t.rec(ph, 1, { markedBy: `it@${ORG}`, falseAlarm: false, spam: false, action: 'move', state: 'moved', processedAt: t.clock.get() - 3 * HOUR }));
    await t.store.saveRecord(t.rec(sp, 2, { markedBy: `it@${ORG}`, falseAlarm: false, spam: true, action: 'move', state: 'moved' }));
    await t.store.saveRecord(t.rec(safe, 3, { markedBy: `it@${ORG}`, falseAlarm: true, state: 'released' }));
    await t.store.saveRecord(t.rec(waiting, 4, { action: 'move', state: 'moved', processedAt: t.clock.get() - HOUR }));
    t.gmail.logs[ph] = [{ type: 15, at: t.clock.get() - 90 * 60e3, mid: 'share1@docs-share.example' }];
    const out = await t.svc.followReviewClicks();
    assert.deepEqual(out, { checked: 2, clicked: 1, error: null });
    assert.deepEqual([...new Set(t.gmail.reads.map(r => r.mailbox))], [ph, waiting], 'the Phishing answer first, though older; not Spam or safe');
    assert.equal((await t.store.getRecord(`${ph}|m1`)).clicks.clicked, true);
});

test('0.6.287: Test reads the log of the admin who pressed it (as DIRECTORY_ADMIN); someone outside the organization: the directory account\'s', async () => {
    const t = setup();
    t.gmail.logs[`it.director@${ORG}`] = [{ type: 7, at: t.clock.get() - HOUR, mid: 'x@y.example' }];
    const r = await t.svc.testClickLogs(`IT.Director@${ORG}`);
    assert.equal(r.ok, true); assert.equal(r.mailbox, `it.director@${ORG}`); assert.equal(r.events, 1); assert.equal(r.named, 1);
    assert.deepEqual(t.gmail.reads.pop(), { as: `spruce-directory@${ORG}`, mailbox: `it.director@${ORG}` });
    assert.equal((await t.store.getState('clickLogsTest')).mailbox, `it.director@${ORG}`);
    await t.svc.testClickLogs('helper@outside-partner.example');
    assert.deepEqual(t.gmail.reads.pop(), { as: `spruce-directory@${ORG}`, mailbox: `spruce-directory@${ORG}` });
});

test('0.6.287: the email\'s page and a campaign\'s say whether Link clicks is on, and Mail\'s rows carry what Gmail\'s logs said', async () => {
    const t = setup({ DEMO: '1' });
    const u = `reader.madeup@${ORG}`;
    const at = t.clock.get();
    await t.store.saveRecord(t.rec(u, 1, { clicks: { checkedAt: at, checks: 1, clicked: true, clickedAt: at - 6e5, opened: true, openedAt: at - 9e5, named: true } }));
    await t.store.saveRecord(t.rec(`clerk.samplefield@${ORG}`, 2, { recheck: { at, outcome: 'moved', clicks: { checkedAt: at, checks: 1, clicked: false, opened: true, openedAt: at - 9e5 } } }));
    const srv = http.createServer(createApp({ cfg: t.cfg, store: t.store, service: t.svc }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const get = async (p) => (await fetch(base + p, { headers: H })).json();
    try {
        assert.equal((await get(`/api/message?key=${encodeURIComponent(`${u}|m1`)}`)).clicksOn, false);
        assert.equal((await get('/api/session')).clicksOn, false);
        await t.svc.setClickLogs(true, `it@${ORG}`);
        const m = await get(`/api/message?key=${encodeURIComponent(`${u}|m1`)}`);
        assert.equal(m.clicksOn, true); assert.equal(m.message.clicks.clicked, true);
        assert.equal((await get('/api/session')).clicksOn, true);
        assert.equal((await get('/api/campaign?key=c1')).clicksOn, true);
        const rows = (await get('/api/messages?days=30')).messages;
        const byKey = Object.fromEntries(rows.map(r => [r.key, r.clicks]));
        assert.deepEqual(byKey[`${u}|m1`], { checkedAt: at, clicked: true, clickedAt: at - 6e5, opened: true, openedAt: at - 9e5 });
        assert.equal(byKey[`clerk.samplefield@${ORG}|m2`].opened, true, 'the re-check\'s, when Review\'s has none');
    } finally { srv.close(); }
});
