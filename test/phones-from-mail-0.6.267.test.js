'use strict';
// 0.6.267: toll-free numbers learned from a company's own clean, confirmed mail (src/pipeline.js notePhoneSightings).
// Made-up toll-free numbers (800-555-01xx) and made-up domains only.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const DAY = 24 * 3600 * 1000;
const TF = '8005550130', TF2 = '8885550131', LOCAL = '2025550132';
const A = 'admin@maple-schools.example';

function make() {
    const store = new MemoryStore();
    let t = Date.UTC(2026, 11, 1, 15);
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example' }), store, gmail: {}, now: () => t, log: { error() {}, warn() {} } });
    return { store, svc, at: (ms) => { t = ms; }, now: () => t };
}
const factsOf = (o = {}) => ({ senderAddress: o.from || 'billing@madeup-vendor.example', subject: 'Your monthly statement', auth: { dmarc: o.dmarc || 'pass' },
    visibleText: o.text || `Questions about your account? Call us toll-free at 1-800-555-0130, or our local office at 202-555-0132.` });
const clean = (o = {}) => Object.assign({ status: 'clean', verified: true, inside: false }, o);
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
async function seeOn(x, ms, facts = factsOf(), result = clean()) { x.at(ms); await x.svc.notePhoneSightings(facts, result, { now: ms, day: dayOf(ms) }); }
const learned = async (svc) => (await svc.knownPhoneList()).learned;

test('learned on 3 days at least a week apart; local numbers never; counts only in its own domain', async () => {
    const x = make(), t0 = x.now();
    await seeOn(x, t0);
    await seeOn(x, t0 + 1000);   // the same day: once
    await seeOn(x, t0 + 2 * DAY);
    assert.equal((await learned(x.svc)).length, 0, 'two days: not yet');
    await seeOn(x, t0 + 5 * DAY);
    assert.equal((await learned(x.svc)).length, 0, 'three days but under a week: not yet');
    await seeOn(x, t0 + 8 * DAY);
    const l = await learned(x.svc);
    assert.deepEqual(l.map(e => [e.number, e.domain, e.from]), [[TF, 'madeup-vendor.example', 'mail']]);
    assert.deepEqual((await x.svc.learnedPhonesMap()).get(TF), ['madeup-vendor.example']);
    assert.equal((await x.svc.learnedPhonesMap()).get(LOCAL), undefined);
    assert.ok((await x.store.listEvents(0)).some(e => /own mail/.test(e.text) && /800-555-0130/.test(e.text)));
});

test('not counted: unconfirmed, flagged, inside, personal, payment service, reported', async () => {
    const x = make(), t0 = x.now();
    const days = [0, 3, 8].map(d => t0 + d * DAY);
    for (const ms of days) {
        await seeOn(x, ms, factsOf({ dmarc: 'fail' }));
        await seeOn(x, ms, factsOf(), clean({ status: 'suspicious' }));
        await seeOn(x, ms, factsOf(), clean({ inside: true }));
        await seeOn(x, ms, factsOf({ from: 'someone@gmail.com' }));
        await seeOn(x, ms, factsOf({ from: 'service@paypal.com' }));
    }
    assert.equal((await learned(x.svc)).length, 0);
    // reported to the FTC or FCC
    const y = make();
    y.svc.reportedLookup = async () => (n) => (n === TF ? { ftc: 2, fcc: 0, count: 2, days: 30 } : null);
    for (const d of [0, 3, 8]) await seeOn(y, y.now() + d * DAY);
    assert.equal((await learned(y.svc)).length, 0);
});

test('a flagged email from the company starts the count over', async () => {
    const x = make(), t0 = x.now();
    await seeOn(x, t0);
    await seeOn(x, t0 + 3 * DAY);
    await x.svc.notePhoneFlag(factsOf({ from: 'alerts@madeup-vendor.example' }));
    await seeOn(x, t0 + 8 * DAY);
    assert.equal((await learned(x.svc)).length, 0, 'started over');
    await seeOn(x, t0 + 10 * DAY);
    await seeOn(x, t0 + 16 * DAY);
    assert.equal((await learned(x.svc)).length, 1);
});

test('a Phishing answer takes its mail-learned numbers off and stops learning for 30 days; Remove stops it for good', async () => {
    const x = make(), t0 = x.now();
    const both = factsOf({ text: 'Call 800-555-0130 or 888-555-0131.' });
    for (const d of [0, 3, 8]) await seeOn(x, t0 + d * DAY, both);
    assert.equal((await learned(x.svc)).length, 2);
    const rec = { key: 'u@maple-schools.example/p1', user: 'u@maple-schools.example', messageId: 'p1', state: 'inbox', status: 'suspicious', score: 3,
        sender: { address: 'billing@madeup-vendor.example', domain: 'madeup-vendor.example' }, auth: { dmarc: 'pass' }, receivedAt: x.now(), signals: [] };
    await x.store.saveRecord(rec);
    await x.svc.mark(rec.key, false, A);
    assert.equal((await learned(x.svc)).length, 0, 'taken off');
    for (const d of [10, 14, 20]) await seeOn(x, t0 + d * DAY, both);
    assert.equal((await learned(x.svc)).length, 0, 'blocked for 30 days');
    for (const d of [40, 44, 50]) await seeOn(x, t0 + d * DAY, both);
    assert.equal((await learned(x.svc)).length, 2, 'learned again after');
    await x.svc.forgetLearnedPhones([`${TF2}@madeup-vendor.example`], A, 'removed');
    for (const d of [60, 64, 70]) await seeOn(x, t0 + d * DAY, both);
    assert.deepEqual((await learned(x.svc)).map(e => e.number), [TF], 'a removed number isn\'t learned again');
});
