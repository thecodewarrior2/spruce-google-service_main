'use strict';
// (0.6.273) A sender's usual DMARC failure: a company whose DMARC is p=none and whose mail service signs for its own domain
// fails DMARC on every email, the same way. Learned from its clean mail, it then counts 1 instead of 3; a forger elsewhere
// still gets 3; fixing, tightening or removing DMARC ends it. Every sender, domain and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const ST = require('../src/standing');
const CF = require('../src/context-facts');
const { MemoryStore } = require('../src/store/memory');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const VENDOR = 'tallpine-supplies-madeup.example', SERVICE = 'bulkpost-madeup.example';
const DAY = 86400000, NOW = Date.UTC(2026, 11, 19, 12);

function rawEmail({ dmarc = 'fail', policy = 'NONE', spfDomain = SERVICE, dkimDomain = SERVICE, from = VENDOR } = {}) {
    return [`From: Tallpine Supplies <news@${from}>`, `To: ${USER}`, 'Subject: December catalogue', `Message-ID: <c1@${spfDomain}>`,
        `Authentication-Results: mx.google.com; dkim=pass header.i=@${dkimDomain}; spf=pass smtp.mailfrom=bounce@${spfDomain}; dmarc=${dmarc} (p=${policy} sp=${policy} dis=NONE) header.from=${from}`,
        'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'Our December catalogue is ready. Thank you for ordering with us this year.', ''].join('\r\n');
}
const email = (o) => readMessage(Buffer.from(rawEmail(o)), { ownDomains: [ORG] });
const intel = { threats: { enabled: { safeBrowsing: false }, checkHosts: async (hosts) => new Map(hosts.map(h => [h, { verdict: 'clean' }])), checkUrls: async () => new Map() }, rdap: { ageDays: async () => null } };
const dmarcSign = (r) => (r.signals || []).find(x => /^It failed its sender's verification \(DMARC\)/.test(String(x.text || '')));

function learned(n = 5, days = 3) {
    let doc = null;
    return (async () => {
        const setup = ST.dmarcSetupOf(E, await email());
        for (let i = 0; i < n; i++) doc = ST.addDmarcHabit(doc, setup, { now: NOW - (n - i) * DAY, day: `d${i % days}` });
        return doc;
    })();
}

test('the DMARC policy Gmail reports is read into the email\'s facts', async () => {
    assert.equal((await email()).auth.dmarcPolicy, 'none');
    assert.equal((await email({ policy: 'QUARANTINE' })).auth.dmarcPolicy, 'quarantine');
});

test('which failures a habit is learned for: p=none, SPF and DKIM passing for one other domain, not a shared sending service', async () => {
    assert.ok(ST.dmarcSetupOf(E, await email()));
    assert.equal(ST.dmarcSetupOf(E, await email({ policy: 'REJECT' })), null, 'the owner asks for such mail to be rejected');
    assert.equal(ST.dmarcSetupOf(E, await email({ dmarc: 'pass' })), null);
    assert.equal(ST.dmarcSetupOf(E, await email({ dkimDomain: 'other-signer-madeup.example' })), null, 'SPF and DKIM for different domains');
    assert.equal(ST.dmarcSetupOf(E, await email({ spfDomain: 'sendgrid.net', dkimDomain: 'sendgrid.net' })), null, 'anyone can send through it');
    const setup = ST.dmarcSetupOf(E, await email());
    assert.doesNotMatch(JSON.stringify(setup), /madeup/, 'only hashes are kept');
});

test('the habit needs 5 clean emails on 2 days, the same setup, and lapses after 60 quiet days', async () => {
    const setup = ST.dmarcSetupOf(E, await email());
    assert.equal(ST.dmarcHabitFor(await learned(4), setup, NOW), null);
    assert.equal(ST.dmarcHabitFor(await learned(5, 1), setup, NOW), null, 'all on one day');
    const doc = await learned(5);
    assert.deepEqual(ST.dmarcHabitFor(doc, setup, NOW) && ST.dmarcHabitFor(doc, setup, NOW).n, 5);
    assert.equal(ST.dmarcHabitFor(doc, ST.dmarcSetupOf(E, await email({ spfDomain: 'forger-madeup.example', dkimDomain: 'forger-madeup.example' })), NOW), null);
    assert.equal(ST.dmarcHabitFor(doc, setup, NOW + 61 * DAY), null);
    assert.equal(ST.dmarcHabitFor(Object.assign({}, doc, { phishAt: NOW }), setup, NOW), null, 'an admin answered Phishing');
    // another setup starts over
    const other = ST.dmarcSetupOf(E, await email({ spfDomain: 'newpost-madeup.example', dkimDomain: 'newpost-madeup.example' }));
    assert.equal(ST.addDmarcHabit(doc, other, { now: NOW, day: 'x' }).dmarcHabit.n, 1);
});

test('reset: a pass through the same mail service, a stricter policy or no DMARC record; not a pass through another system', async () => {
    const h = (await learned()).dmarcHabit;
    assert.equal(ST.dmarcHabitEnds(E, await email({ dmarc: 'pass', from: VENDOR }), h), true, 'fixed');
    assert.equal(ST.dmarcHabitEnds(E, await email({ policy: 'QUARANTINE' }), h), true);
    assert.equal(ST.dmarcHabitEnds(E, await email({ dmarc: 'none' }), h), true);
    assert.equal(ST.dmarcHabitEnds(E, await email({ dmarc: 'pass', spfDomain: VENDOR, dkimDomain: VENDOR }), h), false, 'its own server passes; the service still fails');
    assert.equal(ST.dmarcHabitEnds(E, await email(), h), false);
    assert.equal(ST.dmarcHabitEnds(E, await email({ dmarc: 'pass' }), null), false);
});

test('judged: 3 without a habit, 1 with it; recorded for the AI\'s next format (aiFacts5.dmarcUsual)', async () => {
    const before = await analyze(await email(), { mailbox: USER, orgDomains: [ORG], intel, now: NOW });
    assert.equal(dmarcSign(before).weight, 3);
    assert.equal(before.aiFacts5.dmarcUsual, false);
    const after = await analyze(await email(), { mailbox: USER, orgDomains: [ORG], intel, now: NOW, standingDoc: await learned() });
    assert.equal(dmarcSign(after).weight, 1);
    assert.match(dmarcSign(after).text, /Counted lightly: its earlier mail \(5 clean emails on \d days\) failed the same way/);
    assert.equal(after.aiFacts5.dmarcUsual, true);
    assert.ok(after.score <= before.score - 2);
    const forger = await analyze(await email({ spfDomain: 'forger-madeup.example', dkimDomain: 'forger-madeup.example' }), { mailbox: USER, orgDomains: [ORG], intel, now: NOW, standingDoc: await learned() });
    assert.equal(dmarcSign(forger).weight, 3);
    assert.equal(forger.aiFacts5.dmarcUsual, false);
    const strict = await analyze(await email({ policy: 'REJECT' }), { mailbox: USER, orgDomains: [ORG], intel, now: NOW, standingDoc: await learned() });
    assert.equal(dmarcSign(strict).weight, 5);
    assert.equal(strict.aiFacts5.dmarcUsual, null);
    // the AI's current input is unchanged: cleanFacts5 keeps the fact only on the record and in the export
    assert.equal(CF.cleanFacts5({ dmarcUsual: 'yes' }).dmarcUsual, null);
});

test('the service learns it from clean mail only, and drops it when DMARC is fixed', async () => {
    const { Service } = require('../src/pipeline');
    const store = new MemoryStore();
    const svc = new Service({ cfg: { orgDomains: [ORG], aiSuspicious: 0.65 }, store, gmail: {}, now: () => NOW, log: { error() {}, warn() {} } });
    const key = ST.keyOf(VENDOR);
    const clean = { inside: false, signals: [{ kind: 'outside-org', weight: 1 }, { weight: 3, text: 'It failed its sender\'s verification (DMARC), so it may not have been sent by x.' }], links: [], ai: { probability: 0.1 } };
    for (let i = 0; i < 5; i++) await svc.learnDmarcHabit(await email(), clean, null, { now: NOW + i * DAY, day: `d${i}` });
    assert.equal((await store.getStanding(key)).dmarcHabit.n, 5);
    assert.equal((await store.getStanding(key)).count, undefined, 'no standing (clean, confirmed mail) is made up');
    // something else against it: not learned
    await svc.learnDmarcHabit(await email(), Object.assign({}, clean, { signals: [...clean.signals, { kind: 'callback-body', weight: 3 }] }), null, { now: NOW, day: 'd9' });
    await svc.learnDmarcHabit(await email(), Object.assign({}, clean, { ai: { probability: 0.8 } }), null, { now: NOW, day: 'd9' });
    assert.equal((await store.getStanding(key)).dmarcHabit.n, 5);
    // fixed: an email through the same service passes
    await svc.learnDmarcHabit(await email({ dmarc: 'pass' }), clean, await store.getStanding(key), { now: NOW, day: 'd9' });
    assert.equal((await store.getStanding(key)).dmarcHabit, undefined);
});
