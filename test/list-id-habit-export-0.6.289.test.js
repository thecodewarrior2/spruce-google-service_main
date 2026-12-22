'use strict';
// 0.6.289: (1) a Salesforce Marketing Cloud list ID (<digits.xt.local>) or one written without its brackets, from a sender
// whose DMARC passed, is no longer "malformed"; the copies phishing makes (letters, 12 digits, unverified senders) still are.
// (2) Mark safe on an email failing DMARC the learnable way makes that failure the sender's habit at once; Phishing ends it;
// Undo puts it back. (3) The retraining export says which signs the rules gave each email on arrival, by name and weight.
// Every sender, domain and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const ST = require('../src/standing');
const T = require('../src/training');
const { MemoryStore } = require('../src/store/memory');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const SHOP = 'brightleaf-outfitters-madeup.example';
const NOW = Date.UTC(2026, 11, 22, 12);
const LIST = /^Its mailing-list ID is malformed/;

function newsletter({ listId, dmarc = 'pass' }) {
    const auth = dmarc ? [`Authentication-Results: mx.google.com; dkim=pass header.i=@${SHOP}; spf=pass smtp.mailfrom=bounce@mail.${SHOP}; dmarc=${dmarc} (p=REJECT sp=REJECT dis=NONE) header.from=${SHOP}`] : [];
    return Buffer.from([`From: Brightleaf Outfitters <news@${SHOP}>`, `To: ${USER}`, 'Subject: Winter boots are here', `Message-ID: <n1@mail.${SHOP}>`,
        `List-Id: ${listId}`, ...auth, 'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'Our winter boots are in stores now.', ''].join('\r\n'));
}
const listSign = async (o) => {
    const r = await analyze(await readMessage(newsletter(o), { ownDomains: [ORG] }), { mailbox: USER, orgDomains: [ORG], now: NOW });
    return r.signals.some(s => LIST.test(String(s.text || '')));
};

test('Salesforce Marketing Cloud\'s list ID from a verified sender is a real list; the copies phishing makes are not', async () => {
    assert.equal(await listSign({ listId: '<10966087.xt.local>' }), false);
    assert.equal(await listSign({ listId: '<110007689_1234.xt.local>' }), false);
    assert.equal(await listSign({ listId: '<VRGm3Au37.xt.local>' }), true, 'letters: made up');
    assert.equal(await listSign({ listId: '<011628612068.xt.local>' }), true, '12 digits with a leading zero: made up');
    assert.equal(await listSign({ listId: '<10966087.xt.local>', dmarc: 'fail' }), true, 'the sender not verified');
    assert.equal(await listSign({ listId: '<10966087.xt.local>', dmarc: null }), true, 'no verification at all');
    assert.equal(await listSign({ listId: `news@${SHOP}` }), false, 'no angle brackets: careless, not made up');
    assert.equal(await listSign({ listId: `news.${SHOP}` }), false);
    assert.equal(await listSign({ listId: `news@${SHOP}`, dmarc: 'fail' }), true);
    assert.equal(await listSign({ listId: '000000000 <Brightleaf Announcements>' }), true, 'a name in brackets');
    assert.equal(await listSign({ listId: '365494' }), true);
});

// (2) A sender whose p=none DMARC fails through its own mail service, as in the 0.6.273 test.
const VENDOR = 'tallpine-supplies-madeup.example', SERVICE = 'bulkpost-madeup.example';
const failing = ({ spfDomain = SERVICE, dkimDomain = SERVICE } = {}) => readMessage(Buffer.from([`From: Tallpine Supplies <billing@${VENDOR}>`, `To: ${USER}`,
    'Subject: Statement of account', `Message-ID: <s1@${SERVICE}>`,
    `Authentication-Results: mx.google.com; dkim=pass header.i=@${dkimDomain}; spf=pass smtp.mailfrom=bounce@${spfDomain}; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=${VENDOR}`,
    'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'Your statement of account for December is attached.', ''].join('\r\n')), { ownDomains: [ORG] });
const dmarcWeight = async (doc, facts) => {
    const r = await analyze(facts || await failing(), { mailbox: USER, orgDomains: [ORG], now: NOW, standingDoc: doc });
    const s = r.signals.find(x => /^It failed its sender's verification \(DMARC\)/.test(String(x.text || '')));
    return s && s.weight;
};

test('Mark safe on an email failing DMARC the learnable way makes it the sender\'s habit at once; Undo and Phishing end it', async () => {
    const { Service } = require('../src/pipeline');
    const store = new MemoryStore();
    const svc = new Service({ cfg: { orgDomains: [ORG], aiSuspicious: 0.65 }, store, gmail: {}, now: () => NOW, log: { error() {}, warn() {} } });
    const facts = await failing();
    const setup = ST.dmarcSetupOf(E, facts);
    assert.ok(setup);
    const rec = { key: 'k1', user: USER, sender: { address: `billing@${VENDOR}` }, auth: { dmarc: 'fail' }, dmarcSetup: setup };
    const key = ST.keyOf(ST.senderDomain(E, facts, [ORG]));
    assert.equal(await dmarcWeight(await store.getStanding(key)), 3, 'before: counted 3');

    const u = await svc.standingAnswer(rec, 'admin@maple-schools.example', 'safe');
    assert.ok(u && u.habit);
    const doc = await store.getStanding(key);
    assert.ok(ST.dmarcHabitFor(doc, setup, NOW), 'the habit, at once');
    assert.equal(doc.dmarcHabit.safeBy, 'admin@maple-schools.example');
    assert.equal(doc.safe, undefined, 'no sender standing from an email that failed DMARC');
    assert.equal(await dmarcWeight(doc), 1, 'after: counted 1');
    // A forger sending through another service still gets 3.
    assert.equal(await dmarcWeight(doc, await failing({ spfDomain: 'forger-madeup.example', dkimDomain: 'forger-madeup.example' })), 3);

    await svc.standingUndo(u);
    assert.equal((await store.getStanding(key)).dmarcHabit, undefined, 'Undo takes it back');

    await svc.standingAnswer(rec, 'admin@maple-schools.example', 'safe');
    const p = await svc.standingAnswer(Object.assign({}, rec, { dmarcSetup: undefined }), 'admin@maple-schools.example', 'phish');
    assert.equal((await store.getStanding(key)).dmarcHabit, undefined, 'Phishing ends it');
    await svc.standingUndo(p);
    assert.ok(ST.dmarcHabitFor(await store.getStanding(key), setup, NOW), 'Undo of the Phishing answer puts it back');

    // No learnable setup (a shared sending service, a forger): Mark safe teaches nothing.
    assert.equal(await svc.standingAnswer(Object.assign({}, rec, { dmarcSetup: undefined }), 'admin@maple-schools.example', 'safe'), null);
    // An earlier Phishing answer about the sender that stands still blocks it.
    const doc2 = Object.assign({}, await store.getStanding(key), { phishAt: NOW - 1000 });
    assert.equal(ST.dmarcHabitFor(doc2, setup, NOW), null);
});

test('the retraining export gives the arrival\'s signs by name and weight, never their text', () => {
    const rec = { messageId: 'm1', user: USER, score: 5, action: 'flag', judgedBy: '0.6.289',
        signals: [{ weight: 3, text: 'It failed its sender\'s verification (DMARC), so it may not have been sent by billing@tallpine-supplies-madeup.example.' },
            { weight: 1, kind: 'outside-org', text: 'It comes from outside your organization (from tallpine-supplies-madeup.example).' },
            { weight: 1, text: 'Its mailing-list ID is malformed (made up to look like a newsletter).' }, { weight: 0, kind: 'note', text: 'Not counted.' }] };
    const row = T.example(rec, 0, { subject: 'Statement', senderAddress: `billing@${VENDOR}`, bodyText: 'Your statement.' }, [], [ORG]);
    assert.deepEqual(row.arrival, { signs: [{ kind: 'dmarc-fail', weight: 3 }, { kind: 'outside-org', weight: 1 }, { kind: 'list-id-malformed', weight: 1 }], version: '0.6.289' });
    assert.doesNotMatch(JSON.stringify(row.arrival), /tallpine|@/);
    // Re-checked after an update: the arrival's signs, kept with the arrival.
    const again = T.arrivalOf(Object.assign({}, rec, { signals: [{ weight: 2, kind: 'later-sign' }], arrival: { score: 5, signs: [{ kind: 'dmarc-fail', weight: 3 }], judgedBy: '0.6.289' } }));
    assert.deepEqual(again, { signs: [{ kind: 'dmarc-fail', weight: 3 }], version: '0.6.289' });
    // Re-checked before 0.6.289 kept them: the re-check's, said so.
    assert.deepEqual(T.arrivalOf({ signals: [{ weight: 2, kind: 'later-sign' }], arrival: { score: 5 } }), { signs: [{ kind: 'later-sign', weight: 2 }], recheck: true });
    assert.deepEqual(T.problems(row, { final: false }).filter(x => /arrival/.test(x)), [], 'the check accepts the row');
});
