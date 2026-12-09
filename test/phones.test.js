'use strict';
// 0.6.199: whose number a "call this number" email gives (src/engine/phones.js). Every number here is made up (555-01xx)
// or a company's own published support line.
const test = require('node:test');
const assert = require('node:assert');
const P = require('../src/engine/phones');

test('numbers: written several ways, letters on the keypad, each once; not a North American number: none', () => {
    assert.deepEqual(P.numbersIn('Call (202) 555-0143 or 202.555.0143 or +1 202-555-0143'), ['2025550143']);
    assert.deepEqual(P.numbersIn('Call 1-800-4INTUIT today'), ['8004468848']);
    assert.deepEqual(P.numbersIn('Call 2O2-555-O199'), ['2025550199'], 'the letter O for a zero');
    assert.equal(P.normalize('123-456-7890'), '', 'an area code never starts with 1');
    assert.deepEqual(P.numbersIn('Order 12345, total $40.00'), []);
});

const sign = () => ({ weight: 5, kind: 'callback-pay-note', text: 'An invoice that gives a phone number to call.' });

test('every number known: the callback signs count 0, and say why; the numbers are kept as a sign of 0', () => {
    const signals = [sign(), { weight: 3, text: 'It asks you to call a phone number if you didn\'t make a purchase.' }];
    P.phoneContext(signals, { bodyText: 'If you don\'t recognize this, call 202-555-0123.', known: new Map([['2025550123', 'Madeup Pay support']]) });
    assert.equal(signals[0].weight, 0); assert.equal(signals[1].weight, 0);
    assert.match(signals[0].text, /Madeup Pay support/);
    const rec = signals.find(s => s.kind === 'callback-numbers');
    assert.deepEqual(rec.phones, ['2025550123']); assert.equal(rec.weight, 0);
    // A company's own published line counts as known without any setting.
    const s2 = [sign()];
    const builtIn = [...P.KNOWN.keys()][0];   // (read from the list, not written here)
    P.phoneContext(s2, { bodyText: `Questions? Call 1-${builtIn.slice(0, 3)}-${builtIn.slice(3, 6)}-${builtIn.slice(6)}.` });
    assert.equal(s2[0].weight, 0);
});

test('a known number and another: the signs stay; a reported other number adds a sign', () => {
    const signals = [sign()];
    P.phoneContext(signals, { bodyText: 'Call 202-555-0123 or our billing desk at 202-555-0187.', known: new Map([['2025550123', 'Madeup Pay support']]),
        reported: (n) => (n === '2025550187' ? { count: 4, days: 30 } : null) });
    assert.equal(signals[0].weight, 5);
    const r = signals.find(s => s.kind === 'callback-number-reported');
    assert.ok(r && r.weight === 2 && /202-555-0187/.test(r.text) && /4 times/.test(r.text));
});

test('no callback sign: nothing added, whatever numbers the email gives', () => {
    const signals = [{ weight: 2, kind: 'young-sender-domain', text: 'x' }];
    P.phoneContext(signals, { bodyText: 'Call 202-555-0187.', reported: () => ({ count: 9 }) });
    assert.equal(signals.length, 1);
});

test('Known phone numbers: added with a label, refused when malformed, removed (the service)', async () => {
    const { loadConfig } = require('../src/config');
    const { Service } = require('../src/pipeline');
    const { MemoryStore } = require('../src/store/memory');
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example' }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    assert.equal((await svc.addKnownPhone('12', 'X', 'admin@maple-schools.example')).status, 400);
    assert.equal((await svc.addKnownPhone('202-555-0104', '', 'admin@maple-schools.example')).status, 400);
    const ok = await svc.addKnownPhone('(202) 555-0104', 'Madeup Payroll support', 'admin@maple-schools.example');
    assert.equal(ok.number, '2025550104');
    const l = await svc.knownPhoneList();
    assert.deepEqual(l.list.map(x => [x.number, x.label]), [['2025550104', 'Madeup Payroll support']]);
    assert.ok(l.builtIn.length >= 1);
    assert.equal((await svc.knownPhonesMap()).get('2025550104'), 'Madeup Payroll support');
    await svc.removeKnownPhone('2025550104', 'admin@maple-schools.example');
    assert.equal((await svc.knownPhoneList()).list.length, 0);
    assert.equal(await svc.ftcLookup(), null, 'no FTC lookup without intel');
});

// (0.6.199) Learned from safe answers. Made-up toll-free numbers (800-555-01xx) and made-up domains.
const TF = '8005550120', TF2 = '8885550121', LOCAL = '2025550122';
const recOf = (o = {}) => Object.assign({ key: `u@maple-schools.example/${o.id || 'm1'}`, user: 'u@maple-schools.example', messageId: o.id || 'm1', state: 'inbox', score: 3, status: 'suspicious',
    sender: { address: o.from || 'billing@madeup-vendor.example', domain: (o.from || 'billing@madeup-vendor.example').split('@')[1] }, auth: { dmarc: o.dmarc || 'pass' }, receivedAt: Date.now(),
    signals: [{ weight: 3, kind: 'callback-bill-other', text: 'A bill with a phone number to call.' }, { weight: 0, kind: 'callback-numbers', phones: o.phones || [TF, LOCAL] }, ...(o.extra || [])] }, o.rec || {});

test('learnablePhones: only a confirmed company\'s own toll-free numbers', () => {
    const P2 = require('../src/engine/phones');
    const d = { senderDomain: 'madeup-vendor.example' };
    assert.deepEqual(P2.learnablePhones(recOf(), d).numbers, [TF], 'a local number is never learned');
    assert.deepEqual(P2.learnablePhones(recOf({ dmarc: 'fail' }), d).numbers, []);
    assert.deepEqual(P2.learnablePhones(recOf(), { senderDomain: null }).numbers, [], 'personal accounts and your own domains');
    assert.deepEqual(P2.learnablePhones(recOf(), Object.assign({ platform: true }, d)).numbers, []);
    assert.deepEqual(P2.learnablePhones(recOf({ rec: { inside: true } }), d).numbers, []);
    assert.deepEqual(P2.learnablePhones(recOf({ extra: [{ weight: 5, kind: 'callback-pay-note' }] }), d).numbers, []);
    assert.deepEqual(P2.learnablePhones(recOf(), Object.assign({ reported: (n) => (n === TF ? { count: 1 } : null) }, d)).numbers, [], 'reported to the FTC');
});

test('a learned number counts only in its own domain\'s confirmed mail', () => {
    const learned = new Map([[TF, ['madeup-vendor.example']]]);
    const run = (senderDomain, verified) => { const s = [sign()]; P.phoneContext(s, { bodyText: 'Questions about this invoice? Call 800-555-0120.', learned, senderDomain, verified }); return s[0].weight; };
    assert.equal(run('madeup-vendor.example', true), 0);
    assert.ok(run('madeup-vendor.example', false) > 0, 'not confirmed: counted');
    assert.ok(run('other-madeup.example', true) > 0, 'another sender giving it: counted');
});

test('Mark safe learns the number; Undo and a Phishing answer take it off (the service)', async () => {
    const { loadConfig } = require('../src/config');
    const { Service } = require('../src/pipeline');
    const { MemoryStore } = require('../src/store/memory');
    const store = new MemoryStore();
    const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example' }), store, gmail: {}, log: { error() {}, warn() {} } });
    const A = 'admin@maple-schools.example';
    const r1 = recOf({ id: 'm1', phones: [TF, TF2, LOCAL] });
    await store.saveRecord(r1);
    await svc.mark(r1.key, true, A);
    let l = (await svc.knownPhoneList()).learned;
    assert.deepEqual(l.map(x => x.id).sort(), [`${TF}@madeup-vendor.example`, `${TF2}@madeup-vendor.example`]);
    assert.deepEqual((await svc.learnedPhonesMap()).get(TF), ['madeup-vendor.example']);
    await svc.undoAnswer(r1.key, A);
    assert.equal((await svc.knownPhoneList()).learned.length, 0, 'Undo');
    await svc.mark(r1.key, true, A);
    const r2 = recOf({ id: 'm2', phones: [TF] });
    await store.saveRecord(r2);
    await svc.mark(r2.key, false, A);
    assert.deepEqual((await svc.knownPhoneList()).learned.map(x => x.number), [TF2], 'Phishing on that domain giving the number');
    // a payment service's email teaches nothing; Remove
    const r3 = recOf({ id: 'm3', from: 'service@paypal.com', phones: [TF] });
    await store.saveRecord(r3);
    await svc.mark(r3.key, true, A);
    assert.deepEqual((await svc.knownPhoneList()).learned.map(x => x.number), [TF2]);
    await svc.forgetLearnedPhones([`${TF2}@madeup-vendor.example`], A, 'removed');
    assert.equal((await svc.knownPhoneList()).learned.length, 0);
});
