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
