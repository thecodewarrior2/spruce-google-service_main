'use strict';
// (0.6.199) The FTC's Do Not Call complaints (src/intel/ftc.js): only valid company numbers kept, per day, paged; the
// lookup reads the last 30 days. Made-up numbers (555-01xx) and a made-up API.
const test = require('node:test');
const assert = require('node:assert');
const { createFtc, pageNumbers } = require('../src/intel/ftc');

const T = Date.parse('2026-06-15T12:00:00Z');
function memStore() {
    const m = new Map();
    return { m, async getState(k) { return m.has(k) ? JSON.parse(JSON.stringify(m.get(k))) : null; }, async setState(k, v) { if (v === null) m.delete(k); else m.set(k, v); } };
}
const row = (n) => ({ attributes: { 'company-phone-number': n, 'consumer-city': 'Madeupville', 'consumer-state': 'Florida' } });
function fakeHttp(pages, seen) {
    return { async request(url) {
        seen.push(url);
        const u = new URL(url), day = u.searchParams.get('created_date'), off = Number(u.searchParams.get('offset'));
        const rows = (pages[day] || [])[off / 50] || [];
        return { ok: true, status: 200, json: async () => ({ data: rows }) };
    } };
}
const key = { get: async () => 'k'.repeat(40), noteResult: async () => {} };

test('a page keeps only valid 10-digit numbers', () => {
    const p = pageNumbers({ data: [row('2025550101'), row('(202) 555-0102'), row('123'), row(''), row('0005550103'), {}] });
    assert.deepEqual(p.numbers, ['2025550101', '2025550102']);
    assert.equal(p.rows, 6);
});

test('the hourly step downloads past days page by page, keeps only numbers and counts, and the lookup finds them', async () => {
    const store = memStore(), seen = [];
    const full = Array.from({ length: 50 }, (_, i) => row(i % 2 ? '2025550111' : '2025550112'));
    const pages = { '2026-06-14': [full, [row('2025550111'), row('2025550113')]], '2026-06-13': [[row('2025550113')]] };
    const f = createFtc({ http: fakeHttp(pages, seen), store, key, now: () => T, log: { error() {} } });
    const out = await f.step({ budgetMs: 10000 });
    assert.ok(out.daysDone.includes('2026-06-14') && out.daysDone.includes('2026-06-13'));
    assert.ok(seen.every(u => u.startsWith('https://api.ftc.gov/v0/dnc-complaints?') && !/555-01|2025550/.test(u)), 'only the key and a date are sent');
    assert.ok(!seen.some(u => u.includes('2026-06-15')), 'today, not complete yet, is not downloaded');
    const doc = await store.getState('ftc-2026-06-14');
    assert.equal(doc.done, true);
    assert.ok(!/Madeupville|Florida/.test(JSON.stringify([...store.m.values()])), 'never the consumer\'s city or state');
    const look = await f.lookupFn();
    assert.deepEqual(look('202-555-0111'), { count: 26, days: 30 });
    assert.deepEqual(look('(202) 555-0113'), { count: 2, days: 30 });
    assert.equal(look('2025550199'), null);
    // a complete day isn't downloaded again
    seen.length = 0;
    await f.step({ budgetMs: 10000 });
    assert.ok(!seen.some(u => /2026-06-1[34]/.test(u)));
});

test('a stopped run is continued from the same page; no key: nothing asked', async () => {
    const store = memStore(), seen = [];
    await store.setState('ftc-2026-06-14', { s: '2025550111:3', offset: 50, done: false });
    const f = createFtc({ http: fakeHttp({ '2026-06-14': [[], [row('2025550111')]] }, seen), store, key, now: () => T, log: { error() {} } });
    await f.step({ budgetMs: 10000 });
    assert.match(seen[0], /created_date=2026-06-14&items_per_page=50&offset=50/);
    assert.equal((await store.getState('ftc-2026-06-14')).s, '2025550111:4');
    const none = createFtc({ http: fakeHttp({}, seen), store, key: { get: async () => null }, now: () => T });
    assert.deepEqual(await none.step(), { skipped: 'no key saved' });
});

test('a refused key stops the run and is noted', async () => {
    const store = memStore(), notes = [];
    const f = createFtc({ http: { async request() { return { ok: false, status: 403 }; } }, store, key: { get: async () => 'k'.repeat(40), noteResult: async (ok, e) => notes.push([ok, e]) }, now: () => T });
    const out = await f.step();
    assert.match(out.error, /403/);
    assert.deepEqual(notes, [[false, 'HTTP 403']]);
});

test('a callback email giving a reported number gets the sign (analyze)', () => {
    const { phoneContext } = require('../src/engine/phones');
    const signals = [{ weight: 3, kind: 'callback-order', text: 'It asks you to call a phone number about an order you didn\'t place.' }];
    phoneContext(signals, { subject: 'Your order', bodyText: 'Call 202-555-0111 to cancel.', reported: (n) => (n === '2025550111' ? { count: 4, days: 30 } : null) });
    const s = signals.find(x => x.kind === 'callback-number-reported');
    assert.ok(s && s.weight === 2 && /to the FTC 4 times .* in the last 30 days/.test(s.text));
});
