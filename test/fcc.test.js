'use strict';
// (0.6.199) The FCC's unwanted-call complaints (src/intel/fcc.js): one counted request a day, only valid numbers kept, never
// the complaints' other fields; together with the FTC's in the callback sign. Made-up numbers (555-01xx), a made-up API.
const test = require('node:test');
const assert = require('node:assert');
const { createFcc, countsOf, queryUrl } = require('../src/intel/fcc');

const T = Date.parse('2026-06-15T12:00:00Z');
function memStore() {
    const m = new Map();
    return { m, async getState(k) { return m.has(k) ? JSON.parse(JSON.stringify(m.get(k))) : null; }, async setState(k, v) { if (v === null) m.delete(k); else m.set(k, v); } };
}

test('the request asks only for counts per number over the last 30 days', () => {
    const u = new URL(queryUrl(T));
    assert.equal(u.origin + u.pathname, 'https://opendata.fcc.gov/resource/vakf-fz8e.json');
    assert.match(u.searchParams.get('$where'), /issue_date >= '2026-05-16T00:00:00' AND issue_date < '2026-06-15T00:00:00'/);
    assert.match(u.searchParams.get('$select'), /^advertiser_business_phone_number as n, count\(\*\) as c$/);
    assert.equal(u.searchParams.get('$group'), 'advertiser_business_phone_number');
});

test('only valid numbers are counted; two spellings of one number add up', () => {
    const m = countsOf([{ n: '202-555-0131', c: '5' }, { n: '(202) 555-0131', c: '2' }, { n: '000-555-0132', c: '9' }, { n: 'unknown', c: '3' }, { n: '202-555-0133', c: 'x' }]);
    assert.deepEqual([...m], [['2025550131', 7]]);
});

test('downloaded once a day, kept as numbers only, looked up; a failure is tried again 3 hours later', async () => {
    const store = memStore(), seen = [];
    let t = T, fail = false;
    const http = { async request(url) { seen.push(url); if (fail) return { ok: false, status: 503 }; return { ok: true, status: 200, json: async () => [{ n: '202-555-0131', c: '4' }, { n: '800-555-0134', c: '1' }] }; } };
    const f = createFcc({ http, store, now: () => t, log: { error() {} } });
    assert.deepEqual(await f.step(), { numbers: 2 });
    assert.deepEqual(Object.keys(store.m.get('fccNumbers')).sort(), ['at', 'days', 'error', 'numbers', 's', 'triedAt']);
    const look = await f.lookupFn();
    assert.deepEqual(look('202 555 0131'), { count: 4, days: 30 });
    assert.equal(look('2025550199'), null);
    t += 60 * 60 * 1000;
    assert.equal(await f.step(), null, 'not again within the day');
    t += 20 * 60 * 60 * 1000; fail = true;
    assert.match((await f.step()).error, /503/);
    assert.equal(store.m.get('fccNumbers').numbers, 2, 'the last good download is kept');
    t += 60 * 60 * 1000;
    assert.equal(await f.step(), null, 'a failure waits 3 hours');
    t += 3 * 60 * 60 * 1000; fail = false;
    assert.deepEqual(await f.step(), { numbers: 2 });
    assert.equal(seen.length, 3);
});

test('the sign names both lists, and counts 3 when both name the number', () => {
    const { phoneContext } = require('../src/engine/phones');
    const run = (r) => { const s = [{ weight: 3, kind: 'callback-order', text: 'It asks you to call a phone number about an order you didn\'t place.' }]; phoneContext(s, { bodyText: 'Call 202-555-0131 to cancel.', reported: () => r }); return s.find(x => x.kind === 'callback-number-reported'); };
    const both = run({ ftc: 2, fcc: 4, count: 6, days: 30 });
    assert.equal(both.weight, 3);
    assert.match(both.text, /to the FTC 2 times .* and to the FCC 4 times/);
    const fccOnly = run({ ftc: 0, fcc: 1, count: 1, days: 30 });
    assert.equal(fccOnly.weight, 2);
    assert.match(fccOnly.text, /to the FCC once/);
    assert.doesNotMatch(fccOnly.text, /FTC/);
});
