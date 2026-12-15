'use strict';
// (0.6.244) Every attached file's fingerprint asked of MalwareBazaar and AlienVault OTX on arrival (src/intel/hash-lookup.js
// arrival), kept in the shared store, and the sign it gives (src/engine/analyze.js knownFileSigns). Every answer is made up.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { createHashLookup, MB_API, ARRIVAL_PER_MIN } = require('../src/intel/hash-lookup');
const { knownFileSigns } = require('../src/engine/analyze');
const { MemoryStore } = require('../src/store/memory');

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const answer = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const key = (v) => ({ get: async () => v, async noteResult() {} });
const KNOWN = sha('made-up known invoice.docm'), OTX_ONLY = sha('made-up reported loader.zip'), CLEAN = sha('made-up lunch menu.pdf');

function fakeServices({ delayMs = 0, status = null } = {}) {
    const asked = [];
    const http = { async request(url, opts) {
        asked.push(url === MB_API ? `mb:${(/hash=([0-9a-f]+)/.exec(opts.body) || [])[1]}` : `otx:${(/file\/([0-9a-f]+)/.exec(url) || [])[1]}`);
        if (delayMs) await new Promise(r => setTimeout(r, delayMs));
        if (status) return answer(status, {});
        if (url === MB_API) return answer(200, opts.body.includes(KNOWN) ? { query_status: 'ok', data: [{ signature: 'MadeupLoader', first_seen: '2026-12-01 08:00:00' }] } : { query_status: 'hash_not_found' });
        if (url.includes(OTX_ONLY)) return answer(200, { pulse_info: { count: 2, pulses: [{ name: 'Made-up campaign', malware_families: [{ display_name: 'MadeupStealer' }] }] } });
        return answer(404, {});
    } };
    return { http, asked };
}

test('on arrival: each file asked once of each service with a key; the answers kept in the store for the next copy and another instance', async () => {
    const store = new MemoryStore(), s = fakeServices();
    const keys = { abusech: key('k'.repeat(30)), otx: key('a'.repeat(64)) };
    const hl = createHashLookup({ http: s.http, keys, store });
    const r = await hl.arrival([KNOWN, OTX_ONLY, CLEAN, 'not-a-hash']);
    assert.deepEqual([...r.keys()].sort(), [KNOWN, OTX_ONLY, CLEAN].sort());
    assert.equal(r.get(KNOWN).malwarebazaar.state, 'found');
    assert.equal(r.get(OTX_ONLY).otx.state, 'found');
    assert.equal(r.get(CLEAN).malwarebazaar.state, 'none');
    assert.equal(s.asked.length, 6, 'three files, two services');
    // A campaign's next copy, and another instance after a restart (empty memory, the same store): nothing asked again.
    await hl.arrival([KNOWN, OTX_ONLY, CLEAN]);
    const again = await createHashLookup({ http: s.http, keys, store }).arrival([KNOWN, OTX_ONLY, CLEAN]);
    assert.equal(again.get(KNOWN).malwarebazaar.state, 'found');
    assert.equal(s.asked.length, 6);
    // Only the fingerprint is sent: no name, no email.
    assert.ok(s.asked.every(a => /^(mb|otx):[0-9a-f]{64}$/.test(a)));
});

test('on arrival: no key, nothing asked; a minute\'s budget; a service that answers 429 is left alone a while; an email waits only seconds', async () => {
    const none = fakeServices();
    assert.equal((await createHashLookup({ http: none.http, keys: { abusech: key(null), otx: key(null) } }).arrival([KNOWN])).size, 0);
    assert.equal(none.asked.length, 0);
    // The budget: ARRIVAL_PER_MIN new questions a minute to each service, then "skipped" until the next minute.
    let t = 0;
    const many = Array.from({ length: ARRIVAL_PER_MIN + 5 }, (_, i) => sha(`made-up file ${i}`));
    const b = fakeServices();
    const hl = createHashLookup({ http: b.http, keys: { abusech: key('k'.repeat(30)) }, now: () => t });
    const out = new Map();
    for (let i = 0; i < many.length; i += 10) for (const [k, v] of await hl.arrival(many.slice(i, i + 10))) out.set(k, v);
    assert.equal(b.asked.length, ARRIVAL_PER_MIN);
    assert.equal([...out.values()].filter(v => v.malwarebazaar.state === 'skipped').length, 5);
    t += 61 * 1000;
    await hl.arrival(many.slice(-5));
    assert.equal(b.asked.length, ARRIVAL_PER_MIN + 5, 'asked in the next minute');
    // 429: not asked on arrival for a while.
    const busy = fakeServices({ status: 429 });
    const hb = createHashLookup({ http: busy.http, keys: { abusech: key('k'.repeat(30)) }, now: () => t });
    await hb.arrival([sha('made-up a')]);
    assert.equal((await hb.arrival([sha('made-up b')])).get(sha('made-up b')).malwarebazaar.state, 'skipped');
    assert.equal(busy.asked.length, 1);
    // Slow answers: the email goes on after waitMs; the answer is still kept when it comes.
    const slow = fakeServices({ delayMs: 150 }), store = new MemoryStore();
    const hs = createHashLookup({ http: slow.http, keys: { abusech: key('k'.repeat(30)) }, store });
    const t0 = Date.now();
    const late = await hs.arrival([KNOWN], { waitMs: 30 });
    assert.ok(Date.now() - t0 < 140, 'not held up by a slow answer');
    assert.equal(late.get(KNOWN).malwarebazaar.state, 'late');
    await new Promise(r => setTimeout(r, 200));
    assert.equal((await hs.arrival([KNOWN])).get(KNOWN).malwarebazaar.state, 'found', 'kept for the next copy');
    assert.equal(slow.asked.length, 1);
});

test('the sign: MalwareBazaar 5; OTX 4 with a malware family, 3 without; a file already on a list not counted twice', () => {
    const files = [{ name: 'invoice.docm', sha256: KNOWN }, { name: 'loader.zip', sha256: OTX_ONLY }, { name: 'menu.pdf', sha256: CLEAN }];
    const known = new Map([[KNOWN, { malwarebazaar: { state: 'found', family: 'MadeupLoader', firstSeen: '2026-12-01 08:00:00' }, otx: { state: 'none' } }],
        [OTX_ONLY, { malwarebazaar: { state: 'none' }, otx: { state: 'found', pulses: 2, families: ['MadeupStealer'] } }], [CLEAN, { malwarebazaar: { state: 'none' }, otx: { state: 'none' } }]]);
    const s = knownFileSigns(files, known, []);
    assert.deepEqual(s.map(x => [x.kind, x.weight]), [['attachment-malwarebazaar', 5]]);
    assert.match(s[0].text, /invoice\.docm is a file MalwareBazaar \(abuse\.ch\) knows as malware: MadeupLoader, first seen 2026-12-01/);
    assert.match(s[0].text, /sent nowhere/);
    const otxOnly = knownFileSigns(files.slice(1), known, []);
    assert.deepEqual(otxOnly.map(x => [x.kind, x.weight]), [['attachment-otx', 4]]);
    assert.match(otxOnly[0].text, /2 community reports on AlienVault OTX as the malware MadeupStealer/);
    known.get(OTX_ONLY).otx.families = [];
    assert.equal(knownFileSigns(files.slice(1), known, [])[0].weight, 3);
    assert.deepEqual(knownFileSigns(files, known, [{ sha256: KNOWN }, { sha256: OTX_ONLY }]), [], 'already named by a downloaded list');
    assert.deepEqual(knownFileSigns(files, new Map(), []), []);
    assert.deepEqual(knownFileSigns([files[2]], known, []), [], 'a file neither knows: nothing');
});
