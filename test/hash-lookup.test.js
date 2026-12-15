'use strict';
// (0.6.210) Known-malware lookups of attachments' fingerprints (src/intel/hash-lookup.js), for Inspect the attachments.
// Every answer here is made up; nothing is asked of the real services.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { createHashLookup, readMalwareBazaar, readOtx, testOtxKey, MB_API, OTX_API } = require('../src/intel/hash-lookup');
const { inspectFiles } = require('../src/file-inspect');

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const answer = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const key = (v) => ({ get: async () => v, results: [], async noteResult(ok, err) { this.results.push([ok, err]); } });
const MB_KEY = 'abcdefghijklmnopqrstuvwxyz0123', OTX_KEY = 'a'.repeat(64);

test('0.6.210: MalwareBazaar and OTX answers read: known, not known, unreadable', () => {
    assert.deepEqual(readMalwareBazaar({ query_status: 'ok', data: [{ signature: 'MadeupLoader', first_seen: '2026-10-28 09:14:02', tags: ['docm'], file_type: 'docm' }] }),
        { state: 'found', family: 'MadeupLoader', firstSeen: '2026-10-28 09:14:02', tags: ['docm'], fileType: 'docm' });
    assert.deepEqual(readMalwareBazaar({ query_status: 'hash_not_found' }), { state: 'none' });
    assert.equal(readMalwareBazaar({ query_status: 'illegal_hash' }).state, 'error');
    assert.equal(readMalwareBazaar(null).state, 'error');
    const o = readOtx({ pulse_info: { count: 3, pulses: [{ name: 'Made-up lure', malware_families: [{ display_name: 'MadeupLoader' }] }, { name: 'Another made-up', malware_families: [] }] } });
    assert.deepEqual(o, { state: 'found', pulses: 3, names: ['Made-up lure', 'Another made-up'], families: ['MadeupLoader'] });
    assert.deepEqual(readOtx({ pulse_info: { count: 0, pulses: [] } }), { state: 'none' });
    assert.deepEqual(readOtx({}), { state: 'none' });
});

test('0.6.210: only the fingerprint is sent, with each service\'s key; answers kept (0.6.211: a day if known, 0.6.244: 30 days; an hour if not); no key, refused and failures said', async () => {
    const known = sha('made-up known file'), unknown = sha('made-up other file');
    const asked = [];
    let t = 0;
    const http = { async request(url, opts) {
        asked.push({ url, opts });
        if (url === MB_API) return answer(200, opts.body.includes(known) ? { query_status: 'ok', data: [{ signature: 'MadeupLoader' }] } : { query_status: 'hash_not_found' });
        if (url.includes(known)) return answer(200, { pulse_info: { count: 2, pulses: [] } });
        return answer(404, {});
    } };
    const keys = { abusech: key(MB_KEY), otx: key(OTX_KEY) };
    const hl = createHashLookup({ http, keys, now: () => t });
    const r = await hl.lookup([known.toUpperCase(), unknown, 'not-a-hash', known]);
    assert.deepEqual([...r.keys()].sort(), [known, unknown].sort(), 'only real SHA-256s, each once');
    assert.equal(r.get(known).malwarebazaar.family, 'MadeupLoader');
    assert.equal(r.get(known).otx.pulses, 2);
    assert.equal(r.get(unknown).malwarebazaar.state, 'none');
    assert.equal(r.get(unknown).otx.state, 'none');
    const mb = asked.filter(a => a.url === MB_API);
    assert.equal(mb.length, 2);
    assert.ok(mb.every(a => a.opts.headers['Auth-Key'] === MB_KEY && /^query=get_info&hash=[0-9a-f]{64}$/.test(a.opts.body)), 'only the fingerprint and the key');
    assert.ok(asked.filter(a => a.url !== MB_API).every(a => a.url.startsWith(`${OTX_API}/indicators/file/`) && a.opts.headers['X-OTX-API-KEY'] === OTX_KEY));
    assert.deepEqual(keys.otx.results.at(-1), [true, null], 'the OTX key noted as working');
    await hl.lookup([known, unknown]);
    assert.equal(asked.length, 4, 'asked again within the hour: from memory');
    t += 61 * 60 * 1000;
    await hl.lookup([known, unknown]);
    assert.equal(asked.length, 6, 'after an hour: the not-known file asked again, the known one still remembered');
    t += 24 * 60 * 60 * 1000;
    await hl.lookup([known]);
    assert.equal(asked.length, 6, '(0.6.244) after a day: the known file still remembered');
    t += 30 * 24 * 60 * 60 * 1000;
    await hl.lookup([known]);
    assert.equal(asked.length, 8, 'after 30 days: the known file asked again');

    const none = await createHashLookup({ http: { request: async () => { throw new Error('must not be asked'); } }, keys: { abusech: key(null), otx: key(null) } }).lookup([known]);
    assert.deepEqual(none.get(known), { malwarebazaar: { state: 'nokey' }, otx: { state: 'nokey' } });

    const refusedKeys = { abusech: key(MB_KEY), otx: key(OTX_KEY) };
    const refused = await createHashLookup({ http: { request: async () => answer(401, {}) }, keys: refusedKeys }).lookup([known]);
    assert.deepEqual(refused.get(known), { malwarebazaar: { state: 'refused' }, otx: { state: 'refused' } });
    assert.deepEqual(refusedKeys.otx.results.at(-1), [false, 'OTX refused the key']);

    let calls = 0;
    const flaky = createHashLookup({ http: { request: async () => { calls++; throw new Error('down'); } }, keys: { abusech: key(MB_KEY), otx: key(OTX_KEY) } });
    const down = await flaky.lookup([known]);
    assert.equal(down.get(known).malwarebazaar.state, 'error');
    assert.equal(down.get(known).otx.state, 'error');
    await flaky.lookup([known]);
    assert.equal(calls, 4, 'a failure isn\'t remembered: asked again next time');
});

test('0.6.211: answers are kept in the service\'s database, so another instance or a restart doesn\'t ask again', async () => {
    const { MemoryStore } = require('../src/store/memory');
    const store = new MemoryStore();
    const known = sha('made-up stored file');
    let t = 1000, calls = 0;
    const http = { async request(url) { calls++; return url === MB_API ? answer(200, { query_status: 'ok', data: [{ signature: 'MadeupDropper' }] }) : answer(404, {}); } };
    const keys = () => ({ abusech: key(MB_KEY), otx: key(OTX_KEY) });
    await createHashLookup({ http, keys: keys(), store, now: () => t }).lookup([known]);
    assert.equal(calls, 2);
    const again = await createHashLookup({ http, keys: keys(), store, now: () => t }).lookup([known]);
    assert.equal(calls, 2, 'a new lookup (another instance) reads the database');
    assert.equal(again.get(known).malwarebazaar.family, 'MadeupDropper');
    const broken = { getCached: async () => { throw new Error('down'); }, setCached: async () => { throw new Error('down'); } };
    const r = await createHashLookup({ http, keys: keys(), store: broken, now: () => t }).lookup([known]);
    assert.equal(r.get(known).malwarebazaar.family, 'MadeupDropper', 'a database failure only means asking again');
});

test('0.6.210: an OTX key tested with OTX\'s smallest question', async () => {
    const at = [];
    const ok = await testOtxKey({ request: async (url, opts) => { at.push([url, opts.headers['X-OTX-API-KEY']]); return answer(200, {}); } }, OTX_KEY);
    assert.deepEqual(ok, { ok: true });
    assert.deepEqual(at, [[`${OTX_API}/user/me`, OTX_KEY]]);
    assert.match((await testOtxKey({ request: async () => answer(403, {}) }, OTX_KEY)).why, /refused/);
    assert.match((await testOtxKey({ request: async () => { throw new Error('x'); } }, OTX_KEY)).why, /couldn't be reached/);
});

test('0.6.210: Inspect the attachments: a file the services know is Dangerous, with what each said; a lookup that fails changes nothing', async () => {
    const f = { name: 'notes.txt', type: 'text/plain', content: Buffer.from('Bring a coat on Friday.'), inline: false };
    f.size = f.content.length;
    const plain = (await inspectFiles([f])).files[0];
    assert.equal(plain.verdict, 'none');
    const known = (await inspectFiles([f], { lookup: async (shas) => new Map(shas.map(s => [s, { malwarebazaar: { state: 'found', family: 'MadeupLoader' }, otx: { state: 'found', pulses: 3, families: [] } }])) })).files[0];
    assert.equal(known.verdict, 'danger');
    assert.ok(known.known);
    assert.ok(known.findings.some(x => x.level === 'danger' && /MalwareBazaar/.test(x.text) && /MadeupLoader/.test(x.text)), JSON.stringify(known.findings));
    assert.ok(known.findings.some(x => x.level === 'danger' && /OTX/.test(x.text)), JSON.stringify(known.findings));
    assert.equal(known.lookups.malwarebazaar.state, 'found');
    const failed = (await inspectFiles([f], { lookup: async () => { throw new Error('down'); } })).files[0];
    assert.equal(failed.verdict, 'none', 'a failed lookup marks nothing');
});

test('0.6.210: in the demo, with made-up keys saved under Threat feeds, Inspect names the files MalwareBazaar and OTX know', async () => {
    const http = require('http');
    const { createApp } = require('../src/server');
    const { loadConfig } = require('../src/config');
    const { buildDemo, directoryNames } = require('../src/demo/seed');
    const { Service } = require('../src/pipeline');
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example' });
    const { store, raws, staff, intel } = await buildDemo({ cfg, now: Date.now() });
    const gm = { labelId: async (u, n) => `L_${n}`, modify: async () => ({}), userNames: async () => directoryNames(staff),
        raw: async (u, id) => ({ id, raw: raws.get(id) }) };
    const service = new Service({ cfg, store, gmail: gm, intel });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const post = async (p, body) => { const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
    try {
        const st = await (await fetch(`${base}/api/settings`)).json();
        assert.deepEqual([st.optional.otx.available, st.optional.otx.saved, st.optional.otx.on], [true, null, true]);
        const rec = (await store.listRecords({ sinceMs: 0 })).find(r => r.messageId === 'demo-invoice-0');
        const before = (await post('/api/message/inspect', { key: rec.key })).body;
        assert.ok(before.files.every(f => f.lookups.malwarebazaar.state === 'nokey' && f.lookups.otx.state === 'nokey'), 'no keys: not asked');
        assert.equal((await post('/api/keys/save', { id: 'otx', apiKey: 'short', projectId: 'demo-project' })).status, 400, 'not an OTX key\'s shape');
        assert.equal((await post('/api/keys/save', { id: 'otx', apiKey: OTX_KEY, projectId: 'demo-project', turnOn: true })).body.saved, true);
        assert.equal((await post('/api/keys/save', { id: 'abusech', apiKey: MB_KEY, projectId: 'demo-project' })).body.saved, true);
        const after = await (await fetch(`${base}/api/settings`)).json();
        assert.ok(after.optional.otx.saved, 'saved');
        assert.ok(!JSON.stringify(after).includes(OTX_KEY), 'the key is never shown back');
        await new Promise(r => setTimeout(r, 5100));   // one inspection per 5 seconds
        const i = (await post('/api/message/inspect', { key: rec.key })).body;
        const by = Object.fromEntries(i.files.map(f => [f.name, f]));
        assert.equal(by['Remittance_Advice.docm'].lookups.malwarebazaar.family, 'MadeupLoader');
        assert.equal(by['Remittance_Advice.docm'].lookups.otx.pulses, 3);
        assert.equal(by['Payment_details.zip'].lookups.otx.state, 'found');
        assert.equal(by['statement.png'].lookups.malwarebazaar.state, 'none');
        const ev = (await store.listEvents()).map(e => e.text);
        assert.ok(ev.some(t => /known malware/.test(t)), 'noted in Activity');
        const backup = require('../src/settings-backup');
        assert.ok(backup.KEY_IDS.includes('otx'), 'settings backups carry the OTX key');
    } finally { await new Promise(r => srv.close(r)); }
});
