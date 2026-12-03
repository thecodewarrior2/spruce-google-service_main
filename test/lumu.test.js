'use strict';
// 0.6.132: Lumu, optional and off by default (Settings → Lumu): the domains of the district's own open Lumu Defender
// incidents, fetched with the admin's key and matched like the phishing lists; what a fetch adds is looked for in delivered
// mail. Every domain, incident and key here is made up (a fake Lumu).
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { createApiKey } = require('../src/intel/apikey');
const { memorySecrets } = require('../src/intel/sbkey');
const { lumuFeeds, testLumuKey, lumuDomains, OPEN, LUMU_EVERY_MS } = require('../src/intel/lumu');
const { createFeeds } = require('../src/intel/feeds');
const { createHttp } = require('../src/intel/http');
const { MemoryStore } = require('../src/store/memory');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');

const E = spruce.load();
const ORG = 'maple-schools.example';
const KEY = 'lumu-made-up-key-0123456789abcdef', OTHER = 'lumu-another-made-up-key-9876543210';
const silent = { error() {}, warn() {} };
const incident = (n, types, domain, extra = {}) => Object.assign({ id: `00000000-0000-0000-0000-${String(n).padStart(12, '0')}`, status: 'open', adversaryTypes: types,
    incidentType: 'malicious-infrastructure', incidentGroupingFields: { adversary: domain }, offendersSamples: [{ _id: domain, type: 'network-location', value: domain }] }, extra);

test('the incidents read: phishing, malware, C2C, DGA and mining domains; not spam, logins, endpoints or incidents no longer open', () => {
    const page = { items: [
        incident(1, ['Phishing'], 'login-portal.badsite.example'),
        incident(2, ['Malware', 'C2C'], 'c2.badnet.example', { offendersSamples: [{ type: 'network-location', value: 'drop.badnet.example.' }, { type: 'network-endpoint', name: 'HOST1', endpoint_ip: '192.0.2.10' }] }),
        incident(3, ['Spam'], 'bulk-mailer.spamsite.example'),
        incident(4, ['Unusual Login'], 'EXAMPLE', { incidentType: 'unusual-login', incidentGroupingFields: { domain: 'EXAMPLE', user_name: 'user1' }, offendersSamples: [] }),
        incident(5, ['Phishing'], 'closed-one.badsite.example', { status: 'closed' }),
        incident(6, ['DGA'], 'qzxkvw.example'), incident(7, ['Mining'], 'pool.miner.example')],
        paginationInfo: { page: 1, items: 100, count: 7 } };
    assert.deepEqual(lumuDomains(page).sort(), ['c2.badnet.example', 'drop.badnet.example', 'login-portal.badsite.example', 'pool.miner.example', 'qzxkvw.example']);
    assert.deepEqual(lumuDomains(null), []);
});

function fakeLumu({ pages, status = 200 }) {
    const calls = [];
    const fetch = async (url, opts = {}) => {
        calls.push({ url, method: opts.method || 'GET', body: opts.body });
        const u = new URL(url);
        if (u.host !== 'defender.lumu.io') return { ok: true, status: 200, text: async () => Array.from({ length: 30 }, (_, i) => `bad${i}.example`).join('\n'), headers: { get: () => null } };
        if (status !== 200) return { ok: false, status, json: async () => ({}), text: async () => '{}', headers: { get: () => null } };
        if (u.searchParams.get('key') !== KEY) return { ok: false, status: 401, json: async () => ({}), text: async () => '{}', headers: { get: () => null } };
        const page = Number(u.searchParams.get('page')) || 1;
        const items = pages[page - 1] || [];
        const body = { items, timestamp: '2026-12-01T10:00:00.000Z', paginationInfo: Object.assign({ page, items: Number(u.searchParams.get('items')), count: items.length }, page < pages.length ? { next: page + 1 } : {}) };
        return { ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body), headers: { get: () => null } };
    };
    return { calls, fetch };
}
function setup(lumu) {
    const store = new MemoryStore();
    const http = createHttp({ fetch: lumu.fetch });
    const key = createApiKey({ id: 'lumu', label: 'Lumu', store, secrets: memorySecrets(), keyRe: /^[A-Za-z0-9_-]{20,128}$/, test: async () => ({ ok: true }), log: silent });
    const state = { on: false };
    const feeds = createFeeds({ http, store, engine: E, log: silent, extra: () => lumuFeeds({ cfg: { get lumu() { return state.on; } }, key, http }) });
    return { store, http, key, state, feeds };
}

test('off (the default) nothing is asked of Lumu; on with a key, every page of open incidents, matched like the phishing lists; the first fetch is re-checked', async () => {
    const lumu = fakeLumu({ pages: [[incident(1, ['Phishing'], 'login-portal.badsite.example'), incident(2, ['Malware'], 'c2.badnet.example')], [incident(3, ['Phishing'], 'pay.badsite2.example')]] });
    const t = setup(lumu);
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}` }).lumu, false, 'off by default');
    await t.feeds.sync();
    assert.ok(!lumu.calls.some(c => /lumu/.test(c.url)), 'off: nothing asked');
    t.state.on = true;
    await t.feeds.sync({ only: ['lumu'] });
    assert.ok(!lumu.calls.some(c => /lumu/.test(c.url)), 'on without a key: still nothing');
    await t.key.save(KEY, `it@${ORG}`);
    const r = await t.feeds.sync({ only: ['lumu'] });
    assert.deepEqual(r.feeds.map(f => [f.id, f.count, (f.added || []).length]), [['lumu', 3, 3]], 'both pages; the first fetch\'s domains are added (re-checked)');
    const asked = lumu.calls.filter(c => /lumu/.test(c.url));
    assert.deepEqual(asked.map(c => [c.method, new URL(c.url).pathname, new URL(c.url).searchParams.get('page')]), [['POST', '/api/secops/incidents/open', '1'], ['POST', '/api/secops/incidents/open', '2']]);
    assert.equal(asked[0].url, OPEN(KEY, 1, 100));
    assert.equal(await t.feeds.domainHit('www.login-portal.badsite.example'), 'Lumu incidents');
    assert.equal(await t.feeds.urlHit('https://pay.badsite2.example/invoice'), 'Lumu incidents');
    // Fetched again within 10 minutes: not asked; after: asked, and only what is new is added.
    lumu.calls.length = 0;
    await t.feeds.sync({ only: ['lumu'] });
    assert.equal(lumu.calls.length, 0, 'within its interval');
    const status = (await t.feeds.status()).find(l => l.id === 'lumu');
    assert.deepEqual([status.optionalId, status.count, status.missed], ['lumu', 3, null]);
});

test('an empty answer is good news (no open incident), and a refused key or a plan without the API is said without the key', async () => {
    const empty = setup(fakeLumu({ pages: [[]] }));
    empty.state.on = true;
    await empty.key.save(KEY, `it@${ORG}`);
    assert.deepEqual((await empty.feeds.sync({ only: ['lumu'] })).feeds.map(f => [f.count, f.error]), [[0, undefined]]);
    const refused = setup(fakeLumu({ pages: [[incident(1, ['Phishing'], 'a.badsite.example')]] }));
    refused.state.on = true;
    await refused.key.save(OTHER, `it@${ORG}`);
    const bad = await refused.feeds.sync({ only: ['lumu'] });
    assert.match(bad.feeds[0].error, /HTTP 401: the key was refused/);
    // A failing frequent list: one event, not one every ten minutes.
    await refused.feeds.sync({ only: ['lumu'], force: true });
    assert.equal(refused.store.events.filter(e => /Lumu incidents could not be updated/.test(e.text)).length, 1);
    const everything = JSON.stringify([await refused.feeds.status(), await refused.store.getState('feedHealth'), await refused.store.getState('lumuHealth'), refused.store.events]);
    assert.ok(!everything.includes(OTHER) && !everything.includes(KEY), 'no key anywhere');
    const plan = setup(fakeLumu({ pages: [[]], status: 403 }));
    plan.state.on = true;
    await plan.key.save(KEY, `it@${ORG}`);
    assert.match((await plan.feeds.sync({ only: ['lumu'] })).feeds[0].error, /HTTP 403/);
});

test('a key is tried with Lumu before it is saved: refused (401) and a plan without the API (403) are told apart', async () => {
    const http = (status) => createHttp({ fetch: async () => ({ ok: status < 400, status, json: async () => ({ items: [] }), text: async () => '{}', headers: { get: () => null } }) });
    assert.deepEqual(await testLumuKey(http(200), KEY), { ok: true });
    assert.match((await testLumuKey(http(401), KEY)).why, /refused this key/);
    assert.match((await testLumuKey(http(403), KEY)).why, /plan doesn't include the Defender API/);
    const down = createHttp({ fetch: async () => { throw new Error('ECONNRESET'); } });
    assert.match((await testLumuKey(down, KEY)).why, /couldn't be reached/);
});

test('lumuStep: at most every 10 minutes for the installation; off or without a key, nothing; what it adds is re-checked at once', async () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, LUMU: 'on' });
    const store = new MemoryStore();
    let now = Date.parse('2026-12-01T10:00:00Z');
    const svc = new Service({ cfg, store, gmail: {}, now: () => now, log: silent });
    const synced = [], rechecked = [];
    let keySaved = true;
    svc.intel = { keys: { lumu: { get: async () => (keySaved ? KEY : null) } },
        feeds: { sync: async (o) => { synced.push(o); return { feeds: [{ id: 'lumu', name: 'Lumu incidents', count: 1, kind: 'domain', added: ['c2.badnet.example'] }] }; } } };
    svc.recheckFromLists = async (added) => { rechecked.push(added); return { found: 0 }; };
    svc.runRechecks = async () => null;
    const out = await svc.lumuStep();
    assert.deepEqual(synced, [{ only: ['lumu', 'lumuips'], force: true }]);
    assert.deepEqual(rechecked, [[{ name: 'Lumu incidents', kind: 'domain', entries: ['c2.badnet.example'] }]]);
    assert.equal(out.feeds[0].added, 1);
    now += 5 * 60 * 1000;
    assert.equal(await svc.lumuStep(), null, 'within 10 minutes');
    // Another instance (no memory of it) reads the shared time.
    const other = new Service({ cfg, store, gmail: {}, now: () => now, log: silent });
    other.intel = svc.intel;
    assert.equal(await other.lumuStep(), null, 'another instance, within 10 minutes');
    now += LUMU_EVERY_MS;
    keySaved = false;
    assert.deepEqual(await svc.lumuStep(), { skipped: 'no key' });
    cfg.setPolicyValues(Object.assign({}, cfg.envPolicy, { lumu: false }));
    now += LUMU_EVERY_MS;
    assert.equal(await svc.lumuStep(), null, 'off');
    assert.equal(synced.length, 1);
});

test('the retraining export leaves out what Lumu found (the district\'s own network data)', () => {
    const src = require('fs').readFileSync(require('path').join(__dirname, '../src/training.js'), 'utf8');
    assert.match(/const NO_TRAINING_RE = (\/.*\/i);/.exec(src)[1], /Lumu/);
});

test('Settings → Lumu: the key is added and replaced from the dashboard (with the project ID), turns Lumu on, and is never shown back; removing it turns Lumu off', async () => {
    const http = require('http');
    const { createApp } = require('../src/server');
    const { buildDemo } = require('../src/demo/seed');
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: ORG });
    const { store, intel } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail: {}, intel });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const post = async (p, body) => { const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
    const settings = async () => (await (await fetch(`${base}/api/settings`)).json());
    try {
        let st = await settings();
        assert.deepEqual([st.optional.lumu.on, st.optional.lumu.saved, st.optional.lumu.available], [false, null, true]);
        assert.deepEqual(st.optional.lumu.lists.map(l => [l.id, l.off]), [['lumu', true]]);
        // Turning it on without a key: refused.
        assert.match((await post('/api/policy', { key: 'lumu', value: true, projectId: 'demo-project' })).body.error, /Save a key first/);
        assert.equal((await post('/api/keys/save', { id: 'lumu', apiKey: KEY, projectId: 'wrong-project', turnOn: true })).status, 403, 'the project ID is checked');
        assert.equal((await post('/api/keys/save', { id: 'lumu', apiKey: 'short', projectId: 'demo-project' })).status, 400, 'not a key\'s shape');
        const saved = await post('/api/keys/save', { id: 'lumu', apiKey: KEY, projectId: 'demo-project', turnOn: true });
        assert.deepEqual([saved.status, saved.body.saved, saved.body.turnedOn], [200, true, true]);
        st = await settings();
        assert.equal(st.optional.lumu.on, true);
        assert.match(st.optional.lumu.saved.by, /@/);
        // Replaced with another key: saved again; neither is ever in an answer.
        assert.equal((await post('/api/keys/save', { id: 'lumu', apiKey: OTHER, projectId: 'demo-project' })).status, 200);
        assert.equal(await intel.keys.lumu.get(), OTHER);
        const all = JSON.stringify(await settings());
        assert.ok(!all.includes(KEY) && !all.includes(OTHER), 'never shown back');
        const removed = await post('/api/keys/remove', { id: 'lumu', projectId: 'demo-project' });
        assert.equal(removed.status, 200);
        st = await settings();
        assert.deepEqual([st.optional.lumu.on, st.optional.lumu.saved], [false, null]);
        assert.equal(await intel.keys.lumu.get(), null);
    } finally { await new Promise(r => srv.close(r)); }
});
