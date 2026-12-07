'use strict';
// (0.6.170) Lumu's history (src/intel/lumu-history.js): what the district's Lumu incidents named is kept after they close,
// until an admin removes it; the one look back at closed incidents; and the domains and server addresses matched against
// every email's headers (src/engine/header-intel.js). Every domain, address, incident and key here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { createApiKey } = require('../src/intel/apikey');
const { memorySecrets } = require('../src/intel/sbkey');
const { lumuFeeds, lumuIndicators, BACKFILL_DAYS } = require('../src/intel/lumu');
const { createLumuHistory } = require('../src/intel/lumu-history');
const { createFeeds } = require('../src/intel/feeds');
const { createHttp } = require('../src/intel/http');
const { MemoryStore } = require('../src/store/memory');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const HI = require('../src/engine/header-intel');
const Recheck = require('../src/recheck');

const E = spruce.load();
const ORG = 'maple-schools.example';
const KEY = 'lumu-made-up-key-0123456789abcdef';
const silent = { error() {}, warn() {} };
const DAY = 24 * 60 * 60 * 1000;
const inc = (n, types, adversary, extra = {}) => Object.assign({ id: `00000000-0000-0000-0000-${String(n).padStart(12, '0')}`, status: 'open', adversaryTypes: types,
    incidentType: 'malicious-infrastructure', incidentGroupingFields: { adversary }, offendersSamples: [{ type: 'network-location', value: adversary }, { type: 'network-endpoint', name: 'HOST1', endpoint_ip: '198.51.100.250' }] }, extra);

// A made-up Lumu: /open answers state.open; /all answers state.all (filtered by the asked statuses), and records each ask.
function fakeLumu(state) {
    const calls = [];
    const fetch = async (url, opts = {}) => {
        const u = new URL(url);
        calls.push({ path: u.pathname, page: u.searchParams.get('page'), body: opts.body ? JSON.parse(opts.body) : null });
        if (u.searchParams.get('key') !== KEY) return { ok: false, status: 401, json: async () => ({}), text: async () => '{}', headers: { get: () => null } };
        if (state.allStatus && u.pathname.endsWith('/all')) return { ok: false, status: state.allStatus, json: async () => ({}), text: async () => '{}', headers: { get: () => null } };
        const body = JSON.parse(opts.body || '{}');
        const items = u.pathname.endsWith('/open') ? state.open : (state.allOnce ? state.all.splice(0) : []).filter(i => !body.status || body.status.includes(i.status));
        const json = { items, paginationInfo: { page: 1, items: 100, count: items.length } };
        return { ok: true, status: 200, json: async () => json, text: async () => JSON.stringify(json), headers: { get: () => null } };
    };
    return { calls, fetch };
}
function setup(state, { now = () => Date.parse('2026-12-07T10:00:00Z') } = {}) {
    const store = new MemoryStore();
    const lumu = fakeLumu(state);
    const http = createHttp({ fetch: lumu.fetch });
    const key = createApiKey({ id: 'lumu', label: 'Lumu', store, secrets: memorySecrets(), keyRe: /^[A-Za-z0-9_-]{20,128}$/, test: async () => ({ ok: true }), log: silent });
    const history = createLumuHistory({ store, now, log: silent });
    const feeds = createFeeds({ http, store, engine: E, log: silent, extra: () => lumuFeeds({ cfg: { lumu: true }, key, http, history, now }) });
    return { store, lumu, key, history, feeds };
}

test('what an incident named: its adversary and network locations (domains and server addresses), never the district\'s own device', () => {
    const got = lumuIndicators({ items: [inc(1, ['Phishing'], 'login.bad-portal.example'), inc(2, ['C2C'], '203.0.113.77:443'), inc(3, ['Phishing'], 'closed.bad-portal.example', { status: 'closed' }),
        inc(4, ['Malware'], 'muted.bad-portal.example', { status: 'muted' })] });
    assert.deepEqual(got.map(x => [x.value, x.kind, x.open]), [['login.bad-portal.example', 'domain', true], ['login.bad-portal.example', 'domain', true], ['203.0.113.77', 'ip', true], ['203.0.113.77', 'ip', true]]);
    assert.ok(!JSON.stringify(got).includes('198.51.100.250'), 'the endpoint (the district\'s device) is never taken');
    const back = lumuIndicators({ items: [inc(3, ['Phishing'], 'closed.bad-portal.example', { status: 'closed' }), inc(4, ['Malware'], 'muted.bad-portal.example', { status: 'muted' })] }, { closed: true });
    assert.deepEqual(back.map(x => [x.value, x.open]), [['closed.bad-portal.example', false], ['closed.bad-portal.example', false]], 'closed when asked; muted never');
});

test('kept for good: a domain and an address stay listed after their incident closes in Lumu', async () => {
    const state = { open: [inc(1, ['Phishing'], 'login.bad-portal.example'), inc(2, ['C2C'], '203.0.113.77')], all: [], allOnce: true };
    const t = setup(state);
    await t.key.save(KEY, `it@${ORG}`);
    let r = await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    assert.deepEqual(r.feeds.map(f => [f.id, f.count, (f.added || []).length]), [['lumu', 1, 1], ['lumuips', 1, 1]], 'the first fetch: both re-checked');
    // Closed in Lumu: the next answer is empty.
    state.open = [];
    r = await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    assert.deepEqual(r.feeds.map(f => [f.id, f.count, f.error]), [['lumu', 1, undefined], ['lumuips', 1, undefined]]);
    assert.equal(await t.feeds.domainHit('login.bad-portal.example'), 'Lumu incidents');
    assert.equal(await t.feeds.ipHit('203.0.113.77'), 'Lumu incidents (server addresses)');
    const { entries } = await t.history.entries();
    assert.deepEqual(entries.map(e => [e.value, e.kind, e.open, e.removed]).sort(), [['203.0.113.77', 'ip', false, null], ['login.bad-portal.example', 'domain', false, null]]);
});

test('the one look back: the last 175 days of incidents, open and closed, in windows Lumu allows; asked once', async () => {
    const state = { open: [], all: [inc(7, ['Malware'], 'old-dropper.bad-cdn.example', { status: 'closed' }), inc(8, ['Phishing'], 'muted.bad-portal.example', { status: 'muted' })], allOnce: true };
    const t = setup(state);
    await t.key.save(KEY, `it@${ORG}`);
    await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    const asks = t.lumu.calls.filter(c => c.path.endsWith('/all'));
    assert.equal(asks.length, Math.ceil(BACKFILL_DAYS / 30), 'one question per window');
    for (const a of asks) {
        assert.deepEqual(a.body.status, ['open', 'closed']);
        const span = Date.parse(a.body.toDate) - Date.parse(a.body.fromDate);
        assert.ok(span > 0 && span <= 31 * DAY, 'at most 31 days per question');
        assert.ok(Date.parse('2026-12-07T10:00:00Z') - Date.parse(a.body.fromDate) <= 180 * DAY, 'never more than 180 days back');
    }
    assert.equal(await t.feeds.domainHit('old-dropper.bad-cdn.example'), 'Lumu incidents', 'closed before the history existed: kept');
    assert.equal(await t.feeds.domainHit('muted.bad-portal.example'), null, 'a muted incident is never taken');
    assert.deepEqual((await t.history.entries()).backfill.done, true);
    t.lumu.calls.length = 0;
    await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    assert.equal(t.lumu.calls.filter(c => c.path.endsWith('/all')).length, 0, 'not asked again');
});

test('the look back failing changes nothing else, and is tried again after a day', async () => {
    let now = Date.parse('2026-12-07T10:00:00Z');
    const state = { open: [inc(1, ['Phishing'], 'login.bad-portal.example')], all: [], allOnce: true, allStatus: 400 };
    const t = setup(state, { now: () => now });
    await t.key.save(KEY, `it@${ORG}`);
    const r = await t.feeds.sync({ only: ['lumu'], force: true });
    assert.deepEqual(r.feeds.map(f => [f.count, f.error]), [[1, undefined]]);
    const bf = (await t.history.entries()).backfill;
    assert.deepEqual([bf.done, bf.error], [undefined, 'HTTP 400']);
    t.lumu.calls.length = 0;
    now += 60 * 60 * 1000;
    await t.feeds.sync({ only: ['lumu'], force: true });
    assert.equal(t.lumu.calls.filter(c => c.path.endsWith('/all')).length, 0, 'within a day: not again');
    now += DAY;
    state.allStatus = 0;
    await t.feeds.sync({ only: ['lumu'], force: true });
    assert.ok(t.lumu.calls.some(c => c.path.endsWith('/all')));
    assert.equal((await t.history.entries()).backfill.done, true);
});

test('only an admin removes an entry; the same incident doesn\'t bring it back, a new one does (noted); and it can be put back', async () => {
    const state = { open: [inc(1, ['Phishing'], 'login.bad-portal.example'), inc(2, ['C2C'], '203.0.113.77')], all: [], allOnce: true };
    const t = setup(state);
    await t.key.save(KEY, `it@${ORG}`);
    await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, LUMU: 'on' });
    const svc = new Service({ cfg, store: t.store, gmail: {}, log: silent });
    svc.intel = { feeds: t.feeds, lumuHistory: t.history };
    const rechecked = [];
    svc.recheckFromLists = async (added) => { rechecked.push(added); return { found: 0 }; };
    t.lumu.calls.length = 0;
    assert.deepEqual(await svc.lumuHistoryChange('remove', 'Login.Bad-Portal.example', `it@${ORG}`), { changed: true, kind: 'domain' });
    assert.equal(t.lumu.calls.length, 0, 'written again from the history, without asking Lumu');
    assert.equal(await t.feeds.domainHit('login.bad-portal.example'), null, 'no longer counts');
    assert.ok(t.store.events.some(e => /removed login\.bad-portal\.example from Lumu's history/.test(e.text)));
    assert.deepEqual(await svc.lumuHistoryChange('remove', 'login.bad-portal.example', `it@${ORG}`), { changed: false });
    assert.equal((await svc.lumuHistoryChange('remove', 'never-seen.example', `it@${ORG}`)).status, 404);
    // Lumu still names it in the same incident: stays removed.
    await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    assert.equal(await t.feeds.domainHit('login.bad-portal.example'), null);
    // A new incident names it: back, and noted.
    state.open = [inc(9, ['Phishing'], 'login.bad-portal.example')];
    await t.feeds.sync({ only: ['lumu', 'lumuips'], force: true });
    assert.equal(await t.feeds.domainHit('login.bad-portal.example'), 'Lumu incidents');
    assert.ok(t.store.events.some(e => /an admin had removed .* in a new incident: login\.bad-portal\.example/.test(e.text)));
    // An address removed and put back: counts again, and delivered mail is looked through for it.
    await svc.lumuHistoryChange('remove', '203.0.113.77', `it@${ORG}`);
    assert.equal(await t.feeds.ipHit('203.0.113.77'), null);
    rechecked.length = 0;
    assert.deepEqual(await svc.lumuHistoryChange('restore', '203.0.113.77', `it@${ORG}`), { changed: true, kind: 'ip' });
    assert.equal(await t.feeds.ipHit('203.0.113.77'), 'Lumu incidents (server addresses)');
    assert.deepEqual(rechecked, [[{ name: 'Lumu incidents (server addresses)', kind: 'ip', entries: ['203.0.113.77'] }]]);
});

const BODY = 'Hello,\nYour statement is ready.\n';
function email({ returnPath = 'bounce@mail.bank.example', replyTo = '', hop = '', xip = '', fromDomain = 'bank.example' } = {}) {
    return Buffer.from(`Delivered-To: reader@${ORG}
Return-Path: <${returnPath}>
Received: from mail-out.bank.example (mail-out.bank.example. [203.0.113.10]) by mx.google.com with ESMTPS id x1 for <reader@${ORG}>; Thu, 03 Dec 2026 01:44:10 +0000
${hop}Authentication-Results: mx.google.com;
 dkim=pass header.i=@${fromDomain} header.s=s1 header.b=AbCdEf12;
 spf=pass smtp.mailfrom=${returnPath};
 dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=${fromDomain}
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${fromDomain}; s=s1; h=from:to:subject:date; bh=xx; b=AbCdEf12345
${xip}From: Madeup Bank <alerts@${fromDomain}>
To: reader@${ORG}
${replyTo}Subject: Your statement
Date: Thu, 03 Dec 2026 01:44:00 +0000
Message-ID: <a1@${fromDomain}>
Content-Type: text/plain

${BODY}`.replace(/\r?\n/g, '\r\n'));
}
const read = (raw) => readMessage(raw, { ownDomains: [ORG] });

test('the headers\' domains and server addresses: Reply-To, Return-Path, signatures, Message-ID, every Received hop, X-Originating-IP; never the district\'s own or private ones', async () => {
    const facts = await read(email({ replyTo: 'Reply-To: <pay@reply.bad-portal.example>\n', hop: `Received: from relay.bad-relay.example (relay.bad-relay.example [198.51.100.66]) by mail-out.bank.example; Thu, 03 Dec 2026 01:44:00 +0000\nReceived: from lan (lan [10.1.2.3]) by smtp.${ORG}; Thu, 03 Dec 2026 01:43:00 +0000\n`,
        xip: 'X-Originating-IP: [198.51.100.70]\n' }));
    const got = HI.headerIndicators(facts, { orgDomains: [ORG] });
    const ds = got.domains.map(d => d.value), is = got.ips.map(i => i.value);
    for (const d of ['reply.bad-portal.example', 'mail.bank.example', 'bank.example', 'mail-out.bank.example', 'relay.bad-relay.example']) assert.ok(ds.includes(d), d);
    for (const i of ['203.0.113.10', '198.51.100.66', '198.51.100.70']) assert.ok(is.includes(i), i);
    assert.ok(!ds.some(d => d.endsWith(ORG)), 'never the district\'s own');
    assert.ok(!is.includes('10.1.2.3'), 'never a private address');
    assert.equal(got.domains.find(d => d.value === 'reply.bad-portal.example').where, 'the Reply-To address');
});

// A store with Lumu's lists and one phishing list (not matched in headers), for analyze.
async function listsWith({ lumu = [], lumuIps = [], other = [] }) {
    const store = new MemoryStore();
    const zlib = require('zlib');
    const put = (id, name, kind, entries) => store.putBlob(`feed_${id}`, zlib.gzipSync(entries.join('\n')), { updated: Date.now(), count: entries.length, name, kind });
    await put('lumu', 'Lumu incidents', 'domain', lumu);
    await put('lumuips', 'Lumu incidents (server addresses)', 'ip', lumuIps);
    await put('phishingarmy', 'Phishing Army (extended)', 'domain', other);
    const extra = () => [{ id: 'lumu', name: 'Lumu incidents', kind: 'domain', headers: true, enabled: async () => true },
        { id: 'lumuips', name: 'Lumu incidents (server addresses)', kind: 'ip', headers: true, enabled: async () => true }];
    const feeds = createFeeds({ http: createHttp({ fetch: async () => { throw new Error('offline'); } }), store, engine: E, log: silent, extra });
    return { feeds };
}
const CTX = { mailbox: `reader@${ORG}`, orgDomains: [ORG] };

test('a Lumu domain or address anywhere in the headers counts (lumu-header, 5); another list\'s domain there doesn\'t; Trusted senders aren\'t looked up', async () => {
    const intel = await listsWith({ lumu: ['bad-portal.example'], lumuIps: ['198.51.100.66'], other: ['bad-relay.example'] });
    const sign = (r) => r.signals.find(s => s.kind === 'lumu-header');
    const reply = await analyze(await read(email({ replyTo: 'Reply-To: <pay@reply.bad-portal.example>\n' })), Object.assign({ intel }, CTX));
    assert.ok(sign(reply) && sign(reply).weight === HI.HEADER_LUMU_WEIGHT, JSON.stringify(reply.signals.map(s => s.kind)));
    assert.match(sign(reply).text, /reply\.bad-portal\.example \(the Reply-To address\)/);
    const hop = await analyze(await read(email({ hop: 'Received: from relay.bad-relay.example (relay.bad-relay.example [198.51.100.66]) by mail-out.bank.example; Thu, 03 Dec 2026 01:44:00 +0000\n' })), Object.assign({ intel }, CTX));
    assert.match(sign(hop).text, /198\.51\.100\.66 \(a server in the Received lines\)/);
    assert.ok(!/bad-relay/.test(sign(hop).text), 'a phishing list\'s domain isn\'t matched in the headers');
    const rp = await analyze(await read(email({ returnPath: 'b@bounces.bad-portal.example' })), Object.assign({ intel }, CTX));
    assert.match(sign(rp).text, /bounces\.bad-portal\.example \(the Return-Path/);
    const clean = await analyze(await read(email()), Object.assign({ intel }, CTX));
    assert.equal(sign(clean), undefined);
    const trusted = await analyze(await read(email({ replyTo: 'Reply-To: <pay@reply.bad-portal.example>\n' })), Object.assign({ intel, trusted: true }, CTX));
    assert.equal(sign(trusted), undefined);
});

test('delivered mail is found again by its headers\' domains and server addresses (re-check index)', () => {
    const ix = Recheck.indexOf(E, { urls: [], sender: 'alerts@bank.example', headerDomains: ['bounces.bad-portal.example'], ips: ['198.51.100.66'], orgDomains: [ORG] });
    for (const [kind, entry] of [['domain', 'bad-portal.example'], ['ip', '198.51.100.66']]) {
        const [h] = Recheck.entryHashes(E, kind, entry);
        assert.ok(h && ix.includes(h), `${kind} ${entry}`);
    }
});

test('Settings → Lumu → History: listed for the dashboard; removing or putting back needs the project ID', async () => {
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
    try {
        const list = await (await fetch(`${base}/api/lumu/history`)).json();
        assert.equal(list.available, true);
        const value = list.entries.find(e => !e.removed).value;
        assert.ok(list.entries.some(e => e.removed) && list.entries.some(e => e.open) && list.entries.some(e => !e.open && !e.removed), 'the demo shows each state');
        assert.equal((await post('/api/lumu/history', { action: 'remove', value, projectId: 'wrong-project' })).status, 403);
        assert.equal((await post('/api/lumu/history', { action: 'drop', value, projectId: 'demo-project' })).status, 400);
        const ok = await post('/api/lumu/history', { action: 'remove', value, projectId: 'demo-project' });
        assert.deepEqual([ok.status, ok.body.changed], [200, true]);
        const after = await (await fetch(`${base}/api/lumu/history`)).json();
        assert.ok(after.entries.find(e => e.value === value).removed);
    } finally { await new Promise(r => srv.close(r)); }
});
