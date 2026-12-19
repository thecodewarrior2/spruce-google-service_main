'use strict';
// The HTTP service: who may call what, and the dashboard API on the demo data.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { createApp } = require('../src/server');
const { loadConfig, configProblems } = require('../src/config');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const A = require('../src/dashboard/aggregate');

async function serve(app) {
    const srv = http.createServer(app);
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    return { base, close: () => new Promise(r => srv.close(r)) };
}
const gmail = { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) };

test('real configuration: no IAP, no dashboard; no OIDC, no Pub/Sub or tasks; health check open', async () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', PILOT_USERS: 'a@maple-schools.example', IAP_AUDIENCE: '/projects/1/global/backendServices/2', ADMIN_EMAILS: 'admin@maple-schools.example', PUSH_AUDIENCE: 'https://svc.example/pubsub/push', PUSH_SERVICE_ACCOUNT: 'push@proj.iam.gserviceaccount.com' });
    const store = new MemoryStore();
    const { base, close } = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
    try {
        assert.equal((await fetch(`${base}/healthz`)).status, 200);
        assert.equal((await fetch(`${base}/api/overview`)).status, 401);
        assert.equal((await fetch(`${base}/`)).status, 401);
        assert.equal((await fetch(`${base}/api/overview`, { headers: { 'x-goog-iap-jwt-assertion': 'forged.jwt.value' } })).status, 401);
        assert.equal((await fetch(`${base}/pubsub/push`, { method: 'POST', body: '{}' })).status, 403);
        assert.equal((await fetch(`${base}/pubsub/push`, { method: 'POST', body: '{}', headers: { authorization: 'Bearer not.a.token' } })).status, 403);
        assert.equal((await fetch(`${base}/tasks/purge`, { method: 'POST' })).status, 403);
        const res = await fetch(`${base}/healthz`);
        assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
    } finally { await close(); }
});

test('roles: the worker has no dashboard; the admin service has no Pub/Sub or task routes; each needs only its own settings', async () => {
    const common = { STORE: 'memory', ORG_DOMAINS: 'maple-schools.example', DELEGATED_SA: 'd@p.iam.gserviceaccount.com' };
    const worker = loadConfig(Object.assign({ ROLE: 'worker', SAFE_BROWSING_KEY: 'k', PILOT_USERS: 'a@maple-schools.example', PUBSUB_TOPIC: 'projects/p/topics/t', PUSH_AUDIENCE: 'https://w', PUSH_SERVICE_ACCOUNT: 'push@p.iam.gserviceaccount.com' }, common));
    const admin = loadConfig(Object.assign({ ROLE: 'admin', IAP_AUDIENCE: '/projects/1/locations/r/services/s', ADMIN_EMAILS: 'admin@maple-schools.example' }, common));
    assert.deepEqual(configProblems(worker), []); assert.deepEqual(configProblems(admin), []);
    for (const [cfg, open, closed] of [[worker, '/pubsub/push', '/api/overview'], [admin, '/api/overview', '/tasks/purge']]) {
        const store = new MemoryStore();
        const { base, close } = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
        try {
            assert.equal((await fetch(base + closed, { method: closed.startsWith('/api') ? 'GET' : 'POST' })).status, 404, `${cfg.role}: ${closed}`);
            assert.notEqual((await fetch(base + open, { method: open.startsWith('/api') ? 'GET' : 'POST' })).status, 404, `${cfg.role}: ${open}`);
            assert.equal((await fetch(`${base}/`)).status, cfg.role === 'worker' ? 404 : 401);
        } finally { await close(); }
    }
});

test('Pub/Sub push: a notification with something left to do is asked again later (503); otherwise acknowledged', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const store = new MemoryStore();
    let answer = { processed: 1, results: [] };
    const service = { handleNotification: async () => answer };
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const push = () => fetch(`${base}/pubsub/push`, { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ message: { data: Buffer.from(JSON.stringify({ emailAddress: 'a@maple-schools.example', historyId: '5' })).toString('base64') } }) });
    try {
        assert.equal((await push()).status, 204);
        answer = { processed: 0, results: [], held: true };
        assert.equal((await push()).status, 503);
    } finally { await close(); }
});

test('Cloud Scheduler client: runs a job and reads its last run', async () => {
    const { createScheduler } = require('../src/scheduler');
    const calls = [];
    let answer = { status: 200, body: {} };
    const fetch = async (url, init) => { calls.push({ url, method: init.method, auth: init.headers.authorization }); return { ok: answer.status < 400, status: answer.status, text: async () => JSON.stringify(answer.body) }; };
    const googleAuth = { getClient: async () => ({ getAccessToken: async () => ({ token: 'tok' }) }) };
    const sch = createScheduler({ fetch, googleAuth });
    const job = 'projects/p/locations/us-east1/jobs/spruce-renew-watches';
    await sch.run(job);
    assert.deepEqual(calls[0], { url: `https://cloudscheduler.googleapis.com/v1/${job}:run`, method: 'POST', auth: 'Bearer tok' });
    answer = { status: 200, body: { state: 'ENABLED', lastAttemptTime: '2026-11-09T19:05:05.042Z', status: { code: 2 } } };
    assert.deepEqual(await sch.lastRun(job), { state: 'ENABLED', at: Date.parse('2026-11-09T19:05:05.042Z'), code: 2 });
    answer = { status: 200, body: { state: 'ENABLED', lastAttemptTime: '2026-11-09T20:00:00Z', status: {} } };
    assert.equal((await sch.lastRun(job)).code, 0, 'reached the service');
    answer = { status: 403, body: { error: { message: 'The caller does not have permission' } } };
    await assert.rejects(sch.run(job), /HTTP 403: The caller does not have permission/);
});

test('"Read the directory again now" ("Update group membership now" before 0.5.53): runs the re-read job, at most once a minute, said in Recent activity; Settings shows its last run', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example', RENEW_JOB: 'projects/p/locations/us-east1/jobs/spruce-renew-watches' });
    const store = new MemoryStore();
    const runs = [];
    let fail = null;
    const scheduler = { run: async (job) => { if (fail) throw new Error(fail); runs.push(job); return {}; }, lastRun: async () => ({ state: 'ENABLED', at: 1700000000000, code: 2 }) };
    const { base, close } = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }), scheduler }));
    const post = (hdr = true) => fetch(`${base}/api/renew-watches`, { method: 'POST', headers: Object.assign({ 'content-type': 'application/json' }, hdr ? { 'x-requested-with': 'spruce-dashboard' } : {}), body: '{}' });
    try {
        assert.equal((await post(false)).status, 403, 'needs the dashboard header');
        assert.equal(runs.length, 0);
        const ok = await post();
        assert.equal(ok.status, 200); assert.equal((await ok.json()).ok, true);
        assert.deepEqual(runs, ['projects/p/locations/us-east1/jobs/spruce-renew-watches']);
        assert.ok((await store.listEvents()).some(e => e.kind === 'watch-asked' && /asked for the directory \(who is checked\) to be read again/.test(e.text)));
        const again = await post();
        assert.equal(again.status, 429); assert.match((await again.json()).error, /less than a minute ago/);
        const st = await (await fetch(`${base}/api/settings`)).json();
        assert.deepEqual(st.renew, { available: true, last: { state: 'ENABLED', at: 1700000000000, code: 2 } });
    } finally { await close(); }
    // A refused run says why, and can be tried again at once.
    const app2 = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }), scheduler }));
    fail = 'Cloud Scheduler answered HTTP 403: The caller does not have permission';
    try {
        const r = await fetch(`${app2.base}/api/renew-watches`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: '{}' });
        assert.equal(r.status, 502); assert.match((await r.json()).error, /Couldn't start the re-read: .*403/);
        fail = null;
        assert.equal((await fetch(`${app2.base}/api/renew-watches`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: '{}' })).status, 200);
    } finally { await app2.close(); }
});

test('dashboard: CSV export (formulas written as text), activity by kind, readiness checks, campaign state and decisions', async () => {
    const cfg = loadConfig({ DEMO: '1', MODE: 'enforce', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const gm = Object.assign({}, gmail, { labels: async () => ['INBOX'], search: async () => ({ ids: [], next: null }) });
    const service = new Service({ cfg, store, gmail: gm });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const get = async (p) => (await fetch(base + p)).json();
    const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) });
    try {
        const csv = await fetch(`${base}/api/export.csv?days=90&action=move`);
        assert.equal(csv.status, 200);
        assert.match(csv.headers.get('content-type'), /^text\/csv/);
        assert.match(csv.headers.get('content-disposition'), /^attachment; filename="spruce-messages-\d{4}-\d{2}-\d{2}\.csv"$/);
        const lines = (await csv.text()).trim().split('\r\n');
        assert.equal(lines[0].split(',')[0], 'checked');
        const moves = (await get('/api/messages?days=90&action=move')).total;
        assert.equal(lines.length - 1, Math.min(moves, 20000), 'one line per record shown on Messages');
        const all = (await get('/api/activity?days=30')).events, alerts = (await get('/api/activity?days=30&kind=alert')).events;
        assert.ok(all.length >= alerts.length && alerts.every(e => e.alert));
        const r = (await get('/api/readiness?days=30')).readiness;
        assert.deepEqual(r.checks.map(c => c.id), ['time', 'reviewed', 'falseAlarms', 'staff', 'brake', 'notifications', 'renew']);
        assert.equal(typeof r.ready, 'boolean'); assert.equal(r.brakeLimit, 100);
        // A campaign: state, then released as a false alarm (every moved copy back).
        const top = (await get('/api/campaigns?days=30')).campaigns.find(c => c.moved > 0);
        const c = (await get(`/api/campaign?key=${encodeURIComponent(top.campaign)}`)).campaign;
        // (the Campaigns list counts every copy moved; here "moved" is those still in Spam, not taken back)
        assert.ok(c.moved > 0 && c.moved <= top.moved); assert.equal(c.decision, null);
        const rel = await (await post('/api/campaign/release', { key: top.campaign })).json();
        assert.equal(rel.released, c.moved);
        assert.equal((await get(`/api/campaign?key=${encodeURIComponent(top.campaign)}`)).campaign.decision, 'released');
        assert.equal((await post('/api/campaign/release', { key: top.campaign })).status, 429, 'no double clicks');
        assert.equal((await get('/api/campaign?key=nope')).error, 'not found');
        const st = await get('/api/settings');
        assert.equal(st.brakeLimit, 100); assert.equal(st.campaignHoldAfter, 25);
    } finally { await close(); }
});

test('"Check an email": the decision and why for a pasted email, nothing stored; records keep the Message-ID, searchable and in the CSV', async () => {
    const fs = require('fs'), path = require('path');
    const cfg = loadConfig({ DEMO: '1', MODE: 'enforce', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const post = (body, hdr = true) => fetch(`${base}/api/check`, { method: 'POST', headers: Object.assign({ 'content-type': 'application/json' }, hdr ? { 'x-requested-with': 'spruce-dashboard' } : {}), body: JSON.stringify(body) });
    try {
        const before = (await store.listRecords({})).length;
        const raw = fs.readFileSync(path.join(__dirname, 'fixtures', 'phish-storage.eml'), 'utf8').replace(/\r\n/g, '\n');   // as copied from "Show original"
        const r = await (await post({ raw })).json();
        assert.equal(r.result.pasted, true);
        assert.equal(r.result.action, 'move', 'enforce mode: it would be moved');
        assert.equal(r.result.rfc822MessageId, 'a1b2c3@brt.greenpath-example.my.id');
        assert.equal(r.result.auth.dmarc, 'fail'); assert.equal(r.result.evidence, 'strong');
        assert.ok(r.result.signals.length > 0 && typeof r.result.ai.probability === 'number');
        assert.equal((await store.listRecords({})).length, before, 'nothing stored');
        assert.ok((await store.listEvents()).some(e => e.kind === 'check' && /checked a pasted email from brt\.greenpath-example\.my\.id/.test(e.text)));
        assert.equal((await post({ raw: '  ' })).status, 400);
        assert.equal((await post({ raw }, false)).status, 403, 'needs the dashboard header');
        assert.equal((await post({ raw: 'x'.repeat(10 * 1024 * 1024 + 1) })).status, 413);
        // Recorded emails: the Message-ID, found by search, and in the CSV.
        const rec = (await store.listRecords({})).find(x => x.rfc822MessageId);
        assert.ok(rec, 'demo records have a Message-ID');
        const found = await (await fetch(`${base}/api/messages?days=90&q=${encodeURIComponent(rec.rfc822MessageId)}`)).json();
        assert.ok(found.messages.length >= 1 && found.messages.every(m => m.campaign === rec.campaign || true));
        const csv = await (await fetch(`${base}/api/export.csv?days=90`)).text();
        const head = csv.split('\r\n')[0].split(',');
        assert.deepEqual(head.slice(-2), ['message_id', 'gmail_id']);
        assert.ok(csv.includes(rec.rfc822MessageId));
    } finally { await close(); }
});

test('demo dashboard API: numbers agree with the records; release and marks work; POST needs the dashboard header; no path tricks', async () => {
    const cfg = loadConfig({ DEMO: '1', MODE: 'enforce', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const get = async (p) => (await fetch(base + p)).json();
    const post = (p, body, hdr = true) => fetch(base + p, { method: 'POST', headers: Object.assign({ 'content-type': 'application/json' }, hdr ? { 'x-requested-with': 'spruce-dashboard' } : {}), body: JSON.stringify(body) });
    try {
        const o = await get('/api/overview?days=30');
        const recs = await store.listRecords({});
        assert.equal(o.summary.moved, recs.filter(r => r.action === 'move').length);
        assert.equal(o.trend.length, 30);
        assert.ok(o.summary.scanned > 1000);
        assert.ok(o.campaigns[0].recipients >= o.campaigns[1].recipients);
        const camps = (await get('/api/campaigns?days=30')).campaigns;
        const msgs = await get(`/api/messages?days=30&campaign=${camps[0].campaign}`);
        assert.equal(msgs.total, camps[0].messages);
        const moved = msgs.messages.find(m => m.state === 'moved');
        assert.equal((await post('/api/release', { key: moved.key }, false)).status, 403, 'a POST without the dashboard header is refused');
        const rel = await (await post('/api/release', { key: moved.key })).json();
        assert.equal(rel.record.state, 'released'); assert.equal(rel.record.releasedBy, 'demo-admin@example.org');
        assert.equal((await post('/api/release', { key: moved.key })).status, 400);
        const one = await get(`/api/message?key=${encodeURIComponent(moved.key)}`);
        assert.equal(one.message.state, 'released');
        assert.equal((await fetch(`${base}/api/message?key=nope`)).status, 404);
        const health = await get('/api/health?days=30');
        assert.equal(health.buckets.length, 10); assert.equal(health.threshold, 0.9);
        // (0.5.3) The model in use, and which models scored the period's emails.
        const PKG_MODEL = require('../vendor/spruce/models/phish-tiny/model.json');
        assert.equal(health.current, `phish-tiny ${PKG_MODEL.version}`);
        assert.ok(health.models.length >= 1 && health.models.every(m => m.model && m.count > 0));
        // (0.5.7) Rules and AI together, with the settings in force.
        assert.deepEqual(health.together.ai, [0.65, 0.9]); assert.equal(typeof health.together.count, 'number');
        const st = await get('/api/settings');
        assert.equal(st.demo, true);
        // (0.4.1) The list comes only for Settings → Mailboxes, which asks for it; the other pages get the count.
        assert.equal(st.mailboxes, null, 'not read for every Settings page');
        const mbx = await (await fetch(`${base}/api/settings?mailboxes=1`)).json();
        assert.equal(mbx.mailboxes.length, mbx.watched, 'each watched mailbox is listed');
        assert.ok(mbx.mailboxes.every(m => m.email && m.lastNotification && m.watchExpiration));
        assert.deepEqual(mbx.mailboxes.map(m => m.email), mbx.mailboxes.map(m => m.email).slice().sort(), 'by address');
        assert.equal((await fetch(`${base}/`)).status, 200);
        assert.equal((await fetch(`${base}/app.js`)).headers.get('content-type'), 'text/javascript; charset=utf-8');
        for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fsrc/server.js']) assert.equal((await fetch(base + p)).status, 404, p);
    } finally { await close(); }
});

test('Status (0.5.3): the AI model in the dashboard and in the worker: its version, the native engine, loaded, the self-check', async () => {
    const { reportEngine } = require('../src/server');
    const PKG_MODEL = require('../vendor/spruce/models/phish-tiny/model.json');
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const { base, close } = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
    const checks = async () => (await (await fetch(`${base}/api/status`)).json()).checks;
    try {
        // The worker hasn't reported yet: not known (not a problem); the dashboard's own model is loaded.
        let s = await checks();
        assert.equal(s.find(c => c.id === 'model-worker').ok, null);
        assert.match(s.find(c => c.id === 'model-worker').text, /hasn't reported its AI engine yet/);
        // The worker starting (ROLE=all here: it reports, as a worker does): loaded, self-check passed.
        const st = await reportEngine({ cfg, store });
        assert.equal(st.state, 'ready'); assert.equal(st.check.ok, true);
        assert.ok(st.check.phishing >= 0.9 && st.check.genuine <= 0.1, JSON.stringify(st.check));
        const w = await store.getState('engine-worker');
        assert.deepEqual([w.ok, w.model, w.runtime], [true, `phish-tiny ${PKG_MODEL.version}`, `ONNX Runtime ${require('onnxruntime-node/package.json').version}`]);
        // (a new app: the worker's report is kept a minute)
        const app2 = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
        try {
            s = (await (await fetch(`${app2.base}/api/status`)).json()).checks;
            const here = s.find(c => c.id === 'model'), worker = s.find(c => c.id === 'model-worker');
            assert.equal(here.ok, true);
            assert.match(here.text, new RegExp(`The AI model phish-tiny ${PKG_MODEL.version.replace(/\./g, '\\.')} is loaded in the dashboard, in the native engine \\(ONNX Runtime [\\d.]+, basic optimization, 1 thread\\), in \\d+ ms; self-check: a made-up phishing email [\\d.]+%, a made-up genuine one [\\d.]+%\\.`));
            assert.equal(worker.ok, true);
            assert.match(worker.text, /^The worker loaded phish-tiny [\d.]+ in the native engine \(ONNX Runtime [\d.]+\) 1 minute ago \(version [\d.]+\), in \d+ ms; self-check: .* The newest email it scored \(\d+ (minutes?|hours|days) ago\) was scored by phish-tiny [\d.]+\.$/);
            // (0.6.2) The worker's own domains, against the dashboard's.
            assert.deepEqual(w.orgDomains, cfg.orgDomains);
            assert.equal(s.find(c => c.id === 'org-domains').ok, true);
            await store.setState('engine-worker', Object.assign({}, w, { orgDomains: ['maple-old.example'] }));
            const appD = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
            try {
                const c = (await (await fetch(`${appD.base}/api/status`)).json()).checks.find(x => x.id === 'org-domains');
                assert.equal(c.ok, false); assert.match(c.text, /^The worker counts only maple-old\.example as the organization's; the dashboard has maple-schools\.example\. Mail from maple-schools\.example is judged as mail from outside, and read by the AI\.$/); assert.match(c.fix, /deploy\/install\.sh/);
            } finally { await appD.close(); }
            await store.setState('engine-worker', Object.assign({}, w, { orgDomains: undefined }));
            const appO = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
            try {
                const c = (await (await fetch(`${appO.base}/api/status`)).json()).checks.find(x => x.id === 'org-domains');
                assert.equal(c.ok, null); assert.match(c.text, /versions before 0\.6\.2 don't/);
            } finally { await appO.close(); }
            // A worker on another model, or one whose model didn't load: problems, with what to do.
            await store.setState('engine-worker', Object.assign({}, w, { model: 'phish-tiny 0.9.0' }));
            const app3 = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
            try {
                const c = (await (await fetch(`${app3.base}/api/status`)).json()).checks.find(x => x.id === 'model-worker');
                assert.equal(c.ok, false); assert.match(c.text, /The worker runs the AI model phish-tiny 0\.9\.0, the dashboard phish-tiny/); assert.match(c.fix, /deploy\/install\.sh/);
            } finally { await app3.close(); }
            await store.setState('engine-worker', Object.assign({}, w, { ok: false, state: 'failed', error: 'model.onnx: no such file', check: null }));
            const app4 = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail }) }));
            try {
                const c = (await (await fetch(`${app4.base}/api/status`)).json()).checks.find(x => x.id === 'model-worker');
                assert.equal(c.ok, false); assert.match(c.text, /couldn't load the AI model .*: model\.onnx: no such file/); assert.match(c.fix, /rule checks alone/);
            } finally { await app4.close(); }
        } finally { await app2.close(); }
    } finally { await close(); }
});

test('re-scan (0.5.3, 0.5.4): one email read again and judged now; its scores and model become the new ones, the arrival values kept, nothing moved, noted; a deleted email says so', async () => {
    const PKG_MODEL = require('../vendor/spruce/models/phish-tiny/model.json');
    const cfg = loadConfig({ DEMO: '1', MODE: 'enforce', ORG_DOMAINS: 'maple-schools.example' });
    const { store, raws } = await buildDemo({ cfg, now: Date.now() });
    const modified = [];
    const gm = Object.assign({}, gmail, { modify: async (...a) => { modified.push(a); return {}; },
        raw: async (u, id) => { const b = raws.get(id); if (!b) throw Object.assign(new Error('not found'), { status: 404 }); return { id, raw: b }; } });
    const service = new Service({ cfg, store, gmail: gm });
    const { base, close } = await serve(createApp({ cfg, store, service }));
    const get = async (p) => (await fetch(base + p)).json();
    const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) });
    try {
        const key = (await get('/api/review?days=30')).keys[0];
        // As if scored on arrival by an older model.
        await store.updateRecord(key, { ai: { probability: 0.42, model: 'phish-tiny 0.11.0', reasons: [] }, score: 9.5 });
        const before = (await get(`/api/message?key=${encodeURIComponent(key)}`)).message;
        const res = await post('/api/rescan', { key });
        assert.equal(res.status, 200);
        const out = await res.json();
        assert.equal(out.rescan.model, `phish-tiny ${PKG_MODEL.version}`);
        assert.equal(typeof out.rescan.ai, 'number'); assert.equal(typeof out.rescan.score, 'number');
        assert.ok(['move', 'would-move', 'flag', 'none'].includes(out.rescan.action)); assert.match(out.rescan.by, /^demo-admin/);
        const after = (await get(`/api/message?key=${encodeURIComponent(key)}`)).message;
        // The page shows the newest scan: its model, scores and signs; the arrival values are kept.
        assert.equal(after.ai.model, `phish-tiny ${PKG_MODEL.version}`); assert.equal(after.ai.probability, out.rescan.ai); assert.equal(after.score, out.rescan.score);
        assert.deepEqual(after.arrival.ai, { probability: 0.42, model: 'phish-tiny 0.11.0' }); assert.equal(after.arrival.score, 9.5); assert.equal(after.arrival.at, before.processedAt);
        assert.ok(Array.isArray(after.signals));
        // What happened stays; nothing moved.
        assert.deepEqual([after.action, after.state, after.markedBy, after.trigger, after.processedAt], [before.action, before.state, before.markedBy, before.trigger, before.processedAt]);
        assert.equal(modified.length, 0, 'nothing moved');
        const ev = (await store.listEvents(0)).find(e => /re-scanned an email/.test(e.text));
        assert.match(ev.text, /^demo-admin@example\.org re-scanned an email to .+ from .+: AI \d+% with phish-tiny [\d.]+ \(42% on arrival with phish-tiny 0\.11\.0\), rules score [\d.]+ \(9\.5 on arrival\); now .+\. Nothing was moved\.$/);
        assert.equal((await post('/api/rescan', { key })).status, 429, 'not twice within 5 seconds');
        // (0.6.6) Another instance (none of this one's memory) also refuses it for 30 s after the last re-scan, by its record.
        const app2 = await serve(createApp({ cfg, store, service: new Service({ cfg, store, gmail: gm }) }));
        try {
            const again = await fetch(app2.base + '/api/rescan', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify({ key }) });
            assert.equal(again.status, 429); assert.match((await again.json()).error, /^This email was re-scanned \d+ seconds ago by demo-admin.*: it can be re-scanned again in \d+ seconds\.$/);
        } finally { await app2.close(); }
        // While one runs, the same email again: refused at once (409); re-scans run 2 at a time, at most 8 more waiting.
        let release; const slow = new Promise(r => { release = r; });
        const third = (await get('/api/review?days=30')).keys[2];
        const slowService = new Service({ cfg, store, gmail: Object.assign({}, gm, { raw: async (u, id) => { await slow; return gm.raw(u, id); } }) });
        const app3 = await serve(createApp({ cfg, store, service: slowService }));
        try {
            const p3 = (b) => fetch(app3.base + '/api/rescan', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(b) });
            const first = p3({ key: third });
            await new Promise(r => setTimeout(r, 100));
            const dup = await p3({ key: third });
            assert.equal(dup.status, 409); assert.match((await dup.json()).error, /being re-scanned now/);
            assert.equal(slowService.rescanSlots.free, 1, 'one of the 2 slots in use');
            release();
            assert.equal((await first).status, 200);
        } finally { await app3.close(); }
        // Deleted from the mailbox since: says so; an unknown key too.
        const other = (await get('/api/review?days=30')).keys[1];
        raws.delete((await get(`/api/message?key=${encodeURIComponent(other)}`)).message.messageId);
        const gone = await post('/api/rescan', { key: other });
        assert.equal(gone.status, 404); assert.match((await gone.json()).error, /no longer in the mailbox/);
        assert.equal((await post('/api/rescan', { key: 'nope' })).status, 404);
        assert.equal((await post('/api/rescan', {})).status, 400);
    } finally { await close(); }
});

test('re-scan (0.5.4): a second re-scan keeps the first arrival values; a record re-scanned by 0.5.3 takes them from its scores; a new sender stays new', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store, raws } = await buildDemo({ cfg, now: Date.now() });
    const gm = Object.assign({}, gmail, { raw: async (u, id) => ({ id, raw: raws.get(id) }) });
    const service = new Service({ cfg, store, gmail: gm });
    // (re-scans one after another, as if 30 s apart: rescanNow skips the 0.6.6 limits, tested above)
    // (not the re-checked campaign's: clean on arrival, it has its own arrival, 0.5.35)
    const key = (await store.listRecords({ sinceMs: 0, limit: 1000 })).find(r => r.ai && raws.has(r.messageId) && !r.recheck).key;
    // As 0.5.3 left it: a rescan, the scores still the arrival's.
    await store.updateRecord(key, { ai: { probability: 0.3, model: 'phish-tiny 0.11.0', reasons: [] }, score: 4, rescan: { at: 1, model: 'phish-tiny 0.13.0', ai: 0.01, score: 4 } });
    await service.rescanNow(key, 'a@maple-schools.example');
    await service.rescanNow(key, 'b@maple-schools.example');
    const r = await store.getRecord(key);
    assert.deepEqual(r.arrival.ai, { probability: 0.3, model: 'phish-tiny 0.11.0' }); assert.equal(r.arrival.score, 4);
    assert.equal(r.rescan.by, 'b@maple-schools.example');
    assert.notEqual(r.ai.model, 'phish-tiny 0.11.0');
    // A sender new on arrival counts as new on a re-scan (and again after it): the same checks give the same
    // rules score, the young link site included (it counts only with a new or unverified sender).
    const { intel } = await buildDemo({ cfg, now: Date.now() });
    const svc = new Service({ cfg, store, gmail: gm, intel });
    // (0.6.40) Not the demo's look-alike domain's emails, nor the QR-code one linking to it: the look-alike is found after
    // they arrived, so a re-scan counts it then.
    const fresh = (await store.listRecords({ sinceMs: 0, limit: 1000 })).find(x => !x.rescan && raws.has(x.messageId) && !(x.signals || []).some(sg => sg.kind === 'qr-code') && !/maple-schools-/.test(x.sender.address) && (x.signals || []).some(sg => sg.kind === 'first-time') && (x.signals || []).some(sg => sg.kind === 'young-link-domain'));
    assert.ok(fresh, 'a demo email from a new sender, with a young link site');
    await svc.rescanNow(fresh.key, 'a@maple-schools.example');
    let f = await store.getRecord(fresh.key);
    assert.equal(f.arrival.firstTime, true); assert.equal(f.score, fresh.score);
    assert.ok(f.signals.some(sg => sg.kind === 'first-time') && f.signals.some(sg => sg.kind === 'young-link-domain'));
    await svc.rescanNow(fresh.key, 'b@maple-schools.example');
    f = await store.getRecord(fresh.key);
    assert.equal(f.score, fresh.score, 'and on a second re-scan, from the arrival values');
});

test('the AI engine: not loaded, then ready with a self-check; one that fails to load says why', async () => {
    const { Model } = require('../src/engine/model');
    const E = require('../src/engine/spruce').load();
    const ok = new Model({ file: E.model.file, manifest: E.model.meta, tokenizer: E.model.tok, modelInputParts: E.model.parts });
    assert.equal(ok.status().state, 'not loaded');
    await ok.ready(); await ok.selfCheck();
    assert.equal(ok.status().state, 'ready'); assert.equal(ok.status().check.ok, true); assert.ok(ok.status().loadMs >= 0);
    const bad = new Model({ file: '/nowhere/model.onnx', manifest: E.model.meta, tokenizer: E.model.tok, modelInputParts: E.model.parts });
    await assert.rejects(bad.ready());
    assert.equal(bad.status().state, 'failed'); assert.ok(bad.status().error);
    const c = await bad.selfCheck();
    assert.equal(c.ok, false); assert.ok(c.error);
});

test('aggregates: campaigns, users and model health from records', () => {
    const now = Date.now();
    const rec = (user, campaign, action, state, trigger, p) => ({ key: `${user}|${campaign}|${action}`, user, campaign, campaignLabel: campaign, subject: campaign, sender: { domain: 'x.example', address: 'a@x.example', name: '' }, processedAt: now - 1000, action, state, trigger, ai: { probability: p }, signals: [{ weight: 3, kind: 'hidden-filler', text: '' }], falseAlarm: state === 'released' ? true : null, releasedAt: now });
    const rs = [rec('a', 'c1', 'move', 'moved', 'rules+ai', 0.99), rec('b', 'c1', 'move', 'released', 'ai', 0.9), rec('c', 'c2', 'flag', 'inbox', null, 0.6)];
    const s = A.summary(rs, [{ day: A.dayOf(now), scanned: 100 }], now, 7);
    assert.deepEqual([s.moved, s.released, s.usersAffected, s.campaigns, s.flagged, s.scanned], [2, 1, 2, 1, 1, 100]);
    const c = A.campaigns(rs, now, 7);
    assert.deepEqual(c.map(x => [x.campaign, x.recipients, x.moved, x.released]), [['c1', 2, 2, 1], ['c2', 1, 0, 0]]);
    assert.equal(c[0].topReason, 'Hidden filler text');
    const h = A.modelHealth(rs, now, 7);
    assert.deepEqual(h.byTrigger.find(t => t.trigger === 'ai'), { trigger: 'ai', label: 'AI score', moved: 1, released: 1, byUser: 0, rate: 1 });
    assert.equal(h.userReleased, 0); assert.equal(s.userReleased, 0);
    assert.equal(h.buckets[9].count, 2); assert.equal(h.buckets[6].count, 1);
    // (0.5.3) Which models scored them, most first: after an upgrade, the old one and the new one.
    const mixed = [Object.assign(rec('d', 'c3', 'flag', 'inbox', null, 0.7), { ai: { probability: 0.7, model: 'phish-tiny 0.13.0' } }),
        ...['e', 'f'].map(u => Object.assign(rec(u, 'c4', 'flag', 'inbox', null, 0.8), { ai: { probability: 0.8, model: 'phish-tiny 0.11.0' } }))];
    assert.deepEqual(A.modelHealth(mixed, now, 7).models, [{ model: 'phish-tiny 0.11.0', count: 2 }, { model: 'phish-tiny 0.13.0', count: 1 }]);
    // (0.5.7) Rules and AI together, measured only: outside senders with a rules score of 3 to under 5 and an
    // AI score from the suspicious line to under the move threshold, with what admins marked them. Left out:
    // inside senders (by the record's own verdict, or, without one, an address in your domains), and emails
    // outside the zone on either side.
    const z = (u, score, p, extra = {}) => Object.assign(rec(u, 'z', 'flag', 'inbox', null, p), { score, ai: { probability: p, model: 'm' } }, extra);
    const zone = [z('g', 3.5, 0.8, { falseAlarm: false }), z('h', 4, 0.7, { falseAlarm: true }), z('i', 3, 0.65),
        z('j', 4.5, 0.85, { inside: true }), z('k', 2.5, 0.8), z('l', 4, 0.9), z('m', 5, 0.8), z('n', 4, 0.6),
        z('o', 4, 0.8, { sender: { domain: 'maple-schools.example', address: 'x@maple-schools.example', name: '' } }),
        z('p', 4, 0.8, { inside: false, sender: { domain: 'maple-schools.example', address: 'x@maple-schools.example', name: '' } })];
    const t = A.modelHealth(zone, now, 7, { orgDomains: ['maple-schools.example'], aiSuspicious: 0.65, aiThreshold: 0.9 }).together;
    assert.deepEqual([t.count, t.phishing, t.falseAlarms, t.unreviewed, t.ai, t.rules], [4, 1, 1, 2, [0.65, 0.9], [3, 5]]);
    assert.equal(A.modelHealth(zone, now, 7, { orgDomains: ['maple-schools.example'], aiSuspicious: 0.65, aiThreshold: 0.8 }).together.count, 2, 'the zone follows the settings');
    // (0.6.143) The signs on answered emails: on how many false alarms, phishing and spam each was; a sign of no weight and
    // a link without a finding aren't counted; one email counts once per sign.
    const tracked = { severity: 'caution', reason: 'link text shows shop.example but the link goes to click.mailer.example, the click tracker of mailer.example, the mail service that sent this email (its signature checked by Gmail)' };
    const sg = A.modelHealth([
        z('s1', 3, 0.7, { falseAlarm: true, signals: [{ weight: 1, kind: 'outside-org', text: '' }, { weight: 0, kind: 'hidden-decoy-link', text: '' }], links: [tracked, tracked] }),
        z('s2', 3, 0.7, { falseAlarm: true, signals: [{ weight: 1, kind: 'outside-org', text: '' }], links: [{ severity: null, reason: 'fine' }] }),
        z('s3', 6, 0.99, { falseAlarm: false, signals: [{ weight: 1, kind: 'outside-org', text: '' }, { weight: 4, kind: 'high-risk-request', text: '' }], links: [{ severity: 'danger', reason: 'listed as phishing by a feed' }] }),
        z('s4', 2, 0.5, { falseAlarm: false, spam: true, signals: [{ weight: 1, kind: 'outside-org', text: '' }] }),
        z('s5', 2, 0.5, { signals: [{ weight: 1, kind: 'outside-org', text: '' }] })], now, 7).signs;
    assert.deepEqual([sg.falseAlarms, sg.phishing, sg.spam], [2, 1, 1]);
    const row = (k) => sg.rows.find(r => r.key === k);
    assert.deepEqual([row('sign:outside-org').falseAlarms, row('sign:outside-org').phishing, row('sign:outside-org').spam], [2, 1, 1]);
    assert.equal(row('sign:hidden-decoy-link'), undefined, 'a sign of no weight is not counted');
    assert.equal(row("link:caution:Link through the sending mail service's click tracker").falseAlarms, 1, 'one email, once');
    assert.equal(row('link:danger:Link on a threat list').phishing, 1);
    assert.equal(sg.rows[0].key, 'sign:outside-org');
    assert.deepEqual(A.users(rs, now, 7).map(u => u.user), ['a', 'b', 'c']);
    assert.equal(A.filterRecords(rs, { q: 'C2' }).length, 1);
    // (0.6.83) By an admin's answer: Phishing, Spam, Mark safe (not one a remembered answer gave by itself).
    const ans = [rec('p1', 'a1', 'flag', 'inbox', null, 0.9), rec('p2', 'a2', 'flag', 'inbox', null, 0.9), rec('p3', 'a3', 'move', 'released', null, 0.9), rec('p4', 'a4', 'flag', 'inbox', null, 0.9), rec('p5', 'a5', 'flag', 'inbox', null, 0.9)];
    Object.assign(ans[0], { markedBy: 'it.madeup@maple-schools.example', falseAlarm: false });
    Object.assign(ans[1], { markedBy: 'it.madeup@maple-schools.example', falseAlarm: false, spam: true });
    Object.assign(ans[2], { markedBy: 'it.madeup@maple-schools.example', falseAlarm: true });
    Object.assign(ans[3], { markedBy: 'it.madeup@maple-schools.example', falseAlarm: true, autoAnswered: { kind: 'remembered', at: 1 } });
    Object.assign(ans[4], { markedBy: 'it.madeup@maple-schools.example', falseAlarm: false, unclear: true });
    const keys = (a) => A.filterRecords(ans, { action: a }).map(r => r.user);
    assert.deepEqual(keys('answered-phishing'), ['p1']);
    assert.deepEqual(keys('answered-spam'), ['p2']);
    assert.deepEqual(keys('answered-safe'), ['p3']);
});

test('dashboard admins: listed addresses, or members of ADMIN_GROUP in the organization; a failed check is a no', async () => {
    const { authorizeAdmin, adminGroupCheck } = require('../src/auth/verify');
    const cfg = loadConfig({ ORG_DOMAINS: 'maple-schools.example', ADMIN_EMAILS: 'it.director@maple-schools.example', ADMIN_GROUP: 'spruce-admins@maple-schools.example', DIRECTORY_ADMIN: 'dir@maple-schools.example' });
    let t = 0; const asked = [];
    const members = new Set(['it.helpdesk@maple-schools.example', 'friend@elsewhere.example']);
    const gmail = { hasMember: async (admin, g, e) => { asked.push([admin, g, e]); if (e === 'boom@maple-schools.example') throw new Error('HTTP 500'); return members.has(e); } };
    const check = adminGroupCheck(cfg, gmail, () => t);
    assert.equal((await authorizeAdmin('it.director@maple-schools.example', cfg, check)).ok, true, 'listed: no group lookup');
    assert.equal(asked.length, 0);
    assert.equal((await authorizeAdmin('it.helpdesk@maple-schools.example', cfg, check)).ok, true, 'a member of the group');
    assert.deepEqual(asked[0], ['dir@maple-schools.example', 'spruce-admins@maple-schools.example', 'it.helpdesk@maple-schools.example']);
    assert.equal((await authorizeAdmin('teacher@maple-schools.example', cfg, check)).status, 403);
    assert.equal((await authorizeAdmin('friend@elsewhere.example', cfg, check)).status, 403, 'outside the organization: never through the group');
    assert.ok(!asked.some(a => a[2] === 'friend@elsewhere.example'));
    assert.equal((await authorizeAdmin('boom@maple-schools.example', cfg, check)).status, 503, 'a failed check lets nobody in');
    // Answers are remembered: yes for 5 minutes, no for 1.
    const n = asked.length;
    members.add('teacher@maple-schools.example'); members.delete('it.helpdesk@maple-schools.example');
    t = 30 * 1000;
    assert.equal((await authorizeAdmin('it.helpdesk@maple-schools.example', cfg, check)).ok, true);
    assert.equal((await authorizeAdmin('teacher@maple-schools.example', cfg, check)).ok, false);
    assert.equal(asked.length, n);
    t = 90 * 1000;
    assert.equal((await authorizeAdmin('teacher@maple-schools.example', cfg, check)).ok, true, 'added: in after a minute');
    t = 6 * 60 * 1000;
    assert.equal((await authorizeAdmin('it.helpdesk@maple-schools.example', cfg, check)).ok, false, 'removed: out after 5 minutes');
    // Without a group or its directory admin, the configuration is refused.
    assert.match(configProblems(loadConfig({ ROLE: 'admin', ORG_DOMAINS: 'maple-schools.example', DELEGATED_SA: 'x@p.iam.gserviceaccount.com', IAP_AUDIENCE: 'a', ADMIN_GROUP: 'g@maple-schools.example' })).join(' '), /ADMIN_GROUP needs DIRECTORY_ADMIN/);
    assert.deepEqual(configProblems(loadConfig({ ROLE: 'admin', ORG_DOMAINS: 'maple-schools.example', DELEGATED_SA: 'x@p.iam.gserviceaccount.com', IAP_AUDIENCE: 'a', ADMIN_GROUP: 'g@maple-schools.example', DIRECTORY_ADMIN: 'dir@maple-schools.example' })), []);
});

test('hasMember: nested membership from Google; an unknown address is a no, an unknown group an error', async () => {
    const { GmailClient, GoogleApiError } = require('../src/gmail/client');
    let reply;
    const urls = [];
    const fetch = async (url) => { urls.push(url); return reply; };
    const c = new GmailClient({ tokenFor: async () => 'tok' }, { fetch });
    reply = { ok: true, status: 200, json: async () => ({ isMember: true }) };
    assert.equal(await c.hasMember('dir@maple-schools.example', 'spruce-admins@maple-schools.example', 'a@maple-schools.example'), true);
    assert.equal(new URL(urls[0]).pathname, '/admin/directory/v1/groups/spruce-admins%40maple-schools.example/hasMember/a%40maple-schools.example');
    reply = { ok: false, status: 400, text: async () => 'Invalid Input: memberKey' };
    assert.equal(await c.hasMember('dir@maple-schools.example', 'spruce-admins@maple-schools.example', 'x@maple-schools.example'), false);
    reply = { ok: false, status: 404, text: async () => 'Resource Not Found: groupKey' };
    await assert.rejects(c.hasMember('dir@maple-schools.example', 'typo@maple-schools.example', 'a@maple-schools.example'), GoogleApiError);
});

test('the clickable mockup builds, and every script in it parses (its stand-in API is written inside a template string)', () => {
    const os = require('os'), path = require('path'), fs = require('fs'), vm = require('vm'), { execFileSync } = require('child_process');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spruce-mockup-'));
    try {
        const out = path.join(dir, 'mockup.html');
        execFileSync(process.execPath, [path.join(__dirname, '..', 'tools', 'build-mockup.js'), out], { encoding: 'utf8' });
        const scripts = [...fs.readFileSync(out, 'utf8').matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
        assert.ok(scripts.length >= 4, String(scripts.length));
        for (const [i, code] of scripts.entries()) assert.doesNotThrow(() => new vm.Script(code, { filename: `mockup script ${i}` }), `script ${i}`);
        assert.match(scripts.join('\n'), /case '\/api\/policy'/, 'the policy stand-in is there');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('text from emails wraps inside its card: long links, addresses and subjects have places to break', () => {
    const css = require('fs').readFileSync(require('path').join(__dirname, '..', 'public', 'app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    const rules = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(m => ({ sel: m[1].split(',').map(s => s.trim()), body: m[2] }));
    const wraps = (sel) => rules.some(r => r.sel.includes(sel) && /overflow-wrap:\s*anywhere/.test(r.body));
    // The email's page (the AI's quotes, signs found, flagged links, details), its subject and sender line,
    // alerts, Activity, and the Status and Readiness checks: all can show an email's subject, an address or a link.
    for (const sel of ['.detail', '.quote', '.signals li', 'dl.kv dd', 'h1', '.pasted-title', '.sub', '.alert', '.decision', '.events li', '.checks li']) assert.ok(wraps(sel), `${sel} lets long words break`);
    // Columns that may shrink below their longest word (otherwise the word pushes the card wider than the page).
    for (const sel of ['.signals li', 'dl.kv']) assert.ok(rules.some(r => r.sel.includes(sel) && /grid-template-columns:[^;]*minmax\(0, 1fr\)/.test(r.body)), `${sel}'s text column can shrink`);
    assert.ok(rules.some(r => r.sel.includes('.alert .grow') && /min-width:\s*0/.test(r.body)), 'an alert\'s text can shrink');
});

test('0.5.46: Help shows this version\'s own docs (only those listed, only the sections listed); About & credits has a Donate button unless turned off', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    const get = (p) => new Promise((resolve, reject) => http.get({ port: srv.address().port, path: p }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(d) })); }).on('error', reject));
    try {
        const how = await get('/api/help?doc=howitworks');
        assert.equal(how.body.title, 'How it works');
        // (0.6.269) How it works and The dashboard are their own docs (docs/HOW-IT-WORKS.md, docs/DASHBOARD.md), no longer
        // sections of the README, which is now the repository's front page.
        assert.match(how.body.markdown, /^What the service does with each email/);
        assert.match(how.body.markdown, /\nS\.P\.R\.U\.C\.E Mail Protection Service checks every new email/);
        assert.match(how.body.markdown, /## Careful by default[\s\S]*## How it decides[\s\S]*## Deploying/);
        assert.ok(!/Two repositories|## Try it|## Repository layout/.test(how.body.markdown), 'not the README\'s development parts');
        const dash = await get('/api/help?doc=dashboard');
        assert.equal(dash.body.title, 'The dashboard');
        assert.match(dash.body.markdown, /## Today[\s\S]*## Review[\s\S]*## Mail[\s\S]*## Health[\s\S]*## Settings/);
        const arch = await get('/api/help?doc=architecture');
        assert.match(arch.body.markdown, /## An email, step by step[\s\S]*## The checks[\s\S]*## What is stored where[\s\S]*## Security/);
        assert.equal((await get('/api/help?doc=settings')).body.markdown.split('\n')[0], '## Settings (environment variables)');
        for (const bad of ['../package.json', 'CLAUDE', 'secrets', '']) assert.ok([404].includes((await get(`/api/help?doc=${encodeURIComponent(bad)}`)).status) || bad === '', bad);
        assert.equal((await get('/api/settings')).body.donateButton, true);
    } finally { srv.close(); }
    assert.equal(loadConfig({ DEMO: '1', DONATE_BUTTON: 'off' }).donateButton, false);
});
