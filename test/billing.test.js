'use strict';
// 0.6.185: Health → Cloud billing (src/billing.js): the project's costs from Google's App Optimize API, once a day.
// 0.6.186: the dimension sets Google accepts, tried in order (it refused 0.6.185's day + product + resource + resource type).
// Google's API is a stand-in here; every project, resource and figure is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const B = require('../src/billing');
const { MemoryStore } = require('../src/store/memory');
const { createApp } = require('../src/server');
const { loadConfig } = require('../src/config');
const { buildDemo } = require('../src/demo/seed');
const { Service } = require('../src/pipeline');

const DAY = 864e5, NOW = Date.parse('2026-12-08T15:00:00Z');
const money = (v) => ({ currency_code: 'USD', units: String(Math.floor(v)), nanos: Math.round((v % 1) * 1e9) });
const RUN = '//run.googleapis.com/projects/madeup-proj/locations/us-central1/services/spruce-worker';

// A stand-in for App Optimize. Like Google, it accepts only some combinations (refused: HTTP 400 "Invalid dimension
// combination"); `accept` decides. Reports are ready after `readyAfter` operation polls; read answers in pages of 10 rows.
const REAL_ACCEPTS = (b) => {
    const d = b.dimensions.join(',');
    if (b.metrics.includes('cost')) return ['day,project', 'product_display_name,resource'].includes(d);
    return d === 'location,product_display_name,project,resource,resource_type' && !b.metrics.some(m => m.startsWith('memory'));
};
function fakeAo({ readyAfter = 1, dailyRows = [], resourceRows = [], usageRows = [], fail = null, accept = REAL_ACCEPTS } = {}) {
    const calls = [], polls = {}, made = {};
    const page = (rows, token) => {
        const cols = rows.length ? Object.keys(rows[0]) : ['cost'];
        const start = token ? Number(token) : 0;
        return { columns: cols.map(name => ({ name, type: 'STRING' })), rows: rows.slice(start, start + 10).map(r => cols.map(c => r[c])), nextPageToken: start + 10 < rows.length ? String(start + 10) : undefined };
    };
    return { calls, made,
        createReport: async (project, id, body) => {
            calls.push(['create', project, id]);
            if (fail) throw fail;
            if (!accept(body)) throw Object.assign(new Error(`App Optimize answered HTTP 400: Invalid dimension combination: {${body.dimensions.join(', ')}} Allowed dimension combinations: {application, resource}`), { status: 400 });
            made[id] = body; return { name: `projects/${project}/locations/global/operations/op-${id}`, done: false };
        },
        operation: async (name) => { calls.push(['op', name]); polls[name] = (polls[name] || 0) + 1; return { name, done: polls[name] >= readyAfter }; },
        read: async (project, id, token) => { calls.push(['read', id, token || null]);
            return page(/daily/.test(id) ? dailyRows : /resources/.test(id) ? resourceRows : usageRows, token); },
        deleteReport: async (project, id) => { calls.push(['delete', id]); } };
}
// Google's rows for the sets it accepted: each day (by project), each resource's 30 days, the worker's use.
const dailyRows = [];
for (let i = 40; i >= 1; i--) dailyRows.push({ day: new Date(NOW - i * DAY).toISOString().slice(0, 10), project: 'projects/madeup-proj', cost: money(0.6) });
const resourceRows = [{ product_display_name: 'Cloud Run', resource: RUN, cost: money(15) }, { product_display_name: '', resource: '', cost: money(3) }];
const usageRows = [{ location: 'us-central1', product_display_name: 'Cloud Run', project: 'projects/madeup-proj', resource: RUN, resource_type: 'run.googleapis.com/Service', cpu_mean_utilization: 0.2, cpu_p95_utilization: 0.7 }];

test('the requests: this project only; each report\'s sets in order, the guide\'s first; 89 days, 30 days, a week', () => {
    const p = B.reportPlans('madeup-proj', NOW);
    assert.deepEqual(B.KINDS, ['daily', 'resources', 'usage']);
    for (const k of B.KINDS) for (const b of p[k]) assert.deepEqual(b.scopes, [{ project: 'projects/madeup-proj' }]);
    assert.deepEqual(p.daily.map(b => b.dimensions), [['day', 'product_display_name'], ['day', 'project'], ['day']]);
    assert.equal(p.daily[0].filter, `day >= timestamp('${new Date(NOW - 89 * DAY).toISOString().slice(0, 10)}T00:00:00Z')`);
    assert.deepEqual(p.resources.map(b => b.dimensions), [['location', 'product_display_name', 'project', 'resource', 'resource_type'], ['product_display_name', 'resource']]);
    assert.equal(p.resources[0].filter, `day >= timestamp('${new Date(NOW - 30 * DAY).toISOString().slice(0, 10)}T00:00:00Z')`);
    assert.ok(p.usage.every(b => /168h/.test(b.filter)));
    assert.deepEqual(p.usage.map(b => b.metrics.length), [4, 4, 1, 1], 'CPU and memory first, then CPU alone');
    assert.ok(!p.daily.concat(p.resources).some(b => b.dimensions.includes('day') && b.dimensions.includes('resource')), '0.6.185\'s refused set is never asked again');
    assert.ok(B.refusedSet(Object.assign(new Error('App Optimize answered HTTP 400: Invalid dimension combination: {day}'), { status: 400 })));
    assert.ok(!B.refusedSet(Object.assign(new Error('Permission denied'), { status: 403 })));
    assert.deepEqual(B.moneyOf({ currency_code: 'USD', units: '106', nanos: 321590000 }), { amount: 106.32159, currency: 'USD' });
    assert.deepEqual(B.moneyOf({ currencyCode: 'EUR', units: 0, nanos: 5e8 }), { amount: 0.5, currency: 'EUR' });
    assert.equal(B.shortName(RUN), 'spruce-worker');
    assert.equal(B.shortName('//firestore.googleapis.com/projects/madeup-proj/databases/(default)'), '(default) database');
});

test('the client: Google\'s REST paths, the token, report_id; errors carry the status', async () => {
    const seen = [];
    const f = async (url, init) => { seen.push({ url, method: init.method, auth: init.headers.authorization, body: init.body });
        return /bad/.test(url) ? { ok: false, status: 403, text: async () => JSON.stringify({ error: { message: 'Permission denied' } }) } : { ok: true, status: 200, text: async () => '{"done":true}' }; };
    const ao = B.createAppOptimize({ fetch: f, googleAuth: { getClient: async () => ({ getAccessToken: async () => ({ token: 'tok' }) }) } });
    await ao.createReport('madeup-proj', 'spruce-cost-1', { metrics: ['cost'] });
    await ao.read('madeup-proj', 'spruce-cost-1', 'p2');
    await ao.deleteReport('madeup-proj', 'spruce-cost-1');
    assert.deepEqual(seen.map(x => [x.method, x.url]), [
        ['POST', 'https://appoptimize.googleapis.com/v1beta/projects/madeup-proj/locations/global/reports?report_id=spruce-cost-1'],
        ['POST', 'https://appoptimize.googleapis.com/v1beta/projects/madeup-proj/locations/global/reports/spruce-cost-1:read'],
        ['DELETE', 'https://appoptimize.googleapis.com/v1beta/projects/madeup-proj/locations/global/reports/spruce-cost-1']]);
    assert.equal(seen[0].auth, 'Bearer tok');
    assert.deepEqual(JSON.parse(seen[1].body), { pageSize: 1000, pageToken: 'p2' });
    await assert.rejects(ao.read('madeup-proj', 'bad'), (e) => e.status === 403 && /Permission denied/.test(e.message));
    assert.match(B.explain(Object.assign(new Error('Permission denied'), { status: 403 })), /install\.sh.*Cloud Hub Operator/);
    assert.match(B.explain(Object.assign(new Error('App Optimize API has not been used in project 1 before or it is disabled'), { status: 403 })), /isn't enabled/);
});

test('the step: refused sets skipped, asked once a day, read when ready (the same run or the next), totals kept, reports deleted', async () => {
    const store = new MemoryStore();
    const ao = fakeAo({ readyAfter: 3, dailyRows, resourceRows, usageRows });
    const sleep = async () => {};
    // The first run: each report asked for with the first set Google accepts; not ready within a tiny budget.
    let r = await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW, budgetMs: 1, sleep });
    assert.deepEqual(r, { pending: true });
    assert.deepEqual(Object.values(ao.made).map(b => [b.dimensions.join(','), b.metrics.length]),
        [['day,project', 1], ['product_display_name,resource', 1], ['location,product_display_name,project,resource,resource_type', 1]]);
    let st = await store.getState('billing');
    assert.equal(st.error, null);
    assert.deepEqual(st.pending.used.daily.dimensions, ['day', 'project']);
    // The next run: ready; every page read; summary kept; the three reports deleted.
    r = await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW + 3600e3, budgetMs: 60000, sleep });
    assert.deepEqual(r, { days: 40, resources: 2 });
    assert.equal(ao.calls.filter(c => c[0] === 'read').length, 4 + 1 + 1);
    assert.equal(ao.calls.filter(c => c[0] === 'delete').length, 3);
    st = await store.getState('billing');
    assert.equal(st.pending, null); assert.equal(st.error, null);
    assert.equal(st.data.currency, 'USD');
    assert.deepEqual(st.data.days[0], { day: new Date(NOW - 40 * DAY).toISOString().slice(0, 10), total: 0.6, products: {} });
    assert.ok(!JSON.stringify(st.data).includes('"cost"'), 'only totals are kept, not Google\'s rows');
    // Not again within the day; again after 20 hours.
    assert.equal(await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW + 5 * 3600e3, sleep }), null);
    r = await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW + 3600e3 + B.EVERY_MS, budgetMs: 60000, sleep });
    assert.ok(r && r.days === 40);
    // Refresh now: at most every 10 minutes.
    const t = NOW + 3600e3 + B.EVERY_MS;
    assert.equal(await B.billingStep({ store, ao, project: 'madeup-proj', now: t + 60e3, force: true, sleep }), null);
    assert.ok(await B.billingStep({ store, ao, project: 'madeup-proj', now: t + B.REFRESH_MS, force: true, budgetMs: 60000, sleep }));
    // Without a project or the API: nothing.
    assert.equal(await B.billingStep({ store, ao: null, project: 'madeup-proj', now: NOW }), null);
    assert.equal(await B.billingStep({ store, ao, project: '', now: NOW }), null);
});

test('Google refusing every set: the daily costs are the page (an error that quotes Google); resources and use only a bonus', async () => {
    let store = new MemoryStore();
    let r = await B.billingStep({ store, ao: fakeAo({ accept: () => false }), project: 'madeup-proj', now: NOW });
    assert.match(r.error, /refused every combination.*Invalid dimension combination: \{day\}.*Allowed dimension combinations/);
    store = new MemoryStore();
    const ao = fakeAo({ dailyRows, accept: (b) => b.dimensions.includes('day') });
    r = await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW, budgetMs: 60000, sleep: async () => {} });
    assert.deepEqual(r, { days: 40, resources: 0 });
    const v = B.billingView(await store.getState('billing'), NOW);
    assert.equal(v.totals.last30, 18); assert.deepEqual(v.resources, []);
});

test('0.6.185\'s refusal is asked again at once after the update (a new plan), not 3 hours later; other refusals wait 3 hours', async () => {
    const store = new MemoryStore();
    await store.setState('billing', { data: null, pending: null, lastTryAt: NOW - 60e3, lastOkAt: null, error: 'App Optimize answered HTTP 400: Invalid dimension combination', errorAt: NOW - 60e3 });
    const ao = fakeAo({ dailyRows, resourceRows, usageRows });
    assert.deepEqual(await B.billingStep({ store, ao, project: 'madeup-proj', now: NOW, budgetMs: 60000, sleep: async () => {} }), { days: 40, resources: 2 }, 'asked and read at once');
    assert.equal((await store.getState('billing')).error, null);
    const s2 = new MemoryStore();
    const no = fakeAo({ fail: Object.assign(new Error('App Optimize answered HTTP 403: Permission denied'), { status: 403 }) });
    const r = await B.billingStep({ store: s2, ao: no, project: 'madeup-proj', now: NOW });
    assert.match(r.error, /install\.sh/);
    assert.equal(await B.billingStep({ store: s2, ao: no, project: 'madeup-proj', now: NOW + 3600e3 }), null);
    assert.ok(await B.billingStep({ store: s2, ao: no, project: 'madeup-proj', now: NOW + 3 * 3600e3 }));
    const v = B.billingView(await s2.getState('billing'), NOW);
    assert.equal(v.totals, null); assert.match(v.problem, /install\.sh/); assert.equal(v.error, undefined, 'never "error": the server would answer 400');
});

test('the view: 7 and 30 days, this month and last, products (from the resources when the days have none), resources with their use', async () => {
    const st = { data: B.summarize(dailyRows, resourceRows, usageRows, NOW), lastOkAt: NOW };
    const v = B.billingView(st, NOW);
    assert.equal(v.currency, 'USD');
    assert.equal(v.totals.last7, 4.2); assert.equal(v.totals.last30, 18);
    assert.equal(v.totals.month, '2026-12'); assert.equal(v.totals.prevMonth, '2026-11');
    assert.equal(v.totals.thisMonth, 4.2); assert.equal(v.totals.lastMonth, 18);
    assert.deepEqual(v.products, [{ name: 'Cloud Run', cost: 15 }, { name: 'Other', cost: 3 }]);
    assert.equal(v.resources[0].name, 'spruce-worker');
    assert.equal(v.resources[0].last30, 15);
    assert.equal(v.resources[0].usage.cpuP95, 0.7);
    assert.equal(v.resources[0].usage.memMean, null, 'no memory figure: Google gave CPU only');
    assert.equal(v.days.length, 40);
    // By product from the days, when Google gave them by product.
    const byDay = [{ day: '2026-12-01', product_display_name: 'Cloud Firestore', cost: money(2) }, { day: '2026-12-01', product_display_name: '', cost: money(1) }];
    assert.deepEqual(B.billingView({ data: B.summarize(byDay, [], [], NOW) }, NOW).products, [{ name: 'Cloud Firestore', cost: 2 }, { name: 'Other', cost: 1 }]);
    // 0.6.185's stored resources (each day's cost) still read.
    const old = { data: { at: NOW, currency: 'USD', days: [{ day: '2026-12-07', total: 1, products: {} }], resources: [{ resource: RUN, type: '', product: 'Cloud Run', days: { '2026-12-07': 1 } }], usage: [] } };
    assert.equal(B.billingView(old, NOW).resources[0].last30, 1);
    assert.deepEqual(B.billingView(null, NOW).resources, []);
});

test('the dashboard: GET /api/billing (demo figures), Refresh now asks nothing of Google in demo mode, moderators refused', async () => {
    const cfg = loadConfig({ DEMO: '1', ORG_DOMAINS: 'maple-schools.example' });
    const { store } = await buildDemo({ cfg, now: Date.now() });
    const service = new Service({ cfg, store, gmail: { labelId: async () => 'L', modify: async () => ({}) } });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
        const d = await (await fetch(`${base}/api/billing`)).json();
        assert.equal(d.currency, 'USD');
        assert.ok(d.totals.last30 > 0 && d.days.length >= 80);
        assert.equal(d.resources[0].name, 'spruce-worker', 'the costliest first');
        assert.ok(d.resources.some(r => r.usage));
        // (0.6.187) A stored refusal from Google: the page still loads (200), and says it.
        const keep = await store.getState('billing');
        await store.setState('billing', Object.assign({}, keep, { error: 'App Optimize answered HTTP 400: Invalid dimension combination', errorAt: Date.now() }));
        const withProblem = await fetch(`${base}/api/billing`);
        assert.equal(withProblem.status, 200);
        assert.match((await withProblem.json()).problem, /Invalid dimension combination/);
        await store.setState('billing', keep);
        const r = await (await fetch(`${base}/api/billing/refresh`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: '{}' })).json();
        assert.equal(r.demo, true);
    } finally { await new Promise(r => srv.close(r)); }
    const { MODERATOR_ROUTES } = require('../src/server');
    assert.ok(!MODERATOR_ROUTES.has('GET /api/billing') && !MODERATOR_ROUTES.has('POST /api/billing/refresh'), 'Health is for admins');
});
