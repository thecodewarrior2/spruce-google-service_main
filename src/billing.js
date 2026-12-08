'use strict';
// (0.6.185) Health → Cloud billing: what this project costs, from Google's App Optimize API (Preview; no charge while in
// Preview). Once a day the hourly job (syncFeeds) asks for three reports on this project (0.6.186): each day's cost for the
// last 89 days (by product when Google allows it), each resource's cost over the last 30 days, and the last week's CPU and
// memory use of each resource that reports it (Cloud Run). A report takes a minute or so to prepare: it is read in the same
// run when it is ready in time, else at the next hourly run (Google keeps it for 24 hours), then deleted. Only the totals
// are kept (state/billing). Nothing about any email.
//
// The cost is gross: before committed-use and sustained-use discounts, promotional credits and education credits, so the
// invoice can be lower. Google's figures arrive within about a day. Pub/Sub, Cloud Scheduler and some others aren't
// broken out per resource by App Optimize; they are in the project's total (product left blank: "Other").
//
// Needs (deploy/install.sh, installLevel 10): the API appoptimize.googleapis.com, and for the service account App Optimize
// Admin (roles/appoptimize.admin: create, read and delete reports), Monitoring Viewer (utilization) and Cloud Hub Operator
// (roles/cloudhub.operator: billing.resourceCosts.get, the resources' costs).
const { GoogleAuth } = require('google-auth-library');

const API = 'https://appoptimize.googleapis.com/v1beta';
const DAY = 24 * 3600 * 1000;
const COST_DAYS = 89;             // Google's limit is 90 days
const EVERY_MS = 20 * 3600 * 1000; // once a day (20 hours, so a run a little early doesn't wait another hour)
const RETRY_MS = 3 * 3600 * 1000;  // after a failure
const REFRESH_MS = 10 * 60 * 1000; // the page's "Refresh now", at most this often
const PENDING_MS = 20 * 3600 * 1000; // a report not ready after this long is given up (Google keeps them 24 h)
const PLAN = 2;                    // (0.6.186) the reports asked for: a new plan asks again at once, whatever the last error

function createAppOptimize({ fetch: f = fetch, googleAuth = null } = {}) {
    let auth = googleAuth;
    async function call(path, { method = 'GET', body } = {}) {
        auth = auth || new GoogleAuth({ scopes: ['https://www.googleapis.com/auth/cloud-platform'] });
        const t = await (await auth.getClient()).getAccessToken();
        const res = await f(`${API}/${path}`, { method, headers: Object.assign({ authorization: `Bearer ${t.token || t}` }, body ? { 'content-type': 'application/json' } : {}), body: body ? JSON.stringify(body) : undefined });
        const text = await res.text();
        if (!res.ok) {
            let why = text;
            try { why = JSON.parse(text).error.message || text; } catch (e) { /* not JSON */ }
            const err = new Error(`App Optimize answered HTTP ${res.status}: ${String(why).slice(0, 900)}`);
            err.status = res.status;
            throw err;
        }
        return text ? JSON.parse(text) : {};
    }
    const base = (project) => `projects/${encodeURIComponent(project)}/locations/global`;
    return {
        // A long-running operation: { name, done }.
        createReport: (project, id, body) => call(`${base(project)}/reports?report_id=${encodeURIComponent(id)}`, { method: 'POST', body }),
        operation: (name) => call(String(name).replace(/^\/+/, '')),
        read: (project, id, pageToken) => call(`${base(project)}/reports/${encodeURIComponent(id)}:read`, { method: 'POST', body: Object.assign({ pageSize: 1000 }, pageToken ? { pageToken } : {}) }),
        deleteReport: (project, id) => call(`${base(project)}/reports/${encodeURIComponent(id)}`, { method: 'DELETE' })
    };
}

// (0.6.186) The reports' requests, each with the dimension sets to try in order: App Optimize accepts only some
// combinations (0.6.185 asked for day, product, resource and resource type together, which it refuses: HTTP 400 "Invalid
// dimension combination"). Its guide lists examples, none with a day; a refused set is followed by the next.
//   daily: each day's cost, by product when it allows (89 days).
//   resources: each resource's cost over the last 30 days (the guide's set with location and project, else product and resource).
//   usage: each resource's CPU and memory use over the last week (memory too when it allows; else CPU only).
const RESOURCE_SETS = [['location', 'product_display_name', 'project', 'resource', 'resource_type'], ['product_display_name', 'resource']];
function reportPlans(project, now) {
    const scopes = [{ project: `projects/${project}` }];
    const since = (days) => `day >= timestamp('${new Date(now - days * DAY).toISOString().slice(0, 10)}T00:00:00Z')`;
    const cpuMem = ['cpu_mean_utilization', 'cpu_p95_utilization', 'memory_mean_utilization', 'memory_p95_utilization'];
    return {
        daily: [['day', 'product_display_name'], ['day', 'project'], ['day']].map(dimensions => ({ scopes, dimensions, metrics: ['cost'], filter: since(COST_DAYS) })),
        resources: RESOURCE_SETS.map(dimensions => ({ scopes, dimensions, metrics: ['cost'], filter: since(30) })),
        usage: [cpuMem, ['cpu_mean_utilization']].flatMap(metrics => RESOURCE_SETS.map(dimensions => ({ scopes, dimensions, metrics, filter: 'hour >= now - duration("168h")' })))
    };
}
const KINDS = ['daily', 'resources', 'usage'];
// Google's refusal of a combination (dimensions or metrics), not of the request: the next set is tried.
const refusedSet = (e) => e && e.status === 400 && /invalid (dimension|metric)|combination|not supported|unsupported/i.test(String(e.message));

// A read answer's rows as objects ({ day, cost: { currency_code, units, nanos }, … }).
function rowsOf(page) {
    const cols = (page && page.columns || []).map(c => c.name);
    return (page && page.rows || []).map(r => Object.fromEntries(cols.map((c, i) => [c, Array.isArray(r) ? r[i] : (r || {})[c]])));
}
// A money value: { currency_code, units, nanos } (or camelCase) → { amount, currency }.
function moneyOf(m) {
    if (m == null) return { amount: 0, currency: '' };
    if (typeof m === 'number' || typeof m === 'string') return { amount: Number(m) || 0, currency: '' };
    const amount = (Number(m.units) || 0) + (Number(m.nanos) || 0) / 1e9;
    return { amount, currency: String(m.currency_code || m.currencyCode || '') };
}
const num = (v) => (v == null || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const round = (x) => Math.round(x * 100) / 100;

// The stored summary from the reports' rows: each day's total (and by product, when the report has it), each resource's
// cost over the last 30 days, and each resource's utilization. Only these totals are kept.
function summarize(dailyRows, resourceRows, usageRows, now) {
    const currencies = new Set();
    const days = new Map(), resources = new Map();
    for (const r of dailyRows || []) {
        const { amount, currency } = moneyOf(r.cost);
        if (currency) currencies.add(currency);
        const day = String(r.day || '').slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
        const d = days.get(day) || { day, total: 0, products: {} };
        d.total += amount;
        if ('product_display_name' in r) { const product = String(r.product_display_name || '') || 'Other'; d.products[product] = (d.products[product] || 0) + amount; }
        days.set(day, d);
    }
    for (const r of resourceRows || []) {
        const { amount, currency } = moneyOf(r.cost);
        if (currency) currencies.add(currency);
        const product = String(r.product_display_name || '') || 'Other';
        const key = String(r.resource || '') || `(${product}, not per resource)`;
        const x = resources.get(key) || { resource: key, type: String(r.resource_type || ''), product, last30: 0 };
        x.last30 += amount;
        resources.set(key, x);
    }
    const usage = (usageRows || []).map(r => ({ resource: String(r.resource || ''), type: String(r.resource_type || ''),
        cpuMean: num(r.cpu_mean_utilization), cpuP95: num(r.cpu_p95_utilization), memMean: num(r.memory_mean_utilization), memP95: num(r.memory_p95_utilization) }))
        .filter(u => u.resource && [u.cpuMean, u.cpuP95, u.memMean, u.memP95].some(v => v != null));
    return {
        at: now, currency: currencies.size === 1 ? [...currencies][0] : (currencies.size ? 'mixed' : ''),
        days: [...days.values()].sort((a, b) => a.day.localeCompare(b.day)).map(d => ({ day: d.day, total: round(d.total),
            products: Object.fromEntries(Object.entries(d.products).map(([k, v]) => [k.slice(0, 80), round(v)])) })),
        resources: [...resources.values()].map(x => ({ resource: x.resource.slice(0, 300), type: x.type.slice(0, 120), product: x.product.slice(0, 80), last30: round(x.last30) }))
            .sort((a, b) => b.last30 - a.last30).slice(0, 200),
        usage: usage.slice(0, 100)
    };
}

// A resource's short name: //run.googleapis.com/projects/p/locations/r/services/spruce-worker → spruce-worker (Cloud Run
// service); the last part of the path.
function shortName(resource) {
    const s = String(resource || '');
    if (s.startsWith('(')) return s;
    const parts = s.split('/').filter(Boolean);
    const last = parts[parts.length - 1] || s;
    // A Firestore database is named "(default)" (or its own name): said which it is.
    return parts[parts.length - 2] === 'databases' ? `${last} database` : last;
}

// What the page shows (GET /api/billing): totals for the last 7 and 30 days, this month and last month (by the report's
// days, Pacific time), the daily totals, the products and the resources of the last 30 days with their utilization.
function billingView(st, now = Date.now()) {
    const s = st || {};
    const data = s.data || null;
    const out = { at: data ? data.at : null, currency: data ? data.currency : '', lastTryAt: s.lastTryAt || null,
        // (0.6.187) "problem", not "error": the dashboard's server answers an "error" field with HTTP 400, so the page couldn't load.
        problem: s.error || null, problemAt: s.errorAt || null,
        pending: s.pending ? { startedAt: s.pending.startedAt } : null, preview: true };
    if (!data) return Object.assign(out, { days: [], totals: null, products: [], resources: [] });
    const lastDay = data.days.length ? data.days[data.days.length - 1].day : new Date(now).toISOString().slice(0, 10);
    const dayMs = (d) => Date.parse(`${d}T00:00:00Z`);
    const within = (d, n) => dayMs(lastDay) - dayMs(d) < n * DAY;
    const sum = (f) => round(data.days.filter(f).reduce((a, d) => a + d.total, 0));
    const month = lastDay.slice(0, 7);
    const prev = new Date(Date.UTC(Number(month.slice(0, 4)), Number(month.slice(5, 7)) - 2, 1)).toISOString().slice(0, 7);
    const totals = { last7: sum(d => within(d.day, 7)), last30: sum(d => within(d.day, 30)), thisMonth: sum(d => d.day.startsWith(month)),
        lastMonth: sum(d => d.day.startsWith(prev)), month, prevMonth: prev, lastDay, firstDay: data.days.length ? data.days[0].day : null };
    const products = new Map();
    for (const d of data.days) if (within(d.day, 30)) for (const [p, v] of Object.entries(d.products)) products.set(p, (products.get(p) || 0) + v);
    const usage = new Map((data.usage || []).map(u => [u.resource, u]));
    // (0.6.185 kept each resource's days; 0.6.186 its last 30 days from Google's own report)
    const resources = (data.resources || []).map(x => Object.assign({ name: shortName(x.resource), resource: x.resource, type: x.type, product: x.product,
        last30: typeof x.last30 === 'number' ? x.last30 : round(Object.entries(x.days || {}).filter(([d]) => within(d, 30)).reduce((a, [, v]) => a + v, 0)) },
        usage.has(x.resource) ? { usage: usage.get(x.resource) } : {}))
        .filter(x => x.last30 > 0 || x.usage).sort((a, b) => b.last30 - a.last30);
    // Utilization of a resource with no cost of its own in the last 30 days (a free-tier Cloud Run service): listed too.
    for (const [k, u] of usage) if (!resources.some(x => x.resource === k)) resources.push({ name: shortName(k), resource: k, type: u.type, product: '', last30: 0, usage: u });
    // By product: from the daily report when Google gave it by product, else from the resources' 30 days.
    if (!products.size) for (const x of resources) if (x.last30 > 0) products.set(x.product || 'Other', (products.get(x.product || 'Other') || 0) + x.last30);
    return Object.assign(out, {
        days: data.days.map(d => ({ day: d.day, total: d.total })), totals,
        products: [...products].map(([name, cost]) => ({ name, cost: round(cost) })).filter(p => p.cost > 0).sort((a, b) => b.cost - a.cost),
        resources
    });
}

// The step (pipeline.js syncFeeds, and the page's Refresh now): starts the three reports when due, else reads them when
// ready, within budgetMs. Returns a small note for the job's log, or null when there was nothing to do.
async function billingStep({ store, ao, project, now = Date.now(), budgetMs = 20000, force = false, sleep = (ms) => new Promise(r => setTimeout(r, ms)), log = null }) {
    if (!ao || !project) return null;
    const started = Date.now();
    const st = Object.assign({ data: null, pending: null, lastTryAt: null, lastOkAt: null, error: null, errorAt: null }, await store.getState('billing'));
    const save = () => store.setState('billing', st);
    const fail = async (e) => {
        st.error = explain(e); st.errorAt = now; st.pending = null;
        await save();
        return { error: st.error };
    };
    if (st.pending && now - st.pending.startedAt > PENDING_MS) st.pending = null;
    if (!st.pending) {
        const due = st.plan !== PLAN ? true
            : force ? !st.lastTryAt || now - st.lastTryAt >= REFRESH_MS
            : !st.lastOkAt ? !st.lastTryAt || now - st.lastTryAt >= (st.error ? RETRY_MS : 0)
            : now - st.lastOkAt >= EVERY_MS && (!st.error || now - st.lastTryAt >= RETRY_MS);
        if (!due) return null;
        st.lastTryAt = now; st.plan = PLAN;
        const stamp = new Date(now).toISOString().replace(/[^0-9]/g, '').slice(0, 14);
        const plans = reportPlans(project, now);
        const ids = {}, ops = {}, used = {};
        try {
            for (const k of KINDS) {
                let last = null;
                for (let i = 0; i < plans[k].length && !ids[k]; i++) {
                    const id = `spruce-${k}-${stamp}-${i}`;
                    try { const op = await ao.createReport(project, id, plans[k][i]); ids[k] = id; ops[k] = op && op.name ? op.name : null; used[k] = { dimensions: plans[k][i].dimensions, metrics: plans[k][i].metrics }; }
                    catch (e) { if (!refusedSet(e)) throw e; last = e; }
                }
                // The daily costs are the page; the resources and their use are a bonus when Google refuses every set.
                if (!ids[k] && k === 'daily') throw last;
                if (!ids[k] && log) log.error(`billing, ${k}: every combination refused:`, last);
            }
            st.pending = { startedAt: now, ids, ops, used };
            await save();
        } catch (e) { return fail(e); }
    }
    // Ready yet? Each operation, until the budget is spent.
    const p = st.pending;
    try {
        for (;;) {
            let ready = true;
            for (const k of Object.keys(p.ops || {})) {
                if (!p.ops[k]) continue;
                const op = await ao.operation(p.ops[k]);
                if (op && op.error) throw new Error(`the ${k} report failed: ${String(op.error.message || JSON.stringify(op.error)).slice(0, 200)}`);
                if (op && op.done) p.ops[k] = null; else ready = false;
            }
            if (ready) break;
            if (Date.now() - started + 5000 > budgetMs) { await save(); return { pending: true }; }
            await sleep(4000);
        }
        const all = async (id) => {
            const rows = [];
            let token = null, pages = 0;
            do { const page = await ao.read(project, id, token); rows.push(...rowsOf(page)); token = page.nextPageToken || null; } while (token && ++pages < 20);
            return rows;
        };
        const dailyRows = await all(p.ids.daily);
        // The resources and their use are a bonus: the costs per day still show without them.
        const optional = async (k) => { if (!p.ids[k]) return []; try { return await all(p.ids[k]); } catch (e) { if (log) log.error(`billing, ${k}:`, e); return []; } };
        const resourceRows = await optional('resources'), usageRows = await optional('usage');
        st.data = summarize(dailyRows, resourceRows, usageRows, now);
        st.pending = null; st.lastOkAt = now; st.error = null; st.errorAt = null;
        await save();
        for (const id of Object.values(p.ids)) await ao.deleteReport(project, id).catch(() => {});
        return { days: st.data.days.length, resources: st.data.resources.length };
    } catch (e) { return fail(e); }
}

// An error, said for an admin: what to do about the usual ones.
function explain(e) {
    const m = String(e && e.message || e).slice(0, 900);
    if (e && e.status === 403 && /SERVICE_DISABLED|has not been used|is disabled/i.test(m)) return `The App Optimize API isn't enabled for this project: run deploy/install.sh from Cloud Shell (0.6.185 enables it). (${m})`;
    if (e && e.status === 403) return `The service's account may not read this project's costs: run deploy/install.sh from Cloud Shell (0.6.185 grants App Optimize Admin, Monitoring Viewer and Cloud Hub Operator). (${m})`;
    if (refusedSet(e)) return `Google refused every combination of figures this version asks for (App Optimize is in Preview and changes): the next version will ask differently. (${m})`;
    if (e && e.status === 404) return `Google answered "not found": the App Optimize API (Preview) may have changed or not be available here. (${m})`;
    return m;
}

module.exports = { createAppOptimize, reportPlans, refusedSet, KINDS, rowsOf, moneyOf, summarize, shortName, billingView, billingStep, explain, COST_DAYS, EVERY_MS, REFRESH_MS };
