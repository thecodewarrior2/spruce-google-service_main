'use strict';
// (0.6.231) URLhaus: its export (about 31 MB, sent slowly) downloaded in parts across hourly runs, then its API's 1,000 newest
// every 4 hours, older than 30 days dropped, a gap downloading the export again. (0.6.240) The API every hour once anything is
// kept, a newer version of the export continued rather than started again, a gap filled in the background. Every address and
// key here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { MemoryStore } = require('../src/store/memory');
const { createFeeds } = require('../src/intel/feeds');
const { abusechFeeds, createUrlhausPull, urlhausRows, URLHAUS, URLHAUS_API_RECENT, URLHAUS_PART_BYTES } = require('../src/intel/abusech');
const E = require('../src/engine/spruce').load();

const KEY = 'MadeupKey0123456789abcdefABCDEF0123456789';
const DAY = 86400000;
const T0 = Date.parse('2026-12-11T12:00:00Z');
const stamp = (t) => new Date(t).toISOString().slice(0, 19).replace('T', ' ');
const row = (i, t) => `"${i}","${stamp(t)}","http://drop${i}.malware-host.example/inv.zip","online","${stamp(t)}","malware_download","zip","https://urlhaus.abuse.ch/url/${i}/","reporter"`;
// A made-up export of n rows, newest first, padded so it takes several parts.
const exportOf = (n, newest = T0, pad = 0) => ['# abuse.ch URLhaus Database Dump (CSV - recent URLs only)', '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter',
    ...Array.from({ length: n }, (_, i) => row(n - i, newest - i * 300000) + ' '.repeat(pad))].join('\r\n') + '\r\n';
const headersOf = (o) => ({ get: (k) => o[k.toLowerCase()] || null });

// A fake URLhaus: the export in ranges (If-Range honored), the API's newest; counts every request.
function fakeUrlhaus({ file, tag = '"v1"', api = [] }) {
    const f = { file, tag, api, asked: [], fail: 0 };
    f.request = async (url, opts = {}) => {
        const h = opts.headers || {};
        f.asked.push({ url, range: h.Range || null, ifRange: h['If-Range'] || null, key: h['Auth-Key'] || null });
        if (url === URLHAUS_API_RECENT) {
            if (h['Auth-Key'] !== KEY) return { ok: false, status: 401, headers: headersOf({}), json: async () => ({}) };
            return { ok: true, status: 200, headers: headersOf({}), json: async () => ({ query_status: 'ok', urls: f.api.slice(0, 1000) }) };
        }
        if (url !== URLHAUS(KEY)) return { ok: false, status: 401, headers: headersOf({}), text: async () => '' };
        if (f.fail > 0) { f.fail--; throw new Error('Recv failure: Connection reset by peer'); }
        const buf = Buffer.from(f.file);
        const m = /bytes=(\d+)-(\d+)/.exec(h.Range || '');
        if (!m || (h['If-Range'] && h['If-Range'] !== f.tag)) return { ok: true, status: 200, headers: headersOf({ etag: f.tag }), text: async () => buf.toString('utf8') };
        const a = Number(m[1]), b = Math.min(Number(m[2]), buf.length - 1);
        if (a >= buf.length) return { ok: false, status: 416, headers: headersOf({}), text: async () => '' };
        return { ok: true, status: 206, headers: headersOf({ etag: f.tag, 'content-range': `bytes ${a}-${b}/${buf.length}` }), text: async () => buf.subarray(a, b + 1).toString('utf8') };
    };
    return f;
}
const keyOf = () => ({ get: async () => KEY });

test('the export\'s rows: date and address; a line cut off at a part\'s end is kept for the next part', () => {
    const text = exportOf(3);
    const cut = text.length - 40;
    const a = urlhausRows(text.slice(0, cut));
    assert.equal(a.rows.length, 2);
    assert.deepEqual(a.rows[0], [stamp(T0), 'http://drop3.malware-host.example/inv.zip']);
    const b = urlhausRows(a.rest + text.slice(cut));
    assert.deepEqual(b.rows.map(r => r[1]), ['http://drop1.malware-host.example/inv.zip']);
});

test('in parts: each run fetches parts within its time, the list is saved only when complete, then the API every hour', async () => {
    let t = T0;
    const store = new MemoryStore();
    const big = exportOf(6000, T0, 600);
    assert.ok(Buffer.byteLength(big) > 1.2 * URLHAUS_PART_BYTES, 'more than one part');
    const fake = fakeUrlhaus({ file: big });
    const cfg = { abusech: true };
    const feeds = createFeeds({ http: { request: fake.request }, store, engine: E, now: () => t, log: { error() {}, warn() {} },
        extra: () => abusechFeeds({ cfg, key: keyOf(), http: { request: fake.request }, store, now: () => t, log: { warn() {} } }) });
    // The fake answers at once, so one run fetches every part it has time for: here, the whole file in one run.
    const r = await feeds.sync({ only: ['urlhaus'] });
    assert.equal(r.feeds[0].count, 6000);
    const ranges = fake.asked.filter(a => a.range).map(a => a.range);
    assert.ok(ranges.length >= 2 && ranges[0] === `bytes=0-${URLHAUS_PART_BYTES - 1}`, ranges.join(' '));
    assert.ok(fake.asked.every(a => a.ifRange === null), '(0.6.240) no If-Range: a newer version of the file is continued, not started again');
    assert.equal(await feeds.urlHit('http://drop17.malware-host.example/inv.zip'), 'URLhaus (abuse.ch)');
    // After it: the API, not the export.
    fake.asked = [];
    fake.api = [{ url: 'http://fresh1.malware-host.example/a.sh', date_added: `${stamp(T0 + 3 * 3600e3)} UTC` }, { url: 'http://drop6000.malware-host.example/inv.zip', date_added: `${stamp(T0)} UTC` }];
    t = T0 + 30 * 60e3;
    assert.equal((await feeds.sync({ only: ['urlhaus'] })).feeds[0].skipped, 'recent', 'not within the hour');
    t = T0 + 3600e3;
    const r2 = await feeds.sync({ only: ['urlhaus'] });
    assert.deepEqual(fake.asked.map(a => [a.url, a.key]), [[URLHAUS_API_RECENT, KEY]], 'only the API, with the key in its header');
    assert.equal(r2.feeds[0].count, 6001);
    assert.equal(await feeds.urlHit('http://fresh1.malware-host.example/a.sh'), 'URLhaus (abuse.ch)');
    // 31 days on: the old addresses have dropped off, the API's are kept.
    t = T0 + 31 * DAY;
    fake.api = Array.from({ length: 25 }, (_, i) => ({ url: `http://fresh2-${i}.malware-host.example/b.sh`, date_added: `${stamp(t - 3600e3 - i * 1000)} UTC` }));
    const r3 = await feeds.sync({ only: ['urlhaus'] });
    assert.equal(r3.feeds[0].count, 25, 'only the addresses added in the last 30 days');
    assert.equal(await feeds.urlHit('http://drop17.malware-host.example/inv.zip'), null);
});

test('a slow URLhaus: one part a run, shown as in progress (not a failure); a reset part is tried again; (0.6.240) a newer version of the file is continued, never mixed at the joint', async () => {
    let t = T0;
    const store = new MemoryStore();
    const fake = fakeUrlhaus({ file: exportOf(6000, T0, 1500) });
    // Each answer takes 40 s of the run's time: one part a run.
    let clock = 0;
    const realNow = Date.now;
    Date.now = () => realNow() + clock;
    try {
        const slow = async (u, o) => { clock += 40000; return fake.request(u, o); };
        const cfg = { abusech: true };
        const feeds = createFeeds({ http: { request: slow }, store, engine: E, now: () => t, log: { error() {}, warn() {} },
            extra: () => abusechFeeds({ cfg, key: keyOf(), http: { request: slow }, store, now: () => t, log: { warn() {} } }) });
        const r1 = await feeds.sync({ only: ['urlhaus'] });
        assert.equal(r1.feeds[0].skipped, 'in progress');
        assert.match(r1.feeds[0].note, /downloading in parts: 3\.0 of \d+\.\d MB/);
        let st = (await feeds.status()).find(l => l.id === 'urlhaus');
        assert.equal(st.missed, null, 'not shown as missed');
        assert.match(st.progress, /downloading in parts/);
        assert.equal(fake.asked.length, 1);
        // An hour later (not once a day): the next part. A connection reset: tried again the next hour, not a failure.
        t += 3600e3; fake.fail = 1;
        const r2 = await feeds.sync({ only: ['urlhaus'] });
        assert.equal(r2.feeds[0].skipped, 'in progress');
        assert.match(r2.feeds[0].note, /a part failed \(Recv failure: Connection reset by peer\), tried again next hour/);
        t += 3600e3;
        await feeds.sync({ only: ['urlhaus'] });
        assert.equal(fake.asked.filter(a => a.range).pop().range, `bytes=${URLHAUS_PART_BYTES}-${2 * URLHAUS_PART_BYTES - 1}`, 'the part that failed, again');
        // abuse.ch replaces the file (new addresses on top): the next part comes from the new version, from the same place.
        fake.tag = '"v2"'; fake.file = exportOf(6100, T0 + 3600e3, 1500);
        t += 3600e3;
        await feeds.sync({ only: ['urlhaus'] });
        assert.deepEqual(fake.asked.slice(-1).map(a => [a.range, a.ifRange]), [[`bytes=${2 * URLHAUS_PART_BYTES}-${3 * URLHAUS_PART_BYTES - 1}`, null]]);
        for (let i = 0; i < 10; i++) { t += 3600e3; const r = await feeds.sync({ only: ['urlhaus'] }); if (r.feeds[0].count != null) break; }
        st = (await feeds.status()).find(l => l.id === 'urlhaus');
        assert.equal(st.progress, null);
        const ranges = fake.asked.filter(a => a.range).map(a => Number(/bytes=(\d+)/.exec(a.range)[1]));
        assert.ok(ranges.every((x, i) => i === 0 || x > ranges[i - 1] || ranges[i - 1] === x), 'never started again from the first part');
        // Every row of both versions is whole: none made of two halves at the joint. The new file's top 100 (above where
        // the download had got to) aren't in this copy: the API brings the newest.
        const kept = (await store.getBlob('feed_urlhaus'));
        const lines = require('zlib').gunzipSync(kept.bytes).toString('utf8').split('\n').filter(Boolean);
        assert.ok(lines.every(l => /^(https?:\/\/)?drop\d+\.malware-host\.example\/inv\.zip$/.test(l)), lines.find(l => !/drop\d+\.malware-host\.example\/inv\.zip$/.test(l)));
        assert.ok(st.count >= 5990 && st.count <= 6000, `about the first file's rows, each once (${st.count})`);
    } finally { Date.now = realNow; }
});

test('(0.6.240) a gap (the API\'s 1,000 newest don\'t reach back to the newest kept): the API\'s are kept at once, the export fills the gap', async () => {
    let t = T0;
    const store = new MemoryStore();
    const fake = fakeUrlhaus({ file: exportOf(50, T0) });
    const pull = createUrlhausPull({ http: { request: fake.request }, key: keyOf(), store, now: () => t, log: { warn() {} } });
    assert.equal((await pull.pull()).split('\n').length, 50);
    assert.equal((await pull.state()).phase, 'api');
    t = T0 + 4 * 3600e3;
    fake.api = Array.from({ length: 1000 }, (_, i) => ({ url: `http://burst${i}.malware-host.example/x`, date_added: `${stamp(T0 + 3 * 3600e3 - i * 1000)} UTC` }));
    fake.asked = [];
    fake.file = exportOf(60, T0 + 3 * 3600e3);
    const text = await pull.pull();
    assert.deepEqual(fake.asked.map(a => a.url === URLHAUS_API_RECENT ? 'api' : 'export'), ['api', 'export']);
    assert.equal(text.split('\n').length, 1060, 'the API\'s 1,000 and the export\'s 60 (its first 50 already kept)');
    const st = await pull.state();
    assert.equal(st.phase, 'api');
    assert.equal(st.refill, null);
});

test('(0.6.240) a slow export during a gap: the list stays current from the API every hour while the export fills in', async () => {
    let t = T0;
    const store = new MemoryStore();
    const fake = fakeUrlhaus({ file: exportOf(20, T0) });
    let clock = 0;
    const realNow = Date.now;
    Date.now = () => realNow() + clock;
    try {
        const pull = createUrlhausPull({ http: { request: async (u, o) => { if (u !== URLHAUS_API_RECENT) clock += 40000; return fake.request(u, o); } }, key: keyOf(), store, now: () => t, log: { warn() {} } });
        // (a small first file: whole in one part)
        assert.equal((await pull.pull()).split('\n').length, 20);
        // What 0.6.231 left behind: an export download in parts not finished, with addresses kept.
        fake.file = exportOf(6000, T0 + 3600e3, 1500);
        await store.setState('urlhausPull', Object.assign(await pull.state(), { phase: 'full', file: { got: 0, total: null, tag: null, rest: '' } }));
        assert.equal(await pull.pending(), true);
        fake.api = [{ url: 'http://fresh1.malware-host.example/a.sh', date_added: `${stamp(T0 + 2 * 3600e3)} UTC` }];
        t = T0 + 3 * 3600e3;
        fake.asked = [];
        const text = await pull.pull();
        assert.ok(text.split('\n').includes('http://fresh1.malware-host.example/a.sh'), 'the API\'s newest, at once');
        assert.deepEqual(fake.asked.map(a => a.url === URLHAUS_API_RECENT ? 'api' : 'export'), ['api', 'export'], 'the API, then one part');
        let st = await pull.state();
        assert.equal(st.phase, 'api');
        assert.ok(st.refill, 'the export is still to be read');
        assert.equal(await pull.pending(), true, 'continued every hour');
        for (let i = 0; i < 20 && (await pull.state()).refill; i++) { t += 3600e3; fake.api = [{ url: `http://fresh-h${i}.malware-host.example/a.sh`, date_added: `${stamp(t - 60e3)} UTC` }]; await pull.pull(); }
        st = await pull.state();
        assert.equal(st.refill, null, 'the export read whole');
        const all = (await pull.pull()).split('\n');
        assert.ok(all.includes('http://drop5999.malware-host.example/inv.zip') && all.includes('http://fresh-h0.malware-host.example/a.sh'));
    } finally { Date.now = realNow; }
});

test('URLhaus rate-limits a part (HTTP 429): not asked again for 73 hours', async () => {
    let t = T0;
    const store = new MemoryStore();
    const limited = async () => ({ ok: false, status: 429, headers: headersOf({}), text: async () => 'Too many requests' });
    const feeds = createFeeds({ http: { request: limited }, store, engine: E, now: () => t, log: { error() {}, warn() {} },
        extra: () => abusechFeeds({ cfg: { abusech: true }, key: keyOf(), http: { request: limited }, store, now: () => t, log: { warn() {} } }) });
    const r = await feeds.sync({ only: ['urlhaus'] });
    assert.match(r.feeds[0].error, /rate limited; not asked again until/);
    t += 72 * 3600e3;
    assert.equal((await feeds.sync({ force: true, only: ['urlhaus'] })).feeds[0].skipped, 'rate limit hold');
});
