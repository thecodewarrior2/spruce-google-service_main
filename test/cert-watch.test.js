'use strict';
// 0.6.162: Settings → Policy → Certificate logs (src/intel/certlog.js; CERT_WATCH, off by default): crt.sh's public search of the
// Certificate Transparency logs, asked once a day per label, as a second source for the look-alike watch. A domain whose own
// name imitates yours joins its list ("found in certificate logs"), with the same alert and the same sign in mail. Every
// domain here is made up; crt.sh and DNS are answered by fakes.
const test = require('node:test');
const assert = require('node:assert');
const CL = require('../src/intel/certlog');
const { MemoryStore } = require('../src/store/memory');
const { Service, policyValue } = require('../src/pipeline');
const { loadConfig } = require('../src/config');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example';
const DAY = 24 * 3600 * 1000, HOUR = 3600 * 1000;
const silent = { error() {}, warn() {} };
const T0 = Date.UTC(2026, 11, 5, 9);
const iso = (ms) => new Date(ms).toISOString().slice(0, 19);
// crt.sh's rows, as its JSON gives them (name_value: the names, one a line).
const row = (names, issuedMs) => ({ issuer_name: 'C=US, O=Madeup CA, CN=R1', common_name: names[0], name_value: names.join('\n'), not_before: iso(issuedMs), not_after: iso(issuedMs + 90 * DAY), id: 1 });
const ROWS = [
    row(['maple-schools-payroll.example', 'www.maple-schools-payroll.example'], T0 - 2 * DAY),      // a look-alike, issued 2 days ago
    row(['*.login.maple-schools-hr.example'], T0 - 60 * DAY),                                       // a look-alike (wildcard, a subdomain), 60 days old
    row(['maple-schools.vendor-madeup.example'], T0 - DAY),                                         // a vendor's site for you: never
    row(['maplesyrup-madeup.example'], T0 - DAY),                                                   // an unrelated name
    row([ORG, `portal.${ORG}`], T0 - DAY),                                                          // your own
    row(['maple-schoo1s.example'], T0 - 3 * DAY),                                                   // one small change (1 for l)
    row(['maple-schools.example.web.app'], T0 - DAY)                                                // your name under a shared platform
];

test('the search: the labels asked (none too short), the query, the rows read', async () => {
    assert.deepEqual(CL.labelsOf(E, [ORG, 'students.maple-schools.example']), [{ label: 'maple-schools', of: ORG }, { label: 'mapleschools', of: ORG }]);
    assert.deepEqual(CL.labelsOf(E, ['abc.example']), [], 'shorter than 5 letters: never asked');
    assert.equal(CL.searchUrl('maple-schools'), 'https://crt.sh/?q=%25maple-schools%25&output=json&exclude=expired');
    const asked = [];
    const http = { request: async (url, o) => { asked.push([url, o.headers['user-agent']]); return { ok: true, status: 200, text: async () => JSON.stringify(ROWS.slice(0, 2)) }; } };
    const rows = await CL.search(http, 'maple-schools');
    assert.deepEqual(asked, [['https://crt.sh/?q=%25maple-schools%25&output=json&exclude=expired', CL.UA]], 'one request, only the label');
    assert.ok(!/maple|school/i.test(CL.UA), 'a User-Agent that names no one');
    assert.deepEqual(rows[0].names.slice(0, 2), ['maple-schools-payroll.example', 'www.maple-schools-payroll.example']);
    assert.equal(rows[0].issued, Date.parse(`${iso(T0 - 2 * DAY)}Z`));
    await assert.rejects(CL.search({ request: async () => ({ ok: false, status: 502 }) }, 'maple-schools'), /HTTP 502/);
    await assert.rejects(CL.search({ request: async () => ({ ok: true, status: 200, text: async () => '<html>busy</html>' }) }, 'maple-schools'), /not JSON/);
});

test('what counts: a domain whose own name has yours or is one change from it; never a vendor\'s site for you, your own, or an unrelated name', () => {
    const rows = ROWS.map(r => ({ names: r.name_value.split('\n'), issued: Date.parse(`${r.not_before}Z`) }));
    const hits = CL.lookalikesIn(E, rows, [ORG]);
    assert.deepEqual([...hits.keys()].sort(), ['maple-schoo1s.example', 'maple-schools-hr.example', 'maple-schools-payroll.example']);
    assert.deepEqual(hits.get('maple-schools-hr.example').names, ['login.maple-schools-hr.example']);
    assert.equal(hits.get('maple-schools-payroll.example').issued, T0 - 2 * DAY);
});

function setup(env = {}, { rows = ROWS, fail = false } = {}) {
    let now = T0;
    const searched = [], dnsAsked = [];
    const intel = {
        certLog: { search: async (label) => { searched.push(label); if (fail) throw new Error('crt.sh: HTTP 502'); return rows.map(r => ({ names: r.name_value.split('\n'), issued: Date.parse(`${r.not_before}Z`) })); } },
        dnsCheck: async (d) => { dnsAsked.push(d); return d === 'maple-schoo1s.example' ? { exists: false } : { exists: true, mx: true, web: true }; },
        rdap: { ageDays: async () => null }
    };
    const store = new MemoryStore();
    const cfg = loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, ALERT_EMAIL: `it@${ORG}` }, env));
    const svc = new Service({ cfg, store, gmail: {}, intel, now: () => now, log: silent });
    return { svc, store, searched, dnsAsked, clock: { add: (ms) => { now += ms; } } };
}

test('the setting: off by default (nothing asked), its own policy value, needs the look-alike watch, a settings file never turns it on', async () => {
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}` }).certWatch, false, 'off by default');
    assert.equal(loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}`, CERT_WATCH: 'true' }).certWatch, true);
    assert.equal(policyValue('certWatch', 'on', {}), true);
    assert.throws(() => policyValue('certWatch', 'maybe', {}), /Certificate logs is on or off/);
    const off = setup();
    assert.equal(await off.svc.certWatchStep(), null);
    assert.deepEqual(off.searched, [], 'off: crt.sh never asked');
    const noWatch = setup({ CERT_WATCH: 'true', LOOKALIKE_WATCH: 'false' });
    assert.equal(await noWatch.svc.certWatchStep(), null, 'the look-alike watch off: nothing');
    assert.deepEqual(noWatch.searched, []);
    const { GATED } = require('../src/settings-backup');
    assert.match(GATED.certWatch(true, false), /Policy page/);
    assert.equal(GATED.certWatch(false, true), null);
});

test('a daily query: new look-alikes join the watch\'s list ("found in certificate logs"), alerted as the DNS watch\'s are, and count the same in mail', async () => {
    const t = setup({ CERT_WATCH: 'true' });
    // The DNS watch already lists one of them (there before the watch): it only gets the note.
    await t.store.setState('lookalikeWatch', { cursor: 0, passes: 1, baselineDone: true, found: { 'maple-schools-hr.example': { domain: 'maple-schools-hr.example', first: T0 - 30 * DAY, last: T0, mx: true, web: true, ageDays: 400, status: 'baseline', gone: null } } });
    const r = await t.svc.certWatchStep();
    assert.deepEqual(t.searched, ['maple-schools'], 'one label a run');
    assert.deepEqual(r, { label: 'maple-schools', certificates: ROWS.length, matched: 3, added: 1, newly: 1 });
    const w = await t.store.getState('lookalikeWatch');
    const pay = w.found['maple-schools-payroll.example'];
    assert.equal(pay.status, 'new', 'its certificate was issued 2 days ago');
    assert.equal(pay.source, 'ct');
    assert.deepEqual(pay.ct.names, ['maple-schools-payroll.example', 'www.maple-schools-payroll.example']);
    assert.equal(w.found['maple-schools-hr.example'].status, 'baseline', 'the DNS watch\'s entry keeps its status');
    assert.ok(w.found['maple-schools-hr.example'].ct, 'and gets the note');
    assert.equal(w.found['maple-schools-hr.example'].source, undefined);
    assert.equal(w.found['maple-schoo1s.example'], undefined, 'DNS says it doesn\'t exist (any more): left out');
    assert.ok(!w.found['maple-schools.vendor-madeup.example'] && !w.found['vendor-madeup.example'] && !w.found['maplesyrup-madeup.example'] && !w.found['web.app']);
    const alerts = (await t.store.listEvents(0)).filter(e => e.kind === 'lookalike');
    assert.equal(alerts.length, 1);
    assert.match(alerts[0].text, /^A domain that imitates yours was registered: maple-schools-payroll\.example \(mail servers: yes; a website: yes; found in certificate logs: a certificate issued 2 days ago for maple-schools-payroll\.example\)\. .*Settings → Look-alikes/);
    // The same sign in mail as a DNS-found look-alike (the judging code is the same: only the list grew).
    const map = await t.svc.lookalikeMap();
    assert.equal(map.get('maple-schools-payroll.example'), 'strong');
    const facts = await readMessage(Buffer.from(['From: "Payroll" <payroll@maple-schools-payroll.example>', `To: a@${ORG}`, 'Subject: Direct deposit update', 'Message-ID: <ct1@madeup.example>',
        'Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass header.from=maple-schools-payroll.example', 'Content-Type: text/plain', '', 'Please confirm your direct deposit details by Friday.'].join('\r\n')));
    const res = await analyze(facts, { mailbox: `a@${ORG}`, orgDomains: [ORG], lookalikes: map });
    assert.ok(res.signals.some(s => s.kind === 'watched-lookalike-sender' && s.weight === 5));
    // Within the hour: nothing asked; the next hour, the next label; then nothing until a day after the round began.
    t.clock.add(10 * 60 * 1000);
    assert.deepEqual(await t.svc.certWatchStep(), { idle: true });
    t.clock.add(HOUR);
    const r2 = await t.svc.certWatchStep();
    assert.equal(r2.label, 'mapleschools');
    assert.equal(r2.newly, 0, 'nothing new the second time');
    t.clock.add(HOUR);
    assert.deepEqual(await t.svc.certWatchStep(), { idle: true });
    assert.deepEqual(t.searched, ['maple-schools', 'mapleschools']);
    t.clock.add(DAY);
    await t.svc.certWatchStep();
    assert.deepEqual(t.searched, ['maple-schools', 'mapleschools', 'maple-schools']);
    assert.equal((await t.store.listEvents(0)).filter(e => e.kind === 'lookalike').length, 1, 'no second alert for the same domain');
    const c = await t.store.getState('certWatch');
    assert.equal(c.error, null);
    assert.equal(c.found, 2);
});

test('an old certificate is listed as there before (a small sign, no alert); a failure is kept and tried again the next hour', async () => {
    const old = setup({ CERT_WATCH: 'true' }, { rows: [row(['maple-schools-benefits.example'], T0 - 200 * DAY)] });
    await old.svc.certWatchStep();
    const e = (await old.store.getState('lookalikeWatch')).found['maple-schools-benefits.example'];
    assert.equal(e.status, 'baseline');
    assert.equal((await old.store.listEvents(0)).filter(x => x.kind === 'lookalike').length, 0);
    const f = setup({ CERT_WATCH: 'true' }, { fail: true });
    assert.deepEqual(await f.svc.certWatchStep(), { failed: 'crt.sh: HTTP 502' });
    assert.equal((await f.store.getState('certWatch')).error, 'crt.sh: HTTP 502');
    assert.deepEqual(await f.svc.certWatchStep(), { idle: true }, 'not again within the hour');
    f.clock.add(HOUR);
    await f.svc.certWatchStep();
    assert.deepEqual(f.searched, ['maple-schools', 'maple-schools'], 'the same label again');
    // A domain name too short to search: never asked, said why.
    const s = setup({ CERT_WATCH: 'true', ORG_DOMAINS: 'abc.example', PILOT_USERS: 'a@abc.example', ALERT_EMAIL: 'it@abc.example' });
    assert.deepEqual(await s.svc.certWatchStep(), { skipped: 'short' });
    assert.deepEqual(s.searched, []);
});
