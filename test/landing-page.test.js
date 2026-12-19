'use strict';
// 0.6.161: Settings → Policy → Landing page (src/intel/landing.js): the page a followed link ends on, read once as text, never
// run, for a few yes/no facts; its signs weigh 0 (measured, not counted). And the facts recorded for a future AI input format
// (aiFacts5, src/context-facts.js), on the record and in the retraining export. Every page, site, person and address here is
// made up; the pages are served by a local test server.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const L = require('../src/intel/landing');
const { createFollower } = require('../src/intel/follow');
const CF = require('../src/context-facts');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { loadConfig } = require('../src/config');
const { Service, policyValue } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { hashOf } = require('../src/recheck');
const training = require('../src/training');
const nearCopy = require('../src/near-copy');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', PAT = `pat.fakewell@${ORG}`, LEE = `lee.samplefield@${ORG}`;
const DAY = 24 * 60 * 60 * 1000;

// The made-up pages, by host.
const PAGES = {
    // A sign-in page under Microsoft's name on a site that isn't Microsoft's, its form sending elsewhere, with a picture, a script,
    // a frame and a style sheet the service must never fetch.
    'docs.office-check-madeup.example': `<!doctype html><html><head><title>Sign in to your Microsoft account</title><link rel="stylesheet" href="/style.css">
        <script src="/app.js"></script></head><body><img src="/logo.png" alt="Microsoft"><iframe src="/frame.html"></iframe>
        <form action="https://collect.other-madeup.example/save" method="post"><input type="email" name="loginfmt" placeholder="Email, phone, or Skype">
        <input type="password" name="passwd"><input type="submit" value="Sign in"></form><a href="/next">Next</a></body></html>`,
    // The brand's own sign-in page, on its own domain (xero.com isn't one of the big brands Follow links never follows).
    'my.xero.com': `<html><head><title>Login | Xero Accounting Software</title></head><body><form action="/identity/login" method="post">
        <input type="email" name="Username"><input type="password" name="Password"><button>Log in</button></form></body></html>`,
    // A parked domain.
    'parked-madeup.example': '<html><head><title>parked-madeup.example is for sale</title></head><body><h1>Buy this domain</h1><p>This domain may be for sale.</p></body></html>',
    // A sign-in form naming no brand, sending to another site.
    'mailbox-madeup.example': `<html><head><title>Mailbox upgrade</title><meta http-equiv="refresh" content="300;url=https://elsewhere-madeup.example/"></head><body>
        <p>Verify your account to keep your mailbox.</p><form action="//harvest-madeup.example/p.php"><input name="email"><input type="password" name="pw"></form></body></html>`,
    // A plain page.
    'plain-madeup.example': '<html><head><title>Field trip menu</title></head><body><p>Lunch is included.</p></body></html>'
};

// A local server for the made-up hosts (the Host header picks the page). It records every request it gets.
async function pageServer() {
    const seen = [];
    let sent = 0;
    const server = http.createServer((req, res) => {
        const host = String(req.headers.host || '').split(':')[0];
        seen.push({ host, path: req.url, method: req.method, cookie: req.headers.cookie || '', ua: req.headers['user-agent'] || '', referer: req.headers.referer || '' });
        if (host === 'huge-madeup.example') {   // far beyond the cap: the read stops at it
            res.writeHead(200, { 'content-type': 'text/html' });
            const chunk = `<p>${'x'.repeat(16 * 1024)}</p>`;
            const more = () => { while (sent < 8 * L.LANDING_MAX) { sent += chunk.length; if (!res.write(chunk)) return res.once('drain', more); } res.end(); };
            res.on('error', () => {});
            return more();
        }
        if (host === 'slow-madeup.example') { res.writeHead(200, { 'content-type': 'text/html' }); res.write('<html><title>Sign in'); return; }   // never ends
        if (host === 'file-madeup.example') { res.writeHead(200, { 'content-type': 'application/pdf' }); return res.end('%PDF-1.4 <input type=password>'); }
        if (host === 'gone-madeup.example') { res.writeHead(404, { 'content-type': 'text/html' }); return res.end('<title>404 Not Found</title>'); }
        const page = PAGES[host];
        if (!page) { res.writeHead(404); return res.end(); }
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'set-cookie': 'session=madeup123; Path=/' });
        res.end(page);
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    // (the test's own server: the made-up hosts resolve to it here only; the service's own lookup refuses private addresses)
    const lookup = (host, opts, cb) => (opts && opts.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4));
    const get = (url, o = {}) => { const u = new URL(url); u.protocol = 'http:'; u.port = String(port); return L.fetchPage(u.href, Object.assign({ lookup }, o)); };
    return { seen, get, port, close: () => new Promise(r => { server.closeAllConnections && server.closeAllConnections(); server.close(r); }), sent: () => sent };
}
const follower = () => createFollower({ engine: E, request: async () => { throw new Error('not used here'); }, log: { warn() {} } });
const WHO = { orgDomains: [ORG], senderDomain: 'sender-madeup.example', verified: true };

test('the page read: a fake brand sign-in page, the brand\'s own page, a parked page, a form sending elsewhere; nothing else fetched, no cookies kept', async () => {
    const srv = await pageServer();
    let reads = 0;
    const r = L.createLandingReader({ engine: E, follower: follower(), store: new MemoryStore(), get: srv.get, log: { warn() {} }, onRead: () => { reads++; } });
    try {
        const fake = await r.read('https://docs.office-check-madeup.example/shared/view?utm_source=mail&hint=pat.fakewell%40maple-schools.example', WHO);
        assert.deepEqual(Object.assign({}, fake, { from: undefined }), { host: 'docs.office-check-madeup.example', status: 200, password: true, formElsewhere: true, brand: 'Microsoft', brandOwner: 'no', signIn: true, redirect: false, parked: false, captcha: false, pasteCommand: false, from: undefined });
        const own = await r.read('https://my.xero.com/app/files', WHO);
        assert.equal(own.brand, 'Xero'); assert.equal(own.brandOwner, 'yes'); assert.equal(own.password, true); assert.equal(own.formElsewhere, false, 'its form posts to its own site');
        const parked = await r.read('https://parked-madeup.example/', WHO);
        assert.deepEqual([parked.parked, parked.password, parked.signIn, parked.brand, parked.brandOwner], [true, false, false, '', '']);
        const elsewhere = await r.read('https://mailbox-madeup.example/upgrade', WHO);
        assert.deepEqual([elsewhere.signIn, elsewhere.formElsewhere, elsewhere.brand, elsewhere.redirect], [true, true, '', true]);
        const plain = await r.read('https://plain-madeup.example/menu', WHO);
        assert.deepEqual([plain.password, plain.signIn, plain.formElsewhere, plain.parked, plain.redirect], [false, false, false, false, false]);
        // Read again (another copy of the campaign, another query): the answer kept, no second request.
        const again = await r.read('https://docs.office-check-madeup.example/shared/view?other=1', WHO);
        assert.equal(again.from, 'cache');
        assert.equal(reads, 5, 'five pages read from the network (Health counts them)');
        // What the sites saw: one GET a page, no cookie (the one set was never kept), no Referer, the fixed User-Agent; no picture,
        // script, frame, style sheet or link on a page was ever fetched; no tracking code or email address sent.
        assert.equal(srv.seen.length, 5, JSON.stringify(srv.seen));
        assert.ok(srv.seen.every(s => s.method === 'GET' && !s.cookie && !s.referer && s.ua === L.UA), JSON.stringify(srv.seen));
        assert.ok(!/maple|\bpat\b|fakewell|spruce|district/i.test(L.UA), 'the User-Agent names no one');
        assert.ok(!srv.seen.some(s => /logo|app\.js|style|frame|next/.test(s.path)), 'nothing else on the page');
        assert.equal(srv.seen[0].path, '/shared/view', 'no tracking code, no reader\'s address');
        // Nothing of the page's text is kept: only the answers.
        const kept = JSON.stringify([fake, own, parked, elsewhere]);
        assert.ok(!/Sign in to your|Buy this domain|Mailbox upgrade|Accounting Software/.test(kept));
    } finally { await srv.close(); }
});

test('the limits: a page past the size cap is cut there, a slow page gives up, anything not a web page is closed at its headers, an error page is counted as one', async () => {
    const srv = await pageServer();
    try {
        assert.equal(L.LANDING_MAX, 512 * 1024); assert.equal(L.PAGE_MS, 5000);
        const big = await srv.get('https://huge-madeup.example/');
        assert.equal(big.html.length, L.LANDING_MAX); assert.equal(big.truncated, true);
        const t0 = Date.now();
        await assert.rejects(srv.get('https://slow-madeup.example/', { timeoutMs: 400 }), /no answer in time/);
        assert.ok(Date.now() - t0 < 3000, 'gave up at its time limit');
        const file = await srv.get('https://file-madeup.example/');
        assert.deepEqual(file, { status: 200 }, 'not a web page: never read');
        const r = L.createLandingReader({ engine: E, follower: follower(), get: srv.get, log: { warn() {} } });
        const gone = await r.read('https://gone-madeup.example/x', WHO);
        assert.deepEqual([gone.status, gone.parked, gone.password], [404, true, false]);
        // A slow page through the reader: no answer, remembered as a failure (not asked again for a while).
        const slow = L.createLandingReader({ engine: E, follower: follower(), get: (u) => srv.get(u, { timeoutMs: 300 }), log: { warn() {} } });
        assert.equal(await slow.read('https://slow-madeup.example/a', WHO), null);
        assert.equal(await slow.read('https://slow-madeup.example/a', WHO), null);
        assert.equal(slow.stats.failed, 1, 'asked once');
    } finally { await srv.close(); }
});

test('never read: a private address, a link Follow links refuses, another port, an address written as numbers', async () => {
    // The service's own lookup: a host that resolves to a private address is refused as the connection is made.
    const priv = L.createLandingReader({ engine: E, follower: follower(), resolve: (h, o, cb) => cb(null, [{ address: '10.0.0.5', family: 4 }]), log: { warn() {} } });
    assert.equal(await priv.read('https://inside-madeup.example/files/view', WHO), null);
    assert.equal(priv.stats.failed, 1);
    await assert.rejects(L.fetchPage('http://inside-madeup.example/', { lookup: require('../src/intel/follow').checkedLookup((h, o, cb) => cb(null, [{ address: '169.254.169.254', family: 4 }])) }), /private address/);
    let asked = 0;
    const r = L.createLandingReader({ engine: E, follower: follower(), get: async () => { asked++; return { status: 200, html: '' }; }, log: { warn() {} } });
    for (const u of ['https://madeup-news.example/unsubscribe?u=1234567890abcdef', 'https://madeup-news.example/reset-password?token=a8f3k2m9q7w1z5x0c4v6b8n2', 'http://madeup.example:8080/x',
        'https://203.0.113.9/login', `https://portal.${ORG}/x`, 'https://sender-madeup.example/account', 'ftp://madeup.example/x', 'https://user:pw@madeup.example/', 'https://madeup.example/to/pat%40maple-schools.example'])
        assert.equal(await r.read(u, WHO), null, u);
    assert.equal(asked, 0, 'nothing requested');
    assert.equal(L.sendable('https://a-madeup.example/p?email=x%40y.example&utm_source=z&k=1#frag'), 'https://a-madeup.example/p?k=1');
});

// An outside email with one link, and an inside one.
let n = 0;
const raw = ({ to = PAT, from = 'notices@sender-madeup.example', dmarc = 'pass', link = 'https://go-madeup.example/abc', subject = 'Shared document' } = {}) => Buffer.from([
    `From: "Notices" <${from}>`, `To: ${to}`, `Subject: ${subject}`, `Message-ID: <l${++n}@madeup.example>`,
    `Authentication-Results: mx.google.com; spf=${dmarc === 'pass' ? 'pass' : 'fail'}; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/html', '', `<p>A document was shared with you. Open it to review.</p><p><a href="${link}">Open document</a></p>`].join('\r\n'));
const FAKE_PAGE = { host: 'docs.office-check-madeup.example', status: 200, password: true, formElsewhere: true, brand: 'Microsoft', brandOwner: 'no', signIn: true, redirect: false, parked: false };
// A follower (as pipeline.js linkFollower gives analyze) whose link leads to the fake sign-in page, and a landing reader that
// counts what it is asked.
function fakeFollow({ landing = true } = {}) {
    const asked = [];
    const f = { mode: 'all', PER_EMAIL: 5, eligible: () => true, follow: async (u) => ({ final: 'https://docs.office-check-madeup.example/shared', hops: ['go-madeup.example'] }) };
    if (landing) f.landing = { PER_EMAIL: 3, read: async (u) => { asked.push(u); return Object.assign({ from: 'network' }, FAKE_PAGE); } };
    return { f, asked };
}

test('analyze: the landing signs weigh 0 and change no verdict; nothing read for inside mail, Trusted senders, or without the setting', async () => {
    const facts = await readMessage(raw());
    const ctx = { mailbox: PAT, orgDomains: [ORG] };
    const off = fakeFollow({ landing: false });
    const without = await analyze(facts, Object.assign({}, ctx, { follow: off.f }));
    const on = fakeFollow();
    const withIt = await analyze(facts, Object.assign({}, ctx, { follow: on.f }));
    assert.deepEqual(on.asked, ['https://docs.office-check-madeup.example/shared'], 'the followed link\'s destination, once');
    const signs = withIt.signals.filter(s => /^landing-/.test(s.kind));
    assert.deepEqual(signs.map(s => [s.kind, s.weight]), [['landing-password-not-brand', 0], ['landing-signin-form-elsewhere', 0]]);
    assert.match(signs[0].text, /asks for a password under Microsoft's name, but docs\.office-check-madeup\.example isn't Microsoft's site .* Not counted yet: being measured\./);
    assert.deepEqual([withIt.status, withIt.score, withIt.strong, withIt.confirmedBy], [without.status, without.score, without.strong, without.confirmedBy], 'the same verdict');
    assert.deepEqual(withIt.signals.filter(s => !/^landing-/.test(s.kind)), without.signals);
    assert.deepEqual(withIt.aiFacts5.landing, [FAKE_PAGE]);
    assert.equal(without.aiFacts5.landing, null, 'no page read');
    assert.equal(without.aiFacts5.senderMx, null, 'not looked up yet');
    // Inside mail (your domain, Gmail confirming it) and Trusted senders: nothing read.
    const inside = fakeFollow();
    await analyze(await readMessage(raw({ from: `office@${ORG}` })), Object.assign({}, ctx, { follow: inside.f }));
    const trusted = fakeFollow();
    await analyze(facts, Object.assign({}, ctx, { follow: trusted.f, trusted: true }));
    assert.deepEqual([inside.asked.length, trusted.asked.length], [0, 0]);
    // A link Follow links doesn't follow is never read either.
    const refused = fakeFollow();
    refused.f.eligible = () => false;
    await analyze(facts, Object.assign({}, ctx, { follow: refused.f }));
    assert.equal(refused.asked.length, 0);
    // A measured sign never decides whether a Mark safe carries to a near copy.
    assert.deepEqual(nearCopy.signKindsOf(withIt.signals), nearCopy.signKindsOf(without.signals));
});

test('the setting: off by default, its own policy value, and the reader only with Follow links on', async () => {
    const base = { STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'monitor' };
    const mk = (env) => new Service({ cfg: loadConfig(Object.assign({}, base, env)), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    assert.equal(loadConfig(base).landingPage, false, 'off by default');
    assert.equal(loadConfig(Object.assign({}, base, { LANDING_PAGE: 'true' })).landingPage, true);
    assert.equal(policyValue('landingPage', 'on', {}), true);
    assert.throws(() => policyValue('landingPage', 'maybe', {}), /Landing page is on or off/);
    assert.equal(mk({ FOLLOW_LINKS: 'all' }).linkFollower().landing, undefined, 'off: no page is read');
    assert.equal(mk({ LANDING_PAGE: 'true' }).linkFollower(), null, 'Follow links off: nothing is followed or read');
    const on = mk({ FOLLOW_LINKS: 'all', LANDING_PAGE: 'true' }).linkFollower();
    assert.equal(typeof on.landing.read, 'function');
    assert.equal(on.landing.PER_EMAIL, 3);
    // A settings file never turns it on (the Policy page asks for the agreement).
    const { GATED } = require('../src/settings-backup');
    assert.match(GATED.landingPage(true, false), /Policy page/);
    assert.equal(GATED.landingPage(false, true), null, 'turning it off by a file is fine');
});

test('the pipeline: aiFacts5 on the record (landing, route, link sites new to the organization), the same decision, the export carries it', async (t) => {
    const was = E.model.analyze;
    E.model.analyze = async () => ({ probability: 0.97, reasons: [], model: 'phish-tiny', version: 'test' });
    t.after(() => { E.model.analyze = was; });
    let now = Date.UTC(2026, 11, 5, 15);
    const raws = new Map();
    const gmail = {
        raw: async (u, id) => ({ id, threadId: 't', labelIds: ['INBOX'], internalDate: now, raw: raws.get(`${u}|${id}`) }),
        threadInfo: async () => ({ size: 1, readerWrote: false }), labelId: async (u, l) => `L_${l}`, modify: async () => ({})
    };
    const run = async (env, intel) => {
        const store = new MemoryStore();
        // An earlier email to the organization linked to known-madeup.example (the re-check index holds its link site's hash).
        await store.markSeen(LEE, 'earlier', { ix: [`d${hashOf('known-madeup.example')}`], rx: now - DAY });
        const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `${PAT},${LEE}`, MODE: 'monitor' }, env)), store, gmail, intel, log: { error() {}, warn() {} }, now: () => now });
        const id = `m${++n}`;
        const text = raw({ link: 'https://go-madeup.example/abc' }).toString().replace('</a></p>', '</a> <a href="https://known-madeup.example/agenda">Agenda</a></p>');
        raws.set(`${PAT}|${id}`, Buffer.from(text));
        await svc.judge(PAT, { id, threadId: 't', labelIds: ['INBOX'], internalDate: now }, await readMessage(raws.get(`${PAT}|${id}`)));
        return { svc, rec: (await store.listRecords({ sinceMs: 0 }))[0] };
    };
    const reads = [];
    const intelOn = {
        follower: { PER_EMAIL: 5, eligible: () => true, follow: async (u) => (/go-madeup/.test(u) ? { final: 'https://docs.office-check-madeup.example/shared', hops: ['go-madeup.example'] } : null) },
        landing: { PER_EMAIL: 3, read: async (u) => { reads.push(u); return /office-check/.test(u) ? Object.assign({ from: 'network' }, FAKE_PAGE) : null; } }
    };
    const off = await run({}, intelOn);
    assert.equal(reads.length, 0, 'the setting off: nothing read');
    const on = await run({ FOLLOW_LINKS: 'all', LANDING_PAGE: 'true' }, intelOn);
    assert.ok(reads.length >= 1);
    assert.ok(off.rec && on.rec, 'both recorded');
    assert.deepEqual([on.rec.action, on.rec.score, on.rec.status, on.rec.trigger], [off.rec.action, off.rec.score, off.rec.status, off.rec.trigger], 'the same decision');
    assert.deepEqual(on.rec.signals.filter(s => /^landing-/.test(s.kind)).map(s => s.weight), [0, 0]);
    const f5 = on.rec.aiFacts5;
    assert.deepEqual(f5.landing, [FAKE_PAGE]);
    assert.equal(f5.senderMx, null);
    assert.deepEqual(f5.linkSitesNew.sort((a, b) => (a.site < b.site ? -1 : 1)), [{ site: 'known-madeup.example', first: false }, { site: 'office-check-madeup.example', first: true }]
        .concat(f5.linkSitesNew.some(s => s.site === 'go-madeup.example') ? [{ site: 'go-madeup.example', first: true }] : []).sort((a, b) => (a.site < b.site ? -1 : 1)));
    assert.equal(off.rec.aiFacts5.landing, null);
    assert.ok(!JSON.stringify(f5).includes('Sign in'), 'no text of the page');
    // The export, as on arrival (no page is read for it).
    await on.svc.setTrainingExport(true, `it.madeup@${ORG}`);
    await on.svc.mark(on.rec.key, false, `it.madeup@${ORG}`);
    const before = reads.length;
    const out = await on.svc.trainingExport({ by: `it.madeup@${ORG}` });
    assert.equal(out.rows.length, 1);
    assert.deepEqual(out.rows[0].facts.aiFacts5.landing, [FAKE_PAGE]);
    assert.equal(reads.length, before, 'the export reads no page');
    assert.deepEqual(training.problems(out.rows[0]).filter(p => /aiFacts5/.test(p)), []);
});

test('aiFacts5: only known keys; the export replaces your domains and keeps a listed server only from a list that allows training', () => {
    const x = CF.cleanFacts5({ landing: [Object.assign({}, FAKE_PAGE, { title: 'Sign in', text: 'secret' }), { host: 'bad host!' }], route: { unrelatedServer: true, resentCopy: false, oldSignature: false, serverListed: true, listedTrainable: false },
        linkSitesNew: [{ site: `files.${ORG}`, first: false }, { site: 'x', first: 'yes' }], senderMx: 'maybe', extra: 1 });
    assert.deepEqual(Object.keys(x), ['landing', 'route', 'linkSitesNew', 'senderMx', 'history', 'selfName', 'dmarcUsual', 'gapSigns']);
    assert.equal(x.history, null, '(0.6.245) no history given: none');
    assert.equal(x.selfName, null);
    assert.deepEqual(x.landing, [FAKE_PAGE], 'no title or text, no bad host');
    assert.equal(x.senderMx, null);
    const exp = CF.cleanFacts5(x, { forExport: true, mapHost: (h) => h.replace(ORG, '[OUR-DOMAIN]') });
    assert.equal(exp.route.serverListed, null, 'only Spamhaus, abuse.ch or Lumu had it: unknown in the export');
    assert.equal(exp.route.listedTrainable, undefined);
    assert.deepEqual(exp.linkSitesNew, [{ site: 'files.[OUR-DOMAIN]', first: false }]);
    const listed = CF.facts5Of({ routeServer: { ip: '203.0.113.10' }, routeFound: ['Spamhaus ZEN (SBL)', 'OpenPhish'], signals: [{ kind: 'route-resent-copy' }] });
    assert.deepEqual(listed.route, { unrelatedServer: false, resentCopy: true, oldSignature: false, serverListed: true, listedTrainable: true });
    assert.equal(CF.cleanFacts5(listed, { forExport: true }).route.serverListed, true);
    assert.equal(CF.facts5Of({ routeServer: { ip: '203.0.113.10' }, inside: true }).route, null, 'nothing for mail from inside');
    // The facts go to the export through deidentify.
    const row = training.deidentify({ subject: 'Hi', senderAddress: 'a@sender-madeup.example', bodyText: 'Hello', aiFacts5: x }, { mailbox: PAT, orgDomains: [ORG], label: 1 });
    assert.deepEqual(row.aiFacts5.linkSitesNew, [{ site: 'files.[OUR-DOMAIN]', first: false }]);
});

test('the export\'s extra.route: a listed delivering server only when a list whose terms allow training has it', () => {
    const base = { subject: 'Hi', senderAddress: 'a@sender-madeup.example', bodyText: 'Hello', extra: { route: ['route-server-listed', 'route-resent-copy'] } };
    const out = (more) => training.deidentify(Object.assign({}, base, more), { mailbox: PAT, orgDomains: [ORG], label: 1 }).extra.route;
    assert.deepEqual(out({ routeListed: ['Spamhaus ZEN (SBL)', 'ThreatFox', 'Lumu'] }), ['route-resent-copy'], 'Spamhaus, abuse.ch and Lumu alone: left out');
    assert.deepEqual(out({}), ['route-resent-copy'], 'unknown which list: left out');
    assert.deepEqual(out({ routeListed: ['Spamhaus ZEN (SBL)', 'OpenPhish'] }), ['route-server-listed', 'route-resent-copy']);
    assert.deepEqual(out({ aiFacts5: { route: { listedTrainable: true } } }), ['route-server-listed', 'route-resent-copy']);
    const only = training.deidentify(Object.assign({}, base, { extra: { route: ['route-server-listed'] }, routeListed: ['URLhaus'] }), { mailbox: PAT, orgDomains: [ORG], label: 1 });
    assert.equal(only.extra.route, undefined, 'nothing left: no route');
    assert.equal(only.routeListed, undefined, 'the lists\' names are never exported');
});

// 0.6.163: the sign-in exception (the maintainer's decision, "Read only"). An address Follow links refuses only for its sign-in
// words (login, signin, verify, auth…) may be read by the landing reader, read-only: without its query string and fragment,
// never when its path looks like it carries a one-time code, one GET, no redirect followed. Every other refusal still applies.
const RANDOM32 = 'AbC123xYz789QwE456rTy012uIo345pZ';

test('sign-in addresses: a fake brand sign-in page at /login read and flagged; /verify read without its query; nothing else fetched', async () => {
    const srv = await pageServer();
    let followed = 0;
    const f = createFollower({ engine: E, request: async () => { followed++; throw new Error('never asked'); }, log: { warn() {} } });
    const r = L.createLandingReader({ engine: E, follower: f, store: new MemoryStore(), get: srv.get, log: { warn() {} } });
    try {
        const page = await r.read('https://docs.office-check-madeup.example/login?client=madeup&session=k2m9q7#step2', WHO);
        assert.deepEqual(Object.assign({}, page, { from: undefined }), { host: 'docs.office-check-madeup.example', status: 200, password: true, formElsewhere: true, brand: 'Microsoft', brandOwner: 'no', signIn: true, redirect: false, parked: false, captcha: false, pasteCommand: false, signInWordsException: true, from: undefined });
        const verify = await r.read('https://plain-madeup.example/verify?token=abc', WHO);
        assert.equal(verify.signInWordsException, true);
        assert.deepEqual(srv.seen.map(s => [s.host, s.path, s.method]), [['docs.office-check-madeup.example', '/login', 'GET'], ['plain-madeup.example', '/verify', 'GET']], 'the server sees no query, no fragment');
        assert.ok(srv.seen.every(s => !s.cookie && !s.referer && s.ua === L.UA));
        // Read again with another query: the answer kept, no second request.
        assert.equal((await r.read('https://plain-madeup.example/verify?token=other', WHO)).from, 'cache');
        assert.equal(srv.seen.length, 2);
        // A page read normally (not a sign-in address) carries no exception.
        const plain = await r.read('https://plain-madeup.example/menu', WHO);
        assert.equal(plain.signInWordsException, undefined);
        // Follow links itself still never follows them.
        assert.equal(await f.follow('https://docs.office-check-madeup.example/login?client=madeup', '', Object.assign({ mode: 'all' }, WHO)), null);
        assert.equal(followed, 0);
    } finally { await srv.close(); }
});

test('sign-in addresses: a token-like path is never read (a random segment, a magic link, a JWT, a reset, an OAuth callback); the other refusals still apply', async () => {
    let asked = 0;
    const f = createFollower({ engine: E, request: async () => { throw new Error('never asked'); }, log: { warn() {} } });
    const r = L.createLandingReader({ engine: E, follower: f, get: async () => { asked++; return { status: 200, html: '' }; }, log: { warn() {} } });
    const never = [
        `https://plain-madeup.example/reset/${RANDOM32}`,
        `https://plain-madeup.example/login/${RANDOM32}`,
        `https://plain-madeup.example/verify/${'a8f3k2m9q7w1z5x0c4v6b8n2'}`,
        'https://plain-madeup.example/magic-link/abc',
        'https://plain-madeup.example/login/magic/abc',
        'https://plain-madeup.example/signin/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYWRldXAifQ.c2lnbmF0dXJlbWFkZXVw',
        'https://plain-madeup.example/auth/callback/482913',
        'https://plain-madeup.example/login/authorize/client7731',
        'https://plain-madeup.example/verify/one-time/code',
        'https://plain-madeup.example/login/confirm',
        'https://plain-madeup.example/login/invite/team',
        'https://plain-madeup.example/login-reset',
        'https://plain-madeup.example/login/token/x',
        'https://plain-madeup.example/verify-otp',
        'https://plain-madeup.example/unsubscribe/login',
        // the other refusals, unchanged: your own domain, an address written as numbers, a big brand's site, a verified
        // sender's own site, a mailing service's click tracking, another port, an email address in the path
        `https://portal.${ORG}/login`, 'https://203.0.113.9/login', 'https://www.microsoft.com/login', 'https://sender-madeup.example/login',
        `https://${[...(E.builtinTrackers || [])].find(d => !(E.publicShorteners || []).includes(d))}/login`,
        'http://plain-madeup.example:8080/login', 'https://plain-madeup.example/login/pat%40maple-schools.example'
    ];
    for (const u of never) assert.equal(await r.read(u, WHO), null, u);
    assert.equal(asked, 0, 'nothing requested');
    // What follow.js says of them: only the sign-in words are split out; everything else is refused as before.
    const all = Object.assign({ mode: 'all' }, WHO);
    assert.equal(f.refusal('https://plain-madeup.example/login', '', all), 'sign-in-words');
    assert.equal(f.refusal('https://login.plain-madeup.example/', '', all), 'sign-in-words');
    assert.equal(f.refusal('https://plain-madeup.example/page', 'Sign in', all), 'sign-in-words');
    assert.equal(f.refusal('https://plain-madeup.example/page', 'Reset your password', all), 'refused');
    assert.equal(f.refusal('https://plain-madeup.example/page?token=abc', '', all), 'refused', 'a token with no sign-in word');
    assert.equal(f.refusal(`https://portal.${ORG}/login`, '', all), 'refused');
    assert.equal(f.refusal('https://plain-madeup.example/login', '', Object.assign({}, all, { mode: 'short' })), 'refused', 'short mode: not a short link');
    assert.equal(f.refusal('https://plain-madeup.example/menu', '', all), null);
    for (const u of ['https://plain-madeup.example/login', 'https://plain-madeup.example/verify?token=abc', 'https://plain-madeup.example/page?token=abc'])
        assert.equal(f.eligible(u, '', all), false, u);
    assert.equal(L.tokenLikePath('/account/sign-on/welcome-back-page'), false, 'a word-like slug');
    assert.equal(L.signInAddress('https://plain-madeup.example/verify?token=abc#x'), 'https://plain-madeup.example/verify');
});

test('sign-in addresses: a redirect is not followed, only its target\'s host recorded', async () => {
    const seen = [];
    const server = http.createServer((req, res) => { seen.push(`${req.headers.host.split(':')[0]}${req.url}`); res.writeHead(302, { location: 'https://next-madeup.example/home?k=1', 'content-type': 'text/html' }); res.end('<a href="https://next-madeup.example/home">moved</a>'); });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const lookup = (host, opts, cb) => (opts && opts.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4));
    const get = (url) => { const u = new URL(url); u.protocol = 'http:'; u.port = String(port); return L.fetchPage(u.href, { lookup }); };
    try {
        const r = L.createLandingReader({ engine: E, follower: follower(), get, log: { warn() {} } });
        const p = await r.read('https://hop-madeup.example/signin?next=abc', WHO);
        assert.deepEqual([p.status, p.redirect, p.redirectHost, p.signInWordsException], [302, true, 'next-madeup.example', true]);
        assert.deepEqual(seen, ['hop-madeup.example/signin'], 'one request, the redirect not followed');
        assert.ok(!JSON.stringify(p).includes('/home'), 'the target\'s host only');
    } finally { server.closeAllConnections && server.closeAllConnections(); await new Promise(r => server.close(r)); }
});

test('sign-in addresses in analyze: a link Follow links refused at its first step for its sign-in words is read as such; weight 0, the same verdict', async () => {
    const srv = await pageServer();
    try {
        const base = { STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'monitor', FOLLOW_LINKS: 'all' };
        let followed = 0;
        const mk = (env) => {
            const f = createFollower({ engine: E, request: async () => { followed++; throw new Error('never asked'); }, log: { warn() {} } });
            const landing = L.createLandingReader({ engine: E, follower: f, get: srv.get, log: { warn() {} } });
            return new Service({ cfg: loadConfig(Object.assign({}, base, env)), store: new MemoryStore(), gmail: {}, intel: { follower: f, landing }, log: { error() {}, warn() {} } });
        };
        const facts = await readMessage(raw({ link: 'https://docs.office-check-madeup.example/login?session=k2m9q7&user=pat.fakewell%40maple-schools.example' }));
        const ctx = { mailbox: PAT, orgDomains: [ORG] };
        const without = await analyze(facts, Object.assign({}, ctx, { follow: mk({}).linkFollower() }));
        assert.equal(without.aiFacts5.landing, null, 'Landing page off: nothing read');
        assert.equal(srv.seen.length, 0);
        const withIt = await analyze(facts, Object.assign({}, ctx, { follow: mk({ LANDING_PAGE: 'true' }).linkFollower() }));
        assert.deepEqual(srv.seen.map(s => [s.host, s.path]), [['docs.office-check-madeup.example', '/login']], 'its own address, without the query (nor the reader\'s address)');
        assert.equal(followed, 0, 'Follow links followed nothing');
        assert.deepEqual(withIt.aiFacts5.landing, [Object.assign({}, FAKE_PAGE, { signInWordsException: true })]);
        assert.deepEqual(withIt.signals.filter(s => /^landing-/.test(s.kind)).map(s => [s.kind, s.weight]), [['landing-password-not-brand', 0], ['landing-signin-form-elsewhere', 0]]);
        assert.deepEqual([withIt.status, withIt.score, withIt.strong, withIt.confirmedBy], [without.status, without.score, without.strong, without.confirmedBy], 'the same verdict');
        assert.deepEqual(withIt.signals.filter(s => !/^landing-/.test(s.kind)), without.signals);
        // A one-time link (a reset) in the same place is never read.
        const reset = await analyze(await readMessage(raw({ link: 'https://docs.office-check-madeup.example/reset-password?token=a8f3k2' })), Object.assign({}, ctx, { follow: mk({ LANDING_PAGE: 'true' }).linkFollower() }));
        assert.equal((reset.aiFacts5.landing || []).length, 0);
        assert.equal(srv.seen.length, 1);
        // On the record, not in the export.
        assert.equal(CF.cleanFacts5({ landing: withIt.aiFacts5.landing }).landing[0].signInWordsException, true);
        assert.equal(CF.cleanFacts5({ landing: withIt.aiFacts5.landing }, { forExport: true }).landing[0].signInWordsException, undefined);
    } finally { await srv.close(); }
});
