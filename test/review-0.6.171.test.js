'use strict';
// 0.6.171: the findings of a review of the code changed since 0.6.108 (landing pages, following links, DMARC exceptions,
// near-copy answers, outside services' answers). Every address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const E = require('../src/engine/spruce').load();
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { parsePage, PARSE_MS } = require('../src/intel/landing');
const { createFollower } = require('../src/intel/follow');
const { createHttp } = require('../src/intel/http');
const nearCopy = require('../src/near-copy');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const MAILBOX = `rowan.testwood@${ORG}`;
const svc = () => new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: MAILBOX }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
const timed = (fn) => { const t0 = Date.now(); const r = fn(); return { r, ms: Date.now() - t0 }; };

test('a landing page nested thousands of tags deep is read within its time budget (it took 65 s)', () => {
    const { ms } = timed(() => parsePage('<b>x'.repeat(128 * 1024), 'https://deep.example/', E));
    assert.ok(ms < PARSE_MS + 1500, `took ${ms} ms`);
    const { ms: ms2 } = timed(() => parsePage('<b>'.repeat(64 * 1024) + '</i>x'.repeat(25000), 'https://deep.example/', E));
    assert.ok(ms2 < PARSE_MS + 1500, `took ${ms2} ms`);
});

test('a landing page is still read as before (title, headings, a password field, a form elsewhere)', () => {
    const r = parsePage('<html><head><title>Sign in</title></head><body><h1>Account <b>check</b></h1><form action="https://collect.example/p"><input type="email" name="email"><input type="password"></form></body></html>', 'https://page.example/', E);
    assert.strictEqual(r.password, true);
    assert.strictEqual(r.signIn, true);
    assert.strictEqual(r.formElsewhere, true);
});

test('following a link stops at its deadline, where it got to (a slow server held an email as long as it liked)', async () => {
    let n = 0;
    const request = async (url) => { n++; await new Promise(r => setTimeout(r, 150)); return { status: 302, location: `https://slow-${n}.example/next` }; };
    const f = createFollower({ engine: E, request, log: { warn() {} } });
    const t0 = Date.now();
    await f.follow('https://slow-0.example/start', '', { mode: 'all', orgDomains: [ORG], until: Date.now() + 200 });
    assert.ok(n <= 2, `asked ${n} times`);
    assert.ok(Date.now() - t0 < 1000);
});

test('an outside service\'s answer is read within the time limit and up to maxBytes', async () => {
    const srv = http.createServer((req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        if (req.url === '/slow') { const iv = setInterval(() => res.write('x'), 100); req.on('close', () => clearInterval(iv)); return; }
        if (req.url === '/big') { res.end(Buffer.alloc(2 * 1024 * 1024, 120)); return; }
        res.end('{"a":1}');
    });
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const H = createHttp();
    try {
        assert.deepStrictEqual(await (await H.request(`${base}/ok`)).json(), { a: 1 });
        const t0 = Date.now();
        await assert.rejects(async () => (await H.request(`${base}/slow`, {}, 600)).text());
        assert.ok(Date.now() - t0 < 3000);
        await assert.rejects(async () => (await H.request(`${base}/big`, { maxBytes: 1024 * 1024 }, 10000)).text(), /larger than/);
    } finally { srv.close(); }
});

test('near copies: every tenant of a shared domain is its own sender organization', () => {
    for (const d of ['onmicrosoft.com', 'myshopify.com', 'zendesk.com', 'sendgrid.net', 'github.io']) assert.ok(nearCopy.SHARED_TENANT_DOMAINS.includes(d), d);
    // A made-up shared domain, added for this test only.
    nearCopy.SHARED_TENANT_DOMAINS.push('tenants.example');
    try {
        assert.strictEqual(nearCopy.senderOrgOf('billing@vendor-one.tenants.example', E), 'vendor-one.tenants.example');
        assert.strictEqual(nearCopy.senderOrgOf('billing@mail.vendor-one.tenants.example', E), 'vendor-one.tenants.example');
        assert.notStrictEqual(nearCopy.senderOrgOf('billing@vendor-two.tenants.example', E), nearCopy.senderOrgOf('billing@vendor-one.tenants.example', E));
        assert.strictEqual(nearCopy.senderOrgOf('billing@tenants.example', E), 'billing@tenants.example');
    } finally { nearCopy.SHARED_TENANT_DOMAINS.pop(); }
    assert.strictEqual(nearCopy.senderOrgOf('news@mail.vendor.example', E), 'vendor.example');
});

test('a DMARC exception proven by a shared sending service carries no remembered, campaign or near-copy answer', async () => {
    const msg = await readMessage(Buffer.from([`From: Billing <billing@vendor.example>`, `To: ${MAILBOX}`, 'Subject: Invoice', 'Message-ID: <i1@vendor.example>', 'Content-Type: text/plain', '', 'Your invoice is attached.'].join('\r\n')));
    msg.auth = Object.assign({}, msg.auth, { dmarc: 'pass', dmarcException: { was: 'fail', kind: 'spf', domain: 'bulk-sender.example', shared: true } });
    const result = await analyze(msg, { orgDomains: [ORG], mailbox: MAILBOX, readAttachments: false });
    assert.strictEqual(result.sharedProof, true);
    const s = svc();
    assert.strictEqual(s.releasedCovers({ decision: 'released' }, { sharedProof: true }, true), false);
    assert.strictEqual(s.releasedCovers({ decision: 'released' }, {}, true), true);
    assert.strictEqual(s.nearEligible({ sharedProof: true, nearPrint: { h: 'ab' } }, true), false);
    assert.strictEqual(s.nearEligible({ nearPrint: { h: 'ab' } }, true), true);
    await s.store.setState('rememberedSafe', { fp1: { by: 'an admin', at: Date.now() } });
    const auto = await s.autoAnswerOf({ fingerprint: 'fp1', sharedProof: true }, true, { action: 'move' }, 'campaign-1');
    assert.ok(!auto || auto.kind !== 'remembered');
    const auto2 = await s.autoAnswerOf({ fingerprint: 'fp1' }, true, { action: 'move' }, 'campaign-1');
    assert.strictEqual(auto2 && auto2.kind, 'remembered');
    assert.strictEqual(await s.rememberAnswer({ fingerprint: 'fp1', verified: true, sharedProof: true }, 'an admin'), null);
});
