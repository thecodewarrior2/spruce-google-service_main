'use strict';
// 0.6.108: the findings of a security review of the service's core (the engine, the network checks, the pipeline). Every
// address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { readMessage } = require('../src/engine/mime');
const { readHtml } = require('../src/engine/html');
const { analyze } = require('../src/engine/analyze');
const { networkChecks } = require('../src/engine/network');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const MAILBOX = `rowan.testwood@${ORG}`;
const html = (from, body, extra = []) => readMessage(Buffer.from([`From: ${from}`, `To: ${MAILBOX}`, 'Subject: Notice', 'Message-ID: <n1@x.example>', ...extra, 'Content-Type: text/html', '', body].join('\r\n')));
const quick = async (fn, ms = 3000) => { const t0 = Date.now(); const r = await fn(); assert.ok(Date.now() - t0 < ms, `took ${Date.now() - t0} ms`); return r; };
const svc = () => new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: MAILBOX }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });

test('F1: a plain-text link of a megabyte is read to 8,192 characters, and the link decoders stay quick', async () => {
    const link = `https://x.trendmicro.com/wis/clicktime/v1/query?${'&url=http://'.repeat(100000)}`;
    const facts = await readMessage(Buffer.from([`From: a@sender.example`, `To: ${MAILBOX}`, 'Subject: hi', 'Message-ID: <p1@sender.example>', 'Content-Type: text/plain', '', link].join('\r\n')));
    assert.ok(facts.links[0].href.length <= 8192);
    await quick(() => E.unwrapNestedUrl(link, false, { redirectorSet: new Set() }));
    await quick(() => analyze(facts, { mailbox: MAILBOX, orgDomains: [ORG] }));
    // Trend Micro's own links still unwrap, the destination written unencoded with its own "&".
    const tm = await E.unwrapNestedUrl('https://x.trendmicro.com/wis/clicktime/v1/query?url=https://bulletin-site.example/a?x=1&y=2&umid=abc', false, { redirectorSet: new Set() });
    assert.equal(tm.unwrappedUrl, 'https://bulletin-site.example/a?x=1&y=2');
});

test('F2: a link host with a trailing dot is judged and looked up without it', async () => {
    const r = await analyze(await html('a@sender.example', '<a href="https://phish-site.example./login">Sign in</a>'), { mailbox: MAILBOX, orgDomains: [ORG] });
    assert.ok(r.linkUrls.includes('https://phish-site.example/login'));
    assert.ok(!r.linkUrls.some(u => /phish-site\.example\.\//.test(u)));
});

// A stand-in for the network services: records what Cloudflare is asked, and every ownership lookup.
function fakeIntel(seen) {
    return {
        threats: { enabled: { safeBrowsing: false }, checkHosts: async (hosts) => { seen.hosts = hosts; return new Map(); }, checkUrls: async () => new Map() },
        ownership: { of: async () => { seen.lookups = (seen.lookups || 0) + 1; await new Promise(r => setTimeout(r, 5)); return { state: 'unknown', how: '' }; } }
    };
}

test('F3: the sender\'s domain is the first host Cloudflare is asked about, whatever the links', async () => {
    const links = Array.from({ length: 60 }, (_, i) => `<a style="display:none" href="https://h${i}.padding-host.example/">x</a>`).join('');
    const facts = await html('notices@blocked-sender.example', `<p>Hi</p>${links}`);
    const seen = {};
    await analyze(facts, { mailbox: MAILBOX, orgDomains: [ORG], intel: fakeIntel(seen) });
    assert.equal(seen.hosts[0], 'blocked-sender.example');
});

test('F4 and F5: a dismissal covers no platform notification, a free-mail account only by its address, and no copy whose link list isn\'t whole', () => {
    const s = svc();
    const cs = { decision: 'released', linkDomains: ['bulletin-site.example'], senderAddresses: ['dana.madeup.1985@gmail.com'] };
    const copy = (x) => Object.assign({ links: [], linkDomains: ['bulletin-site.example'], linkDomainsComplete: true }, x);
    assert.equal(s.releasedCovers(cs, copy({ senderAddress: 'dana.madeup.1985@gmail.com' }), true), true);
    assert.equal(s.releasedCovers(cs, copy({ senderAddress: 'someone@gmail.com' }), true), false, 'another account at the same provider');
    assert.equal(s.releasedCovers(cs, copy({ senderAddress: 'drive-shares-noreply@google.com', platformNote: true }), true), false, 'a platform notification');
    assert.equal(s.releasedCovers({ decision: 'released', linkDomains: ['bulletin-site.example'] }, copy({ senderAddress: 'news@bulletin-site.example', linkDomainsComplete: false }), true), false, 'links left out');
    assert.equal(s.releasedCovers({ decision: 'released', linkDomains: ['bulletin-site.example'] }, copy({ senderAddress: 'news@bulletin-site.example' }), true), true);
});

test('F5 and F8: "#" anchors and hidden links don\'t use up the room for the links a reader sees; a list cut short says so', async () => {
    const pad = '<a href="#">.</a>'.repeat(300) + Array.from({ length: 300 }, (_, i) => `<a style="display:none" href="https://n${i}.news-host.example/">news</a>`).join('');
    const r = readHtml(`${pad}<a href="https://paypa1-login.example/">View invoice</a>`);
    assert.ok(r.links.some(l => l.href === 'https://paypa1-login.example/' && !l.hidden));
    assert.equal(r.linksTruncated, undefined);
    const over = readHtml(Array.from({ length: 301 }, (_, i) => `<a style="display:none" href="https://n${i}.news-host.example/">news</a>`).join(''));
    assert.equal(over.linksTruncated, true);
    // Judged first: the link the reader sees, even after hidden padding.
    const facts = await html('a@sender.example', `${Array.from({ length: 300 }, (_, i) => `<div style="font-size:0"><a href="https://n${i}.news-host.example/">news</a></div>`).join('')}<a href="https://paypa1-login.example/">View invoice</a>`);
    const res = await analyze(facts, { mailbox: MAILBOX, orgDomains: [ORG] });
    assert.ok(res.links.some(l => /paypa1-login/.test(l.url)));
    assert.equal(res.linkDomainsComplete, true);
});

test('F6: one email asks at most 8 ownership lookups, however many links it has', async () => {
    const links = Array.from({ length: 60 }, (_, i) => `<a href="https://www.paypal.com/">r${i}madeup.com</a>`).join(' ');
    const facts = await html('a@sender.example', `<p>${links}</p>`);
    const seen = {};
    await quick(() => analyze(facts, { mailbox: MAILBOX, orgDomains: [ORG], intel: fakeIntel(seen) }), 15000);
    assert.ok((seen.lookups || 0) <= 9, `${seen.lookups} lookups`);   // 8 for the links, 1 for the sender's name
});

test('F7: a tab or line break inside a link\'s scheme doesn\'t take it past the link checks', async () => {
    const r = await analyze(await html('a@sender.example', '<a href="ht&#9;tps://paypa1-login.example/">Sign in</a> <a href="ht&#10;tps://paypa1-login.example/x">x</a>'), { mailbox: MAILBOX, orgDomains: [ORG] });
    assert.ok(r.links.some(l => l.url === 'https://paypa1-login.example/' && l.severity === 'danger'));
});

test('F9: a ")" in a quoted address in Gmail\'s SPF comment can\'t add a result; a line that doesn\'t read cleanly gives none', () => {
    const forged = 'mx.google.com; spf=pass (google.com: domain of "a);dmarc=pass;("@attacker.example designates 192.0.2.1 as permitted sender) smtp.mailfrom="a);dmarc=pass;("@attacker.example; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=maple-schools.example';
    assert.deepEqual(E.authResultsParts(forged).parts.map(p => `${p.method}=${p.result}`), ['spf=pass', 'dmarc=fail']);
    assert.equal(E.authResultsParts('mx.google.com; spf=pass (google.com: domain of a(@attacker.example designates 192.0.2.1) smtp.mailfrom=a@attacker.example; dmarc=fail header.from=x.example').broken, true);
    assert.equal(E.authResultsParts('mx.google.com; dmarc=pass header.from=x.example; dmarc=fail header.from=x.example').broken, true, 'two DMARC results');
    assert.deepEqual(E.authResultsParts('mx.google.com; dkim=pass header.i=@x.example; dkim=pass header.i=@esp.example; spf=pass smtp.mailfrom=b@x.example; dmarc=pass (p=NONE) header.from=x.example').parts.map(p => p.method), ['dkim', 'dkim', 'spf', 'dmarc']);
});

test('F10: Mark safe answers only the waiting copies Gmail confirmed, with no strong evidence', async () => {
    const s = svc();
    const base = { campaign: 'c-news', fingerprint: 'fp-news', action: 'move', processedAt: Date.now(), receivedAt: Date.now(), sender: { address: 'news@bulletin-site.example', domain: 'bulletin-site.example' }, signals: [] };
    await s.store.saveRecord(Object.assign({ key: `a@${ORG}|1`, user: `a@${ORG}`, messageId: '1', verified: true }, base));
    await s.store.saveRecord(Object.assign({ key: `b@${ORG}|2`, user: `b@${ORG}`, messageId: '2', verified: true }, base));
    await s.store.saveRecord(Object.assign({ key: `c@${ORG}|3`, user: `c@${ORG}`, messageId: '3', verified: false }, base));
    await s.store.saveRecord(Object.assign({ key: `d@${ORG}|4`, user: `d@${ORG}`, messageId: '4', verified: true, evidence: 'strong' }, base));
    const marked = [];
    s.mark = async (key) => { marked.push(key); return { record: true }; };
    await s.rememberAnswer(await s.store.getRecord(`a@${ORG}|1`), `it@${ORG}`);
    assert.deepEqual(marked, [`b@${ORG}|2`]);
});

test('F11: a To line of 150,000 address characters is read quickly', async () => {
    const raw = `Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@x.example; dmarc=pass header.from=x.example\r\nFrom: a@x.example\r\nTo: ${'a'.repeat(150000)}\r\nSubject: s\r\n\r\nbody`;
    await quick(() => E.headerAnomalies(raw, MAILBOX, E.gmailReceiver));
    assert.deepEqual('Write to ann.madeup@x.example or bo@y.example.'.match(/[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}/g), ['ann.madeup@x.example', 'bo@y.example']);
});
