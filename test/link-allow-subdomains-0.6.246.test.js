'use strict';
// 0.6.246: an allowed link domain (Settings → Sender lists → Link sites) passes over a list's listing of the domain itself,
// its www. and the domains above it, never a listing of another of its subdomains or of an exact page on it. A big site
// listed whole by mistake stops flagging its icons, while a lure built on one of its subdomains or pages is still caught.
// Every domain, address and list here is made up.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { createFeeds } = require('../src/intel/feeds');
const { MemoryStore } = require('../src/store/memory');
const { createHttp } = require('../src/intel/http');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const E = spruce.load();
const text = (body) => ({ ok: true, status: 200, text: async () => body, json: async () => JSON.parse(body), headers: { get: () => null } });
const pad = (f) => Array.from({ length: 30 }, (_, i) => f(i));
// A domain list that has the whole of pinboard-madeup.example, one of its subdomains, and a narrow tracker's parent; a URL
// list with one exact page on it.
function feedsWith() {
    const fetch = async (url) => {
        const u = new URL(url);
        if (u.host === 'phishing.army') return text(['pinboard-madeup.example', 'phishme.pinboard-madeup.example', 'vendor-madeup.example', ...pad(i => `listed-site-${i}.example`)].join('\n'));
        if (u.pathname.startsWith('/openphish/')) return text(['https://pinboard-madeup.example/phishme', ...pad(i => `https://filler-${i}.example/x`)].join('\n'));
        if (u.pathname.startsWith('/hagezi/')) return text(pad(i => `bad-host-${i}.example`).join('\n'));
        if (u.pathname.startsWith('/0xDanielLopez/')) return text(pad(i => `2026-11-01 00:00:00,researcher,domain,rep-${i}.example,#phishing,https://x.example/r/${i}`).join('\n'));
        return text(pad(i => `s${i}@scam.example`).join('\n'));
    };
    return createFeeds({ http: createHttp({ fetch }), store: new MemoryStore(), engine: E, now: () => Date.UTC(2026, 11, 16, 6), log: { error() {}, warn() {} } });
}
const raw = (html) => Buffer.from(['From: "Garden Club News" <news@garden-club-madeup.example>', 'To: reader@maple-schools.example', 'Subject: Spring newsletter',
    'Message-ID: <g1@garden-club-madeup.example>', 'Authentication-Results: mx.google.com; dkim=pass header.i=@garden-club-madeup.example; spf=pass; dmarc=pass header.from=garden-club-madeup.example',
    'Content-Type: text/html', '', html].join('\r\n'));

test('the feed: a skipped name is passed over, a deeper subdomain and an exact page still match', async () => {
    const feeds = feedsWith();
    await feeds.sync();
    const skipName = (n) => ['pinboard-madeup.example', 'www.pinboard-madeup.example'].includes(n);
    assert.ok(await feeds.urlHit('https://www.pinboard-madeup.example/'), 'not allowed: the whole domain flags it');
    assert.equal(await feeds.urlHit('https://www.pinboard-madeup.example/', { skipName }), null);
    assert.equal(await feeds.urlHit('https://pinboard-madeup.example/gardenclub', { skipName }), null);
    assert.ok(await feeds.urlHit('https://phishme.pinboard-madeup.example/login', { skipName }), 'its own listing counts');
    assert.ok(await feeds.urlHit('https://pinboard-madeup.example/phishme', { skipName }), 'the exact page counts');
});

test('Link sites: the icon link passes, a lure on a listed subdomain or page is still dangerous', async () => {
    const feeds = feedsWith();
    await feeds.sync();
    const judge = async (html, allowLinkDomains) => analyze(await readMessage(raw(html)), { mailbox: 'reader@maple-schools.example', orgDomains: ['maple-schools.example'],
        intel: { feeds }, allowLinkDomains, readAttachments: false });
    const icon = '<p>See our spring photos.</p><a href="https://www.pinboard-madeup.example/gardenclub">Pinboard icon</a>';
    let r = await judge(icon, []);
    assert.equal(r.links[0].severity, 'danger', 'before: the whole domain on a list flags the icon');
    r = await judge(icon, ['pinboard-madeup.example']);
    assert.ok(!r.links.some(l => l.severity === 'danger'), JSON.stringify(r.links));
    assert.ok(r.signals.some(s => s.kind === 'allowed-link-domain' && s.weight === 0));
    r = await judge(`${icon} <a href="https://phishme.pinboard-madeup.example/login">Sign in</a>`, ['pinboard-madeup.example']);
    assert.deepEqual(r.links.filter(l => l.severity === 'danger').map(l => new URL(l.url).hostname), ['phishme.pinboard-madeup.example']);
    r = await judge(`${icon} <a href="https://pinboard-madeup.example/phishme">Sign in</a>`, ['pinboard-madeup.example']);
    assert.deepEqual(r.links.filter(l => l.severity === 'danger').map(l => new URL(l.url).pathname), ['/phishme']);
});

test('a narrow allowed site is not flagged by a listing of the domain above it', async () => {
    const feeds = feedsWith();
    await feeds.sync();
    const html = '<a href="https://l.vendor-madeup.example/c/abc">Shop now</a>';
    const judge = async (allowLinkDomains) => analyze(await readMessage(raw(html)), { mailbox: 'reader@maple-schools.example', orgDomains: ['maple-schools.example'], intel: { feeds }, allowLinkDomains, readAttachments: false });
    let r = await judge([]);
    assert.equal(r.links.length, 1, JSON.stringify(r.links));
    assert.equal(r.links[0].severity, 'danger');
    r = await judge(['l.vendor-madeup.example']);
    assert.ok(!r.links.some(l => l.severity === 'danger'), JSON.stringify(r.links));
});

test('"Also pass over listings of its subdomains" (*.site): a listed subdomain passes too; an exact page still flags', async () => {
    const feeds = feedsWith();
    await feeds.sync();
    const judge = async (html, allowLinkDomains) => analyze(await readMessage(raw(html)), { mailbox: 'reader@maple-schools.example', orgDomains: ['maple-schools.example'],
        intel: { feeds }, allowLinkDomains, readAttachments: false });
    let r = await judge('<a href="https://phishme.pinboard-madeup.example/c/1">Our board</a>', ['*.pinboard-madeup.example']);
    assert.ok(!r.links.some(l => l.severity === 'danger'), JSON.stringify(r.links));
    r = await judge('<a href="https://pinboard-madeup.example/phishme">Sign in</a>', ['*.pinboard-madeup.example']);
    assert.equal(r.links[0].severity, 'danger');
});

test('the setting keeps *.site, one entry a site, and checks the site as before', () => {
    const { policyValue } = require('../src/pipeline');
    const { linkSite, linkSiteDomains } = require('../src/link-sites');
    const now = { orgDomains: ['maple-schools.example'] };
    assert.deepEqual(policyValue('allowLinkDomains', 'pinboard-madeup.example\n*.l.vendor-madeup.example\nl.vendor-madeup.example', now), ['*.l.vendor-madeup.example', 'pinboard-madeup.example']);
    assert.throws(() => policyValue('allowLinkDomains', '*.bit.ly', now), /link shortener/);
    assert.throws(() => policyValue('allowLinkDomains', '*.maple-schools.example', now), /own domain/);
    assert.throws(() => policyValue('allowLinkDomains', '**.x.example', now), /isn't a domain/);
    assert.deepEqual(linkSite('*.L.Vendor-Madeup.example'), { domain: 'l.vendor-madeup.example', subdomains: true });
    assert.deepEqual(linkSiteDomains(['*.a-madeup.example', 'b-madeup.example']), ['a-madeup.example', 'b-madeup.example']);
});
