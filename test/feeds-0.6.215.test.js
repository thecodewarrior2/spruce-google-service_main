'use strict';
// 0.6.215: phishing lures hosted on big platforms are matched by their exact listed address, and list matching
// is canonical (scheme-insensitive, tracking parameters removed, percent-encodings normalized). Every address,
// domain and list here is made up.
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const spruce = require('../src/engine/spruce');
const { createFeeds } = require('../src/intel/feeds');
const { MemoryStore } = require('../src/store/memory');
const R = require('../src/recheck');

const E = spruce.load();
const silent = { error() {}, warn() {} };
const text = (body, status = 200) => ({ ok: status < 400, status, text: async () => body, json: async () => JSON.parse(body), headers: { get: () => null } });

test('the canonical form: one listed address matches the page however the email writes it', () => {
    const n = E.normalizeFeedUrl;
    // Scheme-insensitive, fragment dropped, trailing slash dropped, host lowercased.
    assert.equal(n('http://evil.example/pay'), 'evil.example/pay');
    assert.equal(n('https://EVIL.example/pay/#top'), 'evil.example/pay');
    // Known tracking parameters removed; the rest kept, in order.
    assert.equal(n('https://evil.example/pay?id=7&utm_source=mail&fbclid=XYZ'), 'evil.example/pay?id=7');
    assert.equal(n('https://evil.example/pay?b=2&a=1'), 'evil.example/pay?b=2&a=1', 'parameter order kept');
    // Percent-encodings: unreserved characters decoded, others uppercased; the query re-encoded in place.
    assert.equal(n('https://evil.example/%70%61y'), 'evil.example/pay');
    assert.equal(n('https://evil.example/a%2fb'), 'evil.example/a%2Fb');
    assert.equal(n('https://evil.example/pay?q=a%20b'), n('https://evil.example/pay?q=a+b'));
    // The sign-in part before the host is no part of the page.
    assert.equal(n('https://user:pw@evil.example/pay'), 'evil.example/pay');
    // Default ports dropped (the URL itself), another port kept.
    assert.equal(n('https://evil.example:443/pay'), 'evil.example/pay');
    assert.equal(n('https://evil.example:8080/pay'), 'evil.example:8080/pay');
    assert.equal(n('ftp://evil.example/pay'), null);
});

const pad = (f) => Array.from({ length: 30 }, (_, i) => f(i)).join('\n');
function feedsWith(urls, { store = new MemoryStore(), now = () => Date.UTC(2026, 11, 10, 6) } = {}) {
    const fetch = async (url) => {
        const u = new URL(url);
        if (u.host === 'phishing.army') return text(pad(i => `listed-site-${i}.example`));
        if (u.pathname.startsWith('/openphish/')) return text([...urls, ...Array.from({ length: 30 }, (_, i) => `https://filler-${i}.example/x`)].join('\n'));
        if (u.pathname.startsWith('/hagezi/')) return text(pad(i => `bad-host-${i}.example`));
        if (u.pathname.startsWith('/0xDanielLopez/')) return text(pad(i => `2026-11-01 00:00:00,researcher,domain,rep-${i}.example,#phishing,https://x.example/r/${i}`));
        return text(pad(i => `s${i}@scam.example`));
    };
    const { createHttp } = require('../src/intel/http');
    return { feeds: createFeeds({ http: createHttp({ fetch }), store, engine: E, now, log: silent }), store };
}

test('an exact page on a protected domain is matched; the platform itself never is', async () => {
    const urls = ['https://docs.google.com/forms/d/e/1FAImadeup/viewform', 'http://evil.example/pay?id=7&utm_campaign=x', 'https://sharepoint.com'];
    const { feeds } = feedsWith(urls);
    await feeds.sync();
    // The listed Google Form matches, with or without a tracking parameter the mail added.
    assert.equal(await feeds.urlHit('https://docs.google.com/forms/d/e/1FAImadeup/viewform?utm_source=mail'), 'OpenPhish community feed');
    // Another page on the same platform doesn't, and the platform's domain never does.
    assert.equal(await feeds.urlHit('https://docs.google.com/forms/d/e/OTHER/viewform'), null);
    assert.equal(await feeds.urlHit('https://docs.google.com/'), null);
    assert.equal(await feeds.domainHit('docs.google.com'), null);
    // A bare protected host in a URL list is still refused (nothing flags the platform whole).
    assert.equal(await feeds.urlHit('https://sharepoint.com/anything'), null);
    // The scheme doesn't matter on either side.
    assert.equal(await feeds.urlHit('https://evil.example/pay?id=7'), 'OpenPhish community feed');
    assert.equal(await feeds.urlHit('http://evil.example/pay?id=7&fbclid=abc'), 'OpenPhish community feed');
});

test('a copy stored before 0.6.215 (entries with their scheme) still matches, and is not counted as new', async () => {
    const store = new MemoryStore();
    let t = Date.UTC(2026, 11, 10, 6);
    const { feeds } = feedsWith(['https://evil.example/pay?id=7'], { store, now: () => t });
    // An old-format copy, as 0.6.214 wrote it.
    const oldEntries = ['https://evil.example/pay?id=7', 'http://other-bad.example/x', ...Array.from({ length: 30 }, (_, i) => `https://filler-${i}.example/x`)].sort();
    await store.putBlob('feed_openphish', zlib.gzipSync(oldEntries.join('\n')), { updated: t - 3 * 3600 * 1000, count: oldEntries.length, name: 'OpenPhish community feed', kind: 'url' });
    assert.equal(await feeds.urlHit('http://evil.example/pay?id=7'), 'OpenPhish community feed', 'read in the canonical form');
    assert.equal(await feeds.urlHit('https://other-bad.example/x'), 'OpenPhish community feed');
    // The first download after the update: the same page isn't "new" just because the form changed.
    t += 25 * 3600 * 1000;
    const r = await feeds.sync({ only: ['openphish'] });
    const op = r.feeds.find(f => f.id === 'openphish');
    assert.deepEqual(op.added, [], JSON.stringify(op));
});

test('what the re-check looks for: a protected domain\'s exact page, by its address (old mail\'s form too)', () => {
    const entry = E.normalizeFeedUrl('https://docs.google.com/forms/d/e/1FAImadeup/viewform');
    const hashes = R.entryHashes(E, 'url', entry);
    assert.equal(hashes.length, 3, 'the canonical form and both old forms');
    // A delivered email linking to that form is indexed by the same address now.
    const idx = R.indexOf(E, { urls: ['https://docs.google.com/forms/d/e/1FAImadeup/viewform?utm_source=mail'], sender: 'x@sender.example', orgDomains: ['maple-schools.example'] });
    assert.ok(idx.includes(hashes[0]), 'the new entry finds the delivered email');
    // An ordinary site's URL entry is still looked for by its host.
    assert.deepEqual(R.entryHashes(E, 'url', 'evil.example/pay?id=7').length, 1);
});
