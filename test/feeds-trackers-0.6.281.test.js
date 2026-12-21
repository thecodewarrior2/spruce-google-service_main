'use strict';
// (0.6.281) A phishing list that lists a link shortener's or a bulk-mail click tracker's whole domain (hubs.ly) flagged every
// link of every company using that service. Such an entry is left out, as the link wrappers are; an exact URL on it still
// counts, a subdomain listing of another service still does, and hubs.ly links are followed like bit.ly's.
// Every listed site here is made up apart from the services' own domains.
const test = require('node:test');
const assert = require('node:assert');
const spruce = require('../src/engine/spruce');
const { createFeeds } = require('../src/intel/feeds');
const { MemoryStore } = require('../src/store/memory');
const { createHttp } = require('../src/intel/http');

const E = spruce.load();
const silent = { error() {}, warn() {} };
const text = (body) => ({ ok: true, status: 200, text: async () => body, json: async () => JSON.parse(body), headers: { get: () => null } });
const pad = (f) => Array.from({ length: 30 }, (_, i) => f(i));

function feedsWith({ domains, urls }) {
    const fetch = async (url) => {
        const u = new URL(url);
        if (u.host === 'phishing.army') return text([...domains, ...pad(i => `listed-site-${i}.example`)].join('\n'));
        if (u.pathname.startsWith('/openphish/')) return text([...urls, ...pad(i => `https://filler-${i}.example/x`)].join('\n'));
        if (u.pathname.startsWith('/hagezi/')) return text(pad(i => `bad-host-${i}.example`).join('\n'));
        if (u.pathname.startsWith('/0xDanielLopez/')) return text(pad(i => `2026-11-01 00:00:00,researcher,domain,rep-${i}.example,#phishing,https://x.example/r/${i}`).join('\n'));
        return text(pad(i => `s${i}@scam.example`).join('\n'));
    };
    return createFeeds({ http: createHttp({ fetch }), store: new MemoryStore(), engine: E, now: () => Date.UTC(2026, 11, 21, 6), log: silent });
}

test('a shortener or click tracker listed whole is left out; its exact listed page and other sites still match', async () => {
    const feeds = feedsWith({
        domains: ['hubs.ly', 'www.bit.ly', 'sendgrid.net', 'ct.sendgrid.net', 'hubspotlinks.com', 'lure-page.weebly.com', 'evil-login.example'],
        urls: ['https://hubs.ly/Q0madeup1', 'https://bit.ly']
    });
    await feeds.sync();
    for (const h of ['hubs.ly', 'bit.ly', 'www.bit.ly', 'u123.ct.sendgrid.net', 'd2madeup.na1.hubspotlinks.com']) assert.equal(await feeds.domainHit(h), null, h);
    assert.equal(await feeds.urlHit('https://bit.ly/anything'), null, 'a bare shortener host in a URL list flags nothing');
    assert.equal(await feeds.urlHit('https://hubs.ly/Q0madeup1'), 'OpenPhish community feed', 'the exact listed short link still matches');
    assert.equal(await feeds.urlHit('https://hubs.ly/Q0other'), null);
    assert.ok(await feeds.domainHit('lure-page.weebly.com'), 'a listed subdomain of a site builder still matches');
    assert.ok(await feeds.domainHit('www.evil-login.example'));
});

test('hubs.ly links are followed like any public shortener', () => {
    assert.ok(E.publicShorteners.includes('hubs.ly'));
    assert.ok(E.builtinTrackers.has('hubspotlinks.com'));
});
