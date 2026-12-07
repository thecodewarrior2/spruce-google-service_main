'use strict';
// 0.6.175: scan 4's findings about the lookups' limits filled in the email's order (F1, F4, F10/F29). Every domain here is
// made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { networkChecks } = require('../src/engine/network');

const ORG = 'maple-schools.example';
const facts = { senderAddress: 'news@sender-madeup.example', auth: { dmarc: 'pass' } };
const link = (url, text = 'Read') => ({ url, finalUrl: url, text, severity: null });

function fakeIntel() {
    const asked = { urls: [], hosts: [], feeds: [], ages: [] };
    return {
        asked,
        intel: {
            feeds: { urlHit: async (u) => { asked.feeds.push(u); return null; }, addressHit: async () => null, domainHit: async () => null },
            threats: { enabled: { safeBrowsing: true, cloudflare: true }, checkUrls: async (list) => { for (const x of list) asked.urls.push(x.url); return new Map(); },
                checkHosts: async (hosts) => { asked.hosts.push(...hosts); return new Map(); } },
            rdap: { ageDays: async (d) => { asked.ages.push(d); return 4000; } }
        }
    };
}

test('F4: 150 copies of one harmless link before the phishing one still leave it looked up', async () => {
    const { intel, asked } = fakeIntel();
    const judged = [...Array.from({ length: 150 }, (_, i) => link(`https://harmless-madeup.example/p${i}`)), link('https://phish-madeup.example/login', 'Sign in')];
    await networkChecks(E, intel, facts, judged, { orgDomains: [ORG] });
    assert.ok(asked.feeds.length > 0);
    assert.ok(asked.feeds.some(u => u.includes('phish-madeup.example')) || asked.urls.some(u => u.includes('phish-madeup.example')), 'the phishing link is looked up');
});

test('F10: 60 harmless hosts written first don\'t use up Cloudflare\'s 50', async () => {
    const { intel, asked } = fakeIntel();
    const judged = [...Array.from({ length: 60 }, (_, i) => link(`https://h${i}.harmless-madeup.example/`)), link('https://phish-madeup.example/login', 'Sign in')];
    await networkChecks(E, intel, facts, judged, { orgDomains: [ORG] });
    assert.ok(asked.hosts.length > 0);
    assert.ok(asked.hosts.slice(0, 50).includes('phish-madeup.example'));
});

test('F1: harmless sites written first don\'t take every age lookup', async () => {
    const { intel, asked } = fakeIntel();
    const judged = [...['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(x => link(`https://${x}-pad-madeup.example/`)), link('https://phish-madeup.example/', 'Read')];
    await networkChecks(E, intel, facts, judged, { orgDomains: [ORG] });
    assert.ok(asked.ages.filter(d => d !== 'sender-madeup.example').length >= 6, 'six link domains asked');
});
