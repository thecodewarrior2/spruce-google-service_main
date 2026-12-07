'use strict';
// 0.6.177: scan 4's smaller trust gaps (F11, F14, F21, F22, F27, F28, F30). Every address and domain here is made up, but for
// the shared services' own domains, which belong to no person.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { judgeLinks } = require('../src/engine/analyze');
const { networkChecks } = require('../src/engine/network');
const nearCopy = require('../src/near-copy');

const ORG = 'maple-schools.example';

test('F28: a link that opens a program instead of a web page is checked', async () => {
    const [search, odd, mail] = await judgeLinks(E, [{ text: 'Open the file', href: 'search-ms:query=invoice&crumb=location:\\\\share-madeup.example\\s' },
        { text: 'Open', href: 'madeupapp://run' }, { text: 'Write us', href: 'mailto:office@vendor-madeup.example' }]);
    assert.strictEqual(search.severity, 'danger');
    assert.strictEqual(odd.severity, 'caution');
    assert.strictEqual(mail, undefined, 'mail, phone and anchors are no links to check, as before');
});

test('F27: a customer\'s subdomain of a shared service is never that service\'s company address', () => {
    assert.strictEqual(JSON.stringify([...E.SHARED_TENANT_DOMAINS]), JSON.stringify(nearCopy.SHARED_TENANT_DOMAINS), 'the two lists are the same');
    const brand = { name: 'Zendesk', domains: ['zendesk.com'] };
    assert.strictEqual(E.senderDomainOwnedBy(brand, 'zendesk.com'), true);
    assert.strictEqual(E.senderDomainOwnedBy(brand, 'attacker-madeup.zendesk.com'), false);
});

test('F30: a co-branded link needs a destination known or proven to be its company\'s', () => {
    E.learnCompanyDomains([{ domain: 'cards-madeupco.example', name: 'Madeupco', state: 'likely' }, { domain: 'bank-madeupco.example', name: 'Madeupbank', state: 'owned' }]);
    assert.ok(E.detectLinkProblem('www.paypal.com', 'https://cards-madeupco.example/x', 'https://cards-madeupco.example/x', E.builtinTrackers, {}), 'only likely: still flagged');
    assert.strictEqual(E.detectLinkProblem('www.paypal.com', 'https://bank-madeupco.example/x', 'https://bank-madeupco.example/x', E.builtinTrackers, {}), null);
});

function intelOf({ age = null, owner = null } = {}) {
    return {
        feeds: { urlHit: async () => null, addressHit: async () => null, domainHit: async () => null },
        threats: { enabled: { safeBrowsing: true, cloudflare: true }, checkUrls: async () => new Map(), checkHosts: async (hosts) => new Map(hosts.map(h => [h, { verdict: 'clean' }])) },
        rdap: { ageDays: async () => age },
        ownership: owner ? { of: async () => owner } : undefined
    };
}

test('F14: an unknown age no longer makes a sender-signed tracker "the mail service that sent this email"', async () => {
    const facts = { senderAddress: 'news@sender-madeup.example', auth: { dmarc: 'pass', dkimDomains: ['newmailer-madeup.example'] } };
    const mk = async () => judgeLinks(E, [{ text: 'www.paypal.com', href: 'https://t.newmailer-madeup.example/c/1' }]);
    const unknown = await mk();
    await networkChecks(E, intelOf({ age: null }), facts, unknown, { orgDomains: [ORG] });
    assert.strictEqual(unknown[0].severity, 'danger');
    const old = await mk();
    await networkChecks(E, intelOf({ age: 4000 }), facts, old, { orgDomains: [ORG] });
    assert.strictEqual(old[0].severity, 'caution');
    assert.strictEqual(old[0].mailer, 'newmailer-madeup.example');
});

test('F11: "likely the same company" clears a link only for a sender Gmail confirmed', async () => {
    const brand = (E.SENDER_NAME_BRANDS.find(b => (b.domains || []).length) || {});
    const text = brand.domains[0];
    const mk = async () => judgeLinks(E, [{ text: `www.${text}`, href: 'https://www.unrelated-madeup.example/a' }]);
    const owner = { state: 'likely', how: 'registered through a corporate registrar' };
    const forged = await mk();
    await networkChecks(E, intelOf({ age: 4000, owner }), { senderAddress: 'billing@sender-madeup.example', auth: { dmarc: 'fail' } }, forged, { orgDomains: [ORG] });
    assert.ok(!forged[0].sameCompany);
    const real = await mk();
    await networkChecks(E, intelOf({ age: 4000, owner }), { senderAddress: 'billing@sender-madeup.example', auth: { dmarc: 'pass', headerFrom: 'sender-madeup.example' } }, real, { orgDomains: [ORG] });
    assert.strictEqual(real[0].sameCompany, brand.name);
});

test('F22: every hidden decoy counts, not only the first', async () => {
    const { readMessage } = require('../src/engine/mime');
    const { analyze } = require('../src/engine/analyze');
    const f = await readMessage(Buffer.from(['From: News <news@sender-madeup.example>', `To: pat.madeup@${ORG}`, 'Subject: Hello', 'Message-ID: <d1@sender-madeup.example>',
        'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=sender-madeup.example', 'Content-Type: text/html', '',
        '<a href="https://www.sender-madeup.example/a" style="display:none"></a><a href="https://www.sender-madeup.example/b">Our news</a>'
        + '<a href="https://scan-decoy-madeup.example/x" style="display:none"></a><a href="https://scan-decoy-madeup.example/y">Your form</a>'].join('\r\n')));
    const r = await analyze(f, { mailbox: `pat.madeup@${ORG}`, orgDomains: [ORG], readAttachments: false });
    const sign = (r.signals || []).find(s => s.kind === 'hidden-decoy-link');
    assert.ok(sign && sign.weight > 0 && /scan-decoy-madeup\.example/.test(sign.text), sign && sign.text);
});

test('F21: an imported file\'s phishing-training rules and domains get the checks Settings makes', async () => {
    const { loadConfig } = require('../src/config');
    const { Service } = require('../src/pipeline');
    const { MemoryStore } = require('../src/store/memory');
    const B = require('../src/settings-backup');
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `pat.madeup@${ORG}` }), store = new MemoryStore();
    const service = new Service({ cfg, store, gmail: {}, log: { error() {}, warn() {} } });
    const file = JSON.stringify({ format: B.FORMAT, formatVersion: B.FORMAT_VERSION, version: '0.6.177', exportedAt: '2026-12-07T00:00:00Z', exportedBy: `it.madeup@${ORG}`, orgDomains: [ORG],
        sections: { phishTraining: { phishTraining: { rules: [{ id: 'r1', name: 'Header only', header: 'X-Madeup-Test', valueHash: null, ips: [] }, { id: 'r2', name: 'Trainer', header: 'x-madeup-test', ips: ['192.0.2.0/26'] }],
            domains: ['paypal.com', 'bit.ly', 'trainer-madeup.example'] } } } });
    await B.applyImport(B.parseFile(file), { service, store, cfg, by: `it.madeup@${ORG}`, sections: ['phishTraining'] });
    const pt = await store.getState('phishTraining');
    assert.deepStrictEqual(pt.rules.map(r => r.id), ['r2']);
    assert.deepStrictEqual(pt.domains, ['trainer-madeup.example']);
});
