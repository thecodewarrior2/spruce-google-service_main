'use strict';
// 0.6.125: a link domain one letter from a protected brand's (target.com) is decided by the lookups, not by its spelling
// alone: another established company's name (a college admissions platform's click tracking, every link of a college's
// verified email through it) is not a look-alike; a new one is. And the hidden, empty link such a platform adds beside the
// visible ones is its click tracking, not a decoy. Every name, address, domain and text here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { decide } = require('../src/policy');
const { loadConfig } = require('../src/config');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const CRM = 'targetq.example';   // one letter from target.com
const links = [1, 2, 3, 4].map(i => `<p><a href="https://api.${CRM}/t/${i}">Read story ${i}</a></p>`).join('')
    + `<a href="https://api.${CRM}/t/0" style="display:none"></a>`;
const mail = ({ from = 'Cedar Hill College <news@cedarhill-college.example>', html = `<p>Champions for life: what our league builds beyond the scoreboard.</p>${links}`, dmarc = 'pass' } = {}) =>
    readMessage(Buffer.from([`From: ${from}`, `To: ${USER}`, 'Subject: Champions for life', 'Message-ID: <c1@cedarhill-college.example>',
        `Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=${dmarc} header.from=${(/@([^>\s]+)/.exec(from) || [])[1]}`, 'Content-Type: text/html; charset=utf-8', '', html].join('\r\n')));
const intelOf = ({ days = 6000, verdict = 'clean', listed = null } = {}) => ({
    threats: { enabled: { safeBrowsing: false }, checkUrls: async () => new Map(), checkHosts: async (h) => new Map(h.map(x => [x, { verdict, by: 'Cloudflare Security', reason: 'blocked by Cloudflare Security as phishing' }])) },
    feeds: { urlHit: async () => listed, addressHit: async () => null, domainHit: async () => null, confidenceOf: () => 'list' },
    rdap: { ageDays: async () => days },
    ownership: { of: async () => ({ state: 'unknown', how: '' }), ofCompany: async () => ({ state: 'unknown', how: '' }) } });
const judge = async (opts = {}, intel = intelOf()) => analyze(await mail(opts), { mailbox: USER, orgDomains: [ORG], firstTime: true, intel });
const sign = (r, kind) => r.signals.find(s => s.kind === kind);
const enforce = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'enforce' });
const ruleCheck = (r) => Object.assign({}, r, { ai: { probability: 0.1 } });

test('without the lookups, one letter from target.com is still a look-alike (5) and the hidden empty link a decoy (5)', async () => {
    const r = await judge({}, null);
    assert.equal(sign(r, 'dangerous-links').weight, 5, JSON.stringify(r.signals));
    assert.match(sign(r, 'dangerous-links').text, /one letter away from target\.com/);
    assert.equal(sign(r, 'hidden-decoy-link').weight, 5);
});

test('an established site one letter from a brand, every link through it, the sender verified: not a look-alike, not moved', async () => {
    const r = await judge();
    assert.ok(!sign(r, 'dangerous-links'), JSON.stringify(r.signals));
    const t = sign(r, 'established-typo-link');
    assert.equal(t.weight, 0);
    assert.match(t.text, /^4 links go to targetq\.example, one letter from target\.com, but the lookups show an established site: registered 16 years ago/);
    const h = sign(r, 'hidden-decoy-link');
    assert.equal(h.weight, 0);
    assert.match(h.text, /the site every link of the email goes through/);
    assert.equal(decide(ruleCheck(r), enforce, {}).action, 'none');
});

test('the same links stay dangerous when a lookup speaks against them or the sender is not verified', async () => {
    const dangerous = (r) => !!sign(r, 'dangerous-links') && !sign(r, 'established-typo-link');
    assert.ok(dangerous(await judge({}, intelOf({ days: 40 }))), 'a new domain');
    assert.ok(dangerous(await judge({}, intelOf({ days: 400 }))), 'under two years old');
    assert.ok(dangerous(await judge({}, intelOf({ verdict: 'unknown' }))), 'not checked by Cloudflare');
    assert.ok(dangerous(await judge({}, intelOf({ verdict: 'unsafe' }))), 'blocked');
    assert.ok(dangerous(await judge({}, intelOf({ listed: 'OpenPhish' }))), 'listed as phishing');
    assert.ok(dangerous(await judge({ dmarc: 'fail' })), 'the sender not verified');
    assert.ok(dangerous(await judge({ from: 'Target Support <help@cedarhill-college.example>' })), 'the sender\'s name claims the brand the domain resembles');
    const signIn = `<p>Your account is locked.</p><p><a href="https://login.${CRM}/signin">Sign in to verify your account</a></p>`;
    assert.ok(dangerous(await judge({ html: signIn })), 'a link about signing in');
    // A new site: the hidden empty link counts 5 again.
    assert.equal(sign(await judge({}, intelOf({ days: 40 })), 'hidden-decoy-link').weight, 5);
});

test('a hidden empty link to an established site that not every visible link goes to is still a decoy', async () => {
    const html = `<p>News.</p><p><a href="https://api.${CRM}/t/1">Story</a></p><p><a href="https://www.cedarhill-college.example/">Our site</a></p><a href="https://api.${CRM}/t/0" style="display:none"></a>`;
    assert.equal(sign(await judge({ html }), 'hidden-decoy-link').weight, 5);
});
