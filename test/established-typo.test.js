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
    assert.equal(sign(r, 'hidden-decoy-link').weight, 1);   // (0.6.169: 5 before)
});

test('an established site one letter from a brand, every link through it, the sender verified: not a look-alike, not moved', async () => {
    const r = await judge();
    assert.ok(!sign(r, 'dangerous-links'), JSON.stringify(r.signals));
    assert.ok(!r.signals.some(x => /look-alike domain/.test(x.text)), 'a settled link is never called a look-alike');
    const t = sign(r, 'established-typo-link');
    assert.equal(t.weight, 0);
    assert.match(t.text, /^targetq\.example \(4 links\): an established site, registered 16 years ago, .* Its name is one letter from target\.com, but it isn't a look-alike\. Not counted\.$/);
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
    assert.equal(sign(await judge({}, intelOf({ days: 40 })), 'hidden-decoy-link').weight, 1);   // (0.6.169: 5 before)
});

test('a hidden empty link to an established site that not every visible link goes to is still a decoy', async () => {
    const html = `<p>News.</p><p><a href="https://api.${CRM}/t/1">Story</a></p><p><a href="https://www.cedarhill-college.example/">Our site</a></p><a href="https://api.${CRM}/t/0" style="display:none"></a>`;
    assert.equal(sign(await judge({ html }), 'hidden-decoy-link').weight, 1);   // (0.6.169: 5 before)
});

test('0.6.126: one footer link with "update" or "account", or such words in the tracking query, keeps no other link flagged', async () => {
    const html = `<p>Champions for life.</p>${[1, 2, 3].map(i => `<p><a href="https://api.${CRM}/t/${i}?account=77&action=update&secure=1">Read story ${i}</a></p>`).join('')}`
        + `<p><a href="https://suite.${CRM}/prefs?u=9">Update your email preferences</a> | <a href="https://suite.${CRM}/acct">Manage your account</a></p>`
        + `<a href="https://api.${CRM}/t/0" style="display:none"></a>`;
    const r = await judge({ html });
    assert.ok(!sign(r, 'dangerous-links'), JSON.stringify(r.signals));
    assert.equal(sign(r, 'established-typo-link').weight, 0);
    assert.match(sign(r, 'established-typo-link').text, /^targetq\.example \(5 links\): an established site/);
});

test('0.6.126: a sign-in link stays flagged alone, and an unsettled link says why', async () => {
    const html = `<p>News.</p><p><a href="https://api.${CRM}/t/1">Read the story</a></p><p><a href="https://portal.${CRM}/login">Log in to your portal</a></p>`;
    const r = await judge({ html });
    assert.equal(sign(r, 'dangerous-links').weight, 5);
    assert.match(sign(r, 'dangerous-links').text, /^1 of its 2 links is flagged as dangerous \(look-alike domain: portal\.targetq\.example is one letter away from target\.com \(not settled by the lookups: the link is about signing in or paying\)\)/);
    const young = await judge({}, intelOf({ days: 40 }));
    assert.match(sign(young, 'dangerous-links').text, /not settled by the lookups: targetq\.example was registered only 40 days ago/);
});

test('0.6.128: an email naming the brand the domain resembles keeps its one-letter links flagged', async () => {
    const flagged = (r) => !!sign(r, 'dangerous-links') && !sign(r, 'established-typo-link');
    const story = (text) => `<p>${text}</p>${links}`;
    const named = await judge({ html: story('Your Target order is delayed. View the details below.') });
    assert.ok(flagged(named), JSON.stringify(named.signals));
    assert.match(sign(named, 'dangerous-links').text, /not settled by the lookups: the email names Target \(target\.com\)/);
    assert.ok(flagged(await judge({ html: story('Shop at target.com for the season.') })), 'its domain in the text');
    // Not the ordinary word, nor the established company's own name.
    assert.ok(!flagged(await judge({ html: story('Our target audience is first-year students.') })), 'the ordinary word');
    assert.ok(!flagged(await judge({ html: story('Sent with TargetQ, our admissions platform.') })), 'the platform\'s own name');
});

test('0.6.128: a registrar transfer in the last 90 days keeps an old one-letter domain flagged', async () => {
    const withTransfer = (d) => Object.assign(intelOf(), { rdap: { ageDays: async () => 6000, transferDays: async () => d } });
    const recent = await judge({}, withTransfer(30));
    assert.match(sign(recent, 'dangerous-links').text, /not settled by the lookups: targetq\.example changed registrar 30 days ago/);
    assert.equal(sign(await judge({}, withTransfer(400)), 'established-typo-link').weight, 0, 'an old transfer says nothing');
});

test('0.6.128: a link left flagged only because a lookup didn\'t answer is marked for a later check; one found against isn\'t', async () => {
    const unanswered = await judge({}, intelOf({ verdict: 'unknown' }));
    assert.equal(unanswered.checks.typoUnvouched, 5, JSON.stringify(unanswered.checks));
    assert.match(sign(unanswered, 'dangerous-links').text, /Cloudflare Security didn't answer for it\); checked again later/);
    assert.equal((await judge({}, intelOf({ days: null }))).checks.typoUnvouched, 5, 'no age from the registry');
    assert.equal((await judge({}, intelOf({ verdict: 'unsafe' }))).checks.typoUnvouched, undefined, 'blocked: nothing to wait for');
    assert.equal((await judge({}, intelOf({ days: 40 }))).checks.typoUnvouched, undefined, 'new: nothing to wait for');
    assert.equal((await judge({ dmarc: 'fail' }, intelOf({ verdict: 'unknown' }))).checks.typoUnvouched, undefined, 'the sender not verified');
});
