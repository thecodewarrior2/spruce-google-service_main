'use strict';
// (0.6.278) wal-mart.com is Walmart's own domain (its older name), not a look-alike of walmart.com; a name that differs from a
// brand's only by a hyphen is said as such; and an admin's Mark safe on an email flagged for a link's look-alike puts that
// link's domain on the allowed link domains, where the look-alike check passes it over (Undo takes it off). Made-up people,
// school and look-alike domains (amaz0n-deals.example).
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example';
const PAT = `pat.fakewell@${ORG}`, ADMIN = `it.madeup@${ORG}`;
const problem = (host) => E.detectLinkProblem('', `https://${host}/`, `https://${host}/`, new Set(), {});

test('wal-mart.com is Walmart\'s own; its look-alikes still are', () => {
    assert.equal(problem('wal-mart.com'), null);
    assert.equal(problem('www.wal-mart.com'), null);
    assert.match(problem('wal-mart-login.com'), /look-alike domain/);
    assert.match(problem('walmart-secure.com'), /look-alike domain/);
    assert.match(problem('wa1mart.com'), /look-alike characters/);
});

test('a brand\'s name with only a hyphen added is said so, not "look-alike characters"', () => {
    assert.equal(problem('pay-pal.com'), 'look-alike domain: pay-pal.com is paypal.com\'s name with a hyphen added');
    assert.match(problem('paypa1.com'), /imitates paypal\.com with look-alike characters/);
});

test('an allowed link domain isn\'t called a look-alike; the other link checks still apply', () => {
    const ok = (h) => h === 'amaz0n-deals.example' || h.endsWith('.amaz0n-deals.example');
    assert.match(problem('amaz0n-deals.example'), /look-alike domain/);
    assert.equal(E.detectLinkProblem('', 'https://amaz0n-deals.example/', 'https://amaz0n-deals.example/', new Set(), { lookalikeOk: ok }), null);
    assert.match(E.detectLinkProblem('www.other-store.example', 'https://amaz0n-deals.example/', 'https://amaz0n-deals.example/', new Set(), { lookalikeOk: ok }) || '', /.+/,
        'link text naming another site is still flagged');
});

const raw = (to) => Buffer.from([
    'From: "Deals Desk" <news@deals-desk.example>', `To: ${to}`, 'Subject: This week\'s deals', `Message-ID: <m${Math.random().toString(36).slice(2)}@deals-desk.example>`,
    'Authentication-Results: mx.google.com; dkim=pass header.i=@deals-desk.example; spf=pass; dmarc=pass header.from=deals-desk.example',
    'Content-Type: text/html; charset=utf-8', '', '<p>New deals this week.</p><a href="https://shop.amaz0n-deals.example/week">See the deals</a>'].join('\r\n'));
const make = () => new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'monitor' }), store: new MemoryStore(),
    gmail: { labelId: async (u, n) => `L_${n}`, modify: async () => ({}) }, log: { error() {}, warn() {} } });
let n = 0;
const judge = async (svc) => svc.judge(PAT, { id: `m${++n}`, threadId: `t${n}`, internalDate: Date.now() }, await readMessage(raw(PAT)));
const lookalikeLinks = async (svc) => (await analyze(await readMessage(raw(PAT)), { mailbox: PAT, orgDomains: [ORG], firstTime: true, allowLinkDomains: svc.cfg.allowLinkDomains, readAttachments: false }))
    .links.filter(l => /^look-alike domain/.test(l.reason || ''));

test('an admin\'s Mark safe on a look-alike link adds its domain to the allowed link domains; Undo takes it off', async () => {
    const svc = make();
    const first = await judge(svc);
    assert.ok((first.links || []).some(l => /^look-alike domain: shop\.amaz0n-deals\.example/.test(l.reason || '')), JSON.stringify(first.links));
    const m = await svc.mark(first.key, true, ADMIN, { allowLinks: true });
    assert.deepEqual(m.linkDomainsAdded, ['amaz0n-deals.example']);
    assert.deepEqual(svc.cfg.allowLinkDomains, ['amaz0n-deals.example']);
    assert.ok((await svc.store.listEvents(0, { limit: 20 })).some(e => /amaz0n-deals\.example .*added to the allowed link domains/.test(e.text)));
    assert.deepEqual(await lookalikeLinks(svc), [], 'no longer called a look-alike');
    assert.ok(!(await svc.undoAnswer(first.key, ADMIN)).error);
    assert.deepEqual(svc.cfg.allowLinkDomains, []);
    assert.equal((await lookalikeLinks(svc)).length, 1, 'undone: a look-alike again');
});

test('not added by a moderator\'s answer, a Phishing answer, or for the organization\'s own domains', async () => {
    const svc = make();
    const a = await judge(svc);
    assert.equal((await svc.mark(a.key, true, ADMIN)).linkDomainsAdded, undefined, 'no allowLinks (a moderator, or the service\'s own answers)');
    const b = await judge(svc);
    await svc.mark(b.key, false, ADMIN, { allowLinks: true });
    assert.deepEqual(svc.cfg.allowLinkDomains, []);
    assert.deepEqual(await svc.allowLookalikeLinks({ links: [{ reason: `look-alike domain: ${ORG} imitates x` }], sender: { address: 'a@b.example' }, user: PAT }, ADMIN), []);
});
