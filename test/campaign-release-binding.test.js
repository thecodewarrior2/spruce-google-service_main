'use strict';
// 0.6.105: an admin's dismissal of a campaign (its key is only the From domain and subject, which anyone can write)
// covers a later copy only when Gmail confirmed the sender and its links go where the dismissed copies' did; never
// against strong evidence. Every address and domain is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const svc = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `a@${ORG}` }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
const link = (u) => ({ url: u, finalUrl: u });

test('a dismissal covers a confirmed sender\'s copies with the dismissed links only', () => {
    const cs = { decision: 'released', linkDomains: ['bulletin-site.example'] };
    assert.equal(svc.releasedCovers(cs, { links: [link('https://www.bulletin-site.example/w/1')] }, true), true);
    assert.equal(svc.releasedCovers(cs, { links: [link('https://www.bulletin-site.example/w/1')] }, false), false, 'a forged From (no DMARC pass)');
    assert.equal(svc.releasedCovers(cs, { links: [link('https://evil-login.example/x')] }, true), false, 'a new link domain');
    assert.equal(svc.releasedCovers(cs, { strong: true, links: [] }, true), false, 'strong evidence');
    assert.equal(svc.releasedCovers({ decision: 'released' }, { links: [link('https://anything.example/')] }, true), true, 'dismissed before 0.6.105: a confirmed sender');
    assert.equal(svc.releasedCovers({ decision: 'released' }, { links: [] }, false), false);
});

test('the auto-answer and the brake follow it', async () => {
    const key = 'k-campaign-1';
    await svc.store.setCampaign(key, { decision: 'released', decidedBy: `it@${ORG}`, linkDomains: ['bulletin-site.example'] });
    const decision = { action: 'move', trigger: 'rules', why: 'signs' };
    assert.equal(await svc.autoAnswerOf({ links: [link('https://evil-login.example/x')] }, true, decision, key), null);
    assert.equal((await svc.autoAnswerOf({ links: [link('https://bulletin-site.example/a')] }, true, decision, key)).kind, 'campaign');
    const held = await svc.brakes(decision, { links: [link('https://evil-login.example/x')], senderVerified: true }, key, 'Weekly bulletin', Date.now());
    assert.notEqual(held.decision.action, 'flag', 'not exempted');
});
