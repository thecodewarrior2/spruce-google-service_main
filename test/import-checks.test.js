'use strict';
// 0.6.173: Settings → Backup's import checks each Sender list and remembered-answer entry it adds or changes as that list's
// own page does. Every address and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const B = require('../src/settings-backup');

const ORG = 'maple-schools.example', ADMIN = `it.madeup@${ORG}`;
function svcOf() {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `pat.fakewell@${ORG}`, MODE: 'monitor' });
    const store = new MemoryStore();
    return { cfg, store, service: new Service({ cfg, store, gmail: {}, log: { error() {}, warn() {} } }) };
}
const fileOf = (sections) => JSON.stringify({ format: B.FORMAT, formatVersion: B.FORMAT_VERSION, version: '0.6.173', exportedAt: '2026-12-07T00:00:00Z', exportedBy: ADMIN, orgDomains: [ORG], sections });

test('a DMARC exception for your own staff address is left out of an import, and never used if it is on the list anyway', async () => {
    const x = svcOf();
    const future = Date.now() + 365 * 86400000;
    const f = B.parseFile(fileOf({ senders: { dmarcExceptions: {
        [`head.madeup@${ORG}`]: { pin: { kind: 'spf', domain: 'attacker-madeup.example' }, shared: false, by: ADMIN, at: 1 },
        'billing@vendor-madeup.example': { pin: { kind: 'spf', domain: 'sendgrid.net' }, shared: false, by: ADMIN, at: future }
    } } }));
    const p = await B.previewImport(f, { service: x.service, store: x.store, cfg: x.cfg });
    const part = p.sections.find(s => s.id === 'senders').parts.find(q => q.name === 'dmarcExceptions');
    assert.strictEqual(part.added, 1);
    assert.deepStrictEqual(part.addedKeys, ['billing@vendor-madeup.example']);
    assert.strictEqual(part.refusedCount, 1);
    assert.match(part.refused[0].why, /own domains/);
    const out = await B.applyImport(f, { service: x.service, store: x.store, cfg: x.cfg, by: ADMIN, sections: ['senders'] });
    const done = out.done.find(d => d.id === 'senders');
    assert.ok(done.refused.dmarcExceptions.length === 1);
    const kept = await x.store.getState('dmarcExceptions');
    assert.deepStrictEqual(Object.keys(kept), ['billing@vendor-madeup.example']);
    assert.strictEqual(kept['billing@vendor-madeup.example'].shared, true, 'a shared sending service, whatever the file said');
    assert.ok(kept['billing@vendor-madeup.example'].at <= Date.now(), 'no date later than now');
    // On the list anyway (written before 0.6.173): never used for your own domains.
    await x.store.setState('dmarcExceptions', { [`head.madeup@${ORG}`]: { pin: { kind: 'spf', domain: 'attacker-madeup.example' }, shared: false, by: ADMIN, at: Date.now() } });
    x.service._dmarcExc = null;
    const facts = await x.service.withDmarcException({ senderAddress: `head.madeup@${ORG}`, auth: { dmarc: 'fail', spf: 'pass', spfDomain: 'attacker-madeup.example', smtpMailFrom: 'attacker-madeup.example', headerFrom: ORG } });
    assert.notStrictEqual(facts.auth.dmarc, 'pass');
    // (the same proof on an outside address does count: the check above is the own-domain rule, not a broken proof)
    await x.store.setState('dmarcExceptions', { 'billing@vendor-madeup.example': { pin: { kind: 'spf', domain: 'attacker-madeup.example' }, shared: false, by: ADMIN, at: Date.now() } });
    x.service._dmarcExc = null;
    const ok = await x.service.withDmarcException({ senderAddress: 'billing@vendor-madeup.example', auth: { dmarc: 'fail', spf: 'pass', spfDomain: 'attacker-madeup.example', headerFrom: 'vendor-madeup.example' } });
    assert.strictEqual(ok.auth.dmarc, 'pass');
});

test('company domains, proven domains and trusted lists refuse your own and personal mail domains; entries already here stay', async () => {
    const x = svcOf();
    await x.store.setState('confirmedDomains', { 'old-madeup.example': { name: 'Odd', by: ADMIN, at: 1 } });
    const f = B.parseFile(fileOf({ senders: {
        confirmedDomains: {
            'old-madeup.example': { name: 'Odd', by: ADMIN, at: 1 },
            [ORG]: { name: 'Google', by: ADMIN, at: 1, note: 'checked' },
            'gmail.com': { name: 'Google', by: ADMIN, at: 1, note: 'checked' },
            'goog-madeup.example': { name: 'Google', by: ADMIN, at: 1 },
            'goog-billing-madeup.example': { name: 'Google', by: ADMIN, at: 1, note: 'the registry page' }
        },
        provenDomains: { [ORG]: { at: 1 }, 'vendor-madeup.example': { at: 1 } },
        promoKept: { [`staff.madeup@${ORG}`]: { at: 1 }, 'news@vendor-madeup.example': { at: 1 } }
    }, remembered: { rememberedSafe: { fp1: { by: ADMIN, at: Date.now() + 86400000 * 900 } } } }));
    await B.applyImport(f, { service: x.service, store: x.store, cfg: x.cfg, by: ADMIN, sections: ['senders', 'remembered'] });
    assert.deepStrictEqual(Object.keys(await x.store.getState('confirmedDomains')).sort(), ['goog-billing-madeup.example', 'old-madeup.example']);
    assert.deepStrictEqual(Object.keys(await x.store.getState('provenDomains')), ['vendor-madeup.example']);
    assert.deepStrictEqual(Object.keys(await x.store.getState('promoKept')), ['news@vendor-madeup.example']);
    assert.ok((await x.store.getState('rememberedSafe')).fp1.at <= Date.now(), 'a remembered answer dated in the future expires as any');
});

test('a file whose key names aren\'t a list is refused, not a server error', () => {
    assert.throws(() => B.parseFile(fileOf({}).replace('"sections"', '"keys":{"data":"x","names":"safeBrowsing"},"sections"')), (e) => e.status === 400);
});
