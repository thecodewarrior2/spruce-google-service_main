'use strict';
// 0.6.288: an outside Google Docs share of a document named as pay business ("PAYROLL NOTICE", "Salary adjustment"),
// the lure of the campaigns that take over one school system's account and share a document with another district's
// staff. 1.5 for the pay title; 1 more when the title also names the reader's organization (its name or its initials).
// Every address, name and title here is made up (maple-schools.example; riverbend-isd.example is another district).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const N = require('../src/engine/notifications');
const { decide } = require('../src/policy');
const { loadConfig } = require('../src/config');
const spruce = require('../src/engine/spruce');

const ORG = 'maple-schools.example', USER = `sam.testwood@${ORG}`, OTHER = 'riverbend-isd.example';
const E = spruce.load();
const GOOGLE = 'Authentication-Results: mx.google.com; dkim=pass header.i=@google.com; spf=pass; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=google.com';
const share = ({ title, from = `kim.samplefield@${OTHER}`, name = 'Kim Samplefield' }) => Buffer.from([
    `From: "${name} (via Google Docs)" <drive-shares-dm-noreply@google.com>`, `Reply-To: "${name}" <${from}>`, `To: ${USER}`,
    `Subject: Document shared with you: "${title}"`, 'Message-ID: <p1@docs-share.google.com>', GOOGLE, 'Content-Type: text/html; charset=utf-8', '',
    `<p>${name} shared a document</p><p>${name} (${from}) has invited you to view the following document:</p><p>${title}</p>` +
    '<p><a href="https://docs.google.com/document/d/1ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210/edit">Open</a></p>'].join('\r\n'));
const judge = async (raw) => analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], firstTime: true });
const kinds = (r) => r.signals.filter(s => /^share-(pay-title|title-org)$/.test(s.kind)).map(s => [s.kind, s.weight]);
const enforce = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'enforce' });
const signs = (title, o = {}) => N.sharePayTitleSigns(E, Object.assign({ subject: `Document shared with you: "${title}"`, orgDomains: [ORG], sharerAddress: `kim.samplefield@${OTHER}` }, o)).map(s => s.kind);

test('the shared title: pay business, and the reader\'s organization\'s initials or name on it', () => {
    assert.deepEqual(signs('ATTENTION: PAYROLL NOTICE:MSD'), ['share-pay-title', 'share-title-org']);
    assert.deepEqual(signs('Salary adjustment 2027 (MCPS staff)'), ['share-pay-title', 'share-title-org']);
    assert.deepEqual(signs('Direct deposit update'), ['share-pay-title']);
    assert.deepEqual(signs('Conference payroll of speakers'), ['share-pay-title']);
    assert.deepEqual(signs('RISD payroll notice'), ['share-pay-title'], 'another letter: not the reader\'s initials');
    assert.deepEqual(signs('MSD payroll notice', { sharerAddress: `kim.samplefield@meadow-sd.example` }), ['share-pay-title'],
        'the sharer\'s own initial: its own organization\'s document');
    assert.deepEqual(signs('Unit 4 lesson plans'), []);
    assert.deepEqual(signs('MSD field trip forms'), [], 'the initials alone are not a sign');
    assert.deepEqual(signs('Payload diagrams'), [], 'whole words only');
    assert.equal(N.shareTitleOf('', 'Kim Samplefield shared an item with you:\n\nW-2 forms 2026\n\nOpen'), 'W-2 forms 2026');
    assert.deepEqual(N.sharePayTitleSigns(E, { subject: 'Weekly update', bodyText: 'Kim Samplefield shared an item with you:\n\nW-2 forms 2026', orgDomains: [ORG] }).map(s => s.kind),
        ['share-pay-title'], 'the notice\'s "shared an item with you" line');
});

test('an outside share titled as the district\'s payroll notice is moved; an ordinary outside share is not', async () => {
    const lure = await judge(share({ title: 'ATTENTION: PAYROLL NOTICE:MSD' }));
    assert.deepEqual(kinds(lure), [['share-pay-title', 1.5], ['share-title-org', 1]]);
    assert.equal(lure.status, 'flagged');
    assert.equal(decide(lure, enforce, {}).action, 'move');
    const plain = await judge(share({ title: 'Regional science fair schedule' }));
    assert.deepEqual(kinds(plain), []);
    assert.notEqual(decide(plain, enforce, {}).action, 'move');
});

test('a colleague\'s own share (inside) of a payroll document: no sign', async () => {
    const own = await judge(share({ title: 'Payroll calendar 2027 MSD', from: `dana.madeup@${ORG}`, name: 'Dana Madeup' }));
    assert.deepEqual(kinds(own), []);
    assert.equal(decide(own, enforce, {}).action, 'none');
});
