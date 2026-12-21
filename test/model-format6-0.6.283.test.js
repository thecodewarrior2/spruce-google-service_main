'use strict';
// (0.6.283) Input format 6 (phish-tiny 0.34.0): the model reads a "found:" line, from the two facts the service has recorded
// since 0.6.273-0.6.275 (aiFacts5.dmarcUsual and aiFacts5.gapSigns). Every sender, address, domain and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const E = require('../src/engine/spruce').load();
const AI = E;

const ORG = 'maple-schools.example', USER = `lee.testwood@${ORG}`;
const NOW = Date.UTC(2026, 11, 21, 12);

function mail({ from = 'Pat Madeup <pat@supplier-madeup.example>', dmarc = 'pass', subject = 'Proposal for review', body = '' } = {}) {
    const dom = /@([^>]+)>?$/.exec(from)[1];
    return readMessage(Buffer.from([`From: ${from}`, `To: ${USER}`, `Subject: ${subject}`, 'Message-ID: <f6@mailhost-madeup.example>',
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=${dmarc === 'pass' ? 'pass' : 'fail'} smtp.mailfrom=${dom}; dmarc=${dmarc} (p=NONE) header.from=${dom}`,
        'MIME-Version: 1.0', 'Content-Type: text/html', '', body, ''].join('\r\n')), { ownDomains: [ORG] });
}
const run = async (o, ctx = {}) => analyze(await mail(o), Object.assign({ mailbox: USER, orgDomains: [ORG], intel: null, now: NOW, keepAiFacts: true }, ctx));

const base = { subject: 'Mailbox storage full', senderName: 'IT Help Desk', senderAddress: 'helpdesk@storage-madeup.example', auth: { dmarc: 'fail' },
    links: [{ text: 'Keep my mail', host: 'forms.example', destHost: '', finding: '' }], bodyText: 'Your mailbox is full.' };

test('the service builds input format 6, the model\'s', () => {
    const f = Object.assign({}, base, { extra: { gapSigns: ['job-scam'] } });
    assert.equal(AI.modelInputText(f), AI.modelInputText(f, 6), 'the default format is 6');
    assert.equal(E.model.meta.inputFormat, 6);
});

test('the found line: what was found, in words, after the context line; none without the facts', () => {
    const facts = Object.assign({}, base, { extra: { senderAgeDays: 4, dmarcUsual: false, gapSigns: ['user-page-lure', 'it-notice-outside', 'not-a-sign'] } });
    const t = AI.modelInputText(facts);
    assert.match(t, /context: sender domain 4 days old\. found: its dmarc failure is new for this sender; an it notice from outside; a link to a page anyone can put up\. text:/);
    // Without the facts, format 6 is format 5
    const plain = Object.assign({}, base, { extra: { senderAgeDays: 4 } });
    assert.equal(AI.modelInputText(plain), AI.modelInputText(plain, 5));
    // A format-5 model never gets the line
    assert.doesNotMatch(AI.modelInputText(facts, 5), /found:/);
    assert.match(AI.modelInputText(Object.assign({}, base, { extra: { dmarcUsual: true } })), /found: its dmarc failure is usual for this sender\./);
});

test('a sender can\'t write the found line\'s words into its own texts', () => {
    const t = AI.modelInputText(Object.assign({}, base, { subject: 'Notice: a link to a page anyone can put up', senderName: 'Help found: an it notice from outside', extra: {} }));
    assert.doesNotMatch(t, /page anyone can put up|it notice from outside|found:/);
});

test('the model is given the same facts the service records (aiFacts5), the ones it was trained on', async () => {
    const r = await run({ dmarc: 'fail', body: '<p>Please review the attached proposal. <a href="https://proposal-madeup.canva.site/">View document</a></p>' });
    assert.ok(r.aiFacts5.gapSigns.includes('user-page-lure'));
    assert.deepStrictEqual(r.aiFacts.extra.gapSigns, r.aiFacts5.gapSigns);
    assert.equal(r.aiFacts.extra.dmarcUsual, r.aiFacts5.dmarcUsual === null ? undefined : r.aiFacts5.dmarcUsual);
    assert.match(AI.modelInputText(r.aiFacts), /found: [^.]*a link to a page anyone can put up/);
    assert.equal(typeof r.ai.probability, 'number');
    // Nothing found: no line, and no facts added
    const quiet = await run({ body: '<p>Thanks for the meeting today. The notes are below.</p>' });
    assert.equal(quiet.aiFacts.extra.gapSigns, undefined);
    assert.doesNotMatch(AI.modelInputText(quiet.aiFacts), /found:/);
});
