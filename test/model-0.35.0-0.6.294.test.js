'use strict';
// (0.6.294) phish-tiny 0.35.0, through the service: kinds of phishing it learned (two of the three 0.34.0 read as safe) and
// their genuine counterparts.
// Only the AI's own answer is checked (the rules have their own tests). Everything here is made up, and written for this
// test: none of it is from the model's training or its check sets.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example', USER = `sam.testwood@${ORG}`, OTHER = 'riverbend-isd.example';
const NOW = Date.UTC(2026, 11, 25, 12);
const mail = ({ from, dom, dmarc = 'pass', subject, body, replyTo = '' }) => Buffer.from([`From: ${from}`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []), `To: ${USER}`,
    `Subject: ${subject}`, 'Message-ID: <m35@mailhost-madeup.example>',
    `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=${dmarc === 'pass' ? 'pass' : 'fail'} smtp.mailfrom=${dom}; dmarc=${dmarc} header.from=${dom}`,
    'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', body, ''].join('\r\n'));
const share = (title) => mail({ from: '"Kim Samplefield (via Google Docs)" <drive-shares-dm-noreply@google.com>', dom: 'google.com', replyTo: `"Kim Samplefield" <kim.samplefield@${OTHER}>`,
    subject: `Document shared with you: "${title}"`, body: `<p>Kim Samplefield shared a document</p><p>Kim Samplefield (kim.samplefield@${OTHER}) has invited you to view the following document:</p>`
        + `<p>${title}</p><p>Kim Samplefield is outside your organization.</p><p><a href="https://docs.google.com/document/d/1ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210/edit">Open</a></p>` });
const carrier = (dmarc, href, text) => mail({ from: '"FedEx" <noreply@fedex.com>', dom: 'fedex.com', dmarc, subject: 'Your parcel is on the van today',
    body: `<p>Your parcel is on the van and should reach you this afternoon.</p><p>Follow it here: <a href="${href}">${text}</a></p>` });
const EMAILS = {
    payShare: share('PAYROLL NOTICE FOR ALL MSD EMPLOYEES'),
    plainShare: share('Regional science fair schedule'),
    forgedCarrier: carrier('fail', 'https://van-tracker-madeup.example/p/88', 'www.fedex.com/follow'),
    realCarrier: carrier('pass', 'https://www.fedex.com/follow/88', 'Follow my parcel'),
    paidRenewal: mail({ from: '"Entity Filing Desk" <desk@entity-filing-madeup.example>', dom: 'entity-filing-madeup.example', subject: 'Your SAM.gov registration lapses this week',
        body: '<p>Our records show your entity registration in SAM.gov lapses this week. Pay the 495 renewal fee now so your federal funding is not interrupted.</p><p><a href="https://entity-filing-madeup.example/pay">Renew now</a></p>' })
};
const ai = async (raw) => (await analyze(await readMessage(raw, { ownDomains: [ORG] }), { mailbox: USER, orgDomains: [ORG], intel: null, now: NOW, firstTime: true })).ai.probability;

test('an outside payroll share and a paid "registration renewal" notice are phishing to the AI (0.34.0: 10% and 1%)', async () => {
    for (const k of ['payShare', 'paidRenewal']) { const p = await ai(EMAILS[k]); assert.ok(p >= 0.65, `${k} ${p}`); }
});

test('a calm notice forged from a carrier\'s own address, its link elsewhere, is phishing', async () => {
    const p = await ai(EMAILS.forgedCarrier); assert.ok(p >= 0.9, `forgedCarrier ${p}`);
});

test('the genuine counterparts stay genuine: an ordinary outside share, the carrier\'s own notice', async () => {
    for (const k of ['plainShare', 'realCarrier']) { const p = await ai(EMAILS[k]); assert.ok(p < 0.2, `${k} ${p}`); }
});
