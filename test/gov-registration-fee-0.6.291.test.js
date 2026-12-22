'use strict';
// 0.6.291: gov-registration-fee: a renewal notice for a registration the government keeps for free (SAM.gov's entity
// registration, Grants.gov, a state's annual report, labor-law posters) from a sender that isn't the government and links
// to its own site: firms that charge for it. Every sender, domain, number and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example', USER = `kim.madeup@${ORG}`;
const NOW = Date.UTC(2026, 11, 22, 12);
const FIRM = 'renewals@fedfile-madeup.example';
const FIRM_LINK = 'https://trk.fedfile-madeup.example/click/1';

function email({ subject, body, from = FIRM, link = FIRM_LINK, reply = false }) {
    const dom = from.split('@')[1];
    const auth = [`Authentication-Results: mx.google.com; dkim=pass header.i=@${dom}; spf=pass smtp.mailfrom=${from}; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=${dom}`];
    const html = `<p>${body}</p>${link ? `<p><a href="${link}">Renew now</a></p>` : ''}`;
    return Buffer.from([`From: Renewals <${from}>`, `To: ${USER}`, `Subject: ${subject}`, `Message-ID: <m1@${dom}>`,
        ...(reply ? [`In-Reply-To: <earlier@${ORG}>`, `References: <earlier@${ORG}>`] : []),
        ...auth, 'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', html, ''].join('\r\n'));
}
async function judge(o, ctx = {}) {
    const r = await analyze(await readMessage(email(o), { ownDomains: [ORG] }), { mailbox: USER, orgDomains: [ORG], firstTime: true, now: NOW, ...ctx });
    return { score: r.score, kinds: Object.fromEntries(r.signals.filter(s => s.kind && s.weight).map(s => [s.kind, s.weight])) };
}

test('gov-registration-fee: a paid firm\'s renewal notice for a free registration', async () => {
    const sam = await judge({
        subject: 'Maple Schools, SAM Renewal UEI - QX7MADEUP123',
        body: 'Your registration with SAM.gov is nearing its expiration date. Renew your SAM registration by clicking the link below. We are an independent firm. We facilitate the process with the federal government for businesses.',
    });
    assert.equal(sam.kinds['gov-registration-fee'], 4);
    assert.ok(sam.score >= 5, `moved: ${sam.score}`);
    for (const [subject, body] of [
        ['Action required', 'Your SAM registration expires in 30 days. Renew today to keep receiving federal funds.'],
        ['Annual report due', 'Your annual report filing is due for your business registration. Avoid a lapse: file today.'],
        ['Poster compliance', 'Your labor law posters are expired. Order the 2027 federal and state labor law posters now.'],
    ]) assert.equal((await judge({ subject, body })).kinds['gov-registration-fee'], 3, subject);
});

test('gov-registration-fee: not the government\'s own notice, a reminder pointing to SAM.gov, or other mentions', async () => {
    const own = await judge({ from: 'noreply@agency-madeup.gov', link: 'https://www.agency-madeup.gov/renew',
        subject: 'Your SAM registration is expiring', body: 'Your entity registration expires in 30 days. Renew it at no cost.' });
    assert.equal(own.kinds['gov-registration-fee'], undefined);
    const reminder = await judge({ from: 'grants@state-dept-madeup.example', link: 'https://sam.gov/entity-registration',
        subject: 'Reminder', body: 'Districts: please check that your SAM registration has not expired before the grant deadline.' });
    assert.equal(reminder.kinds['gov-registration-fee'], undefined);
    for (const body of [
        'Thanks for the order. Kim Madeup, Account Manager. SAM UEI: QX7MADEUP123, CAGE CODE: 0MADE. Quote expires in 30 days.',
        'New SAM.gov contract opportunities this week. Registration for the webinar closes Friday.',
    ]) assert.equal((await judge({ subject: 'News', body })).kinds['gov-registration-fee'], undefined, body);
    assert.equal((await judge({ subject: 'Re: SAM renewal', body: 'Your SAM registration expires soon; we can renew it. We are an independent firm.', reply: true })).kinds['gov-registration-fee'], undefined);
    assert.equal((await judge({ subject: 'SAM renewal', body: 'Your SAM registration expires soon. We are an independent firm.', link: null })).kinds['gov-registration-fee'], undefined);
});
