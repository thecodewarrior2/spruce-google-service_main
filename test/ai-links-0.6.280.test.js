'use strict';
// (0.6.280) The links the AI is told about: a template's logo, social icons and footer links no longer fill its list of
// 8 before the link the email is about. Flagged links first, then each site not yet listed, kept in the email's order.
// Made-up sender and sites (rewards-wallet.example, claim-points.example).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example';
const header = ['logo|https://www.rewards-wallet.example/', 'icon Facebook|https://www.facebook.com/rw', 'icon Instagram|https://www.instagram.com/rw',
    'icon X|https://x.com/rw', 'View in browser|https://www.rewards-wallet.example/view', 'Unsubscribe|https://www.rewards-wallet.example/u',
    'Privacy|https://www.rewards-wallet.example/privacy', 'Contact us|https://www.rewards-wallet.example/contact'];
const eml = (links) => Buffer.from([
    'From: news@rewards-wallet.example', `To: reader@${ORG}`, 'Subject: Your points are waiting',
    'Message-ID: <ai-links-1@rewards-wallet.example>', 'Date: Sun, 20 Dec 2026 10:00:00 +0000', 'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8', '',
    `<html><body>${links.map(x => { const [t, u] = x.split('|'); return `<p><a href="${u}">${t}</a></p>`; }).join('')}<p>Your points are waiting. Claim them before they expire.</p></body></html>`
].join('\r\n'));
const aiLinks = async (links) => {
    const r = await analyze(await readMessage(eml(links)), { mailbox: `reader@${ORG}`, orgDomains: [ORG], readAttachments: false, keepAiFacts: true });
    return ((r.aiFacts || {}).links || []).map(l => `${l.text}|${l.host}`);
};

test('the link the email is about is told to the AI after a template header of 8 links', async () => {
    const got = await aiLinks([...header, 'Claim your points|https://claim-points.example/now']);
    assert.equal(got.length, 8);
    assert.ok(got.includes('Claim your points|claim-points.example'), got.join(', '));
    // The rest stay in the email's order, and every site is still listed.
    assert.deepEqual(got.filter(x => !x.startsWith('Claim')).map(x => x.split('|')[1]).slice(0, 4), ['www.rewards-wallet.example', 'www.facebook.com', 'www.instagram.com', 'x.com']);
});

test('an email of 8 links or fewer is told the same as before', async () => {
    const got = await aiLinks(header);
    assert.deepEqual(got.map(x => x.split('|')[0]), header.map(x => x.split('|')[0]));
});
