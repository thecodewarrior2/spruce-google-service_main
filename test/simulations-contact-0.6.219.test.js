'use strict';
// 0.6.219: the training link domains are public (every customer of the vendor links to them), so an email whose links all
// go there could carry its lure another way. A Reply-To at another domain, a phone number or an outside address in the text
// breaks a link-domain match; a header rule (secret token or sending addresses) still matches. Every address, number (the
// fictional 555 ones) and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const sims = require('../src/simulations');
const { readMessage } = require('../src/engine/mime');

const ORG = 'maple-schools.example', USER = `pat.fakewell@${ORG}`;
const VENDOR = 'phish-vendor-training.example';
const mail = ({ headers = [], body }) => Buffer.from([...headers, 'From: notice@parcel-alerts.example', `To: ${USER}`, 'Subject: Your package',
    'Message-ID: <c220@parcel-alerts.example>', 'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', body].join('\r\n'));
const LINK = `<a href="https://track.${VENDOR}/p">Track it</a>`;
const m = async (raw, st) => sims.matchTraining(E, await readMessage(raw), st);
const dom = { rules: [], domains: [VENDOR] };

test('a link-domain match still lets a plain training email through, also one naming the reader or the vendor', async () => {
    assert.equal((await m(mail({ body: `<p>Your parcel is waiting. ${LINK}</p>` }), dom)).by, 'links');
    assert.equal((await m(mail({ body: `<p>Sent to ${USER}. Questions: help@${VENDOR}. ${LINK}</p>` }), dom)).by, 'links');
    assert.equal((await m(mail({ headers: ['Reply-To: desk@parcel-alerts.example'], body: `<p>${LINK}</p>` }), dom)).by, 'links', 'a Reply-To at the sender\'s own domain');
});

test('a Reply-To elsewhere, a phone number or an outside address in the text: not matched by its links', async () => {
    assert.equal(await m(mail({ headers: ['Reply-To: claims.desk@other-mailbox.example'], body: `<p>${LINK}</p>` }), dom), null, 'Reply-To');
    assert.equal(await m(mail({ body: `<p>Call 555-010-0199 to release it. ${LINK}</p>` }), dom), null, 'a phone number');
    assert.equal(await m(mail({ body: `<p>Call (555) 010 0199. ${LINK}</p>` }), dom), null, 'written another way');
    assert.equal(await m(mail({ body: `<p>Send your ID to release.desk@other-mailbox.example. ${LINK}</p>` }), dom), null, 'an outside address');
    assert.equal(sims.otherContact(E, { senderAddress: 'a@parcel-alerts.example', replyTo: [], to: [USER], subject: 'Hi', visibleText: 'Order 1234567890 shipped' }, [VENDOR]), null, 'a number that is no phone number');
});

test('a header rule (secret token) still matches a vendor\'s reply-to or callback exercise', async () => {
    const byToken = { rules: [sims.ruleFrom({ name: 'Vendor', header: 'X-KB4TOKEN', value: 'madeup-token-220' }).rule], domains: [VENDOR] };
    const r = await m(mail({ headers: ['X-KB4TOKEN: madeup-token-220', 'Reply-To: claims.desk@other-mailbox.example'], body: `<p>Call 555-010-0199. ${LINK}</p>` }), byToken);
    assert.equal(r.by, 'header');
});
