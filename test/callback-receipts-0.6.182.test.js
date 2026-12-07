'use strict';
// 0.6.182: a payment service's receipt ("Sam paid you", "You sent") is not the "call this number" scam because its own footer
// says "if you don't recognize this payment, contact <service> support at <number>". Invoices and money requests whose note
// gives a number still are. Every name, address, amount and number here is made up (the fictional 555 numbers).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { callbackSigns, payServiceReceipt } = require('../src/engine/callback');
const { decide } = require('../src/policy');
const { loadConfig } = require('../src/config');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example', USER = `pat.madeup@${ORG}`;
const enforce = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: USER, MODE: 'enforce' });
const FOOTER = 'If you don\'t recognize this payment, please contact PayPal customer support at (555) 014-4430.';
const RECEIPT = `Sam Testwood paid you $42.00\nFor: pizza night\nTransaction ID 0000-1111\nThe money is in your PayPal balance.\n${FOOTER}`;
const REQUEST = `Sam Testwood requests $480.00\nNote: If you did not authorize this charge, call (555) 014-9921 to cancel it.\nPay or decline in the app.\n${FOOTER}`;
const mail = ({ from = 'service@paypal.com', subject, body, dmarc = 'pass' }) => Buffer.from([`From: "PayPal" <${from}>`, `To: ${USER}`, `Subject: ${subject}`,
    'Message-ID: <rc1@paypal.com>', `Authentication-Results: mx.google.com; dkim=pass header.i=@${from.split('@')[1]}; spf=pass; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/plain; charset=utf-8', '', body].join('\r\n'));
const judge = async (raw) => { const r = await analyze(await readMessage(raw), { mailbox: USER, orgDomains: [ORG], intel: null }); return { r, action: decide(r, enforce, {}).action }; };
const callbackish = (r) => r.signals.filter(s => /^callback/.test(s.kind || '') || /call a phone number/.test(s.text || ''));

test('a verified receipt from a payment service, with its footer\'s support number: no callback sign, not moved', async () => {
    for (const [subject, body] of [['Sam Testwood paid you $42.00', RECEIPT],
        ['You paid Sam Testwood $18.50', `You paid Sam Testwood $18.50\nFor: lunch\n${FOOTER}`],
        ['You completed Sam Testwood\'s request', `You completed Sam Testwood's request for $30.00\n${FOOTER}`],
        ['Sam Testwood sent you $25.00', `Sam Testwood sent you $25.00.\nDon't recognize this payment? Contact support at 555-014-1940.`]]) {
        const { r, action } = await judge(mail({ subject, body }));
        assert.deepEqual(callbackish(r), [], subject);
        assert.notEqual(action, 'move', subject);
    }
});

test('still the scam: a request or invoice through the service whose note gives a number, a penny receipt, an unverified receipt', async () => {
    const { r } = await judge(mail({ subject: 'Sam Testwood requests $480.00', body: REQUEST }));
    assert.ok(r.signals.some(s => s.kind === 'callback-pay-note' && s.weight === 5), 'a money request');
    assert.ok(r.signals.some(s => /call a phone number/.test(s.text || '')), 'and the engine\'s own sign');
    const at = (o) => callbackSigns(E, Object.assign({ subject: 'Payment', senderAddress: 'service@paypal.com', verified: true }, o));
    assert.deepEqual(at({ bodyText: 'Fakewell Supplies sent you an invoice for $399.00. Note: If you did not authorize this payment, call 1-808-555-0142 to cancel.' }).map(s => s.kind), ['callback-pay-note']);
    // A few cents "sent" with the scam's text in the note: the way a note is slipped into a receipt.
    assert.deepEqual(at({ bodyText: 'Fakewell Billing sent you $0.01\nNote: your order of $899.00 was charged. If you did not authorize it, call 1-808-555-0142.' }).map(s => s.kind), ['callback-pay-note']);
    // Gmail couldn't confirm the sender: no exemption.
    assert.equal(payServiceReceipt(E, { subject: 'paid you', bodyText: RECEIPT, senderAddress: 'service@paypal.com', verified: false }), false);
    // Not a payment service: no exemption.
    assert.equal(payServiceReceipt(E, { subject: 'paid you', bodyText: RECEIPT, senderAddress: 'venmo@venmo-receipts.example', verified: true }), false);
    // A receipt that also asks you to pay: a request.
    assert.equal(payServiceReceipt(E, { subject: 'Payment received', bodyText: `Payment received. Your next invoice of $90.00 is due on Friday.\n${FOOTER}`, senderAddress: 'service@paypal.com', verified: true }), false);
    assert.equal(payServiceReceipt(E, { subject: 'Sam Testwood paid you $42.00', bodyText: RECEIPT, senderAddress: 'service@paypal.com', verified: true }), true);
});
