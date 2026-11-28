'use strict';
// 0.6.105: the retraining export keeps a mailbox name only when it is role words alone, and an attachment's name only as
// "file" and its file-type endings; the file check catches both. Every name and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const T = require('../src/training');

const ORG = 'maple-schools.example', ME = `pat.fakewell@${ORG}`;
const ex = (senderAddress, more = {}, label = 1) => T.deidentify(Object.assign({ subject: 'Schedule', senderName: 'Office', senderAddress, bodyText: 'See the schedule from Jordan Madeup attached.', links: [] }, more), { mailbox: ME, orgDomains: [ORG], label });

test('a role word followed by a name is a person\'s mailbox: "sender", and the name is taken out of the text', () => {
    assert.equal(ex('admin.jordan.madeup@district-office.example').senderAddress, 'sender@district-office.example');
    // A genuine email (label 0) loses its sender's name in the text too.
    assert.doesNotMatch(ex('admin.jordan.madeup@district-office.example', {}, 0).bodyText, /jordan|madeup/i);
    assert.equal(ex('billing@vendor-payments.example').senderAddress, 'billing@vendor-payments.example');
    assert.equal(ex('no-reply@vendor-payments.example').senderAddress, 'no-reply@vendor-payments.example');
    assert.equal(ex('alerts.billing@vendor-payments.example').senderAddress, 'alerts.billing@vendor-payments.example');
});

test('attachment names: "file" and real file-type endings only; a double extension stays', () => {
    const f = ex('billing@vendor-payments.example', { attachments: [{ name: 'Jordan.Madeup.pdf', type: 'application/pdf' }, { name: 'Invoice.pdf.exe', type: '' }, { name: 'report.48213.pdf', type: '' }] });
    assert.deepEqual(f.attachments.map(a => a.name), ['file.pdf', 'file.pdf.exe', 'file.pdf']);
});

test('the file check flags a kept mailbox name and a kept file-name part', () => {
    const row = (facts) => ({ label: 1, class: 'phishing', facts: Object.assign({ subject: 's', senderName: '', bodyText: 'b', links: [] }, facts) });
    assert.ok(T.problems(row({ senderAddress: 'admin.jordan.madeup@x.example' })).some(p => /may be a person's mailbox name/.test(p)));
    assert.ok(T.problems(row({ senderAddress: 'sender@x.example', attachments: [{ name: 'file.Madeup.pdf' }] })).some(p => /keeps part of a file name/.test(p)));
    assert.deepEqual(T.problems(row({ senderAddress: 'billing@x.example', attachments: [{ name: 'file.pdf' }] })), []);
});
