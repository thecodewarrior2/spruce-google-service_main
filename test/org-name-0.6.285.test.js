'use strict';
// (0.6.285) The organization's own name in a sender's name, as its name and not a place's: the first word of a district's
// domain is often its county's or town's, which local shops and ranches carry too. Every name and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { claimsOrgName } = require('../src/engine/gap-signs');

test('the first word of a one-word domain counts only as the organization\'s name, with a school-system or department word', () => {
    const O = ['maple.k12.example'];
    for (const n of ['Maple Schools', 'Maple County Schools', 'MAPLE COUNTY SCHOOL DISTRICT', 'Maple School District', 'Maple ISD', 'Maple Payroll',
        'Maple HR', 'Maple IT Help Desk', 'School District of Maple County', 'Board of Education of Maple', 'Maple Public Schools Benefits'])
        assert.equal(claimsOrgName(n, O), true, n);
    for (const n of ['Maple Ranch Supply', 'MAPLE RANCH SUPPLY', 'Maple Feed & Seed', 'Bank of Maple', 'Maplewood Pharmacy', 'The Maple Times',
        'Maple County Fair', 'Maple Farm Credit', 'Maple Schoolhouse Antiques', '', null])
        assert.equal(claimsOrgName(n, O), false, String(n));
});

test('a domain of several words is the whole name: it counts by itself', () => {
    const O = ['maple-schools.example'];
    assert.equal(claimsOrgName('Maple Schools', O), true);
    assert.equal(claimsOrgName('Maple Schools Benefits', O), true);
    assert.equal(claimsOrgName('maple-schools IT', O), true);
    assert.equal(claimsOrgName('Maple Ranch Supply', O), false);
    assert.equal(claimsOrgName('Maple Schoolsupply Co', O), false);
});

const ORG = 'maple.k12.example', USER = `lee.testwood@${ORG}`;
const mail = (from, dmarc) => readMessage(Buffer.from([`From: ${from}`, `To: ${USER}`, 'Subject: eReceipt for your purchase', 'Message-ID: <r1@madeup.example>',
    'Date: Mon, 21 Dec 2026 15:00:00 +0000', `Authentication-Results: mx.google.com; spf=pass; dmarc=${dmarc}`, 'Content-Type: text/html', '',
    '<p>Thank you for shopping with us. Your receipt total is shown below.</p><p>Fence posts 4, wire 1 roll.</p>'].join('\r\n')));
const run = async (from, dmarc = 'none') => analyze(await mail(from, dmarc), { mailbox: USER, orgDomains: [ORG], intel: null });
const kinds = (r) => (r.signals || []).filter(x => x.weight > 0).map(x => x.kind);

test('a local shop named after the county, with no DMARC: no "your organization\'s name"', async () => {
    const shop = await run('MAPLE RANCH SUPPLY <info@mapleranchsupply-madeup.example>');
    assert.ok(!kinds(shop).includes('role-name-outside'), kinds(shop).join(' '));
    assert.ok(!(shop.signals || []).some(x => /your organization's name/.test(String(x.text || ''))));
    // The district's own name on the same kind of sender still counts
    const clone = await run('Maple County Schools Payroll <payroll@madeup-payroll-notices.example>');
    assert.ok(kinds(clone).includes('role-name-outside'), kinds(clone).join(' '));
});
