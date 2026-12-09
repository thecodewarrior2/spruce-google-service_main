'use strict';
// (0.6.200) An outside email that passed DMARC on arrival, then was forwarded inside your organization (automatic forwarding
// or a rule's copy) after a compliance rule changed its subject: Gmail fails this copy but keeps the earlier result in a
// Google-sealed ARC set (mime.js arcForwarded). Made-up domains, people and seals only.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');

const OWN = ['maple-schools.example'];
const SENDER = 'pat.madeup@county-madeup.example';
const ar = (i, d, dmarc, from = 'county-madeup.example', id = 'mx.google.com') => [
    `ARC-Seal: i=${i}; a=rsa-sha256; t=1796827396; cv=pass;\r\n        d=${d}; s=arc-20260327;\r\n        b=AAAA${i}`,
    `ARC-Authentication-Results: i=${i}; ${id};\r\n       dkim=${dmarc === 'pass' ? 'pass' : 'fail'} header.i=@${from} header.s=selector2 header.b=AbCd${i};\r\n       spf=${dmarc === 'pass' ? 'pass' : 'fail'} (${id}: example) smtp.mailfrom=pat.madeup@${from};\r\n       dmarc=${dmarc} (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=${from}`];
function raw({ arc = 'pass', fwd = ['i=5; AbCdEf@maple-schools.example'], sets = [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'pass'), ar(2, 'google.com', 'pass')], extraBelow = [] } = {}) {
    return [
        'Delivered-To: lee.testwood@maple-schools.example',
        'Received: by 2002:a05:7001:b80b::1 with SMTP id x; Wed, 9 Dec 2026 06:43:17 -0800 (PST)',
        ...fwd.map(v => `X-Forwarded-Encrypted: ${v}`),
        ...sets[0],
        'Return-Path: <pat.madeup@county-madeup.example>',
        'Received: from mail-sor-f69.google.com (mail-sor-f69.google.com. [209.85.220.69]) by mx.google.com with SMTPS id y for <lee.testwood@maple-schools.example>; Wed, 09 Dec 2026 06:43:16 -0800 (PST)',
        `Authentication-Results: mx.google.com;\r\n       dkim=fail header.i=@county-madeup.example header.s=selector2 header.b=AbCd;\r\n       arc=${arc} (i=3 spf=pass dkim=pass dmarc=pass fromdomain=county-madeup.example);\r\n       spf=fail (google.com: example) smtp.mailfrom=pat.madeup@county-madeup.example;\r\n       dmarc=fail (p=QUARANTINE sp=QUARANTINE dis=NONE arc=pass) header.from=county-madeup.example`,
        ...sets.slice(1).flat(),
        ...extraBelow,
        'Received: from outbound.madeup-mailhost.example ([2001:db8::1]) by mx.google.com with ESMTPS id z for <kim.samplefield@maple-schools.example>; Wed, 09 Dec 2026 06:43:14 -0800 (PST)',
        `From: "Pat Madeup" <${SENDER}>`,
        'To: kim.samplefield@maple-schools.example',
        'Subject: [EXTERNAL] A question about enrollment',
        'Thread-Topic: A question about enrollment',
        'Date: Wed, 9 Dec 2026 14:43:05 +0000',
        'Message-ID: <made-up-1@madeup-mailhost.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=utf-8',
        '',
        'Good morning, how do I enroll in the virtual school? Thank you.',
        ''].join('\r\n');
}
const authOf = async (o, own = OWN) => (await readMessage(raw(o), { ownDomains: own })).auth;

test('forwarded inside your organization after passing: confirmed, with Gmail\'s own result on this copy kept', async () => {
    const a = await authOf({});
    assert.equal(a.dmarc, 'pass');
    assert.equal(a.spf, 'pass');
    assert.equal(a.headerFrom, 'county-madeup.example');
    assert.deepEqual(a.dkimDomains, ['county-madeup.example']);
    assert.deepEqual(a.arcForward, { i: 3, by: 'maple-schools.example', gmail: { dmarc: 'fail', spf: 'fail', dkim: 'fail' } });
});

test('not confirmed: no forward by your own domain, or Gmail didn\'t verify the seals', async () => {
    assert.equal((await authOf({ fwd: [] })).dmarc, 'fail', 'no forwarding mark');
    assert.equal((await authOf({ fwd: ['i=5; AbCdEf@forwarder-madeup.example'] })).dmarc, 'fail', 'forwarded by another organization');
    assert.equal((await authOf({ fwd: ['i=5; AbCdEf@forwarder-madeup.example', 'i=3; AbCdEf@maple-schools.example'] })).dmarc, 'fail', 'a copy of your mark further down');
    assert.equal((await authOf({ arc: 'fail' })).dmarc, 'fail', 'arc=fail');
    assert.equal((await authOf({}, [])).dmarc, 'fail', 'no own domains known');
});

test('not confirmed: the result just before is a failure, another sealer\'s, another From domain, or doubled', async () => {
    // an outsider's forward that changed the email: it failed when it first reached you, and that is the result read
    assert.equal((await authOf({ sets: [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'fail'), ar(2, 'google.com', 'pass')] })).dmarc, 'fail');
    assert.equal((await authOf({ sets: [ar(4, 'google.com', 'fail'), ar(3, 'relay-madeup.example', 'pass')] })).dmarc, 'fail', 'not sealed by Google');
    assert.equal((await authOf({ sets: [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'pass', 'other-madeup.example')] })).dmarc, 'fail', 'another From domain');
    assert.equal((await authOf({ sets: [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'pass', 'county-madeup.example', 'mx.relay-madeup.example')] })).dmarc, 'fail', 'results not by mx.google.com');
    assert.equal((await authOf({ sets: [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'pass')], extraBelow: [ar(3, 'google.com', 'pass')[1]] })).dmarc, 'fail', 'two results for one instance');
});
