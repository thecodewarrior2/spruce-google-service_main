'use strict';
// (0.6.274) Fewer false alarms: Zoom's, Dropbox's and DocuSign's own domains; a link that does nothing; Google's quarantine
// notice; a help desk's ticket replies; an email a mailing list re-sent (Google's sealed result from before it). Every
// sender, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze, judgeLinks } = require('../src/engine/analyze');
const { fakeReplySigns } = require('../src/engine/replychain');
const E = require('../src/engine/spruce').load();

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

test('Zoom, Dropbox and DocuSign send from more than one domain of their own: their name there claims no other company', async () => {
    for (const [name, d] of [['Zoom', 'zoom.com'], ['Zoom', 'zoomgov.com'], ['Dropbox Sign', 'hellosign.com'], ['Dropbox', 'dropboxmail.com'], ['DocuSign', 'docusign.net']]) {
        const f = await readMessage(Buffer.from([`From: ${name} <no-reply@${d}>`, 'To: lee.testwood@maple-schools.example', 'Subject: Your account update',
            `Authentication-Results: mx.google.com; dkim=pass header.i=@${d}; spf=pass smtp.mailfrom=${d}; dmarc=pass (p=REJECT) header.from=${d}`,
            'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'Here is your monthly summary.', ''].join('\r\n')), { ownDomains: OWN });
        const r = await analyze(f, { mailbox: 'lee.testwood@maple-schools.example', orgDomains: OWN, intel: null });
        assert.ok(!r.signals.some(x => x.kind === 'brand-name-other' && x.weight > 0), d);
    }
    const fake = await readMessage(Buffer.from(['From: Zoom <no-reply@zoom-meetings-madeup.example>', 'To: lee.testwood@maple-schools.example', 'Subject: Your account update',
        'Authentication-Results: mx.google.com; dkim=pass header.i=@zoom-meetings-madeup.example; spf=pass smtp.mailfrom=zoom-meetings-madeup.example; dmarc=pass header.from=zoom-meetings-madeup.example',
        'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'Here is your monthly summary.', ''].join('\r\n')), { ownDomains: OWN });
    assert.ok((await analyze(fake, { mailbox: 'lee.testwood@maple-schools.example', orgDomains: OWN, intel: null })).signals.some(x => x.kind === 'brand-name-other' && x.weight > 0));
});

test('a link that does nothing (javascript:void(0), javascript:;) is not dangerous; one that runs anything still is', async () => {
    const links = (hrefs) => hrefs.map(href => ({ href, text: 'Read more' }));
    const out = await judgeLinks(E, links(['javascript:void(0)', 'javascript:void(0);', 'JavaScript: void 0', 'javascript:;', 'javascript:', 'javascript:%20void(0)']));
    assert.deepEqual(out.filter(j => j.severity === 'danger'), []);
    const bad = await judgeLinks(E, links(['javascript:alert(1)', 'javascript://%0aalert(1)', 'javascript:void(0);alert(1)', 'data:text/html,x']));
    assert.equal(bad.filter(j => j.severity === 'danger').length, 4);
});

test('Google\'s quarantine notice from its mailer-daemon, verified: the AI doesn\'t score it; a copy from anyone else is scored', async () => {
    const mk = (from, dmarc) => readMessage(Buffer.from([`From: Mail Delivery Subsystem <mailer-daemon@${from}>`, 'To: lee.testwood@maple-schools.example', 'Subject: Message Quarantine Notification',
        `Authentication-Results: mx.google.com; dkim=pass header.i=@${from}; spf=pass smtp.mailfrom=${from}; dmarc=${dmarc} (p=REJECT) header.from=${from}`,
        'MIME-Version: 1.0', 'Content-Type: text/plain', '', 'A message you sent was blocked by an administrator quarantine policy.', ''].join('\r\n')), { ownDomains: OWN });
    const g = await analyze(await mk('googlemail.com', 'pass'), { mailbox: 'lee.testwood@maple-schools.example', orgDomains: OWN, intel: null });
    assert.equal(g.ai.skipped, 'bounce');
    const forged = await analyze(await mk('notice-madeup.example', 'pass'), { mailbox: 'lee.testwood@maple-schools.example', orgDomains: OWN, intel: null });
    assert.notEqual(forged.ai && forged.ai.skipped, 'bounce');
});

test('a help desk\'s ticket reply from a confirmed sender counts 0; an unconfirmed one, or a "RE:" without a ticket, still counts', () => {
    const f = (subject) => ({ subject, inReplyTo: '', references: [] });
    assert.equal(fakeReplySigns(f('RE: [#48213] Projector repair'), { verified: true })[0].weight, 0);
    assert.equal(fakeReplySigns(f('RE: Ticket #48213 has been updated'), { verified: true })[0].weight, 0);
    assert.equal(fakeReplySigns(f('RE: [#48213] Projector repair'), { verified: false })[0].weight, 2);
    assert.equal(fakeReplySigns(f('RE: Invoice 4471 overdue'), { verified: true })[0].weight, 2);
});

test('re-sent by a mailing list (List-Id, Sender): Google\'s sealed pass from before counts; a failure before, or another sealer, doesn\'t', async () => {
    const list = ['List-Id: <pta-news.county-madeup.example>', 'Sender: pta-news@county-madeup.example'];
    const a = (await readMessage(raw({ fwd: [], extraBelow: list }), { ownDomains: OWN })).auth;
    assert.equal(a.dmarc, 'pass');
    assert.equal(a.arcForward.list, true);
    assert.equal(a.arcForward.by, 'county-madeup.example');
    const failedBefore = (await readMessage(raw({ fwd: [], extraBelow: list, sets: [ar(4, 'google.com', 'fail'), ar(3, 'google.com', 'fail'), ar(2, 'google.com', 'pass')] }), { ownDomains: OWN })).auth;
    assert.equal(failedBefore.dmarc, 'fail');
    const otherSealer = (await readMessage(raw({ fwd: [], extraBelow: list, sets: [ar(4, 'google.com', 'fail'), ar(3, 'lists-madeup.example', 'pass'), ar(2, 'google.com', 'pass')] }), { ownDomains: OWN })).auth;
    assert.equal(otherSealer.dmarc, 'fail');
    const noList = (await readMessage(raw({ fwd: [] }), { ownDomains: OWN })).auth;
    assert.equal(noList.dmarc, 'fail', 'neither forwarded inside nor a list: unchanged');
});
