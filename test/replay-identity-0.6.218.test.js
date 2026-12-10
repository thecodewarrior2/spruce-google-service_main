'use strict';
// 0.6.218: a district email replayed from outside is checked for what its signature leaves out, like any other email's; and a
// Google notification that names one of your people only in text its sender can write is read by the AI. Every name,
// address, domain and email here is made up (the maple-schools.example district).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const N = require('../src/engine/notifications');
const { decide, suspiciousWhy } = require('../src/policy');
const { loadConfig } = require('../src/config');

const ORG = 'maple-schools.example';
const READER = `riley.madeup@${ORG}`, STAFF = `dana.samplefield@${ORG}`;
const BODY = 'Hello all,\nThe staff meeting moves to Thursday.\n';
const ctx = { mailbox: READER, orgDomains: [ORG] };

// A district announcement signed by a sending service for the district's domain (d=maple-schools.example), SPF not aligned:
// the DMARC pass rests on the signature alone. l=: a length limit; extra: what follows the signed length.
function district({ l = '', extra = '', h = 'from:to:subject:date', replyTo = '', spf = 'none', spfFrom = 'bounce@sender-service.example' } = {}) {
    return Buffer.from(`Delivered-To: ${READER}
Received: from out.relay-somewhere.example (out.relay-somewhere.example. [203.0.113.77]) by mx.google.com with ESMTPS id q9 for <${READER}>; Thu, 10 Dec 2026 15:02:10 +0000
Authentication-Results: mx.google.com;
 dkim=pass header.i=@${ORG} header.s=k1 header.b=QwErTy12;
 spf=${spf} smtp.mailfrom=${spfFrom};
 dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=${ORG}
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${ORG}; s=k1; t=1797000000;${l}
 h=${h}; bh=xx; b=QwErTy12345
From: Maple Schools Office <office@${ORG}>
To: staff@${ORG}
${replyTo}Subject: Staff meeting
Date: Thu, 10 Dec 2026 15:02:00 +0000
Message-ID: <m1@${ORG}>
Content-Type: text/plain

${BODY}${extra}`.replace(/\r?\n/g, '\r\n'));
}
const kinds = (r) => r.signals.filter(s => /^dkim-/.test(s.kind || '')).map(s => s.kind).sort();

test('B5: the district\'s own signed email with text added past its signed length is no longer staff mail', async () => {
    const l = ` l=${Buffer.byteLength(BODY.replace(/\n/g, '\r\n'))};`;
    const f = await readMessage(district({ l, extra: 'Update your payroll login today: https://payroll-update.example/login\n' }), { ownDomains: [ORG] });
    assert.equal(f.auth.dmarc, 'none', 'the pass rests on a signature that leaves out what the reader sees');
    assert.deepEqual(f.auth.tamper, ['dkim-appended']);
    const r = await analyze(f, ctx);
    assert.equal(r.inside, false, 'not staff mail: the AI reads it and the staff brakes are off');
    assert.equal(r.ownAddress, true);
    assert.deepEqual(kinds(r), ['dkim-appended']);
    assert.equal(typeof r.ai.probability, 'number', JSON.stringify(r.ai));
});

test('B5: a Reply-To elsewhere the signature doesn\'t cover; a new subject; and the untouched announcement stays staff mail', async () => {
    const rt = await readMessage(district({ replyTo: 'Reply-To: payroll-desk@lookalike-mail.example\n' }), { ownDomains: [ORG] });
    assert.equal(rt.auth.dmarc, 'none');
    assert.deepEqual(kinds(await analyze(rt, ctx)), ['dkim-unsigned-header']);
    const subj = await readMessage(district({ h: 'from:to:date' }), { ownDomains: [ORG] });
    assert.equal(subj.auth.dmarc, 'none');
    // Genuine: the same announcement, signed whole; a length limit with nothing after it; SPF aligned too.
    for (const raw of [district(), district({ l: ` l=${Buffer.byteLength(BODY.replace(/\n/g, '\r\n'))};` }), district({ spf: 'pass', spfFrom: `bounce@${ORG}`, l: ' l=10;', extra: 'More.\n' })]) {
        const f = await readMessage(raw, { ownDomains: [ORG] });
        assert.equal(f.auth.dmarc, 'pass');
        const r = await analyze(f, ctx);
        assert.equal(r.inside, true);
        assert.deepEqual(r.signals.filter(s => /^(route|dkim)-/.test(s.kind || '')).map(s => s.kind), [], 'the measured route signs stay off for staff mail');
        assert.equal(r.ai.skipped, 'inside');
    }
    // A Reply-To at the district itself, unsigned: replies come back to the district anyway, nothing.
    const own = await readMessage(district({ replyTo: `Reply-To: help@${ORG}\n` }), { ownDomains: [ORG] });
    assert.equal(own.auth.dmarc, 'pass');
});

// A Docs comment notification (Google's own, DMARC passing for docs.google.com), whose text holds the commenter's words.
const comment = ({ name = 'Dana Samplefield', text = '' } = {}) => Buffer.from([
    `From: "${name} (Google Docs)" <comments-noreply@docs.google.com>`, `To: ${READER}`,
    `Subject: ${name} - Budget 2027 - a comment`, 'Message-ID: <c1@docs.google.com>',
    'Authentication-Results: mx.google.com; dkim=pass header.d=docs.google.com; spf=pass; dmarc=pass header.from=docs.google.com',
    'Content-Type: text/html', '',
    `<p>${name} added a comment in the document.</p>${text}<p><a href="https://docs.google.com/document/d/1MadeUp/edit?disco=BBBB">Budget 2027</a></p><p>Google LLC</p>`].join('\r\n'));

test('B6: "Name (address)" written in a comment can\'t make an outside account one of your people', async () => {
    const staffCtx = Object.assign({ staff: { byEmail: new Map([[STAFF, 'h'], [READER, 'h']]) } }, ctx);
    // Google names the outside account; the comment claims a staff address: the outside one stands.
    const both = N.platformNotification(await readMessage(comment({ text: `<p>Dana Samplefield (dana.samplefield@other-district.example)</p><p>Please review. Dana Samplefield (${STAFF})</p>` })), [ORG]);
    assert.equal(both.address, 'dana.samplefield@other-district.example');
    assert.equal(both.inside, false);
    // Only the comment's own words name a staff address: inside for the policy, but the AI reads it.
    const forged = await analyze(await readMessage(comment({ text: `<p>Dana Samplefield (${STAFF}): payroll needs your login today at https://docs.google.com/forms/d/e/1FAIpMadeup/viewform</p>` })), staffCtx);
    assert.equal(forged.shareInside, true);
    assert.equal(forged.insideClaimed, true);
    assert.equal(typeof forged.ai.probability, 'number', 'the AI read it');
    // Two different staff addresses for one name: none is believed, not inside.
    const two = N.platformNotification(await readMessage(comment({ text: `<p>Dana Samplefield (${STAFF})</p><p>Dana Samplefield (principal.madeup@${ORG})</p>` })), [ORG]);
    assert.equal(two.address, null);
    assert.equal(two.conflict, true);
    assert.equal(N.googleShareInside(two, { verified: true, nameKnown: () => true }), false);
});

test('B6: Google\'s own Reply-To is its word: a share naming the sharer there is inside, unread by the AI as before', async () => {
    const share = Buffer.from([`From: "Dana Samplefield (via Google Sheets)" <drive-shares-dm-noreply@google.com>`, `Reply-To: Dana Samplefield <${STAFF}>`, `To: ${READER}`,
        'Subject: Spreadsheet shared with you: "Bus routes"', 'Message-ID: <s1@google.com>',
        'Authentication-Results: mx.google.com; dkim=pass header.d=google.com; spf=pass; dmarc=pass header.from=google.com',
        'Content-Type: text/html', '', '<p>Dana Samplefield shared a spreadsheet.</p><p><a href="https://docs.google.com/spreadsheets/d/1MadeUp/edit">Open</a></p>'].join('\r\n'));
    const r = await analyze(await readMessage(share), Object.assign({ staff: { byEmail: new Map([[STAFF, 'h']]) } }, ctx));
    assert.equal(r.shareInside, true);
    assert.equal(r.insideClaimed, undefined);
    assert.equal(r.ai.skipped, 'share');
});

test('the policy: a claimed-inside notification the AI scores high is left for review, never moved by the AI alone', () => {
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce', MOVE_ON_RULES: 'on' });
    const base = { status: 'clean', score: 0, signals: [], shareInside: true, insideClaimed: true, verified: true, platformNote: true, ai: { probability: 0.97 } };
    const d = decide(base, cfg);
    assert.equal(d.action, 'flag');
    assert.match(suspiciousWhy(base, cfg), /names one of your people only in its own text .* left for review/);
    assert.equal(decide(Object.assign({}, base, { status: 'flagged', score: 6 }), cfg).action, 'move', 'the rules still move it');
    assert.equal(decide(Object.assign({}, base, { ai: { probability: 0.02 } }), cfg).action, 'none', 'a genuine one, scored low: nothing');
});
