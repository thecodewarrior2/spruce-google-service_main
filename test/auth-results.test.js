'use strict';
// 0.6.101: Gmail's Authentication-Results line read by its structure. The line echoes the envelope sender the sender
// chose (in the SPF comment and in smtp.mailfrom=), so an address such as "x-dmarc=pass@…" must never be read as
// Gmail's own result. Every domain and address here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { receiverAuth } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { readMessage } = require('../src/engine/mime');
const E = require('../src/engine/spruce').load();

const ORG = 'maple-schools.example';
const forged = `mx.google.com; dkim=none; spf=pass (google.com: domain of x-dmarc=pass@attacker.example designates 192.0.2.9 as permitted sender) smtp.mailfrom=x-dmarc=pass@attacker.example; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=${ORG}`;
const real = 'mx.google.com; dkim=pass header.i=@mail.vendor.example header.s=s1 header.b=abc; arc=pass (i=1 spf=pass); spf=pass (google.com: domain of bounce@vendor.example designates 192.0.2.4 as permitted sender) smtp.mailfrom=bounce@vendor.example; dmarc=pass (p=QUARANTINE sp=NONE dis=NONE) header.from=vendor.example';

test('a "dmarc=pass" inside the envelope address or a comment is not Gmail\'s result', () => {
    const a = receiverAuth(`Authentication-Results: ${forged}`);
    assert.deepEqual([a.dmarc, a.spf, a.headerFrom, a.spfDomain], ['fail', 'pass', ORG, 'attacker.example']);
    const q = receiverAuth(`Authentication-Results: mx.google.com; spf=pass smtp.mailfrom="a;dmarc=pass"@attacker.example; dmarc=fail header.from=${ORG}`);
    assert.equal(q.dmarc, 'fail', 'a quoted local part with ";"');
    const c = receiverAuth(`Authentication-Results: mx.google.com; spf=neutral (dmarc=pass; arc=pass) smtp.mailfrom=b@attacker.example; dmarc=fail header.from=${ORG}`);
    assert.deepEqual([c.dmarc, c.arc], ['fail', null], 'a comment');
    assert.equal(receiverAuth(`Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=x-dmarc=pass@attacker.example`).dmarc, null, 'no DMARC result written');
});

test('genuine lines read as before', () => {
    const a = receiverAuth(`Authentication-Results: ${real}`);
    assert.deepEqual([a.dmarc, a.spf, a.dkim, a.arc, a.headerFrom, a.spfDomain], ['pass', 'pass', 'pass', 'pass', 'vendor.example', 'vendor.example']);
    assert.deepEqual(a.dkimDomains, ['mail.vendor.example']);
    const raw = `From: a@vendor.example\r\nAuthentication-Results: ${real}\r\n\r\nhi`;
    const p = E.authResultsParts(real);
    assert.equal(p.id, 'mx.google.com');
    assert.deepEqual(p.parts.map(x => `${x.method}=${x.result}`), ['dkim=pass', 'arc=pass', 'spf=pass', 'dmarc=pass']);
    assert.ok(!E.headerAnomalies(raw, `x@${ORG}`, E.gmailReceiver).some(s => /DMARC/.test(s.text)));
});

test('the header checks keep the DMARC-failure sign, and a forged colleague is not "inside"', async () => {
    const raw = [`From: "Pat Fakewell" <superintendent@${ORG}>`, `To: rowan.testwood@${ORG}`, 'Subject: Quick favor', 'Message-ID: <f1@attacker.example>',
        `Authentication-Results: ${forged}`, 'Content-Type: text/plain', '', 'Are you at your desk? I need a quick favor today.'].join('\r\n');
    assert.ok(E.headerAnomalies(raw, `rowan.testwood@${ORG}`, E.gmailReceiver).some(s => /failed its sender's verification \(DMARC\)/.test(s.text)));
    const facts = await readMessage(Buffer.from(raw), { ownDomains: [ORG] });
    assert.equal(facts.auth.dmarc, 'fail');
    const r = await analyze(facts, { mailbox: `rowan.testwood@${ORG}`, orgDomains: [ORG] });
    assert.notEqual(r.inside, true, 'a forged address of your own domain is not mail from inside');
});
