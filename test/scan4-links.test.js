'use strict';
// 0.6.174: scan 4's findings about links whose destination is only claimed by a host the sender chose (F5, F6, F7, F8, F20,
// F36), a sender address with an "@" in its quoted local part (F34) and the free-mail pattern (F9). Every address and domain
// here is made up.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../src/engine/spruce').load();
const { readMessage } = require('../src/engine/mime');
const { judgeLinks, analyze } = require('../src/engine/analyze');

const ORG = 'maple-schools.example', MAILBOX = `rowan.testwood@${ORG}`;

test('F6: a brand named in the link text, through a host that only claims to lead to the brand, is a caution', async () => {
    const [claimed] = await judgeLinks(E, [{ text: 'www.paypal.com', href: 'https://click.evil.example/https://www.paypal.com/login' }]);
    assert.strictEqual(claimed.severity, 'caution');
    assert.match(claimed.reason, /click\.evil\.example/);
    // A known redirector (Google's, a gateway's) does lead where it says: not flagged.
    const [google] = await judgeLinks(E, [{ text: 'www.amazon.com', href: 'https://www.google.com/url?q=https://www.amazon.com/' }]);
    assert.strictEqual(google.severity, null);
    // No text to compare: nothing new.
    const [plain] = await judgeLinks(E, [{ text: 'Read more', href: 'https://click.evil.example/https://www.paypal.com/login' }]);
    assert.strictEqual(plain.severity, null);
});

test('F20: a v2 pattern written inside a real Proofpoint v3 link is not decoded as its destination', async () => {
    const inner = 'https://urldefense.com/v3/__https://evil.example/urldefense.com/v2/url?u=https-3A__www.example.org_&x__;!!a!b$';
    const r = await E.unwrapNestedUrl(inner, true, { redirectorSet: new Set() });
    assert.match(r.unwrappedUrl, /^https:\/\/evil\.example\//);
    const v2 = await E.unwrapNestedUrl('https://urldefense.proofpoint.com/v2/url?u=https-3A__www.vendor.example_page&d=x', true, { redirectorSet: new Set() });
    assert.strictEqual(v2.unwrappedUrl, 'https://www.vendor.example/page');
    const t0 = Date.now();
    await E.unwrapNestedUrl(`https://urldefense.com/v3/__https://www.vendor.example/a__;${'='.repeat(8000)}!`, true, { redirectorSet: new Set() });
    assert.ok(Date.now() - t0 < 200, 'a run of "=" is trimmed in a loop');
});

test('F34: an "@" in a quoted local part never makes the sender\'s domain one of yours', async () => {
    const f = await readMessage(Buffer.from([`From: Head <"x@${ORG}@y"@evil.example>`, `To: ${MAILBOX}`, `Reply-To: <"r@${ORG}"@evil.example>`, 'Subject: Notice', 'Message-ID: <q1@evil.example>', '', 'Hello'].join('\r\n')), { ownDomains: [ORG] });
    assert.strictEqual(f.senderAddress.split('@')[1], 'evil.example');
    assert.strictEqual(f.replyTo[0].split('@')[1], 'evil.example');
    const r = await analyze(f, { mailbox: MAILBOX, orgDomains: [ORG], readAttachments: false });
    assert.ok(!r.inside, 'not inside mail');
});

test('F9: only the providers\' own country domains count as personal mail', () => {
    assert.strictEqual(E.isPersonalMailDomain('live.evilco'), false);
    for (const d of ['hotmail.fr', 'yahoo.co.uk', 'outlook.com.br', 'live.com']) assert.strictEqual(E.isPersonalMailDomain(d), true, d);
});

test('F7, F36: the site a link goes through counts as well as the one it claims', async () => {
    const f = await readMessage(Buffer.from([`From: News <news@vendor-madeup.example>`, `To: ${MAILBOX}`, 'Subject: Update', 'Message-ID: <q2@vendor-madeup.example>',
        'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=vendor-madeup.example', 'Content-Type: text/html', '',
        '<p>Read <a href="https://go.tracker-madeup.example/?url=https://www.vendor-madeup.example/news">the news</a></p>'].join('\r\n')));
    const r = await analyze(f, { mailbox: MAILBOX, orgDomains: [ORG], readAttachments: false });
    assert.ok(r.linkDomains.includes('tracker-madeup.example'), 'a dismissal covers only the hosts the copies really went through');
    assert.ok(r.linkDomains.includes('vendor-madeup.example'));
});
