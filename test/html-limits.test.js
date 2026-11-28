'use strict';
// 0.6.103: email HTML read in bounded time and stack; hiding judged as a browser shows it; quote markup counts only in a
// reply. Every email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readHtml, boundHtml } = require('../src/engine/html');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const quick = (fn, ms = 3000) => { const t0 = Date.now(); const r = fn(); assert.ok(Date.now() - t0 < ms, `took ${Date.now() - t0} ms`); return r; };

test('tens of thousands of nested tags are flattened (links kept), not a stack overflow; a huge style attribute is quick', () => {
    const r = quick(() => readHtml(`<p>Your mailbox is full.</p><a href="https://phish.example/login">Keep my mail</a>${'<b>'.repeat(60000)}<a href="https://deep.example/x">deep</a>x`));
    assert.deepEqual(r.links.map(l => l.href), ['https://phish.example/login', 'https://deep.example/x']);
    assert.equal(r.deepMarkup, true);
    assert.equal(readHtml('<div><p>normal</p></div>').deepMarkup, undefined);
    assert.equal(boundHtml('<div><span>a</span></div>').deep, false);
    quick(() => readHtml(`<p style="color:a${' '.repeat(2e6)}b">text</p>`));
});

test('a parent at font-size:0 or visibility:hidden whose children set them back: the children are visible', () => {
    const r = readHtml('<div style="font-size:0px"><div style="font-size:15px">Your mailbox is full. <a href="https://phish.example/login">Keep my mail</a></div></div>');
    assert.match(r.visibleText, /Your mailbox is full/);
    assert.equal(r.links[0].hidden, false);
    const v = readHtml('<div style="visibility:hidden"><span style="visibility:visible"><a href="https://phish.example/a">Sign in</a></span></div>');
    assert.equal(v.links[0].hidden, false);
    const em = readHtml('<div style="font-size:0"><span style="font-size:1.2em">still tiny <a href="https://x.example/">x</a></span></div>');
    assert.equal(em.links[0].hidden, true, 'em is relative to a size of 0');
    const none = readHtml('<div style="display:none"><div style="display:block;font-size:15px"><a href="https://x.example/">x</a></div></div>');
    assert.equal(none.links[0].hidden, true, 'display:none hides everything inside');
});

test('quote markup in a new email is the email\'s own content; in a reply it is quoted, and its links are kept, marked quoted', () => {
    const html = '<p>Hi,</p><div class="moz-cite-prefix">Please confirm your account: <a href="https://phish.example/login">Sign in</a></div>';
    const fresh = readHtml(html, { reply: false });
    assert.match(fresh.visibleText, /confirm your account/);
    assert.equal(fresh.links[0].quoted, undefined);
    const reply = readHtml(html, { reply: true });
    assert.match(reply.quotedText, /confirm your account/);
    assert.equal(reply.links[0].quoted, true);
});

test('through the mail reader: a new email wrapped in a quote class has its link judged', async () => {
    const raw = ['From: admin@phish.example', 'To: rowan.testwood@maple-schools.example', 'Subject: Mailbox full', 'Message-ID: <q1@phish.example>',
        'Content-Type: text/html', '', '<p>Hi,</p><div class="gmail_quote">Your mailbox is full. <a href="https://paypa1-login.example/x">Keep my mail</a></div>'].join('\r\n');
    const facts = await readMessage(Buffer.from(raw));
    assert.equal(facts.links.length, 1);
    assert.equal(facts.links[0].quoted, undefined, 'no In-Reply-To: not a reply');
    const r = await analyze(facts, { mailbox: 'rowan.testwood@maple-schools.example', orgDomains: ['maple-schools.example'] });
    assert.ok(r.links.some(l => /paypa1-login/.test(l.url)));
});

test('a sender\'s name of 100,000 characters and a body of "<img" with no ">" are read quickly', async () => {
    const E = require('../src/engine/spruce').load();
    const name = `${'a'.repeat(50000)}${' '.repeat(50000)}`;
    const raw = [`From: "${name}" <x@sender.example>`, 'To: rowan.testwood@maple-schools.example', 'Subject: hi', 'Message-ID: <n1@sender.example>', 'Content-Type: text/plain', '', '<img'.repeat(50000)].join('\r\n');
    const t0 = Date.now();
    E.headerAnomalies(raw, 'rowan.testwood@maple-schools.example', E.gmailReceiver);
    const facts = await readMessage(Buffer.from(raw));
    assert.ok(facts.senderName.length <= 300);
    await analyze(facts, { mailbox: 'rowan.testwood@maple-schools.example', orgDomains: ['maple-schools.example'] });
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
});
