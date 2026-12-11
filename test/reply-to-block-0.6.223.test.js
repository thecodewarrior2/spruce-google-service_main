'use strict';
// 0.6.223 (fix 1, variant b): a Reply-To at another organization that the sender's signature leaves out (Microsoft 365's
// signature never covers it) counts as the sender's when it sits in the sender's own block of headers, below its signature,
// and is the only one. Not for a sender on Trusted senders, nor your own domains. All emails here are made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');

const ORG = 'maple-schools.example';
const CTX = { mailbox: `reader@${ORG}`, orgDomains: [ORG] };
function signed({ domain = 'vendor.example', top = '', below = '', h = 'from:to:subject:date:message-id' } = {}) {
    return Buffer.from(`Delivered-To: reader@${ORG}
${top}Received: from mail-out.relay.example (mail-out.relay.example. [203.0.113.20]) by mx.google.com with ESMTPS id x1 for <reader@${ORG}>; Thu, 03 Dec 2026 01:44:10 +0000
Authentication-Results: mx.google.com;
 dkim=pass header.i=@${domain} header.s=s1 header.b=QwErTy12;
 spf=none smtp.mailfrom=bounce@relay.example;
 dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=${domain}
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${domain}; s=s1; t=1796262000;
 h=${h}; bh=xx; b=QwErTy12345
From: Samplefield Supplies <orders@${domain}>
To: reader@${ORG}
${below}Subject: Your order update
Date: Thu, 03 Dec 2026 01:44:00 +0000
Message-ID: <o1@${domain}>
Content-Type: text/plain

Hello, your order has shipped. Reply to this email with any questions.
`.replace(/\r?\n/g, '\r\n'));
}
const read = (raw) => readMessage(raw, { ownDomains: [ORG] });
const kinds = (r) => r.signals.filter(s => /^dkim-/.test(s.kind || '')).map(s => s.kind).sort();

test('a Reply-To in the sender\'s own headers, below its signature: still confirmed, shown at weight 0', async () => {
    const f = await read(signed({ below: 'Reply-To: Help Desk <help@vendor-support.example>\n' }));
    assert.equal(f.auth.dmarc, 'pass');
    assert.equal(f.auth.replyToUnsigned, true);
    const r = await analyze(f, CTX);
    assert.equal(r.verified, true);
    assert.deepEqual(kinds(r), ['dkim-reply-to-sender-block']);
    assert.equal(r.signals.find(s => s.kind === 'dkim-reply-to-sender-block').weight, 0);
});

test('above the signature, two Reply-To lines, or an unsigned Subject: not confirmed, as before', async () => {
    for (const raw of [signed({ top: 'Reply-To: help@vendor-support.example\n' }),
        signed({ below: 'Reply-To: help@vendor-support.example\nReply-To: billing@other-support.example\n' }),
        signed({ below: 'Reply-To: help@vendor-support.example\n', h: 'from:to:date:message-id' })]) {
        const f = await read(raw);
        assert.equal(f.auth.dmarc, 'none');
        assert.deepEqual(f.auth.tamper, ['dkim-unsigned-header']);
        assert.deepEqual(kinds(await analyze(f, CTX)), ['dkim-unsigned-header']);
    }
});

test('your own domains: a Reply-To elsewhere left out of the signature still means not confirmed', async () => {
    const f = await read(signed({ domain: ORG, below: 'Reply-To: help@vendor-support.example\n' }));
    assert.equal(f.auth.dmarc, 'none');
    assert.deepEqual(f.auth.tamper, ['dkim-unsigned-header']);
});

test('a sender on Trusted senders stays unconfirmed, so the trusted list never covers it', async () => {
    const store = new MemoryStore();
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `reader@${ORG}`, ALLOW_DOMAINS: 'vendor.example' });
    const svc = new Service({ cfg, store, gmail: {}, log: { error() {}, warn() {} } });
    const trusted = await svc.withDmarcException(await read(signed({ below: 'Reply-To: help@vendor-support.example\n' })));
    assert.equal(trusted.auth.dmarc, 'none');
    assert.equal(trusted.auth.replyToTrusted, true);
    const r = await analyze(trusted, Object.assign({}, CTX, { trusted: false }));
    assert.equal(r.verified, false);
    assert.deepEqual(kinds(r), ['dkim-unsigned-header']);
    // Not on the list: confirmed.
    const svc2 = new Service({ cfg: loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: `reader@${ORG}` }), store: new MemoryStore(), gmail: {}, log: { error() {}, warn() {} } });
    const other = await svc2.withDmarcException(await read(signed({ below: 'Reply-To: help@vendor-support.example\n' })));
    assert.equal(other.auth.dmarc, 'pass');
});
