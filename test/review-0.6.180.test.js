'use strict';
// 0.6.180: a review of the files not reviewed before: a copied DKIM signature, tags added after a signature's length limit,
// a slow body measure, a delivery line the sender wrote, backslash links in the Safe Browsing lists, the adult check.
// Every address and domain here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const route = require('../src/engine/route');
const sb = require('../src/intel/sbupdate');
const { adultOf } = require('../src/adult');

const B = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefgh';
const real = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brand.example; s=s1; t=1700000000; l=40; h=from:to:subject:date; bh=xyz=; b=${B}`;
const copy = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brand.example; s=s1; t=1700000000; h=from:to:subject:date; bh=xyz=; b=${B}`;
const ar = 'Authentication-Results: mx.google.com; dkim=pass header.i=@brand.example header.s=s1 header.b=AbCdEfGh; dkim=fail header.i=@brand.example header.s=s1 header.b=AbCdEfGh; spf=softfail smtp.mailfrom=x@relay.example; dmarc=pass (p=REJECT) header.from=brand.example';
const rcv = 'Received: from relay.example (relay.example. [203.0.113.9]) by mx.google.com with ESMTPS id x; Mon, 07 Dec 2026 10:00:00 -0800';
const msg = (sigs, appended) => Buffer.from([rcv, ar, ...sigs, 'From: Brand <news@brand.example>', 'To: someone@other.example', 'Subject: Hello', 'Date: Mon, 07 Dec 2026 09:59:00 -0800',
    'MIME-Version: 1.0', 'Content-Type: text/html', '', '<p>Thanks for being a customer.</p>', appended, ''].join('\r\n'));
const read = (sigs, appended) => readMessage(msg(sigs, appended), { ownDomains: ['maple-schools.example'] });

test('a copy of a genuine signature no longer hides what it leaves out', async () => {
    const f = await read([real, copy], '<p>Your account is locked, sign in now</p>');
    assert.strictEqual(f.auth.dmarc, 'none');
    assert.ok(f.auth.tamper.includes('dkim-copied'));
});

test('a linked picture added after the signed length counts as added', async () => {
    const f = await read([real], '<a href="https://login.phish.example/"><img src="https://login.phish.example/locked.png" width="600"></a>');
    assert.ok((f.auth.tamper || []).includes('dkim-appended'));
    const closing = await read([real.replace('l=40', 'l=37')], '</div></body></html>');
    assert.strictEqual(closing.auth.dmarc, 'pass', 'closing tags alone are no addition');
});

test('a line of spaces is measured in one pass (7 s for 100,000)', () => {
    const t0 = Date.now();
    const body = route.canonicalBody(`Subject: x\r\n\r\na${' '.repeat(200000)}x${' '.repeat(200000)}\r\nend`, 'relaxed');
    assert.ok(Date.now() - t0 < 300, `took ${Date.now() - t0} ms`);
    assert.strictEqual(body, 'a x\r\nend\r\n');
});

test('the delivering server is read only from Gmail\'s own lines at the top', () => {
    const forged = [['received', 'from relay.example (relay.example. [203.0.113.20]) by relay.example; Mon, 07 Dec 2026 10:00:00 -0800'],
        ['received', 'from fake.example (fake.example. [198.51.100.7]) by mx.google.com with ESMTPS id y; Mon, 07 Dec 2026 09:00:00 -0800']];
    assert.strictEqual(route.deliveringServer(forged), null);
    const gmail = [['received', 'by 2002:a05:6000:1:b0:1 with SMTP id z; Mon, 07 Dec 2026 10:00:01 -0800'],
        ['received', 'from mail.vendor.example (mail.vendor.example. [198.51.100.8]) by mx.google.com with ESMTPS id y; Mon, 07 Dec 2026 10:00:00 -0800']];
    assert.strictEqual(route.deliveringServer(gmail).ip, '198.51.100.8');
});

test('a backslash in a link is read as a browser reads it by the Safe Browsing lists', () => {
    assert.strictEqual(sb.canonicalize('https://phish.example\\@good.example/login').host, 'phish.example');
});

test('the adult check is quick on long digit runs, and a wallet address keeps sextortion found', () => {
    const t0 = Date.now();
    adultOf({ subject: 'x', text: 'send '.concat('1'.repeat(200000)), links: [] });
    assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`);
    const lure = 'I recorded you through your webcam while you were watching adult sites. Send $1,500 in bitcoin to bc1qmadeupwalletaddress0000000000000000000 within 48 hours or I will send the video to all your contacts.';
    assert.strictEqual(adultOf({ subject: 'Your account', text: lure }).kind, 'sextortion');
    assert.strictEqual(adultOf({ subject: 'Your account', text: `${lure} Sent with privacy awareness.` }).kind, 'sextortion');
});

// (0.6.213) A relay that repeats a signature header exactly, and a second signature of the sender's that passed on its own.
test('0.6.213: one signature repeated exactly is a relay\'s doing, not a copy; a changed copy still is', async () => {
    const twice = await read([copy, copy], '');
    assert.ok(!(twice.auth.tamper || []).includes('dkim-copied'), 'identical, every tag: no copy');
    const folded = await read([copy, copy.replace('; h=', ';\r\n h=')], '');
    assert.ok(!(folded.auth.tamper || []).includes('dkim-copied'), 'only the spacing differs');
    const changed = await read([real, copy, copy], '<p>Your account is locked, sign in now</p>');
    assert.ok(changed.auth.tamper.includes('dkim-copied'), 'the same b= with another tag changed is still a copy');
    assert.strictEqual(changed.auth.dmarc, 'none');
});

test('0.6.213: a changed copy beside the sender\'s own other signature that passed doesn\'t make the sender unconfirmed; SPF alone never clears it', async () => {
    const C = 'ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210zyxwvuts';
    const other = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brand.example; s=s2; t=1700000000; h=from:to:subject:date; bh=abc=; b=${C}`;
    const ar2 = ar.replace('dkim=pass header.i=@brand.example header.s=s1 header.b=AbCdEfGh;', `dkim=pass header.i=@brand.example header.s=s2 header.b=${C.slice(0, 8)}; dkim=neutral header.i=@brand.example header.s=s1 header.b=AbCdEfGh;`);
    const m = Buffer.from(msg([real, copy, other], '').toString().replace(ar, ar2));
    const f = await readMessage(m, { ownDomains: ['maple-schools.example'] });
    assert.ok(!(f.auth.tamper || []).includes('dkim-copied'), 'confirmed by its own other signature');
    const spfOnly = Buffer.from(msg([real, copy], '<p>Your account is locked, sign in now</p>').toString().replace('spf=softfail smtp.mailfrom=x@relay.example', 'spf=pass smtp.mailfrom=x@brand.example'));
    const g = await readMessage(spfOnly, { ownDomains: ['maple-schools.example'] });
    assert.ok(g.auth.tamper.includes('dkim-copied'), 'SPF alone never clears a changed copy');
});
