'use strict';
// 0.6.188: Google Drive sends a Google Workspace account's share notice from that account's own address
// ("Dana Madeup (via Google Drive)" <dana.madeup@lakeside-isd.example>), often passed on by a mailing list (a Google Group).
// Proven only by what Gmail verified (Drive's bounce domain, the account's domain signature, Google's own ARC seal): then
// the "via Google Drive" name is no lie (no 5), and the email is still judged as one from that account by every check.
// Every forgery keeps the 5. And a share from Google's own mailbox now gets the look-alike checks on the account it names.
// Every address, name and text here is made up (maple-schools.example; lakeside-isd.example is another organization).
const test = require('node:test');
const assert = require('node:assert');
const { readMessage } = require('../src/engine/mime');
const { analyze, platformNotification } = require('../src/engine/analyze');
const N = require('../src/engine/notifications');
const ST = require('../src/standing');

const ORG = 'maple-schools.example', USER = `sam.testwood@${ORG}`, OTHER = 'lakeside-isd.example';
const SHARER = `dana.madeup@${OTHER}`, WS = 'lakeside-isd-example.20260707.gappssmtp.com', BOUNCE = '3_aBcD@doclist.bounces.google.com';
const mail = (head, html) => Buffer.from([...head, 'Content-Type: text/html; charset=utf-8', '', html].join('\r\n'));
const BODY = `<p>Dana Madeup shared a folder</p><p>Dana Madeup (${SHARER}) has invited you to view the following shared folder:</p>`
    + '<p><a href="https://drive.google.com/drive/folders/1AbCdEfGhIjKlMnOpQrStUvWxYz012?usp=sharing">Unit Materials</a></p>';
const head = (auth, { from = SHARER, name = 'Dana Madeup (via Google Drive)', extra = [] } = {}) => [...auth, ...extra,
    `From: "${name}" <${from}>`, `Reply-To: "Dana Madeup" <${from}>`, `To: units-network@${OTHER}`,
    'Subject: [EXTERNAL] Folder shared with you: "Unit Materials"', 'Message-ID: <autogen-java-0000@google.com>'];
// Gmail's own line when Google delivered it directly; when a Google Group passed it on (the list's own SPF, ARC to the share).
const direct = (dkim = WS, mailfrom = BOUNCE) => [`Authentication-Results: mx.google.com; dkim=pass header.i=@${dkim} header.s=20260707; spf=pass (google.com: domain of ${mailfrom} designates 192.0.2.69 as permitted sender) smtp.mailfrom=${mailfrom}; dara=neutral header.i=@${ORG}`];
const viaList = ({ arc = 'pass', sealer = 'google.com', aarId = 'mx.google.com', aarSpf = BOUNCE, aarDkim = WS } = {}) => [
    `Authentication-Results: mx.google.com; dkim=pass header.i=@${WS}; arc=${arc} (i=1 spf=pass spfdomain=doclist.bounces.google.com dkim=pass dkdomain=${WS}); spf=pass (google.com: domain of units-network+bnc@${OTHER} designates 192.0.2.69 as permitted sender) smtp.mailfrom=units-network+bnc@${OTHER}; dara=neutral header.i=@${ORG}`,
    `ARC-Seal: i=1; a=rsa-sha256; t=1796755967; cv=none; d=${sealer}; s=arc-20260327; b=AAAA`,
    `ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=${sealer}; s=arc-20260327; h=to:from:subject; bh=AAAA; b=AAAA`,
    `ARC-Authentication-Results: i=1; ${aarId}; dkim=pass header.i=@${aarDkim} header.s=20260707; spf=pass (google.com: domain of ${aarSpf} designates 192.0.2.69 as permitted sender) smtp.mailfrom=${aarSpf}`,
    `List-ID: <units-network.${OTHER}>`, 'Precedence: list'];
const judge = async (raw, ctx = {}) => analyze(await readMessage(raw), Object.assign({ mailbox: USER, orgDomains: [ORG], firstTime: true }, ctx));
const kindsOf = (r) => r.signals.map(s => [s.kind, s.weight]);

test('a Drive share from the sharer\'s own address, passed on by a Google Group: no "via Google Drive" lie, judged as from that account', async () => {
    const facts = await readMessage(mail(head(viaList()), BODY));
    assert.deepEqual(N.googleSentShare(facts), { how: 'arc', i: 1 });
    assert.equal(platformNotification(facts, [ORG]), null, 'not a platform relay: every check reads the account itself');
    assert.deepEqual(N.shareSource(facts, [ORG]), { address: SHARER, relay: null }, 'still an outside share (lure, mass-share)');
    const r = await judge(mail(head(viaList()), BODY));
    const k = kindsOf(r);
    assert.ok(!k.some(([x]) => x === 'platform-claim' || x === 'brand-name-other'), JSON.stringify(k));
    assert.deepEqual(k.find(([x]) => x === 'google-share-own-address'), ['google-share-own-address', 0]);
    assert.ok(k.some(([x]) => x === 'outside-org'), 'still from outside');
    assert.ok(k.some(([x]) => x === 'first-time'), 'still a first email from that account');
});

test('the same, delivered by Google directly (SPF for Drive\'s bounce domain, the account\'s domain signature)', async () => {
    const facts = await readMessage(mail(head(direct()), BODY));
    assert.deepEqual(N.googleSentShare(facts), { how: 'direct' });
    assert.deepEqual(N.googleSentShare(await readMessage(mail(head(direct(OTHER)), BODY))), { how: 'direct' }, 'the domain\'s own DKIM key');
    const r = await judge(mail(head(direct()), BODY));
    assert.ok(!kindsOf(r).some(([x]) => x === 'platform-claim' || x === 'brand-name-other'));
});

test('every forgery keeps the 5: nothing the sender writes proves Google sent it', async () => {
    // The name's 5 is the brand check's ("isn't Google's address"); the proof's note never comes.
    const claim = async (raw) => kindsOf(await judge(raw)).filter(([x]) => ['brand-name-other', 'platform-claim', 'google-share-own-address'].includes(x));
    const five = [['brand-name-other', 5]];
    // No proof at all: the sender's own server.
    assert.deepEqual(await claim(mail(head([`Authentication-Results: mx.google.com; dkim=pass header.i=@${OTHER}; spf=pass smtp.mailfrom=dana.madeup@${OTHER}; dmarc=pass header.from=${OTHER}`]), BODY)), five);
    // Drive's bounce domain in an address the sender chose (Gmail's line echoes it; the domain is evil.example).
    assert.deepEqual(await claim(mail(head(direct(WS, '"x@doclist.bounces.google.com"@evil.example')), BODY)), five);
    // Drive really sent it, but for another Workspace (an attacker's own) under a forged From.
    assert.deepEqual(await claim(mail(head(direct('evil-example.20260707.gappssmtp.com')), BODY)), five);
    // A different domain with the same letters in Google's signature name (lakeside.isd-example → lakeside-isd-example)
    // only counts for the From domain it spells: here the From is another domain altogether.
    assert.deepEqual(await claim(mail(head(direct(WS), { from: 'dana.madeup@lakeside-isd.example.evil.example' }), BODY)), five);
    // The chain Gmail checked failed, or wasn't sealed by Google, or its results weren't Google's own.
    assert.deepEqual(await claim(mail(head(viaList({ arc: 'fail' })), BODY)), five);
    assert.deepEqual(await claim(mail(head(viaList({ sealer: 'evil.example' })), BODY)), five);
    assert.deepEqual(await claim(mail(head(viaList({ aarId: 'mx.evil.example' })), BODY)), five);
    assert.deepEqual(await claim(mail(head(viaList({ aarSpf: `bounce@${OTHER}` })), BODY)), five);
    assert.deepEqual(await claim(mail(head(viaList({ aarDkim: 'evil-example.20260707.gappssmtp.com' })), BODY)), five);
    // Two Google-sealed sets claiming the same instance: not read.
    assert.deepEqual(await claim(mail(head(viaList(), { extra: ['ARC-Seal: i=1; a=rsa-sha256; cv=none; d=google.com; s=x; b=AAAA'] }), BODY)), five);
    // Only Google's file platforms: a Calendar or Dropbox name is judged as before.
    assert.deepEqual(await claim(mail(head(viaList(), { name: 'Dana Madeup (via Google Calendar)' }), BODY)), five);
    assert.deepEqual(await claim(mail(head(viaList(), { name: 'Dana Madeup (via Dropbox)' }), BODY)), five);
});

test('a proven own-address share still meets every other check: a look-alike\'s own Workspace sharing a folder', async () => {
    const VENDOR = 'tallpinefurniture.example', fake = 'tallpine-furniture.example';
    const ws = `${fake.replace(/\./g, '-')}.20260707.gappssmtp.com`;
    const raw = mail(head(direct(ws), { from: `orders@${fake}` }), BODY.replace(SHARER, `orders@${fake}`));
    assert.deepEqual(N.googleSentShare(await readMessage(raw)), { how: 'direct' });
    const r = await judge(raw, { correspondents: new Set([ST.keyOf(VENDOR)]) });
    assert.ok(r.signals.some(s => s.kind === 'correspondent-lookalike' && s.weight >= 3), JSON.stringify(kindsOf(r)));
});

test('a share from Google\'s own mailbox: the look-alike checks now read the account it names', async () => {
    const GOOGLE = 'Authentication-Results: mx.google.com; dkim=pass header.i=@google.com; spf=pass; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=google.com';
    const share = (account) => mail(['From: "Ira Madeup (via Google Docs)" <drive-shares-dm-noreply@google.com>', `Reply-To: "Ira Madeup" <${account}>`, `To: ${USER}`,
        'Subject: Document shared with you: "Credit application"', 'Message-ID: <s1@docs-share.google.com>', GOOGLE],
        `<p>Ira Madeup (${account}) has invited you to view the following document:</p><p><a href="https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit">Open</a></p>`);
    const vendor = await judge(share('ira.madeup@tallpine-furniture.example'), { correspondents: new Set([ST.keyOf('tallpinefurniture.example')]) });
    assert.deepEqual(kindsOf(vendor).filter(([x]) => x === 'correspondent-lookalike'), [['correspondent-lookalike', 3]]);
    const school = await judge(share('ira.madeup@0akvaleschools.example'));
    assert.ok(kindsOf(school).some(([x, w]) => x === 'school-lookalike' && w >= 3), JSON.stringify(kindsOf(school)));
    // The real ones: nothing.
    const real = await judge(share('ira.madeup@tallpinefurniture.example'), { correspondents: new Set([ST.keyOf('tallpinefurniture.example')]) });
    assert.ok(!kindsOf(real).some(([x]) => /lookalike/.test(x)));
});
