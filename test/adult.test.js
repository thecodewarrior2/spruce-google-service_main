'use strict';
// 0.6.158: Adult content as its own category (src/adult.js). Explicit sexual mail and sextortion from outside the organization
// are moved to Spam, even from a sender Gmail confirmed (DMARC) and even when the mail is promotional; sextortion as phishing
// (extortion). Mail from inside is only flagged for review. The SPRUCE/Adult label follows the opt-in labels (the Suspicious
// label setting). Every sender, address, name and email here is made up, and the wording is kept mild.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { decide } = require('../src/policy');
const { adultOf, adultHost } = require('../src/adult');
const A = require('../src/dashboard/aggregate');

const ORG = 'maple-schools.example';
const [PAT, SAM] = ['pat.fakewell', 'sam.testwood'].map(u => `${u}@${ORG}`);
const ADMIN = `it.madeup@${ORG}`;
let n = 0;

const ADULT_TEXT = 'Hot singles in your area want to meet you tonight. See their profiles now, 18+ only.';
const SEXTORTION_TEXT = 'I recorded you through your webcam while you were watching adult videos. Send 1200 USD in bitcoin to the wallet below within 48 hours, or I will send the video to all your contacts.';

// A plain email; dmarc 'pass' by default, and a signed one-click unsubscribe when promo is set (Review → Promotional's sign).
const raw = (to, { from = 'hello@meetup-madeup.example', dmarc = 'pass', subject = 'You have new matches', body = ADULT_TEXT, promo = false } = {}) => {
    const dom = from.split('@')[1];
    return Buffer.from([
        `From: "Madeup Friends" <${from}>`, `To: ${to}`, `Subject: ${subject}`, `Message-ID: <a${++n}@${dom}>`,
        `DKIM-Signature: v=1; a=rsa-sha256; d=${dom}; s=k1; h=from:to:subject${promo ? ':list-unsubscribe:list-unsubscribe-post' : ''}; bh=x; b=y`,
        `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'} header.i=@${dom}; spf=pass; dmarc=${dmarc} header.from=${dom}`,
        ...(promo ? [`List-Unsubscribe: <https://${dom}/u/abc>`, 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'] : []),
        'Content-Type: text/plain', '', body].join('\r\n'));
};
const make = (mode = 'enforce', extra = {}) => {
    const modified = [];
    const svc = new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: [PAT, SAM].join(','), MODE: mode }, extra)), store: new MemoryStore(),
        gmail: { labelId: async (u, nm) => `L_${nm}`, labels: async () => ['INBOX'], modify: async (u, id, add, remove) => { modified.push({ u, id, add, remove }); return {}; } }, log: { error() {}, warn() {} } });
    svc.modified = modified;
    return svc;
};
const judge = async (svc, user, opts = {}, labelIds = ['INBOX']) => svc.judge(user, { id: `m${n}-${user}`, threadId: `t${n}`, internalDate: Date.now(), labelIds }, await readMessage(raw(user, opts)));
const moved = (svc) => svc.modified.some(m => m.add.includes('SPAM'));

test('the detector: explicit phrases, two weaker terms, an adult-site link, sextortion', () => {
    assert.deepEqual(adultOf({ subject: 'You have new matches', text: ADULT_TEXT }), { kind: 'adult', terms: ['hot singles', '18+ only'] });
    assert.equal(adultOf({ text: 'Free porn videos, updated daily' }).kind, 'adult', 'one explicit phrase');
    assert.equal(adultOf({ text: 'horny and bored? come see my onlyfans' }).kind, 'adult', 'two weaker terms');
    assert.equal(adultOf({ text: 'Only one weak word here: nsfw' }), null, 'one weaker term is not enough');
    assert.equal(adultOf({ text: 'Something nsfw for you', links: [{ text: 'Open', href: 'https://watch.madeup-site.xxx/join' }] }).kind, 'adult', 'a weaker term and an adult-site link');
    const s = adultOf({ subject: 'Payment required', text: SEXTORTION_TEXT });
    assert.equal(s.kind, 'sextortion');
    assert.ok(s.terms.includes('recorded you') && s.terms.includes('bitcoin') && s.terms.length <= 5, 'the rules\' names, at most five');
    assert.ok(adultHost('cams.madeup.xxx') && adultHost('free-sex-chat.example') && !adultHost('essex.example') && !adultHost('middlesex-library.example') && !adultHost('sussex.example'));
});

test('negatives: health, sex education, support and ordinary words are not adult content', () => {
    const cases = [
        ['Health class next week', 'Our 7th grade health class begins the human growth and development unit. You can preview the curriculum and opt out.'],
        ['Sex education unit', 'The sex education unit covers puberty, anatomy and reproductive health. Questions go to the school nurse.'],
        ['Breast cancer walk', 'Join the staff team at the breast cancer awareness walk on Saturday morning.'],
        ['Adult education night', 'Adult education night for adult learners: GED and ESL classes start Tuesday in the library.'],
        ['Re: field trip pickup', 'Hi, this is Dick Madeup, Sam\'s dad. I can drive on the Essex Road trip and pick up at 3.'],
        ['Enrollment form', 'Name: ______  Sex: M/F  Date of birth: ______  Grade: ______'],
        ['Title IX notice', 'The district does not discriminate on the basis of sex and prohibits sexual harassment and sexual assault. Contact the Title IX coordinator.'],
        ['Counseling office', 'Our counselors offer a support group for LGBTQ+ students and confidential help with sexual health questions.'],
        ['Online safety night', 'Parents: our online safety night covers sexting, sending nude pictures, and what to do if a student is asked for nudes.'],
        ['Beware of sextortion scams', 'If you receive an email claiming someone recorded you through your webcam and demanding bitcoin within 24 hours, do not pay. Report it.'],
        ['Holiday sale', 'Naughty or nice? Our nude lipstick and the Naked eyeshadow palette are 30% off. Sexy looks for the season.'],
        ['Room setup', 'Please hook up the projector in Room XXX before first period.'],
        ['Web filter report', 'The web filter blocked 120 attempts to reach adult content and porn sites this week.']
    ];
    for (const [subject, text] of cases) assert.equal(adultOf({ subject, text }), null, subject);
});

test('school words never clear explicit adult spam (it often names teachers or students itself)', () => {
    for (const text of ['Hot singles in your area want to meet you, teachers and students welcome.', 'Lonely housewives near you: free sex chat for parents too.'])
        assert.equal(adultOf({ subject: 'New matches', text }).kind, 'adult', text);
    assert.equal(adultOf({ subject: 'Tonight', text: 'Uncensored xxx for horny teens, free, no card.' }).kind, 'adult');
    // weaker words alone, beside a school's words, don't count
    assert.equal(adultOf({ subject: 'Puppy photos', text: 'Parents, the naughty pics of the class puppy are uncensored and in the shared folder.' }), null);
});

test('adult spam from an outside sender Gmail confirmed: moved to Spam, as spam, with its category recorded', async () => {
    const svc = make();
    const r = await judge(svc, PAT);
    assert.deepEqual([r.action, r.trigger, r.state], ['move', 'spam', 'moved']);
    assert.ok(moved(svc));
    const rec = await svc.store.getRecord(r.key);
    assert.equal(rec.adult, 'adult');
    assert.deepEqual(rec.adultTerms, ['hot singles', '18+ only']);
    assert.match(rec.why, /adult content \(hot singles, 18\+ only\)/);
    assert.ok(!svc.modified.some(m => m.add.includes('L_SPRUCE/Adult')), 'no Adult label while the opt-in labels are off');
    assert.ok(!JSON.stringify(rec).includes('want to meet you tonight'), 'no email text is stored');
});

test('even when it is promotional (a signed one-click unsubscribe): moved, not listed in Review → Promotional', async () => {
    const svc = make();
    const r = await judge(svc, PAT, { promo: true }, ['INBOX', 'CATEGORY_PROMOTIONS']);
    assert.equal(r.action, 'move');
    assert.equal((await svc.store.getRecord(r.key)).promotional, undefined);
    // the same newsletter without the adult words is promotional, as before
    const p = await judge(make(), PAT, { promo: true, body: 'Thirty percent off headphones this weekend.' }, ['INBOX', 'CATEGORY_PROMOTIONS']);
    assert.equal(p.action, 'promo');
});

test('sextortion: moved as phishing (extortion), on the domain-wide rules trigger', async () => {
    const svc = make();
    const r = await judge(svc, PAT, { from: 'x91@freemail-madeup.example', subject: 'Payment required', body: SEXTORTION_TEXT });
    assert.equal(r.action, 'move');
    const rec = await svc.store.getRecord(r.key);
    assert.equal(rec.adult, 'sextortion');
    assert.ok(['rules', 'ai', 'rules+ai'].includes(rec.trigger), 'phishing (the domain-wide brake), never spam');
    assert.match(rec.why, /sextortion \(.*extortion/);
    // with nothing else moving it (no AI score, the rules clean): the rules' trigger, and the reason says extortion
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce' });
    const d = decide({ status: 'clean', score: 0, signals: [], verified: true, adult: { kind: 'sextortion', terms: ['recorded you', 'bitcoin'] } }, cfg, {});
    assert.deepEqual([d.action, d.trigger], ['move', 'rules']);
    assert.match(d.why, /^sextortion \(recorded you, bitcoin\): it claims a compromising recording of its reader and demands payment, extortion, moved as phishing/);
    assert.equal(A.verdictKind(rec), 'sextortion');
});

test('from inside the organization: flagged for review, never moved on this alone', async () => {
    const svc = make();
    const r = await judge(svc, PAT, { from: `sam.testwood@${ORG}` });
    assert.equal(r.action, 'flag');
    assert.ok(!moved(svc));
    const rec = await svc.store.getRecord(r.key);
    assert.equal(rec.adult, 'adult');
    assert.match(rec.why, /from inside the organization, which is never moved for this alone/);
});

test('monitor mode: would move, nothing touched; Trusted senders are never moved', async () => {
    const mon = make('monitor');
    const r = await judge(mon, PAT);
    assert.equal(r.action, 'would-move');
    assert.match((await mon.store.getRecord(r.key)).why, /monitor mode/);
    assert.equal(mon.modified.length, 0);
    const trusted = make('enforce', { ALLOW_ADDRESSES: 'hello@meetup-madeup.example' });
    assert.equal((await judge(trusted, PAT)).action, 'none');
    assert.ok(!moved(trusted));
    // moving on the rules off: left for review
    const off = make('enforce', { MOVE_ON_RULES: 'false' });
    const o = await judge(off, PAT);
    assert.equal(o.action, 'flag');
    assert.ok(!moved(off));
});

test('the brake holds it like any move', () => {
    const result = { status: 'clean', score: 0, signals: [], verified: true, adult: { kind: 'adult', terms: ['hot singles'] } };
    const cfg = loadConfig({ STORE: 'memory', ORG_DOMAINS: ORG, MODE: 'enforce' });
    assert.equal(decide(result, cfg, {}).action, 'move');
    const braked = decide(result, cfg, { brake: true });
    assert.deepEqual([braked.action, braked.braked], ['would-move', true]);
    assert.equal(decide(Object.assign({}, result, { inside: true }), cfg, {}).action, 'flag');
    assert.equal(decide(Object.assign({}, result, { shareInside: true }), cfg, {}).action, 'flag', 'a Google share from one of your people counts as inside');
    assert.equal(decide(Object.assign({}, result, { status: 'trusted' }), cfg, {}).action, 'none');
});

test('0.6.266: the SPRUCE/Adult label: only while it is on (Gmail labels), moved or not, in monitor mode too; off again when marked safe', async () => {
    const off = make('enforce');
    await judge(off, PAT);
    assert.ok(!off.modified.some(m => m.add.some(l => /SPRUCE/.test(l))), 'every label is off by default');
    const svc = make('enforce', { LABELS: 'moved,adult' });
    const r = await judge(svc, PAT);
    assert.ok(svc.modified.some(m => m.add.includes('SPAM') && m.add.includes('L_SPRUCE/Moved') && m.add.includes('L_SPRUCE/Adult')), 'moved: SPRUCE/Moved and SPRUCE/Adult');
    assert.equal((await svc.store.getRecord(r.key)).gmailLabel, 'adult');
    const mon = make('monitor', { LABELS: 'adult' });
    await judge(mon, PAT);
    assert.ok(mon.modified.some(m => m.add.includes('L_SPRUCE/Adult')) && !moved(mon));
    const old = make('monitor', { SUSPICIOUS_LABEL: 'true' });
    await judge(old, PAT);
    assert.ok(old.modified.some(m => m.add.includes('L_SPRUCE/Adult')), 'the Suspicious label setting from before 0.6.266 keeps it on');
    const none = make('enforce', { LABELS: 'adult', ADULT_LABEL_NAME: '' });
    await judge(none, PAT);
    assert.ok(!none.modified.some(m => m.add.some(l => l === 'L_SPRUCE/Adult')), "'' adds none");
    // marked safe: the label comes off
    const inside = make('enforce', { LABELS: 'adult' });
    const f = await judge(inside, PAT, { from: `sam.testwood@${ORG}` });
    await inside.mark(f.key, true, ADMIN);
    assert.ok(inside.modified.some(m => m.remove.includes('L_SPRUCE/Adult')));
    assert.equal((await inside.store.getRecord(f.key)).adultLabel, false);
});

test('the dashboard: an Adult count and filter, and its own kind', async () => {
    const svc = make();
    await judge(svc, PAT);
    await judge(svc, SAM, { from: 'x91@freemail-madeup.example', subject: 'Payment required', body: SEXTORTION_TEXT });
    await judge(svc, PAT, { from: 'deals@bigstore.example', body: 'Thirty percent off headphones this weekend.', promo: true }, ['INBOX', 'CATEGORY_PROMOTIONS']);
    const recs = await svc.store.listRecords({});
    const now = Date.now();
    assert.equal(A.summary(recs, [], now, 7).adult, 2);
    assert.equal(A.filterRecords(recs, { action: 'adult' }).length, 2);
    assert.equal(A.filterRecords(recs, { action: 'sextortion' }).length, 1);
    const st = A.statistics(recs, [], {}, now, 30, { group: 'day' });
    const sum = (k) => st.groups.reduce((a, g) => a + (g.metrics[k] || 0), 0);
    assert.equal(sum('adult'), 2);
    assert.equal(sum('sextortion'), 1);
});
