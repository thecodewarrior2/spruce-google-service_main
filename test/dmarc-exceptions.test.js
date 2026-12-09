'use strict';
// 0.6.130: DMARC exceptions. One exact address whose mail fails Gmail's DMARC check, pinned to the proof the email it was
// made from carried (a DKIM signature by one domain, or SPF for one). Every sender, address and email here is made up.
const test = require('node:test');
const assert = require('node:assert');
const { loadConfig } = require('../src/config');
const { Service } = require('../src/pipeline');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');

const ORG = 'maple-schools.example';
const PAT = `pat.fakewell@${ORG}`;
const ADMIN = `it.madeup@${ORG}`;
const FROM = 'alerts@busroutes-madeup.example';
let n = 0;
// dkim: the domain whose signature passed (none: no signature); spf: the envelope domain SPF passed for.
const raw = ({ from = FROM, dkim = 'notify.busroute-mailer-madeup.example', spf = null, dmarc = 'fail' } = {}) => Buffer.from([
    `From: "Route Alerts Madeup" <${from}>`, `To: ${PAT}`, `Subject: Route change for stop ${++n}`, `Message-ID: <b${n}@${from.split('@')[1]}>`,
    `Authentication-Results: mx.google.com; ${dkim ? `dkim=pass header.i=@${dkim}` : 'dkim=none'}; ${spf ? `spf=pass smtp.mailfrom=bounce@${spf}` : 'spf=softfail smtp.mailfrom=x@elsewhere-madeup.example'}; dmarc=${dmarc} header.from=${from.split('@')[1]}`,
    'Content-Type: text/plain', '', 'Your child\'s bus route changes on Monday. The new pickup time is 7:42. Questions: call the transportation office.'].join('\r\n'));
const make = (extra = {}) => new Service({ cfg: loadConfig(Object.assign({ STORE: 'memory', ORG_DOMAINS: ORG, PILOT_USERS: PAT, MODE: 'enforce' }, extra)), store: new MemoryStore(),
    gmail: { labelId: async (u, nm) => `L_${nm}`, modify: async () => ({}) }, log: { error() {}, warn() {} } });
const judged = async (svc, opts) => {
    const facts = await svc.withDmarcException(await readMessage(raw(opts)));
    const r = await svc.judge(PAT, { id: `m${n}`, threadId: `t${n}`, internalDate: Date.now() }, facts);
    // A clean email isn't kept (its result is short); Review and the email's page work from kept ones.
    if (r.auth && !(await svc.store.getRecord(r.key))) await svc.store.saveRecord(r);
    return { key: r.key, status: r.status, facts, rec: r.auth ? await svc.store.getRecord(r.key) : null };
};

test('an exception pinned to the email\'s DKIM signature: later mail with it counts as verified; a forged copy doesn\'t', async () => {
    const svc = make();
    const first = await judged(svc);
    assert.equal(first.rec.auth.dmarc, 'fail');
    assert.deepEqual(first.rec.auth.dkimDomains, ['notify.busroute-mailer-madeup.example'], 'the proof is kept on the record');
    assert.deepEqual(svc.dmarcExceptionPlan(first.rec).pin, { kind: 'dkim', domain: 'notify.busroute-mailer-madeup.example', shared: false });
    const added = await svc.addDmarcException(first.key, ADMIN);
    assert.equal(added.address, FROM);
    const later = await judged(svc);
    assert.equal(later.facts.auth.dmarc, 'pass');
    assert.deepEqual([later.facts.auth.dmarcException.was, later.facts.auth.dmarcException.kind], ['fail', 'dkim']);
    const forged = await judged(svc, { dkim: null });
    assert.equal(forged.facts.auth.dmarc, 'fail', 'no signature: judged as before');
    const otherSigner = await judged(svc, { dkim: 'someone-else-madeup.example' });
    assert.equal(otherSigner.facts.auth.dmarc, 'fail', 'another signer: judged as before');
    const otherAddress = await judged(svc, { from: 'billing@busroutes-madeup.example' });
    assert.equal(otherAddress.facts.auth.dmarc, 'fail', 'the exact address only, never the domain');
    await svc.removeDmarcException(FROM, ADMIN);
    assert.equal((await judged(svc)).facts.auth.dmarc, 'fail', 'removed: as before');
});

test('Trusted senders: through an exception on the sender\'s own proof, yes; on a shared sending service, never', async () => {
    const own = make({ ALLOW_ADDRESSES: FROM });
    assert.notEqual((await judged(own)).status, 'trusted', 'DMARC failing: not trusted (as before)');
    await own.addDmarcException((await judged(own)).key, ADMIN);
    assert.equal((await judged(own)).status, 'trusted');
    const shared = make({ ALLOW_ADDRESSES: FROM });
    const r = await judged(shared, { dkim: 'sendgrid.net' });
    assert.equal(shared.dmarcExceptionPlan(r.rec).pin.shared, true);
    await shared.addDmarcException(r.key, ADMIN);
    const later = await judged(shared, { dkim: 'sendgrid.net' });
    assert.equal(later.facts.auth.dmarc, 'pass', 'counted as verified for the checks');
    assert.equal(later.facts.auth.dmarcException.shared, true);
    assert.notEqual(later.status, 'trusted', 'but never a Trusted sender');
});

test('an SPF pin, and the refusals: no proof, your own domain, a personal provider, already verified', async () => {
    const svc = make();
    const spf = await judged(svc, { dkim: null, spf: 'mail.busroute-mailer-madeup.example' });
    assert.deepEqual(svc.dmarcExceptionPlan(spf.rec).pin, { kind: 'spf', domain: 'mail.busroute-mailer-madeup.example', shared: false });
    const none = await judged(svc, { dkim: null });
    assert.match(svc.dmarcExceptionPlan(none.rec).error, /Nothing in this email proves where it came from/);
    assert.equal((await svc.addDmarcException(none.key, ADMIN)).status, 400);
    const own = await judged(svc, { from: `office@${ORG}` });
    assert.match(svc.dmarcExceptionPlan(own.rec).error, /Your own domains/);
    const personal = await judged(svc, { from: 'someone@gmail.com', dkim: 'gmail.com' });
    assert.match(svc.dmarcExceptionPlan(personal.rec).error, /personal mail provider/);
    const verified = await judged(svc, { dmarc: 'pass' });
    assert.match(svc.dmarcExceptionPlan({ sender: { address: FROM }, auth: verified.facts.auth }).error, /already verifies/);
    assert.deepEqual(await svc.dmarcExceptionList(), []);
});

test('0.6.131: by hand on Sender lists: the proof found on a recorded email, or typed; never without one', async () => {
    const svc = make({ ALLOW_ADDRESSES: FROM });
    // Nothing recorded yet: the proof must be typed.
    const none = await svc.addDmarcExceptionByHand(FROM, {}, ADMIN);
    assert.equal(none.needsProof, true);
    assert.deepEqual(await svc.dmarcExceptionList(), []);
    assert.equal((await svc.addDmarcExceptionByHand(FROM, { kind: 'dkim', domain: 'not a domain' }, ADMIN)).status, 400);
    for (const bad of [`office@${ORG}`, 'busroutes-madeup.example', 'someone@gmail.com']) assert.equal((await svc.addDmarcExceptionByHand(bad, { kind: 'dkim', domain: 'x-madeup.example' }, ADMIN)).status, 400, bad);
    // Typed: the DKIM domain from the email's Authentication-Results.
    const typed = await svc.addDmarcExceptionByHand(` ${FROM.toUpperCase()} `, { kind: 'dkim', domain: '@notify.busroute-mailer-madeup.example' }, ADMIN);
    assert.deepEqual([typed.address, typed.pin.domain, typed.pin.shared, typed.from], [FROM, 'notify.busroute-mailer-madeup.example', false, 'typed']);
    const later = await judged(svc);
    assert.equal(later.facts.auth.dmarc, 'pass');
    assert.equal(later.status, 'trusted', 'on Trusted senders too: never moved, never in Review');
    assert.notEqual((await judged(svc, { dkim: null })).status, 'trusted', 'a forged copy without the proof: judged as usual');
    await svc.removeDmarcException(FROM, ADMIN);
});

test('0.6.131: by hand, the proof found on the newest recorded email from the address', async () => {
    const svc = make();
    await judged(svc, { dkim: null, spf: 'mail.busroute-mailer-madeup.example' });
    assert.deepEqual((await svc.dmarcProofFromRecords(FROM)).pin, { kind: 'spf', domain: 'mail.busroute-mailer-madeup.example', shared: false });
    const r = await svc.addDmarcExceptionByHand(FROM, {}, ADMIN);
    assert.deepEqual([r.pin.kind, r.from], ['spf', 'record']);
    assert.equal((await svc.dmarcExceptionList())[0].from, 'record');
});

test('0.6.206: who made it, as what, and from which email; one a moderator made waits for an admin, who keeps it', async () => {
    const svc = make();
    const MOD = `office.madeup@${ORG}`;
    const first = await judged(svc);
    const added = await svc.addDmarcException(first.key, MOD, { role: 'moderator' });
    assert.equal(added.address, FROM);
    const [e] = await svc.dmarcExceptionList();
    assert.equal(e.by, MOD); assert.equal(e.byRole, 'moderator'); assert.equal(e.toCheck, true);
    assert.deepEqual(e.email, { key: first.key, subject: first.rec.subject }, 'the email it was made from');
    const ev = (await svc.store.listEvents(0)).find(x => x.address === FROM);
    assert.equal(ev.by, MOD); assert.equal(ev.role, 'moderator'); assert.ok(ev.at);
    assert.match(ev.text, new RegExp(`${MOD} \\(moderator\\) made a DMARC exception for ${FROM}, from the email "${first.rec.subject}"`));
    assert.match(ev.text, /asked on Today/);
    const kept = await svc.keepDmarcException(FROM, ADMIN);
    assert.equal(kept.list[0].toCheck, false); assert.equal(kept.list[0].checkedBy, ADMIN);
    assert.ok((await svc.store.listEvents(0)).some(x => x.text === `${ADMIN} kept the DMARC exception for ${FROM} that ${MOD} (moderator) made.`));
    // An admin's own needs nobody's look.
    const other = make(); const r = await judged(other);
    await other.addDmarcException(r.key, ADMIN);
    assert.equal((await other.dmarcExceptionList())[0].toCheck, false);
    assert.equal((await other.dmarcExceptionList())[0].byRole, 'admin');
});
