'use strict';
// 0.6.225: the YARA scan of attachments (off by default): YARAify's public rules run inside the service with YARA-X; a
// rule naming a malware family counts 5, a general rule is measured; no file is sent anywhere. The rules, the "malware"
// and every address here are made up.
const test = require('node:test');
const assert = require('node:assert');
const { zipSync, strToU8 } = require('fflate');
const { createYara, familyOf, RULES_URL, YARAIFY_API } = require('../src/intel/yara');
const { MemoryStore } = require('../src/store/memory');
const { readMessage } = require('../src/engine/mime');
const { analyze } = require('../src/engine/analyze');

const FAMILY = 'rule madeup_family_rule { meta: malpedia_family = "win.madeuprat" yarahub_uuid = "uuid-family-1" yarahub_license = "CC0 1.0" strings: $a = "MADEUP-RAT-MARKER" condition: $a }';
const GENERAL = 'rule madeup_general_rule { meta: description = "a made-up general trait" famille = "unknown" strings: $a = "MADEUP-PACKED-MARKER" condition: $a }';
const BROKEN = 'rule broken_rule { strings: $a = "x" condition: $b }';
const ZIP = Buffer.from(zipSync({ 'win_madeuprat.yar': strToU8(FAMILY), 'general.yar': strToU8(GENERAL), 'broken.yar': strToU8(BROKEN), 'readme.txt': strToU8('not a rule') }));

// A made-up YARAify: the rules' zip, and lookup_hash answers by fingerprint.
function fakeHttp({ known = {} } = {}) {
    const asked = [];
    return { asked, request: async (url, opts = {}) => {
        asked.push({ url, body: opts.body || null });
        if (url === RULES_URL) return { ok: true, status: 200, arrayBuffer: async () => ZIP.buffer.slice(ZIP.byteOffset, ZIP.byteOffset + ZIP.byteLength) };
        if (url === YARAIFY_API) { const q = JSON.parse(opts.body); const k = known[q.search_term]; return { ok: true, status: 200, json: async () => (k ? { query_status: 'ok', data: { tasks: [k] } } : { query_status: 'hash_not_found' }) }; }
        throw new Error(`not expected: ${url}`);
    } };
}
const sha = (b) => require('crypto').createHash('sha256').update(b).digest('hex');
const make = ({ on = true, key = null, known, memoryHigh = () => false } = {}) => {
    const http = fakeHttp({ known });
    const store = new MemoryStore();
    return { http, store, y: createYara({ cfg: { yaraScan: on }, store, http, keys: { abusech: { get: async () => key } }, log: { error() {} }, memoryHigh }) };
};
const built = async (y) => { await y.rules(); for (let i = 0; i < 200 && !(await y.status()).built; i++) await new Promise(r => setTimeout(r, 20)); };

test('a rule names a family by malpedia_family, or a famille that isn\'t "unknown" with a confidence that isn\'t low', () => {
    assert.equal(familyOf({ malpedia_family: 'win.madeup' }), 'win.madeup');
    assert.equal(familyOf({ famille: 'MadeupRAT', confidence_suggeree: 'medium' }), 'MadeupRAT');
    assert.equal(familyOf({ famille: 'MadeupRAT', confidence_suggeree: 'low' }), '');
    assert.equal(familyOf({ famille: 'unknown' }), '');
    assert.equal(familyOf({ description: 'packed' }), '');
});

test('off: nothing downloaded, nothing scanned', async () => {
    const { http, y } = make({ on: false });
    assert.deepEqual(await y.sync(), { skipped: 'off' });
    assert.deepEqual(await y.scanFiles([{ name: 'a.exe', sha256: 'x', buf: Buffer.from('MADEUP-RAT-MARKER') }]), []);
    assert.equal(http.asked.length, 0);
});

test('the daily download: each rule built alone, the broken one left out; once a day', async () => {
    const { y, http } = make();
    const r = await y.sync();
    assert.deepEqual([r.count, r.failed], [2, 1]);
    assert.deepEqual(await y.sync(), { skipped: 'checked within the day' });
    assert.equal(http.asked.filter(a => a.url === RULES_URL).length, 1);
});

test('a family rule counts, a general rule is measured, a clean file has nothing; each file scanned once', async () => {
    const { y, store } = make();
    await y.sync();
    assert.deepEqual(await y.scanFiles([{ name: 'early.pdf', sha256: 'e', buf: Buffer.from('x') }]), [], 'the first file while the rules build: not scanned');
    await built(y);
    const rat = Buffer.from('header MADEUP-RAT-MARKER trailer'), packed = Buffer.from('MADEUP-PACKED-MARKER'), clean = Buffer.from('an ordinary file');
    const out = await y.scanFiles([{ name: 'invoice.exe', sha256: sha(rat), buf: rat }, { name: 'tool.bin', sha256: sha(packed), buf: packed }, { name: 'notes.txt', sha256: sha(clean), buf: clean }]);
    assert.deepEqual(out.map(o => [o.name, o.matches.map(m => [m.rule, m.family, m.via])]), [
        ['invoice.exe', [['madeup_family_rule', 'win.madeuprat', 'local']]], ['tool.bin', [['madeup_general_rule', '', 'local']]]]);
    const before = y.stats.scanned;
    await y.scanFiles([{ name: 'copy.exe', sha256: sha(rat), buf: rat }]);
    assert.equal(y.stats.scanned, before, 'the same file again: its kept answer');
    assert.ok(await store.getCached('yara', sha(rat)));
});

test('short of memory: the rules aren\'t built, and the status says why', async () => {
    const { y } = make({ memoryHigh: () => true });
    await y.sync();
    assert.deepEqual(await y.scanFiles([{ name: 'a.exe', sha256: 'a', buf: Buffer.from('MADEUP-RAT-MARKER') }]), []);
    assert.equal((await y.status()).skipped, 'the worker is short of memory');
});

test('the fingerprint (never the file) looked up in YARAify for a risky kind of file, with the key; ClamAV\'s name counts', async () => {
    const exe = Buffer.from('a made-up program'), txt = Buffer.from('a text');
    const { y, http } = make({ key: 'madeupkey0123456789012345', known: { [sha(exe)]: { static_results: [{ rule_name: 'madeup_family_rule', yarahub_uuid: 'uuid-family-1' }], clamav_results: ['Win.Malware.Madeup-1', 'PUA.Win.Packer.Madeup'] } } });
    await y.sync();
    await built(y);
    const out = await y.scanFiles([{ name: 'setup.exe', sha256: sha(exe), buf: exe }, { name: 'note.txt', sha256: sha(txt), buf: txt }]);
    assert.equal(out.length, 1);
    assert.deepEqual(out[0].matches, [{ rule: 'madeup_family_rule', family: 'win.madeuprat', via: 'YARAify' }], 'the rule\'s family from the downloaded rules, by its id');
    assert.deepEqual(out[0].clamav, ['Win.Malware.Madeup-1'], 'a PUA name doesn\'t count');
    const looked = http.asked.filter(a => a.url === YARAIFY_API);
    assert.equal(looked.length, 1, 'a text file isn\'t looked up');
    assert.deepEqual(JSON.parse(looked[0].body), { query: 'lookup_hash', search_term: sha(exe) }, 'only the fingerprint');
    assert.ok(!http.asked.some(a => String(a.body || '').includes('made-up program')), 'the file itself is never sent');
});

test('in the email\'s verdict: an attachment matching a family rule is a sign of 5; a general rule, measured', async () => {
    const { y } = make();
    await y.sync();
    await built(y);
    const mail = (content, name) => readMessage(Buffer.from([
        'From: Madeup Billing <billing@billing-madeup.example>', 'To: pat.fakewell@maple-schools.example', 'Subject: Your invoice', 'Message-ID: <y1@billing-madeup.example>',
        'Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=billing-madeup.example', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b1"', '',
        '--b1', 'Content-Type: text/plain', '', 'Your invoice is attached.', '--b1', `Content-Type: application/octet-stream; name="${name}"`, `Content-Disposition: attachment; filename="${name}"`,
        'Content-Transfer-Encoding: base64', '', Buffer.from(content).toString('base64'), '--b1--', ''].join('\r\n')));
    const ctx = { mailbox: 'pat.fakewell@maple-schools.example', orgDomains: ['maple-schools.example'], intel: { yara: y } };
    const hit = await analyze(await mail('data MADEUP-RAT-MARKER data', 'invoice.dat'), ctx);
    const s = hit.signals.find(x => x.kind === 'attachment-yara-malware');
    assert.ok(s, JSON.stringify(hit.signals.map(x => x.kind)));
    assert.equal(s.weight, 5);
    assert.match(s.text, /invoice\.dat matches the YARA rule madeup_family_rule, which names the malware family win\.madeuprat/);
    const gen = await analyze(await mail('MADEUP-PACKED-MARKER', 'tool.dat'), ctx);
    assert.equal(gen.signals.find(x => x.kind === 'attachment-yara-rule').weight, 0);
    assert.ok(!(gen.attachmentSha256s || []).some(a => a.buf), 'no bytes kept with the result');
    const off = await analyze(await mail('data MADEUP-RAT-MARKER data', 'invoice.dat'), Object.assign({}, ctx, { intel: { yara: make({ on: false }).y } }));
    assert.ok(!off.signals.some(x => /yara/.test(x.kind)), 'off by default: nothing');
});
