'use strict';
// (0.6.261) The worker's capacity: emails per instance and the most instances (deploy/worker-scale.sh, src/worker-scale.js),
// Settings → Policy → Worker capacity (save, and apply through the update job), and deploy/cloud-update.sh applying it.
// Made-up project, people and counts only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const W = require('../src/worker-scale');
const { MemoryStore } = require('../src/store/memory');

const ROOT = path.join(__dirname, '..');
const FAKEBIN = path.join(__dirname, 'fixtures', 'fakebin');
const hasBash = spawnSync('bash', ['-c', 'true']).status === 0;
const ADMIN = { email: 'ada.madeup@maple-schools.example', role: 'admin' };

test('automatic most instances: no less room than 30 of 32 before, one per 50 mailboxes above that, at most 100', () => {
    assert.equal(W.autoMax(null, 16), 60, 'mailboxes not counted yet: 960 emails at once, as before');
    assert.equal(W.autoMax(400, 16), 60, 'a small district: the same room as before');
    assert.equal(W.autoMax(3000, 16), 60);
    assert.equal(W.autoMax(3001, 16), 61);
    assert.equal(W.autoMax(4000, 16), 80);
    assert.equal(W.autoMax(20000, 16), 100, 'at most 100');
    assert.equal(W.autoMax(null, 32), 30, 'the old 32 per instance: the old 30');
    assert.equal(W.autoMax(null, 4), 100);
    assert.equal(W.autoMax(null, 64), 15);
});

test('deploy/worker-scale.sh works out the same numbers, and reads the dashboard\'s choice', { skip: !hasBash }, () => {
    const sh = (script, input = '') => spawnSync('bash', ['-c', `. deploy/worker-scale.sh; ${script}`], { cwd: ROOT, encoding: 'utf8', input });
    for (const [watched, conc] of [['', 16], ['400', 16], ['3001', 16], ['4000', 16], ['20000', 16], ['', 32], ['', 4], ['', 64], ['', 'x']]) {
        const r = sh(`worker_scale_auto_max "${watched}" "${conc}"`);
        assert.equal(r.status, 0, r.stderr);
        assert.equal(Number(r.stdout), W.autoMax(watched === '' ? null : Number(watched), conc === 'x' ? 16 : conc), `${watched} ${conc}`);
    }
    const doc = (f) => JSON.stringify({ fields: { value: { mapValue: { fields: f } } } });
    assert.equal(sh('worker_scale_parse', doc({ concurrency: { integerValue: '12' }, maxInstances: { integerValue: '40' } })).stdout, '12,40\n');
    assert.equal(sh('worker_scale_parse', doc({ concurrency: { integerValue: '12' } })).stdout, '12,\n', 'the most instances automatic');
    assert.equal(sh('worker_scale_parse', doc({ concurrency: { integerValue: '500' }, maxInstances: { integerValue: '0' } })).stdout, ',\n', 'out of range: ignored');
    assert.equal(sh('worker_scale_parse', '{"error":{"code":404}}').stdout, ',\n', 'none chosen');
    assert.equal(sh('worker_scale_parse', doc({ concurrency: { integerValue: '1e1' }, maxInstances: { doubleValue: 40 } })).stdout, ',40\n', 'only digits, or a whole double');
    assert.equal(sh('worker_scale_parse', doc({ concurrency: { doubleValue: 12.5 }, maxInstances: { booleanValue: true } })).stdout, ',\n');
});

test('a typed value: only whole numbers (or digits), in range; empty or "auto" automatic', () => {
    for (const v of [null, undefined, '', ' ', 'auto', 'AUTO']) assert.equal(W.parse(v, 4, 64), null, String(v));
    for (const [v, n] of [[16, 16], ['16', 16], [' 20 ', 20], [4, 4], ['64', 64]]) assert.equal(W.parse(v, 4, 64), n, String(v));
    for (const v of [true, false, '0x10', '1e1', '12.5', 12.5, '-8', 3, 65, 'sixteen', [16], {}]) assert.equal(W.parse(v, 4, 64), undefined, JSON.stringify(v));
    assert.equal(W.fromEnv('env-24', 4, 64), 24); assert.equal(W.fromEnv('auto', 4, 64), null); assert.equal(W.fromEnv('env-200', 4, 64), null); assert.equal(W.fromEnv(undefined, 1, 100), null);
});

function deps({ updateJob = 'projects/p/locations/r/jobs/spruce-update', runFails = false, update = null } = {}) {
    const store = new MemoryStore();
    const notices = [], runs = [], wrongs = [];
    const cfg = { project: 'made-up-project', region: 'us-east1', updateJob };
    return {
        store, notices, runs, wrongs, cfg,
        args: (body) => ({ cfg, store, admin: ADMIN, body, expectedProject: (c) => c.project,
            scheduler: { run: async (job) => { if (runFails) throw new Error('job not found'); runs.push(job); } },
            service: { adminNotice: async (kind, text) => notices.push({ kind, text }) },
            wrong: { locked: () => false, add: async (e, what) => wrongs.push(what), clear: () => {}, lockedTry: async () => {} } }),
        seed: async () => { if (update) await store.setState('update', update); }
    };
}

test('Save and apply: the project ID typed, the numbers checked, the choice kept, the update job asked to change only the capacity', async () => {
    const d = deps();
    let r = await W.saveScale(d.args({ projectId: 'wrong-one', concurrency: 12, maxInstances: 40, apply: true }));
    assert.equal(r.status, 403); assert.deepEqual(d.wrongs, ['the worker capacity']);
    assert.equal(await d.store.getState('workerScale'), null, 'nothing changed');
    for (const [c, m] of [[3, 'auto'], [65, 'auto'], [12.5, 'auto'], ['auto', 0], ['auto', 101], ['auto', 'lots']]) {
        r = await W.saveScale(d.args({ projectId: 'made-up-project', concurrency: c, maxInstances: m, apply: true }));
        assert.equal(r.status, 400, `${c} ${m}`);
    }
    assert.equal(d.runs.length, 0);
    r = await W.saveScale(d.args({ projectId: 'MADE-UP-PROJECT', concurrency: '12', maxInstances: 40, apply: true }));
    assert.equal(r.applying, true);
    const kept = await d.store.getState('workerScale');
    assert.deepEqual([kept.concurrency, kept.maxInstances, kept.by], [12, 40, ADMIN.email]);
    assert.equal((await d.store.getState('scaleRequest')).by, ADMIN.email);
    assert.deepEqual(d.runs, ['projects/p/locations/r/jobs/spruce-update']);
    assert.match(d.notices.at(-1).text, /changed Settings → Policy → Worker capacity to 12 emails per instance, at most 40 instances \(before: automatic\)\. Applying it now/);
    // Both back to automatic: the choice removed; the most instances from the mailboxes watched.
    await d.store.setState('watchedCount', 4000);
    r = await W.saveScale(d.args({ projectId: 'made-up-project', concurrency: '', maxInstances: 'auto', apply: true }));
    assert.equal(await d.store.getState('workerScale'), null);
    assert.deepEqual([r.info.concurrency, r.info.maxInstances], [16, 80]);
    assert.match(d.notices.at(-1).text, /16 emails per instance \(automatic\), at most 80 instances \(automatic, 4000 mailboxes watched\) \(before: 12 per instance, 40 instances\)/);
});

test('Save and apply while an update runs, without the update job, or when the job can\'t start: saved, applied later, said so', async () => {
    let d = deps({ update: { phase: 'building', at: Date.now() - 60000 } }); await d.seed();
    let r = await W.saveScale(d.args({ projectId: 'made-up-project', concurrency: 16, maxInstances: 50, apply: true }));
    assert.equal(r.applying, false); assert.match(r.note, /An update is under way: if it hasn't deployed the worker yet, it uses this capacity; if it has, Save and apply again once it finishes/);
    assert.equal(d.runs.length, 0); assert.equal(await d.store.getState('scaleRequest'), null);
    d = deps({ updateJob: '' });
    r = await W.saveScale(d.args({ projectId: 'made-up-project', concurrency: 16, maxInstances: 50, apply: true }));
    assert.equal(r.applying, false); assert.match(r.note, /applies at the next update/);
    d = deps({ runFails: true });
    r = await W.saveScale(d.args({ projectId: 'made-up-project', concurrency: 16, maxInstances: 50, apply: true }));
    assert.equal(r.applying, false); assert.match(r.note, /couldn't be applied now \(job not found\)/);
    assert.equal(await d.store.getState('scaleRequest'), null, 'no request left waiting');
    assert.equal((await d.store.getState('workerScale')).maxInstances, 50, 'the choice is kept');
});

test('the page\'s information: the choice, what runs in Cloud Run, automatic numbers', async () => {
    const d = deps();
    await d.store.setState('watchedCount', 3500);
    const cloudrun = { service: async () => ({ concurrency: 32, maxInstances: 30 }) };
    let i = await W.scaleInfo({ cfg: d.cfg, store: d.store, cloudrun });
    assert.deepEqual([i.concurrency, i.maxInstances, i.setting, i.running.concurrency, i.running.maxInstances, i.canApply], [16, 70, null, 32, 30, true]);
    await d.store.setState('workerScale', { concurrency: 20, maxInstances: null, by: ADMIN.email, at: 1 });
    i = await W.scaleInfo({ cfg: d.cfg, store: d.store, cloudrun: { service: async () => { throw new Error('denied'); } } });
    assert.deepEqual([i.concurrency, i.maxInstances], [20, 70]);
    assert.match(i.running.error, /denied/);
    // Values install.sh took from settings.env (the worker's labels): shown as such, after a choice here.
    await d.store.setState('workerScale', null);
    const labelled = { service: async () => ({ concurrency: 24, maxInstances: 10, labels: { 'spruce-scale-conc': 'env-24', 'spruce-scale-max': 'env-10' } }) };
    i = await W.scaleInfo({ cfg: d.cfg, store: d.store, cloudrun: labelled });
    assert.deepEqual([i.concurrency, i.maxInstances, i.env.concurrency, i.env.maxInstances], [24, 10, 24, 10]);
    await d.store.setState('workerScale', { concurrency: null, maxInstances: 50, by: ADMIN.email, at: 1 });
    i = await W.scaleInfo({ cfg: d.cfg, store: d.store, cloudrun: labelled });
    assert.deepEqual([i.concurrency, i.maxInstances], [24, 50]);
    i = await W.scaleInfo({ cfg: d.cfg, store: d.store, cloudrun: { service: async () => ({ concurrency: 16, maxInstances: 70, labels: { 'spruce-scale-conc': 'auto', 'spruce-scale-max': 'auto' } }) } });
    assert.deepEqual([i.concurrency, i.maxInstances, i.env.concurrency], [16, 50, null]);
});

// --- deploy/cloud-update.sh -------------------------------------------------------------------------------------
function sandbox() {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'spruce-scale-'));
    const bin = path.join(home, 'bin'), fake = path.join(home, 'fake'), ws = path.join(home, 'workspace');
    for (const d of [bin, fake, ws]) fs.mkdirSync(d);
    for (const f of ['gcloud', 'curl']) { fs.copyFileSync(path.join(FAKEBIN, f), path.join(bin, f)); fs.chmodSync(path.join(bin, f), 0o755); }
    const log = path.join(fake, 'calls.log');
    const run = (phase, extra = {}) => {
        fs.writeFileSync(log, '');
        for (const f of fs.readdirSync(fake)) if (/^(event|scale-applied)\.json$/.test(f)) fs.rmSync(path.join(fake, f));
        const x = spawnSync('bash', [path.join(ROOT, 'deploy', 'cloud-update.sh'), phase], { cwd: ws, encoding: 'utf8',
            env: Object.assign({}, process.env, { PATH: `${bin}:${process.env.PATH}`, HOME: home, FAKE_LOG: log, FAKE_DIR: fake, SPRUCE_WORKSPACE: ws, PROJECT: 'test-proj', REGION: 'us-east1', BUILD: 'b-1' }, extra) });
        const read = (f) => (fs.existsSync(path.join(fake, f)) ? JSON.parse(fs.readFileSync(path.join(fake, f), 'utf8')).fields : null);
        return { status: x.status, out: x.stdout + x.stderr, calls: fs.readFileSync(log, 'utf8'), event: read('event.json'), applied: read('scale-applied.json') };
    };
    return { run, cleanup: () => fs.rmSync(home, { recursive: true, force: true }) };
}
const scaleReq = (ageMs = 60000) => JSON.stringify({ fields: { value: { mapValue: { fields: { by: { stringValue: ADMIN.email }, at: { integerValue: String(Date.now() - ageMs) } } } } } });

test('cloud-update.sh: a capacity change asked for, no update: only the worker\'s two settings changed, reported', { skip: !hasBash }, () => {
    const sb = sandbox();
    try {
        // The dashboard's choice: exactly it.
        let r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '12|40', FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '30' });
        assert.equal(r.status, 0, r.out);
        assert.match(r.calls, /gcloud run services update spruce-worker --region=us-east1 --concurrency=12 --max-instances=40 --quiet/);
        assert.doesNotMatch(r.calls, /run deploy|docker/, 'the build is left as it is');
        assert.match(r.calls, /curl .*-X DELETE .*\/state\/scaleRequest/);
        assert.equal(r.applied.value.mapValue.fields.phase.stringValue, 'done');
        assert.equal(r.event.kind.stringValue, 'settings'); assert.equal(r.event.alert.booleanValue, false);
        assert.match(r.event.text.stringValue, /The worker's capacity was changed \(concurrency=12 max-instances=40\), asked for by ada\.madeup@maple-schools\.example/);
        // Automatic (no choice): 16 where the old 32 runs; the most raised from the mailboxes watched.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '30', FAKE_WATCHED: '4000' });
        assert.match(r.calls, /run services update spruce-worker --region=us-east1 --concurrency=16 --max-instances=80 --quiet/);
        // Only the most instances chosen: emails per instance automatic, the most as chosen (not shifted into the first).
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '|45', FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '30' });
        assert.match(r.calls, /run services update spruce-worker --region=us-east1 --concurrency=16 --max-instances=45 --quiet/);
        // A number set by hand (not the old default) is kept; a higher most kept too.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_WORKER_CONC: '24', FAKE_WORKER_MAX: '90' });
        assert.match(r.calls, /run services update spruce-worker --region=us-east1 --concurrency=24 --max-instances=90 --quiet/);
        // Values from settings.env (install.sh's labels) kept when nothing is chosen here: not raised, not reset to 16.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '10', FAKE_WATCHED: '4000', FAKE_SCALE_LABEL_CONC: 'env-32', FAKE_SCALE_LABEL_MAX: 'env-10' });
        assert.match(r.calls, /run services update spruce-worker --region=us-east1 --concurrency=32 --max-instances=10 --quiet/);
        // A choice here comes first, field by field; "auto" labels change nothing.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '|45', FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '10', FAKE_SCALE_LABEL_CONC: 'env-32', FAKE_SCALE_LABEL_MAX: 'env-10' });
        assert.match(r.calls, /--concurrency=32 --max-instances=45 --quiet/);
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_WORKER_CONC: '32', FAKE_WORKER_MAX: '30', FAKE_SCALE_LABEL_CONC: 'auto', FAKE_SCALE_LABEL_MAX: 'auto' });
        assert.match(r.calls, /--concurrency=16 --max-instances=60 --quiet/);
        // Traffic held on an earlier build (deploy/rollback.sh): nothing changed, said why, the request removed.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '12|40', FAKE_TRAFFIC: 'pinned' });
        assert.equal(r.status, 0, r.out);
        assert.doesNotMatch(r.calls, /run services update/);
        assert.match(r.calls, /-X DELETE .*\/state\/scaleRequest/);
        assert.equal(r.applied.value.mapValue.fields.phase.stringValue, 'failed');
        assert.match(r.applied.value.mapValue.fields.message.stringValue, /held on an earlier build/);
        assert.match(r.event.text.stringValue, /wasn't changed: the worker's traffic is held on an earlier build/);
        // The request can't be read (not a 404): noted as failed, an alert; the update check goes on as before.
        r = sb.run('check', { FAKE_SCALE_REQUEST: 'denied' });
        assert.equal(r.status, 0, r.out);
        assert.doesNotMatch(r.calls, /run services update/);
        assert.equal(r.applied.value.mapValue.fields.phase.stringValue, 'failed');
        assert.equal(r.event.alert.booleanValue, true);
        assert.match(r.out, /No update was asked for/);
        // Refused by Cloud Run: reported as failed, an alert.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '12|40', FAKE_SCALE_UPDATE: 'refused' });
        assert.equal(r.status, 0, r.out);
        assert.equal(r.applied.value.mapValue.fields.phase.stringValue, 'failed');
        assert.equal(r.event.alert.booleanValue, true);
        // Asked for too long ago: left alone, the request removed. Nothing asked: nothing done.
        r = sb.run('check', { FAKE_SCALE_REQUEST: scaleReq(31 * 60000), FAKE_SCALE: '12|40' });
        assert.doesNotMatch(r.calls, /run services update/); assert.match(r.out, /more than 30 minutes ago/);
        assert.equal(r.applied.value.mapValue.fields.phase.stringValue, 'failed', 'noted, so the page doesn\'t wait');
        r = sb.run('check', {});
        assert.doesNotMatch(r.calls, /run services update|-X (PATCH|POST)/);
        // Every later phase does nothing after a capacity-only change.
        for (const p of ['pick', 'image', 'deploy', 'finish']) { r = sb.run(p, { FAKE_SCALE_REQUEST: scaleReq(), FAKE_SCALE: '12|40' }); assert.equal(r.status, 0, `${p}: ${r.out}`); assert.doesNotMatch(r.calls, /run deploy|run services update|docker/, p); }
    } finally { sb.cleanup(); }
});

test('0.6.262: the card opens its form with "Change capacity…" (its numbers are inside it), and says when 100 caps the most', () => {
    const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    assert.match(app, /function confirmForm\(label, path, body, done, note = null, openLabel = null\)/);
    assert.match(app, /openLabel \|\| label\);/);
    assert.match(app, /, note, 'Change capacity…'\)\);/);
    assert.match(app, /which would call for \$\{num\(Math\.ceil\(ws\.watched \/ ws\.limits\.perMailboxes\)\)\}; \$\{ws\.limits\.maxInstances\[1\]\} is the most/);
});
