'use strict';
// (0.6.261) Settings → Policy → Worker capacity: how many Gmail notifications one worker instance takes at once
// (Cloud Run's concurrency, "emails per instance") and the most worker instances. The same rules as
// deploy/worker-scale.sh, which install.sh and Settings → Update deploy with:
//   - emails per instance: 16 by default, 4 to 64. One instance checks at most 12 emails at once (src/pipeline.js,
//     EMAIL_SLOTS); above that the others wait inside it. Before 0.6.261: 32.
//   - the most instances: automatic, room for at least as many emails at once as 30 instances of 32 had (960), and one
//     instance per 50 watched mailboxes above that, at most 100; or a number from 1 to 100.
// An admin's choice is kept in state/workerScale (it comes before settings.env's at every install and update).
// The dashboard can't change Cloud Run itself: Save and apply records state/scaleRequest and runs the spruce-update job
// (UPDATE_JOB, made by install.sh), whose first step (deploy/cloud-update.sh) changes only these two settings when no
// update is asked for. It reports in state/workerScaleApplied and Activity.
const { RUNNING_MS } = require('./update');

const DEFAULT_CONCURRENCY = 16, ROOM = 960, PER = 50, MAX = 100, CONC_MIN = 4, CONC_MAX = 64, REQUEST_MS = 30 * 60 * 1000;

function autoMax(watched, concurrency = DEFAULT_CONCURRENCY) {
    const c = Number(concurrency) >= 1 ? Math.floor(Number(concurrency)) : DEFAULT_CONCURRENCY;
    const floor = Math.ceil(ROOM / c), by = Number(watched) > 0 ? Math.ceil(Number(watched) / PER) : 0;
    return Math.max(1, Math.min(MAX, Math.max(floor, by)));
}
// A typed value: 'auto' (or empty) → null; a whole number within [lo, hi] → it; anything else → undefined (refused).
// Only a number or a string of digits (not true, '0x10', '1e1').
function parse(v, lo, hi) {
    if (v === null || v === undefined || (typeof v === 'string' && (v.trim() === '' || v.trim().toLowerCase() === 'auto'))) return null;
    const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d+$/.test(v.trim()) ? Number(v.trim()) : NaN;
    return Number.isInteger(n) && n >= lo && n <= hi ? n : undefined;
}
// settings.env's value, as install.sh labels the worker ("env-N"); null when none or not known.
function fromEnv(label, lo, hi) {
    const m = /^env-(\d+)$/.exec(String(label || ''));
    return m && Number(m[1]) >= lo && Number(m[1]) <= hi ? Number(m[1]) : null;
}
// What the page shows: the choice (or none), what it means now, what Cloud Run runs, the last change applied.
async function scaleInfo({ cfg, store, cloudrun = null }) {
    const setting = (await store.getState('workerScale')) || null;
    const watched = Number(await store.getState('watchedCount')) || null;
    let running = null, env = { concurrency: null, maxInstances: null };
    const project = cfg.project || '', region = cfg.region || '';
    if (cloudrun && project && region && !cfg.demo) {
        try {
            const w = await cloudrun.service(project, region, 'spruce-worker'), l = w.labels || {};
            running = { concurrency: w.concurrency, maxInstances: w.maxInstances };
            env = { concurrency: fromEnv(l['spruce-scale-conc'], CONC_MIN, CONC_MAX), maxInstances: fromEnv(l['spruce-scale-max'], 1, MAX) };
        } catch (e) { running = { error: String(e.message).slice(0, 160) }; }
    }
    // The same order as install.sh and Settings → Update: the choice here, then settings.env's, then automatic.
    const concurrency = (setting && setting.concurrency) || env.concurrency || DEFAULT_CONCURRENCY;
    const maxInstances = (setting && setting.maxInstances) || env.maxInstances || autoMax(watched, concurrency);
    if (cfg.demo) running = { concurrency, maxInstances };
    const request = (await store.getState('scaleRequest')) || null;
    return { setting, env, watched, concurrency, maxInstances, auto: { concurrency: DEFAULT_CONCURRENCY, maxInstances: autoMax(watched, concurrency) },
        limits: { concurrency: [CONC_MIN, CONC_MAX], maxInstances: [1, MAX], perMailboxes: PER, room: ROOM },
        running, applied: (await store.getState('workerScaleApplied')) || null,
        pending: !!(request && Date.now() - (request.at || 0) < REQUEST_MS), canApply: !!(cfg.updateJob || cfg.demo) };
}
// Save (and apply): the project ID typed, as other Policy changes. body: { concurrency, maxInstances ('auto' or a
// number), projectId, apply }. Returns { saved, applying, info } or { error, status }.
async function saveScale({ cfg, store, scheduler, service, admin, body, expectedProject, wrong, cloudrun = null }) {
    const project = expectedProject(cfg);
    if (!project) return { error: 'This dashboard doesn\'t know its Google Cloud project (GOOGLE_CLOUD_PROJECT). Run bash deploy/install.sh once, then try again.', status: 409 };
    const what = 'the worker capacity';
    if (wrong.locked(admin.email)) { if (wrong.lockedTry) await wrong.lockedTry(admin.email, what); return { error: 'Too many wrong project IDs. Try again in 10 minutes.', status: 429 }; }
    if (String(body.projectId || '').trim().toLowerCase() !== project.toLowerCase()) { await wrong.add(admin.email, what); return { error: 'That isn\'t the Google Cloud project ID of this service. Nothing was changed.', status: 403 }; }
    wrong.clear(admin.email);
    const concurrency = parse(body.concurrency, CONC_MIN, CONC_MAX), maxInstances = parse(body.maxInstances, 1, MAX);
    if (concurrency === undefined) return { error: `Emails per instance: a whole number from ${CONC_MIN} to ${CONC_MAX}, or automatic (${DEFAULT_CONCURRENCY}). Nothing was changed.`, status: 400 };
    if (maxInstances === undefined) return { error: `The most instances: a whole number from 1 to ${MAX}, or automatic. Nothing was changed.`, status: 400 };
    const before = (await store.getState('workerScale')) || null, at = Date.now();
    await store.setState('workerScale', concurrency === null && maxInstances === null ? null : { concurrency, maxInstances, by: admin.email, at });
    const info = await scaleInfo({ cfg, store, cloudrun });
    const words = `${info.concurrency} emails per instance${concurrency === null ? ' (automatic)' : ''}, at most ${info.maxInstances} instances${maxInstances === null ? ` (automatic${info.watched ? `, ${info.watched} mailboxes watched` : ''})` : ''}`;
    const was = before ? `${before.concurrency || 'automatic'} per instance, ${before.maxInstances || 'automatic'} instances` : 'automatic';
    let applying = false, note = '';
    if (body.apply === true && !cfg.demo) {
        const up = (await store.getState('update')) || null;
        if (up && ['requested', 'building'].includes(up.phase) && at - (up.at || 0) < RUNNING_MS) note = ' An update is under way: if it hasn\'t deployed the worker yet, it uses this capacity; if it has, Save and apply again once it finishes.';
        else if (!cfg.updateJob) note = ' It applies at the next update (Settings → Update) or install (the update job isn\'t known here: run bash deploy/install.sh once).';
        else {
            await store.setState('scaleRequest', { by: admin.email, at });
            try { await scheduler.run(cfg.updateJob); applying = true; }
            catch (e) { await store.setState('scaleRequest', null); note = ` It couldn't be applied now (${String(e.message).slice(0, 160)}): it applies at the next update or install.`; }
        }
    } else if (!cfg.demo) note = ' It applies at the next update (Settings → Update) or install.';
    await service.adminNotice('settings', `${admin.email} changed Settings → Policy → Worker capacity to ${words} (before: ${was}).${applying ? ' Applying it now (the spruce-update job, about a minute; the worker\'s build is unchanged).' : note}`, { policy: 'workerScale' });
    return { saved: { concurrency, maxInstances }, applying, note: note.trim(), info };
}

module.exports = { scaleInfo, saveScale, autoMax, parse, fromEnv, DEFAULT_CONCURRENCY, ROOM, PER, MAX, CONC_MIN, CONC_MAX };
