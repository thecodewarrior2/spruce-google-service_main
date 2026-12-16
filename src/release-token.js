'use strict';
// (0.6.247) A read-only GitHub token for a PRIVATE release repository (Settings → Update → Release repository
// token). Kept as the optional services' keys are (src/intel/apikey.js): tested with GitHub first, then kept in
// Secret Manager (secret spruce-releases-token, RELEASES_TOKEN_SECRET) and nowhere else. Firestore keeps only that
// a token is saved, its version, who saved it and when (state/releasesTokenKey), what kind it is and when GitHub
// says it expires (state/releasesTokenExpiry). Never the token itself: not in Firestore, settings.env, the logs,
// a settings backup or an answer of the dashboard.
//
// Who reads it: the dashboard (src/releases.js: the versions offered, through GitHub's API), the update job
// (install.sh's update build: the download, then the file is deleted) and deploy/update.sh in Cloud Shell. It is
// only ever sent to GitHub (api.github.com and github.com).
//
// The admins are emailed (each once per token): 14 days and 3 days before it expires, when it has expired, and
// when GitHub refuses it or it doesn't cover the release repository.
const { createApiKey } = require('./intel/apikey');
const { parseRepo } = require('./repos');

const DAY = 24 * 60 * 60 * 1000;
// Fine-grained (github_pat_…) or classic (ghp_…; gho_/ghu_/ghs_/ghr_ are other GitHub tokens).
const TOKEN_RE = /^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{30,255})$/;
const EXPIRY = 'releasesTokenExpiry';
const WARN_DAYS = [14, 3];

function kindOf(token) { return /^github_pat_/.test(String(token || '')) ? 'fine-grained' : /^gh[pousr]_/.test(String(token || '')) ? 'classic' : 'other'; }

// GitHub's github-authentication-token-expiration header ("2027-01-15 12:00:00 UTC", or with an offset such as
// "-0700") → ms, or null (no header: a token without an expiry date).
function parseExpiry(h) {
    const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})\s*(UTC|Z|[+-]\d{2}:?\d{2})?$/.exec(String(h || '').trim());
    if (!m) return null;
    const tz = !m[3] || m[3] === 'UTC' || m[3] === 'Z' ? 'Z' : m[3].replace(/^([+-]\d{2}):?(\d{2})$/, '$1:$2');
    const t = Date.parse(`${m[1]}T${m[2]}${tz}`);
    return Number.isFinite(t) ? t : null;
}
const headerOf = (res, name) => (res && res.headers && typeof res.headers.get === 'function' ? res.headers.get(name) : null);
const rateLimited = (res) => res.status === 429 || (res.status === 403 && String(headerOf(res, 'x-ratelimit-remaining')) === '0');

// What a GitHub answer to a call made with the token says about it: { ok, expiresAt } or { ok: false, why, fix }
// (null: says nothing about the token, e.g. a rate limit or GitHub being down).
function judgeAnswer(res) {
    if (res.ok) return { ok: true, expiresAt: parseExpiry(headerOf(res, 'github-authentication-token-expiration')) };
    if (rateLimited(res) || res.status >= 500) return null;
    if (res.status === 401) return { ok: false, why: 'GitHub refused the token (HTTP 401): it has expired, was revoked or was mistyped.', fix: 'Make a new one and save it here.' };
    if (res.status === 403 || res.status === 404) return { ok: false, why: `GitHub accepted the token but it can't read the release repository (HTTP ${res.status}).`, fix: 'Give it read access to that repository (fine-grained: Repository access → that repository, Permissions → Contents: Read-only).' };
    return null;
}

// The test before a token is saved: the release repository's newest commit, read with it.
async function testToken({ fetch: f, repo, token }) {
    const where = parseRepo(repo);
    if (!where) return { ok: false, why: 'No release repository is set.', fix: 'Set it first (Settings → Update → Repositories).' };
    if (where.kind !== 'github') return { ok: false, why: `A token is only used with a GitHub release repository; this one is on ${where.host}.`, fix: 'Use a public repository there, or update from Cloud Shell.' };
    let res;
    try { res = await f(`https://api.github.com/repos/${where.path}/commits/main`, { headers: { 'user-agent': 'spruce-mail-protection', accept: 'application/vnd.github+json', authorization: `Bearer ${token}`, 'x-github-api-version': '2022-11-28' }, signal: AbortSignal.timeout(10000) }); }
    catch (e) { return { ok: false, why: `GitHub couldn't be reached (${String(e.message || e).slice(0, 120)}).`, fix: 'Try again in a minute.' }; }
    const j = judgeAnswer(res);
    if (j && j.ok) return Object.assign(j, { kind: kindOf(token) });
    if (j) return j;
    return { ok: false, why: `GitHub answered HTTP ${res.status}.`, fix: res.status === 403 || res.status === 429 ? 'GitHub is limiting requests: try again later.' : 'Try again in a minute.' };
}

// store: the state store; secrets: src/secrets.js for spruce-releases-token (memorySecrets() in the demo and the
// tests), null when install.sh hasn't made it yet; repo(): the release repository set now; alert(text): emails the
// admins (service.alert); offline: never call GitHub (the demo).
function createReleaseToken({ store, secrets = null, repo = () => '', fetch: f = fetch, alert = null, now = () => Date.now(), log = console, offline = false }) {
    let lastTest = null;
    const key = createApiKey({ id: 'releasesToken', label: 'GitHub', store, secrets, keyRe: TOKEN_RE, now, log, offline,
        upgradeWords: 'install this version from Cloud Shell once (bash deploy/update.sh); it sets up Secret Manager for it (spruce-releases-token). Or set it there: bash deploy/set-releases-token.sh.',
        test: async (t) => (lastTest = await testToken({ fetch: f, repo: repo(), token: t })) });
    const meta = async () => (await store.getState('releasesTokenKey').catch(() => null)) || null;
    // Once per saved token (its version) and kind: the admins emailed, the Activity entry with it.
    async function warnOnce(kind, text) {
        const m = await meta();
        if (!m || !m.set) return false;
        const first = await store.setStateIfUnset(`releasesTokenWarned-${String(m.version || '0')}-${kind}`, { at: now() }).catch(() => false);
        if (first && alert) { try { await alert(text); } catch (e) { /* told next time */ } }
        return first;
    }
    async function noteExpiry(expiresAt, kind) {
        const m = await meta();
        if (!m || !m.set) return;
        const cur = await store.getState(EXPIRY).catch(() => null);
        const want = { version: String(m.version || ''), expiresAt: expiresAt || null, kind: kind || (cur && cur.version === String(m.version || '') ? cur.kind : null) || null };
        if (cur && cur.version === want.version && cur.expiresAt === want.expiresAt && cur.kind === want.kind) return;
        await store.setState(EXPIRY, Object.assign(want, { at: now() })).catch(() => {});
    }
    return {
        // The token (or null), for src/releases.js and nothing else.
        get: () => key.get(),
        async save(token, by) {
            lastTest = null;
            const out = await key.save(token, by);
            await noteExpiry(lastTest ? lastTest.expiresAt : null, lastTest ? lastTest.kind : kindOf(String(token || '').trim()));
            return Object.assign(out, { expiresAt: lastTest ? lastTest.expiresAt || null : null, kind: kindOf(String(token || '').trim()) });
        },
        async remove(by) { await key.remove(by); await store.setState(EXPIRY, null).catch(() => {}); },
        // A GitHub answer to a call made with the token (src/releases.js).
        async noteAnswer(res) {
            const j = judgeAnswer(res);
            if (!j) return;
            await key.noteResult(j.ok, j.ok ? null : j.why);
            if (j.ok) { await noteExpiry(j.expiresAt, null); return; }
            await warnOnce('refused', `The release repository token was refused: ${j.why} Until it is replaced, Settings → Update can't read the versions of the private release repository, and updates can't download them. ${j.fix} (Settings → Update → Release repository token, or bash deploy/set-releases-token.sh in Cloud Shell.)`);
        },
        // The hourly job: 14 and 3 days before the token expires, and once it has: each emailed once.
        async checkExpiry() {
            const m = await meta();
            if (!m || !m.set) return null;
            const e = await store.getState(EXPIRY).catch(() => null);
            if (!e || e.version !== String(m.version || '') || !e.expiresAt) return null;
            const left = e.expiresAt - now(), date = new Date(e.expiresAt).toISOString().slice(0, 10);
            const how = 'Make a new read-only token (fine-grained: only the release repository, Contents: Read-only) and replace it on Settings → Update → Release repository token, or with bash deploy/set-releases-token.sh in Cloud Shell.';
            if (left <= 0) return (await warnOnce('expired', `The release repository token expired on ${date}. Until it is replaced, Settings → Update can't read the versions of the private release repository, and updates can't download them. ${how}`)) ? 'expired' : null;
            for (const d of WARN_DAYS.slice().sort((a, b) => a - b)) {
                if (left <= d * DAY) return (await warnOnce(`${d}days`, `The release repository token expires on ${date}, in ${Math.max(1, Math.ceil(left / DAY))} day${Math.ceil(left / DAY) === 1 ? '' : 's'}. ${how}`)) ? `${d}days` : null;
            }
            return null;
        },
        // What the page shows: never the token.
        async status() {
            const [s, e, m] = await Promise.all([key.status(), store.getState(EXPIRY).catch(() => null), meta()]);
            const mine = e && m && m.set && e.version === String(m.version || '') ? e : null;
            return Object.assign(s, { expiresAt: mine ? mine.expiresAt || null : null, kind: mine ? mine.kind || null : null, secret: 'spruce-releases-token' });
        }
    };
}

module.exports = { createReleaseToken, testToken, judgeAnswer, parseExpiry, kindOf, TOKEN_RE, WARN_DAYS };
