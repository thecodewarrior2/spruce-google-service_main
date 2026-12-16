'use strict';
// (0.6.247) A private release repository: the read-only GitHub token (src/release-token.js), the release reader using
// it (src/releases.js), the Update page's endpoints, the expiry emails, install.sh's secret and update job, update.sh
// and deploy/set-releases-token.sh. Every token, address and person is made up; nothing reaches GitHub or Google.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { MemoryStore } = require('../src/store/memory');
const { memorySecrets } = require('../src/intel/sbkey');
const { createReleaseToken, parseExpiry, judgeAnswer, kindOf, TOKEN_RE } = require('../src/release-token');
const { createReleases } = require('../src/releases');

const ROOT = path.join(__dirname, '..');
const FAKEBIN = path.join(__dirname, 'fixtures', 'fakebin');
const hasBash = spawnSync('bash', ['-c', 'true']).status === 0;
const DAY = 24 * 60 * 60 * 1000;
const SHA = 'b'.repeat(40);
const TOKEN = 'github_pat_' + 'Madeup0Token1'.repeat(4);
const TOKEN2 = 'github_pat_' + 'Samplefield2X'.repeat(4);
const REPO = 'https://github.com/district-test/releases-private';

const headers = (o = {}) => ({ get: (n) => (o[n.toLowerCase()] === undefined ? null : o[n.toLowerCase()]) });
// A stand-in for GitHub: the private repository answers only with a good token; good: the tokens it accepts.
function fakeGitHub({ good = [TOKEN], expires = '2027-03-01 12:00:00 UTC', status = null } = {}) {
    const calls = [];
    const f = async (url, opts = {}) => {
        const auth = (opts.headers || {}).authorization || null;
        calls.push({ url, auth, accept: (opts.headers || {}).accept });
        const tok = auth ? auth.replace(/^Bearer /, '') : null;
        if (status) return { ok: false, status, headers: headers({}) };
        if (tok && !good.includes(tok)) return { ok: false, status: 401, headers: headers({}) };
        if (!tok) return { ok: false, status: 404, headers: headers({}) };   // private: anonymous gets 404
        const h = headers(expires ? { 'github-authentication-token-expiration': expires } : {});
        const body = /\/commits\/main$/.test(url) ? { sha: SHA, commit: { committer: { date: '2026-12-10T12:00:00Z' } } }
            : /\/contents\/package\.json\?ref=/.test(url) ? JSON.stringify({ version: '9.9.9', installLevel: 1 })
            : /\/contents\/CHANGELOG\.md\?ref=/.test(url) ? '# Changelog\n\n## 9.9.9: Newer\n\n- Things.\n'
            : /\/contents\/vendor\/spruce\/VENDOR\.json\?ref=/.test(url) ? JSON.stringify({ model: '0.1.0' }) : null;
        if (body === null) return { ok: false, status: 404, headers: h };
        return { ok: true, status: 200, headers: h, json: async () => body, text: async () => body };
    };
    return { f, calls };
}
function setup(opts = {}) {
    const store = new MemoryStore();
    const gh = fakeGitHub(opts);
    let t = Date.parse('2026-12-16T12:00:00Z');
    const alerts = [];
    const token = createReleaseToken({ store, secrets: memorySecrets(), repo: () => REPO, fetch: gh.f, now: () => t, log: { error() {} }, alert: async (x) => { alerts.push(x); } });
    return { store, gh, token, alerts, setNow: (v) => { t = v; }, now: () => t };
}

test('the token: what it looks like, its kind, GitHub\'s expiry header and its answers', () => {
    assert.ok(TOKEN_RE.test(TOKEN) && TOKEN_RE.test('ghp_' + 'a'.repeat(36)));
    assert.ok(!TOKEN_RE.test('not-a-token') && !TOKEN_RE.test('github_pat_short') && !TOKEN_RE.test(`${TOKEN} x`));
    assert.equal(kindOf(TOKEN), 'fine-grained'); assert.equal(kindOf('ghp_' + 'a'.repeat(36)), 'classic');
    assert.equal(parseExpiry('2027-03-01 12:00:00 UTC'), Date.parse('2027-03-01T12:00:00Z'));
    assert.equal(parseExpiry('2027-03-01 05:00:00 -0700'), Date.parse('2027-03-01T12:00:00Z'));
    assert.equal(parseExpiry(''), null); assert.equal(parseExpiry('soon'), null);
    assert.equal(judgeAnswer({ ok: false, status: 401, headers: headers() }).ok, false);
    assert.match(judgeAnswer({ ok: false, status: 404, headers: headers() }).why, /can't read the release repository/);
    assert.equal(judgeAnswer({ ok: false, status: 403, headers: headers({ 'x-ratelimit-remaining': '0' }) }), null, 'a rate limit says nothing about the token');
    assert.equal(judgeAnswer({ ok: false, status: 503, headers: headers() }), null);
});

test('saving: tested with GitHub first, kept in Secret Manager only, with its expiry; a bad one is refused', async () => {
    const s = setup();
    await assert.rejects(s.token.save('nonsense', 'it.head@maple-schools.example'), /doesn't look like a GitHub key/);
    await assert.rejects(s.token.save(TOKEN2, 'it.head@maple-schools.example'), /refused the token \(HTTP 401\)/);
    assert.equal(await s.token.get(), null, 'nothing saved');
    const out = await s.token.save(TOKEN, 'it.head@maple-schools.example');
    assert.equal(out.tested, true); assert.equal(out.kind, 'fine-grained'); assert.equal(out.expiresAt, Date.parse('2027-03-01T12:00:00Z'));
    assert.equal(s.gh.calls[s.gh.calls.length - 1].url, 'https://api.github.com/repos/district-test/releases-private/commits/main');
    assert.equal(await s.token.get(), TOKEN);
    const st = await s.token.status();
    assert.equal(st.saved.by, 'it.head@maple-schools.example'); assert.equal(st.kind, 'fine-grained'); assert.equal(st.expiresAt, Date.parse('2027-03-01T12:00:00Z'));
    assert.ok(!JSON.stringify(st).includes(TOKEN), 'the status never holds the token');
    for (const [k, v] of s.store.state) assert.ok(!JSON.stringify(v).includes(TOKEN), `state/${k} never holds the token`);
    // A token for a repository that isn't on GitHub is refused.
    const gl = createReleaseToken({ store: new MemoryStore(), secrets: memorySecrets(), repo: () => 'https://gitlab.com/district-test/releases', fetch: s.gh.f });
    await assert.rejects(gl.save(TOKEN, 'x@maple-schools.example'), /only used with a GitHub release repository/);
    // Removed: every copy destroyed, the expiry forgotten.
    await s.token.remove('it.head@maple-schools.example');
    assert.equal(await s.token.get(), null);
    assert.equal((await s.token.status()).saved, null);
});

test('the release reader: a private repository read with the token (contents API, to api.github.com only); without one, a hint', async () => {
    const s = setup();
    const anon = createReleases({ repo: REPO, fetch: s.gh.f });
    await assert.rejects(anon.newest(), /HTTP 404 \(if the repository is private, save a token for it/);
    await s.token.save(TOKEN, 'it.head@maple-schools.example');
    s.gh.calls.length = 0;
    const r = createReleases({ repo: REPO, fetch: s.gh.f, token: s.token });
    const n = await r.newest();
    assert.equal(n.version, '9.9.9'); assert.equal(n.commit, SHA); assert.equal(n.changelog[0].version, '9.9.9');
    assert.ok(s.gh.calls.every(c => c.url.startsWith('https://api.github.com/') && c.auth === `Bearer ${TOKEN}`), 'every call to api.github.com, with the token');
    assert.ok(s.gh.calls.some(c => c.url === `https://api.github.com/repos/district-test/releases-private/contents/package.json?ref=${SHA}` && c.accept === 'application/vnd.github.raw+json'));
    // Kept; a new token is read again at once.
    const before = s.gh.calls.length;
    await r.newest(); assert.equal(s.gh.calls.length, before, 'the answer is kept');
    await s.token.remove('x@maple-schools.example');
    await assert.rejects(r.newest({}), /HTTP 404/, 'the token removed: read again, without it');
});

test('GitHub refusing the token: tried once without it, and the admins emailed once per token', async () => {
    const s = setup();
    await s.token.save(TOKEN, 'it.head@maple-schools.example');
    // The token is revoked on GitHub (it now refuses it); a public repository would still be read without it.
    const revoked = fakeGitHub({ good: [] });
    const pub = async (url, opts) => ((opts.headers || {}).authorization ? revoked.f(url, opts) : { ok: true, status: 200, headers: headers(), json: async () => ({ sha: SHA, commit: { committer: { date: 'x' } } }), text: async () => (/package\.json/.test(url) ? JSON.stringify({ version: '9.9.9' }) : /VENDOR/.test(url) ? '{}' : '') });
    const r = createReleases({ repo: REPO, fetch: pub, token: s.token });
    assert.equal((await r.newest()).version, '9.9.9', 'read without the token');
    assert.equal(s.alerts.length, 1); assert.match(s.alerts[0], /release repository token was refused: GitHub refused the token \(HTTP 401\)/);
    await r.newest({ fresh: true });
    assert.equal(s.alerts.length, 1, 'once per token');
    assert.equal((await s.token.status()).health.ok, false);
    // A new token: told again if it is refused too.
    await s.token.save(TOKEN, 'it.head@maple-schools.example');
    await r.newest({ fresh: true });
    assert.equal(s.alerts.length, 2);
});

test('expiry: the admins emailed 14 days and 3 days before, and once expired, each once per token', async () => {
    const s = setup({ expires: '2027-01-20 12:00:00 UTC' });
    await s.token.save(TOKEN, 'it.head@maple-schools.example');
    const exp = Date.parse('2027-01-20T12:00:00Z');
    s.setNow(exp - 20 * DAY); assert.equal(await s.token.checkExpiry(), null);
    s.setNow(exp - 14 * DAY); assert.equal(await s.token.checkExpiry(), '14days');
    assert.match(s.alerts[0], /expires on 2027-01-20, in 14 days\. Make a new read-only token/);
    s.setNow(exp - 10 * DAY); assert.equal(await s.token.checkExpiry(), null, 'once');
    s.setNow(exp - 3 * DAY + 1000); assert.equal(await s.token.checkExpiry(), '3days');
    s.setNow(exp - 1 * DAY); assert.equal(await s.token.checkExpiry(), null);
    s.setNow(exp + 1000); assert.equal(await s.token.checkExpiry(), 'expired');
    assert.match(s.alerts[2], /expired on 2027-01-20/);
    s.setNow(exp + 5 * DAY); assert.equal(await s.token.checkExpiry(), null);
    assert.equal(s.alerts.length, 3);
    // No expiry date (GitHub gave none): never warned.
    const n = setup({ expires: null });
    await n.token.save(TOKEN, 'x@maple-schools.example');
    n.setNow(n.now() + 400 * DAY); assert.equal(await n.token.checkExpiry(), null);
});

test('the Update page: the token saved and removed with the project ID, emailed, never answered back (demo mode)', async () => {
    const http = require('http');
    const { loadConfig } = require('../src/config');
    const { Service } = require('../src/pipeline');
    const { createApp } = require('../src/server');
    const cfg = loadConfig({ DEMO: '1', MODE: 'monitor', ORG_DOMAINS: 'maple-schools.example' });
    const store = new MemoryStore();
    const warned = [];
    const service = new Service({ cfg, store, gmail: {}, log: { info() {}, log() {}, error() {}, warn: (x) => warned.push(JSON.parse(x)) } });
    const srv = http.createServer(createApp({ cfg, store, service }));
    await new Promise(r => srv.listen(0, r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const post = async (p, body) => { const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'spruce-dashboard' }, body: JSON.stringify(body) }); return { status: r.status, json: await r.json() }; };
    const get = async (p) => (await fetch(base + p)).json();
    try {
        let d = await get('/api/update');
        assert.equal(d.releaseToken.available, true); assert.equal(d.releaseToken.saved, null);
        let r = await post('/api/update/token/save', { token: TOKEN, projectId: 'wrong-project' });
        assert.equal(r.status, 403);
        r = await post('/api/update/token/save', { token: 'nonsense', projectId: 'demo-project' });
        assert.equal(r.status, 400); assert.match(r.json.error, /Nothing was changed/);
        r = await post('/api/update/token/save', { token: TOKEN, projectId: 'demo-project' });
        assert.equal(r.status, 200, JSON.stringify(r.json));
        assert.equal(r.json.saved, true); assert.ok(r.json.releaseToken.saved);
        assert.ok(!JSON.stringify(r.json).includes(TOKEN));
        d = await get('/api/update');
        assert.ok(!JSON.stringify(d).includes(TOKEN), 'never answered back');
        assert.ok(d.releaseToken.saved);
        assert.ok(warned.some(w => w.spruceAlert === 'release-token' && /replaced the release repository token/.test(w.message)), 'emailed to the admins');
        assert.ok(!warned.some(w => JSON.stringify(w).includes(TOKEN)), 'never logged');
        const events = await store.listEvents(0);
        assert.ok(!JSON.stringify(events).includes(TOKEN), 'not in Activity');
        await new Promise(res => setTimeout(res, 10));
        r = await post('/api/update/token/remove', { projectId: 'demo-project' });
        if (r.status === 429) { await new Promise(res => setTimeout(res, 5100)); r = await post('/api/update/token/remove', { projectId: 'demo-project' }); }
        assert.equal(r.status, 200, JSON.stringify(r.json)); assert.equal(r.json.releaseToken.saved, null);
        assert.ok(warned.some(w => w.spruceAlert === 'release-token' && /removed the release repository token/.test(w.message)));
    } finally { srv.close(); }
});

function workspace() {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'spruce-token-'));
    const dir = path.join(home, 'spruce'), bin = path.join(home, 'bin'), fake = path.join(home, 'fake');
    for (const d of [path.join(dir, 'deploy'), bin, fake]) fs.mkdirSync(d, { recursive: true });
    for (const f of ['set-releases-token.sh', 'repos.sh']) fs.copyFileSync(path.join(ROOT, 'deploy', f), path.join(dir, 'deploy', f));
    fs.writeFileSync(path.join(dir, 'deploy', 'settings.env'), `PROJECT=test-proj\nREGION=us-east1\nRELEASES_REPO=${REPO}\n`);
    for (const f of ['gcloud', 'curl']) { fs.copyFileSync(path.join(FAKEBIN, f), path.join(bin, f)); fs.chmodSync(path.join(bin, f), 0o755); }
    const log = path.join(fake, 'calls.log');
    const run = (input, env = {}, args = []) => {
        fs.writeFileSync(log, '');
        const r = spawnSync('bash', [path.join('deploy', 'set-releases-token.sh'), ...args], { cwd: dir, encoding: 'utf8', input,
            env: Object.assign({}, process.env, { PATH: `${bin}:${process.env.PATH}`, HOME: home, FAKE_LOG: log, FAKE_DIR: fake, FAKE_SECRET: 'exists' }, env) });
        return { code: r.status, out: `${r.stdout}${r.stderr}`.replace(/\x1b\[[0-9;]*m/g, ''), calls: fs.readFileSync(log, 'utf8') };
    };
    return { home, dir, fake, run, cleanup: () => fs.rmSync(home, { recursive: true, force: true }) };
}

test('set-releases-token.sh: tested with GitHub, kept in Secret Manager, older copies destroyed, Firestore told; never on a command line', { skip: !hasBash }, () => {
    const w = workspace();
    try {
        let r = w.run(`${TOKEN}\n`, { FAKE_GITHUB: '401' });
        assert.equal(r.code, 1); assert.match(r.out, /GitHub refused the token \(HTTP 401\).*Nothing was changed/);
        assert.doesNotMatch(r.calls, /secrets versions add/);
        r = w.run('not-a-token\n');
        assert.equal(r.code, 1); assert.match(r.out, /doesn't look like a GitHub token/);
        r = w.run(`${TOKEN}\n`, { FAKE_EXPIRES: '2027-03-01 12:00:00 UTC', FAKE_VERSIONS: 'projects/1/secrets/spruce-releases-token/versions/3 projects/1/secrets/spruce-releases-token/versions/7' });
        assert.equal(r.code, 0, r.out);
        assert.match(r.out, /Saved: a fine-grained token, accepted by GitHub .*\(it expires on 2027-03-01\)/);
        assert.equal(fs.readFileSync(path.join(w.fake, 'secret-value'), 'utf8'), TOKEN, 'given to Secret Manager on its input');
        assert.ok(fs.existsSync(path.join(w.fake, 'github-auth')), 'given to GitHub from a private file');
        assert.ok(!r.calls.includes(TOKEN) && !r.out.includes(TOKEN), 'never on a command line or the screen');
        assert.match(r.calls, /gcloud secrets versions destroy 3 --secret=spruce-releases-token/);
        assert.doesNotMatch(r.calls, /versions destroy 7/, 'the new one kept');
        const key = JSON.parse(fs.readFileSync(path.join(w.fake, 'state-releasesTokenKey.json'), 'utf8')).fields.value.mapValue.fields;
        assert.deepEqual([key.set.booleanValue, key.version.stringValue, key.by.stringValue], [true, '7', 'it.admin@district-test.example']);
        const exp = JSON.parse(fs.readFileSync(path.join(w.fake, 'state-releasesTokenExpiry.json'), 'utf8')).fields.value.mapValue.fields;
        assert.equal(Number(exp.expiresAt.integerValue), Date.parse('2027-03-01T12:00:00Z')); assert.equal(exp.kind.stringValue, 'fine-grained');
        assert.match(JSON.parse(fs.readFileSync(path.join(w.fake, 'event.json'), 'utf8')).fields.text.stringValue, /set the release repository token/);
        // --remove: every copy destroyed.
        r = w.run('', { FAKE_VERSIONS: 'projects/1/secrets/spruce-releases-token/versions/7' }, ['--remove']);
        assert.equal(r.code, 0, r.out); assert.match(r.calls, /versions destroy 7/);
        assert.equal(JSON.parse(fs.readFileSync(path.join(w.fake, 'state-releasesTokenKey.json'), 'utf8')).fields.value.mapValue.fields.set.booleanValue, false);
        // No secret yet (an install before 0.6.247).
        r = w.run(`${TOKEN}\n`, { FAKE_SECRET: 'none' });
        assert.equal(r.code, 1); assert.match(r.out, /install 0\.6\.247 or later first/);
    } finally { w.cleanup(); }
});

test('install.sh: the token\'s secret, the update job may read it (only it), and the build downloads with it then deletes it', { skip: !hasBash }, () => {
    const src = fs.readFileSync(path.join(ROOT, 'deploy', 'install.sh'), 'utf8');
    assert.match(src, /RT_SECRET=spruce-releases-token/);
    assert.match(src, /for sec in [^\n]*"\$RT_SECRET"; do/);
    assert.match(src, /gcloud secrets add-iam-policy-binding "\$RT_SECRET" --member="serviceAccount:\$SA_UPDATER" --role=roles\/secretmanager\.secretAccessor/);
    assert.match(src, /RELEASES_TOKEN_SECRET "projects\/\$PROJECT\/secrets\/\$RT_SECRET"/);
    const dl = /"id": "download".*$/m.exec(src)[0];
    assert.match(dl, /GIT_CONFIG_KEY_0=http\.https:\/\/github\.com\/\.extraheader/, 'only to github.com, in git\'s environment');
    assert.match(dl, /rm -f \\\$f;/, 'deleted after the download');
    assert.doesNotMatch(dl, /git -c|x-access-token:[^%]/, 'never on a command line');
    const where = /"id": "where".*$/m.exec(src)[0];
    assert.match(where, /umask 077; gcloud secrets versions access latest --secret=\$RT_SECRET --project=\$PROJECT > \/workspace\/\.releases-token/);
    assert.ok(require('../package.json').installLevel >= 13, 'a new installation step: installLevel raised');
});

test('update.sh: a private GitHub release repository downloaded with the token from Secret Manager, never on a command line', () => {
    const src = fs.readFileSync(path.join(ROOT, 'deploy', 'update.sh'), 'utf8');
    assert.match(src, /gcloud secrets versions access latest --secret=spruce-releases-token --project="\$PROJECT_ID"/);
    assert.match(src, /"GIT_CONFIG_KEY_\$n=http\.https:\/\/github\.com\/\.extraheader"/);
    assert.doesNotMatch(src, /git -c /);
    assert.match(src, /trying without it/, 'a refused token: tried once without');
});
