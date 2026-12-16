'use strict';
// The approved versions, for the dashboard's Settings → Update: what the release repository (RELEASES_REPO, a
// public GitHub or GitLab repository: src/repos.js; 0.6.9: set by each installation, no default) holds now. Its newest commit on main, and from that commit the version and its
// installLevel (package.json), the AI model (vendor/spruce/VENDOR.json) and the changelog. Read anonymously
// and kept 10 minutes; nothing about this installation is sent (a plain User-Agent, no token). Since 0.5.38 the
// answer says when GitHub was asked (checkedAt), and it is read again sooner when asked to: fresh (Settings →
// Update's Check again, on the instance that got the click) or freshAfter (a check made on another instance:
// an answer older than it is read again).
// (0.6.247) A private GitHub release repository: with a token (src/release-token.js; Settings → Update → Release
// repository token), GitHub's API is asked with it, and the three files come through its contents API (raw files
// of a private repository need it). The token goes to api.github.com only, and each answer is reported back
// (noteAnswer: GitHub refusing it, or when it expires). A token GitHub refuses is tried once without (a public
// repository still works); the admins are emailed about it all the same.
const { parseRepo, problem, rawUrl, newestCommit, shown } = require('./repos');
const CACHE_MS = 10 * 60 * 1000;

// "0.3.10" > "0.3.9": compared number by number.
function compareVersions(a, b) {
    const pa = String(a).split(/[.-]/).map(n => parseInt(n, 10) || 0), pb = String(b).split(/[.-]/).map(n => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d > 0 ? 1 : -1; }
    return 0;
}

// CHANGELOG.md → [{ version, title, body }], newest first (as the file is written).
function parseChangelog(text) {
    const out = [];
    for (const part of String(text || '').split(/^## /m).slice(1)) {
        const nl = part.indexOf('\n');
        const head = (nl < 0 ? part : part.slice(0, nl)).trim();
        const m = /^(\d+(?:\.\d+)+)\s*:?\s*(.*)$/.exec(head);
        if (!m) continue;
        out.push({ version: m[1], title: m[2], body: (nl < 0 ? '' : part.slice(nl + 1)).trim() });
    }
    return out;
}

// Where a version's AI model comes from (VENDOR.json modelSource: TinyPhishLLM and the commit its image
// build downloads), or null for a version from before 0.5.8 (its model was inside it).
function modelSourceOf(vendor) {
    const s = vendor && vendor.modelSource;
    if (!s || !/^[0-9a-f]{40}$/.test(String(s.commit || '')) || !/^https:\/\/[\w.-]+\/[\w.~%\/-]+$/.test(String(s.repository || ''))) return null;
    return { repository: s.repository, commit: s.commit };
}

// repo: the release repository's address (src/repos.js), '' when none is set; token: { get(), noteAnswer(res) }
// (src/release-token.js) or null.
function createReleases({ repo = '', fetch: f = fetch, now = () => Date.now(), token = null } = {}) {
    let cached = null, cachedAt = 0, cachedWith = null;
    const where = parseRepo(repo);
    const get = async (url, json, tok = null) => {
        const headers = { 'user-agent': 'spruce-mail-protection', accept: json ? (where && where.kind === 'gitlab' ? 'application/json' : 'application/vnd.github+json') : 'text/plain' };
        const withToken = !!tok && /^https:\/\/api\.github\.com\//.test(url);
        if (withToken) Object.assign(headers, { authorization: `Bearer ${tok}`, 'x-github-api-version': '2022-11-28' }, json ? {} : { accept: 'application/vnd.github.raw+json' });
        let res = await f(url, { headers, signal: AbortSignal.timeout(10000) });
        if (withToken && token && token.noteAnswer) await token.noteAnswer(res).catch(() => {});
        if (withToken && res.status === 401) { delete headers.authorization; res = await f(url, { headers, signal: AbortSignal.timeout(10000) }); }
        if (!res.ok) {
            const hint = res.status === 404 && where && where.kind === 'github' ? (tok ? ' (the token may not cover this repository: Settings → Update → Release repository token)' : ' (if the repository is private, save a token for it: Settings → Update → Release repository token)') : '';
            throw new Error(`${url.replace(/^https:\/\/[^/]+\//, '').replace(/\?.*$/, '')}: HTTP ${res.status}${hint}`);
        }
        return json ? res.json() : res.text();
    };
    async function newest({ fresh = false, freshAfter = 0 } = {}) {
        const tok = where && where.kind === 'github' && token ? await token.get().catch(() => null) : null;
        if (!fresh && cached && cachedWith === tok && now() - cachedAt < CACHE_MS && cachedAt >= (Number(freshAfter) || 0)) return cached;
        if (!where) throw Object.assign(new Error(String(repo || '').trim() ? `the release repository's address isn't usable (${problem(repo) || 'unknown'})` : 'no release repository is set (Settings → Update → Repositories, or RELEASES_REPO in deploy/settings.env)'), { notSet: !String(repo || '').trim() });
        const api = newestCommit(where);
        if (!api) throw new Error(`the dashboard reads versions from GitHub and GitLab repositories; ${where.host} isn't one: update from Cloud Shell (bash deploy/update.sh)`);
        const c = await get(api.url, true, tok);
        const sha = String(api.sha(c) || '');
        if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error('no commit on main');
        const raw = (p) => (tok ? get(`https://api.github.com/repos/${where.path}/contents/${p}?ref=${sha}`, false, tok) : get(rawUrl(where, sha, p), false));
        const [pkg, changelog, vendor] = await Promise.all([raw('package.json').then(JSON.parse), raw('CHANGELOG.md'), raw('vendor/spruce/VENDOR.json').then(JSON.parse).catch(() => ({}))]);
        cached = { repo: shown(repo), commit: sha, date: api.date(c) || null, version: String(pkg.version || ''),
            installLevel: Number(pkg.installLevel) || 0, model: vendor.model || null, modelSource: modelSourceOf(vendor), changelog: parseChangelog(changelog), checkedAt: now() };
        cachedAt = cached.checkedAt; cachedWith = tok;
        return cached;
    }
    return { newest, CACHE_MS, repo: shown(repo), host: where ? where.host : null };
}

module.exports = { createReleases, parseChangelog, compareVersions, modelSourceOf, CACHE_MS };
