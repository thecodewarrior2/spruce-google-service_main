#!/usr/bin/env node
'use strict';
// Keeps the maintainers' private working notes (vulnerability details while they are being fixed, progress between
// sessions) out of every public place. The notes live only on the branch NOTES_BRANCH of spruce-google-service_testing,
// which shares no history with main and is never merged or released, in the folder NOTES_DIR. Every commit of main is
// copied unchanged to the public spruce-google-service_main, so the notes must never reach main or any branch that feeds it.
//
// Run by .githooks/pre-push with the remote's name and URL; git gives the refs being pushed on stdin. Refuses:
//   - the notes branch to any repository but spruce-google-service_testing;
//   - any other branch whose pushed commits add, change or hold anything under NOTES_DIR.
const { execFileSync } = require('child_process');
const fs = require('fs');

const NOTES_BRANCH = 'private-notes';
const NOTES_DIR = 'private-notes';
const PRIVATE_REPO = /(^|[/:])spruce-google-service_testing(\.git)?\/?$/i;
const ZERO = /^0+$/;

const git = (...args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

// refs: [{ localRef, localSha, remoteRef, remoteSha }]. Returns the reasons to refuse ([] to allow).
function problems(remoteUrl, refs, run = git) {
    const out = [];
    const privateRepo = PRIVATE_REPO.test(String(remoteUrl || '').trim());
    for (const r of refs) {
        if (!r.localSha || ZERO.test(r.localSha)) continue;                 // a deletion sends nothing
        const target = String(r.remoteRef || '').replace(/^refs\/heads\//, '');
        const source = String(r.localRef || '').replace(/^refs\/heads\//, '');
        if (target === NOTES_BRANCH || source === NOTES_BRANCH) {
            if (!privateRepo) out.push(`the notes branch "${NOTES_BRANCH}" goes only to spruce-google-service_testing, not to ${remoteUrl}`);
            else if (target !== source) out.push(`the notes branch "${NOTES_BRANCH}" is pushed only to its own name`);
            continue;
        }
        // Any other branch: none of the commits it sends may touch the notes folder, and its tip may not hold it.
        const range = r.remoteSha && !ZERO.test(r.remoteSha) ? [`${r.remoteSha}..${r.localSha}`] : [r.localSha, '--not', '--remotes'];
        let touched = '';
        try { touched = run('log', '--format=%h', '--name-only', ...range, '--', NOTES_DIR).trim(); } catch (e) { touched = run('log', '--format=%h', '--name-only', r.localSha, '--', NOTES_DIR).trim(); }
        const held = run('ls-tree', '-r', '--name-only', r.localSha, '--', NOTES_DIR).trim();
        if (touched || held) out.push(`${source || r.localSha.slice(0, 7)} → ${target}: its commits hold the private notes (${NOTES_DIR}/); they belong only on the branch "${NOTES_BRANCH}"`);
    }
    return out;
}

function parseRefs(text) {
    return String(text || '').split('\n').filter(Boolean).map(l => { const [localRef, localSha, remoteRef, remoteSha] = l.trim().split(/\s+/); return { localRef, localSha, remoteRef, remoteSha }; });
}

if (require.main === module) {
    const [, remoteUrl] = process.argv.slice(2);
    const found = problems(remoteUrl, parseRefs(fs.readFileSync(0, 'utf8')));
    if (!found.length) process.exit(0);
    console.error('Private notes check: nothing was pushed.');
    for (const f of found) console.error(`  ${f}`);
    console.error(`The notes stay on the branch "${NOTES_BRANCH}" of the private spruce-google-service_testing, never on main or in a public repository (CLAUDE.md, "Private notes").`);
    process.exit(1);
}

module.exports = { problems, parseRefs, NOTES_BRANCH, NOTES_DIR };
