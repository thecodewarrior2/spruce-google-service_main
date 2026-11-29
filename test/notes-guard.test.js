'use strict';
// The private notes stay on their own branch of the private testing repository (tools/notes-guard.js). Run in a
// throw-away repository; every name here is made up.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { problems } = require('../tools/notes-guard');

const TESTING = 'https://github.com/maple-owner/spruce-google-service_testing';
const RELEASE = 'https://github.com/maple-owner/spruce-google-service_main';
const ZERO = '0'.repeat(40);

test('the notes branch goes only to the private testing repository; no other branch may carry the notes', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notes-guard-'));
    const g = (...a) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.name=Test Madeup', '-c', 'user.email=test@maple-schools.example', ...a], { cwd: dir, encoding: 'utf8' }).trim();
    const run = (...a) => execFileSync('git', a, { cwd: dir, encoding: 'utf8' });
    try {
        g('init', '-q', '-b', 'main');
        fs.writeFileSync(path.join(dir, 'app.js'), 'x\n'); g('add', '.'); g('commit', '-q', '-m', 'app');
        const main1 = g('rev-parse', 'HEAD');
        // The notes branch, with no shared history.
        g('checkout', '-q', '--orphan', 'private-notes'); g('rm', '-q', '-rf', '.');
        fs.mkdirSync(path.join(dir, 'private-notes')); fs.writeFileSync(path.join(dir, 'private-notes', 'PROGRESS.md'), 'notes\n');
        g('add', '.'); g('commit', '-q', '-m', 'notes');
        const notes = g('rev-parse', 'HEAD');
        const push = (local, sha, remote, remoteSha = ZERO) => [{ localRef: `refs/heads/${local}`, localSha: sha, remoteRef: `refs/heads/${remote}`, remoteSha }];
        assert.deepEqual(problems(TESTING, push('private-notes', notes, 'private-notes'), run), []);
        assert.equal(problems(RELEASE, push('private-notes', notes, 'private-notes'), run).length, 1, 'never to the public release repository');
        assert.equal(problems(TESTING, push('private-notes', notes, 'main'), run).length, 1, 'never onto main');
        // main without the notes: fine, to either repository.
        assert.deepEqual(problems(RELEASE, push('main', main1, 'main'), run), []);
        // A main that took the notes in (a merge, or the folder committed and removed again): refused everywhere.
        g('checkout', '-q', 'main'); g('merge', '-q', '--allow-unrelated-histories', '-m', 'merge', 'private-notes');
        const merged = g('rev-parse', 'HEAD');
        assert.equal(problems(RELEASE, push('main', merged, 'main', main1), run).length, 1);
        assert.equal(problems(TESTING, push('main', merged, 'main', main1), run).length, 1);
        g('rm', '-q', '-r', 'private-notes'); g('commit', '-q', '-m', 'removed again');
        assert.equal(problems(RELEASE, push('main', g('rev-parse', 'HEAD'), 'main', main1), run).length, 1, 'the history still holds them');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
