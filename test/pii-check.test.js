'use strict';
// 0.6.13: personal information is checked before every commit and push (tools/pii-check.js, .githooks/), and the
// whole repository here. The examples below are put together when the test runs, so this file holds none itself.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { scanLine, scan, addedLines, luhn, collect } = require('../tools/pii-check');

const at = (local, domain) => `${local}@${domain}`;
const kinds = (line, opts) => scanLine(line, opts).map(f => f.kind);

test('email addresses: reserved names pass; a personal mailbox or a real domain is a finding unless allowed', () => {
    const none = { allow: new Set(), terms: [] };
    assert.deepEqual(kinds(`From ${at('pat.mockwell', 'maple-schools.example')} and ${at('a', 'b.test')}`, none), []);
    assert.deepEqual(kinds(`write to ${at('made-up.person.01', 'gma' + 'il.com')}`, none), ['a personal mailbox address']);
    assert.deepEqual(kinds(`write to ${at('principal', 'real-district-' + 'k12.org')}`, none), ['an email address at a real domain']);
    const allow = new Set(['@vendor-' + 'mail.com', at('someone', 'gma' + 'il.com')]);
    assert.deepEqual(kinds(`${at('noreply', 'news.vendor-' + 'mail.com')} ${at('someone', 'gma' + 'il.com')}`, { allow, terms: [] }), [], 'an allowed organization, its subdomains, an allowed address');
    assert.deepEqual(kinds(at('other', 'gma' + 'il.com'), { allow: new Set(['@gma' + 'il.com']), terms: [] }), ['a personal mailbox address'], 'a personal provider is never allowed whole');
});

test('numbers and addresses: SSN, card (Luhn), phone (not the fictional 555), street; private words', () => {
    const none = { allow: new Set(), terms: [] };
    assert.deepEqual(kinds(`SSN ${'123-45'}-${'6789'}`, none), ['a Social Security number']);
    assert.ok(luhn('5555' + '5555' + '5555' + '4444'));
    assert.deepEqual(kinds(`card ${['5555', '5555', '5555', '4444'].join(' ')}`, none), ['a payment card number']);
    assert.deepEqual(kinds(`card ${['1234', '5678', '9012', '3456'].join(' ')}`, none), [], 'fails the Luhn check: not a card');
    assert.deepEqual(kinds(`call (${'999'}) ${'867'}-${'5301'}`, none), ['a phone number']);
    assert.deepEqual(kinds(`call (555) ${'201'}-${'3344'}`, none), [], 'the fictional 555 numbers');
    assert.deepEqual(kinds(`at ${'1428'} Elm ${'Street'}, Springfield`, none), ['a street address']);
    assert.deepEqual(kinds('Version 0.6.13, 294 tests, 2026-11-17, 127.0.1.2', none), [], 'versions, counts, dates and IPs are not findings');
    assert.deepEqual(kinds('Mail from Oakwood Unified today', { allow: new Set(), terms: ['oakwood unified'] }), ['one of your private words (.pii-terms)']);
});

test('people\'s names: a first name and a surname that isn\'t on the made-up list, in text or in an address', () => {
    const opts = { allow: new Set(), terms: [], names: new Set(['madeup', 'doe']), first: new Set(['dana', 'jordan', 'misty']) };
    const real = 'Mor' + 'ales';
    assert.deepEqual(kinds(`Thanks, Dana ${real}`, opts), ['a person\'s name (its surname isn\'t a made-up one: tools/pii-names.txt)']);
    assert.deepEqual(kinds(`write to ${at('dana.' + real.toLowerCase(), 'maple-schools.example')}`, opts), ['a person\'s name in an address (its surname isn\'t a made-up one: tools/pii-names.txt)']);
    assert.deepEqual(kinds('Thanks, Dana Madeup; dana.madeup@maple-schools.example; Jane Doe', opts), [], 'made-up surnames pass');
    assert.deepEqual(kinds(['Jordan', 'Review and Misty', 'Settings'].join(' '), Object.assign({}, opts, { names: new Set(['review', 'settings']) })), [], 'words listed as no surname pass');
    assert.deepEqual(kinds('Dana Jordan wrote', opts), [], 'two first names: not a surname');
    const shown = ['"Misty', `${'Holl' + 'ins'}"`, '<x@freemail.example>'].join(' ');
    assert.deepEqual(kinds(shown, Object.assign({}, opts, { first: new Set() })), ['a person\'s name (its surname isn\'t a made-up one: tools/pii-names.txt)'], 'a quoted display name, whatever the first name');
    assert.deepEqual(kinds(['"Front', 'Office"', '<o@maple-schools.example>'].join(' '), Object.assign({}, opts, { names: new Set(['office']) })), [], 'a department listed as no surname');
});

test('long lines take no time: no pattern backtracks (a long run of letters, dots or digits once hung the check)', () => {
    const lines = ['a.b' + 'x'.repeat(28) + '!', 'ab.cd' + 'efgh'.repeat(25000), ' 1'.repeat(5000), 'w'.repeat(200000), 'x@'.repeat(20000), 'a.'.repeat(30000) + '@y.example'];
    const t = Date.now();
    for (const l of lines) scanLine(l, { allow: new Set(), terms: [] });
    assert.ok(Date.now() - t < 2000, `${Date.now() - t} ms`);
});

test('a diff: only the lines it adds, with where they are', () => {
    const diff = ['diff --git a/x.md b/x.md', '--- a/x.md', '+++ b/x.md', '@@ -3,0 +4,2 @@', `+a line with ${at('x', 'gma' + 'il.com')}`, '+fine', '@@ -9 +11 @@', '-old', '+new'].join('\n');
    assert.deepEqual(addedLines(diff), [{ where: 'x.md:4', line: `a line with ${at('x', 'gma' + 'il.com')}` }, { where: 'x.md:5', line: 'fine' }, { where: 'x.md:11', line: 'new' }]);
    assert.equal(scan(addedLines(diff)).length, 1);
});

test('the hooks are in place: pre-commit, commit-msg and pre-push run the check; npm install turns them on', () => {
    const root = path.join(__dirname, '..');
    for (const [hook, mode] of [['pre-commit', '--staged'], ['commit-msg', '--message'], ['pre-push', '--pre-push']]) {
        const f = path.join(root, '.githooks', hook);
        // (the tools found beside the hooks' folder, so a worktree of the notes branch uses them too)
        assert.match(fs.readFileSync(f, 'utf8'), new RegExp(`node "\\$\\(dirname "\\$0"\\)/\\.\\./tools/pii-check\\.js" ${mode}`), hook);
        assert.ok(fs.statSync(f).mode & 0o111, `${hook} is executable`);
    }
    assert.match(fs.readFileSync(path.join(root, '.githooks', 'pre-push'), 'utf8'), /tools\/notes-guard\.js" "\$1" "\$2" \|\| exit 1/, 'the private notes check');
    assert.match(require('../package.json').scripts.prepare, /core\.hooksPath \.githooks/);
    assert.match(fs.readFileSync(path.join(root, '.gitignore'), 'utf8'), /^\.pii-terms$/m, 'your private words are never committed');
});

test('the whole repository: no personal information in any tracked file', () => {
    const found = scan(collect(['--all']));
    assert.deepEqual(found.map(f => `${f.where}: ${f.kind}: ${f.text}`), []);
});
