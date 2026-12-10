'use strict';
// (0.6.203) Plain words first, the numbers behind them on request: a "Show technical details" switch (off unless turned
// on in this browser), Today rebuilt around what needs you, and the menu's words people use.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
const js = read('app.js'), html = read('index.html');
const css = read('app.css').replace(/\/\*[\s\S]*?\*\//g, '');

test('0.6.203: the technical-details switch is a labelled switch, off by default, kept per browser', () => {
    assert.match(html, /id="detailsToggle" role="switch" aria-checked="false"/);
    assert.match(html, /Show technical details/);
    assert.match(js, /detailsOn = localStorage\.getItem\('spruce\.details'\) === 'on'/, 'off unless turned on');
    assert.match(js, /setAttribute\('aria-checked', String\(detailsOn\)\)/);
    assert.match(css, /\.tech-only\s*\{[^}]*display:\s*none/, 'hidden while off');
    assert.match(css, /body\.details-on[^{]*\.tech-only/, 'shown while on');
});

test('0.6.203: Today: what needs you first, four tiles in plain words, the re-check folded', () => {
    const today = js.slice(js.indexOf('async function overview()'), js.indexOf('function recheckLine'));
    assert.match(today, /text: 'Needs you'/);
    for (const label of ['Emails checked', 'Would be moved', 'Moved to Spam', 'People affected', 'Ready for Enforce?', 'Why mail was flagged']) assert.ok(today.includes(label), label);
    assert.match(today, /techFold\(recheckLine\(d\.recheck\), rc\)/);
    assert.match(today, /periodButtons\(\)/, 'the period chosen beside the chart');
    assert.match(today, /isModerator\(\) \|\| d\.mode === 'enforce' \? null : api\(`\/api\/readiness/, 'readiness only for admins in monitor mode');
});

test('0.6.203: the new words: Safe (false alarm), Found later, People, Ready for Enforce?', () => {
    assert.doesNotMatch(js, /Mark safe|Ready for enforce mode\?|'Re-checked'|\['users', 'Users'\]/);
    assert.match(js, /label: 'Safe \(false alarm\)'/);
    assert.match(js, /\['rechecked', 'Found later'\]/);
    assert.match(js, /\['users', 'People'\]/);
    assert.match(js, /kvRow\('AI false alarms'/);
});

test('0.6.204: Review answers an email open: no answer buttons on a closed row, the answers first and kept in view', () => {
    const row = js.slice(js.indexOf('function reviewRow('), js.indexOf('function reviewEvidence('));
    assert.doesNotMatch(row, /rv-quick|act\(\[g\], a\)/, 'a closed row answers nothing');
    assert.match(row, /open \? 'Close' : 'Open'/);
    const ev = js.slice(js.indexOf('function reviewEvidence('), js.indexOf('async function status()'));
    assert.ok(ev.indexOf("class: 'rv-actions'") < ev.indexOf("class: `ev-cols"), 'the answers before the evidence');
    assert.ok(ev.indexOf("class: 'rv-options'") < ev.indexOf("class: `ev-cols"), 'their options under them');
    for (const opt of ['takeoverOpt(m, g.keys)', 'unverifiedSenderOpt(m, g.keys)', 'dmarcExceptionOpt(m)', 'spamAddSender']) assert.ok(ev.includes(opt), opt);
    assert.match(ev, /Why it was flagged: /);
    assert.match(css, /\.rv-item\.open \.rv-actions\s*\{[^}]*position:\s*sticky/);
    assert.match(css, /\.card\.rv-list\s*\{\s*overflow:\s*clip/, 'clip, so sticky works');
    assert.match(js, /document\.querySelector\('\.rv-item\.open \.rv-title'\)[\s\S]{0,80}t\.focus/, 'the next email focused');
});

test('0.6.204: Mail → Emails shows 50 to a page', () => {
    const msgs = js.slice(js.indexOf('async function messages('), js.indexOf('function groupOfRecords('));
    assert.match(msgs, /const PER = 50/);
    assert.match(msgs, /\], shown, m =>/, 'the table shows the page, not every email');
    assert.doesNotMatch(msgs, /\{ name: 'Now'/);
});

test('0.6.205: Settings opens on an overview; the threat feeds and the small pages are joined; old addresses still work', () => {
    assert.match(html, /href="#\/setup" data-tab="settings"/);
    assert.doesNotMatch(html, /admin\.google\.com\/ac\/moderation/, 'Google quarantine is in Mail\'s menu');
    assert.match(js, /\['https:\/\/admin\.google\.com\/ac\/moderation', 'Google quarantine'\]/);
    for (const old of ['spamhaus', 'abusech', 'lumu', 'ftc']) assert.match(js, new RegExp(`${old}: \\(\\) => feedsPage\\('${old}'\\)`), old);
    for (const [old, page] of [['clicks', 'staffReportsPage'], ['userreports', 'staffReportsPage'], ['retraining', 'backupRetrainingPage']]) {
        assert.match(js, new RegExp(`${old}: \\(\\) => ${page}\\('${old}'\\)`), old);
    }
    assert.match(js, /\['Service', \[\['status'/);
    assert.match(js, /\['Accuracy', \[\['readiness'/);
    assert.match(js, /\['Advanced tuning', \[\['weights'/);
    assert.match(js, /x\.replaceWith\(demote\(x\)\)/, 'one h1 to a joined page');
});

test('0.6.206: the DMARC exception in Review: for moderators too, no project ID, and the admins asked on Today', () => {
    const opt = js.slice(js.indexOf('const dmarcExceptionOpt = (m) => {'), js.indexOf('const spamSenderBox = (whose)'));
    assert.doesNotMatch(opt, /isModerator\(\) \|\| !m/, 'not hidden from moderators');
    assert.doesNotMatch(opt, /projectId|project ID/, 'no project ID');
    assert.match(opt, /understood\.checked/, 'still "I understand"');
    assert.match(js, /isModerator\(\) \? \(m\.inside \|\| m\.classroomInside \|\| m\.platformNote \? null : dmarcExceptionOpt\(m\)\)/);
    assert.match(js, /d\.dmarcToCheck && d\.dmarcToCheck\.length/);
    assert.match(js, /\['Address', 'Proof it needs', 'Made by', 'When', 'From the email'\]/);
});

test('0.6.206: Google quarantine\'s screen-reader text stays inside the phone menu\'s scroller', () => {
    assert.match(css, /\.side-external\s*\{\s*position:\s*relative/);
});

test('0.6.207: side menus: each group is a labelled panel, its name a title bar, its pages rows with an arrow', () => {
    const side = js.slice(js.indexOf('function withSideMenu'), js.indexOf('function withSideMenu') + 1600);
    assert.match(side, /class: 'side-grp', role: title \? 'group' : null, 'aria-labelledby': hid/, 'a group named by its title');
    assert.match(side, /class: 'side-group', id: hid/);
    assert.match(css, /\.side-grp\s*\{[^}]*border:[^}]*border-radius/, 'a panel');
    assert.match(css, /\.side-group\s*\{[^}]*background:\s*var\(--surface-2\)/, 'the name is a title bar');
    assert.doesNotMatch(css.match(/\.side-group\s*\{[^}]*\}/)[0], /uppercase/, 'not small capitals like before');
    assert.match(css, /\.side a:not\(\.side-external\)::after\s*\{[^}]*content/, 'rows have an arrow');
    assert.match(css, /\.side a\[aria-current="page"\]\s*\{[^}]*inset 3px 0 0 var\(--accent\)/);
    assert.match(css, /@media[^{]*860px[\s\S]*\.side-grp\s*\{\s*display:\s*contents/, 'phones keep the sideways row');
});

test('0.6.208: the DMARC exceptions table stays inside its card: real table cells, addresses wrap at @ . - +', () => {
    const at = js.indexOf("['Address', 'Proof it needs', 'Made by', 'When', 'From the email']");
    const tbl = js.slice(at - 200, at + 3000);
    assert.match(tbl, /h\('div', \{ class: 'table-wrap' \}, h\('table', \{ class: 'tbl fit words' \}/, 'fitted, scrolls inside the card');
    assert.doesNotMatch(tbl, /h\('td', \{ class: 'btn-stack' \}/, 'a flex <td> is no table cell: the buttons spilled out');
    assert.match(tbl, /h\('td', \{\}, h\('div', \{ class: 'btn-stack' \}/);
    assert.match(tbl, /class: 'sr-only', text: 'Keep or remove'/);
    assert.match(tbl, /h\('td', \{ class: 'nowrap', 'data-sort'/, 'the date on one line');
    assert.match(tbl, /breakable\(r\.address\)/);
    assert.match(js, /function breakable\(text\) \{\s*return String\(text\)\.split\(\/\(\?<=\[@\.\+-\]\)\/\)/);
    assert.match(css, /\.tbl\.fit\.words th, \.tbl\.fit\.words td \{ overflow-wrap: break-word; \}/);
    assert.doesNotMatch(css, /(^|\n)\s*td\.btn-stack/, 'no table cell is a flex box');
});

test('0.6.208: Threat feeds: each row starts with its state chip, worked out as on the feed\'s own page', () => {
    const feeds = js.slice(js.indexOf('const FEEDS = ['), js.indexOf('const feedsPage'));
    for (const id of ['spamhaus', 'abusech', 'lumu', 'ftc']) assert.ok(feeds.includes(`(d) => optionalState(d, '${id}')`), id);
    assert.doesNotMatch(feeds, /safeBrowsingPage/, '(0.6.211) Safe Browsing is under Google Services');
    assert.match(js, /const sbState = safeBrowsingState\(d\);/, 'the page and the row agree');
    assert.match(js, /const optState = optionalState\(d, id\);/);
    const joined = js.slice(js.indexOf('async function joinedPage'), js.indexOf('const FEEDS = ['));
    assert.match(joined, /h\('summary', \{\}, stateOf \? serviceChip\(await stateOf\(states\)\) : null, h\('span', \{ class: 'join-name'/, 'first in the row');
    assert.match(joined, /\.title-row > \.title-state'\)\.forEach\(b => b\.remove\(\)\)/, 'moved, not shown twice (0.6.212: the chip and its phrase)');
    assert.match(js, /h\('span', \{ text: STATE_WORD\[state\] \|\| 'Off' \}\), h\('span', \{ class: 'sr-only', text: ':' \}\)/, 'the word is read out too');
});

test('0.6.208: Review starts with nothing open; the next opens only after the open one is answered', () => {
    assert.match(js, /st = reviewStates\[queue\] = \{ queue, groups, open: -1, done: 0,/, 'closed at the start');
    assert.doesNotMatch(js, /if \(st\.open < 0 && st\.groups\.length\) st\.open = 0;/, 'new mail opens nothing');
    assert.match(js, /if \(openGroup && !groups\.includes\(openGroup\)\) st\.open = st\.groups\.indexOf\(openGroup\);\s*else st\.open = Math\.min\(st\.open, st\.groups\.length - 1\);/, 'answered: the next; none open: none');
    assert.match(js, /st\.open === -1 && st\.skippedEnd \?/, '"skipped to the end" only after skipping');
});

test('0.6.209: the email\'s window: View original and Inspect the attachments, admins only, nothing opened or shown', () => {
    const tools = js.slice(js.indexOf('function emailTools(e, m)'), js.indexOf('function fileReport(d)') + 3500);
    assert.match(tools, /if \(isModerator\(\) \|\| !m \|\| !m\.key \|\| m\.pasted\) return null;/, 'admins only, a recorded email');
    assert.match(tools, /'\/api\/message\/original'/);
    assert.match(tools, /'\/api\/message\/inspect'/);
    assert.match(tools, /h\('pre', \{ class: 'mono original-text', tabindex: '0', text: d\.original \}\)/, 'the original as text, never HTML');
    assert.match(tools, /type: 'text\/plain;charset=utf-8'/, 'downloaded as text');
    assert.match(tools, /download: `email-original-[^`]*\.txt`/, 'a .txt, never an .eml');
    assert.doesNotMatch(tools, /innerHTML|<img|h\('img'|h\('iframe'/, 'no file is shown');
    assert.match(tools, /Nothing unusual found is not a promise a file is safe/);
    assert.match(js, /emailTools\(e, m\),/);
});

test('0.6.210: Threat feeds → AlienVault OTX, and each inspected file says what MalwareBazaar and OTX answered', () => {
    assert.match(js, /\['otx', 'AlienVault OTX', [^\n]*\(\) => optionalPage\('otx'\), \(d\) => optionalState\(d, 'otx'\)\]/, 'a Threat feeds row with its state');
    assert.match(js, /otx: \(\) => feedsPage\('otx'\)/);
    assert.match(js, /otx: 'feeds'/, 'the menu marks Threat feeds');
    assert.match(js, /`MalwareBazaar: \$\{LOOKUP_WORDS\(f\.lookups\.malwarebazaar, 'abuse\.ch'\)\} · OTX: \$\{LOOKUP_WORDS\(f\.lookups\.otx, 'OTX'\)\}\.`/);
    assert.match(js, /only its fingerprint is sent\), save a key under ', h\('a', \{ href: '#\/otx'/, 'no keys: where to save them');
});
