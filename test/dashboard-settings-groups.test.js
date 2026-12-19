'use strict';
// (0.6.211) Settings made consistent: a Google Services group, Human Risk Management on its own, Policy in folded groups,
// Sender lists, Staff reports and Backup folded like Threat feeds, one status chip, and the browser tab naming the page.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const js = read('public/app.js');
const css = read('public/app.css').replace(/\/\*[\s\S]*?\*\//g, '');

test('0.6.211: Google Services holds Classroom, Staff reports & clicks and Safe Browsing; Human Risk Management is apart', () => {
    assert.match(js, /\['Google Services', \[\['classroom', 'Google Classroom'\], \['staffreports', 'Staff reports & clicks'\], \['safebrowsing', 'Google Safe Browsing'\], \['askdocs', 'Ask the docs \(Gemini\)'\]\]\]/);   // (0.6.272) and Ask the docs
    assert.match(js, /\['Organization', \[\['mailboxes', 'Mailboxes'\], \['summary', 'Weekly summary'\], \['phishtraining', 'Human Risk Management'\]\]\]/);
    assert.match(js, /\['Protection', \[\['settings', 'Policy'\], \['allowlist', 'Sender lists'\], \['lookalikes', 'Look-alikes'\], \['feeds', 'Threat feeds'\]\]\]/);
    assert.doesNotMatch(js, /trainingClassroomPage/, 'no joined Training & Classroom page');
    assert.match(js, /safebrowsing: safeBrowsingPage,/);
    assert.match(js, /training: phishTrainingPage, phishtraining: phishTrainingPage, classroom: classroomPage/, 'old addresses still work');
    assert.match(read('src/settings-backup.js'), /id: 'phishTraining', label: 'Human Risk Management'/);
});

test('0.6.211: Policy is grouped in folded rows, all closed at first, each line saying the current values', () => {
    const groups = js.slice(js.indexOf('const POLICY_GROUPS = ['), js.indexOf('async function settings()'));
    for (const name of ['Mode', 'AI', 'Suspicious mail', 'Skip review', 'Links & web pages', 'Pictures', 'Senders & look-alikes', 'Safety brake', 'Re-checks & records', 'How it decides']) {
        assert.ok(groups.includes(`'${name}'`), name);
    }
    const page = js.slice(js.indexOf('async function settings()'), js.indexOf('const FOLD_LINES'));
    assert.match(page, /class: 'card join-row', id: `part-\$\{key\}`/);
    assert.match(page, /joinedOpen/, 'a row stays open only if the admin opened it');
    assert.doesNotMatch(js, /'Every setting, in one table'/);
});

test('0.6.211: Sender lists, Staff reports and Backup fold like Threat feeds; Needs review stays open', () => {
    assert.match(js, /foldCards\('lists', \[await allowReviewCard\(\),/);
    assert.match(js, /if \(!h2 \|\| card\.classList\.contains\('allow-review'\)\) return card;/);
    assert.match(js, /`\$\{num\(n\)\} entr\$\{n === 1 \? 'y' : 'ies'\}`/);
    const staff = js.slice(js.indexOf('const staffReportsPage'), js.indexOf('const staffReportsPage') + 3000);
    assert.match(staff, /fold: true/);
    const backup = js.slice(js.indexOf('const backupRetrainingPage'), js.indexOf('const backupRetrainingPage') + 1500);
    assert.match(backup, /fold: true/);
    assert.match(css, /\.join-row > summary \.join-line \{ min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; \}/);
});

test('0.6.211: one status chip everywhere: On, Not working or Off, read out as a word', () => {
    assert.match(js, /const STATE_WORD = \{ on: 'On', info: 'On', bad: 'Not working', off: 'Off' \};/);
    const chip = js.slice(js.indexOf('function serviceChip'), js.indexOf('function serviceChip') + 600);
    assert.match(chip, /info: '✓'/);
    assert.doesNotMatch(chip, /SERVICE_WORDS/);
});

test('0.6.211: the browser tab names the page, after the count of mail waiting', () => {
    assert.match(js, /document\.title = `\$\{pendingTotal \? `\(\$\{pendingTotal\}\) ` : ''\}\$\{pageName \? `\$\{pageName\} · ` : ''\}S\.P\.R\.U\.C\.E Mail Protection Service`/);
    assert.match(js, /pageName = h1 \? h1\.textContent\.trim\(\) : ''; showTitle\(\);/);
});

test('0.6.211: About lists every threat feed download, and what is looked up instead', () => {
    assert.match(js, /h\('h2', \{ text: 'Threat feed downloads' \}\)/);
    assert.match(js, /text: 'Looked up, not downloaded'/);
    assert.doesNotMatch(js, /'Phishing lists'/);
});

test('0.6.211: the FTC status gives the last download, for About', async () => {
    const src = read('src/intel/ftc.js');
    assert.match(src, /return \{ days: DAYS, complete, numbers, at \};/);
});

test('0.6.212: Policy rows show their settings as chips; the automatic brake is never "Off"', () => {
    const page = js.slice(js.indexOf('async function settings()'), js.indexOf('const FOLD_LINES'));
    assert.match(page, /const lineChips = \(keys\) =>/);
    // (0.6.222) Off only when an admin chose it (-1); no number set is still the automatic brake.
    assert.match(page, /: \[chip\(pillOf\('brakePerHour', brakeN\)\), brakeN \? ' then moving stops' : ` \$\{num\(d\.brakeLimit\)\} moves an hour now, then moving stops`\]/);
    assert.match(page, /brake: brakeN === -1 \? \[chip/);
    assert.doesNotMatch(page, /brake: [^\n]*: 'Off'/, 'no number set is the automatic brake');
    assert.doesNotMatch(page, /onOff\(val\('senderStanding'\)\)/, 'Sender standing has three values');
    assert.match(js, /case 'brakePerHour': return Number\(v\) === -1 \? \{ text: 'Off', state: 'partial' \} : \{ text: Number\(v\) \? `\$\{num\(Number\(v\)\)\} an hour` : 'Automatic', state: 'on' \};/);
    assert.match(js, /h\('strong', \{ class: 'policy-lead', text: `\$\{m\[1\]\}:` \}\)/, 'the value before the colon stands out');
});

test('0.6.212: row lines and title phrases in the text colour (dark: one step below the titles); title chips hold only their word', () => {
    assert.match(css, /\.join-row > summary \.join-line\.muted \{ color: var\(--text\); \}/);
    assert.match(css, /:root\[data-theme="dark"\] \.join-row > summary \.join-line\.muted \{ color: var\(--text-2\); \}/);
    assert.match(css, /:root:not\(\[data-theme="light"\]\) \.join-row > summary \.join-line\.muted \{ color: var\(--text-2\); \}/);
    assert.match(css, /:root\[data-theme="dark"\] \.title-phrase \{ color: var\(--text-2\); \}/);
    assert.match(js, /h\('span', \{ class: 'title-state', role: 'status' \}/);
    assert.match(js, /text \? h\('span', \{ class: 'title-phrase', text: ` \$\{text\}` \}\) : ''/);
});

test('0.6.212: the Settings overview tiles start with their page\'s chip', () => {
    const setup = js.slice(js.indexOf('async function setupPage'), js.indexOf('const PERIOD_PAGES'));
    for (const t of ['Look-alikes', 'Google Classroom', 'Google Safe Browsing', 'Weekly summary', 'Human Risk Management']) {
        assert.match(setup, new RegExp(`tile\\('#/[a-z]+', '${t}', [^\\n]*(stateChip|hrm \\?)`), t);
    }
    assert.match(setup, /api\('\/api\/phish-training'\)\.catch\(\(\) => null\)/, 'a failed lookup only leaves the chip out');
});
