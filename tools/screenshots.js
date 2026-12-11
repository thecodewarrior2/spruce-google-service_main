#!/usr/bin/env node
'use strict';
// Screenshots of every dashboard screen, from demo mode (made-up data only: the maple-schools.example district),
// for docs/SCREENSHOTS.md. Run: npm run demo (in another terminal), then node tools/screenshots.js
//   [--url http://localhost:8080] [--out docs/images/screens]
// Each screen is shown at 1280 × 800, the top of the page, at twice the pixels (sharp on a high-density screen).
// Uses Playwright (not a dependency of the service: it is only needed to run this).
const path = require('path');
const fs = require('fs');

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1] : def; };
const BASE = opt('--url', 'http://localhost:8080');
const OUT = path.resolve(opt('--out', path.join(__dirname, '..', 'docs', 'images', 'screens')));

// [file name, route, title] in the menu's order (public/app.js SECTIONS).
const SCREENS = [
    ['today', 'overview', 'Today'],
    ['review', 'review', 'Review'],
    ['mail-emails', 'messages', 'Mail → Emails'],
    ['mail-email', null, 'Mail → one email'],
    ['mail-check', 'check', 'Mail → Check an email'],
    ['mail-campaigns', 'campaigns', 'Mail → Campaigns'],
    ['mail-found-later', 'rechecked', 'Mail → Found later'],
    ['mail-people', 'users', 'Mail → People'],
    ['health-status', 'status', 'Health → Service status'],
    ['health-resources', 'resources', 'Health → Resources'],
    ['health-billing', 'billing', 'Health → Cloud billing'],
    ['health-activity', 'activity', 'Health → Activity'],
    ['health-readiness', 'readiness', 'Health → Ready for Enforce?'],
    ['health-model', 'health', 'Health → Model health'],
    ['health-statistics', 'statistics', 'Health → Statistics'],
    ['health-dmarc', 'dmarc', 'Health → DMARC & reputation'],
    ['health-weights', 'weights', 'Health → Proposed weights'],
    ['health-combined', 'combined', 'Health → Combined score'],
    ['health-retraining-examples', 'trainingexport', 'Health → Retraining examples'],
    ['settings-overview', 'setup', 'Settings → Overview'],
    ['settings-policy', 'settings', 'Settings → Policy'],
    ['settings-sender-lists', 'allowlist', 'Settings → Sender lists'],
    ['settings-lookalikes', 'lookalikes', 'Settings → Look-alikes'],
    ['settings-threat-feeds', 'feeds', 'Settings → Threat feeds'],
    ['settings-classroom', 'classroom', 'Settings → Google Classroom'],
    ['settings-staff-reports', 'staffreports', 'Settings → Staff reports & clicks'],
    ['settings-safe-browsing', 'safebrowsing', 'Settings → Google Safe Browsing'],
    ['settings-mailboxes', 'mailboxes', 'Settings → Mailboxes'],
    ['settings-weekly-summary', 'summary', 'Settings → Weekly summary'],
    ['settings-human-risk', 'phishtraining', 'Settings → Human Risk Management'],
    ['settings-backup', 'backup', 'Settings → Backup & retraining'],
    ['settings-update', 'update', 'Settings → Update'],
    ['settings-about', 'about', 'Settings → About'],
    ['help', 'help', 'Help → How it works'],
    ['phone-today', 'overview', 'Today, on a phone']
];

async function settle(page) {
    await page.waitForLoadState('networkidle').catch(() => {});
    await page.waitForTimeout(1200);
    // (the live clock in the top bar: the same text on every screenshot)
    await page.evaluate(() => { for (const el of document.querySelectorAll('*')) if (el.children.length === 0 && /^Live · updated /.test(el.textContent)) el.textContent = 'Live · updated 9:41:00 AM'; });
}

(async () => {
    const { chromium } = require('playwright');
    fs.mkdirSync(OUT, { recursive: true });
    const browser = await chromium.launch();
    const desk = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, colorScheme: 'light' });
    const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: 'light', isMobile: true, hasTouch: true });
    const errors = [];
    for (const [file, route, title] of SCREENS) {
        const page = await (file.startsWith('phone-') ? phone : desk).newPage();
        page.on('pageerror', e => errors.push(`${title}: ${e.message}`));
        if (route) await page.goto(`${BASE}/#/${route}`);
        else {
            // One email: the first flagged one on Mail → Emails (the demo's API).
            const list = await (await fetch(`${BASE}/api/messages`)).json().catch(() => null);
            const m = list && Array.isArray(list.messages) ? (list.messages.find(x => x.status === 'flagged') || list.messages[0]) : null;
            if (!m) { errors.push(`${title}: no email to open`); await page.close(); continue; }
            await page.goto(`${BASE}/#/message?${new URLSearchParams({ key: m.key })}`);
        }
        await settle(page);
        await page.screenshot({ path: path.join(OUT, `${file}.png`) });
        console.log(`${file}.png  ${title}`);
        await page.close();
    }
    await browser.close();
    if (errors.length) { console.error(errors.join('\n')); process.exitCode = 1; }
})();
