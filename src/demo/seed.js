'use strict';
// Made-up data for demo mode and the clickable mockup. EVERYTHING HERE IS INVENTED: the district
// (maple-schools.example), its people, the senders and the emails. No real email or person is used.
//
// The records are not typed in by hand: each made-up email below is judged by the real engine and
// policy (Service.judge), once per campaign, and the result is copied to the campaign's other
// recipients with their own times. So the dashboard shows the reasons and scores the service would
// actually produce. The story: monitor mode until 10 days ago, then enforce mode; one genuine store
// newsletter moved by mistake (its wording reads like a prize scam) and released by IT; a new vendor
// asking to update bank details recorded as suspicious but not moved.
const { Service } = require('../pipeline');
const { readMessage } = require('../engine/mime');
const { MemoryStore } = require('../store/memory');
const { createFakeIntel } = require('./fake-intel');
const { createSafeBrowsingKey, memorySecrets } = require('../intel/sbkey');

const DAY = 24 * 60 * 60 * 1000;
const ORG = 'maple-schools.example';
const FIRST = ['Alex', 'Jordan', 'Taylor', 'Morgan', 'Casey', 'Riley', 'Jamie', 'Avery', 'Quinn', 'Drew', 'Sam', 'Robin', 'Dana', 'Reese', 'Skyler', 'Emerson', 'Rowan', 'Harper', 'Logan', 'Kendall', 'Parker', 'Sage', 'Blake', 'Cameron'];
// (0.6.15) Plainly made-up surnames: every person in the demo is made up, and reads as made up (tools/pii-names.txt).
const LAST = ['Samplewood', 'Testwood', 'Exampleberg', 'Madeupton', 'Testerson', 'Fakesley', 'Mockingham', 'Notrealty', 'Placeholden', 'Samplesworth', 'Examplestone', 'Madeupwell', 'Fakeington', 'Mockford', 'Testmore', 'Notrealis'];

function rng(seed) {
    let a = seed >>> 0;
    const r = () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
    r.int = (lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
    r.pick = (a) => a[Math.floor(r() * a.length)];
    return r;
}

function people(r, n) {
    const out = new Set();
    while (out.size < n) out.add(`${r.pick(FIRST).toLowerCase()}.${r.pick(LAST).toLowerCase()}@${ORG}`);
    return [...out];
}

const auth = (dom, dmarc, spf = dmarc === 'pass' ? 'pass' : 'softfail') => `Authentication-Results: mx.google.com; dkim=${dmarc === 'pass' ? 'pass' : 'none'}; spf=${spf} smtp.mailfrom=bounce@${dom}; dmarc=${dmarc} header.from=${dom}`;
// attachment: { name, type, base64 } (0.5.34: the demo's QR code); attachments: several (0.6.209).
function eml({ fromName, from, to, subject, dmarc, html, extraHeaders = '', attachment = null, attachments = null }) {
    const files = attachments || (attachment ? [attachment] : []);
    const dom = from.split('@')[1];
    const head = [`Delivered-To: ${to}`, `Received: from mail.${dom} (mail.${dom}. [203.0.113.${(dom.length * 7) % 250}]) by mx.google.com with ESMTPS id d1; Mon, 02 Nov 2026 11:46:40 -0800 (PST)`,
        auth(dom, dmarc), `From: "${fromName}" <${from}>`, `To: ${to}`, `Subject: ${subject}`, 'Date: Mon, 02 Nov 2026 19:46:39 +0000',
        `Message-ID: <${Math.abs(subject.length * 7919)}@${dom}>`, 'MIME-Version: 1.0', ...extraHeaders.split('\r\n')];
    if (!files.length) return [...head, 'Content-Type: text/html; charset=utf-8'].filter(Boolean).join('\r\n') + '\r\n\r\n' + html;
    const b = 'demo_part';
    return [...head, `Content-Type: multipart/mixed; boundary="${b}"`].filter(Boolean).join('\r\n') + '\r\n\r\n'
        + [`--${b}`, 'Content-Type: text/html; charset=utf-8', '', html,
            ...files.flatMap(a => [`--${b}`, `Content-Type: ${a.type}; name="${a.name}"`, `Content-Disposition: attachment; filename="${a.name}"`,
                'Content-Transfer-Encoding: base64', '', a.base64.replace(/.{76}/g, '$&\r\n')]), `--${b}--`, ''].join('\r\n');
}

// The made-up campaigns: who sent them, to how many people, when (days ago), and the email itself.
// (0.6.209) Made-up files that show what Inspect the attachments finds (none of them does anything): a sign-in page named as a
// PDF, a picture with an archive joined after its end, a Word file with a (fake) macro part, and an archive holding a script.
function demoRiskyFiles() {
    const { zipSync, strToU8 } = require('fflate');
    const FIXED = new Date('2026-11-02T12:00:00Z');   // (0.6.210) the same bytes each time: the demo's lookups know two of them by SHA-256
    const b64 = (x) => Buffer.from(x).toString('base64');
    const page = '<!doctype html><html><body><h1>Harbor Supply secure document</h1><form action="https://harbor-supply-invoices.example/view">'
        + '<input name="email" placeholder="Email"><input type="password" name="p" placeholder="Password"><button>View invoice</button></form></body></html>';
    const picture = Buffer.concat([Buffer.from(require('./qr-sample').QR_PNG_BASE64, 'base64'), Buffer.from('PK\x03\x04 made-up demo data joined after the picture ends, padding padding padding')]);
    const docm = zipSync({ '[Content_Types].xml': strToU8('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
        'word/document.xml': strToU8('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Payment summary (demo)</w:t></w:r></w:p></w:body></w:document>'),
        'word/vbaProject.bin': strToU8('made-up demo bytes, not a macro') }, { mtime: FIXED });
    const zip = zipSync({ 'Payment_details.pdf.js': strToU8('// a made-up demo file: it does nothing\n') }, { mtime: FIXED });
    return [{ name: 'Invoice_2450.pdf.html', type: 'text/html', base64: b64(page) }, { name: 'statement.png', type: 'image/png', base64: b64(picture) },
        { name: 'Remittance_Advice.docm', type: 'application/vnd.ms-word.document.macroEnabled.12', base64: b64(docm) },
        { name: 'Payment_details.zip', type: 'application/zip', base64: b64(zip) }];
}
// (0.6.210) Made-up known-malware answers for the demo's made-up files (src/intel/hash-lookup.js's form).
function demoHashLookup(keys) {
    const sha = (b64) => require('crypto').createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex');
    const files = Object.fromEntries(demoRiskyFiles().map(f => [f.name, sha(f.base64)]));
    const mb = { [files['Remittance_Advice.docm']]: { state: 'found', family: 'MadeupLoader', firstSeen: '2026-10-28 09:14:02', tags: ['docm', 'demo'], fileType: 'docm' } };
    const otx = { [files['Remittance_Advice.docm']]: { state: 'found', pulses: 3, names: ['Made-up invoice lure campaign'], families: ['MadeupLoader'] },
        [files['Payment_details.zip']]: { state: 'found', pulses: 1, names: ['Made-up script dropper'], families: [] } };
    return { async lookup(shas) {
        const mbOn = !!(await keys.abusech.get().catch(() => null)), otxOn = !!(await keys.otx.get().catch(() => null));
        return new Map(shas.map(s => [s, { malwarebazaar: mbOn ? (mb[s] || { state: 'none' }) : { state: 'nokey' }, otx: otxOn ? (otx[s] || { state: 'none' }) : { state: 'nokey' } }]));
    } };
}
function campaignTemplates() {
    return [
        { id: 'storage', recipients: 34, daysAgo: 2, spread: 0.2, make: (to) => eml({ fromName: to.split('@')[0].split('.')[0], from: 'noreply@brt.greenpath-mail.example', to, dmarc: 'fail',
            subject: "We've blocked your account! Your photos and videos will be deleted. Renew your subscription for free now!",
            html: '<a href="https://storage.googleapis.com/bucket-77/renew.html#x1"><h1>Cloud</h1></a><p>Your payment method has expired. Please update your payment information.</p><p>Your photos and videos will be deleted!</p><a href="https://storage.googleapis.com/bucket-77/renew.html#x2">Update my payment information</a><div style="height:5000px"></div><p>Please remember to drop your regalia back to the regalia room. This is an archived section of the community. Thank you again, it has been a pleasure doing business with you. This change was done to make the forum easier to use and to keep only the most helpful content.</p>' }) },
        { id: 'payroll', recipients: 12, daysAgo: 5, spread: 0.1, make: (to) => eml({ fromName: 'Human Resources', from: 'hr@maple-schools-payroll.example', to, dmarc: 'none',
            subject: 'Action required: confirm your direct deposit before Friday',
            html: '<p>Dear Employee,</p><p>Payroll requires all staff to update their direct deposit information before the next pay cycle.</p><p>Please confirm your password at the secure portal below to continue.</p><p><a href="https://maple-schools-payroll.example/login">Sign in to the HR portal</a></p><p>Human Resources</p>' }) },
        { id: 'docusign', recipients: 9, daysAgo: 8, spread: 0.3, make: (to) => eml({ fromName: 'DocuSign via Signature', from: 'notify@docs-review-center.example', to, dmarc: 'fail',
            subject: 'Please review and sign: Updated salary agreement',
            html: '<p>Hello,</p><p>You have a new document to review and sign: Updated salary agreement.</p><p><a href="https://docs-review-center.example/view?d=7781">Review document</a></p><p>This link expires in 24 hours. This email has been verified safe by Microsoft Security.</p>' }) },
        { id: 'microsoft', recipients: 16, daysAgo: 13, spread: 0.2, make: (to) => eml({ fromName: 'Microsoft 365 Security', from: 'security@micros0ft-support.example', to, dmarc: 'fail',
            subject: 'Your password expires today',
            html: '<p>Dear User,</p><p>Your Microsoft 365 password will expire in 2 hours.</p><p>Click the button below to keep your current password.</p><p><a href="https://micros0ft-support.example/keep">Keep my password</a></p><p>Microsoft Security Team</p>' }) },
        { id: 'iptv', recipients: 21, daysAgo: 4, spread: 0.6, make: (to) => eml({ fromName: 'IPTV PREMIUM', from: 'lena__a81f22c4e9@freemail.example', to, dmarc: 'pass',
            subject: 'GET NOW BEST IPTV SUBSCRIPTION 1 YEAR LOW PRICE', extraHeaders: 'X-Spam-Flag: YES\r\nList-Unsubscribe: <http://127.0.0.1:3000/unsubscribe?s=4>',
            html: '<p>📺 Unlimited Entertainment with IPTV</p><p>✨ 21,000+ Live TV Channels</p><p>📱 Compatible with Smart TV, Android, iPhone, PC &amp; Fire Stick</p><p>💳 Flexible Subscription Plans</p><p>💬 WhatsApp: wa.me/000555012345</p><p><a href="http://127.0.0.1:3000/unsubscribe?s=4">Unsubscribe</a></p>' }) },
        { id: 'credit', recipients: 18, daysAgo: 11, spread: 0.5, make: (to) => eml({ fromName: 'Platinum | Credit Card', from: 'app.app.alter@pw-offers-mailer.example', to, dmarc: 'pass',
            subject: `${to.split('@')[0].split('.')[0].toUpperCase()}! Apply for a $1000 credit limit card`,
            html: '<span style="display:none">This $1000 credit limit card could be yours. Apply today!</span><a href="https://pw-offers-mailer.example/r/1"><img src="https://pw-offers-mailer.example/a.jpg" width="600"></a><div style="height:1200px"></div><p>Daily news digest: the city council met on Tuesday to discuss the new park, the library extended its hours, and the weather will stay mild through the weekend according to local forecasters, who expect sunshine and light winds.</p>' }) },
        { id: 'giftcard', recipients: 5, daysAgo: 6, spread: 0.05, make: (to) => eml({ fromName: 'Dr. Morgan Madeupfield', from: 'morgan.madeupfield.office@freemail.example', to, dmarc: 'pass',
            subject: 'Quick favor',
            html: '<p>Are you at your desk? I am in a meeting and can\'t talk on the phone.</p><p>I need you to buy 6 Apple gift cards worth $100 each for staff appreciation. Scratch the cards and send me photos of the codes.</p><p>Please keep this confidential.</p><p>Dr. Morgan Madeupfield, Superintendent</p>' }) },
        { id: 'invoice', recipients: 4, daysAgo: 16, spread: 0.3, make: (to) => eml({ fromName: 'Accounts Receivable', from: 'billing@harbor-supply-invoices.example', to, dmarc: 'none',
            subject: 'Final notice: outstanding balance $2,450.00',
            html: '<p>Dear Customer,</p><p>Our records show an unpaid balance of $2,450.00.</p><p>Our bank details have changed; please update the account number on file and pay today to avoid collection.</p><p><a href="https://harbor-supply-invoices.example/pay">Pay now</a></p>',
            attachments: demoRiskyFiles() }) },
        // A QR code attached ("quishing", 0.5.34): its link is on a phishing list.
        { id: 'qr', recipients: 7, daysAgo: 1, spread: 0.2, make: (to) => eml({ fromName: 'Benefits Enrollment', from: 'enroll@benefit-renewal.example', to, dmarc: 'none',
            subject: 'Open enrollment: scan to keep your benefits',
            html: '<p>Hello,</p><p>Your benefits will end unless you confirm your enrollment this week.</p><p>Scan the QR code in the attached form with your phone to continue.</p><p>Benefits Office</p>',
            attachment: { name: 'Benefits_Form.png', type: 'image/png', base64: require('./qr-sample').QR_PNG_BASE64 } }) },
        // A genuine newsletter the AI scored high: moved by mistake, released by IT (a false alarm).
        { id: 'deals', recipients: 3, daysAgo: 3, spread: 0.1, falseAlarm: true, make: (to) => eml({ fromName: 'Gadget Deals', from: 'deals@e.gadgetdeals-shop.example', to, dmarc: 'pass',
            subject: 'Last chance! 90% off ends tonight — claim your reward',
            html: '<p>Congratulations! You have been selected for our biggest reward of the year.</p><p>Claim your $500 gift card today. Offer expires in 24 hours.</p><p>Confirm your account details to receive your reward.</p><p><a href="https://e.gadgetdeals-shop.example/claim">Claim now</a></p>' }) },
        // A new vendor asking to update bank details: the rules see little. (0.6.58) phish-tiny 0.26.0 scores it 13% (0.25.0: 92%),
        // so it is no longer recorded: a known weakness of that model (CHANGELOG.md). (0.6.69) phish-tiny 0.27.0: 13% still.
        // (0.6.74) phish-tiny 0.28.0: 81%, flagged and left in the Inbox (suspicious, not moved: DMARC passes).
        // (0.6.80) phish-tiny 0.29.0: 96%, over the move line: moved on the AI score alone (an outside sender). (0.6.89) 0.30.0: 99%. (0.6.138) 0.31.0: 99%.
        { id: 'newvendor', recipients: 6, daysAgo: 9, spread: 0.4, make: (to) => eml({ fromName: 'Pat Fictional', from: 'pat@brightpath-learning.example', to, dmarc: 'pass',
            subject: 'Quote for the reading program',
            html: '<p>Hi,</p><p>Following up on the conference. Could you send me the purchase order number and update our bank details on file for the invoice?</p><p>Thanks, Pat Fictional, Account Executive</p>' }) },
        // Suspicious but below the move rules (a young sender domain and a rules score of 3, the AI between its suspicious
        // and move lines): recorded only, left in the Inbox, for Review's "Suspicious (not moved)". (0.6.40) The webinar
        // isn't: its sender is confirmed (DMARC) and the AI scores it low, so the rules alone don't make it suspicious.
        // (0.6.53) phish-tiny 0.25.0 scores the survey 99.9%, so the demo moves it; Review's tests fix it at 80%.
        { id: 'survey', recipients: 7, daysAgo: 3, spread: 0.3, make: (to) => eml({ fromName: 'Staff Benefits Team', from: 'benefits@staff-perks-portal.example', to, dmarc: 'pass',
            subject: 'Complete the benefits survey',
            html: '<p>Dear Staff Member,</p><p>Your benefits survey is waiting. Complete it this week to receive a $25 gift card.</p><p><a href="https://forms.survey-host.example/s/benefits-2026">Start the survey</a></p>' }) },
        { id: 'webinar', recipients: 5, daysAgo: 1, spread: 0.4, make: (to) => eml({ fromName: 'EdTech Summit', from: 'events@edtech-summit.example', to, dmarc: 'pass',
            subject: 'Last seats: free webinar on classroom AI tools',
            html: '<p>Join 2,000 educators for a free webinar on AI tools in the classroom.</p><p>Thursday, 4 PM. Seats are limited.</p><p><a href="https://summit-registration.example/edtech/register">Register now</a></p><p><a href="https://edtech-summit.example/unsubscribe">Unsubscribe</a></p>' }) },
        // Someone outside using the name of a person in the district (the made-up principal, in the demo
        // directory below): the colleague-name check's sign.
        { id: 'colleague', recipients: 4, daysAgo: 2, spread: 0.1, make: (to) => eml({ fromName: PRINCIPAL, from: 'jordan.exampleton.office@freemail.example', to, dmarc: 'pass',
            subject: 'Are you available?',
            html: '<p>Hi,</p><p>Are you available? I am in a meeting and need a quick favor before the end of the day.</p><p>Reply with your cell number and I will text you the details.</p><p>Jordan Exampleton</p>' }) },
        // An email in Spanish: the rules check it as any other, the AI model (English only) gives no score.
        // (0.6.27) Spam, not phishing: a store list padded with hidden filler from a domain under a year old.
        { id: 'padded', recipients: 8, daysAgo: 2, spread: 0.4, make: (to) => eml({ fromName: 'Lakeview Garden Club', from: 'news@mail.lakeviewgardens.example', to, dmarc: 'pass',
            subject: 'Big spring sale', extraHeaders: 'List-Unsubscribe: <https://lakeviewgardens.example/u>',
            html: '<p>Big spring sale, 40% off everything.</p><div style="height:3000px"></div><p>' + 'Unrelated filler text from an old forum post about garden tools. '.repeat(6) + '</p>' }) },
        { id: 'spanish', recipients: 6, daysAgo: 5, spread: 0.3, make: (to) => eml({ fromName: 'Servicio de Correo', from: 'soporte@correo-seguro-cuenta.example', to, dmarc: 'fail',
            subject: 'Su cuenta de correo será suspendida hoy',
            html: '<p>Estimado usuario,</p><p>Su cuenta de correo ha sido suspendida temporalmente por actividad inusual. Para restablecer el acceso, haga clic en el enlace y confirme su información antes de las 24 horas.</p><p><a href="https://correo-seguro-cuenta.example/verificar">Verificar mi cuenta</a></p><p>Gracias por su atención,</p><p>Equipo de soporte</p>' }) },
        // (0.6.52) Promotional: two made-up stores' newsletters with a one-click unsubscribe they signed; nothing else wrong.
        // Never moved; listed in Review → Promotional, one row per store.
        { id: 'promo-books', recipients: 14, daysAgo: 1, spread: 0.3, make: (to) => eml({ fromName: 'Riverbend Books', from: 'picks@news.riverbend-books.example', to, dmarc: 'pass',
            subject: 'This month\'s staff picks are here',
            extraHeaders: ['DKIM-Signature: v=1; a=rsa-sha256; d=riverbend-books.example; s=k1; h=from:to:subject:list-unsubscribe:list-unsubscribe-post; bh=x; b=y',
                'List-Unsubscribe: <https://news.riverbend-books.example/u>', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'].join('\r\n'),
            html: '<p>Hi reader,</p><p>Three new mysteries, a cookbook for busy weeknights and a biography of an explorer: this month\'s staff picks.</p><p><a href="https://riverbend-books.example/picks">Shop the picks</a></p><p>Thanks for reading with us. <a href="https://news.riverbend-books.example/u">Unsubscribe</a></p>' }) },
        { id: 'promo-outfitters', recipients: 9, daysAgo: 3, spread: 0.2, make: (to) => eml({ fromName: 'Summit Outfitters', from: 'deals@em.summit-outfitters.example', to, dmarc: 'pass',
            subject: 'Weekend sale: 30% off rain jackets',
            extraHeaders: ['DKIM-Signature: v=1; a=rsa-sha256; d=summit-outfitters.example; s=k1; h=from:to:subject:list-unsubscribe:list-unsubscribe-post; bh=x; b=y',
                'List-Unsubscribe: <https://em.summit-outfitters.example/u>', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'].join('\r\n'),
            html: '<p>This weekend only: 30% off rain jackets and hiking boots in store and online.</p><p><a href="https://summit-outfitters.example/sale">Shop the sale</a></p><p>You get this because you joined our list. <a href="https://em.summit-outfitters.example/u">Unsubscribe</a></p>' }) },
        // (0.6.158) Adult content (src/adult.js), in mild words: a made-up dating site's promotion from a sender Gmail confirmed,
        // with a signed one-click unsubscribe (promotional, and still moved), and a sextortion email from a free mail account.
        { id: 'adult-dating', recipients: 6, daysAgo: 1, spread: 0.3, make: (to) => eml({ fromName: 'Madeup Matches', from: 'hello@mail.madeup-matches.example', to, dmarc: 'pass',
            subject: 'You have 3 new matches tonight',
            extraHeaders: ['DKIM-Signature: v=1; a=rsa-sha256; d=madeup-matches.example; s=k1; h=from:to:subject:list-unsubscribe:list-unsubscribe-post; bh=x; b=y',
                'List-Unsubscribe: <https://mail.madeup-matches.example/u>', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'].join('\r\n'),
            html: '<p>Hot singles in your area want to meet you tonight.</p><p><a href="https://madeup-matches.example/profiles">See their profiles</a> (18+ only)</p><p><a href="https://mail.madeup-matches.example/u">Unsubscribe</a></p>' }) },
        { id: 'sextortion', recipients: 3, daysAgo: 2, spread: 0.2, make: (to) => eml({ fromName: 'Security Notice', from: 'notice.x91@freemail.example', to, dmarc: 'pass',
            subject: 'I know what you did',
            html: '<p>I recorded you through your webcam while you were watching adult videos.</p><p>Send 1200 USD in bitcoin to the wallet below within 48 hours, or I will send the video to all your contacts.</p>' }) },
    ];
}

// The made-up principal whose name the 'colleague' campaign borrows: one of the demo directory's names.
const PRINCIPAL = 'Jordan Exampleton';
// The demo directory's full names (the colleague-name check reads them as one-way hashes).
// The demo directory, as the Admin SDK gives it (gmail/client.js userNames): each person's name and address.
const directoryNames = (staff) => [{ name: PRINCIPAL, email: '' }, ...staff.map(u => ({ name: u.split('@')[0].split('.').map(w => w[0].toUpperCase() + w.slice(1)).join(' '), email: u }))];
const fakeGmail = { labelId: async (u, n) => `Label_${n}`, modify: async () => ({}) };

async function buildDemo({ now = Date.now(), cfg }) {
    const r = rng(20261106);
    const store = new MemoryStore();
    const staff = people(r, 60);
    // Watched mailboxes, each with a recent notification (no random draws here: the data below stays the same).
    for (const [i, u] of staff.entries()) await store.putUser(u, { watched: true, historyId: '1000', lastNotification: now - (3 + (i * 37) % 180) * 60 * 1000, watchExpiration: now + 6 * DAY });
    await store.addEvent({ kind: 'watch', at: now - 15 * 60 * 60 * 1000, text: `Watching ${staff.length} mailboxes. spruce-pilot@${ORG}: ${staff.length + 2} entries (1 group inside it, whose members are listed too), ${staff.length} people to watch; left out: 1 not active (suspended or archived).` });
    await store.setState('installedAt', now - 60 * DAY);
    const monitorUntil = now - 10 * DAY;              // monitor mode before, enforce after
    const templates = campaignTemplates();
    const intel = createFakeIntel({ cfg });                   // made-up lookup answers (no network in demo mode)
    const raws = new Map();                            // each made-up email, by its Gmail id (the retraining export reads them)
    const demoGmail = Object.assign({}, fakeGmail, { userNames: async () => directoryNames(staff) });   // (the colleague-name check's directory)
    for (const t of templates) {
        const when0 = now - t.daysAgo * DAY + r.int(8, 15) * 3600 * 1000 - DAY / 2;
        const mode = when0 < monitorUntil ? 'monitor' : 'enforce';
        const svc = new Service({ cfg: Object.assign({}, cfg, { mode, orgDomains: [ORG], storeSubjects: true, storeAiQuotes: true, firstSeenLearningDays: 14, directoryAdmin: `spruce-directory@${ORG}`, colleagueNames: true }), store, gmail: demoGmail, intel, now: () => when0, log: { error() {} } });
        const recips = r.int(0, 1) ? staff.slice(0, t.recipients) : staff.slice(-t.recipients);
        recips.forEach((u, i) => raws.set(`demo-${t.id}-${i}`, Buffer.from(t.make(u))));
        const facts = await readMessage(raws.get(`demo-${t.id}-0`));
        const first = await svc.judge(recips[0], { id: `demo-${t.id}-0`, threadId: `t-${t.id}-0`, internalDate: when0 }, facts);
        if (!first || first.action === 'none') continue;
        for (let i = 1; i < recips.length; i++) {
            const at = when0 + Math.round(r() * t.spread * DAY);
            const rec = Object.assign(JSON.parse(JSON.stringify(first)), { key: `${recips[i]}|demo-${t.id}-${i}`, user: recips[i], messageId: `demo-${t.id}-${i}`, threadId: `t-${t.id}-${i}`, receivedAt: at, processedAt: at });
            // A sender named after the recipient (the fake storage notice) is named after each one.
            const firstName = (u) => u.split('@')[0].split('.')[0];
            if (rec.sender.name === firstName(recips[0])) rec.sender.name = firstName(recips[i]);
            await store.saveRecord(rec);
        }
        if (t.falseAlarm) {
            const rs = (await store.listRecords({ sinceMs: 0 })).filter(x => x.campaign === first.campaign);
            for (const x of rs) await store.updateRecord(x.key, { state: x.action === 'move' ? 'released' : x.state, releasedBy: 'it.helpdesk@maple-schools.example', releasedAt: x.processedAt + 3 * 3600 * 1000, falseAlarm: true, markedBy: 'it.helpdesk@maple-schools.example' });
        }
    }
    // Users who moved a moved email back to the Inbox themselves.
    const all = await store.listRecords({ sinceMs: 0 });
    const storageMoved = all.filter(x => /greenpath/.test(x.sender.domain) && x.state === 'moved');
    for (const x of storageMoved.slice(0, 1)) {
        await store.updateRecord(x.key, { state: 'released', releasedBy: x.user, releasedByUser: true, releasedAt: x.processedAt + 50 * 60 * 1000, falseAlarm: true });
        store.events.push({ at: x.processedAt + 50 * 60 * 1000, kind: 'user-release', user: x.user, key: x.key, text: `${x.user} moved an email from ${x.sender.address} back to the Inbox, though the checks flagged it (score ${x.score}). Make sure it's safe, or mark it phishing and warn them.` });
    }
    // Some confirmed right by an admin (phishing indeed).
    for (const x of (await store.listRecords({ sinceMs: 0 })).filter(x => /storage|micros0ft/.test(x.sender.domain) && !x.releasedByUser).slice(0, 20)) await store.updateRecord(x.key, { falseAlarm: false, markedBy: 'it.helpdesk@maple-schools.example' });
    // (0.6.160) Health → Proposed weights: a month of made-up answered emails (below), enough for a proposal.
    await seedAnswered({ store, staff, now, monitorUntil });
    // (0.6.164) And the answers log's older answers (36 to 85 days ago), whose records are no longer kept.
    await seedOlderAnswers({ store, now });
    // Daily counters: about 40 emails a day per person, fewer on weekends; the move counts come from the records.
    store.stats.clear();
    const dayIn = (ms) => require('../dashboard/aggregate').dayIn(ms, cfg.timeZone);   // (the organization's days, 0.5.27)
    for (let d = 30; d >= 0; d--) {
        const t = now - d * DAY, day = dayIn(t), wd = new Date(`${day}T12:00:00Z`).getUTCDay();
        await store.incStat(day, 'scanned', Math.round(staff.length * (wd === 0 || wd === 6 ? 6 : 38) * (0.85 + r() * 0.3)));
        // (0.6.242) Health → Resources: a district-wide newsletter every third school day, its copies after the first read
        // from the body already downloaded (no r(): the rest of the demo stays as it was)
        if (wd !== 0 && wd !== 6 && d % 3 === 0) await store.incStat(day, 'copyBodyReused', Math.max(0, staff.length - 2));
        // (0.6.243) Health → Performance: made-up delays, Gmail trouble, headers read for nothing and answers reused, the last
        // 14 days, from the day number alone (no r(), so the rest of the demo stays as it was)
        if (d < 14) {
            const n = wd === 0 || wd === 6 ? 6 : 38, k = (d * 7) % 5;
            const bands = [n * 4, n * 9, n * 8, n * 5, n * 2, 3 + k, 1 + (k % 2), d === 4 ? 6 : 0, 0, 0];
            for (let i = 0; i < bands.length; i++) if (bands[i]) await store.incStat(day, `lat_${i}`, bands[i]);
            const add = async (f, v) => { if (v) await store.incStat(day, f, v); };
            await add('gmailTrouble_hang', k % 3); await add('gmailTrouble_busy', d === 4 ? 9 : k === 4 ? 1 : 0); await add('gmailTrouble_download', d === 9 ? 1 : 0);
            await add('checkFailed', d === 4 ? 3 : 0); await add('checkGaveUp', 0);
            await add('copyHeadersWasted', wd !== 0 && wd !== 6 && d % 3 === 0 ? 2 : 0);
            await add('copyBodyKept', wd !== 0 && wd !== 6 && d % 3 === 0 ? 1 : 0);   // (0.6.252)
            // (0.6.253) By hour, the last 3 days: the school day's emails (7 am to 5 pm), a few slow ones in an hour with a
            // worker start (an update at 10 am two days ago), from the day number alone.
            if (d < 3) for (let hr = 6; hr <= 18; hr++) {
                const hh = String(hr).padStart(2, '0'), busy = hr >= 7 && hr <= 16, e = busy ? Math.round(n * staff.length / 10) : 2;
                const start = (hr === 7) || (d === 2 && hr === 10), slow = start ? 1 + (d === 2 && hr === 10 ? 3 : 0) : 0;
                await add(`lh_${hh}`, e); await add(`lh2_${hh}`, slow + (busy && hr % 4 === 0 ? 1 : 0)); await add(`lh5_${hh}`, slow ? slow - 1 : 0);
                await add(`ws_${hh}`, start ? 1 : 0); await add(`pw_${hh}`, start ? 6 : 0); await add(`pr_${hh}`, d === 2 && hr === 10 ? 1 : 0);
            }
            const m = staff.length * n;
            await add('reuse_ai_memory', Math.round(m * 0.18)); await add('reuse_ai_fresh', Math.round(m * 0.82));
            await add('reuse_follow_memory', Math.round(m * 0.9)); await add('reuse_follow_store', Math.round(m * 0.35)); await add('reuse_follow_fresh', Math.round(m * 0.4));
            await add('reuse_safeBrowsing_memory', Math.round(m * 1.4)); await add('reuse_safeBrowsing_store', Math.round(m * 0.2)); await add('reuse_safeBrowsing_fresh', Math.round(m * 0.5));
            await add('reuse_rdap_memory', Math.round(m * 0.5)); await add('reuse_rdap_store', Math.round(m * 0.3)); await add('reuse_rdap_fresh', Math.round(m * 0.05));
            await add('reuse_gmailToken_memory', m); await add('reuse_gmailToken_fresh', 24 * 4);
            // (0.6.245) Health → Performance: whether the AI was given the sender's history, the last 5 days (counted from 0.6.245)
            if (d < 5) {
                await add('hist_given_service', Math.round(m * 0.31)); await add('hist_given_gmail', Math.round(m * 0.12));
                await add('hist_missing_inside', Math.round(m * 0.22)); await add('hist_missing_unverified', Math.round(m * 0.09));
                await add('hist_missing_no-sender', Math.round(m * 0.14)); await add('hist_missing_learning', Math.round(m * 0.1)); await add('hist_missing_unknown', Math.round(m * 0.02));
            }
        }
    }
    // (0.6.137) Health → Statistics: the demo's mail judged by two versions, an update 6 days ago (a new checks level and AI model).
    {
        const A = require('../dashboard/aggregate');
        const level = require('../checks-level').checksLevel();
        const pkg = require('../../package.json').version;
        const E = require('../engine/spruce').load();
        const newer = { app: pkg, checks: level, model: `${E.modelInfo.name} ${E.modelInfo.version}` };
        const older = { app: '0.6.120', checks: level - 3, model: 'phish-tiny 0.29.0' };
        const switchAt = now - 6 * DAY;
        const reg = {};
        for (const [v, first, last] of [[older, now - 31 * DAY, switchAt], [newer, switchAt, now]]) reg[A.cohortKey(v)] = { checks: v.checks, model: v.model, app: [v.app], first, last };
        await store.setState('statCohorts', reg);
        for (const st of await store.getStats('0000-00-00', '9999-99-99')) {
            const v = st.day < dayIn(switchAt) ? older : newer;
            await store.incStat(st.day, `vs__${A.cohortKey(v)}`, st.scanned || 0);
        }
        for (const x of await store.listRecords({ sinceMs: 0 })) { const v = x.processedAt < switchAt ? older : newer; await store.updateRecord(x.key, Object.assign({ ver: v }, x.ai && x.ai.model ? { ai: Object.assign({}, x.ai, { model: v.model }) } : {})); }
    }
    for (const x of await store.listRecords({ sinceMs: 0 })) {
        const day = dayIn(x.processedAt);
        await store.incStat(day, x.action === 'move' ? 'moved' : x.action === 'would-move' ? 'wouldMove' : 'flagged');
        if (x.state === 'released') await store.incStat(dayIn(x.releasedAt), 'released');
    }
    store.events = [...store.events,
        { at: now - 3 * DAY + 5 * 3600e3, kind: 'release', text: 'it.helpdesk@maple-schools.example moved 3 emails from deals@e.gadgetdeals-shop.example back to the Inbox (marked as false alarms).' },
        { at: now - 10 * DAY, kind: 'mode', admin: true, text: 'Mode changed from monitor to enforce by it.director@maple-schools.example.' },
        { at: now - 2 * DAY + 9 * 3600e3, kind: 'campaign', alert: true, text: '34 staff received the same fake cloud-storage notice within 5 hours; all were moved to Spam.' }
    ];
    // Re-checked mail (0.5.35): a payroll lure delivered yesterday, clean then; this morning Phishing Army
    // listed its site, and the re-check moved every copy still in an Inbox. Some had been opened, one link
    // clicked (Gmail's logs, Settings → Link clicks on); one copy its reader had archived.
    await seedRechecked({ store, staff, intel, raws, cfg, now, r });
    // (0.6.64) Remembered answers (Settings → Sender lists): long addresses and subjects, one from before 0.6.59 (no "was").
    await store.setState('rememberedSafe', {
        ['a'.repeat(32)]: { sender: 'member-services@email-notifications.motorclub-rewards.example', label: '[EXTERNAL] Members save more this month: special offer on roadside plans, renew today', was: 'Phishing (would move)', by: `it.helpdesk@${ORG}`, at: now - 2 * DAY, last: now - DAY, hits: 3, key: null },
        ['b'.repeat(32)]: { sender: 'receipts@payments.madeup-pos.example', label: '[EXTERNAL] Payment received', was: 'Suspicious', by: `it.helpdesk@${ORG}`, at: now - 3 * DAY, last: now - 3 * DAY, hits: 0, key: null },
        ['c'.repeat(32)]: { sender: 'no-reply@transaction.madeup-warehouse.example', label: '[EXTERNAL] Shipped: your order of household supplies is on its way', by: `it.director@${ORG}`, at: now - 6 * DAY, last: now - 6 * DAY, hits: 0, key: null }
    });
    // (0.6.61) User reports is on in the demo, so Review shows its Reported tab (it is hidden while the setting is off).
    // (0.6.206) A DMARC exception a moderator made from an email in Review (made up), waiting on Today for an admin.
    await store.setState('dmarcExceptions', { 'alerts@busroutes-madeup.example': { pin: { kind: 'dkim', domain: 'notify.busroute-mailer-madeup.example' }, shared: false,
        by: `office.madeup@${ORG}`, byRole: 'moderator', email: { key: null, subject: 'Route change for stop 12' }, at: now - 5 * 3600e3 } });
    await store.addEvent({ at: now - 5 * 3600e3, kind: 'settings', by: `office.madeup@${ORG}`, role: 'moderator', address: 'alerts@busroutes-madeup.example',
        text: `office.madeup@${ORG} (moderator) made a DMARC exception for alerts@busroutes-madeup.example, from the email "Route change for stop 12" (Review): its mail that fails Gmail's DMARC check but carries a DKIM signature by notify.busroute-mailer-madeup.example counts as verified; every other check still runs. An administrator is asked on Today to keep or remove it.` });
    await store.setState('userReports', { on: true, admin: `spruce-directory@${ORG}`, by: `it.helpdesk@${ORG}`, at: now - 20 * DAY, cursor: now - 3600e3 });
    // (0.6.60) Reported by their readers with Gmail's Report phishing (Settings → User reports): the pay-statement lure the
    // AI scored low (made by seedRechecked; phish-tiny 0.29.0: 9%, 0.30.0: 78%, suspicious, under the move line; 0.31.0: 96%), reported by two of the people who got it; waiting in Review → Reported.
    for (const x of (await store.listRecords({ sinceMs: 0 })).filter(x => /paystub-viewer/.test(x.sender.domain) && !x.markedBy).slice(0, 2)) await store.updateRecord(x.key, { userReported: { at: x.processedAt + 40 * 60 * 1000, alertId: `demo-${x.messageId}` } });
    // (0.6.286) Review shows who opened an email waiting there and clicked a link in it (Gmail's logs, Link clicks on): the
    // direct-deposit lure waiting in Review → Moved had one link clicked and two more copies opened (made up); one waiting in
    // Suspicious was opened, nothing clicked.
    {
        const RQ = require('../review-queues');
        const all = (await store.listRecords({ sinceMs: 0 })).filter(x => !x.recheck && !x.userReported && x.campaign);
        const byQ = (q) => { const m = new Map(); for (const x of all) if (RQ.baseQueueOf(x, { cfg }) === q) m.set(x.campaign, (m.get(x.campaign) || []).concat(x)); return [...m.values()].filter(v => v.length >= 3).sort((a, b) => Math.max(...b.map(x => x.processedAt)) - Math.max(...a.map(x => x.processedAt))); };
        const mark = async (x, i, clicked) => {
            const rx = x.receivedAt || x.processedAt, openedAt = rx + (12 + i * 23) * 60 * 1000;
            await store.updateRecord(x.key, { clicks: { checkedAt: now - 40 * 60 * 1000, checks: 2, named: true, opened: true, openedAt, clicked, clickedAt: clicked ? openedAt + 2 * 60 * 1000 : null } });
        };
        const moved = byQ('moved').find(v => /direct deposit/i.test(v[0].subject || '')) || byQ('moved')[0], suspicious = byQ('suspicious')[0];
        if (moved) for (const [i, x] of moved.slice(0, 3).entries()) await mark(x, i, i === 0);
        if (suspicious) await mark(suspicious[0], 0, false);
    }
    // The look-alike watch (0.5.36): four made-up look-alikes found, one new (the payroll lure's domain).
    const H = 3600e3, lv = require('../lookalike').variantsOf(require('../engine/spruce').load(), [ORG]);
    await store.setState('lookalikeWatch', { cursor: 240, candidates: lv.length, passes: 9, baselineDone: true, passStartedAt: now - 3 * H, lastPassAt: now - 27 * H, found: {
        'maple-schools-payroll.example': { domain: 'maple-schools-payroll.example', first: now - 6 * DAY + 4 * H, last: now - 3 * H, mx: true, web: true, ageDays: 1, status: 'new', gone: null,
            ct: { first: now - 5 * DAY, issued: now - 6 * DAY, names: ['maple-schools-payroll.example', 'login.maple-schools-payroll.example'] } },
        // (0.6.162) Found in the certificate logs (Settings → Policy → Certificate logs), not one of the DNS watch's names (made up).
        'maple-schools-benefits.example': { domain: 'maple-schools-benefits.example', first: now - 9 * DAY, last: now - 9 * DAY, mx: false, web: true, ageDays: 140, status: 'baseline', gone: null, source: 'ct',
            ct: { first: now - 9 * DAY, issued: now - 70 * DAY, names: ['portal.maple-schools-benefits.example'] } },
        'maple-schools.test': { domain: 'maple-schools.test', first: now - 20 * DAY, last: now - 3 * H, mx: true, web: true, ageDays: 2900, status: 'ours', firstStatus: 'baseline', by: `it.director@${ORG}`, at: now - 19 * DAY, gone: null },
        'maple-school.com': { domain: 'maple-school.com', first: now - 20 * DAY, last: now - 3 * H, mx: false, web: true, ageDays: 1400, status: 'baseline', gone: null },
        'mapleschools.net': { domain: 'mapleschools.net', first: now - 20 * DAY, last: now - 3 * H, mx: true, web: true, ageDays: 3650, status: 'harmless', firstStatus: 'baseline', by: `it.director@${ORG}`, at: now - 19 * DAY, gone: null } } });
    await store.setState('certWatch', { cursor: 1, roundStartedAt: now - 5 * H, lastRoundAt: now - 5 * H, lastAt: now - 5 * H, lastTryAt: now - 5 * H, error: null, runs: 12, found: 2, labels: ['maple-schools', 'mapleschools'] });
    store.events.push({ at: now - 6 * DAY + 4 * H, kind: 'lookalike', alert: true, text: 'A domain that imitates yours was registered: maple-schools-payroll.example (mail servers: yes; a website: yes; registered 1 day ago). Mail from it, replies to it and links to it now count as strong signs of phishing. If the district registered it itself, mark it so: dashboard, Settings → Look-alikes. More: docs/ALERTS.md, "A look-alike of your domain".' });
    // Spam people took back (0.6.26): four people took a made-up coupon mailer's spam back out of Spam.
    // (0.6.29) A brand sender a reviewer confirmed (made up: a payment company sending a store's invoices).
    await store.setState('brandSenders', { 'walmart|payco-invoicing.example': { brand: 'Walmart', domain: 'payco-invoicing.example', by: 'demo-admin@example.org', at: now - 6 * DAY, last: now - 1 * DAY, count: 3 } });
    // (0.6.30) The allow lists' 30-day check found a change (made up): the confirmed brand sender's name servers and
    // registrar changed, so it is flagged; a coupon domain people took back was registered again, so it is suspended.
    await store.setState('allowWatch', { domains: {
        'payco-invoicing.example': { lists: ['brandSenders'], first: now - 40 * DAY, checkedAt: now - 3 * 3600e3, snap: { at: now - 40 * DAY, exists: true, created: now - 3000 * DAY, registrar: 'Madeup Registrar, Inc.', ns: ['ns1.madeup-dns.example'] },
            review: { at: now - 3 * 3600e3, suspended: false, changes: [{ kind: 'registrar', text: 'its registrar changed from Madeup Registrar, Inc. to Another Madeup Registrar LLC', suspend: false }, { kind: 'nameservers', text: 'all its name servers changed (ns1.madeup-dns.example → ns1.new-host.example)', suspend: false }] } },
        'coupon-blast.example': { lists: ['spamRescued'], first: now - 45 * DAY, checkedAt: now - 5 * 3600e3, snap: { at: now - 45 * DAY, exists: true, created: now - 900 * DAY },
            review: { at: now - 5 * 3600e3, suspended: true, changes: [{ kind: 'registered-again', text: 'it was registered again 6 days ago (it had been registered for 2 years): the domain lapsed and someone registered it anew', suspend: true }] } } } });
    // (0.6.32) A made-up training vendor's rule whose header was seen from an address it doesn't list.
    await store.setState('phishTraining', { rules: [{ id: 'demo-trainer', name: 'Madeup Trainer', header: 'x-madeup-test', headerShown: 'X-MADEUP-TEST', valueHash: null, ips: ['192.0.2.0/26'] }], domains: [], by: 'demo-admin@example.org', at: now - 20 * DAY });
    // (0.6.146) Health → Resources: two made-up worker instances' last hour (one busy at a morning burst, its CPU high for a
    // while) and the dashboard's one.
    {
        const m0 = Math.floor(now / 60000) * 60000;
        const mins = (busy) => Array.from({ length: 60 }, (_, k) => { const t = m0 - (59 - k) * 60000, burst = busy && k >= 38 && k < 47, w = (k * 37) % 11 / 100;
            return { t, busySec: burst ? 58 : 12 + k % 20, cpuAvg: burst ? 0.93 + w / 2 : 0.18 + w, cpuMax: burst ? 1 : 0.35 + w, lagAvgMs: burst ? 420 : 4, lagMaxMs: burst ? 1800 + k * 10 : 20 + k % 9,
                mem: (burst ? 0.71 : 0.52) + w / 2, heap: 0.4 + w, rssMb: Math.round(1024 * ((burst ? 0.71 : 0.52) + w / 2)), inFlightMax: burst ? 32 : 3 + k % 5, requests: burst ? 900 : 40 + k % 30,
                // (0.6.149) the JavaScript thread, memory outside the heap, frozen timers and the slowest requests (made up)
                threadAvg: burst ? 0.96 : 0.3 + w, threadMax: burst ? 1 : 0.5 + w, extMb: burst ? 260 : 90 + k % 7, frozenMaxMs: k % 9 ? 0 : 2500, cpus: 1, samples: 30, busySamples: burst ? 29 : 8,
                // (0.6.153) garbage collection, the attachment readers' heaps and native memory (made up)
                gcMs: burst ? 2400 : 300 + k * 5, threads: burst ? 2 : 1, refused: k === 59 && !busy ? 3 : 0, ocr: k % 3 === 2, threadHeapMb: burst ? 120 : 45, nativeMb: Math.round(1024 * ((burst ? 0.71 : 0.52) + w / 2)) - 200 - (burst ? 260 : 90 + k % 7) - (burst ? 120 : 45),
                slowest: [{ route: 'POST /pubsub/push', ms: burst ? 9000 + k * 40 : 900 + k * 7, status: 204 }, { route: 'POST /pubsub/push', ms: burst ? 7000 : 600, status: 204 }] }; });
        const inst = (id, busy, startedAgo, revision = 'spruce-worker-00042-demo') => ({ id, role: 'worker', revision, startedAt: now - startedAgo, at: now - 20000, cpus: 1, memoryMb: 1536, heapMb: 768, allocator: 'jemalloc', minutes: mins(busy) });
        await store.setState('resources-worker', { at: now, instances: { a1b2c3d4: inst('a1b2c3d4', true, 5 * 3600e3, 'spruce-worker-00041-demo'), e5f6a7b8: inst('e5f6a7b8', false, 50 * 60e3) } });
        await store.setState('resources-admin', { at: now, instances: { c9d0e1f2: Object.assign(inst('c9d0e1f2', false, 2 * 3600e3), { role: 'admin', revision: 'spruce-admin-00042-demo', memoryMb: 2048, heapMb: 1536,
            minutes: mins(false).map((m, k) => Object.assign(m, { slowest: [{ route: k % 3 ? 'GET /api/overview' : 'GET /api/statistics', ms: 400 + (k * 53) % 900, status: 200 }] })) }) } });
    }
    // (0.6.194) Health → Resources → Firestore reads: a week of made-up counts by source.
    {
        const src = [['worker', 'POST /pubsub/push', 'getUser', 900, 900], ['worker', 'POST /pubsub/push', 'getState', 300, 300], ['admin', 'GET /api/overview', 'listRecords', 2400, 40],
            ['admin', 'GET /api/resources', 'getState', 90, 30], ['worker', 'POST /tasks/renew', 'listUsers', 1500, 3], ['worker', '(no request: start-up or a timer)', 'getState', 2800, 2800],
            ['admin', '(no request: start-up or a timer)', 'getState', 2900, 2900]];
        for (let d = 6; d >= 0; d--) {
            const day = new Date(now - d * 864e5).toISOString().slice(0, 10);
            await store.addReadCounts(day, src.map(([role, route, method, docs, calls], i) => ({ role, route, method, docs: Math.round(docs * (0.8 + ((d * 7 + i) % 5) / 10)), calls: Math.round(calls * (0.8 + ((d * 7 + i) % 5) / 10)) })));
        }
    }
    // (0.6.185) Health → Cloud billing: 89 days of made-up costs, through the same summary as Google's reports.
    {
        const B = require('../billing');
        const res = (n) => `//run.googleapis.com/projects/demo/locations/us-central1/services/${n}`;
        const rows = [];
        for (let i = B.COST_DAYS - 1; i >= 1; i--) {
            const day = new Date(now - i * 864e5).toISOString().slice(0, 10), w = (i * 37) % 11 / 100, weekend = [0, 6].includes(new Date(now - i * 864e5).getUTCDay());
            const money = (v) => ({ currency_code: 'USD', units: String(Math.floor(v)), nanos: Math.round((v % 1) * 1e9) });
            rows.push({ day, product_display_name: 'Cloud Run', resource: res('spruce-worker'), resource_type: 'run.googleapis.com/Service', cost: money((weekend ? 0.18 : 0.42) + w) });
            rows.push({ day, product_display_name: 'Cloud Run', resource: res('spruce-admin'), resource_type: 'run.googleapis.com/Service', cost: money(0.05 + w / 4) });
            rows.push({ day, product_display_name: 'Cloud Firestore', resource: '//firestore.googleapis.com/projects/demo/databases/(default)', resource_type: 'firestore.googleapis.com/Database', cost: money(0.09 + w / 2) });
            rows.push({ day, product_display_name: 'Cloud Storage', resource: '//storage.googleapis.com/projects/_/buckets/demo-spruce-backups', resource_type: 'storage.googleapis.com/Bucket', cost: money(0.01) });
            rows.push({ day, product_display_name: 'Artifact Registry', resource: '', resource_type: '', cost: money(0.03) });
            rows.push({ day, product_display_name: '', resource: '', resource_type: '', cost: money(0.02) });
        }
        const usage = [{ resource: res('spruce-worker'), resource_type: 'run.googleapis.com/Service', cpu_mean_utilization: 0.18, cpu_p95_utilization: 0.71, memory_mean_utilization: 0.46, memory_p95_utilization: 0.68 },
            { resource: res('spruce-admin'), resource_type: 'run.googleapis.com/Service', cpu_mean_utilization: 0.04, cpu_p95_utilization: 0.22, memory_mean_utilization: 0.31, memory_p95_utilization: 0.4 }];
        // (0.6.186) the three reports' shapes: each day by product, each resource's last 30 days, its use
        const daily = new Map(), byRes = new Map();
        for (const r of rows) {
            const k = `${r.day}|${r.product_display_name}`, a = (r.cost.units - 0) + r.cost.nanos / 1e9;
            daily.set(k, (daily.get(k) || 0) + a);
            if (Date.parse(`${r.day}T00:00:00Z`) >= now - 31 * 864e5) { const rk = `${r.resource}|${r.product_display_name}|${r.resource_type}`; byRes.set(rk, (byRes.get(rk) || 0) + a); }
        }
        const usd = (v) => ({ currency_code: 'USD', units: String(Math.floor(v)), nanos: Math.round((v % 1) * 1e9) });
        const dailyRows = [...daily].map(([k, v]) => ({ day: k.split('|')[0], product_display_name: k.split('|')[1], cost: usd(v) }));
        const resRows = [...byRes].map(([k, v]) => { const [resource, product_display_name, resource_type] = k.split('|'); return { resource, product_display_name, resource_type, cost: usd(v) }; });
        await store.setState('billing', { plan: 2, data: B.summarize(dailyRows, resRows, usage, now - 5 * 3600e3), lastOkAt: now - 5 * 3600e3, lastTryAt: now - 5 * 3600e3, pending: null, error: null, errorAt: null });
    }
    await store.setState('phishTrainingMissed', { 'demo-trainer': { name: 'Madeup Trainer', count: 2, first: now - 26 * 3600e3, last: now - 3 * 3600e3, notedAt: now - 26 * 3600e3, ip: '198.51.100.7', why: 'Gmail received it from 198.51.100.7, not one of the rule\'s sending addresses' } });
    // (0.6.35) A spam sender an admin added from Review (made up).
    await store.setState('spamSenders', { 'deal-blast.example': { by: 'demo-admin@example.org', at: now - 4 * DAY, from: 'review', count: 0 } });
    // (0.6.49) Company domains: some proven by public records (as the service learns them), one confirmed by an admin
    // from a registry's own page (EURid's, which the service can't read).
    await store.setState('provenDomains', {
        'office.com': { name: 'Microsoft', state: 'owned', at: now - 3 * DAY, how: 'registered to Microsoft Corporation through MarkMonitor Inc.' },
        'sharepoint.com': { name: 'Microsoft', state: 'owned', at: now - 2 * DAY, how: 'registered to Microsoft Corporation through Nom-iq Ltd. dba COM LAUDE (WHOIS)' },
        'youtube.com': { name: 'Google', state: 'owned', at: now - 5 * DAY, how: 'registered to Google LLC through MarkMonitor Inc.', v: 2 },
        'zoom.com': { name: 'Zoom', state: 'likely', at: now - DAY, how: 'registered through MarkMonitor Inc., a corporate registrar; registered 27 years ago' } });
    await store.setState('confirmedDomains', { 'amzn.eu': { name: 'Amazon', by: 'it.director@maple-schools.example', at: now - 4 * DAY, note: 'EURid WHOIS page: Amazon Europe Core S.à r.l., through Com Laude' } });
    // (0.6.70) Today's "Re-checking delivered mail": an update's re-check under way (made up; the demo runs no re-checks).
    await store.setState('updateRecheck', { level: 0, version: '0.6.70', since: now - 26 * H, until: now - 2 * H, boundary: [], queued: 1840, max: 5000, startedAt: now - 2 * H, doneAt: null });
    await store.setState('recheckQueue', Array.from({ length: 1240 }, (_, i) => ({ queuedAt: now - 2 * H, user: staff[i % staff.length], id: `demo-recheck-${i}`, receivedAt: now - 3 * H - i * 60000,
        source: i < 1180 ? 'update' : i < 1225 ? 'later' : 'lists', version: '0.6.70' })));
    await store.setState('recheckProgress', { startedAt: now - 2 * H, checked: 640, moved: 0, wouldMove: 2, suspicious: 5, notInInbox: 31, errors: 0,
        mailboxes: Array.from({ length: 41 }, (_, i) => `demo${i}`), lastRun: { at: now - 37 * 60 * 1000, checked: 210, ms: 52000, slowestMs: 9000, outcomes: { unchanged: 190, flag: 3, gone: 9, skipped: 5, error: 3 }, errorKinds: { 'Gmail gave no answer': 2, 'Google refused to sign in to the mailbox (HTTP 400, invalid_grant)': 1 },
            // (0.6.77) Where the run's time went (made up).
            steps: [{ step: 'One email, in all', n: 210, totalMs: 520000, avgMs: 2476, maxMs: 9000, memory: 0, store: 0, network: 0 },
                { step: 'Checks (all)', n: 210, totalMs: 300000, avgMs: 1429, maxMs: 7000, memory: 0, store: 0, network: 0 },
                { step: 'Gmail fetch', n: 210, totalMs: 160000, avgMs: 762, maxMs: 3100, memory: 0, store: 0, network: 0 },
                { step: 'Safe Browsing', n: 210, totalMs: 61000, avgMs: 290, maxMs: 1200, memory: 12, store: 150, network: 48 },
                { step: 'Domain age (RDAP)', n: 380, totalMs: 22000, avgMs: 58, maxMs: 4000, memory: 230, store: 141, network: 9 }] }, perHour: 330,
        runs: [{ at: now - 38 * 60 * 1000, checked: 120, ms: 36000 }, { at: now - 37 * 60 * 1000, checked: 210, ms: 52000 }], endedAt: null });
    await store.setState('spamRescued', { 'coupon-blast.example': { users: ['demo-a', 'demo-b', 'demo-c', 'demo-d'], first: now - 12 * DAY, last: now - 2 * DAY, shared: true, keep: false } });
    // (the colleague-name check read the demo directory while the made-up mail was judged: as of now)
    const cn = await store.getState('colleagueNames');
    if (cn) await store.setState('colleagueNames', Object.assign({}, cn, { at: now - 20 * 60 * 1000 }));
    // Settings → Safe Browsing in the demo (0.5.23): a key is only checked for its form, never sent anywhere,
    // and kept in this process; turned on, "Check an email" gets the made-up Safe Browsing answers.
    intel.sbKey = createSafeBrowsingKey({ cfg, store, secrets: memorySecrets(), offline: true });
    // Settings → Spamhaus, abuse.ch and (0.6.132) Lumu in the demo (0.5.37): keys checked for their form only, kept in this
    // process; nothing is looked up or downloaded.
    const { createApiKey } = require('../intel/apikey');
    intel.keys = {
        spamhaus: createApiKey({ id: 'spamhaus', label: 'Spamhaus', store, secrets: memorySecrets(), keyRe: require('../intel/spamhaus').KEY_RE, test: async () => ({ ok: true }), offline: true }),
        abusech: createApiKey({ id: 'abusech', label: 'abuse.ch', store, secrets: memorySecrets(), keyRe: require('../intel/abusech').KEY_RE, test: async () => ({ ok: true }), offline: true }),
        lumu: createApiKey({ id: 'lumu', label: 'Lumu', store, secrets: memorySecrets(), keyRe: require('../intel/lumu').KEY_RE, test: async () => ({ ok: true }), offline: true }),
        ftc: createApiKey({ id: 'ftc', label: 'FTC reported numbers', store, secrets: memorySecrets(), keyRe: require('../intel/ftc').KEY_RE, test: async () => ({ ok: true }), offline: true }),
        otx: createApiKey({ id: 'otx', label: 'OTX', store, secrets: memorySecrets(), keyRe: require('../intel/hash-lookup').KEY_RE, test: async () => ({ ok: true }), offline: true })
    };
    // (0.6.210) Inspect the attachments' known-malware lookups in the demo: nothing is sent anywhere. With a key saved (any key of
    // the right form), MalwareBazaar "knows" the made-up Word file and OTX the made-up Word file and archive (made-up answers).
    intel.hashLookup = demoHashLookup(intel.keys);
    // (0.6.216) Remembered lookup answers for the services the demo runs (Cloudflare is on; the keyed services
    // start with no key, as in a fresh installation), so About → Looked up shows a real count.
    for (let i = 0; i < 63; i++) await store.setCached('cf', `demo-cf-${i}`, { verdict: 'clean', until: now + 3600 * 1000 }, 3600 * 1000);
    // (0.6.199) The FCC's complaints in the demo: made-up status only; nothing is downloaded, no number is named.
    intel.tranco = { status: async () => ({ top: 100000, at: now - 3 * 60 * 60 * 1000, id: 'DEMO1', domains: 100000, error: null, triedAt: now - 3 * 60 * 60 * 1000 }), lookupFn: async () => () => null, lookup: () => null, step: async () => null };
    intel.fcc = { status: async () => ({ days: 30, at: now - 3 * 60 * 60 * 1000, numbers: 5476, error: null, triedAt: now - 3 * 60 * 60 * 1000 }), lookupFn: async () => () => null, step: async () => null };
    intel.spamhaus = { checkDomains: async () => new Map(), quota: async () => ({ today: 0, max: cfg.spamhausDailyMax, stopped: false }), setKey() {} };
    // (0.6.170) Settings → Lumu → History in the demo: made-up incidents' domains and server addresses (documentation ranges),
    // one still open, others closed in Lumu (still counting), one an admin removed.
    {
        const { createLumuHistory } = require('../intel/lumu-history');
        let t = now - 40 * DAY;
        const seedHistory = createLumuHistory({ store, now: () => t });
        const inc = (n) => `00000000-0000-0000-0000-${String(n).padStart(12, '0')}`;
        await seedHistory.merge([{ value: 'invoice-portal-login.example', kind: 'domain', id: inc(1), types: ['phishing'] }, { value: '203.0.113.45', kind: 'ip', id: inc(2), types: ['c2c', 'malware'] }]);
        t = now - 12 * DAY;
        await seedHistory.merge([{ value: 'cdn-update-check.example', kind: 'domain', id: inc(3), types: ['malware'] }, { value: 'qxv7r2lmk.example', kind: 'domain', id: inc(4), types: ['dga'] }]);
        t = now - 9 * DAY;
        await seedHistory.remove('qxv7r2lmk.example', `it-admin@${(cfg.orgDomains || ['maple-schools.example'])[0]}`);
        t = now - 4 * 60 * 1000;
        await seedHistory.merge([{ value: 'staff-benefits-signin.example', kind: 'domain', id: inc(5), types: ['phishing'] }, { value: '198.51.100.23', kind: 'ip', id: inc(5), types: ['phishing'] }]);
        await seedHistory.setBackfill({ at: now - 40 * DAY, done: true, found: 2 });
        intel.lumuHistory = createLumuHistory({ store });
    }
    intel.threats.enabled = { cloudflare: true, get safeBrowsing() { return !!cfg.safeBrowsing; } };
    // (0.6.195) Health → Combined score: the records seeded by hand get theirs from their signs and AI score, and a week of
    // made-up sample rows of mail nothing was recorded about, one of them a known school's account taken over.
    {
        const C = require('../combined');
        for (const rec of await store.listRecords({ sinceMs: 0 })) {
            if (rec.shadow) continue;
            const kind = rec.inside ? 'inside' : rec.auth && rec.auth.dmarc === 'pass' ? 'company' : 'unconfirmed';
            await store.updateRecord(rec.key, { shadow: C.judge({ signals: rec.signals || [], ai: rec.ai && typeof rec.ai.probability === 'number' ? rec.ai.probability : null, kind, ctx: rec.aiContext || null }) });
        }
        // (0.6.198) One answered phishing email from a sender Gmail confirmed, answered as a real account taken over.
        const tk = (await store.listRecords({ sinceMs: 0 })).find(r => r.falseAlarm === false && !r.spam && r.markedBy && r.auth && r.auth.dmarc === 'pass' && !r.inside);
        if (tk) await store.updateRecord(tk.key, { takeover: true });
        for (let d = 6; d >= 0; d--) {
            const day = new Date(now - d * DAY).toISOString().slice(0, 10);
            const rows = Array.from({ length: 60 }, (_, i) => ({ id: `demo-${d}-${i}`, k: ['company', 'company', 'personal', 'unconfirmed'][i % 4], a: Math.round(((i * 37) % 100) / 100 * 100) / 100,
                L: -1 + (i % 7) / 10, v: 'none', t: i % 5 ? 'none' : 'promo', ch: [], g: {}, s: 1,
                // (0.6.196) the signs' kinds and points, for Health → Proposed weights (how often each is on such mail)
                sg: Object.assign({ 'outside-org': 1 }, i % 3 ? {} : { 'first-time': 1.5 }, i % 9 ? {} : { 'hidden-decoy-link': 5 }, i % 13 ? {} : { 'mailer-link': 1 }) }));
            if (d === 1) rows.push({ id: 'demo-takeover', k: 'company', a: 0.99, L: 3.6, v: 'move', t: 'none', ch: ['links', 'fanoutWide'], g: {}, s: 0,
                u: staff[2], m: 'demo-takeover-1', d: 'oakvale-schools.example' });
            if (d === 3) rows.push({ id: 'demo-new-reply', k: 'company', a: 0.81, L: 1.4, v: 'suspicious', t: 'none', ch: ['reply'], g: {}, s: 1,
                u: staff[4], m: 'demo-new-reply-1', d: 'tallpine-furniture.example' });
            await store.addShadowRows(day, rows);
        }
    }
    return { store, staff, intel, raws };
}

// (0.6.160) Made-up emails the IT helpdesk answered over the last month, for Health → Proposed weights (src/dashboard/weights.js):
// each its own email (no campaign), with signs drawn so that the proposal has something to show: some signs mostly on
// phishing (a request for a password or payment, a brand-new sender domain), one mostly on false alarms (a link through the
// sending mail service's click tracker), one about even, a measured route sign, and one too rare for a proposal. Typed in by
// hand, not judged by the engine (no email text: the proposal reads only the signs, the AI score and the sender check), with
// a random generator of their own so the rest of the demo stays the same.
const ANSWER_SIGNS = [
    // kind, points, share on phishing, share on safe, the sign's words
    ['high-risk-request', 1, 0.55, 0.06, 'It asks for a password, a sign-in code or a payment.'],
    ['young-sender-domain', 2, 0.5, 0.08, 'The sender\'s domain was registered in the last month.'],
    ['forged-message-id', 2, 0.25, 0.05, 'Its message ID claims a mail program nothing else in its headers shows it came through.'],
    ['fake-reply', 2, 0.3, 0.2, 'Its subject starts with "RE:" but it answers no email in this mailbox.'],
    ['mailer-link', 1, 0.15, 0.45, 'Its links go through the sending mail service\'s click tracker.'],
    ['colleague-named-outside', 2, 0.25, 0.1, 'An outside address uses a staff member\'s name.'],
    ['route-unrelated-server', 0, 0.35, 0.1, 'The server that delivered it isn\'t the sender\'s own, nor on its list of mail servers (SPF). Not counted yet: being measured.'],
    ['route-resent-copy', 0, 0.1, 0.12, 'It is signed for other addresses and was re-sent by another server. Not counted yet: being measured.'],
    ['qr-code', 1, 0.06, 0.01, 'A picture holds a QR code.']
];
const ANSWER_SUBJECTS = { phishing: ['Your mailbox is almost full', 'Action needed: confirm your payroll details', 'Invoice overdue: pay today', 'Shared document: Staff bonus list', 'Your password expires today', 'Voicemail received'],
    safe: ['Order confirmation', 'Field trip permission forms', 'Your monthly statement is ready', 'Webinar reminder: classroom tools', 'Delivery update', 'Conference registration receipt', 'Book fair schedule'],
    spam: ['Huge savings this weekend only', 'Last chance: deals inside'] };
async function seedAnswered({ store, staff, now, monitorUntil }) {
    const r = rng(20261205), by = `it.helpdesk@${ORG}`;
    const kinds = { phishing: [['unconfirmed', 0.45], ['personal', 0.3], ['company', 0.25]], safe: [['company', 0.7], ['personal', 0.12], ['unconfirmed', 0.12], ['inside', 0.06]], spam: [['unconfirmed', 0.6], ['company', 0.4]] };
    const pickKind = (list) => { let x = r(); for (const [k, p] of list) { if (x < p) return k; x -= p; } return list[0][0]; };
    const plan = [...Array(52).fill('phishing'), ...Array(74).fill('safe'), ...Array(8).fill('spam')];
    for (const [i, answer] of plan.entries()) {
        const kind = pickKind(kinds[answer]);
        const phish = answer === 'phishing';
        const signals = ANSWER_SIGNS.filter(([, , pp, ps]) => r() < (phish ? pp : answer === 'safe' ? ps : (pp + ps) / 2)).map(([k, w, , , text]) => ({ weight: w, kind: k, text }));
        // (0.6.161) A measured landing-page sign and the page's facts on a few (drawn without the generator, so the rest of the
        // demo stays the same): a made-up sign-in page under a brand's name on a site that isn't the brand's (0.6.163: some read as
        // sign-in addresses, without their query).
        const landingPage = (phish && i % 5 === 0) || (answer === 'safe' && i % 25 === 0)
            ? { host: `docs.account-check-madeup-${i}.example`, status: 200, password: true, formElsewhere: phish, brand: 'Microsoft', brandOwner: 'no', signIn: true, parked: false, redirect: false, ...(phish && i % 10 === 0 ? { signInWordsException: true } : {}) } : null;
        if (landingPage) {
            signals.push({ weight: 0, kind: 'landing-password-not-brand', text: `A link leads to a page (${landingPage.host}) that asks for a password under Microsoft's name, but ${landingPage.host} isn't Microsoft's site (the page was read as text by the service, never run). Not counted yet: being measured.` });
            if (landingPage.formElsewhere) signals.push({ weight: 0, kind: 'landing-signin-form-elsewhere', text: `A link leads to a sign-in page (${landingPage.host}) whose form sends what is typed to another site (the page was read as text by the service, never run). Not counted yet: being measured.` });
        }
        // (0.6.162) The mail records' measured signs on a few (drawn without the generator too): a verified brand's BIMI on some
        // genuine mail, a sender domain that can't receive mail on some phishing.
        // (pushed below, once the sender's domain is drawn; weight 0, so the score is the same)
        const bimi = answer === 'safe' && i % 4 === 1 && kind === 'company', noMx = phish && i % 6 === 2 && kind === 'unconfirmed';
        const score = signals.reduce((a, x) => a + x.weight, 0);
        const ai = Math.round((phish ? 0.35 + 0.65 * Math.sqrt(r()) : answer === 'spam' ? 0.2 + 0.5 * r() : 0.75 * r() * r() + (r() < 0.15 ? 0.25 : 0)) * 1000) / 1000;
        const at = now - r.int(1, 30) * DAY + r.int(7, 17) * 3600 * 1000 - DAY / 2;
        const domain = kind === 'inside' ? ORG : kind === 'personal' ? 'gmail.com' : `${['northfield-supply', 'brightpath-learning', 'madeup-billing', 'sample-notices', 'example-deliveries'][r.int(0, 4)]}.example`;
        if (bimi) signals.push({ weight: 0, kind: 'bimi-vmc', text: `The sender's domain ${domain} publishes a BIMI brand logo naming a mark certificate (not checked here), and enforces DMARC (p=reject): evidence toward a genuine brand (only its DNS records were read; the logo and the certificate weren't downloaded or checked). Not counted yet: being measured.` });
        if (noMx) signals.push({ weight: 0, kind: 'sender-no-mx', text: `The sender's domain ${domain} can't receive mail (it has no mail servers (MX) and no address): an answer would bounce. Not counted yet: being measured.` });
        const address = kind === 'inside' ? `office.desk@${ORG}` : kind === 'personal' ? 'someone@gmail.com' : `notices@${domain}`;
        const status = score >= 5 ? 'flagged' : score >= 3 ? 'caution' : 'clean';
        const outside = kind !== 'inside';
        const moves = score >= 5 || (outside && ai >= 0.9);
        const enforce = at >= monitorUntil;
        const action = moves ? (enforce ? 'move' : 'would-move') : 'flag';
        const user = staff[r.int(0, staff.length - 1)];
        const subject = r.pick(ANSWER_SUBJECTS[answer]);
        await store.saveRecord({ key: `${user}|demo-answered-${i}`, user, messageId: `demo-answered-${i}`, threadId: `t-answered-${i}`, receivedAt: at, processedAt: at,
            sender: { name: kind === 'inside' ? 'Front Office' : kind === 'personal' ? 'Accounts Desk' : 'Notices', address, domain }, subject, campaign: `answered-${i}`, campaignLabel: `${address} · ${subject}`,
            status, score, signals, links: [], ai: { probability: ai, model: 'phish-tiny' },
            auth: { dmarc: kind === 'unconfirmed' ? (r() < 0.5 ? 'fail' : 'none') : 'pass', headerFrom: domain },
            action, trigger: moves ? (score >= 5 && ai >= 0.9 ? 'rules+ai' : score >= 5 ? 'rules' : 'ai') : null,
            why: moves ? (score >= 5 ? `the rule checks scored it ${score} (moved from 5)` : `the AI was ${Math.round(ai * 100)}% sure it is phishing (moved from 90%)`) : score >= 3 ? `the rule checks scored it ${score} (suspicious from 3, moved from 5)` : `the AI scored it ${Math.round(ai * 100)}% (suspicious from 65%, moved from 90%)`,
            mode: enforce ? 'enforce' : 'monitor', evidence: 'weak', inside: !outside,
            state: action === 'move' ? (phish || answer === 'spam' ? 'moved' : 'released') : 'inbox', ...(action === 'move' && answer === 'safe' ? { releasedBy: by, releasedAt: at + 2 * 3600 * 1000 } : {}),
            falseAlarm: answer === 'safe', spam: answer === 'spam', markedBy: by,
            ...(landingPage || noMx ? { aiFacts5: { landing: landingPage ? [landingPage] : null, route: null, linkSitesNew: landingPage ? [{ site: landingPage.host.split('.').slice(-2).join('.'), first: true }] : null, senderMx: noMx ? false : null } } : {}),
            ...(bimi ? { mailRecords: { sender: { domain, mail: true, why: 'mx' }, replyTo: [], bimi: { domain, record: true, vmc: true, dmarc: 'reject', enforced: true } } }
                : noMx ? { mailRecords: { sender: { domain, mail: false, why: 'none' }, replyTo: [], bimi: null } } : {}) });
    }
}

// (0.6.164) The answers log (src/answers-log.js) behind Health → Proposed weights keeps an entry for each answer longer than
// the records (90 days by default): made-up entries answered 36 to 85 days ago, whose records the demo's 35 days no longer
// hold, drawn like seedAnswered's (the same signs, shares and sender kinds) with a generator of their own. Only what the log
// keeps: the answer, its date, the signs' kinds and points, the scores, the sender kind, a one-way campaign code, the version.
async function seedOlderAnswers({ store, now }) {
    const AL = require('../answers-log');
    const r = rng(20261206);
    const kinds = { phishing: [['unconfirmed', 0.45], ['personal', 0.3], ['company', 0.25]], safe: [['company', 0.7], ['personal', 0.12], ['unconfirmed', 0.12], ['inside', 0.06]], spam: [['unconfirmed', 0.6], ['company', 0.4]] };
    const pickKind = (list) => { let x = r(); for (const [k, p] of list) { if (x < p) return k; x -= p; } return list[0][0]; };
    const plan = [...Array(34).fill('phishing'), ...Array(46).fill('safe'), ...Array(5).fill('spam')];
    for (const [i, answer] of plan.entries()) {
        const phish = answer === 'phishing';
        const s = ANSWER_SIGNS.filter(([, , pp, ps]) => r() < (phish ? pp : answer === 'safe' ? ps : (pp + ps) / 2)).map(([k, w]) => ({ k, w }));
        const sc = s.reduce((a, x) => a + x.w, 0);
        const ai = Math.round((phish ? 0.35 + 0.65 * Math.sqrt(r()) : answer === 'spam' ? 0.2 + 0.5 * r() : 0.75 * r() * r() + (r() < 0.15 ? 0.25 : 0)) * 1000) / 1000;
        const at = now - r.int(36, 85) * DAY + r.int(7, 17) * 3600 * 1000;
        await store.putAnswer(AL.idOf(`demo-older-answer-${i}`), { a: answer, at, s, sc, st: sc >= 5 ? 'flagged' : sc >= 3 ? 'caution' : 'clean', ai, kd: pickKind(kinds[answer]),
            c: AL.campaignHashOf({ campaign: `answered-older-${i}` }), v: { app: '0.6.150', checks: 100, model: 'phish-tiny' } });
    }
}

async function seedRechecked({ store, staff, intel, raws, cfg, now, r }) {
    const at = now - 5 * 3600e3, delivered = now - 22 * 3600e3, site = 'paystub-viewer.example', list = 'Phishing Army (extended)';
    const recips = staff.slice(20, 29);
    const make = (to) => eml({ fromName: 'Payroll Center', from: 'notices@paystub-viewer.example', to, dmarc: 'pass',
        subject: 'Your November pay statement is ready',
        html: '<p>Hello,</p><p>Your November pay statement is ready to view.</p><p><a href="https://paystub-viewer.example/statement">View my statement</a></p><p>Payroll Center</p>' });
    recips.forEach((u, i) => raws.set(`demo-recheck-${i}`, Buffer.from(make(u))));
    const svc = new Service({ cfg: Object.assign({}, cfg, { mode: 'enforce', orgDomains: [ORG], storeSubjects: true, storeAiQuotes: true, firstSeenLearningDays: 14 }), store, gmail: fakeGmail, intel, now: () => at, log: { error() {} } });
    const facts = await readMessage(raws.get('demo-recheck-0'));
    const first = await svc.judge(recips[0], { id: 'demo-recheck-0', threadId: 't-recheck-0', internalDate: delivered }, facts);
    if (!first || first.action !== 'move') return;
    const opened = new Set([0, 2, 3, 5]), clickedOne = 3;
    for (const [i, u] of recips.entries()) {
        const rx = delivered + Math.round(r() * 40) * 60 * 1000;
        const archived = i === 7;
        const clicks = { checkedAt: at + 3 * 3600e3, checks: 2, named: opened.has(i), opened: opened.has(i), openedAt: opened.has(i) ? rx + (30 + i * 47) * 60 * 1000 : null,
            clicked: i === clickedOne, clickedAt: i === clickedOne ? rx + (32 + i * 47) * 60 * 1000 : null };
        const rec = Object.assign(JSON.parse(JSON.stringify(first)), { key: `${u}|demo-recheck-${i}`, user: u, messageId: `demo-recheck-${i}`, threadId: `t-recheck-${i}`, receivedAt: rx, processedAt: at,
            rfc822MessageId: `stmt-${i}@paystub-viewer.example`,
            why: `found on a re-check (${list} listed ${site} after it was delivered): ${first.why}${archived ? '; it had already left the Inbox (archived by its reader), so it wasn\'t moved' : ''}`,
            action: archived ? 'flag' : 'move', state: archived ? 'inbox' : 'moved', arrival: { at: rx, action: 'none' },
            recheck: { at, source: 'lists', site, list, round: null, before: 'none', beforeScore: null, outcome: archived ? 'not-in-inbox' : 'moved', where: archived ? 'archived' : 'inbox', opened: opened.has(i), movedAt: archived ? null : at, clicks } });
        await store.saveRecord(rec);
        await store.incStat(require('../dashboard/aggregate').dayIn(at, cfg.timeZone), archived ? 'flagged' : 'moved');
    }
    await store.setState('clickLogs', { on: true, admin: `it.director@${ORG}`, by: `it.director@${ORG}`, at: now - 20 * DAY });
    await store.setState('clickLogsHealth', { at: at + 3 * 3600e3, ok: true, error: null, checked: recips.length });
    store.events.push({ at, kind: 'recheck', alert: true, text: `Re-checked mail: ${recips.length} emails delivered earlier are now found to be phishing (${list} listed ${site}), from "${first.campaignLabel}": ${recips.length - 1} moved to Spam, 1 had already left the Inbox. ${opened.size} had been opened. Who got them, when, and what Gmail's logs say they did: dashboard, Mail → Found later. More: docs/ALERTS.md, "Re-checked mail".` },
        { at: at + 3 * 3600e3, kind: 'recheck-click', alert: true, text: `A link was clicked in mail later found to be phishing: ${recips[clickedOne]} (an email from notices@paystub-viewer.example). Their password may have been given away: consider resetting it, ending their sessions and checking their sign-ins (Admin console). Dashboard: Mail → Found later. More: docs/ALERTS.md, "A link was clicked".` });
}

// A made-up day of an admin's Gmail log (Settings → Link clicks's Test in demo mode), as the Reports API gives it.
function demoLogEvents(now) {
    return [7, 31, 15].map((type, i) => ({ id: { time: new Date(now - (i + 1) * 3600e3).toISOString() }, events: [{ name: 'delivery', parameters: [
        { name: 'event_info', messageValue: { parameter: [{ name: 'mail_event_type', intValue: String(type) }] } },
        { name: 'message', messageValue: { parameter: [{ name: 'rfc2822_message_id', value: `<demo-${i}@maple-schools.example>` }] } }] }] }));
}

module.exports = { buildDemo, campaignTemplates, directoryNames, ORG, demoLogEvents };
