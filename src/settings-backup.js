'use strict';
// (0.6.72) Settings → Backup: every setting an admin saved on the dashboard, in one file to keep or to move to another
// installation, and an import that puts it back. What is in it (SECTIONS): the policy (with Trusted senders and the
// allowed link domains), the Sender lists (Spam senders and the ones taken off it, Brand senders, Company domains,
// proven companies, Promotional senders kept, spam people took back), the remembered answers, the phishing-training
// rules, the admins' marks on look-alikes, and the switches (weekly summary, Link clicks, User reports, the retraining
// export). Not in it: what the service found and did (the emails' records, Activity, the statistics, the queues, the
// brakes, mailbox watches), deploy/settings.env (the installation's own file, kept by install.sh) and the AI model.
// (0.6.164) Nor the answers log behind Health → Proposed weights (src/answers-log.js): it is no setting but what the
// answers were (worked out from the records as admins answer), like the records it comes from; how long it is kept
// (answersLogDays) is a policy setting, and is in it.
//
// The API keys (Safe Browsing, Spamhaus, abuse.ch, Lumu, FTC) are in it only when the admin ticks it, and then only encrypted with
// a passphrase they type (AES-256-GCM, the key from scrypt): the file never holds a key in the clear, the passphrase is
// never kept, and without it the keys can't be read (everything else still imports).
//
// An import is checked first (preview: what each section would change), then applied section by section as the admin
// ticks them. Each section becomes what the file holds. The policy goes through the Policy page's own checks
// (pipeline.js setPolicy), and a change that page asks the admin to agree to (enforce mode, the AI alone moving staff
// email, Skip review, who is checked, where updates and the model come from) is never made by an import: it is listed,
// to be made on its page.
const crypto = require('crypto');

const FORMAT = 'spruce-settings';
const FORMAT_VERSION = 1;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_ENTRIES = 50000;
const STATE_MAX_BYTES = 900 * 1024;           // one Firestore document holds 1 MiB
const PASSPHRASE_MIN = 12;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// The sections, in the order the page shows them. states: the state documents a section is made of (maps of entries).
const SECTIONS = [
    { id: 'policy', label: 'Policy', what: 'the mode, the AI lines, the optional services on or off, Trusted senders, the allowed link domains, how long records are kept, how long answers are kept for Proposed weights, Skip review, who is checked, where updates come from' },
    { id: 'senders', label: 'Sender lists', what: 'Spam senders (and the ones taken off it), Brand senders, Company domains, proven companies, Promotional senders kept and sent to Spam, accounts that send under staff names, Known phone numbers, spam people took back, DMARC exceptions',
        states: ['spamSenders', 'spamSendersRemoved', 'brandSenders', 'confirmedDomains', 'provenDomains', 'promoKept', 'promoSpam', 'staffNameSenders', 'spamRescued', 'dmarcExceptions', 'knownPhones', 'learnedPhones'] },
    { id: 'remembered', label: 'Remembered answers', what: 'the answers kept for the same email sent again, and for its near copies', states: ['rememberedSafe', 'nearCopies'] },
    { id: 'phishTraining', label: 'Human Risk Management', what: 'the rules that recognize your phishing-training emails, and their link domains', states: ['phishTraining'] },
    { id: 'lookalikes', label: 'Look-alike marks', what: 'the look-alikes of your domain an admin marked (yours, harmless, a threat)' },
    { id: 'switches', label: 'Switches', what: 'the weekly summary, Link clicks, User reports, the retraining export' },
    { id: 'keys', label: 'API keys', what: 'the Safe Browsing, Spamhaus, abuse.ch, Lumu and FTC keys, encrypted with your passphrase' }
];
const SECTION_IDS = SECTIONS.map(s => s.id);
const KEY_IDS = ['safeBrowsing', 'spamhaus', 'abusech', 'lumu', 'ftc', 'otx'];
const KEY_LABELS = { safeBrowsing: 'Google Safe Browsing', spamhaus: 'Spamhaus', abusech: 'abuse.ch', lumu: 'Lumu', ftc: 'FTC reported numbers', otx: 'AlienVault OTX' };
const SWITCHES = ['digest', 'clickLogs', 'userReports', 'trainingExport'];
const SWITCH_LABELS = { digest: 'Weekly summary email', clickLogs: 'Link clicks', userReports: 'User reports', trainingExport: 'Retraining export' };

// The policy changes an import never makes: the Policy page asks for an agreement (or the admin's own address) first.
// Each: (file's value, current value) → why it waits, or null when the change may be made.
const GATED = {
    mode: (v, cur) => (v === 'enforce' && cur !== 'enforce' ? 'switching to enforce mode is agreed to on the Policy page' : null),
    aiMovesInside: (v, cur) => (v === true && cur !== true ? 'letting the AI alone move staff email is agreed to on the Policy page' : null),
    strictSpam: (v, cur) => ((Array.isArray(v) ? v : []).some(k => !(cur || []).includes(k)) ? 'Skip review (mail sent to Spam without review) is agreed to on the Policy page' : null),
    // (0.6.264) Send to Trash: any part turned on (or the AI's line or the rules' score lowered) is agreed to on the Policy page.
    trashAi: (v, cur) => (Number(v) > 0 && (!Number(cur) || Number(v) < Number(cur)) ? 'Send to Trash (the AI\'s Trash line) is agreed to on the Policy page' : null),
    trashRules: (v, cur) => (Number(v) > 0 && (!Number(cur) || Number(v) < Number(cur)) ? 'Send to Trash (the rules\' Trash score) is agreed to on the Policy page' : null),
    trashAiKinds: (v, cur) => ((Array.isArray(v) ? v : []).some(k => !(cur || ['phishing']).includes(k)) ? 'Send to Trash (what the AI\'s line applies to) is agreed to on the Policy page' : null),
    trashKinds: (v, cur) => ((Array.isArray(v) ? v : []).some(k => !(cur || []).includes(k)) ? 'Send to Trash (its kinds) is agreed to on the Policy page' : null),
    // (0.6.76) Sender standing on keeps the AI from moving some mail: turned on on the Policy page, not by a file.
    senderStanding: (v, cur) => (v === 'on' && cur !== 'on' ? 'turning on sender standing is done on the Policy page' : null),
    // (0.6.159) Near-copy answers carrying a Mark safe: turned on on the Policy page, not by a file.
    nearCopyAnswers: (v, cur) => (v === 'all' && cur !== 'all' ? 'carrying Mark safe answers to near copies is turned on on the Policy page' : null),
    // (0.6.161) Reading the pages links lead to: turned on on the Policy page (its risks agreed to there), not by a file.
    landingPage: (v, cur) => (v === true && cur !== true ? 'reading the pages links lead to (Landing page) is turned on on the Policy page' : null),
    // (0.6.162) Asking crt.sh about your domain's name: turned on on the Policy page, not by a file.
    certWatch: (v, cur) => (v === true && cur !== true ? 'asking the certificate logs (crt.sh) about your domain (Certificate logs) is turned on on the Policy page' : null),
    // (0.6.225) Downloading YARAify's rules and scanning attachments with them: turned on on its page, not by a file.
    yaraScan: (v, cur) => (v === true && cur !== true ? 'scanning attachments with YARAify\'s rules (YARA scan) is turned on on its own page' : null),
    watchScope: (v, cur) => (v !== cur ? 'who is checked is confirmed with your own address on the Policy page' : null),
    // (0.6.222) The brake off: turned off on the Policy page (with its recommendation), never by a file.
    brakePerHour: (v, cur) => (Number(v) === -1 && Number(cur) !== -1 ? 'turning the brake off is done on the Policy page' : null),
    releasesRepo: (v, cur) => (v !== cur ? 'where updates come from is confirmed with your own address on Settings → Update' : null),
    modelRepo: (v, cur) => (v !== cur ? 'where the AI model comes from is confirmed with your own address on Settings → Update' : null)
};

// (0.6.105) A file's policy value as the Policy page would store it (pipeline.js policyValue: "on", "yes" and "1" are true; a
// list may be one comma-separated string; words in any case), before the gates and the key check read it: they compared
// the raw value, so "on" or "dmarc-fail,dangerous-links" got past a gate that setPolicy then turned on. A value that
// doesn't read is left as it is (setPolicy refuses it).
function normalizedPolicy(k, v, cfg) {
    try { return require('./pipeline').policyValue(k, v, { orgDomains: cfg.orgDomains || [], aiThreshold: cfg.aiThreshold, aiSuspicious: cfg.aiSuspicious }); } catch (e) { return v; }
}
const isMap = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const same = (a, b) => JSON.stringify(a === undefined ? null : a) === JSON.stringify(b === undefined ? null : b);

// --- The keys' encryption ------------------------------------------------------------------------------------------
function encryptKeys(keys, passphrase) {
    if (String(passphrase || '').length < PASSPHRASE_MIN) throw Object.assign(new Error(`The passphrase needs at least ${PASSPHRASE_MIN} characters.`), { status: 400 });
    const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(String(passphrase), salt, 32, SCRYPT);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(Buffer.from(`${FORMAT}/${FORMAT_VERSION}/keys`));
    const data = Buffer.concat([c.update(JSON.stringify(keys), 'utf8'), c.final()]);
    return { cipher: 'aes-256-gcm', kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('base64'), iv: iv.toString('base64'),
        tag: c.getAuthTag().toString('base64'), data: data.toString('base64'), names: Object.keys(keys) };
}
function decryptKeys(box, passphrase) {
    if (!box || box.cipher !== 'aes-256-gcm' || box.kdf !== 'scrypt') throw Object.assign(new Error('The file\'s keys are in a form this version can\'t read.'), { status: 400 });
    const N = Number(box.N), r = Number(box.r), p = Number(box.p);
    if (![1 << 14, 1 << 15, 1 << 16, 1 << 17].includes(N) || r !== 8 || p !== 1) throw Object.assign(new Error('The file\'s keys are in a form this version can\'t read.'), { status: 400 });
    try {
        const key = crypto.scryptSync(String(passphrase || ''), Buffer.from(box.salt, 'base64'), 32, { N, r, p, maxmem: 256 * 1024 * 1024 });
        const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
        d.setAAD(Buffer.from(`${FORMAT}/${FORMAT_VERSION}/keys`));
        d.setAuthTag(Buffer.from(box.tag, 'base64'));
        const out = JSON.parse(Buffer.concat([d.update(Buffer.from(box.data, 'base64')), d.final()]).toString('utf8'));
        if (!isMap(out)) throw new Error('not a map');
        return Object.fromEntries(Object.entries(out).filter(([k, v]) => KEY_IDS.includes(k) && typeof v === 'string' && v.length <= 400));
    } catch (e) {
        throw Object.assign(new Error('That passphrase doesn\'t open the file\'s keys (or the file was changed).'), { status: 400 });
    }
}

// --- Export --------------------------------------------------------------------------------------------------------
// keys: { safeBrowsing, spamhaus, abusech, lumu } → the key object (src/intel: get()) or null.
async function exportSettings({ service, store, cfg, keys = {}, by, includeKeys = false, passphrase = '', version = '', now = Date.now() }) {
    const policyKeys = service.policyKeys ? service.policyKeys() : [];
    if (service.refreshPolicy) await service.refreshPolicy({ force: true });
    const policy = Object.fromEntries(policyKeys.map(k => [k, cfg[k] === undefined ? null : cfg[k]]));
    const sections = { policy };
    for (const s of SECTIONS) if (s.states) {
        sections[s.id] = {};
        for (const name of s.states) sections[s.id][name] = (await store.getState(name)) || {};
    }
    const watch = (await store.getState('lookalikeWatch')) || {};
    sections.lookalikes = Object.fromEntries(Object.entries(watch.found || {}).filter(([, e]) => e && ['ours', 'harmless', 'threat'].includes(e.status))
        .map(([d, e]) => [d, { domain: e.domain || d, status: e.status, by: e.by || '', at: e.at || null, firstStatus: e.firstStatus || null }]));
    const sw = {};
    const digest = (await store.getState('digest')) || {};
    sw.digest = { on: !!digest.enabled };
    sw.clickLogs = { on: !!((await store.getState('clickLogs')) || {}).on };
    sw.userReports = { on: !!((await store.getState('userReports')) || {}).on };
    sw.trainingExport = { on: !!((await store.getState('trainingExport')) || {}).enabled };
    sections.switches = sw;
    let keysOut = null;
    if (includeKeys) {
        const plain = {};
        for (const id of KEY_IDS) { const k = keys[id]; const v = k ? await k.get().catch(() => null) : null; if (v) plain[id] = v; }
        keysOut = encryptKeys(plain, passphrase);
    }
    return { format: FORMAT, formatVersion: FORMAT_VERSION, version, exportedAt: new Date(now).toISOString(), exportedBy: by, orgDomains: cfg.orgDomains || [],
        note: 'S.P.R.U.C.E Mail Protection Service settings (Settings → Backup). It holds the district\'s settings and Sender lists: keep it as you would the dashboard itself.'
            + (keysOut ? ' The API keys in it are encrypted with the passphrase typed when it was made.' : ' It holds no API keys.'),
        sections, keys: keysOut };
}

// --- Reading a file -----------------------------------------------------------------------------------------------
// The file's text → its contents, checked: the format, every section's shape and size. Throws { status: 400 } with why.
// --- (0.6.173) The Sender lists and remembered answers, checked entry by entry ------------------------------------------
// An import wrote these lists exactly as the file held them, without the checks each list's own page makes: a file could
// give one of your own staff addresses a DMARC exception tied to another domain (forged mail then counted as inside), make
// your own or a personal mail provider's domain a company's, or date a remembered answer in the future (never expiring).
// Each entry the file adds or changes is now checked as its page checks it; one that fails is left out (the preview and
// the import say which, and why). Entries already here, unchanged, stay as they are. Dates are never later than now.
const DATE_FIELDS = ['at', 'last', 'first', 'since'];
const LIST_MAX = { dmarcExceptions: 500, confirmedDomains: 500, brandSenders: 500, staffNameSenders: 500, spamRescued: 300, promoKept: 3000, knownPhones: 500, learnedPhones: 1000 };
const ADDRESS_RE = /^[^\s@"<>]+@[a-z0-9.-]+\.[a-z]{2,63}$/;
function entryRefusal(name, key, v, ctx) {
    const { E, P, cfg, service } = ctx;
    const own = (d) => (cfg.orgDomains || []).some(o => d === o || d.endsWith(`.${o}`));
    const personal = (d) => { try { return !!E.isPersonalMailDomain(d); } catch (e) { return false; } };
    const reg = (d) => { try { return E.registrableDomain(d) || ''; } catch (e) { return ''; } };
    const domainOk = (d) => P.DOMAIN_RE.test(d);
    const k = String(key).toLowerCase();
    // A trusted bare domain: never your own, never a personal mail provider's.
    const trustedDomain = (d) => (!domainOk(d) ? `"${d.slice(0, 80)}" isn't a domain` : own(d) ? 'your own domains can\'t be on this list'
        : personal(d) ? 'a personal mail provider\'s domain is everyone\'s' : null);
    const addressOrDomain = (x) => (x.includes('@') ? (ADDRESS_RE.test(x) ? null : `"${x.slice(0, 80)}" isn't an email address`) : trustedDomain(x));
    switch (name) {
        case 'dmarcExceptions': {
            const r = service && service.dmarcAddressRefusal ? service.dmarcAddressRefusal(k) : (ADDRESS_RE.test(k) ? null : 'not an email address');
            if (r) return r;
            const pin = v.pin;
            if (!isMap(pin) || !['dkim', 'spf'].includes(pin.kind) || !domainOk(String(pin.domain || ''))) return 'its proof (a DKIM or SPF domain) isn\'t readable';
            return null;
        }
        case 'confirmedDomains': {
            if (reg(k) !== k) return `"${k.slice(0, 80)}" isn't a domain itself`;
            const t = trustedDomain(k);
            if (t) return t;
            const brand = (E.SENDER_NAME_BRANDS || []).find(b => b.name === v.name);
            if (!brand) return 'the company it belongs to isn\'t one this service knows';
            if (!String(v.note || '').trim()) return 'it has no note saying where it was checked';
            return null;
        }
        case 'brandSenders': {
            const d = String(v.domain || '').toLowerCase();
            const t = trustedDomain(d);
            if (t) return t;
            if (!String(v.brand || '').trim()) return 'it names no brand';
            return null;
        }
        case 'provenDomains': return trustedDomain(k);
        // (0.6.199) a phone number (10 digits) and its label
        case 'learnedPhones': {
            const P = require('./engine/phones'), [n, d] = String(k).split('@');
            if (!P.tollFree(n) || v.number !== n || v.domain !== d || !domainOk(String(d || ''))) return 'it isn\'t a toll-free number learned from a domain';
            return trustedDomain(d);
        }
        case 'knownPhones': return require('./engine/phones').normalize(k) === k ? (String(v.label || '').trim() ? null : 'it has no label') : `"${k.slice(0, 20)}" isn't a 10-digit phone number`;
        case 'staffNameSenders': case 'spamRescued': case 'promoKept': case 'spamSendersRemoved': {
            if (k.includes('@') && own(k.split('@').pop())) return 'your own addresses can\'t be on this list';
            return addressOrDomain(k);
        }
        case 'spamSenders': case 'promoSpam':
            return k.includes('@') ? (ADDRESS_RE.test(k) ? null : `"${k.slice(0, 80)}" isn't an email address`) : (domainOk(k) ? null : `"${k.slice(0, 80)}" isn't a domain`);
        case 'nearCopies': {
            if (!['safe', 'phishing', 'spam'].includes(v.a)) return 'its answer isn\'t safe, phishing or spam';
            const org = String(v.org || '').toLowerCase(), d = org.includes('@') ? org.split('@').pop() : org;
            if (!d || own(d)) return 'a near-copy answer is for outside senders only';
            return null;
        }
        default: return null;
    }
}
// { map: what is written, added: [keys new to this installation], refused: [{ key, why }] }.
function checkedState(name, next, cur, ctx) {
    const map = {}, added = [], refused = [];
    if (name === 'phishTraining' && isMap(next)) {
        // (0.6.177) The checks Settings makes on what an admin types: no well-known company's domain, personal provider, shortener
        // or shared platform (anyone's page would make an email training), no rule a real phishing email could copy.
        const S = require('./simulations');
        const rules = [], domains = [];
        for (const r of (next.rules || []).slice(0, S.MAX_RULES)) {
            const why = S.refusedRule(r);
            if (why) refused.push({ key: `rule ${String((r && (r.name || r.header)) || '').slice(0, 60)}`, why });
            else rules.push(Object.assign({}, r, { header: r.header.toLowerCase(), ips: r.ips || [] }));
        }
        for (const d0 of next.domains || []) {
            const d = String(d0).trim().toLowerCase();
            const why = !/^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d) ? 'it isn\'t a domain' : S.refusedDomain(ctx.E, d);
            if (why) refused.push({ key: d.slice(0, 120), why });
            else if (!domains.includes(d) && domains.length < S.MAX_DOMAINS) domains.push(d);
        }
        return { map: Object.assign({}, next, { rules, domains }), added, refused };
    }
    if (!isMap(next)) return { map: next, added, refused };
    const max = LIST_MAX[name] || MAX_ENTRIES;
    for (const [key, v0] of Object.entries(next)) {
        if (cur && Object.prototype.hasOwnProperty.call(cur, key) && same(cur[key], v0)) { map[key] = v0; continue; }
        const v = Object.assign({}, v0);
        for (const f of DATE_FIELDS) if (typeof v[f] === 'number' && v[f] > ctx.now) v[f] = ctx.now;
        let why = entryRefusal(name, key, v, ctx);
        if (!why && Object.keys(map).length >= max) why = `the list holds at most ${max} entries`;
        if (why) { refused.push({ key: String(key).slice(0, 120), why }); continue; }
        if (name === 'dmarcExceptions') v.shared = ctx.P.sharedSending(v.pin.domain);   // (never what the file says)
        map[key] = v;
        if (!cur || !Object.prototype.hasOwnProperty.call(cur, key)) added.push(String(key).slice(0, 120));
    }
    return { map, added, refused };
}
const checksContext = ({ service, cfg, now = Date.now() }) => ({ service, cfg, now, E: require('./engine/spruce').load(), P: require('./pipeline') });

function parseFile(text) {
    const bad = (why) => Object.assign(new Error(why), { status: 400 });
    if (typeof text !== 'string' || !text.trim()) throw bad('Choose a settings file (Settings → Backup → Export makes one).');
    if (Buffer.byteLength(text) > MAX_FILE_BYTES) throw bad('That file is over 8 MB: it isn\'t a settings file.');
    let f;
    try { f = JSON.parse(text); } catch (e) { throw bad('That file isn\'t a settings file (it isn\'t JSON).'); }
    if (!isMap(f) || f.format !== FORMAT) throw bad('That file isn\'t a settings file of this service.');
    if (f.formatVersion !== FORMAT_VERSION) throw bad(`That settings file is of a newer kind (${f.formatVersion}): update this service first.`);
    const s = f.sections;
    if (!isMap(s)) throw bad('The file has no settings in it.');
    if (s.policy !== undefined && !isMap(s.policy)) throw bad('The file\'s policy isn\'t readable.');
    for (const sec of SECTIONS) if (sec.states && s[sec.id] !== undefined) {
        if (!isMap(s[sec.id])) throw bad(`The file's ${sec.label} aren't readable.`);
        for (const name of Object.keys(s[sec.id])) {
            if (!sec.states.includes(name)) throw bad(`The file's ${sec.label} hold something this version doesn't know (${String(name).slice(0, 40)}).`);
            const m = s[sec.id][name];
            if (!isMap(m)) throw bad(`The file's ${sec.label} (${name}) aren't readable.`);
            const n = Object.keys(m).length;
            if (n > MAX_ENTRIES) throw bad(`The file's ${sec.label} (${name}) have ${n} entries: more than this service keeps.`);
            if (name !== 'phishTraining' && Object.entries(m).some(([k, v]) => k.length > 400 || !isMap(v))) throw bad(`The file's ${sec.label} (${name}) aren't readable.`);
            if (Buffer.byteLength(JSON.stringify(m)) > STATE_MAX_BYTES) throw bad(`The file's ${sec.label} (${name}) are too big to save.`);
        }
    }
    const pt = s.phishTraining && s.phishTraining.phishTraining;
    if (pt && Object.keys(pt).length) {
        if (!Array.isArray(pt.rules || []) || (pt.rules || []).length > 50 || !(pt.rules || []).every(r => isMap(r) && typeof r.id === 'string' && typeof r.name === 'string')) throw bad('The file\'s phishing-training rules aren\'t readable.');
        if (!Array.isArray(pt.domains || []) || (pt.domains || []).length > 500 || !(pt.domains || []).every(d => typeof d === 'string' && d.length <= 253)) throw bad('The file\'s phishing-training domains aren\'t readable.');
    }
    if (s.lookalikes !== undefined && (!isMap(s.lookalikes) || Object.values(s.lookalikes).some(e => !isMap(e) || !['ours', 'harmless', 'threat'].includes(e.status)))) throw bad('The file\'s look-alike marks aren\'t readable.');
    if (s.switches !== undefined && (!isMap(s.switches) || Object.keys(s.switches).some(k => !SWITCHES.includes(k)))) throw bad('The file\'s switches aren\'t readable.');
    if (f.keys !== null && f.keys !== undefined && (!isMap(f.keys) || typeof f.keys.data !== 'string' || (f.keys.names !== undefined && !Array.isArray(f.keys.names)))) throw bad('The file\'s keys aren\'t readable.');
    return f;
}

// --- Preview: what each section would change -----------------------------------------------------------------------
async function previewImport(f, { service, store, cfg, now = Date.now() }) {
    const s = f.sections, out = [];
    const ctx = checksContext({ service, cfg, now });
    if (service.refreshPolicy) await service.refreshPolicy({ force: true });
    if (s.policy) {
        const changes = [], waits = [], unknown = [];
        const known = service.policyKeys ? service.policyKeys() : [];
        for (const [k, v] of Object.entries(s.policy)) {
            if (!known.includes(k)) { unknown.push(k); continue; }
            const nv = normalizedPolicy(k, v, cfg);
            if (same(cfg[k], nv)) continue;
            const why = GATED[k] && GATED[k](nv, cfg[k]);
            (why ? waits : changes).push({ key: k, from: cfg[k], to: nv, why: why || undefined });
        }
        out.push({ id: 'policy', label: 'Policy', changes, waits, unknown, changed: changes.length > 0 });
    }
    for (const sec of SECTIONS) if (sec.states && s[sec.id]) {
        const parts = [];
        for (const name of sec.states) {
            if (!(name in s[sec.id])) continue;
            const cur = (await store.getState(name)) || {};
            // (0.6.173) What would be written: each added or changed entry checked as its page checks it.
            const ck = checkedState(name, s[sec.id][name], cur, ctx), next = ck.map;
            const added = Object.keys(next).filter(k => !(k in cur)).length, removed = Object.keys(cur).filter(k => !(k in next)).length;
            const changed = Object.keys(next).filter(k => k in cur && !same(cur[k], next[k])).length;
            parts.push(Object.assign({ name, entries: isMap(s[sec.id][name]) ? Object.keys(s[sec.id][name]).length : 0, added, removed, changed, addedKeys: ck.added.slice(0, 50),
                refused: ck.refused.slice(0, 50), refusedCount: ck.refused.length },
                name === 'phishTraining' ? { rules: (next.rules || []).length, domains: (next.domains || []).length, added: 0, removed: 0, changed: same(cur.rules || [], next.rules || []) && same(cur.domains || [], next.domains || []) ? 0 : 1 } : {}));
        }
        out.push({ id: sec.id, label: sec.label, parts, changed: parts.some(p => p.added || p.removed || p.changed || p.refusedCount) });
    }
    if (s.lookalikes) {
        const found = (((await store.getState('lookalikeWatch')) || {}).found) || {};
        const marks = Object.values(s.lookalikes).map(e => ({ domain: String(e.domain || '').toLowerCase(), status: e.status, from: (found[String(e.domain || '').toLowerCase()] || {}).status || null }))
            .filter(m => m.domain && m.from !== m.status);
        out.push({ id: 'lookalikes', label: 'Look-alike marks', marks, changed: marks.length > 0 });
    }
    if (s.switches) {
        const cur = {
            digest: !!((await store.getState('digest')) || {}).enabled, clickLogs: !!((await store.getState('clickLogs')) || {}).on,
            userReports: !!((await store.getState('userReports')) || {}).on, trainingExport: !!((await store.getState('trainingExport')) || {}).enabled
        };
        const changes = Object.entries(s.switches).filter(([k, v]) => isMap(v) && !!v.on !== cur[k]).map(([k, v]) => ({ key: k, label: SWITCH_LABELS[k], to: !!v.on }));
        out.push({ id: 'switches', label: 'Switches', changes, changed: changes.length > 0 });
    }
    if (f.keys) out.push({ id: 'keys', label: 'API keys', names: (f.keys.names || []).filter(n => KEY_IDS.includes(n)).map(n => KEY_LABELS[n]), changed: true, needsPassphrase: true });
    return { version: String(f.version || '').slice(0, 40), exportedAt: typeof f.exportedAt === 'string' ? f.exportedAt.slice(0, 40) : null, exportedBy: typeof f.exportedBy === 'string' ? f.exportedBy.slice(0, 200) : '', orgDomains: Array.isArray(f.orgDomains) ? f.orgDomains : [],
        otherDistrict: Array.isArray(f.orgDomains) && f.orgDomains.length > 0 && !f.orgDomains.some(d => (cfg.orgDomains || []).includes(d)), sections: out };
}

// --- Apply ---------------------------------------------------------------------------------------------------------
// sections: the ids the admin ticked. keys: as for exportSettings, with save(value, by). Returns what was done, section by
// section; a section that fails says why and the others still apply.
async function applyImport(f, { service, store, cfg, keys = {}, by, sections = [], passphrase = '', now = Date.now() }) {
    const s = f.sections, done = [], who = `${by} (import)`;
    const want = (id) => sections.includes(id);
    const step = async (id, fn) => { try { done.push(Object.assign({ id }, await fn())); } catch (e) { done.push({ id, error: String((e && e.message) || e).slice(0, 300) }); } };
    // Keys first: Safe Browsing, Spamhaus, abuse.ch and Lumu can be turned on by the policy only with a key saved.
    if (want('keys') && f.keys) await step('keys', async () => {
        const plain = decryptKeys(f.keys, passphrase);
        const saved = [], failed = [];
        for (const [id, v] of Object.entries(plain)) {
            const k = keys[id];
            if (!k || !k.save) { failed.push(`${KEY_LABELS[id]}: not available here`); continue; }
            try { await k.save(v, who); saved.push(KEY_LABELS[id]); } catch (e) { failed.push(`${KEY_LABELS[id]}: ${String(e.message || e).slice(0, 160)}`); }
        }
        return { saved, failed };
    });
    if (want('policy') && s.policy) await step('policy', async () => {
        await service.refreshPolicy({ force: true });
        const known = service.policyKeys(), changed = [], waits = [], failed = [];
        for (const [k, raw] of Object.entries(s.policy)) {
            const v = known.includes(k) ? normalizedPolicy(k, raw, cfg) : raw;
            if (!known.includes(k) || same(cfg[k], v)) continue;
            const why = GATED[k] && GATED[k](v, cfg[k]);
            if (why) { waits.push({ key: k, why }); continue; }
            if (KEY_IDS.includes(k) && v === true) {
                const key = keys[k];
                if (!(key && await key.get().catch(() => null))) { waits.push({ key: k, why: `turning ${KEY_LABELS[k]} on needs its key saved first` }); continue; }
            }
            try { const r = await service.setPolicy(k, v, who); if (!r.unchanged) changed.push(k); } catch (e) { failed.push(`${k}: ${String(e.message || e).slice(0, 160)}`); }
        }
        return { changed, waits, failed };
    });
    const ctx = checksContext({ service, cfg, now });
    for (const sec of SECTIONS) if (sec.states && want(sec.id) && s[sec.id]) await step(sec.id, async () => {
        const written = [], added = {}, refused = {};
        for (const name of sec.states) if (name in s[sec.id]) {
            const ck = checkedState(name, s[sec.id][name], (await store.getState(name)) || {}, ctx);
            await store.setState(name, ck.map);
            written.push(name);
            if (ck.added.length) added[name] = ck.added;
            if (ck.refused.length) refused[name] = ck.refused;
        }
        return { written, added, refused };
    });
    if (want('lookalikes') && s.lookalikes) await step('lookalikes', async () => {
        const made = typeof f.exportedAt === 'string' ? Date.parse(f.exportedAt) : NaN;
        const fileMadeAt = Number.isFinite(made) && made <= now ? made : now;
        const w = (await store.getState('lookalikeWatch')) || {};
        w.found = w.found || {};
        let marked = 0;
        for (const e of Object.values(s.lookalikes)) {
            const d = String(e.domain || '').toLowerCase();
            if (!d || d.length > 253) continue;
            const cur = w.found[d];
            if (cur && cur.status === e.status) continue;
            // (a domain this installation's watch hasn't found: kept with the mark, as the watch would keep it; 0.6.173: with
            // when the file was made, so the watch's first find of it treats one registered since as new: pipeline.js)
            const fromFile = !cur && e.status !== 'threat' ? { madeAt: fileMadeAt, by: who } : null;
            w.found[d] = Object.assign({}, cur || { domain: d, first: now, firstStatus: 'baseline' }, { status: e.status, by: who, at: now }, fromFile ? { fromFile } : {});
            marked++;
        }
        if (marked) { await store.setState('lookalikeWatch', w); service.lookalikeCache = null; }
        return { marked };
    });
    if (want('switches') && s.switches) await step('switches', async () => {
        const turned = [], failed = [];
        const set = { digest: (on) => service.setDigest(on, who), clickLogs: (on) => service.setClickLogs(on, who), userReports: (on) => service.setUserReports(on, who), trainingExport: (on) => service.setTrainingExport(on, who) };
        const cur = { digest: !!((await store.getState('digest')) || {}).enabled, clickLogs: !!((await store.getState('clickLogs')) || {}).on,
            userReports: !!((await store.getState('userReports')) || {}).on, trainingExport: !!((await store.getState('trainingExport')) || {}).enabled };
        for (const [k, v] of Object.entries(s.switches)) {
            if (!isMap(v) || !!v.on === cur[k] || !set[k]) continue;
            const r = await set[k](!!v.on);
            if (r && r.error) failed.push(`${SWITCH_LABELS[k]}: ${r.error}`); else turned.push(`${SWITCH_LABELS[k]} ${v.on ? 'on' : 'off'}`);
        }
        return { turned, failed };
    });
    if (service.forgetSettingsCaches) service.forgetSettingsCaches();
    return { done };
}

module.exports = { checkedState, FORMAT, FORMAT_VERSION, SECTIONS, SECTION_IDS, KEY_IDS, PASSPHRASE_MIN, MAX_FILE_BYTES, GATED, encryptKeys, decryptKeys, exportSettings, parseFile, previewImport, applyImport };
