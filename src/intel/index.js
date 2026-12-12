'use strict';
// The network checks, put together for the worker (docs/PRIVACY.md lists what each one sends where).
const { createHttp } = require('./http');
const { createThreats } = require('./threats');
const { createFeeds } = require('./feeds');
const { createRdap } = require('./rdap');
const { createOwnership } = require('./ownership');
const { createWhois } = require('./whois');
const { sslblFeeds } = require('./sslbl');
const { createYara } = require('./yara');
const { createCompanyIndex } = require('./companies');
const { createSafeBrowsingKey } = require('./sbkey');
const { createSbLists } = require('./sbupdate');
const { createDnsCheck } = require('../lookalike');
const { createApiKey } = require('./apikey');
const { abusechFeeds, testAbusechKey, KEY_RE: ABUSECH_KEY_RE } = require('./abusech');
const { lumuFeeds, testLumuKey, KEY_RE: LUMU_KEY_RE } = require('./lumu');
const { createLumuHistory } = require('./lumu-history');
const { createFcc } = require('./fcc');
const { createTranco } = require('./tranco');
const { createFtc, testFtcKey, KEY_RE: FTC_KEY_RE } = require('./ftc');
const { createSpamhaus, KEY_RE: SPAMHAUS_KEY_RE } = require('./spamhaus');
const { createHashLookup, testOtxKey, KEY_RE: OTX_KEY_RE } = require('./hash-lookup');

// secrets: Secret Manager for the Safe Browsing key (src/secrets.js), when install.sh set it up
// (SAFE_BROWSING_SECRET); otherwise the key comes from SAFE_BROWSING_KEY, as before 0.5.23.
// secretsFor (0.5.37): { spamhaus, abusech } Secret Manager clients for the two optional services' keys
// (SPAMHAUS_SECRET, ABUSECH_SECRET, made by install.sh from 0.5.37 on; 0.6.132: lumu, LUMU_SECRET); null for one not set up.
function createIntel({ cfg, store, engine, fetch: fetchImpl, version = '0', log = console, secrets = undefined, secretsFor = undefined, resolver = undefined, offline = false }) {
    const http = createHttp({ fetch: fetchImpl || fetch });
    if (secrets === undefined) secrets = cfg.safeBrowsingSecret ? require('../secrets').createSecrets({ name: cfg.safeBrowsingSecret }) : null;
    const sbKey = createSafeBrowsingKey({ cfg, store, secrets, http, log });
    if (secretsFor === undefined) {
        const mk = (name) => (name ? require('../secrets').createSecrets({ name }) : null);
        secretsFor = { spamhaus: mk(cfg.spamhausSecret), abusech: mk(cfg.abusechSecret), lumu: mk(cfg.lumuSecret), ftc: mk(cfg.ftcSecret), otx: mk(cfg.otxSecret) };
    }
    const spamhaus = createSpamhaus({ cfg, store, resolver, log });
    const keys = {
        spamhaus: createApiKey({ id: 'spamhaus', label: 'Spamhaus', store, secrets: secretsFor.spamhaus, keyRe: SPAMHAUS_KEY_RE, test: (k) => spamhaus.testKey(k), log, offline }),
        abusech: createApiKey({ id: 'abusech', label: 'abuse.ch', store, secrets: secretsFor.abusech, keyRe: ABUSECH_KEY_RE, test: (k) => testAbusechKey(http, k), log, offline }),
        // (0.6.132) Lumu Defender's company key (src/intel/lumu.js)
        lumu: createApiKey({ id: 'lumu', label: 'Lumu', store, secrets: secretsFor.lumu || null, keyRe: LUMU_KEY_RE, test: (k) => testLumuKey(http, k), log, offline }),
        // (0.6.199) the FTC's Do Not Call complaints (src/intel/ftc.js): a free api.data.gov key
        ftc: createApiKey({ id: 'ftc', label: 'FTC reported numbers', store, secrets: secretsFor.ftc || null, keyRe: FTC_KEY_RE, test: (k) => testFtcKey(http, k), log, offline, upgradeWords: 'upgrade from Cloud Shell once (bash deploy/upgrade.sh from the unzipped new version); it sets up Secret Manager for it (spruce-ftc-key).' }),
        // (0.6.210) AlienVault OTX's key (src/intel/hash-lookup.js): known-malware lookups of a file's fingerprint
        otx: createApiKey({ id: 'otx', label: 'OTX', store, secrets: secretsFor.otx || null, keyRe: OTX_KEY_RE, test: (k) => testOtxKey(http, k), log, offline, upgradeWords: 'upgrade from Cloud Shell once (bash deploy/upgrade.sh from the unzipped new version); it sets up Secret Manager for it (spruce-otx-key).' })
    };
    spamhaus.setKey(keys.spamhaus);
    // (always made: the ownership lookups use its registry list even when the site-age checks are off)
    const rdap = createRdap({ http, store, engine });
    // (0.6.48) The domains proven a company's, shared by every instance: the link checks' company index.
    const companies = createCompanyIndex({ store, engine, log });
    if (!offline) companies.start();
    // (0.6.140) Google's Safe Browsing lists, kept here (src/intel/sbupdate.js): downloaded while Safe Browsing is on.
    const sbLists = createSbLists({ http, store, key: () => sbKey.get(), on: () => !!cfg.safeBrowsing, sbKey, version, log });
    // (0.6.170) Lumu's history: every domain and server address its incidents named, kept until an admin removes it.
    const lumuHistory = createLumuHistory({ store, log });
    return {
        // (always made: Safe Browsing can be turned on from the dashboard at any time)
        threats: createThreats({ http, cfg, engine, version, sbKey, store, sbLists }),
        sbKey,
        sbLists,
        keys,
        // (0.6.210) MalwareBazaar's and OTX's answers for a file's SHA-256, when an admin inspects an email's files
        hashLookup: offline ? null : createHashLookup({ http, keys, store }),
        // Spamhaus's DBL and ZRD (0.5.37; off by default): looked up per email when on, with a key.
        spamhaus,
        // the phishing lists, and abuse.ch's when it is on with a key (0.5.37), and Lumu's incidents (0.6.132)
        feeds: cfg.phishingLists ? createFeeds({ http, store, engine, log, extra: () => [...abusechFeeds({ cfg, key: keys.abusech, http, store, log }), ...lumuFeeds({ cfg, key: keys.lumu, http, history: lumuHistory }), ...sslblFeeds({ cfg, http })] }) : null,
        lumuHistory,
        // (0.6.199) the numbers reported to the FTC's Do Not Call list, the last 30 days: downloaded while a key is saved
        ftc: offline ? null : createFtc({ http, store, key: keys.ftc, log }),
        // (0.6.199) the numbers named in the FCC's unwanted-call complaints, the last 30 days: no key, once a day
        fcc: offline ? null : createFcc({ http, store, log }),
        // (0.6.237) the Tranco list's most visited sites, once a day, no key: a popular domain never counts as a new shop
        tranco: offline ? null : createTranco({ http, store, log }),
        rdap: cfg.siteAge ? rdap : null,
        // (0.5.64) Whether a sender's domain is the brand its name claims, from public records (DNS, RDAP); always on.
        // (0.6.47) With WHOIS for a registrant RDAP leaves blank (port 43; the domain name only).
        ownership: createOwnership({ http, store, engine, rdapServer: (tld) => rdap.serverFor(tld), whois: offline || fetchImpl ? null : createWhois(), learn: companies.learn }),   // (no WHOIS with a made-up fetch: tests)
        companies,
        // (0.6.225) The YARA scan of attachments (off by default): YARAify's public rules, run inside the service.
        yara: createYara({ cfg, store, http, keys: { abusech: keys.abusech }, log, memoryHigh: () => { try { return require('../engine/attachments').memoryHigh(); } catch (e) { return false; } } }),
        // the look-alike watch's lookups (0.5.36): candidate names only, to Cloudflare's public resolver
        dnsCheck: cfg.lookalikeWatch ? createDnsCheck({ http }) : null,
        http
    };
}

module.exports = { createIntel };
