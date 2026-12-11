'use strict';
// (0.6.228) Web addresses written in an email that aren't links: "go to secure-check.example", "www.pay-portal.example/login",
// an https:// address in an HTML email's text (Gmail makes it clickable), or one in an attachment, a picture's words or a
// QR code's text. Each is checked like a link (analyze.js mentionLinks): the lists, Cloudflare, the site's age, Follow links.
// They aren't given to the AI as links (its input stays the model's).
//
// What counts as a web address written in text:
//   - anything starting http:// or https://;
//   - www. followed by a domain;
//   - a bare domain (secure-check.example, pay.portal.example/login) whose ending is a real one (WEB_TLDS, or any two-letter
//     country ending written in lower case), not a file's (invoice.pdf, setup.exe) nor part of an email address
//     (someone@site.example: the sender checks read addresses).
// At most MENTIONS_MAX an email; one per site and path.

// Common endings of real web addresses (a bare domain needs one; www. or http(s):// accept any ending of letters).
const WEB_TLDS = new Set(('com net org edu gov mil int info biz name pro mobi asia tel travel jobs aero coop museum ' +
    'xyz top site online club shop store live tech space website fun icu buzz link click page cloud host email support help ' +
    'today life world news blog work vip win bid loan loans men date download review stream racing cyou sbs cfd bond rest ' +
    'monster quest lol bar best ink one network center solutions services group company agency digital media global plus ' +
    'zone tools tips guru expert finance financial money bank credit capital fund insure claims gift gifts deals sale lat ' +
    'mom autos beauty homes rentals land property events social chat cam porn sex xxx adult dating casino bet poker games ' +
    'school academy college university education training courses study ' +
    'secure security safe login account accountant tax delivery express shipping parcel post codes systems ' +
    // (.example: reserved for documentation, never a real site; the tests' made-up addresses use it)
    'example org.uk co.uk').split(/\s+/));
const FILE_ENDINGS = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'xlsm', 'ppt', 'pptx', 'zip', 'rar', '7z', 'png', 'jpg', 'jpeg', 'gif',
    'svg', 'webp', 'bmp', 'tif', 'tiff', 'heic', 'txt', 'csv', 'rtf', 'html', 'htm', 'shtml', 'xhtml', 'php', 'asp', 'aspx', 'jsp', 'mp3',
    'mp4', 'mov', 'wav', 'avi', 'json', 'xml', 'js', 'css', 'ics', 'vcf', 'eml', 'msg', 'md', 'py', 'sh', 'pl', 'ps', 'ps1', 'bat',
    'cmd', 'exe', 'msi', 'dll', 'dmg', 'iso', 'img', 'apk', 'jar', 'log', 'cfg', 'ini', 'yml', 'yaml', 'sql', 'bak', 'tmp', 'lnk',
    'vbs', 'hta', 'wsf', 'one', 'odt', 'ods', 'odp', 'pages', 'numbers', 'key', 'gz', 'tar', 'tgz', 'cab']);
const MENTIONS_MAX = 40;

// Whether a domain's ending makes it a web address. loose: written with www. or after http(s):// (any ending of letters
// that isn't a file's); else the ending must be a common one, or a two-letter country ending.
function webTld(domain, loose = false, lowerAsWritten = true) {
    const d = String(domain || '').toLowerCase().replace(/\.$/, '');
    const parts = d.split('.');
    if (parts.length < 2 || parts.some(p => !p || p.length > 63)) return false;
    const tld = parts[parts.length - 1], two = parts.slice(-2).join('.');
    if (!/^[a-z]{2,24}$/.test(tld) || FILE_ENDINGS.has(tld)) return false;
    if (loose) return true;
    if (parts[parts.length - 2].length < 2) return false;   // e.g, i.e, a.m
    if (WEB_TLDS.has(tld) || WEB_TLDS.has(two)) return true;
    return tld.length === 2 && lowerAsWritten;               // a country's ending (.uk, .io, .de…), written in lower case
}

const ADDRESS_RE = /(?:\bhttps?:\/\/[^\s<>"'`)\]}]+)|(?:(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{2,5})?(?:[/?#][^\s<>"'`)\]}]*)?)/gi;

// The web addresses written in text: [{ text, href }] (href with https:// when written without), at most max, one per site and
// path. skipHosts: hosts already linked (a link whose text shows its own address isn't checked twice).
function webAddressesIn(text, { max = MENTIONS_MAX, skipHosts = null } = {}) {
    const out = [], seen = new Set();
    const s = String(text || '').slice(0, 200000);
    for (const m of s.matchAll(ADDRESS_RE)) {
        if (out.length >= max) break;
        let raw = m[0].replace(/[.,;:!?]+$/, '');
        const after = s.charAt(m.index + m[0].length);
        if (after === '@') continue;                                   // the start of an email address
        const scheme = /^https?:\/\//i.test(raw);
        let host = '', href = '';
        try { const u = new URL(scheme ? raw : `https://${raw}`); host = u.hostname.toLowerCase().replace(/\.$/, ''); href = u.href; } catch (e) { continue; }
        if (!host || /^\d+(\.\d+)*$/.test(host)) continue;
        const written = scheme ? raw.replace(/^https?:\/\//i, '').split(/[/?#:]/)[0] : raw.split(/[/?#:]/)[0];
        const www = /^www\./i.test(written);
        if (!webTld(host, scheme || www || /[/?#]/.test(raw.replace(/^https?:\/\//i, '')), written === written.toLowerCase())) continue;
        if (skipHosts && skipHosts.has(host)) continue;
        const key = href.replace(/[?#].*$/, '').toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ text: raw.slice(0, 300), href: href.slice(0, 8192) });
    }
    return out;
}

module.exports = { webAddressesIn, webTld, WEB_TLDS, MENTIONS_MAX };
