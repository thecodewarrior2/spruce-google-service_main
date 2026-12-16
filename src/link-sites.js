'use strict';
// (0.6.246) Settings → Sender lists → Link sites: each entry is a site (site.example) or a site with its subdomains
// (*.site.example, the dashboard's "Also pass over listings of its subdomains"). A phishing list's listing of the site
// itself, its www. or a domain above it never flags the site's links; a listing of another of its subdomains does,
// unless the entry has *.; a listing of the exact page always does (src/engine/network.js).
function linkSite(entry) {
    const s = String(entry || '').trim().toLowerCase().replace(/\.$/, '');
    return s.startsWith('*.') ? { domain: s.slice(2), subdomains: true } : { domain: s, subdomains: false };
}
const linkSiteDomains = (list) => (list || []).map(x => linkSite(x).domain).filter(Boolean);
module.exports = { linkSite, linkSiteDomains };
