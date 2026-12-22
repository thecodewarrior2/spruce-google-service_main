'use strict';
// Email that a platform sends for a person (0.5.16): Google Classroom, Drive, Docs, Sheets, Slides, Forms and
// Calendar; DocuSign; Dropbox; Adobe Acrobat Sign; SharePoint; Box. "Dana Madeup (via Google Docs)"
// <drive-shares-dm-noreply@google.com>, "Jordan Placeholder (Classroom)" <no-reply@classroom.google.com>, "Dana
// Madeup via Docusign" <dse_na4@docusign.net>. The name is the person's; the address, the sender check and the
// "[EXTERNAL]" tag a district's own routing rule adds are the platform's, for a colleague's share as much as for
// a stranger's. So such an email, once the receiver's sender check proves the platform sent it, is judged by
// the person's own address: the Reply-To the platform sets from their account (Drive shares, DocuSign), or the
// "Name (address)" it writes in the text. Classroom notifications carry neither: the person is then unknown,
// and their name proves nothing either way.
//
// Also here: a sender's name naming one platform from another's domain (0.5.49), a colleague's name on the
// person behind a notification, a colleague's name in the text of an outside share (the compromised-district
// campaign: a real account elsewhere shares a document "from" someone of yours), a share asking to sign in, a
// share sent to many people at once, and what counts as a share or a signature request. Names are compared only
// as colleagueNameHash fingerprints, as the directory's are kept.

// The platforms' own sending domains (the domain the sender check passed for); their notification mailboxes
// are NOTIFICATION_MAILBOX below (an employee's own address at the platform is not a notification).
// owner: the company the domain belongs to (0.5.49), which the platform named in the sender's name must belong to.
const PLATFORMS = [
    { name: 'Google', domain: 'google.com', owner: 'Google' },
    { name: 'DocuSign', domain: 'docusign.net', owner: 'DocuSign' },
    { name: 'DocuSign', domain: 'docusign.com', owner: 'DocuSign' },
    { name: 'Dropbox', domain: 'dropbox.com', owner: 'Dropbox' },
    { name: 'Dropbox', domain: 'dropboxmail.com', owner: 'Dropbox' },
    { name: 'Adobe Acrobat Sign', domain: 'adobesign.com', owner: 'Adobe' },
    { name: 'Adobe Acrobat Sign', domain: 'echosign.com', owner: 'Adobe' },
    { name: 'Adobe Acrobat', domain: 'adobe.com', owner: 'Adobe' },
    { name: 'SharePoint', domain: 'sharepointonline.com', owner: 'Microsoft' },
    { name: 'Box', domain: 'box.com', owner: 'Box' }
];
// (0.5.49) The platform a sender's name says it comes "via", by the company it belongs to: "via Dropbox" from
// google.com is not Google's notification (the name and the domain don't belong to the same company).
// (0.6.214) The text after "via" (or in the parentheses) must BE a platform's name, not merely contain one:
// "Lakeside PTA (Coat Drive)" and "Nurse Office (Forms)" name no platform. Anchored, and the generic file
// words (docs, drive, sheets, slides, forms, teams) only count with their owner's name written out
// ("Google Drive", "Microsoft Teams"); the distinctive names (Classroom, OneDrive, SharePoint, DocuSign,
// Dropbox, Acrobat…) still count alone, as real notifications write them.
const PLATFORM_NAMES = [
    { owner: 'Google', re: /^(google(\s+(docs?|drive|sheets|slides|forms|sites|classroom|calendar|meet|chat|keep|photos))?|classroom)$/i },
    { owner: 'Microsoft', re: /^(onedrive|one drive|sharepoint|microsoft(\s+(365|teams|forms|office|onedrive|sharepoint|stream|loop))?|office\s*365)$/i },
    { owner: 'DocuSign', re: /^docu\s?sign$/i },
    { owner: 'Dropbox', re: /^dropbox$/i },
    { owner: 'Adobe', re: /^(adobe(\s+(acrobat(\s+sign)?|sign|document cloud))?|acrobat(\s+sign)?|echosign)$/i },
    { owner: 'Box', re: /^box(\s+notifications?)?$/i }
];
// What the sender's name says about a platform: { name, via, claimed: the company of the platform named } or null.
function platformClaim(senderName) {
    const shown = String(senderName || '').trim();
    const m = VIA_PARENS.exec(shown) || VIA_WORD.exec(shown);
    if (!m) return null;
    const via = m[2].trim(), hit = PLATFORM_NAMES.find(p => p.re.test(via));
    return hit ? { name: m[1].trim().replace(/^["']+|["']+$/g, ''), via, claimed: hit.owner } : null;
}
// (0.5.49) A sender's name naming one platform, sent from another platform's domain ("via Dropbox" from
// google.com), or from a domain that isn't any platform's while the brand check doesn't know that platform
// (Box): red (5). Whatever the sender check says: the name and the sender don't belong together.
function platformClaimSigns(E, facts) {
    const f = facts || {};
    const claim = platformClaim(f.senderName);
    if (!claim) return [];
    const domain = domainOf(String(f.senderAddress || '').toLowerCase());
    const platform = PLATFORMS.find(p => domain === p.domain || domain.endsWith(`.${p.domain}`));
    // (0.6.188) Google Drive's own notice, sent from the sharer's own address (Google Workspace accounts): proven by Gmail.
    // A note, not a sign: the email is still judged as one from that account, by every check (it is no platform relay).
    const proof = !platform ? googleSentShare(f) : null;
    if (proof) {
        return [{ weight: 0, kind: 'google-share-own-address', text: `Google's Drive sent this ${claim.via} notice for ${String(f.senderAddress).toLowerCase()}, from that account's own address as it does for Google Workspace accounts: Gmail confirmed it (${proof.how === 'arc' ? 'through the mailing list that passed it on' : 'directly'}). It is judged as an email from that account, by every check.` }];
    }
    if (platform && platform.owner !== claim.claimed) {
        return [{ weight: 5, kind: 'platform-mismatch', text: `The sender's name says it comes via ${claim.via} (${claim.claimed}'s), but it was sent from ${domain}, which is ${platform.owner}'s: the platform named and the one that sent it don't match.` }];
    }
    if (!platform && !E.displayNameBrand(`${claim.name} ${claim.via}`.trim())) {
        return [{ weight: 5, kind: 'platform-claim', text: `The sender's name says it comes via ${claim.via}, but ${domain} isn't ${claim.claimed}'s.` }];
    }
    return [];
}
// (0.6.188) Google Drive sends a Google Workspace account's share notice from that account's own address ("Dana Madeup (via
// Google Drive)" <dana.madeup@lakeside-isd.example>), not from drive-shares-…@google.com; platformClaimSigns called its name a
// lie (5). Proven only by what Gmail itself verified, never by what the sender writes:
//   - Drive sent it: SPF passed for Drive's bounce domain (doclist.bounces.google.com), which only Google's Drive sends from;
//   - for that domain's account: a DKIM signature that passed for the From domain itself, or Google's default signature for
//     that domain's Google Workspace (<domain with "-" for ".">.<key>.gappssmtp.com), which only Google signs.
// Read from Gmail's own Authentication-Results (receiverAuth: the first, Gmail's) when Google delivered it directly; when a
// mailing list (a Google Group) passed it on, Gmail's own line holds the list's results, so from the ARC set that Google
// sealed before the list: Gmail's own line must say arc=pass (the whole chain verified), and that set's seal must be
// google.com's (d=google.com, which only Google can sign) with its results written by mx.google.com.
// What it proves is only that this account shared it: a taken-over account's share is exactly that, so the email is judged as
// one from that account by every check (look-alikes, first time, the share and mass-share checks, the AI); nothing else is
// waived. { how: 'direct' | 'arc' } or null.
const DRIVE_BOUNCE = 'doclist.bounces.google.com';
const GOOGLE_FILES = /\b(drive|docs?|sheets|slides|forms)\b/i;
function signedForDomain(d, fromDomain) {
    d = String(d || '').toLowerCase();
    if (!d || !fromDomain) return false;
    if (d === fromDomain) return true;
    const E = require('./spruce').load();
    const reg = (x) => { try { return E.registrableDomain(x) || x; } catch (e) { return x; } };
    if (!d.endsWith('.gappssmtp.com') && reg(d) === reg(fromDomain)) return true;
    const w = /^([a-z0-9-]+)\.[a-z0-9]+\.gappssmtp\.com$/.exec(d);
    return !!w && w[1] === fromDomain.replace(/\./g, '-');
}
function googleSentShare(facts) {
    const f = facts || {};
    const claim = platformClaim(f.senderName);
    if (!claim || claim.claimed !== 'Google' || !GOOGLE_FILES.test(claim.via)) return null;
    const fromDomain = domainOf(String(f.senderAddress || '').toLowerCase());
    if (!fromDomain || PLATFORMS.some(p => fromDomain === p.domain || fromDomain.endsWith(`.${p.domain}`))) return null;
    const a = f.auth || {};
    const bounce = (d) => String(d || '').toLowerCase() === DRIVE_BOUNCE;
    if (a.spf === 'pass' && bounce(a.spfDomain) && a.dkim === 'pass' && (a.dkimDomains || []).some(d => signedForDomain(d, fromDomain))) return { how: 'direct' };
    if (a.arc !== 'pass') return null;
    const E = require('./spruce').load();
    const lines = String(f.rawHead || '').replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ').split('\n');
    const tags = (v) => { const t = {}; for (const part of String(v).split(';')) { const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part); if (m && !(m[1].toLowerCase() in t)) t[m[1].toLowerCase()] = m[2]; } return t; };
    const seals = lines.map(l => /^arc-seal:\s*(.*)$/i.exec(l)).filter(Boolean).map(m => tags(m[1]));
    const results = lines.map(l => /^arc-authentication-results:\s*(.*)$/i.exec(l)).filter(Boolean).map(m => {
        const v = m[1], i = /^\s*i\s*=\s*(\d+)\s*;/i.exec(v);
        return i ? { i: i[1], rest: v.slice(i[0].length) } : null;
    }).filter(Boolean);
    const instances = [...new Set(seals.map(t => t.i).filter(Boolean))];
    for (const i of instances) {
        const sealI = seals.filter(t => t.i === i), resI = results.filter(r => r.i === i);
        if (sealI.length !== 1 || String(sealI[0].d || '').toLowerCase() !== 'google.com' || resI.length !== 1) continue;
        let ar; try { ar = E.authResultsParts(resI[0].rest); } catch (e) { continue; }
        if (!ar || ar.broken || ar.id !== 'mx.google.com') continue;
        const spf = ar.parts.find(x => x.method === 'spf');
        const from = (x) => String(x || '').toLowerCase().replace(/^.*@/, '');
        if (!spf || spf.result !== 'pass' || !bounce(from(spf.props['smtp.mailfrom']))) continue;
        if (ar.parts.some(x => x.method === 'dkim' && x.result === 'pass' && signedForDomain(from(x.props['header.i'] || x.props['header.d']), fromDomain))) return { how: 'arc', i: Number(i) };
    }
    return null;
}

// A notification mailbox's name (before the @): no-reply, notifications, drive-shares, comments, DocuSign's dse_….
const NOTIFICATION_MAILBOX = /(^|[-_.])(no-?reply|noreply|notifications?|drive-shares|shares|comments|receipts|calendar|classroom|dse|adobesign|echosign)([-_.]|$)|^dse(_[a-z0-9]+)?$/i;
// "Name (via Google Docs)", "Name (Classroom)", "Name (Google Forms)", "Name via Docusign".
const VIA_PARENS = /^(.*?)\s*\((?:via\s+)?([^()]{2,40})\)\s*$/i;
const VIA_WORD = /^(.*?)\s+via\s+(.{2,40})$/i;

// Hosts of documents, forms, folders and signature requests: a "share" when one is linked.
const SHARE_HOSTS = ['docs.google.com', 'drive.google.com', 'forms.gle', 'sites.google.com', 'classroom.google.com', 'docusign.net', 'docusign.com',
    'dropbox.com', 'db.tt', '1drv.ms', 'onedrive.live.com', 'sharepoint.com', 'acrobat.adobe.com', 'adobesign.com', 'echosign.com', 'box.com', 'wetransfer.com', 'we.tl'];
const hostOf = (u) => { try { return new URL(String(u)).hostname.toLowerCase(); } catch (e) { return ''; } };
const onHost = (h, d) => h === d || h.endsWith(`.${d}`);
const isShareLink = (href) => { const h = hostOf(href); return !!h && SHARE_HOSTS.some(d => onHost(h, d)); };

const domainOf = (a) => String(a || '').toLowerCase().split('@')[1] || '';
const ownDomain = (d, orgDomains) => !!d && (orgDomains || []).some(o => d === o || d.endsWith(`.${o}`));
const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The platform notification behind an email, or null. facts: from mime.readMessage.
//   { platform: 'Google' | 'DocuSign' | …, via: 'Google Docs' | 'Classroom' | …, name: the person's name (or ''),
//     address: the person's own address (or null: not in the email), inside: true | false | null (unknown) }
function platformNotification(facts, orgDomains = []) {
    const f = facts || {};
    const sender = String(f.senderAddress || '').toLowerCase();
    const domain = domainOf(sender), local = sender.split('@')[0] || '';
    const a = f.auth || {};
    const platform = PLATFORMS.find(p => domain === p.domain || domain.endsWith(`.${p.domain}`));
    // (0.5.49) The platform the name says it comes "via" must belong to the domain's company.
    const claim = platformClaim(f.senderName);
    if (platform && claim && claim.claimed !== platform.owner) return null;
    // Proven: the receiver's DMARC check passed for the platform's own domain (Gmail's verdict, which a sender
    // can't write: mime.receiverAuth reads only the receiver's own Authentication-Results).
    if (!platform || a.dmarc !== 'pass' || !a.headerFrom || !(domain === a.headerFrom || domain.endsWith(`.${a.headerFrom}`))
        || !(a.headerFrom === platform.domain || a.headerFrom.endsWith(`.${platform.domain}`)) || !NOTIFICATION_MAILBOX.test(local)) return null;
    const shown = String(f.senderName || '').trim();
    const m = VIA_PARENS.exec(shown) || VIA_WORD.exec(shown);
    const name = (m ? m[1] : '').trim().replace(/^["']+|["']+$/g, '');
    const via = m ? m[2].trim() : platform.name;
    // Google Classroom (0.5.17): its posts, and its class invitations ("Class invitation: …", or the
    // notification type in X-Notifications).
    const classroom = platform.name === 'Google' && (/classroom/i.test(via) || onHost(domain, 'classroom.google.com'));
    const kind = (/^x-notifications:\s*([A-Z_]+)/mi.exec(String(f.rawHead || '')) || [])[1] || '';
    const invitation = classroom && (/invit/i.test(String(f.subject || '')) || /INVIT/.test(kind));
    // The person's own address: the Reply-To the platform set (not one of its own addresses), or the
    // "Name (address)" it writes in the text; for a class invitation, also an address at a personal
    // provider anywhere in its text (who runs the class).
    let address = null, fromText = false, conflict = false;
    const replyTo = ((f.people && f.people.replyTo) || []).map(p => String(p.address || '').toLowerCase()).find(x => x.includes('@') && !PLATFORMS.some(p => domainOf(x) === p.domain || domainOf(x).endsWith(`.${p.domain}`)));
    const text = `${f.visibleText || ''}\n${f.quotedText || ''}`;
    if (replyTo) address = replyTo;
    else if (name) {
        // (0.6.218) The text holds the sharer's own words too (a comment, a note, the document's title), so "Name (address)"
        // there can be written by the sender. Every pairing of the name is read: an outside address among them wins (a forged
        // pairing can only claim to be inside; it can't hide Google's own line naming the outside account), and two different
        // addresses of your own for one name are no address at all (conflict).
        const re = new RegExp(`${escapeRe(name)}\\s*\\(\\s*([A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})\\s*\\)`, 'gi');
        const found = [...new Set([...text.slice(0, 200000).matchAll(re)].slice(0, 20).map(t => t[1].toLowerCase()))];
        const outside = found.find(x => !ownDomain(domainOf(x), orgDomains));
        if (outside) address = outside;
        else if (found.length === 1) address = found[0];
        else if (found.length > 1) conflict = true;
        fromText = !!address;
    }
    if (!address && invitation) {
        const E = require('./spruce').load();
        const any = (text.match(/[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).map(x => x.toLowerCase()).find(x => E.isPersonalMailDomain(domainOf(x)));
        if (any) { address = any; fromText = true; }
    }
    // (0.6.136) Google Meet's call invitations show the caller's address as the name ("dana.samplefield@… (via Google Meet)")
    // and set no Reply-To. That name is the account's to choose, so it is never the person's address (relaySigns, the
    // mass-share count): googleShareInside alone reads it, and only for an account in your directory.
    // (0.6.218) fromText: the address was read from the text, not from the Reply-To Google sets; conflict: the text pairs the
    // name with two different addresses of your own (see identityClaimed).
    const nameAddress = !address && !conflict && /^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(name) ? name.toLowerCase() : null;
    return { platform: platform.name, via, name, address, inside: address ? ownDomain(domainOf(address), orgDomains) : null, classroom, invitation,
        ...(fromText ? { fromText } : {}), ...(conflict ? { conflict } : {}),
        ...(nameAddress ? { nameAddress, nameAddressInside: ownDomain(domainOf(nameAddress), orgDomains) } : {}) };
}

// What an outside share comes from, for the mass-share count (pipeline.js): a platform notification for a
// person outside the organization, or an outside sender's own email linking a document, form, folder or
// signature request. { address } or null.
function shareSource(facts, orgDomains = []) {
    const relay = platformNotification(facts, orgDomains);
    if (relay) return relay.address && relay.inside === false ? { address: relay.address, relay } : null;
    const sender = String((facts && facts.senderAddress) || '').toLowerCase();
    if (!sender.includes('@') || ownDomain(domainOf(sender), orgDomains)) return null;
    return ((facts && facts.links) || []).some(l => isShareLink(l.href)) ? { address: sender, relay: null } : null;
}

// (0.6.111; 0.6.113 Settings → Google Classroom) A Google Classroom invitation (to join a class or to co-teach) from someone
// the district doesn't expect. Only Classroom's own invitation emails: nothing else is judged by these. A personal account
// shown in it is relaySigns' (5, above). classroom: { allowedDomains, teachers (Set of addresses), students (Set),
// teacherNames (Set of colleague-name hashes) }; mailbox: the reader's address.
//   - (0.6.116) An account of one of your own domains that isn't allowed to run classes (when any of your own domains is on
//     the allowed list, only those may: a students-only domain left off can't): 3.
//   - An account of your own domains that isn't in the teacher groups (set): a class someone made who doesn't teach, such as
//     a student's (a "rogue" class): 3.
//   - An account at another organization not on the allowed Classroom domains: 3; 5 when the reader is in a student group.
//   - No account shown (Classroom often writes only the teacher's name): a name that isn't a teacher's (the teacher groups'
//     names when set, else the whole directory's): 3.
// Suspicious, for review; moved only at 5 or with another sign.
function classroomInviteSigns(E, relay, { colleagues = null, classroom = null, mailbox = '' } = {}) {
    if (!relay || !relay.classroom || !relay.invitation) return [];
    const cr = classroom || {};
    const student = !!(cr.students && cr.students.has(String(mailbox || '').toLowerCase()));
    const allowed = (d) => (cr.allowedDomains || []).some(a => d === a || d.endsWith(`.${a}`));
    if (relay.address) {
        const address = String(relay.address).toLowerCase(), d = domainOf(address);
        if (E.isPersonalMailDomain(d)) return [];
        if (relay.inside) {
            if (cr.ownAllowed && cr.ownAllowed.length && !allowed(d)) {
                return [{ weight: 3, kind: 'classroom-invite-domain-not-allowed', text: `A Google Classroom invitation from an account of ${d} (${address}), one of your domains that isn't allowed to run classes (Settings → Google Classroom): a class made by someone who shouldn't run one, such as a student.` }];
            }
            if (cr.teachers && cr.teachers.size && !cr.teachers.has(address)) {
                return [{ weight: 3, kind: 'classroom-invite-not-teacher', text: `A Google Classroom invitation from an account of yours (${address}) that isn't in a teacher group (Settings → Google Classroom): a class made by someone who doesn't teach, such as a student's. Make sure it's expected.` }];
            }
            return [];
        }
        if (allowed(d)) return [];
        return [{ weight: student ? 5 : 3, kind: 'classroom-invite-outside', text: `A Google Classroom invitation from an account at another organization (${address}) that isn't on the allowed Classroom domains (Settings → Google Classroom)${student ? ', sent to a student' : ''}: make sure the class is one your school expects.` }];
    }
    const h = relay.name ? E.colleagueNameHash(relay.name) : '';
    const names = cr.teacherNames && cr.teacherNames.size ? cr.teacherNames : null;
    if (h && (names ? names.has(h) : (colleagues && colleagues.size && colleagues.has(h)))) return [];
    // (0.6.220) A teacher's name with a title ("Mrs. Jane Madeup") is that teacher's: the title is left out, as the staff-name
    // check leaves it out. A title and a surname alone ("Ms. Madeup") is a teacher's when exactly one teacher in your groups
    // has that surname.
    if (relay.name && names) {
        const S = require('../staff-names');
        if (cr.teacherStaffNames && cr.teacherStaffNames.has(S.staffNameHash(relay.name))) return [];
        const sh = S.titledSurname(relay.name);
        if (sh && cr.teacherSurnames && cr.teacherSurnames.get(sh) === 1) return [];
    }
    if (!names && !(colleagues && colleagues.size)) return [];   // (nothing to compare the name with)
    return [{ weight: 3, kind: 'classroom-invite-unknown', text: `A Google Classroom invitation from ${relay.name ? `"${relay.name}", a name that isn't ${names ? 'in your teacher groups' : 'in your directory'}` : 'a teacher it doesn\'t name'}; Classroom doesn't show which account sent it. Scam and rogue classes invite students this way: join only a class your school expects.` }];
}

// (0.6.121) Whether a Google Classroom notification is about someone of yours, once Settings → Google Classroom is set (its
// groups or its allowed domains): an account of one of your domains shown in it, or, for a post, a submission or a comment,
// a name that is a teacher's or a student's in your groups. An invitation that shows no account never is (a fake class can
// copy a teacher's name). classroom: classroomContext's.
//   (0.6.124) Who may run a class (an allowed domain of yours, a teacher when teacher groups are set) is asked of an
//   invitation only: a late submission or a comment showing a student's own account at a students-only domain is a student
//   of yours (the allowed list made every such notification outside). A name counts only from the groups, not the whole
//   directory: a class run from a personal account posts under its owner's name, and a student's real name on such a post
//   must not make it inside (a personal account shown is 5 in relaySigns, and never inside).
// (0.6.136) Whether a Google notification (not Classroom's: classroomPersonInside) was sent for one of your own people: Gmail
// confirmed Google sent it (verified; platformNotification already asks DMARC to pass for google.com from a notification
// mailbox), and the account Google names (the Reply-To it sets from the account, or "Name (address)" in its text) is in one
// of your domains, and, when the directory is known (staff.byEmail), one of its accounts. Only Google's: a Google account
// can't take an address of a domain that runs Google Workspace, which the other platforms don't promise.
//   A Google Meet call invitation shows only an address as the caller's name (nameAddress), which any Google account could
//   set as its name: it counts only when the directory is known and has that account.
//   A Docs, Sheets or Slides comment notification shows only the person's name: it counts when the name is in your directory
//   (nameKnown: the same names the AI's "a colleague's name" fact reads), as a Classroom post's name counts from the groups.
//   An outsider's document reaches you first through its share, which shows their real account (outside), and every rule
//   check still reads the comment.
function googleShareInside(relay, { verified = false, staff = null, nameKnown = null } = {}) {
    if (!relay || relay.platform !== 'Google' || relay.classroom || !verified || relay.conflict) return false;
    const byEmail = staff && staff.byEmail;
    if (!relay.address && !relay.nameAddress) return !!(relay.name && typeof nameKnown === 'function' && nameKnown(relay.name));
    if (!relay.address && relay.nameAddress) return relay.nameAddressInside === true && !!(byEmail && byEmail.size && byEmail.has(relay.nameAddress));
    if (relay.inside !== true || !relay.address) return false;
    if (byEmail && byEmail.size && !byEmail.has(String(relay.address).toLowerCase())) return false;
    return true;
}

// (0.6.218) Whether a notification counts as one of your people only on what its sender can write: an address read from
// its text (where the sharer's own words are: a comment, a note, the document's title), or its account's display name
// alone (a name, or an address written as the name). Only the Reply-To Google sets is Google's own word. Such a
// notification is still treated as inside by the policy (the AI's score alone never moves it), but the AI reads it, so
// a high score leaves it for review instead of passing unread.
function identityClaimed(relay) {
    if (!relay) return false;
    return !!relay.fromText || !relay.address;
}

function classroomPersonInside(E, relay, classroom) {
    const cr = classroom || {};
    if (!relay || !relay.classroom || relay.conflict) return false;
    const has = (set) => !!(set && set.size);
    const configured = has(cr.teachers) || has(cr.students) || (cr.allowedDomains || []).length > 0;
    if (!configured) return false;
    if (relay.address) {
        if (!relay.inside) return false;
        const address = String(relay.address).toLowerCase(), d = domainOf(address);
        if (relay.invitation) {
            if ((cr.ownAllowed || []).length && !cr.ownAllowed.some(a => d === a || d.endsWith(`.${a}`))) return false;
            if (has(cr.teachers) && !cr.teachers.has(address)) return false;
        }
        return true;
    }
    if (relay.invitation || !relay.name) return false;
    const h = E.colleagueNameHash(relay.name);
    return !!h && ((has(cr.teacherNames) && cr.teacherNames.has(h)) || (has(cr.studentNames) && cr.studentNames.has(h)));
}

// The person behind a platform notification, under a colleague's name, with an account outside the
// organization: an account taken over or made up elsewhere, sharing "as" your colleague. At another
// organization's domain: 5 (flagged); at a personal mail provider (gmail.com…), where staff do have their own
// accounts: 3 (amber), as for a colleague's name on an outside address.
//
// Google Classroom from a personal account (gmail.com and the other free providers): a class run outside any
// school, the known way to send scams through Classroom's own address (2025: 115,000 invitations to 13,500
// organizations). 5 (flagged), whatever the name: a school's classes come from its own domain. (0.5.17)
// (0.6.127) The reader's own name on a personal account (isSelf: analyze.js ownName): the reader sharing a file with themselves
// from home, as when they email themselves (0.6.109). The platform's notification is proven (its DMARC check passed) and the
// platform itself writes the account's name and address. A note of no weight, kind self-personal: the policy never moves it on
// the checks alone (at most left for review). Not for Classroom (above: 5 whatever the name) nor an account at another
// organization (5).
function fileSharePlatform(relay) {
    if (!relay) return false;
    if (relay.platform === 'Google') return /\b(drive|docs?|sheets|slides|forms)\b/i.test(String(relay.via || ''));
    return ['Dropbox', 'SharePoint', 'Box'].includes(relay.platform);
}
function relaySigns(E, relay, colleagues, { isSelf = null } = {}) {
    if (!relay || !relay.address || relay.inside !== false) return [];
    const personal = E.isPersonalMailDomain(domainOf(relay.address));
    if (relay.classroom && personal) {
        return [{ weight: 5, kind: 'classroom-personal', text: `A Google Classroom ${relay.invitation ? 'invitation' : 'email'} from a personal account (${relay.address}), not a school's: classes run from personal accounts are a known way to send scams through Classroom.` }];
    }
    // (0.6.128) Only a file shared (Google Drive, Docs, Sheets, Slides, Forms; Dropbox; OneDrive and SharePoint; Box): people
    // share files with themselves. Not a signature request (DocuSign, Adobe Acrobat Sign) or another Google notification
    // (Calendar, Chat…): one "from yourself" is a known phishing look, judged as any other.
    if (personal && relay.name && isSelf && isSelf(relay.name) && fileSharePlatform(relay)) {
        return [{ weight: 0, kind: 'self-personal', text: `${relay.via} sent it for someone with the reader's own name, from a personal account (${relay.address}): people share files with themselves from home, so it doesn't count. The checks alone never move such an email; at most it is left for review.` }];
    }
    if (!relay.name || !colleagues || !colleagues.size) return [];
    const h = E.colleagueNameHash(relay.name);
    if (!h || !colleagues.has(h)) return [];
    return [personal
        ? { weight: 3, kind: 'relay-colleague-personal', text: `${relay.via} sent it for someone using the name of a person in your organization, from a personal account outside it (${relay.address}).` }
        : { weight: 5, kind: 'relay-colleague-outside', text: `${relay.via} sent it for someone using the name of a person in your organization, but from an account at another organization (${relay.address}).` }];
}

// A colleague's name in the subject or text of a share that comes from outside: "Dana Madeup asked me to
// share…", "Shared: Q3 Budget from Dana Madeup", a signature "Thanks, Dana Madeup". 2: legitimate partners
// write that too, so it moves an email only with more (a first share from them, a mass share, a sign-in or
// payroll request, the link checks or the AI). Not a greeting ("Hi Dana Madeup"), not the reader's own name
// (selfHash), not the sender's own (the From checks judge that), and not a quotation of the colleague's own
// email: the name followed by their address in your domains, or "wrote:" ("On Monday, Dana Madeup
// <dana@maple-schools.example> wrote:", "From: Dana Madeup <dana@maple-schools.example>"). Names of two or three
// capitalized words are tried, in the subject and the first 30,000 characters of the text.
const GREETINGS = new Set(['hi', 'hello', 'dear', 'hey', 'morning', 'afternoon', 'evening', 'greetings', 'attn', 'attention']);
function colleagueMentionSigns(E, { subject, text, colleagues, selfHash, exclude = [], orgDomains = [] }) {
    if (!colleagues || !colleagues.size) return [];
    const skip = new Set([selfHash, ...exclude.map(n => E.colleagueNameHash(n))].filter(Boolean));
    const quoting = (after) => /^[\s"']*(?:<|\()?\s*[A-Za-z0-9._%+'-]+@([A-Za-z0-9.-]+)/.test(after) && ownDomain((/@([A-Za-z0-9.-]+)/.exec(after) || [])[1], orgDomains)
        || /^[^\n.!?]{0,80}\bwrote:/i.test(after);
    for (const part of [String(subject || ''), String(text || '').slice(0, 30000)]) {
        const words = [...part.matchAll(/[\p{L}][\p{L}'’-]*/gu)];
        for (let i = 0; i < words.length - 1; i++) {
            if (!/^\p{Lu}/u.test(words[i][0]) || !/^\p{Lu}/u.test(words[i + 1][0])) continue;
            if (i > 0 && GREETINGS.has(words[i - 1][0].toLowerCase())) continue;
            for (const n of [2, 3]) {
                if (i + n > words.length || !words.slice(i, i + n).every(w => /^\p{Lu}/u.test(w[0]))) continue;
                const h = E.colleagueNameHash(words.slice(i, i + n).map(w => w[0]).join(' '));
                const last = words[i + n - 1];
                if (h && colleagues.has(h) && !skip.has(h) && !quoting(part.slice(last.index + last[0].length, last.index + last[0].length + 160))) {
                    return [{ weight: 2, kind: 'colleague-named-outside', text: 'It names someone in your organization as the one it comes from or asks for it, but it was shared from outside: accounts taken over at other organizations send such shares.' }];
                }
            }
        }
    }
    return [];
}

// An outside share whose text asks to sign in, verify an account or confirm details (payroll, direct
// deposit, a password) to see it: a shared document doesn't need that, the platform signs people in itself.
// The lure of these campaigns. 1, on top of what the request check (highRiskRequestSigns) finds.
const SHARE_LURE = /\b(?:sign|log)[\s-]?in\b|\bverify\s+(?:your|the)\s+(?:account|identity|email|details|information|mailbox)\b|\bconfirm\s+(?:your\s+)?(?:account|identity|details|information|credentials|direct\s+deposit|payroll|password|bank(?:ing)?\s+details)\b|\b(?:enter|provide|update)\s+(?:your\s+)?(?:password|credentials|login|direct\s+deposit|banking|bank\s+details)\b|\bre-?authenticate\b|\bvalidate\s+(?:your\s+)?(?:account|mailbox|email)\b/i;
function shareLureSigns(text) {
    return SHARE_LURE.test(String(text || '').slice(0, 30000))
        ? [{ weight: 1, kind: 'share-lure', text: 'It was shared from outside and asks you to sign in, verify an account or confirm details to see it: a shared document doesn\'t need that.' }] : [];
}

// (0.6.288) An outside share of a document named as pay business ("PAYROLL NOTICE", "Salary adjustment 2027", "W-2"): the
// lure of the campaigns that take over a school's account elsewhere and share a document with another district's staff.
// Pay and payroll documents come from one's own organization, not from another's account. 1.5; with the reader's
// organization's name or its initials in the title as well ("… NOTICE:MSD" for Maple School District), 1 more: the document
// pretends to be the reader's own organization's, shared by an outsider. Only the shared item's title (the subject's quoted
// name, or the notice's "shared an item with you" line): what the sharer typed elsewhere is the other checks'.
const PAY_TITLE = /\b(?:pay ?roll|pay(?:check|stub|slip)s?|pay (?:stubs?|slips?|statements?|increases?|raises?|rises?|adjustments?|changes?|notices?|updates?|schedules?|rates?|cuts?)|salar(?:y|ies)|bonus(?:es)?|direct deposits?|w-?2s?|w-?4|1099s?|wages?|compensation|retro(?:active)? pay|stipends?|benefits? (?:updates?|enrollments?|notices?|statements?|changes?)|(?:hr|human resources) (?:notices?|updates?|documents?|memos?))\b/i;
function shareTitleOf(subject, bodyText) {
    const s = String(subject || '');
    const q = s.match(/(?:shared with you|invited you to (?:view|edit|comment on)[^:"“]*|shared (?:a |an )?(?:document|file|folder|item|spreadsheet|presentation|form)[^:"“]*)[:\s]*["“]([^"”]{1,200})["”]/i) || s.match(/^[^"“]*(?:shared|invitation)[^"“]*["“]([^"”]{1,200})["”]/i);
    if (q) return q[1].trim();
    const b = String(bodyText || '').slice(0, 2000).match(/shared (?:an item|a document|a file|a folder) with you:?\s*\n+\s*([^\n]{1,200})/i);
    return b ? b[1].trim() : '';
}
// The organization's initials as a school system writes them (MSD, MCSD, MCPS, MISD, MUSD for Maple): the first letter of
// the first word of one of its domains, then up to 3 more letters, ending in SD, CS or PS; not the sharer's own initial.
function claimsOrgInitials(E, title, orgDomains, sharerAddress) {
    const label = (d) => String((E && E.registrableDomain && E.registrableDomain(d)) || d || '').toLowerCase().split('.')[0];
    const initials = new Set((orgDomains || []).map(d => label(d).replace(/[^a-z]/g, '')[0]).filter(Boolean));
    const own = label(String(sharerAddress || '').toLowerCase().replace(/^.*@/, '')).replace(/[^a-z]/g, '')[0] || '';
    return (String(title).match(/\b[A-Z]{2,6}\b/g) || []).some(t => /^[A-Z]{1,4}(?:SD|CS|PS)$/.test(t) && initials.has(t[0].toLowerCase()) && t[0].toLowerCase() !== own);
}
function sharePayTitleSigns(E, { subject, bodyText, orgDomains = [], sharerAddress = '', claimsOrgName = null } = {}) {
    const title = shareTitleOf(subject, bodyText);
    if (!title || !PAY_TITLE.test(title)) return [];
    const out = [{ weight: 1.5, kind: 'share-pay-title', text: 'It shares a document named as pay or payroll business from outside your organization: pay notices come from your own organization, not from another\'s account.' }];
    if (claimsOrgInitials(E, title, orgDomains, sharerAddress) || (claimsOrgName && claimsOrgName(title, orgDomains)))
        out.push({ weight: 1, kind: 'share-title-org', text: 'The shared document is named as your own organization\'s (its name or initials), but it was shared from another organization\'s account.' });
    return out;
}

// It was shared with many of the organization's people within the hour by the same outside account
// (pipeline.js counts them: store.shareReach): the usual sign of an account taken over elsewhere.
const MASS_SHARE = 10;
function massShareSigns(reach) {
    return reach >= MASS_SHARE ? [{ weight: 2, kind: 'mass-share', text: `The same outside account sent this to ${reach} of your people within the hour.` }] : [];
}

// (0.6.124) A platform's own notification domain (classroom.google.com, docusign.net…): it sends every organization's
// notifications, so Spam senders never holds it (one Spam answer on a Classroom notification sent all of them to Spam).
const isPlatformDomain = (d) => { const x = String(d || '').toLowerCase().replace(/^.*@/, ''); return !!x && PLATFORMS.some(p => x === p.domain || x.endsWith(`.${p.domain}`)); };

module.exports = { sharePayTitleSigns, shareTitleOf, claimsOrgInitials, PAY_TITLE, googleSentShare, isPlatformDomain, classroomInviteSigns, classroomPersonInside, googleShareInside, identityClaimed, platformClaim, platformClaimSigns, platformNotification, shareSource, relaySigns, colleagueMentionSigns, shareLureSigns, massShareSigns, isShareLink, MASS_SHARE, PLATFORMS };
