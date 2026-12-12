'use strict';
// (0.6.235) Three lures whose links look harmless to every link check, because the reader does the harmful part themselves:
//   1. "Paste this command" (ClickFix): the email tells the reader to press Windows+R (or open PowerShell or Terminal),
//      paste (Ctrl+V) and press Enter, "to verify you are human" or "to fix an error". What is pasted is a command that
//      downloads and runs malware. Genuine mail asks you to type a short address at most, never to paste a command to
//      verify yourself. Outside: 5 with a command written in it or a verify/fix lure; inside: shown at 0.
//   2. Device-code sign-in: "go to microsoft.com/devicelogin and enter code ABCD-EFGH". The address is Microsoft's or
//      Google's own, so link checks pass, and the code signs the attacker's device in as the reader. No company emails
//      such a code: the code is shown on the device being signed in. Outside: 5 with a code written next to it, 3 with only
//      the address and the word code (not "the code shown on your TV": a TV app's own help); inside: shown at 0.
//   3. App-consent links: a Microsoft or Google sign-in link that asks the reader to let an app read their mail or files
//      (an OAuth authorize link with a client_id and mail, file or offline scopes, or an admin-consent link). Granting it
//      gives the app lasting access, without the password. Outside: 3 (5 when Gmail couldn't confirm the sender); never
//      from Microsoft's or Google's own verified mail (their admin-consent requests); inside: shown at 0.
// Inside mail weighs 0 here (an IT colleague's instructions can read alike), and the service's taken-over account alert
// (pipeline.js watchInsideAccount) tells the admins. Every pattern is a judgment about text and addresses: nothing is run,
// opened or looked up.

// 1. The steps: open the Run box or a command line, then paste.
const RUN_STEP_RE = /(?:\b(?:win(?:dows)?(?:\s*(?:key|logo key|button))?|⊞)\s*(?:\+|and|&)\s*(?:the\s+)?(?:letter\s+)?["“']?[rx]["”']?\b|\brun (?:dialog|box|window|prompt)\b|\b(?:open|launch|start)\s+(?:(?:a|the|windows)\s+)?(?:power\s?shell|terminal|command prompt|cmd)\b|\b(?:cmd|command)\s*\+\s*space\b)/i;
const PASTE_STEP_RE = /\b(?:ctrl|control|cmd|command|⌘)\s*(?:\+|and)\s*["“']?v\b|\bpaste\b/i;
// A command that downloads or runs something.
const COMMAND_RE = /\b(?:power\s?shell(?:\.exe)?\s+-|pwsh\b|mshta(?:\.exe)?\b|cmd(?:\.exe)?\s+\/[ck]\b|iex\s*[(\s]|invoke-(?:expression|webrequest|restmethod)\b|\biwr\s+http|\birm\s+http|bitsadmin\b|certutil(?:\.exe)?\s+-urlcache|curl\s+[^\n|]{0,200}\|\s*(?:ba|z)?sh\b|wget\s+[^\n|]{0,200}\|\s*(?:ba|z)?sh\b|msiexec(?:\.exe)?\s+\/[iq]\S*\s+https?:|rundll32(?:\.exe)?\s|regsvr32(?:\.exe)?\s+\/s|frombase64string|osascript\s+-e)|(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{24,}/i;
// Why it says to do it: prove you are human, fix an error, finish a verification or an update.
const LURE_RE = /\b(?:verify (?:you are|you're|that you are) (?:a )?human|human verification|not a robot|captcha|verification (?:step|steps|process|code|required)|verify your (?:identity|session|device|browser)|to (?:fix|resolve|repair) (?:the |this )?(?:error|issue|problem)|fix (?:it|the issue|the error)|(?:browser|driver|font|plugin|security) update|update (?:your|the) (?:browser|driver|font)|cloudflare|to (?:view|open|access|download) (?:the |your )?(?:document|file|invoice|message|attachment))\b/i;

function pasteCommandSigns(o = {}) {
    if (o.relay) return [];
    const text = [o.subject, o.bodyText, o.attachmentText, o.pictureText].map(s => String(s || '').slice(0, 30000)).join('\n');
    if (!RUN_STEP_RE.test(text) || !PASTE_STEP_RE.test(text)) return [];
    const command = COMMAND_RE.test(text), lure = LURE_RE.test(text);
    if (!command && !lure) return [];
    const what = command ? 'and gives a command that downloads or runs a program' : 'to verify you or to fix an error';
    if (o.inside) return [{ weight: 0, kind: 'paste-command', text: `From one of your own accounts, it tells the reader to open the Run box or a command line and paste something, ${what}: the "paste this command" lure (ClickFix). Shown, not counted, from inside; the admins are alerted when it looks like a taken-over account.` }];
    return [{ weight: 5, kind: 'paste-command', text: `It tells you to open the Run box or a command line (Windows+R, PowerShell, Terminal) and paste something, ${what}. This is the "paste this command" lure (ClickFix): what you paste downloads malware. No real check or fix ever asks this; don't do it.` }];
}

// 2. Device sign-in addresses, and a code to enter.
const DEVICE_URL_RE = /(?:^|[^a-z0-9.-])(?:https?:\/\/)?(?:www\.)?(microsoft\.com\/devicelogin|aka\.ms\/devicelogin|login\.microsoftonline\.com\/(?:common|organizations|consumers|[a-z0-9.-]+)\/oauth2\/deviceauth|login\.microsoft\.com\/device|google\.com\/device|accounts\.google\.com\/o\/oauth2\/device|github\.com\/login\/device)\b/i;
// A device code: Microsoft's 8-9 letters and digits, Google's ABC-DEF-GHI, GitHub's ABCD-1234.
const DEVICE_CODE_RE = /\b(?:code|passcode|pin)\b[^\n]{0,60}?\b(?:[A-Z0-9]{3,5}(?:-[A-Z0-9]{3,5}){1,2}|(?=[A-Z0-9]{8,9}\b)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{8,9})\b|\b(?:[A-Z0-9]{3,5}(?:-[A-Z0-9]{3,5}){1,2}|(?=[A-Z0-9]{8,9}\b)(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]{8,9})\b[^\n]{0,40}?\b(?:code|passcode)\b/;
// A streaming or TV app's own help ("enter the code shown on your TV"): the code is on the reader's own screen.
const OWN_SCREEN_RE = /\b(?:shown|displayed|appears?|that appears|you see)\b[^\n]{0,30}\b(?:on|in) (?:your|the) (?:tv|television|screen|device|console|app)\b|\bon your (?:tv|television|console)\b/i;

function deviceCodeSigns(o = {}) {
    if (o.relay) return [];
    const text = [o.subject, o.bodyText, o.attachmentText, o.pictureText].map(s => String(s || '').slice(0, 30000)).join('\n');
    const urls = (o.urls || []).map(String);
    const hit = urls.map(u => u.match(DEVICE_URL_RE)).find(Boolean) || text.match(DEVICE_URL_RE);
    if (!hit) return [];
    const where = hit[1].split('/')[0].toLowerCase();
    const code = DEVICE_CODE_RE.test(text);
    if (!code && (!/\bcode\b/i.test(text) || OWN_SCREEN_RE.test(text))) return [];
    if (o.inside) return [{ weight: 0, kind: 'device-code', text: `From one of your own accounts, it sends the reader to ${where}'s device sign-in page with a code to enter: the device-code sign-in lure. Shown, not counted, from inside; the admins are alerted when it looks like a taken-over account.` }];
    return [{ weight: code ? 5 : 3, kind: 'device-code', text: `It sends you to ${where}'s device sign-in page${code ? ' with a code to enter' : ' to enter a code'}. That page is real, but entering a code someone emailed you signs THEIR device in as you, with no password needed. No company emails such a code; don't enter it.` }];
}

// 3. App-consent links.
const CONSENT_HOSTS = /^(?:login\.microsoftonline\.com|login\.microsoft\.com|login\.windows\.net|login\.live\.com|accounts\.google\.com)$/;
const MAIL_SCOPE_RE = /(?:^|[\s,+/.])(?:mail\.\w+|mailboxsettings\.\w+|files\.\w+|sites\.\w+|user\.readwrite\w*|contacts\.\w+|calendars\.readwrite\w*|offline_access|full_access_as_user|ews\.accessasuser\.all|imap\.accessasuser\.all|https:\/\/mail\.google\.com\/?|https:\/\/www\.googleapis\.com\/auth\/(?:gmail|drive|contacts)[\w.]*|\.default)(?=$|[\s,+&])/i;
const OWN_SENDERS = ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'azure.com', 'google.com', 'accounts.google.com'];

function consentProblem(url) {
    let u;
    try { u = new URL(url); } catch (e) { return null; }
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (!CONSENT_HOSTS.test(host)) return null;
    const path = u.pathname.toLowerCase();
    if (/\/adminconsent\b/.test(path)) return { host, admin: true };
    const authorize = /\/oauth2(?:\/v2\.0)?\/authorize\b|\/o\/oauth2(?:\/v2)?\/auth\b|\/oauth20_authorize\.srf\b/.test(path);
    if (!authorize || !u.searchParams.get('client_id')) return null;
    const scope = decodeURIComponent(`${u.searchParams.get('scope') || ''} ${u.searchParams.get('resource') || ''}`).replace(/\+/g, ' ');
    if (MAIL_SCOPE_RE.test(` ${scope} `) || /consent/i.test(u.searchParams.get('prompt') || '')) return { host, admin: false };
    return null;
}

function appConsentSigns(o = {}) {
    if (o.relay) return [];
    const found = (o.urls || []).map(consentProblem).find(Boolean);
    if (!found) return [];
    const domain = String(o.senderAddress || '').toLowerCase().split('@')[1] || '';
    if (o.verified && OWN_SENDERS.some(d => domain === d || domain.endsWith(`.${d}`))) return [];
    const who = /google/.test(found.host) ? 'Google' : 'Microsoft';
    const asks = found.admin ? 'to approve an app for your whole organization' : 'to let an app read your mail or files';
    if (o.inside) return [{ weight: 0, kind: 'app-consent', text: `From one of your own accounts, it links to ${who}'s consent page ${asks}. Shown, not counted, from inside; the admins are alerted when it looks like a taken-over account.` }];
    return [{ weight: o.verified ? 3 : 5, kind: 'app-consent', text: `A link opens ${who}'s real consent page ${asks}${o.verified ? '' : ' (and Gmail couldn\'t confirm the sender)'}. Approving it gives that app lasting access to your account without your password: a way attackers keep reading mail after a password change. Approve apps only from inside the app you meant to use, never from an email.` }];
}

// The signs an inside email can carry that make the takeover alert (pipeline.js watchInsideAccount).
const TAKEOVER_KINDS = new Set(['paste-command', 'device-code', 'app-consent', 'inside-request-outside-link']);

module.exports = { pasteCommandSigns, deviceCodeSigns, appConsentSigns, consentProblem, TAKEOVER_KINDS, RUN_STEP_RE, PASTE_STEP_RE, COMMAND_RE, LURE_RE, DEVICE_URL_RE, DEVICE_CODE_RE };
