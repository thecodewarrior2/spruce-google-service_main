# How every email is judged: phishing, spam or safe

Two independent readers look at each email: the **rule checks**, which score what they can prove, and the **AI model**,
which reads the email the way a person would. A fixed policy (`src/policy.js` `decide`, then `src/pipeline.js` `judge`)
turns their findings into one outcome, and the answers people give in Review teach it over time. This page is the
overview to show colleagues; `docs/ARCHITECTURE.md` has the details. Every example here is made up.

## The decision map

Each question is asked in order. The first "yes" decides the outcome; every "no" falls through to the next question.
Both kinds of checks run on every email before the first question about the outcome.

![Decision map: an email arrives; phishing-training mail is let through; the rule checks and the AI score it; then in order: a confirmed Trusted sender is left alone, a move rule moves it as phishing, a spam rule moves it as spam, a suspicious sign keeps it in the Inbox for Review, confirmed marketing goes to Review's Promotional list, and anything else is safe.](images/decision-map.svg)

Thresholds as shipped: rule points 3 = suspicious, 5 = move. The AI lines are set in Settings → Policy (suspicious from
65%, move from 90% by default). Mail from inside your organization is never moved on the AI score alone.

| Outcome | What happens | When |
|---|---|---|
| **Phishing** | Moved to the Spam folder (monitor mode: recorded as "would move") | Rule points 5 or more, or the AI's phishing score at the move line for an outside sender, or a Skip review sign you chose |
| **Spam** | Moved to the Spam folder as spam | A sender on Spam senders (its verified mail; or, added with "Add it anyway" since 0.6.129, its mail Gmail couldn't confirm), padded list mail, or the AI's spam score at the move line from a sender Gmail couldn't confirm; never mail from inside |
| **Adult** (0.6.158) | Moved to the Spam folder (monitor mode: "would move"): adult content as spam, sextortion as phishing; from inside, only listed in Review | Explicit sexual wording or an adult site's promotion (one explicit phrase, or two weaker terms together), or sextortion (a claimed compromising recording, a payment demand and a deadline or threat), from outside: whether or not Gmail confirmed the sender, promotional or not. Health, sex-education, support and safety wording never counts |
| **Suspicious** | Stays in the Inbox, listed in Review; looked at again an hour and a day later. (0.6.258) The dashboard tags it **Unknown**, not Phishing, until it is answered, and says when the AI and the rules disagree | Rule points 3 or more, or the AI at the suspicious line (under the move line) |
| **Promotional** | Never moved; Review → Promotional, one answer per company (a company answered Spam: its later promotional mail goes to Spam, 0.6.90) | Marketing from a sender Gmail confirmed (Gmail's Promotions tab, or a signed one-click unsubscribe) |
| **Safe** | Left alone; nothing is recorded about an ordinary safe email | Nothing to act on, or a sender on Trusted senders that Gmail confirms (DMARC) and the 30-day check hasn't suspended |

(0.6.130) A **DMARC exception** isn't an outcome: for one exact address an admin made an exception for, an email that
carries the DKIM signature or SPF domain the exception was pinned to counts as verified, then is judged as above. A forged
copy without that proof is judged as unverified.

(0.6.200) **Forwarded inside your organization:** an outside email that passed DMARC when it first reached one of your
mailboxes, then was copied on to another of your people by that mailbox's automatic forwarding or a rule (and changed on the
way, as a compliance rule's "[EXTERNAL]" before the subject does), fails DMARC on the copy: Google's server isn't the sender's
(SPF) and the change breaks its signature (DKIM). Gmail keeps the first result, sealed by Google (ARC), and that is what counts
then: only when the last forwarding was by one of your own domains and the sealed result just before is Google's own and
says DMARC passed for the same From domain. The email's page says so, with what Gmail wrote on the copy.
(0.6.274) The same holds for an email a **mailing list** re-sent (Google Groups: it carries List-Id and Sender), for
example a neighbouring district's announcements group: Google's sealed result from before the list, saying DMARC passed for
the same From domain, counts. A list whose earlier result failed, or one sealed by anyone but Google, changes nothing.

(0.6.273) **A company's usual DMARC failure:** a company whose DMARC only watches (`p=none`) and whose mail service signs
for its own domain fails DMARC on every email, the same way. After 5 clean emails on 2 different days failing that way
(SPF and DKIM passing for the same mail service, not a shared one such as SendGrid or Amazon SES), the failure counts 1
instead of 3, and the sign says so. Anyone sending in its name from elsewhere still gets 3. It is dropped when the company
fixes its DMARC (mail through that service passes), makes it stricter or removes it, after 60 days without such an email,
or when an admin answers Phishing on one of its emails. (0.6.289) **Mark safe on one such email** makes the failure its habit
at once, without waiting for the 5 clean emails (a Phishing answer about the sender that stands still blocks it; Undo takes
it back). An email that fails DMARC gives its sender no standing: only this habit is learned from it.

(0.6.275) **Tricks the other checks let through:** measured on a district's mailbox and on published phishing, the checks
missed phishing that links to a page anyone can put up (a site builder, cloud storage, a form service) with sign-in or
document wording, carries the reader's own address in its link, sends replies to a free-mail account, puts a department's
name ("Payroll Department") on a personal account, or reads like an IT notice or a job offer from outside. Each now counts
2 or 3 (see SIGNALS.md), never for mail from inside or a platform's own notification. Which of them fired is recorded for
the AI's next input format; the current model's input is unchanged.
(0.6.291) A renewal notice for a registration the government keeps for free (SAM.gov and its UEI or CAGE code, Grants.gov,
a state's annual report, labor-law posters) from a firm that isn't the agency and links to its own site counts 3, or 4 when
it says it is an independent firm or charges a fee: with "outside" and "first-time" that moves it, and a firm that writes
again is still moved (1 + 4).
(0.6.290) Replayed against published phishing collections with the reader's own mailbox, three more: IT-desk wording the
notice check didn't know ("upgrade your mail quota", "contact the IT service desk", and the same notices in Spanish,
Portuguese, French, German, Russian and Chinese); an account, membership or payment problem written in Spanish, Portuguese,
French, German or Italian, which the AI scores near 0 (2, with a link elsewhere, from a first-time, unconfirmed or free-mail
sender); and the reader's own address in the subject from an unconfirmed sender or free mail (1).
(0.6.284) Checked against the kinds of phishing seen in 2025-2026, four more: a virus or "protection expired" warning with a
link (scareware), the organization's own name on a stranger's domain writing for the first time (a cloned notice), a calendar
invitation's sign-in link, and a macro document asking to be enabled, each only from a sender writing for the first time,
unconfirmed or on free mail; archives other than zip (RAR, 7-Zip) and what is inside them; and look-alikes of Microsoft's
sign-in domains (`rnicrosoftonline`, `sharepolnt`). On a district's 44,851 emails replayed, they changed no verdict.

## What the rule checks look at

Each check that finds something adds points, and the email's total decides as shown on the map. A few signs need
nothing else: a link on a phishing list or an imitated brand is enough to move an email on its own.

- **Your Google Workspace directory:** every 12 hours the service reads the staff names in your directory (Admin SDK)
  and turns them at once into one-way hashes; no list of names is kept. An outside address using a staff member's name
  ("the superintendent" writing from a free-mail account) counts 3 points on its own, enough to make it suspicious, and
  the AI is told the name claims to be a colleague. Your own name in your own mail never counts. (0.6.109) Nor does your own
  name on a personal email account Gmail verified, writing to you (staff send themselves files and pictures from home):
  the AI still reads it, but the checks alone never move it; at most it is left for review as suspicious. Only a link on
  a phishing list or blocked, or a sender on a list, still moves it. (0.6.127) The same for a file you share with
  yourself from a personal account (a file shared under your own name: Google Drive, Docs, Sheets, Slides, Forms,
  Dropbox, OneDrive, Box; since 0.6.128 not a signature request or a calendar invitation), and for your name with a
  middle name or second surname left out. (0.6.128) When you have written to that personal account from your school
  mailbox (your Sent mail), it is proven yours: the AI's score alone doesn't even leave it for review; the rules' own
  signs still do. (0.6.110) Your own name on a personal account whose
  sender checks failed (DMARC failed, or neither DMARC, SPF nor DKIM passed) is the opposite: someone else wrote that From
  line. It counts 5, enough to flag it on its own, and it is moved like any flagged email.
- (0.6.111) **No link to block:** the "call this number" scam bills you under a well-known company's name (PayPal,
  Norton, Geek Squad, Amazon…) and gives a phone number to cancel or dispute the charge. Such a bill from a personal
  account, or a payment service's invoice whose note says to call about a charge, counts 5; from another company's
  domain, 3 (5 when Gmail couldn't confirm the sender); in an attached document or picture with an all-but-empty email,
  3. A Google Apps Script web app link counts 3. (0.6.182) Not a payment service's own receipt ("Sam paid you $20",
  "You sent", "You received a payment"), from the service's domain with DMARC passing: its footer says "if you don't
  recognize this payment, contact support at <number>", which is the service's own line. Requests and invoices, and
  receipts for less than a dollar (a note slipped into a few cents sent), are still judged.
  (0.6.199) **Whose number it is:** the email's page lists the numbers it gives to call. When every one is a known number
  (built in: a few support lines read from the companies' own sites; or Settings → Sender lists → Known phone numbers, your
  admins' list), the "call this number" signs aren't counted: a real invoice that gives the company's own support line
  isn't a scam. Also known: a toll-free number learned from a safe answer on a "call this number" email from that company's
  own confirmed domain, or (0.6.267) seen in that company's own clean, confirmed mail on 3 different days at least a week
  apart with nothing from it flagged in between, and only in that domain's confirmed mail (never from personal accounts, payment services or
  platforms, mail from inside, or a number the FTC's or FCC's complaints named; local numbers never). Any other number keeps
  them, and a number people named as an unwanted caller in the last 30 days adds 2, or 3 when both lists name it
  (`callback-number-reported`): the FCC's unwanted-call complaints (no key) and the FTC's Do Not Call complaints (with a free
  api.data.gov key; Settings → Threat feeds → Reported numbers). Neither verifies complaints, and people sometimes name a
  real company's number a scammer used, so the number alone never decides.
- (0.6.115) **The picture-only lure:** an email whose message is a dozen picture pieces and no text (filters that read
  text see nothing) counts 2, 3 from a personal account, and the pieces are put back together and read as one picture,
  so its words (a bill, a phone number to call) reach the other checks; a file named after the reader counts 3 from a
  personal account or a sender Gmail couldn't confirm, 1 from a company it confirmed.
- (0.6.235) **Lures whose links pass every link check**, because the reader does the harm themselves (`src/engine/lures.js`):
  - **"Paste this command" (ClickFix):** the email tells you to open the Run box or a command line (Windows+R, PowerShell,
    Terminal) and paste something, with a command that downloads or runs a program, or "to verify you are human" or "to fix
    an error". Counts 5 (`paste-command`). Words in attachments and pictures count too.
  - **Device-code sign-in:** a link or address to Microsoft's or Google's device sign-in page (microsoft.com/devicelogin,
    google.com/device, GitHub's) with a code written next to it counts 5, with only the word "code" 3 (`device-code`). The
    page is real; the code signs the attacker's device in as you. Not a TV or streaming app's own help ("the code shown on
    your TV").
  - **App-consent links:** a Microsoft or Google sign-in link asking you to let an app read your mail or files (mail,
    file or offline scopes, or an admin-consent link) counts 3, 5 when Gmail couldn't confirm the sender (`app-consent`).
    Never Microsoft's or Google's own confirmed mail.
  - From one of your own accounts, all three are shown at 0 (an IT colleague's instructions can read alike), and the
    admins get the **taken-over account alert** (`account-takeover`, docs/ALERTS.md): at once for these, and for the
    request with an unknown link below once it reached 3 of your mailboxes in a day. Nothing is moved for it.
- (0.6.237) **Shopping and delivery scams** (`src/engine/commerce.js`), 0.5 each, from outside only (never from your own
  accounts or a forwarded copy). Small on purpose: each adds to the other signs and decides nothing alone.
  - **A new storefront** (`new-storefront`): a link (not hidden or quoted) to a domain registered in the last 90 days, as
    the site-age check found it, that is on a shop-like ending (.shop, .store, .top, .online, .site, .xyz…) or is a shop
    page (/products/, /collections/, /cart, /checkout), in an email with sale or urgency wording (50–99% off, clearance,
    store closing, today only, only N left). Not when the age isn't known, and never a domain among the 100,000 most
    visited sites of the Tranco list (tranco-list.eu: a research ranking averaged over 30 days from several sources,
    downloaded once a day by the hourly job, no key; `src/intel/tranco.js`).
  - **A delivery that isn't the carrier's** (`delivery-mismatch`): delivery wording (a package held or undeliverable, a
    failed delivery, a redelivery, an address to update) or a package you didn't order (brushing), naming UPS, USPS, FedEx,
    DHL, Amazon or Walmart, asking for a fee or a card (or, brushing, offering the package), when the sender isn't that
    company and none of the links go to its site. A store's shipping note with the carrier's tracking link doesn't count.
  - **A tracking number that can't be real** (`tracking-number-invalid`): a UPS number (1Z…) or a USPS one (22 digits, or
    the international two letters, nine digits, US) whose check digit is wrong, in an email that names that carrier. Every
    real number passes its carrier's published check. FedEx's numbers are not checked (too many formats).
- (0.6.221) **A taken-over staff account** is quiet to most checks (Gmail confirms it; the AI reads staff mail only when
  "AI reads staff email" is on). Staff mail asking for a password, a code, bank details, gift cards, a wire or remote
  access with a link to an unknown outside site counts 1 (`inside-request-outside-link`), suspicious with one more sign.
  Mark safe on a staff-name email covers only that name. An outside email whose own text is under 200 characters has its
  attached pictures read for words.
- (0.6.220) **Words disguised from filters** don't hide from the keyword checks: they read the text with invisible
  characters taken out and words mixing Latin with Cyrillic or Greek look-alike letters read as Latin, phone numbers also
  without separators or with long dashes, and a long email's middle (which the AI doesn't read) up to 200,000 characters.
  Disguised words and a lot of hidden text are noted at 0 (measured first). Bold "math" letters count 1, once.
- (0.6.113) **Google Classroom invitations** are judged by Settings → Google Classroom: your teacher groups, student
  groups and allowed Classroom domains. An invitation from your own domains' account that isn't a teacher's (a student's
  class) counts 3; (0.6.116) from one of your own domains left off the allowed list, once any of yours is on it (a
  students-only domain), 3; from another organization that isn't allowed, 3 (5 when it is sent to a student); one that shows only
  a name that isn't a teacher's, 3. From a personal account, 5, as before. Nothing but Classroom's invitations is judged
  by these settings. (0.6.121) A Classroom notification about someone in your teacher or student groups (a late
  submission, a comment, a post), or from an account of an allowed domain of yours, counts as your organization's: the
  AI is told so, and its score alone doesn't move it (it can still make it suspicious). Every check still reads it; an
  invitation that shows only a name never counts as yours. (0.6.124) It is inside mail in every way: with "AI reads staff
  email" off (the default) the AI doesn't read it, as it doesn't read staff mail (its sign-in links through Google's account
  chooser and a colleague's name on Google's address read like phishing to the AI), and neither the spam signs nor Skip
  review move it. Who may run a class (an allowed domain of yours, a teacher) is asked of an invitation only: a late
  submission showing a student's own account at a students-only domain is a student of yours. A name counts only from your
  groups, never the whole directory: a class run from a personal account posts under its owner's real name. A Classroom
  email showing a personal account (a student's own Gmail class, a stranger inviting staff to join theirs) is 5 and never
  inside, so the AI reads it. (0.6.136) A Google share or notification (Drive, Docs, Sheets, Slides, Forms, Calendar) sent
  by one of your people counts as your organization's in the same way: Gmail confirmed Google sent it (DMARC), and the
  account Google names in it (its Reply-To, or "Name (address)" in its text) is of your domains and, when the directory is
  known, one of its accounts. A Google Meet call invitation names the caller only by an address in the sender's name,
  which any account could choose: it counts only when your directory has that account. A Docs, Sheets or Slides comment
  notification shows only the person's name: it counts when the name is in your directory (an outside account shown in
  its text never does). The AI doesn't read it by default and isn't told "a colleague's name on an outside address";
  its score, the spam signs and Skip review never move it alone, and every rule check still reads it. A share from a
  personal account or another organization is judged as before. (0.6.218) Only the Reply-To Google sets is Google's own
  word: when the person is known only from the notification's text (where the sharer's own words are: a comment, a note,
  the document's title) or from the account's name (a Meet caller's address, a commenter's or a Classroom student's
  name), it is still inside for the policy, but the AI reads it, so a high score leaves it for review (never moved by the
  AI alone). Every "Name (address)" in the text is read: one naming an outside account wins over one claiming yours, and
  two different addresses of yours for one name count as none. (0.6.94) Inside too: a staff
  account signing with another staff member's name ("Jordan Exampleton" writing from sam.testwood@) counts 3, unless an admin allowed that
  account (Safe (false alarm): a school system or shared account that signs as staff). (0.6.114) The account owner's own name
  shortened (a middle name or a second surname left out) is her own, even when it is another staff member's full name. The directory also says
  which mailboxes are watched (Settings → Mailboxes).
- **Sender:** Gmail's DMARC, SPF and DKIM results, forged or spam-flagged headers, a forged Message-ID (one claiming Gmail, Outlook, Yahoo or AOL, iCloud, Zoho, Proton,
  GMX or web.de, Yandex, Mail.ru, Fastmail or Xfinity with no sign of that provider; not counted on mailing-list or resent
  mail, 0.6.93), a Message-ID
  Gmail had to write itself because the sending program gave none or a broken one (half a point, outside mail only, 0.6.91),
  and a "RE:" that answers nothing in the mailbox (a fake reply chain).
- **Route** (0.6.145): only Gmail's own record of the server that handed the email over is read (every earlier "Received"
  line was written by servers the sender chose). (0.6.218) Mail from your own domains gets the signature checks below too
  (only the measured route signs are left off it): a staff email re-sent from outside with text added, or a new Subject or
  Reply-To, isn't staff mail. Counted: when the sender check passed only through the sender's DKIM
  signature, text after the signature's length limit (`l=`; 0.6.180: or a picture, link or form there), two copies of one
  signature, one changed (0.6.180: `dkim-copied`, 3; (0.6.213) not one header repeated exactly, every tag the same, as
  Microsoft 365 does when mail passes through it twice, nor when another of the sender's signatures, no copy of any, passed
  on its own; SPF alone never clears it), or a Subject or Reply-To the signature doesn't cover: anyone
  on the way could have written those, so the sender isn't counted as confirmed (3 points; 2 for the subject alone; (0.6.169)
  the unsigned Subject or Reply-To is shown but no longer counted: on answered mail it was always genuine. The sender is still
  not counted as confirmed). An
  unsigned Reply-To counts only when it points outside the sender's organization (0.6.147): one at the sender's own domain
  sends replies to the sender whoever wrote it. (0.6.223) Nor when it is the only Reply-To and sits in the sender's own
  block of headers, below its signature (Microsoft 365's signature never covers Reply-To, so genuine senders with a help
  desk or CRM Reply-To lost "confirmed"): the sender stays confirmed, with a note at weight 0
  (`dkim-reply-to-sender-block`). Not for a sender on Trusted senders (a replayed email would skip every check) or your
  own domains (inside status): those stay unconfirmed, as before.
  Measured, not counted yet (weight 0, shown on the email and in Health → Model health, Signs on false alarms): a
  delivering server that isn't the sender's and isn't in its SPF list; a signed email addressed to someone else and
  delivered by a server that isn't the signer's (a genuine signed email re-sent to others, "DKIM replay"; a forward looks
  the same); a signature made days before it arrived; and the delivering server on Spamhaus's IP lists (ZEN) or domain list
  (DBL), the phishing lists, or ThreatFox's or Lumu's server addresses. They get weights once reviews show which ones
  find phishing rather than false alarms: (0.6.160) Health → Proposed weights shows what your answers say they should be.
- **Mail-service tracker links** (0.6.219, with Settings → Policy → Follow links on All links): a link whose text shows
  another site but goes through the click tracker of the mail service that sent the email was only a warning (1),
  because where it leads isn't known until it's clicked. Up to 2 such links an email are now followed, and the link is
  judged by where it ends: not flagged when that is the site its text shows, dangerous otherwise (a hijacked mailing
  account's lure). The service counts the request as the reader's click. Short links only or off: a warning, as before.
- **Landing pages** (0.6.161, Settings → Policy → Landing page, off by default, with Follow links on): the page a
  followed link ends on is read once as text (never run; 0.6.171: for at most 0.3 s, so a page nested thousands of tags deep
  is judged on what was read by then) for a password field, a sign-in form sending what is typed to
  another site, and the brand it names. Measured, not counted yet (weight 0, shown on the email and in Health → Model
  health, Signs on false alarms): a password field under a brand's name on a site that isn't the brand's
  (`landing-password-not-brand`), and a sign-in page whose form sends to another site (`landing-signin-form-elsewhere`).
  (0.6.235) Also measured at 0: a "paste this command" page, which copies a command to the clipboard or tells the reader to
  paste one into the Run box (`landing-paste-command`), and a CAPTCHA in front of a page that isn't a brand's own
  (Cloudflare Turnstile, reCAPTCHA, hCaptcha, "verify you are human": `landing-captcha`), as phishing kits use to hide the
  real page from automatic checks.
  (0.6.163) Most phishing sign-in pages have an address with login, sign-in, verify or auth in it, which Follow links never
  follows (a one-time link could be used up). The landing reader may read such an address anyway, read-only: only when
  those words are the one reason it was refused, with its query string and `#` part removed (where a one-time code
  travels), and never when its path still looks like it carries one (a long random segment, a JWT, a reset, magic, token,
  one-time, confirm, unsubscribe, activate, invite or approve word, an OAuth callback with an id). One request, no redirect
  followed. The email's page says "read without its query, as a sign-in address". Still weight 0: no verdict changes.
- **The sender's mail records** (0.6.162, always, for outside mail; never Trusted senders or mail from inside): two public DNS
  lookups about the sender's domain, kept a day. Measured, not counted yet (weight 0): the sender's domain, or the Reply-To
  domain when it differs, can't receive mail: no mail servers (MX) and no address, or a "null MX" saying it accepts none
  (`sender-no-mx`; a domain that doesn't exist at all has its own counted sign already); and, for a sender Gmail confirmed
  (DMARC passed), a brand's logo record: its domain publishes a BIMI logo naming a mark certificate (`a=`; 0.6.181: not checked, so
  shown as named, not verified) and enforces
  DMARC (p=quarantine or p=reject on all failing mail, not in testing mode; 0.6.183: for a subdomain, its organizational
  domain enforces it too, as BIMI requires) (`bimi-vmc`, evidence toward genuine). Only the DNS records are read:
  the logo and the certificate are never downloaded or checked. Health → Proposed weights shows what your answers say they
  should weigh.
- **Imitation:** a brand's name on an address that isn't the brand's (an address on the brand's own top-level domain, such
  as Microsoft's `teams.mail.microsoft`, is the brand's: 0.6.165; so is one your reviewers confirmed: Brand
  senders), look-alikes of your own domain, which a daily watch finds as soon as they are registered (since 0.6.162, with
  Settings → Policy → Certificate logs on, also from the public certificate logs: a look-alike that got a web certificate;
  it counts exactly as one the DNS watch finds), and (since 0.6.87)
  look-alikes of the companies that mail you: a sender, reply address or link one small change away from a vendor with
  clean mail here (`tallpine-furniture.example` for `tallpinefurniture.example`). A new such domain, or one Gmail couldn't
  confirm, counts 5 points, enough to move it.
  Since 0.6.184 also another **school district's** domain with a digit written for a letter (`0akvaleschools.example` for
  `oakvaleschools.example`; 0 for o, 1 for l or i, 3 for e, 4 for a, 5 for s, 8 for b), which vendor-credit fraud uses to
  borrow a district's name ("kindly add us to your online store as a purchaser"). It is read from the domain itself (the name
  has a school word: schools, school, district, k12, isd, usd, academy), so it needs no list of districts; a district's own
  numbers (`district214`, `usd259`, `ps1schools`, `k12`) don't count. A new such domain, or one Gmail couldn't confirm,
  counts 5; one Gmail confirmed 3 (1 when it is over two years old); 2 more (at most 5) when the email asks for a quote, an
  account, credit or payment details. As a Reply-To: 3 (5 with such an ask).
- **Your Lumu incidents in the headers** (0.6.170, Settings → Threat feeds → Lumu): a domain or server address of one of your own Lumu
  incidents (kept after the incident closes, until an admin removes it) anywhere in the headers: the Reply-To, Return-Path,
  Sender, a DKIM signature's domain, the Message-ID, any server the email passed through (Received lines), the address a
  webmail sender wrote from (X-Originating-IP), List-Unsubscribe. 5 points, enough to move it on its own.
- **Web addresses written, not linked** (0.6.228): an address in the email's text, subject, hidden text, attachments, pictures'
  words or a QR code's text ("type unlock-mailbox.example in your browser", www.…, an https:// address Gmail makes clickable) is
  checked like a link, by every check below: on a list or blocked, it is dangerous like a link (5). A bare domain counts only
  with a real web ending (not invoice.pdf, setup.exe, e.g., or the end of an email address); at most 40 an email. They aren't
  given to the AI as the email's links. A QR code holding an address without https:// is a link too, and one holding a phone
  number, an email address or words has them read with the email by the rules and the AI (Wi-Fi details aren't).
- **Links:** phishing lists downloaded daily, Google Safe Browsing, Cloudflare's malware blocking, Spamhaus, abuse.ch and (since
  0.6.132) the domains of your own Lumu incidents
  when turned on, the site's age, hidden decoy links, and link text that names a different site. A link domain one
  letter from a brand's (`targetq.example` beside target.com) is decided by those lookups (since 0.6.125): an established
  site (two years or more, not blocked or listed, nothing about signing in, the sender verified by Gmail) is another
  company's name, not counted; a new one counts 5.
- **Attachments:** the kinds of files, and the links inside them: QR codes in pictures and links in documents are read and
  checked like any other link. (0.6.189) Every picture shown in the email itself (inline logos, banners) gets a quick look for a QR
  code (its three corner squares, at about a tenth of the full read's work); one found is read in full and its link checked
  like any other. The other pictures are read in full only when the email is only pictures, or turns out suspicious or worse
  (flagged, the rules score 3 or more without the QR code's own small sign, or the AI at 50% or more): the checks then run
  again with them, and that answer is kept. A QR code alone doesn't do that; its link can. Attached files are always read in full.
  (0.6.227) **The QR code's own sign** counts only when where its link leads can't be determined safe: 1 when the link is
  dangerous or its destination isn't known (a new site, an age the registry didn't give, a short link not followed, a page anyone
  can make on a big platform: a form, a shared file, a site, cloud storage); 1 when it leads to a Google Form asking for a
  password, a sign-in code, a user name and sign-in, a Social Security number, a bank account or card number, or a license or
  passport number (read only with Landing page on, which needs Follow links on; unread, a form is "not known": 1, and
  the QR code's sign names it as a Google Form and says why it wasn't read. 0.6.231: forms are really read; before, the reader
  wasn't handed to the checks). (0.6.229) **Such a form counts 3 on its
  own** (`google-form-asks`), whatever leads to it: a link, a web address written in the email, or a QR code; 0 when every link leads to your own domain,
  an allowed link domain, the verified sender's own domain, a well-known site's own page, a Google Form read and asking for none
  of those, or a site clean at Cloudflare and registered a year or more, and 0 for a QR code with no web link (Wi-Fi, text).
  (0.6.191) Settings → Policy → Picture checks, **Full** (`PICTURE_CHECKS=full`): every picture is read in full every time, and
  the words in up to 6 pictures an email are read (OCR) for the scam and request checks, the callback check and the adult
  check; a sign found only in a picture's words says "(in a picture)". The AI is given the words of pictures only where it
  was before (an email that is only pictures, the first 2), so its input doesn't change.
- **(0.6.192) Adult pictures** (Settings → Policy, off by default; `ADULT_PICTURES=on`): a small picture model
  (`src/engine/adult-pictures.js`; the model is TinyPhishLLM's `model/adult-pictures/`, pinned like phish-tiny) looks at up to
  6 pictures an email, shown or attached, at least 100 by 100 pixels. Only its Porn and Hentai answers count, at 90% or
  more; "suggestive" never does. It can be wrong (much bare skin), so **a picture alone never makes an email suspicious**: the
  `adult-picture` sign weighs 0 alone, and 2 when the email's words also say adult content or sextortion (`src/adult.js`).
- **History and shares:** the first email from an address to anyone in your organization counts a little. A Drive or
  DocuSign share is judged by the person who shared it, and one outside account sharing with many of your people within
  an hour raises an alert.

(0.6.160) **The points are set by hand**, in the checks themselves. Health → Proposed weights shows what your admins'
answers say each sign's points should be (a sign mostly on false alarms fewer, one only on phishing more, with the AI score
and the kind of sender taken into account), with an interval, the answers it rests on and the expected effect on held-out
answers. It is a proposal: nothing about how email is judged changes until the maintainer applies new weights in a later
version. (0.6.164) It learns from the answers of the last 90 days by default (Settings → Policy → Answers kept for
Proposed weights, 35 to 365 days), kept as short entries without any of the email's text. (0.6.196) It reads every answer
with today's points (an answer from before a sign's points changed told it the old ones), learns the points where they
decide (the policy moves on the points or on the AI's score, never their sum, so on the answered emails the AI's score
doesn't move alone, without that score beside them), and counts how often each sign is on the mail today's checks leave
alone (the combined score's sample), so that a sign common on ordinary mail isn't raised without the cost being shown.
(0.6.256) An answer whose signs' points today can't be known (judged before checks levels were recorded, by a sign since
changed) is left out rather than guessed. The page shows how many answers each set of checks judged.
(0.6.257) With few answers a sign stays at today's points. The AI's line is learned only from today's model's scores.
A second fit also counts the mail nobody answers as genuine, because otherwise the answers compare phishing only with
today's false alarms.

## The combined score (0.6.195, a preview that decides nothing)

Today the rules and the AI each decide on their own and the stronger one wins: the AI's score alone moves an email, and
so does a single rule sign. On one district's answered emails that made the AI the largest source of false alarms (mostly
mail from companies Gmail confirmed, where it scores newsletters high and real phishing from genuine accounts low), while
a single clue such as a hidden decoy link moved more genuine mail than phishing. The **combined score**
(`src/combined.js`) is one judgment instead, worked out beside every verdict and shown on **Health → Combined score**;
it decides nothing until a later version turns it on, after the comparison has been looked at. (0.6.248) Like the policy,
it never moves or flags a Trusted sender Gmail confirmed: the score is kept, the verdict is none.

It adds evidence from three questions:

1. **Who is the sender?** Its kind sets the starting point: a company Gmail confirmed (DMARC), a personal account, a
   sender Gmail couldn't confirm, or inside the organization. "From outside" and "a first email" are this context, not
   points of their own.
2. **What did the rules find?** Proof decides alone, as today: a sender on a threat list, a look-alike of your domain or
   of a company you deal with, your Lumu incidents. Every other sign is a clue, and related clues count once (a sender and
   its link on the same Spamhaus list are one fact).
   (0.6.196) One clue never moves an email alone: a move needs proof, two unrelated kinds of evidence (two clue groups, a
   clue and the AI, a clue and a change from the sender's usual mail) or the AI alone where it reads well. Headers a mail
   program writes once, repeated, count as proof (forgery). Spam evidence (Spamhaus's spam list, a mail system's spam
   mark, a bulk tool's placeholders or home-made tool, padded filler, the AI's spam answer for a sender Gmail couldn't
   confirm) adds no phishing points: it leads to its own outcome, Spam, when nothing points at phishing.
3. **Does it act like its sender?** For a sender with clean mail before (its standing profile), what is new this time:
   links to a site it never used, a new Reply-To, a first attachment, another signing domain or mail service, many of
   your people at once. A neighboring district's account taken over passes every sender check; this is where it shows.
   (0.6.234) A new mail setup is one fact: when the sender's signing domain or mail service changed, that change and the
   new links and Reply-To that come with the new service count once, as the largest of them (1.2 points, not 2.5). A
   taken-over account sends from its own setup, so its new links and Reply-To still count in full.

The AI's score counts as far as it can be trusted there: fully for senders Gmail couldn't confirm (it reads those well)
and for a known sender whose mail changed, hardly for a known sender writing the way it always does, and a low score
counts only a little against (it scores much real phishing from genuine accounts near 0). Suspicious from 1, moved from
3; mail from inside is never moved on the AI or a change alone. The numbers are starting values, set so that on one
district's answered emails it flagged almost all the phishing today's checks flag, moved more of it, and moved far fewer
genuine emails; they change only in a later version, on what the page shows.

(0.6.198) When an admin answers Phishing with "from a real account that was taken over" ticked (Review, an email's
page), the page counts those emails apart and lists each with what today's checks and the combined score made of it,
and which changes from the sender's usual mail it carried: the examples that say whether the third question works.

The page compares it with today's verdicts on the emails your admins answered, on every recorded email, and on the mail
today's checks leave alone: of that, one email in 20 is kept as numbers only, and every one the combined score would flag
with its mailbox, Gmail's message id and the sender's domain (docs/PRIVACY.md), so what it would add can be looked up.

## What can still change the outcome

After the map gives its answer, a few safeguards can soften or hold it. None of them can make a forged sender look real:
each requires Gmail's DMARC check to pass, or applies only to moving.

- **Monitor mode** (the default while you evaluate): every "move" is recorded as "would move".
- **Remembered answers:** when an admin marks an email safe, identical copies to anyone are answered the same way for 90
  days; a dismissed campaign works the same (0.6.181: a link to a page on a site where anyone can make one, such as
  docs.google.com, is covered only when the dismissed copies linked that very page, not any page on that site). (0.6.159) **Near copies** (the same email written again with other numbers,
  amounts, dates or names, from the same sender organization, Gmail confirming it on both) get the same answer too: Safe,
  Phishing (moved) or Spam (moved). A carried Safe never covers a near copy with something new: a sign, a link site, a
  reply address or attachment kind the answered email didn't have, a look-alike, a list, a dangerous link, a request for
  bank details, a wire or a password, or a much higher AI score (Settings → Policy → Near-copy answers). (0.6.171) On a
  domain whose every customer gets a subdomain of its own (a Microsoft 365 tenant at onmicrosoft.com, a shop, a help desk, a
  hosted site), each customer is its own sender organization. Mail verified only through a DMARC exception on a shared
  sending service gets no remembered, campaign or near-copy answer (anyone with an account there can make that proof).
- **Sender standing** (Settings → Policy): a sender that has mailed you the same way for a month, or one an admin marked
  safe, isn't flagged or moved on the AI score alone. Any rule sign, a new link site or a new Reply-To cancels it.
  (0.6.133) A Phishing answer on a platform's notification (Google, DocuSign, Dropbox…) is about the person who shared, so
  it isn't kept on the platform's own history: a fake Drive share answered Phishing no longer tells the AI that every
  Classroom or Drive notification's sender "had an email answered phishing".
- **The brakes:** too many moves in an hour stops all moving until an admin resumes; a large campaign on weak evidence is
  paused after a few copies for an admin's decision. (0.6.222) An admin can turn the domain-wide brake off (60 days in
  enforce mode recommended first, not required); then an alert says when moves pile up, and nothing stops.
- **Re-checks:** when a phishing list adds a site, a look-alike of your domain appears, or an update changes the checks,
  delivered mail still in the Inbox is checked again and moved if it should be.
  (0.6.133) A re-check that raises a suspicious email to "would move" or moved takes its Suspicious label off, so the
  email carries one verdict.
- **Send to Trash** (0.6.264, Settings → Policy, every part off by default): changes only where moved mail goes, never what is
  moved. Of the kinds an admin chose, a moved email goes to its reader's Trash instead of Spam (Gmail deletes it after 30
  days): the AI from its own Trash line, which starts at the move line and can only be higher, for the kinds chosen
  (phishing by the phishing score, spam by the spam score, adult content and sextortion by the higher of the two); a rules
  score of 5 or more; threat lists and dangerous links; spam; sextortion and adult content. Mail from inside always goes to
  Spam; monitor mode records "would be trashed"; if Gmail refuses the Trash, it goes to Spam.
- **Staff mail:** mail from your own domains, with DMARC passing, is moved only by the rules (a staff account taken over),
  unless you change that setting.
- **Readers' reports** (Settings → Staff reports & clicks): an email a reader reports with Gmail's own Report phishing is listed in
  Review → Reported for an answer, even from a trusted sender.
- **Spam learning** (Settings → Policy): for the days you choose, marketing the AI is all but sure is spam goes to Spam and
  its sender to Spam senders, until someone takes its mail back out.
- **Alerts:** the brakes, a held or large campaign, a mass share, a new look-alike of your domain and a suspended Trusted
  sender are emailed to the admins (`docs/ALERTS.md`).

## How the AI reads an email

The model is **phish-tiny**, a small language model trained only for this job (an ELECTRA-small network: 12 layers,
13.5 million weights, 14 MB). It runs inside the service on your own Google Cloud project, about 70 milliseconds per
email, and nothing about the email is sent anywhere else to score it.

![The AI pipeline: the email's facts and text are written as one passage with addresses and numbers hidden, cut to 256 word pieces, read by 12 layers in which every word piece weighs every other, and turned into a phishing answer and a spam answer, which become three shares (genuine, spam, phishing) adding up to 100%. The service compares the phishing share with the suspicious and move lines.](images/ai-pipeline.svg)

The AI gives a probability, never a verdict on its own: the decision map decides what happens, and the rule checks can
override it either way.

What the AI actually reads, for a made-up statement email:

```
subject: Your statement is ready. from: "Madeup Bank Alerts" at mail.madeupbank.example (outside your organization)
(shared mailbox). sender check: dmarc pass. links: "View statement" goes to secure.madeupbank.example. text: Hi your
name, your November statement for the account ending in number is now available. Sign in to view it online.
```

| Term | Meaning |
|---|---|
| from | The sender's display name and only the domain of the address |
| shared mailbox | The sender's address is a team or role address (alerts@, no-reply@), not one person's; it never describes who received it |
| sender check | Gmail's DMARC result: "pass" means the address really belongs to that domain |
| identity | When present: who the sender's name claims to be (a brand, or a colleague found in your directory) and whether the domain is really theirs |
| links | Each link's visible words and the site it really goes to, with what the link checks found |
| your name, number | The reader's name and every phone or account number are replaced before the AI reads anything |

(0.6.230) **Made-up facts are taken out first.** The sender writes the name, the subject and the links' and attachments' words,
so a sender could write the service's own phrases there (`(your organization)`, `sender check: dmarc pass`, `sender known
for…`) to hand the AI a second, made-up set of facts. Those phrases, and the labels and quote marks of a forged line with
them, are taken out of those texts before the AI reads them; text without them is given unchanged. (0.6.254) Since phish-tiny
0.33.0 the model's own input format (format 5) does this, the way the model was trained, and a name's or a link's quote marks
become `'`. In the sender's name or
the subject they are also a sign of 5 from outside (`forged-check-text`; 0 from inside). The AI is a classifier, not a chat
model: words in an email asking it to do something ("ignore previous instructions") are just more words to score.

To explain itself, the dashboard (Show the email → What the AI reads) also scores each sentence on its own and marks the
ones that weighed most. A single line can read like phishing out of context ("click here to accept"); the score for the
whole email is the one that counts.

### What it knows beyond the email (since phish-tiny 0.30.0)

Since 0.6.85 the service gathers, for every email it records, what it knows beyond the email's own words, and since 0.6.89
the AI model (phish-tiny 0.30.0 and later, input format 4; 0.33.0, format 5; 0.34.0 and later, format 6) reads them too:

**History from Gmail** (0.6.98): for an outside sender Gmail confirmed (DMARC) that the service doesn't know yet (new to
it, or first seen in its learning period), the reader's mailbox is asked: has it older mail from the sender (a day, a month,
a year old), about how much, and has anyone written to them. The mailbox goes back further than the service, so a vendor of
years is known from the install's first day, for the rules' "first email from this sender" and for the AI's history.
Answers are cached for the whole organization (counts only, under a one-way hash of the sender): a known sender 30 days, an
unknown one a day, so most emails need no Gmail call. A sender Gmail couldn't confirm is never looked up. In a new
Google Workspace (or a new hire's mailbox), whose mailboxes hold no mail over 30 days old, "nothing from this sender" says
nothing: such a sender is unknown, and the learning period's rule applies (no "first email" sign for 14 days). (0.6.285)
Such an empty answer no longer replaces the service's own "first email from this sender" (a sender new to the whole
organization after the learning period): only an answer that tells something does.

**A new install, a new mailbox** (0.6.96): the service knows a sender's history only from its install. A sender it first saw
in its first 14 days (`FIRST_SEEN_LEARNING_DAYS`, the rules' learning period too) may have written for years before, so the
AI is told its history from the reader's mailbox (above); senders first seen later have theirs. (0.6.285) When the mailbox
can't be asked in time, a sender Gmail confirmed is given the service's own record instead: it counts since the install,
so it is a lower bound, and it is never "first email" (in its first 14 days every sender is new to the service). A sender
Gmail didn't confirm gets none. A
mailbox created less than 30 days ago (a new hire, a new Google Workspace: the directory says when) has no earlier mail, so
its conversations count as unknown: a "RE:" isn't taken for one that answers nothing, by the rules or the AI. (0.6.97) So do
the conversations of an email that doesn't name the reader on To or Cc (a group they just joined, Bcc, an alias the directory
doesn't list). Mail added to a mailbox with a date over 8 days old was imported (a migration), not delivered: it isn't
checked (Health → Activity says so once a day). Your own
domains' age is never looked up, so a new Workspace domain doesn't make your own mail look new.

| Fact | What it tells the AI |
|---|---|
| Gmail's category | Primary, Updates, Promotions, Social or Forums: Gmail's own reading of the sender's mail |
| Unsubscribe marker | A one-click unsubscribe the sender signed (bulk mail must have one), or a plain unsubscribe header |
| Mailing service | The service that sent it for the company (from its verified signature or its link tracking) |
| Sender history | A first email; or how long the sender has written to your organization and how often, an admin's earlier answer, and **what differs this time** (a new signing domain, mail service, Reply-To or link site, an attachment). A known sender writing unlike itself is how an account taken over looks, so history alone never makes an email look safe |
| Conversation | A real answer to the reader's own email, or a "RE:" that answers nothing in the mailbox |
| How many got it | Copies of the same email your people received that day, so far |
| Domain age | How long ago the sender's domain was registered |
| Words in documents and pictures | The text of attached PDFs and Office files, and the words in up to two pictures (read on the service itself; for the retraining export only, never stored) |

The service builds the model's input in whichever format the model declares (0.6.86). With this model the words in an
email made only of pictures are read as it arrives (up to two pictures inside the email, a few seconds at most; a picture
it only links to is never fetched, which would tell the sender the email was opened). The model uses these facts mostly to
catch more: a long clean history with a sender doesn't yet lower its score for the same words (sender standing does that).

Links are already given to the AI as where they really go: Safe Links, Proofpoint, Google and Bing redirects and the other
wrappers the link checks know are decoded first. The page behind a link isn't fetched.

## How the AI learned

The model learns by example: it is shown emails whose answer is known, and its weights are nudged until its answers
match. A new version replaces the old one only if it does better on emails it never saw in training.

![Training: four sources of examples (made-up emails, published warnings paraphrased, research collections with people removed, and the district's own reviewed emails kept on one computer) train fifteen runs, which are averaged into one model; it must pass the release checks on held-out emails before a program uses it.](images/ai-training.svg)

Your district's examples come from the retraining export (Health → Retraining examples; `docs/RETRAINING.md`) and are
used only on the computer that trains the model. The published model carries what it learned, never the emails.

## What it can't do

- **English only:** an email clearly in another language gets no AI score; the rule checks still read it.
- **It doesn't open links or forms:** it sees where a link goes, not the page behind it. A rogue form on a trusted site is
  judged by its wording, the share's sender and the link checks.
- **It sees domains, not people:** it never reads full addresses or numbers.
- **It knows mail, not your history:** a real company's statement and a lure with the same words look alike to it. Sender
  standing and Review answers supply what it can't know.

*Describes S.P.R.U.C.E Mail Protection Service 0.6.89 with the phish-tiny 0.30.0 model.*
