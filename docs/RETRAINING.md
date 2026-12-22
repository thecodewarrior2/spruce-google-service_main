# Retraining the AI model with your own examples

Marking an email **False alarm** or **Confirm phishing** doesn't teach the AI model anything by itself.
The model (phish-tiny) is a fixed file that each version pins. It learns only when it is trained again,
in TinyPhishLLM_Private_Training (the model's private training repository), and published to TinyPhishLLM
(the model's public repository, which the S.P.R.U.C.E+ extension uses too); the new model comes to the
service with a new version that pins it, and every build of that version downloads it from TinyPhishLLM.

This guide turns the emails your admins and moderators marked into training examples, and the examples into a better
model, without any person's details reaching a repository or an outside service.

**In short:**

1. **Allow and download.** An admin downloads the marked emails from Health → Retraining examples. They arrive with
   the people already taken out. Emails not in English are left out (the model reads English only).
2. **Review.** A person reads every example and decides on each word marked ⟦like this⟧.
3. **Replace the placeholders.** [NAME] and the others become made-up names, by hand or with claude.ai
   (only if your district allows it, and only after the review).
4. **Final check.** `tools/check-training-file.js --final` refuses the file until nothing is left.
5. **Split and measure.** A third of the examples are kept aside, and the current model is scored on
   them.
6. **Train.** In TinyPhishLLM_Private_Training, the model's private training repository, from the other
   two thirds, then publish the model to TinyPhishLLM.
7. **Compare.** The new model must do better on the examples kept aside. If it doesn't, it isn't
   used.
8. **Release and clean up.** The new model comes with a new version that the maintainer approves.
   Then the files are deleted and the export is turned off.

## Before you start

- **Ask whether you may.** Even with the names taken out, these are your staff's and families' emails.
  Your district decides, under its data agreements and FERPA, who may prepare training examples and
  whether de-identified email text may go to an outside AI service such as claude.ai. If it may not, do
  step 3 by hand.
- **Two people are better than one.** One prepares the file, the other reads it before it goes anywhere.
- **What it takes:** a computer or Cloud Shell with Node 20 or later and this version's folder (the zip
  you installed from, or a copy of `spruce-google-service_main`). Training also needs Python 3 with `torch` (the
  CPU build is enough) and `transformers`, a copy of TinyPhishLLM_Private_Training (private: ask the
  maintainer for access) and a copy of TinyPhishLLM (public) next to it (step 6).
- **Only admins' and moderators' marks count.** The export takes the emails an admin or a moderator (0.6.1)
  marked: **Confirm phishing**, **Confirm spam** (0.6.26), and **Mark false alarm** (**Mark not phishing**) or an admin's **Move back to
  Inbox**. A user moving an email out of Spam is not a label: people
  rescue phishing too. An email set aside with **Ignore, treat as suspicious** (neither clearly phishing
  nor clearly safe) is never in the export: a guess would teach the model the wrong thing.
- **Spam and phishing apart (0.6.26).** Each example has a `class` beside its `label`: `genuine` (label 0), `spam`
  (an admin's **Spam**: unwanted bulk mail), `phishing`, or `phishing or spam` (marked before 0.6.26, when
  **Phishing** covered both). The label stays 1 for spam and phishing, as the training reads it today; a model with
  a spam answer of its own will use the class. Mark spam as **Spam**, not **Phishing**, from now on.
- **The best examples come from Review → Suspicious, not moved** (not listed while Settings → Policy → Ignore
  suspicious is on). Phishing there is what the model
  scored too low, and "not phishing" there is what it found suspicious for nothing. Mark some of those,
  not only moved emails, before you export.

## 1. Allow the export, then download

1. **Settings → Backup & retraining → Allow the retraining export.** It is off by default. Activity
   notes who turned it on, and every download.
2. **Health → Retraining examples.** Choose the period at the top (7, 30 or 90
   days).
3. **Include false alarms** if you want genuine examples. They are worth the most, because they teach
   the model what not to flag, but they are real people's mail: check them with the most care (step 2).
4. **Download JSONL** ("Download for retraining" before 0.6.232). It takes up to a minute. Under the button you see how many examples the
   file has, how many were no longer in a mailbox, and how many campaigns were left out because they
   were marked both ways.

What is in the file:
- One example per campaign: the newest copy still in a mailbox. Copies of one email would count it many
  times.
- At most 100. (0.6.234) The kinds take turns: a phishing email, a false alarm, a spam email, and again, each newest
  first, so one kind doesn't fill the file (spam, which admins answer most, once filled 80 of 100). When a kind runs out,
  the others go on. (0.6.285) **In parts of 100:** the first download is part 1 (the first 100 marked campaigns in this
  order); **Download the next 100** beside it gives part 2, and so on, each its own file (`spruce-retraining-<day>-part2.jsonl`),
  until the last; the **Part** box downloads any one again. A part reads only its own campaigns, so parts don't overlap.
  Download them one after another: an answer given in between moves the order a little (a campaign may then come in two
  parts, which training leaves out by its name, or be missed). Before 0.6.285 every download was the same first 100.
- (0.6.236) Within each kind, the emails that teach the model most come first, then the newest: first those the AI got
  wrong on arrival (unwanted mail it scored under 50%, genuine mail it scored at 65% or more, its phishing and spam answers
  added up), then those it was unsure of (35% to 80%), then those where the rules and the AI disagreed (one flagged it,
  the other didn't). An answer the AI already gave confidently teaches it little. Each example's `note` says which it is,
  and Activity counts them.
- Each email is read from Gmail at the moment you download and judged again as on arrival, to get what
  the model read. Nothing of it is stored by the service: the file is the only copy.

**Keep the file on your computer only.** Don't put it in a shared drive or email it. Delete it when you
are done (step 8).

## How to read the file

The file is JSON Lines: one example per line, in the model's own training format (the format of
TinyPhishLLM_Private_Training's `training/data/extra/*.jsonl`). A text editor that doesn't wrap lines shows one email per line. Here is
one line, spread out (from the demo's made-up data):

```json
{
  "name": "spruce-18c2f3a9b0d1e2f4",
  "label": 1,
  "note": "Confirmed as phishing or spam by an admin. On arrival: moved to Spam; trigger rules+ai, rules score 28.5, AI 100%.",
  "arrival": { "signs": [{ "kind": "outside-org", "weight": 1 }, { "kind": "dmarc-fail", "weight": 3 }], "version": "0.6.289" },
  "facts": {
    "subject": "Your password expires today",
    "senderName": "Microsoft 365 Security",
    "senderAddress": "security@micros0ft-support.example",
    "auth": { "dmarc": "fail" },
    "links": [{ "text": "Keep my password", "host": "micros0ft-support.example", "destHost": "",
                "finding": "look-alike domain: micros0ft-support.example imitates microsoft.com" }],
    "bodyText": "Dear User,\n\nYour Microsoft 365 password will expire in 2 hours.\n\nClick the button below to keep your current password.\n\nKeep my password\n\nMicrosoft Security Team",
    "org": "outside"
  }
}
```

(0.6.289) **"arrival"** says which signs the rules gave the email when it came, by name and weight only (never their wording,
which can quote an address), and the version that judged it: what to change when the file shows a false alarm or a missed
email. An email re-checked after an update keeps its arrival's signs; one from before 0.6.289 re-checked since gives the
re-check's, with `"recheck": true`. (0.6.292) A sign about the sender's domain or address being on a threat list also names
the list (`"list": "ThreatFox domains (abuse.ch)"`): which list's entries cause the false alarms. Training reads only "facts"
and "label".

| Field | What it is |
|---|---|
| `name` | `spruce-` and the email's Gmail ID. To see the email's record, paste the ID into **Mail → Emails → Search**. That page also shows the email's Message-ID, for Google Workspace's Email log search. |
| `label` | `1`: phishing or spam (an admin or moderator confirmed it). `0`: genuine (an admin or moderator marked it a false alarm). |
| `note` | What the service did on arrival: what it did with the email, what triggered it, the rules score, the AI score. It is for you; training ignores it. |
| `facts.subject`, `senderName`, `bodyText` | What the email said, with the people taken out (below). `bodyText` is the whole body (since 0.5.56) as the service reads it: all of it up to 20,000 characters, else its first 15,000 and its last 4,999 (since 0.5.57), so a later model that reads more of an email can be trained from the same file. A long body has more to review (step 2). |
| `facts.senderAddress` | The sender's domain. The part before @ is kept only when it is role words alone (`noreply`, `security`, `billing`, `alerts.billing`); otherwise it is `sender` (since 0.6.105 also for a role word followed by a name, `admin.jordan…`). The file check flags anything else. |
| `facts.auth.dmarc` | Gmail's DMARC check of the sender: `pass`, `fail`, `none`, or missing (unknown). `facts.auth.spf` and `dkim` are there only when they failed. |
| `facts.links` | Up to 8 links (since 0.6.280, of an email with more: the ones a check flagged, then each site not yet listed, in the email's order): their text, where they point (`host`), where they really go when that differs (`destHost`), and what the checks found (`finding`). |
| `facts.org` | `inside` (from your own domains, DMARC passing) or `outside`. |
| `facts.layout`, `facts.mailChecks` | How the email hides its text, and what mail systems found in its headers, when either applies. |
| `facts.identity` | What the sender checks found about who the sender claims to be, when there is something: the brand or agency the sender's name claims (`brand`) and whether the domain is its own (`owner`: `yes`, `no`, `unsure`, `personal` for a free mailbox), `lookalike` (the domain imitates a well-known brand), `colleague` (the name is someone's in your organization, on an outside address). Never a person's name. |
| `facts.replyTo` | The domains replies go to, when they aren't the sender's own (your domain becomes [OUR-DOMAIN]). |
| `facts.attachments` | The attached files' kinds: each name is cut to `file` and its real file-type endings (`file.pdf.html`; since 0.6.105 a part that isn't a file type, such as a name or a number, is dropped), with its type. The file check flags anything else. |
| `facts.extra` | (Since 0.6.85; the model reads it since phish-tiny 0.30.0, input format 4, in 0.6.89.) What the service knew beyond the email, as recorded when it arrived: Gmail's category (`primary`, `updates`, `promotions`, `social`, `forums`), the unsubscribe marker (`one-click signed`, `listed`), the mailing service (`mailer`), the sender's history with your organization (`history`: `first`, or its days, clean emails, days with mail, whether an admin marked it safe or answered Phishing, and `breaks`: what differs this time, a new signing domain, mail service, Reply-To domain, link site or an attachment), the conversation (`thread`: a reply, its size, whether the reader wrote in it), how many of your people got it that day (`recipients`), the sender's domain age in days. Then `attachmentText` and `pictureText`: the words in the attached documents and in up to two pictures (read now, OCR on the service itself), cleaned like the body, at most 1,000 characters each; review them like the body (step 2). Labels and numbers are `null` when unknown; an email recorded before 0.6.85 has only the category and the unsubscribe marker. (0.6.285) From 0.6.123 to 0.6.284 the export left all of them but the category and the unsubscribe marker unknown (it read the dashboard's slimmed copy of the records); download again for rows with them. |
| `facts.aiFacts5` | (Since 0.6.161; for a future input format, `docs/ARCHITECTURE.md`. Since 0.6.283 input format 6 reads its `dmarcUsual` and `gapSigns`, which `facts.extra` then holds too.) As recorded when the email arrived: `landing`, the pages its followed links ended on (Settings → Policy → Landing page): each page's host, HTTP status and yes/no answers (`password`, `formElsewhere`, `signIn`, `parked`, `redirect`) and the brand it names (`brand`, `brandOwner`: `yes`, `no`, `unsure`), never its text; `route`, the route checks' answers (`unrelatedServer`, `resentCopy`, `oldSignature`, `serverListed`: `null` when only Spamhaus, abuse.ch or Lumu list the server); `linkSitesNew`, up to 5 link sites and whether each was new to your organization (`first`); `senderMx` (since 0.6.162), whether the sender's domain can receive mail (MX, or an address), `null` when not looked up; `history` (since 0.6.245), the sender's history as known when the email was judged, given to the AI or not: `given` and its `source`, `service` (with `sinceInstall`), `gmail`, `readerWrote`, and `missing` (why the AI got none); `selfName` (since 0.6.245), the sender's name is the reader's own. A history is never a verdict on its own: an account taken over writes from the same history. Your domains become [OUR-DOMAIN]; `null` when unknown; missing for an email recorded before 0.6.161. |

The model never sees the file as it is. It reads one line built from the facts. For the example above:

```
subject: Your password expires today. from: "Microsoft 365 Security" at micros0ft-support.example (outside your organization) (shared mailbox). sender check: dmarc fail. links: "Keep my password" goes to micros0ft-support.example (warning: look-alike domain: …). text: Dear User, Your Microsoft 365 password will expire in 2 hours. …
```

### What was already taken out

| In the email | In the file |
|---|---|
| The recipient's name and mailbox name, anywhere (also in capitals, and as a sender named after them) | `your name`. This is how the model sees it in use too, so leave it as it is. |
| The other people in To, Cc and Reply-To, and names after Mr., Ms., Dr., after "Hi"/"Dear", and after "Thanks,"/"Regards," | `[NAME]` |
| The sender's name and address, when the email is genuine (a false alarm) or from inside your domains | `[SENDER]`, and `sender@` in the address |
| Your organization's domains (in addresses, links and text) | `[OUR-DOMAIN]` |
| Email addresses | `address at` and the domain |
| Phone numbers, and long numbers (accounts, cards, student IDs, codes) | `phone number`, `number` |
| (0.5.68) 5- and 6-digit numbers (student IDs, ZIP codes), a card's last digits ("ending in 4411", made up), codes of letters and 4 or more digits (payment references, licence numbers) | `number` |
| (0.5.68) Street addresses ("4417 N 9th Ave", made up) | `street address` |
| The middle of a text longer than 20,000 characters (a very long newsletter) | cut, as the service reads it: its first 15,000 and last 4,999 are kept |

An outside phishing sender's name is kept: attackers choose it, and it is part of the trick ("Microsoft
365 Security" from a look-alike domain). Names in it are still taken out or marked.

**Look-alikes of your own domain are kept** (for example `maple-schools-login.example`). They are the
trick the model must learn. They name your district, not a person. In step 3 you can rename them along
with `[OUR-DOMAIN]`, keeping the look-alike shape.

### What is marked ⟦like this⟧

These are words that may be names, and nobody has decided yet:
- capitalized words in the middle of a sentence that aren't everyday words;
- common first names and surnames, and unusual words, at the start of a sentence or in a headline;
- your organization's own name (`⟦Maple⟧` from `maple-schools.example`);
- (0.5.68) names written as a roster: in capitals anywhere (`⟦FAIRBANKS-OYELARAN, TOBIN⟧`), or "Last, First" on a line of
  its own (`⟦Featherstone, Ilsa⟧`); a first name and an initial (`⟦Theo V.⟧`); a known first name or surname in capitals
  and the word after it (`⟦DANIEL QUARRINGTON⟧`). A greeting with a comma ("Hello, CASEY FAIRWEATHER") becomes `[NAME]`.

Brands and everyday words are usually not marked, but some are. The check (steps 2 and 4) refuses a
file with a mark left.

## 2. Review every example yourself

Go through the file line by line. For each line:

1. **Every ⟦mark⟧.** If it names a person, a school, a place or anything else that identifies someone,
   replace it with a placeholder: `[NAME]` for a person, `[SCHOOL]`, `[PLACE]`. Use the same placeholder
   for the same thing in one line. Otherwise (a brand, a product, an ordinary word) remove the marks and
   keep the word.
2. **Read all of the text, not only the marks.** The removal can miss things:
   - a name written in lower case, a nickname, or a name in another language;
   - a signature block or a quoted earlier message (the file has the whole body, its end included: read to
     the last line);
   - a detail that identifies someone without a name: a student's health, IEP, discipline, grades or
     custody, a home address, an event only one family was part of.

   Replace what you can. **Delete the whole line if the email can't be made anonymous.** That happens
   most often with false alarms, and losing one example costs little.
3. **Is the label right?** `1` must be phishing or spam, and `0` must be genuine mail. If you aren't
   sure, delete the line: one wrong label does more harm than one missing example.
4. **Keep the tricks.** Don't change what makes phishing phishing:
   - the link hosts and look-alike domains, and the DMARC result;
   - the urgency, the threats and the rewards;
   - the request for a password, a payment or gift cards;
   - "your name".

   Don't tidy up the spelling mistakes either.
5. **Don't add fields.** In particular, don't add a `text` field: the extension's dataset builder would
   use it instead of the facts.

Then run the check from this version's folder, in Cloud Shell or on your computer. It needs Node 20 or
later and nothing else:

```bash
node tools/check-training-file.js spruce-retraining-2026-11-10.jsonl
```

It lists each problem it finds: a mark left, an address, a phone number or a long number, a field
missing, or the same email twice. It also says how many examples of each kind the file has. Fix the
problems (or delete those lines) until it says **No leftovers found**. The check can't see a name it
doesn't know, so it doesn't replace your reading.

## 3. Replace the placeholders with made-up names

`[NAME]`, `[SENDER]`, `[OUR-DOMAIN]`, `[SCHOOL]` and `[PLACE]` don't look like real mail. The model should
learn from text that does, so replace each one with something made up:
- **People:** made-up names. Use the same one for the same placeholder within an email. Different emails
  can reuse names.
- **`[OUR-DOMAIN]`:** one made-up district domain, used in every line, shaped like the ones the
  extension's generator makes: a word such as `cedar`, `northfield` or `oakridge`, then `schools` or
  `district`, then `.org` or `.us`. If you rename the look-alikes of your domain, keep their shape:
  `maple-schools-login.example` → `cedar-schools-login.example`.
- **`[SENDER]`:** a made-up name of the same kind, a person's or a company's.

**By hand** is always fine. **With claude.ai**, only if your district allows de-identified email text to
go to it, and only once the review is done and the check passes: the file must have nothing personal in
it before it is uploaded. Upload the file, with this request:

> I'm preparing training examples for a small phishing classifier. The attached file is JSON Lines, one
> email per line, already de-identified and reviewed by a person. For every line:
> 1. Replace each placeholder with a made-up one: [NAME] with a made-up person's name, [SENDER] with a
>    made-up sender name of the same kind (a person or a company), [OUR-DOMAIN] with cedar-schools.org,
>    [SCHOOL] with a made-up school, [PLACE] with a made-up place. Within one line, the same placeholder
>    gets the same made-up name.
> 2. Lightly reword "subject" and "bodyText" so they aren't the original wording. Keep the meaning, tone,
>    length, mistakes and tricks (urgency, threats, rewards, requests for passwords, payments or gift
>    cards), and keep "your name" as it is.
> 3. Don't change "name", "label", "note", "arrival", "senderAddress", "auth", "org", "layout", "mailChecks", "identity", "replyTo", "attachments", or any
>    link's "host", "destHost" or "finding", except for replacing [OUR-DOMAIN].
> 4. If anything still looks personal (a real-looking name, an address, a number, a detail about a
>    student), replace it with something made up, and tell me which lines.
>
> Give me the result as JSON Lines in one code block, the same number of lines in the same order, valid
> JSON, nothing else in the block. After the block, list the lines from step 4.

Save the code block as the new file. Then check what came back:
- the number of lines is the same;
- the labels are unchanged, and so are the tricks;
- read the lines it listed in step 4.

Claude can make mistakes, so read the result too.

**Variants (optional).** One example counts once in training, while each of the extension's published
examples is trained on in 12 variants. To give an important example more weight, you can ask for two
more versions of it, with other made-up names and wording, named like the original plus `-v1` and
`-v2` (`spruce-18c2f3a9b0d1e2f4-v1`). Variants of one email must stay together when the file is split
(step 5), and the split tool keeps them together.

## 4. The final check

```bash
node tools/check-training-file.js --final spruce-retraining-2026-11-10.jsonl
```

With `--final`, a placeholder left over is refused too. Fix the file until it says **Ready for
training**.

**Keep the two kinds balanced.** If the file is nearly all phishing, training tends to make the model
flag more genuine mail. Aim for roughly as many genuine examples as phishing ones: include false alarms,
or leave out some phishing. The check says when one kind is under a quarter of the file.

## 5. Keep a third aside, and score the current model

```bash
node tools/split-examples.js spruce-retraining-2026-11-10.jsonl
```

It writes `…-train.jsonl` and `…-held-out.jsonl`. Every third email of each kind goes to the held-out
file, with its variants. **Never train on the held-out file.** It is how you find out whether the new
model is better on your district's mail, rather than only on what it was taught.

Score the model the service runs now, and write the numbers down:

```bash
node tools/score-examples.js spruce-retraining-2026-11-10-held-out.jsonl
```

It shows the missed phishing and the false alarms at the service's move threshold (0.9, or
`--threshold` to match your `AI_MOVE_THRESHOLD`), and lists the emails it got wrong.

## 6. Train (in TinyPhishLLM_Private_Training)

phish-tiny is trained in **TinyPhishLLM_Private_Training**, the model's **private** training repository
(the training scripts, the published examples, the check sets), by whoever looks after the model,
following that repository's rules (its `CLAUDE.md`). Its `training/README.md` describes the training in
full. The finished model is then published to **TinyPhishLLM**, the model's public repository, which
holds only the model: the service and the S.P.R.U.C.E+ extension download it from there.

The service runs the model its version pins (**Settings → Update** shows it; `vendor/spruce/VENDOR.json`,
under `modelSource`, says which TinyPhishLLM commit). TinyPhishLLM may already have a newer one, and
your examples are added to the newest. To see what your examples add on their own, sync and score
TinyPhishLLM's current model first (step 7's commands), before step 1 below.

With your examples, in your TinyPhishLLM_Private_Training folder:

1. Copy the train file into the folder as
   `training/data/extra/spruce-service-2026-11-10.jsonl`. `training/data/` is never committed (it is in
   `.gitignore`, and `node training/check.js` fails if any of it is): run `git status` to make sure the
   file isn't listed.
2. Build the dataset. It reports how many training emails it has, and that number should be higher by
   the number of your examples:

   ```bash
   node training/make-dataset.js
   ```

3. Train, with a version number higher than the one in `model/phish-tiny/model.json`:

   ```bash
   python3 training/train.py --version 0.14.0 --seeds 7,8,9 --runs-dir ~/phish-runs
   ```

4. Make `model.onnx` (the service runs that) and its reference answers, then check the files:

   ```bash
   pip install onnx numpy
   ```

   ```bash
   python3 training/export-onnx.py model/phish-tiny --reference model/reference/model-reference.json
   ```

   ```bash
   node training/check.js
   ```

   ```bash
   python3 training/check-model.py
   ```

5. Compare the new `model/phish-tiny/MODEL_CARD.md` with the previous model's card:
   - **genuine look-alikes** and **real-world genuine, held out**: the false alarms;
   - **real-world, held out**: the missed phishing;
   - **hand-written**.

   If the false alarms rose, add more genuine examples or fewer phishing ones, and train again.
6. **A false alarm that matters** (one that moved real mail) can also become a regression case:
   - add its made-up version to TinyPhishLLM_Private_Training's `training/regressions.jsonl`, in the
     same format, with a `note` that says what it was;
   - every later model must then get it right (`training/check-model.py`).

   That file is committed (privately), so it may only hold made-up names, as in the rest of the file.
7. Commit the new model in TinyPhishLLM_Private_Training, following its rules (version, changelog with
   the scores). Your examples stay out of the commit. Then publish it: with TinyPhishLLM cloned next to it,
   `node training/publish.js ../TinyPhishLLM` copies the model and its made-up references (nothing else);
   commit and push them in TinyPhishLLM with a changelog entry. Neither releases anything: the service
   gets it in step 7 and a version the maintainer approves.

The model card's scores use 0.5 as the line between phishing and genuine; the service moves mail only
from `AI_MOVE_THRESHOLD` (0.9 by default). That's why step 7 scores at the service's threshold.

## 7. Is the new model better?

In this repository (`spruce-google-service_testing`), sync the new model from your TinyPhishLLM folder (the
commit must be pushed to TinyPhishLLM's main branch: the service downloads it from there). It runs
TinyPhishLLM's check, checks that the service builds the model's input exactly as the model was trained,
pins TinyPhishLLM's commit and each file's SHA-256 in `vendor/spruce/VENDOR.json`, copies the reference
answers into `test/fixtures/`, and puts the model's files in `vendor/spruce/models/` (not committed: every
build of the image downloads them from TinyPhishLLM, `tools/fetch-model.js`):

```bash
node tools/sync-model.js ../TinyPhishLLM
```

```bash
npm test
```

```bash
node tools/score-examples.js spruce-retraining-2026-11-10-held-out.jsonl
```

Compare with the numbers from step 5:
- **Better:** fewer false alarms and fewer missed phishing at the same threshold, or one lower and the
  other unchanged.
- **Not better:** don't use it (`git checkout vendor/spruce test/fixtures`, then
  `node tools/fetch-model.js`), and train again with more or better examples.

To keep the score honest:
- don't move examples from the held-out file into training to raise it;
- don't change the held-out examples, or the extension's generator, to fit it.

Once a held-out file has been used to choose between several models, its score becomes optimistic. Use
new examples for the next round.

With 30 held-out emails, one email is 3%, so a small set tells you about large changes, not small ones.

## 8. Release it, and clean up

- **Release:** the new model comes to the service like any change:
  - a version bump, with a changelog line ("phish-tiny 0.12.0, trained with 40 of our examples");
  - the tests and a look in demo mode;
  - the maintainer trying that version and approving it.

  Admins then upgrade with **Settings → Update** or `bash deploy/update.sh`, which show the model's
  version and where it comes from; the build downloads the model from TinyPhishLLM and checks it.
- **After the upgrade:** watch Health → Model health for a week. If the undo rate for **AI score** moves go up,
  roll back (`bash deploy/rollback.sh`) and look at the emails it moved. Health → Statistics (0.6.137), grouped by AI
  model, sets the new model beside the old one on your own mail: right when the AI alone moved it, false alarms per
  1,000 checked, caught on arrival, and what a re-check caught later. Answer the emails in Review, and download the CSV
  before the old model's records are deleted (`RETENTION_DAYS`).
- **Clean up:**
  - delete the downloaded file and the in-between files (and the claude.ai conversation, if you used
    one);
  - keep only the final files, which have no personal data, somewhere private, for the next round;
  - **Settings → Backup & retraining → off.**

## When training goes wrong, it is usually one of these

- **Wrong labels:** a user's "Not spam" taken as genuine, or spam called genuine. Only admins' and moderators' marks are
  exported; still check each one (step 2).
- **One email many times:** copies pasted in, or variants split across train and held-out. The export
  gives one per campaign, and the split keeps variants together.
- **Only one kind:** nearly all phishing makes more false alarms (step 4).
- **Placeholders left in:** the model learns "[name]" instead of names. `--final` refuses them.
- **A `text` field:** the dataset builder uses it instead of the facts. The check refuses it.
- **Training on the held-out examples, or fitting the generator to them:** the score stops meaning
  anything.
- **Personal data in a repository:** only TinyPhishLLM_Private_Training's `training/data/extra/`, which is
  never committed, holds your examples. Regression cases and anything else committed are made up, and
  TinyPhishLLM (public) gets only the model and made-up references.
