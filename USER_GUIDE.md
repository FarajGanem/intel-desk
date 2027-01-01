# Intel Desk: user guide

[עברית](USER_GUIDE.he.md)

## Set it up

1. Create a key at [OpenRouter](https://openrouter.ai/settings/keys) and give it a spending limit there.
2. Copy `.env.example` to `.env` and add the key as `OPENROUTER_API_KEY`.
3. Open `sources.toml` and keep the feeds you want. Add Telegram channels you trust.

Without a key the program still collects, but the report is a list of matching passages.

## Write a report

Run `intel-desk serve` and open http://127.0.0.1:8040. Type the task, choose how far to look back, and press Start. A report usually takes a few minutes, mostly because the program pauses between requests to the same site.

The same from the command line:

```bash
intel-desk report "How are ransomware groups getting into hospitals in Europe?" --days 60 --pdf
```

| Option | Use it to |
|---|---|
| `--days 60` | Look back up to 365 days. The default is 30 |
| `--language he` | Write the report in Hebrew |
| `--software list.txt` | Check a list of software. See below |
| `--competitors list.txt` | Compare companies. See below |
| `--lookalikes list.txt` | Find domains that imitate yours. See below |
| `--vendors list.txt` | Check companies you buy from. See below |
| `--map` | Draw who is connected to whom. See below |
| `--claim` | Treat the task as a claim and trace it. See below |
| `--keywords "ransomware,NHS"` | Add words that a relevant text would contain |
| `--url https://...` | Include a page. Can be repeated |
| `--channel name` | Read a public Telegram channel. Can be repeated |
| `--group "Exact title"` | Read a group your account belongs to. Can be repeated |
| `--no-feeds`, `--no-search` | Use only the sources you name |
| `--pdf` | Also make a PDF, if Chrome, Chromium or Edge is installed |

### Tasks that work well

- Name the subject and the kind of answer: "Which attacks hit package registries this month, and how did they work?"
- Ask about events, organisations, products or threats.
- Avoid "Tell me everything about ...". Broad questions give shallow reports.

## Follow a subject

On the page, choose how often under **Repeat** and press Start. From the command line:

```bash
intel-desk watch add "Which vulnerabilities in VPN products are being exploited?" --every 1d
intel-desk watch list
```

The first check writes a full report. After that you get an update only when something changed. The page of the watch shows every check and what is known now, and has buttons to check now, pause or delete.

**Something has to run the checks.** Either keep `intel-desk serve` running, or let cron or Task Scheduler start `intel-desk watch run`, which checks whatever is due and then stops. If the computer was off, the check happens the next time it runs.

| In an update | Meaning |
|---|---|
| New | No earlier finding covers it |
| Developed further | An earlier finding was out of date. The old wording is shown too |
| Confirmed by another source | A different publisher supports an earlier finding |
| Disputed | New evidence contradicts an earlier finding, which loses one level of confidence |
| Major, notable, minor | Claude proposes this and rules can lower it. Old events, weak evidence and missing dates count for less. Minor changes are not sent as alerts |

To follow one page, such as a price list or a status page, add it with `--url`. Only text that was added to it counts as new. Text that was removed is not reported.

### Get alerts on Telegram

1. In Telegram, write to [@BotFather](https://t.me/BotFather), send `/newbot` and copy the token to `.env` as `TELEGRAM_BOT_TOKEN`.
2. Open your new bot and press Start.
3. Run `intel-desk alert-test`. It prints a `TELEGRAM_CHAT_ID` line. Copy it to `.env`.
4. Run `intel-desk alert-test` again. A message should arrive.

You also get one message when a watch starts, and one when three checks in a row fail. A message that cannot be sent is kept and tried again.

### What it costs

In our tests a check with news cost $0.34 to $0.51. A check that finds nothing new pays for the web search only. All watches together stop for the rest of the month at `INTEL_WATCH_BUDGET`, which is $10 unless you change it. That is about 20 to 30 checks with news, so a busy subject checked daily can use all of it. Choose a weekly check, or `--no-search` to rely on feeds and Telegram.

## Check your software

Write one product per line: name, version, and whether it can be reached from the internet.

```text
nginx, 1.30.2, exposed
PostgreSQL, 16.1, internal
pkg:npm/lodash@4.17.20
```

Then run `intel-desk report --software list.txt`, or open **Check software for vulnerabilities** on the page and paste the list. You can leave the task empty to ask about threats to everything on the list. With `watch add` the list is checked again and again.

- **Products** such as servers and firewalls: use the name that the vendor uses. If nothing matches, the report suggests similar names. Up to 25 products.
- **Packages** of a programming language: write a [package URL](https://github.com/package-url/purl-spec), or give a CycloneDX JSON file that your build tool made. Up to 1,000 packages.
- **Exposed or internal** changes the time to fix. If you leave it out, the program counts it as exposed, which is the careful choice.
- **Without a version** only recent vulnerabilities are listed, and the report says how many older ones it could not check.

| In the report | Meaning |
|---|---|
| Remove now | The package itself is malicious |
| Fix within 3, 14 or 60 days | From the table in CISA's directive BOD 26-04. It binds US federal agencies and is a sound guide for others |
| Look for signs of an attack too | An update alone is not enough, because attackers may already be inside |
| Fix with the next upgrade | No sign that it needs to be sooner |
| Not rated yet | The databases have no rating. Read the text and decide |
| Chance of exploitation | EPSS, a statistical forecast for the next 30 days for all users, not for you |
| Fixes all that have a fix | The lowest version that closes every vulnerability with a known fix. It can belong to a newer release line, so check the vendor's notes first |

A report on software also has these files:

| File | Use it for |
|---|---|
| `vulnerabilities.csv` | The full list in Excel. The page shows the first 25 |
| `stix.json` | Import into a threat intelligence platform such as MISP or OpenCTI |
| `attack-layer.json` | Open in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) |

Reports on other digital threats have the last two as well, when a finding supports them.

**This is not a scanner.** It knows only what you list, and it does not see settings, missing features or fixes that a Linux distribution added without changing the version number.

**The report shows your weak points.** It is marked TLP:AMBER, which means: share it only with people who need it.

## Find domains that imitate yours

Write one line per domain: the name of your brand and the domain. Add other domains that you own, so that they are left out.

```text
Example, example.com, example.org
```

Then run `intel-desk report --lookalikes list.txt`, or open **Find domains that imitate yours** on the page. Up to 5 domains. The lookup takes one to five minutes per domain. It works without a key, and with a key the report also covers news about abuse of your name.

| Level | Meaning |
|---|---|
| Act now | The page names your brand and asks for a password |
| Check today | The page names your brand, or the domain is less than 90 days old and has mail or a page of its own |
| Watch | A new domain without activity, or an older one with mail or a page |
| No sign seen | Old, a placeholder, without activity, or it leads to your own site |

- **A level is a sign, not proof.** Another business can have a similar name. Look at the page in an isolated browser before you accuse anyone.
- **First remove your own.** Many companies register similar names to protect themselves. Add these to your list.
- **If it is phishing:** block the domain in your mail and web filters, and send a complaint with a screenshot to the address in the report. It belongs to the company that registered the domain.
- **Page could not be opened** means that nobody looked. Check it by hand.
- **Not every name can be found.** Certificate logs are often busy and return only part of the names. Names of fewer than 5 letters are not searched there.
- `lookalikes.csv` has all of them for a block list. The addresses in it are not disarmed.

## Compare competitors

Write one company per line: name and website. If the program does not find a page, add its address at the end of the line.

```text
Mixpanel, mixpanel.com
PostHog, posthog.com, jobs.ashbyhq.com/posthog
```

Then run `intel-desk report --competitors list.txt`, or open **Compare competitors** on the page and paste the list. Up to 10 companies. You can leave the task empty to ask what they are doing and where they are heading.

| In the report | Meaning |
|---|---|
| Price | An amount that the pricing page shows, with the quote. Prices that appear only after moving a slider or signing in are missing |
| On request | The page says to contact sales |
| Price change | Compared with the last check. In a first report, with the copy that the Internet Archive saved before the period, if there is one |
| New jobs | Opened since the last check. In a first report, opened during the period, if the job board gives a date |
| Announcements | From the company's own feed, in its own words. Nobody checked the claims in them |
| – | Nothing was found, or it could not be read. "What could not be read" gives the reason |

- **Read the quote next to a price.** Plans that start at $0 and charge by use are cheap only on paper.
- **An open job is a plan, not a hire.** One role can be listed in several cities, and some jobs are never filled.
- **Job boards** of Greenhouse, Lever, Ashby and SmartRecruiters can be read. Others are reported as not found.
- `prices.csv` and `jobs.csv` have the full lists for Excel.
- With `watch add --competitors list.txt` you hear about a changed price, a clear shift in hiring or a new announcement. One or two jobs more or less are not reported, unless one is in a new department.

## Check a vendor

Write one line per company: name and website. Two numbers make the check more exact, and both are optional:

```text
Example, example.com
Other, other.com, 549300N8J06I8MRHU620, 1660134
```

- **LEI**, 20 characters, identifies the legal entity. Search for it at [search.gleif.org](https://search.gleif.org). You need it when several companies have the same name.
- **CIK**, up to 10 digits, exists only for companies that report to the US stock market authority. Search for it at [sec.gov](https://www.sec.gov/search-filings/cik-lookup).

Then run `intel-desk report --vendors list.txt`, or open **Check a vendor** on the page. Up to 10 companies. The records take less than a minute and need no key. With a key, the report also covers news, lawsuits and regulators.

| Level | Meaning |
|---|---|
| Stop and clarify | On the US sanctions list, inactive in the register, or bankrupt |
| Ask before you sign | In the last two years: a verified breach, or a report to investors about a cyber incident, a problem with the listing or unreliable accounts |
| Small points to clarify | An older or unverified breach, exploited flaws in its products, a new auditor, a lapsed entry in the register, no rule against forged mail, or no contact for security reports |
| No warning sign in the records | Nothing of the above in the records that could be read |
| Unclear | The register, the sanctions list or the breach data is missing |

- **A level is a reason to ask, not a verdict.** Send the company the line and its source, and ask what it did about it.
- **Sanctions are compared by name.** An entry can belong to another company with the same name. A company can also be owned by someone on the list, and this is not checked. Only the US list is used, so check those of the EU and the UK separately.
- **Large makers of software always have exploited flaws.** What matters is how fast they fix them.
- **Court registers are not searched.** Lawsuits appear only if the news or a website mentions them.
- `vendors.csv` has every record with its source.

To be told about changes, use the same option with `intel-desk watch add`.

## Trace a claim

Write the claim as one plain sentence, without "is it true that". Choose **Claim to trace** on the page, or add `--claim`:

```bash
intel-desk report --claim "Company X is about to buy company Y" --days 60 --channel some_channel
```

Look back further than usual, because a claim is often older than the first article about it. Telegram channels help most when you name them: the program searches the whole history of each channel, not only the chosen period.

| Status | Meaning |
|---|---|
| Confirmed by the party concerned | The company, person or authority concerned says so from its own knowledge |
| Denied by the party concerned | It says that the claim is false. That is not proof |
| Disputed | Some state it, and others reject it or the party concerned doubts it |
| Several independent sources say so | At least two publishers say that they know it for themselves, one of them rated A or B in `sources.toml` |
| Not confirmed | None of the above, however many sites repeat it |

- **Earliest text found** is not always the first. Deleted posts, closed groups and sites that were not searched can be older.
- **Named as the source, but not found** is the best place to continue by hand.
- **Date given in the text** means that the page itself had no date. It can be the date of a later change, so it is not used to decide who was first.
- `spread.csv` has every text with its date, its stance and the text it came from.
- With `watch add --claim`, more repeats of the same are not reported. A denial, a new independent source, an earlier text or a new status is.

Do not use it on rumours about private people. Such tasks are declined.

## See who is connected to whom

Add `--map` to any report, or choose **Map of connections** on the page. It needs a key.

- **Start from the number on a line** and find it in the table below the map. There you see the quote and its source.
- **Dashed** means suspected or claimed, **dotted** means denied, and a **thicker** line has more independent sources.
- **No line does not mean no connection.** The map only shows what one sentence in the findings says about both sides.
- Up to 24 names and 40 connections are shown. With more, the names with the most connections stay.
- `map.svg` opens in a browser or a drawing program, and `connections.csv` in Excel.

In our test the map added $0.21 to the cost of a report.

## What you get

Each report has its own folder under `output`:

| File | Use it for |
|---|---|
| `report.html` | Reading and printing |
| `report.md` | Pasting into a document |
| `sources.csv` | The source list in Excel, with a fingerprint of each text |
| `evidence.json` | Every text as it was collected, in case a page changes later |

`evidence.json` contains whole articles. Keep it for yourself and share the report.

## Read the grades

| Mark | Meaning |
|---|---|
| A to F | How reliable the best source behind the finding is. You decide this in `sources.toml`. Unknown sources get F |
| 1, 2, 3, 4, 6 | How credible the information is: confirmed by independent sources, probably true, possibly true, doubtful because sources disagree, cannot be judged |
| Confidence | How good the evidence is. High needs three independent sources, one of them rated A or B, and no evidence against it |
| Likelihood | How probable a judgement is, from "almost no chance" (1-5%) to "almost certain" (95-99%) |

"Likely" with low confidence means that it looks probable, but the evidence is thin.

**Before you use a report:** open the quotes behind the key points, read "What could not be read", and check the ratings of the sources that matter most.

## Telegram

**Public channels** need no account. The program reads the preview page that Telegram shows to everyone, up to about 200 messages back. Add channels with `--channel` or in `sources.toml`:

```toml
[[channels]]
name = "thehackernews"
site = "thehackernews.com"   # optional: counts the channel and the website as one source
reliability = "C"
```

**Groups**, and channels without a preview, can only be read through an account that already belongs to them:

1. Run `pip install -e ".[groups]"`.
2. Create an app at [my.telegram.org](https://my.telegram.org) and add `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` to `.env`.
3. Run `intel-desk telegram-login` and enter the code that Telegram sends you.
4. List the groups in `sources.toml` or with `--group`.

The program reads only the groups you list. It does not join groups, send messages, mark anything as read or collect member lists, and it replaces @names in messages with [user].

- The file in `telegram-session` gives full access to your account. Never share it. You can end the session in Telegram under Settings, Devices.
- Automated use can get an account limited or blocked. Consider a separate account for this work.
- Telegram's [content terms](https://telegram.org/tos/content-licensing) restrict automated collection and forbid using its data to train AI models. This program trains nothing, but the messages are sent to an AI model for analysis. Check that your use is allowed, and tell the group if you should.

## What it cannot do

- **Find Telegram channels for you.** You choose them.
- **Read pages behind a login or paywall, pages built entirely by scripts, PDF files, images or video.**
- **Get past a block.** If a site refuses or `robots.txt` says no, the report says so and moves on.
- **Know that a source is lying.** Two independent sources can be wrong together.
- **Always notice a shared origin.** Copied text is found by code. Reworded copies depend on Claude noticing them.
- **Always know when a page was published.** Pages without a date are included and marked "no date", so older events can slip in.
- **Watch in real time.** A watch checks once an hour at most, and it depends on what the sources publish.
- **Find everything in one check.** Search engines return different pages each time, and a check reads up to 40 texts. A second check soon after the first can still find something.
- **Research private people.** Such tasks are declined when a key is set. Offline mode cannot judge a task, so this is your responsibility.

A quote proves that the source said it. It does not prove that it is true.

## Privacy, law and cost

- With a key, the task and up to 40 collected texts go to OpenRouter and the provider of the model. Do not include secrets in a task.
- A software list goes out in parts. Product names go to NVD without versions. Names and versions of packages go to OSV. The model gets names without versions.
- For similar domains, the names go to Google's public DNS, to domain registries and to crt.sh. The program opens the front page of each domain that exists, so its owner can see your internet address.
- For a vendor check, the names go to the company register GLEIF, and the domains to Have I Been Pwned and Google's public DNS. The program opens one small file on each company's own site. Sanctions are compared on your computer.
- With a list of competitors, the text of their pricing pages goes to the model too, and the addresses of these pages go to the Internet Archive.
- Research leaves traces: the sites you read see your internet address.
- Follow the law and the terms of the sites you use. Laws on personal data also apply to public information.
- A report makes four model requests, and five when it is about digital threats. Competitors add one small request per company, a claim adds one, and a map adds two. In our tests a report cost $0.59 to $0.74 with Claude Opus 5.6. `INTEL_MAX_COST` stops new requests once a report has cost that much. The request that crosses the limit is still paid for, so set a limit at OpenRouter too.
- A cheaper model can be set with `INTEL_MODEL`. It must support structured outputs.

## Troubleshooting

| You see | Do this |
|---|---|
| `no public preview` | The name is wrong, or it is a group or closed channel. Use the account method |
| `robots.txt does not allow it` | Open the page yourself, or find the same information elsewhere |
| `OpenRouter rejected the key` | Create a new key and update `.env` |
| `the cost limit ... was reached` | Raise `INTEL_MAX_COST`, or shorten the period |
| `the watches used their budget` | Raise `INTEL_WATCH_BUDGET`, or wait for the next month |
| `the bot may not write to this chat` | Open your bot in Telegram and press Start |
| `Similar names: ...` | The product was not found. Use one of these names if it is yours |
| `no job board was found` | Open the company's careers page, click a job, and add the address of the job board to the list |
| `NVD` did not answer | It limits how often one address may ask. Run the report again after a few minutes |
| `not signed in` | Run `intel-desk telegram-login` |
| "Nothing that fits the task was found" | Add `--keywords`, look further back or add sources |
