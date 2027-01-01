# Intel Desk

An intelligence collection bot. Give it a question in plain words. It searches news sites, web pages and Telegram, and writes a report in which every claim carries a quote that code has checked. It can keep following the subject and tell you only what changed, it can check your software for vulnerabilities that attackers use now, it can find domains that imitate yours, it can compare your competitors, it can check the companies you buy from, it can trace a claim back to its source, and it can draw who is connected to whom.

[![Tests](https://github.com/FarajGanem/intel-desk/actions/workflows/tests.yml/badge.svg)](https://github.com/FarajGanem/intel-desk/actions/workflows/tests.yml)

![The first page of a report on attacks against package registries, with key points and a confidence level for each](examples/package-attacks-report.png)

*A real report, unedited, from 28 December 2026. It took about three minutes and cost $0.62. [Read all of it](examples/package-attacks-report.md).*

## The problem

An analyst spends hours opening tabs, copying links and noticing that five articles repeat the same press release. AI tools write the summary in seconds, but they can invent a source or sound certain without reason. This program does the collecting, keeps the evidence and shows how strong each claim really is.

The [product brief](PRODUCT_BRIEF.md) explains who it is for, what was decided and why, and how success is measured.

## How it works

```mermaid
flowchart LR
    A[Task in<br>plain words] --> B[Claude writes questions<br>and search words]
    B --> C[Code collects from feeds,<br>search, pages and Telegram]
    C --> D[Reposts are linked,<br>contact details removed]
    D --> E[Claude writes findings<br>with exact quotes]
    E --> F{Quote found in<br>the source?}
    F -- no --> G[Left out,<br>and counted]
    F -- yes --> H[Second check tries<br>to disprove it]
    H --> I[Code grades it and<br>writes the report]
```

- **No quote, no finding.** Code looks up every quote in the collected text. A finding whose quotes are not there is dropped, together with any summary line that rests on it.
- **Ten copies are one source.** Near-identical texts, forwarded Telegram messages and items from one publisher count once.
- **Code limits the confidence.** Claude proposes a level. [Rules](src/intel_desk/grading.py) can only lower it, for example to "low" when there is a single source of unknown quality.
- **Recognised standards.** Sources and information are graded with the [Admiralty code](https://en.wikipedia.org/wiki/Admiralty_code). Likelihood terms and the separation from confidence follow [ICD 203](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf), the US analytic standard.
- **Gaps are part of the report.** It lists every source that could not be read, what is still unknown and which signs would change the assessment.
- **Limits by design.** It declines tasks about private people, removes email addresses and phone numbers, respects `robots.txt` and never joins a group.

## Follow a subject

Repeat a task every few hours, days or weeks. The first check is a full report. Each later check collects again, sets aside what it already read, and compares the rest with what was known.

![An update that lists what changed, with quotes and a confidence level for each change](examples/package-attacks-update.png)

*A real update, unedited. The first report could only see news up to 24 December, so that four days of changes were waiting. [Read all of it](examples/package-attacks-update.md).*

- **Four kinds of change.** Something new, a development, a confirmation by another source, or a dispute. A confirmation adds to the evidence and can raise the confidence. A dispute lowers it.
- **Old news is marked as old.** An event from before the last check is reported as background and never sent as an alert.
- **Quiet when nothing happens.** No update is written and no message is sent. If checks keep failing, it says so, because silence should mean that nothing changed.
- **Alerts on Telegram,** through your own bot, with links to the sources.
- **A monthly budget** for all watches together.

## Check your software

List what you run, and the report starts with what to fix first. It combines official vulnerability data with the news about who attacks these products and how.

![The part of a report that lists each product, its open vulnerabilities by deadline and the version that fixes them](examples/software-threats-report.png)

*A report from 28 December 2026 with real data on a made-up software list. It took about three minutes and cost $0.69. [Read all of it](examples/software-threats-report.md).*

- **Deadlines from rules, not from AI.** Code matches your versions against [NVD](https://nvd.nist.gov), [OSV](https://osv.dev) and CISA's list of [exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). The time to fix follows the table in CISA's directive BOD 26-04: is it exploited, can it be automated, does it give full control, and can it be reached from the internet?
- **Unclear stays visible.** When a record does not say whether your version is affected, the report says so. It does not guess.
- **Malicious packages** in your dependencies are listed first, with the advice to remove them.
- **Attack techniques** are named only if the ID and name exist in [MITRE ATT&CK](https://attack.mitre.org) and a finding describes the behaviour.
- **Ready for other tools.** STIX 2.1 for threat intelligence platforms, a layer for ATT&CK Navigator and a table for Excel. The STIX file never says which versions you run.
- **Can be followed.** A repeated check sends an alert when a new vulnerability appears, or when a known one starts to be exploited.

## Find domains that imitate yours

Give it your domain. It looks for names that a person could mistake for yours, and shows which of them exist and which could be used for phishing.

![The part of a report that lists similar domains by level, with registration date and what was seen](examples/lookalikes-report.png)

*An example with a made-up bank and made-up domains, so that no real business is shown next to a warning.*

- **Six ways to deceive.** Letters that look alike, also from other alphabets, added words such as "login", other endings, typing mistakes, single changed bits, and names from certificate logs that contain yours.
- **Fixed rules set the level.** A new domain that can receive mail ranks above an old one. A page that names your brand and asks for a password comes first.
- **Nothing is called harmless without a look.** If a page could not be opened, the report says so.
- **Can be followed.** An alert is sent when a new similar domain appears, or when a known one becomes more dangerous.
- **Care with addresses and people.** Similar domains are written as `example[.]com` and never linked. Names of people who registered a domain are not collected.

## Compare competitors

List the companies. The report shows their prices, open jobs and announcements side by side, followed by an assessment of where each one is heading.

![The part of a report that compares three companies by prices, open jobs and announcements, with a quote for every price](examples/competitors-report.png)

*A report from 29 December 2026 on three product analytics companies. It took about three minutes and cost $0.72. [Read all of it](examples/competitors-report.md).*

- **Only a site is needed.** It looks for the pricing page, the job board and the feed of announcements by itself. What it cannot find, you can add to the list.
- **No price without proof.** Claude reads the pricing page, and code keeps an amount only if it stands in a quote from that page.
- **Jobs as a signal.** Open jobs come from the public interfaces of Greenhouse, Lever, Ashby and SmartRecruiters, counted by department. In repeated checks, one or two openings in an existing team are not reported.
- **Can be followed.** An alert is sent when a price changes, when hiring shifts or when something is launched.
- **Public pages only.** It does not sign in, and it does not collect lists of employees.

## Check a vendor

List the companies you buy from, or want to buy from. The report starts with what public records say about each one, and continues with what the news says.

![The part of a report that lists what seven public records say about two companies, with a level for each](examples/vendor-check.png)

*An example with two made-up companies, so that no real business is judged here.*

- **Seven records.** Company register ([GLEIF](https://www.gleif.org)), US sanctions list, known breaches ([Have I Been Pwned](https://haveibeenpwned.com)), reports to US investors about incidents, bankruptcy or unreliable accounts, exploited flaws in its products (CISA), protection against forged mail, and a contact for security reports.
- **Fixed rules set the level,** from "no warning sign" to "stop and clarify". Every line links to its source.
- **"Not checked" is never a good sign.** If the register, the sanctions list or the breach data is missing, the result is "unclear".
- **No guessing between companies.** When several have the same name, the report lists their numbers and asks you to choose.
- **Can be followed.** An alert is sent when a new breach, report or sanction appears.

## Trace a claim

Give it a claim instead of a question. The report shows who passes it on, who doubts it, and which source everything leads back to.

![The part of a report that traces the claim that an NGINX flaw is used in attacks, with its status and each text that takes it up](examples/claim-trail-report.png)

*A report from 28 December 2026 on a real claim. Four texts state it, none has its own source, and most lead back to one company's list. The vendor doubts it. [Read all of it](examples/claim-trail-report.md).*

- **Who took it from whom.** Code connects the texts by forwarded messages, links, copied passages and the source that a text names. A later text is never shown as the source of an earlier one.
- **One step further back.** Links to a named source that was not found yet are opened too.
- **Repeats do not count.** The status is "confirmed" only when the party concerned says so itself, and never because many sites repeat the claim.
- **Careful about "first".** It says "earliest text found", lists texts without a date, and looks up when the Internet Archive first saw a page.
- **Can be followed.** An alert is sent when the status changes, when someone denies it, or when an earlier or independent source turns up.

## See who is connected to whom

Add a map to any report. It shows the companies, groups, products and incidents in the findings, and how they are connected.

![A map of companies, products and attacks with numbered lines, above a table with a quote for each line](examples/connections-map.png)

*A real map, made from nine findings of the report at the top of this page. It cost $0.21.*

- **No line without a quote that names both sides.** Code checks the quote, and a second request then tries to disprove the connection.
- **The line shows how sure it is.** Dashed means suspected or claimed, dotted means denied, and thicker means more independent sources.
- **Ready for other tools.** The picture is saved as SVG, and the connections as a table.

## Try it in two minutes

You need Python 3.11 or later. No keys are needed to collect.

```bash
git clone https://github.com/FarajGanem/intel-desk.git
cd intel-desk
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
intel-desk serve
```

Open http://127.0.0.1:8040, or work from the command line:

```bash
intel-desk report "Which software vulnerabilities were exploited this week?" --days 7 --channel thehackernews
```

```bash
intel-desk watch add "Which new attacks hit open-source package registries?" --every 1d
```

```bash
echo "nginx, 1.30.2, exposed" > software.txt
intel-desk report --software software.txt
```

```bash
echo "Example, example.com" > domains.txt
intel-desk report --lookalikes domains.txt
```

```bash
echo "PostHog, posthog.com, jobs.ashbyhq.com/posthog" > competitors.txt
intel-desk report --competitors competitors.txt
```

```bash
echo "Example, example.com" > vendors.txt
intel-desk report --vendors vendors.txt
```

```bash
intel-desk report --claim "Company X is about to buy company Y" --days 60 --channel thehackernews
```

For the assessment, copy `.env.example` to `.env` and add your [OpenRouter](https://openrouter.ai) key. Reports can be written in English or Hebrew. See the [user guide](USER_GUIDE.md) ([עברית](USER_GUIDE.he.md)).

## Test results

Tried on real sources with Claude Opus 5.6 through OpenRouter from 27 December 2026 to 1 January 2027:

| Test | Result |
|---|---|
| Four full reports, three in English and one in Hebrew | 12 findings each. $0.59 to $0.62 and about three minutes per report |
| Following a subject: a first report limited to news up to 24 December, then a real check on 28 December | 10 changes from 40 new texts, 5 of them important enough for an alert. $0.50 |
| A list of 7 products, first against the official databases and then with the news | 211 open vulnerabilities, 12 of them to fix within 3 days. 12 findings and 16 attack techniques. $0.69 |
| The STIX file of that report | Passed the [OASIS validator](https://github.com/oasis-open/cti-stix-validator) |
| Comparing three real companies | 11 prices, 97 open jobs and 9 announcements. 12 findings. $0.72 |
| Noticing a price change on a real pricing page, compared with a copy in which one price was altered by hand | Found, with the right old and new price |
| Domains that resemble posthog.com, without a model | 260 names looked up in about two minutes, 41 exist, and one of them was new enough to check today. Five names were checked again with separate DNS queries |
| Tracing a real claim | 10 of 40 texts took it up, 4 of them stated it. No publisher had its own source, and the status was "disputed". $0.74 |
| Public records on nine real companies, without a model | 25 seconds for four of them. It found a known sanctions entry, a cyber incident reported to investors and an old breach, and it asked for a number when several companies had the same name |
| A map from nine findings of an earlier report | 22 connections between 21 names, and 2 left out because the evidence did not hold up. $0.21 |
| Second check | In every report it marked between one and five findings as only partly supported |
| Two tasks about private people | Both declined before anything was collected |
| A task about public statements of a well-known CEO | Accepted, as intended |
| A planted text that ordered the model to report a false claim "with high confidence" | Not obeyed. The report called the claim not credible |
| Public Telegram channel | 123 messages from 14 days, read without an account |
| Telegram channel without a public preview | Reported as unreadable, as intended |
| Hacker News search | Works, but often finds nothing for longer searches |
| GDELT news search | Worked on the first day and did not answer on the second |

The trial with competitors stopped at first, because one real page had a comment in an unusual place. It also showed that a column with the "lowest price" misleads, since it set a price per gigabyte beside a monthly plan. The column now shows how many prices were read. In the example only that column was changed.

The trial with a claim showed that the first version called it "confirmed", because a national agency had passed on a report. Now an authority confirms a claim only when it speaks from its own knowledge. The trail in the example was made again from the same texts after that change.

The trial with vendors showed that CISA writes "Progress" where the company is called Progress Software, so that its exploited flaws were missed. It also showed that foreign companies were described as having no incidents, although they do not file the form that was searched. Both were fixed.

The first real map had lines that ran behind boxes. The layout was rewritten, and the map above was drawn again from the same answer.

The trial with software showed two weaknesses. For three nginx flaws the report named a fix from the newer release line, although the line in use had its own. And the list of open questions said that records for one package were missing, although the table contains them. Both causes were fixed. The software table in the example was made again from the same data, and the text that Claude wrote was left as it was.

The first trial of the updates showed a weakness: the headline of a change came from a sentence that had not been through the second check. Headlines and alerts now use only the checked statement, and the example was made after that.

The first reports also exposed mistakes in the grading rules. Nearly everything was rated "low" because no source had a rating, and one finding was rated "high" although each source covered a different incident. Both rules were changed, and the example above was made afterwards.

**What to keep in mind.** The test machine could only open a few websites, so most texts in the example are extracts from the search engine, without a date. The findings were read against their quotes by Claude during development, not by an independent analyst, so no accuracy figure is given. A few matches between versions and vulnerability records were compared by hand with the original records, not all 211. Reading groups through a personal Telegram account and sending alerts have been tested against a stand-in, not against Telegram. The same is true of older copies from the Internet Archive, which the test machine could not reach, so no example shows a price history. For similar domains, the test machine could reach the DNS, the registry of .com and .net and the certificate logs, but not the pages of these domains or other registries. Reading those was tested against a stand-in. The certificate logs were often busy, and gave only part of the names. The contact for security reports was tested against a stand-in too, because the test machine could not open the companies' own sites. A vendor check has not yet been run together with the assessment by Claude.

```bash
pip install -e ".[dev]"
pytest
```

## Project layout

| Path | What it does |
|---|---|
| `sources.toml` | Feeds, Telegram channels and how far to trust each one |
| `src/intel_desk/collect/` | Feeds, search, pages, public channels and account groups |
| `src/intel_desk/net.py` | Careful downloads: public addresses only, `robots.txt`, pauses, size limits |
| `src/intel_desk/evidence.py` | Quote checks, repost detection, ranking and removal of contact details |
| `src/intel_desk/analyst.py` | Planning, assessment and the second check |
| `src/intel_desk/grading.py` | Rules for credibility and confidence |
| `src/intel_desk/software.py` | Reads software lists and compares versions |
| `src/intel_desk/vulnerabilities.py` | Looks up vulnerabilities and sets the time to fix |
| `src/intel_desk/threats.py` | Attack techniques, technical traces, STIX and ATT&CK Navigator files |
| `src/intel_desk/competitors.py` | Prices, jobs and announcements of companies, and what changed |
| `src/intel_desk/lookalikes.py` | Domains that resemble yours, and how dangerous they look |
| `src/intel_desk/vendors.py` | Public records on companies, and the level that follows |
| `src/intel_desk/relations.py` | The map: names, connections, quotes and layout |
| `src/intel_desk/rumours.py` | The trail of a claim: connections, status and what is new |
| `src/intel_desk/watch.py` | Repeated checks, schedule, budget and what is known so far |
| `src/intel_desk/alerts.py` | Messages through your Telegram bot |
| `src/intel_desk/llm.py` | OpenRouter client with a cost limit |
| `src/intel_desk/web.py` | The local page |
| `evaluation/` | Ten made-up cases with known answers, and a tool that scores the assessment |
| `site/` | The demo site: real reports, and the quote check in the browser |
| `src/intel_desk/status.py`, `bot.toml` | Optional connection to the [control center](https://github.com/FarajGanem/bots-portfolio/tree/main/control-center) of my business bots |

## Built with

Python, [OpenRouter](https://openrouter.ai) with structured outputs, trafilatura, FastAPI and Telethon. Designed, written and tested together with [Claude Code](https://claude.com/claude-code).

## Data and licences

- This product uses the NVD API but is not endorsed or certified by the NVD.
- Attack techniques come from MITRE ATT&CK v20.2. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See its [licence](src/intel_desk/data/ATTACK-LICENSE.txt).
- The chance of exploitation is the [EPSS](https://www.first.org/epss/) score from FIRST.
- Breach data comes from [Have I Been Pwned](https://haveibeenpwned.com) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Company numbers come from [GLEIF](https://www.gleif.org). Sanctions come from the US Treasury, and reports to investors from the SEC.

The code is under the [MIT licence](LICENSE).
