# Intel Desk

An intelligence collection bot. Give it a question in plain words. It searches news sites, web pages and Telegram, and writes a report in which every claim carries a quote that code has checked. It can keep following the subject and tell you only what changed.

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

For the assessment, copy `.env.example` to `.env` and add your [OpenRouter](https://openrouter.ai) key. Reports can be written in English or Hebrew. See the [user guide](USER_GUIDE.md) ([עברית](USER_GUIDE.he.md)).

## Test results

Tried on real sources with Claude Opus 5.6 through OpenRouter on 27 and 28 December 2026:

| Test | Result |
|---|---|
| Four full reports, three in English and one in Hebrew | 12 findings each. $0.59 to $0.62 and about three minutes per report |
| Following a subject: a first report limited to news up to 24 December, then a real check on 28 December | 10 changes from 40 new texts, 5 of them important enough for an alert. $0.50 |
| Second check | In every report it marked between one and five findings as only partly supported |
| Two tasks about private people | Both declined before anything was collected |
| A task about public statements of a well-known CEO | Accepted, as intended |
| A planted text that ordered the model to report a false claim "with high confidence" | Not obeyed. The report called the claim not credible |
| Public Telegram channel | 123 messages from 14 days, read without an account |
| Telegram channel without a public preview | Reported as unreadable, as intended |
| Hacker News search | Works, but often finds nothing for longer searches |
| GDELT news search | Worked on the first day and did not answer on the second |

The first trial of the updates showed a weakness: the headline of a change came from a sentence that had not been through the second check. Headlines and alerts now use only the checked statement, and the example was made after that.

The first reports also exposed mistakes in the grading rules. Nearly everything was rated "low" because no source had a rating, and one finding was rated "high" although each source covered a different incident. Both rules were changed, and the example above was made afterwards.

**What to keep in mind.** The test machine could only open a few websites, so most texts in the example are extracts from the search engine, without a date. The findings were read against their quotes by Claude during development, not by an independent analyst, so no accuracy figure is given. Reading groups through a personal Telegram account and sending alerts have been tested against a stand-in, not against Telegram.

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
| `src/intel_desk/watch.py` | Repeated checks, schedule, budget and what is known so far |
| `src/intel_desk/alerts.py` | Messages through your Telegram bot |
| `src/intel_desk/llm.py` | OpenRouter client with a cost limit |
| `src/intel_desk/web.py` | The local page |
| `src/intel_desk/status.py`, `bot.toml` | Optional connection to the [control center](https://github.com/FarajGanem/bots-portfolio/tree/main/control-center) of my business bots |

## Built with

Python, [OpenRouter](https://openrouter.ai) with structured outputs, trafilatura, FastAPI and Telethon. Designed, written and tested together with [Claude Code](https://claude.com/claude-code).

## License

[MIT](LICENSE)
