# Intel Desk: product brief

An intelligence collection bot. It turns a question into a report in which every claim can be checked, and then follows the subject and reports what changed. It also checks a list of software against current attacks, finds domains that imitate a brand, compares competitors, checks vendors, traces claims to their source and maps who is connected to whom.

- **Stage:** Working prototype. Seven full reports and several updates were made from real sources. No analyst has judged them yet.
- **Basis of this brief:** The code, the tests and public sources. No users were interviewed, so statements about users are assumptions.

## Problem

Collecting open sources is slow, and most of the time goes to opening, copying and sorting. General AI assistants are fast, but a reader cannot easily tell a sourced claim from an invented one, or five independent reports from five copies of one. Existing open-source platforms such as [Taranis AI](https://github.com/taranis-ai/taranis-ai) serve teams that monitor many sources all day. They are heavy for one person with one question.

**The product is not the summary. It is a report whose weak points are visible.**

## Who it is for

| Person | What they need | Assumption to check first |
|---|---|---|
| Threat intelligence or security analyst | A sourced first draft in minutes | Checking the draft is faster than collecting by hand |
| Product or risk manager | An answer they can act on, and how sure it is | They read the confidence level, not only the summary |
| Researcher or journalist | The evidence, kept as it was on that day | They need the original text later |

## Scope

**Included:** news feeds, web search, single pages, public Telegram channels, groups the user already belongs to, repeated checks with alerts on Telegram, vulnerabilities in a list of software, domains that imitate a brand, prices, jobs and announcements of competitors, public records on vendors, tracing a claim to its source, a map of connections, reports in English and Hebrew.

**Left out on purpose:**

- **Research on private people.** The harm is large, and the user's reason cannot be verified.
- **Joining groups or using cover accounts.** It deceives people and breaks platform rules.
- **Getting around blocks, logins and paywalls.** The report names the gap instead.
- **Scanning computers.** Scanners do this well. The user brings a list, and the product adds what attackers do now.
- **Real-time monitoring.** Platforms with large teams do this better. A check every few hours fits the people above.

## Key decisions

| Decision | Why | What it costs |
|---|---|---|
| No checked quote, no finding | An invented source destroys trust in the whole report | A real finding is lost when it is quoted inexactly. The report says how many were left out |
| Rules can lower confidence but never raise it | Models tend to sound sure | Some solid findings from a single good source look weaker than they are |
| Unknown sources are rated F | Guessing a rating would hide a judgement that belongs to the analyst | Someone has to maintain the ratings |
| A second request tries to disprove each finding | The writer of a claim is a poor judge of it | More cost and time per report |
| A check compares with known findings, not with old pages | People want to know what changed in the world, not on a page | The model has to judge what is new, so rules lower the importance of old and undated events |
| Silence has to mean that nothing changed | A monitor that fails quietly is worse than none | One message after three failed checks |
| Time to fix comes from CISA's public table, not from the model | A deadline has to be explainable, and the same input has to give the same answer | It knows nothing about what a system is worth to its owner |
| Versions are not sent to the model | A list of outdated software is useful to an attacker | Claude cannot say whether a described attack fits the version |
| A similar domain gets a level by rule, and is never called malicious | A wrong accusation can harm an honest business | The person has to look at the page before acting |
| A price needs a quote from the pricing page | A wrong price leads to a wrong decision, and models misread tables | Prices behind sliders or a sign-in are missing |
| Few jobs are not news | Openings come and go every day, and an alert has to mean something | The first hire in an existing team goes unnoticed |
| Missing records make a vendor "unclear", never "fine" | The most dangerous answer is a green light that nobody checked | More companies end up as "unclear" until someone adds a number |
| The program does not choose between companies of the same name | Blaming the wrong company is worse than no answer | The user has to look up a number |
| A line on the map needs one quote that names both sides | A wrong connection is believed quickly, because pictures convince | Connections that follow only from several sentences are missing |
| A claim is never called true | The program sees who says what, not what happened | People who want a verdict get a status and have to decide themselves |
| Collected text is saved | Pages change and disappear | Copies need care with copyright and personal data |

## Success metrics

**Main metric:** minutes from question to a report that the analyst is willing to send, including checking.

**Limit that must hold:** no finding cites a source that does not contain the quote.

### Before launch

The targets are proposals.

| Metric | Target | Result |
|---|---|---|
| Findings that a person confirms from their quotes | at least 9 of 10 | Not measured yet |
| Findings rated too confidently, in a person's view | at most 1 of 10 | Not measured yet |
| Important events missed, compared with a manual search | at most 2 of 10 | Not measured yet |
| Cost of one report | under $1 | $0.59 to $0.74 in seven reports |
| Vulnerabilities matched to the right version, compared with vendor advisories | at least 95 of 100 | Not measured yet. A few were compared by hand |
| Alerts that a person finds worth the interruption | at least 8 of 10 | Not measured yet |
| Cost of one check with news | under $0.30 | $0.34 to $0.51. Missed |

### After launch

| Metric | Can it be measured today? |
|---|---|
| Statements left out because the evidence did not hold up | Yes, the number is in every report |
| Sources that could not be read | Yes, listed in every report |
| Findings that the analyst changed | No, and this is the most important gap |

## Risks

| Risk | Answer today | Still open |
|---|---|---|
| A real quote is misunderstood | A second check, and the quote next to the claim | Whether people read the quotes |
| Collected text tries to give the model orders | The model has no tools while it reads, and its quotes are checked | A manipulated source can still colour the wording |
| Several sources repeat one false claim | Copies count once, and Claude looks for a shared origin | Coordinated campaigns that reword the claim |
| A vulnerability is missed because a product has another name in the database | Similar names are suggested, and unread records are counted | Products that no database covers |
| A company changes its site and the pages are no longer found | The report names what is missing, and the user can give the address | Job boards other than the four supported ones |
| Misuse against individuals | Tasks about private people are declined, contact details are removed | Offline mode cannot judge a task |
| Platform terms, above all Telegram's | Public previews by default, account access only after sign-in | The user has to check their own case |

## Next steps

1. **Measure the assessment** on the ten made-up cases in [evaluation/](evaluation/). Their answers are known, and the scoring tool is ready. The full run is still missing.
2. **Let the analyst mark findings** as right or wrong, to learn from corrections.
3. **Bring down the cost of a check**, for example with a cheaper model for the first comparison.
4. **Suggest Telegram channels** that trusted sources often link to.
