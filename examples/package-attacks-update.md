# Software Supply Chain Attacks and Malicious Packages: Incidents and Attribution

Intelligence update

- Task: Which software supply chain attacks and malicious packages were reported, and who is behind them?
- Changes since: 2026-12-24 20:41 UTC
- Written: 2026-12-28 20:44 UTC
- Based on: 40 new items, out of 172 collected
- Analysis: anthropic/claude-opus-5.6

> Written with AI. A person must review it before anyone relies on it.

## What changed

**StepSecurity says that on 24 December 2026 two Adoptium bot accounts pushed 61 commits to 11 Adoptium repositories, and that the exposed marketplace signing key was used to re-sign a modified Temurin 17 Linux x64 marketplace listing.**

New, notable. Confidence: low. Grade: B3.

What is different: This is an additional CI compromise not covered by the known findings, and here a stolen signing key was actually used.

> On 24 December 2026, two Adoptium bot accounts (GitHub accounts used by automation), \`eclipse-temurin-bot\` and \`adoptium-bot\`, pushed 61 commits, including reverts, to 11 Adoptium repositories between 12:49 and 16:03 UTC. [45]

> The marketplace signing key was then used to re-sign a modified Temurin 17 Linux x64 marketplace listing whose download link pointed at an outside host. [45]

> Two Bot Accounts Exposed Release Secrets, Reached Azure, and Re-Signed a Temurin Marketplace Listing - StepSecurity [45]

*Confidence was lowered by rule, because of the number or rating of sources.*

**Backdoored AdalFlow versions 1.1.5 to 1.1.13 were published to PyPI on December 24, 2026 and run a credential stealer on import; version 1.1.4 is the last clean release.**

New, notable. Confidence: moderate. Grade: B1.

What is different: This is a further PyPI package compromise that no known finding covers.

> The incident, which took place on December 24, 2026, involved backdoored versions 1.1.5 to 1.1.13 that run a credential stealer targeting artificial intelligence (AI) API keys, cloud credentials, SSH keys [35]

> AdalFlow Compromised on PyPI: Versions 1.1.5 to 1.1.13 Ship a Credential Stealer That Runs on Import [44]

> \| \`adalflow\` (PyPI) \| \`1.1.4\` \| Clean. Last release that matches the repository. \| [44]

*Confidence was lowered by rule, because of the number or rating of sources.*

**HashiCorp says that it found no evidence that its Signore1 release-signing key was compromised or exfiltrated, and no evidence that published releases were compromised.**

Disputed, notable. Confidence: low. Grade: C4.

This disputes the earlier finding: Attackers abused trusted GitHub bots across 12 repositories in a supply chain attack on HashiCorp, exposing CI secrets and software signing credentials.

> it found no evidence that its Signore1 release-signing key was compromised or exfiltrated, no unauthorized successful release signing between 4 and 8 December [47]

> has found no evidence that published community or enterprise releases were compromised, and has restricted new releases while it investigates [47]

> HashiCorp has confirmed the incident in HCSEC-2026-64, published on 7 December at 18:51 UTC [47]

**StepSecurity says that on 26 December 2026 a maintainer account was used to open pull requests in six Open Mercato repositories, and that 32 stored CI secrets, including npm and signing keys, were exposed.**

New, notable. Confidence: low. Grade: B3.

What is different: This is a new CI secret theft that no known finding covers.

> On 26 December 2026, a maintainer account with write access to the Open Mercato GitHub organization was used to open pull requests in six repositories between 15:24 and 19:45 UTC. [48]

> A Compromised Maintainer Account Targeted Six Repositories and Exposed 32 Stored CI Secrets, Including npm and Signing Keys - StepSecurity [48]

*Confidence was lowered by rule, because of the number or rating of sources.*

**SafeDep disclosed CryRaster, an npm campaign that splits delivery of the CryBound RAT across raster-svg, raster-decode and raster-run; the first two were published on December 18, 2026 and removed on December 22.**

New, notable. Confidence: low. Grade: C3.

What is different: This is a new npm malware campaign that no known finding covers.

> SafeDep disclosed CryRaster, a split-package npm malware campaign delivering the CryBound RAT [28]

> were published on December 18, 2026 and removed from npm on December 22; [28]

> The malware kit, according to SafeDep, is split across the three packages so that no single package detonates the attack. [34]

> "No public package runs anything. raster-svg reads a file," SafeDep said. "raster-decode decrypts a buffer and checks that it is a Windows program. [34]

> In the final stage, "raster-run" serves as a launcher for the installer. [34]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**Redis says that the attacker entered through a service used to manage software test results and took 8.4 MB of backup data from 26 databases; Redis replaced the packages.redis.io signing key on 16 December.**

Developed further, minor. Confidence: low. Grade: B3.

Before: Redis confirms that a GitHub supply chain attack exposed customer data, with 8.4 MB of backup data stolen from 26 customer databases using a compromised access key.

What is different: The entry point and the replacement of the package signing key are added to the known data theft, whose size is unchanged.

> On 13 December, the attacker got into a service Redis uses to manage software test results and used a compromised access key to read stored credentials. [49]

> The attacker also retrieved 8.4 MB of backup data from 26 entry-level databases, and Redis has contacted their owners. [49]

> Redis replaced the packages.redis.io signing key on 16 December with separate APT and RPM keys, and re-signed both repositories. [49]

*This happened on 2026-12-16, before the last check. It is new here only.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**An attacker used the pyxcp maintainer's GitHub account to publish releases 0.31.1 and 0.31.2 with a stealer to PyPI; both were removed on 9 Dec 2026, and version 0.31.0 is unaffected.**

New, minor. Confidence: moderate. Grade: B1.

What is different: This is an additional PyPI compromise through a hijacked GitHub account that no known finding covers.

> A malicious user gained access to the pyxcp maintainer's GitHub account and pushed to master, and the Trusted Publishing workflow turned that into releases 0.31.1 and 0.31.2, both carrying a stealer. [19]

> Both versions were removed from PyPI on 9 Dec 2026. Version 0.31.0 is unaffected. [19]

> Socket's Threat Research Team analyzed two malicious releases of the PyPI package \`pyxcp\`, published on December 9, 2026. [33]

*This happened on 2026-12-09, before the last check. It is new here only.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**QiAnXin attributes Operation GOLDPAN to Lazarus and says that it holds data on more than 2,300 victims across 94 countries and regions; developers were lured into running trojanized React projects.**

New, minor. Confidence: low. Grade: F6.

What is different: This adds a named actor and a victim count for a campaign against developers that no known finding covers.

> QiAnXin’s RedDrip Team attributes Operation GOLDPAN to Lazarus, which it equates with the activity tracked as DeceptiveDevelopment and Contagious Interview; some other vendors track that cluster separately from Lazarus. [39]

> QiAnXin holds data on more than 2,300 victims across 94 countries and regions and says serial numbers in two channels have passed 10,000. [39]

> had them run trojanized React projects, mostly named AICryptoTrader, hosted on single-use GitHub accounts [39]

*The sources give no date, so this may be older than it looks.*

**The DEUTZ SerDia updater attack is reported to have hit over 1,000 devices; no threat actor is named, and the tooling is described as consistent with an ARTEX-derived framework.**

Developed further, minor. Confidence: low. Grade: F6.

Before: A weekly news roundup lists a DEUTZ update compromise and an IkonRAT supply chain attack.

What is different: The known finding only listed the DEUTZ compromise, and the new reports add its scale and the state of attribution.

> DEUTZ SerDia updater attack hit over 1,000 devices [26]

> Microsoft states these patterns alone do not prove an agentic framework directed the operation. No threat actor is named. [23]

> No named actor; tooling consistent with an ARTEX-derived AOF [43]

*The sources give no date, so this may be older than it looks.*

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**piwheels says that malicious PyPI packages ran on four of its builders, that it deleted and rebuilt around 600 versions, and that anyone who installed one of the malicious packages' wheels was not affected.**

New, minor. Confidence: low. Grade: F6.

What is different: This is a new attack on package build infrastructure that no known finding covers.

> piwheels blog - Malicious PyPI packages targeting piwheels builders [13]

> The payload ran on four builders between 14:38 and 17:07 UTC. We can't tell whether the attacker sent any commands, so we treated those builders as compromised. [13]

> every build those builders made after their first malicious run (around 600 versions) was deleted and has been rebuilt [13]

> the wheels themselves contained no malicious code, so anyone who installed one was not affected [13]

*Confidence was lowered by rule, because of the number or rating of sources.*

## What could not be read

- GDELT news search: the site could not be reached
- 37 pages not opened, the site could not be reached: pkgradar.com, threat.myanna.net, threatintel.leitwacht.eu, thehackernews.com, pwn.watch, intel.fencer.dev, stepsecurity.io, vigihq.com, research.jfrog.com, semgrep.dev, hol.org, blog.piwheels.org, windowsforum.com, intel.threadlinqs.com, loginsoft.com, cyberjames.substack.com, socket.dev, news.lyntev.com, dfirwire.com, radixical.com, threatroundup.com, lastweek.lazarus.day, cybersixt.com, dprk-research.kmsec.uk, radar.offseq.com, indagolabs.eu
- 1 page not opened, the site answered 403: github.com

## Sources

| # | Source | Published | Rating |
|---|---|---|---|
| 13 | blog.piwheels.org: piwheels blog - Malicious PyPI packages targeting piwheels builders <https://blog.piwheels.org/2026/12/malicious-pypi-packages-targeting-piwheels-builders/> | no date | F |
| 14 | cyberjames.substack.com: The DEUTZ SerDia supply chain attack: an AI agent revised its malware <https://cyberjames.substack.com/p/the-deutz-serdia-supply-chain-attack> | no date | F |
| 15 | cybersixt.com: Contagious Interview — Threat Actor \| CyberSIXT <https://cybersixt.com/actor/contagious-interview> | no date | F |
| 16 | dfirwire.com: AI Framework Behind DEUTZ SerDia Supply-Chain Compromise — DFIR Wire <https://dfirwire.com/articles/ai-framework-behind-deutz-serdia-update-compromise-says-microsoft> | no date | F |
| 17 | dprk-research.kmsec.uk: feed \| DPRK research <https://dprk-research.kmsec.uk/> | no date | F |
| 18 | github.com: Malicious code in mailreader (PyPI) · GHSA-p2gv-9m7v-8m8m · GitHub Advisory Database · GitHub <https://github.com/advisories/GHSA-p2gv-9m7v-8m8m> | no date | C |
| 19 | hol.org: Hijacked pyxcp account shipped an import-time stealer to PyPI <https://hol.org/blog/pyxcp-pypi-compromise> | no date | F |
| 20 | indagolabs.eu: PolinRider: North Korean fake job interview malware funded by an entity the EU sanctioned for aiding Russia - Indago Labs <https://indagolabs.eu/polinrider-north-korean-fake-job-interview-malware-funded-by-an-entity-the-eu-sanctioned-for-aiding-russia/> | no date | F |
| 21 | intel.fencer.dev: npm: Malicious packages published to npm on 2026-12-17 (65) · Fencer Intel <https://intel.fencer.dev/malware/i/npm-malware-2026-12-17> | no date | F |
| 22 | intel.fencer.dev: hxxps://intel.fencer.dev/outages/p/npm/feed?format=atom <https://intel.fencer.dev/outages/p/npm/feed?format=atom> | no date | F |
| 23 | intel.threadlinqs.com: DEUTZ SerDia Update Supply Chain Attack: Detection &amp; IOCs <https://intel.threadlinqs.com/threat/TL-2026-8313> | no date | F |
| 24 | intel.threadlinqs.com: Lazarus Group GoldPan Fake Interviews: Detection &amp; IOCs <https://intel.threadlinqs.com/threat/TL-2026-8623> | no date | F |
| 25 | lastweek.lazarus.day: LW51: GOLDPAN victim triage, CITA Lab recruitment, and blockchain loaders \| lastweek.lazarus.day <https://lastweek.lazarus.day/last-week-in-dprk-cyber-2026-w51/> | no date | F |
| 26 | news.lyntev.com: DEUTZ SerDia updater attack hit over 1,000 devices \| Lyntev News <https://news.lyntev.com/news/deutz-serdia-updater-attack> | no date | F |
| 27 | pkgradar.com: npm malware, December 2026: 365 advisories \| PkgRadar <https://pkgradar.com/malware/npm/2026-12> | no date | F |
| 28 | pwn.watch: Supply chain · pwn.watch <https://pwn.watch/c/supply-chain> | no date | F |
| 29 | radar.offseq.com: Analysis of Lazarus Fake Interview Campaign and Victim Fund Triage… \| Threat Radar <https://radar.offseq.com/threat/analysis-of-lazarus-fake-interview-campaign-and-victim-fund-triage-platform-96174f6b1cb5c91d> | no date | F |
| 30 | research.jfrog.com: That's Awkward - Official Milvus SDK on PyPI Hijacked, delivers a Credential Stealer that doesn't actually work - JFrog Security Research <https://research.jfrog.com/post/pymilvus-pypi-compromise/> | no date | F |
| 31 | semgrep.dev: On the first day of Christmas, attackers gave to me: a pymilvus cred stealer \| Semgrep <https://semgrep.dev/blog/2026/on-the-first-day-of-christmas-attackers-gave-to-me-a-pymilvus-cred-stealer/> | no date | F |
| 32 | socket.dev: Bex Supply Chain Attack Exfiltrates Cloud and Kubernetes Credentials Through Public GitHub Actions Logs \| Socket <https://socket.dev/blog/bex-compromise> | no date | B |
| 33 | socket.dev: pyxcp Supply Chain Compromise Uncovers Widespread Malware Distribution Across GitHub \| Socket <https://socket.dev/blog/pyxcp-compromise> | no date | B |
| 34 | thehackernews.com: CryRaster Hides 64 MB Windows Installer for CryBound RAT in npm Package's SVG Logo <https://thehackernews.com/2026/12/cryraster-hides-64-mb-windows-installer.html> | no date | C |
| 35 | thehackernews.com: Nine Backdoored AdalFlow Releases on PyPI Target AI API Keys and Cloud Credentials <https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html> | no date | C |
| 36 | threat.myanna.net: Supply chain attacks and malicious packages \| Threat Watch <https://threat.myanna.net/supply-chain/> | no date | F |
| 37 | threatintel.leitwacht.eu: Leitwacht Threat Intel · live npm supply-chain detections <https://threatintel.leitwacht.eu/> | no date | F |
| 38 | threatintel.leitwacht.eu: Confirmed malicious npm packages · Leitwacht Threat Intel <https://threatintel.leitwacht.eu/advisories> | no date | F |
| 39 | threatroundup.com: Lazarus Scores Hacked Developers by Wallet, Then Picks Its Targets – ThreatRoundup <https://threatroundup.com/news/lazarus-goldpan-npm-hijack-wallet-scoring-qianxin/> | no date | F |
| 40 | threatroundup.com: Contagious Interview (WaterPlum) – ThreatRoundup <https://threatroundup.com/threat-actors/contagious-interview/> | no date | F |
| 41 | vigihq.com: centaur-sdk-py PyPI Kubernetes and Secret Stealer \| Vigilance <https://vigihq.com/attacks/centaur-sdk-py-pypi-2026> | no date | F |
| 42 | windowsforum.com: Microsoft Links ARTEX to ConnectWise Breach, Reports DEUTZ Updater Attack <https://windowsforum.com/news/microsoft-links-artex-to-connectwise-breach-reports-deutz-updater-attack.457784/> | no date | F |
| 43 | loginsoft.com: DEUTZ SerDia Supply Chain Attack: AI Infostealer Explained <https://www.loginsoft.com/cybersecurity-news-advisories/deutz-serdia-ai-supply-chain-attack> | no date | F |
| 44 | stepsecurity.io: AdalFlow Compromised on PyPI: Versions 1.1.5 to 1.1.13 Ship a Credential Stealer That Runs on Import - StepSecurity <https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack> | no date | B |
| 45 | stepsecurity.io: Adoptium CI Incident: Two Bot Accounts Exposed Release Secrets, Reached Azure, and Re-Signed a Temurin Marketplace Listing - StepSecurity <https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin> | no date | B |
| 46 | stepsecurity.io: bex-co/bex Compromised: CI Secrets Exfiltrated Through Public GitHub Actions Logs - StepSecurity <https://www.stepsecurity.io/blog/bex-co-bex-compromise> | no date | B |
| 47 | stepsecurity.io: Seven Payloads in 80 Minutes: How the HashiCorp CI Attacker Adapted When Their Workflows Were Held - StepSecurity <https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline> | no date | B |
| 48 | stepsecurity.io: Open Mercato CI Incident: A Compromised Maintainer Account Targeted Six Repositories and Exposed 32 Stored CI Secrets, Including npm and Signing Keys - StepSecurity <https://www.stepsecurity.io/blog/open-mercato-ci-incident-maintainer-account-ci-secrets-npm> | no date | B |
| 49 | stepsecurity.io: Redis CI Compromise: Secret-Dumping Workflows Pushed From Two Engineer Accounts - StepSecurity <https://www.stepsecurity.io/blog/redis-ci-account-compromise-timeline> | no date | B |
| 50 | The Hacker News (Telegram): North Korea’s Lazarus hackers are going after encrypted Chrome and Edge passwords. <https://t.me/thehackernews/11030> | 2026-12-25 | C |
| 51 | The Hacker News (Telegram): ⚠️ An innocent-looking npm logo was hiding a 64 MB Windows malware installer. <https://t.me/thehackernews/11042> | 2026-12-28 | C |
| 52 | The Hacker News (Telegram): 🚨 Nine backdoored versions of the AdalFlow AI framework hit PyPI in under 2 hours. <https://t.me/thehackernews/11043> | 2026-12-28 | C |
| 1 | The Hacker News (Telegram): 🚨 HashiCorp urges users to pause automated Terraform and Vault upgrades after a supply chain attack. <https://t.me/thehackernews/10856> | 2026-12-08 | C |
