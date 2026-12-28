# Open-Source Software and Package Registry Attacks, Mid to Late December 2026

Intelligence report

- Task: Which attacks on open-source software and package registries were reported in the last two weeks, how did they work, and what should a software team watch for?
- Written: 2026-12-28 20:10 UTC
- Based on: 40 items from 22 separate publishers, out of 283 collected
- Analysis: anthropic/claude-opus-5.6

> Written with AI. A person must review it before anyone relies on it.

## Key points

- Attackers abused trusted accounts and tokens at Bex, Adoptium, Open Mercato and Redis to run malicious workflows. In the first three cases, encoded secrets were printed into public build logs. (Confidence: low)
- Two established PyPI libraries were backdoored. Users should avoid pymilvus 3.0.6 and adalflow 1.1.5 to 1.1.13. The first is removed and its payload failed; the second is quarantined and was built to steal developer secrets. (Confidence: low)
- Teams using Anacron 2.3-46 through 2.3-53 should upgrade to a fixed package, because those versions contain a root backdoor. (Confidence: moderate)
- Many other cases were newly created packages with internal-looking or cryptocurrency-themed names, or packages aimed at build and hosting services. (Confidence: low)
- Teams should check import-time code, .pth files, setup.py, install scripts, URL dependencies, workflow changes and encoded log output. Machines that installed malicious packages should be treated as compromised. (Confidence: low)

## Findings

### Which attacks on open-source projects and package registries (npm, PyPI, RubyGems, crates.io, Maven, NuGet, Go, VS Code extensions, GitHub Actions) were reported between 14 and 28 December 2026, and by whom?

No finding passed the checks for this question.

### How did each attack gain access and execute, for example through maintainer phishing, stolen tokens, typosquatting, dependency confusion, install scripts or compromised CI/CD workflows?

**1. Attackers with write access to bex-co/bex, Adoptium and Open Mercato used GitHub Actions jobs to print encoded CI secrets into public logs.**

Reported. Confidence: low. Grade: B3.

StepSecurity analysed all three cases and describes the same exfiltration method, and The Hacker News also reported the Bex case. How the accounts were first compromised is not stated.

> malicious commits were pushed directly to the \`main\` branch of \`bex-co/bex\` [28]

> It prints gzip+Base64 blobs prefixed \`EXFILB64::\` to stdout, where GitHub's literal-match secret masking cannot recognize them. [28]

> pushed 61 commits, including reverts, to 11 Adoptium repositories between 12:49 and 16:03 UTC. Many of those commits added GitHub Actions workflows written to print CI secrets [27]

> a maintainer account with write access to the Open Mercato GitHub organization was used to open pull requests in six repositories [30]

> Each pull request added or changed a GitHub Actions workflow written to print the repository's CI secrets [30]

*Confidence was lowered by rule, because of the number or rating of sources.*

**4. Redis says that an attacker used compromised GitHub tokens on December 14 to add malicious workflows to its repositories, and that backup data from 26 databases was taken.**

Reported. Confidence: low. Grade: C3.

This is the victim's own statement, and The Hacker News reported the same data loss. The available excerpt does not say whether any Redis release was altered.

> On December 14, an attacker used compromised GitHub tokens to add malicious workflows to public and internal Redis repositories. [11]

> the attacker retrieved 8.4 MB of backup data from a small set of 26 entry level Redis databases [11]

> GitHub Actions was disabled across 208 repositories. Investigation ongoing. [34]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**6. Several new npm and PyPI packages were probably named to match organisations' internal packages, so that installers would fetch the attacker's copy.**

Judgement. Likelihood: very likely (80-95%). Confidence: low. Grade: F6.

Vigilance reports copied or internal-style names in three cases, and the names in the paste.rs set suggest one company's internal components. The last inference rests on names alone.

> npm account \`apmix-release\` claimed names that match private workspaces in \`apmixai/apmixbot\` across 26 packages. [16]

> eight npm packages across ten releases landed in two waves targeting internal-style \`mtsso-\*\` and \`oa-skill\` names [18]

> The package copied the description, license, and \`centaur\_sdk\` module name from the internal SDK inside \`paradigmxyz/centaur\`. [17]

> None is a hijacked legitimate project, since none had earlier versions. [6]

*Each of these sources supports a different part of the finding.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**8. Two PyPI campaigns attacked services that build or install packages, piwheels and PyHost Cloud, by running code during build or installation.**

Reported. Confidence: low. Grade: C3.

piwheels describes its own incident and OX Security describes the PyHost Cloud campaign. piwheels says its users were not affected; OX says new PyHost Cloud waves followed package removals.

> The attack was on piwheels itself rather than piwheels users. [1]

> The payloads ran in \`setup.py\` at build time, and the wheels themselves contained no malicious code [1]

> We have now counted more than 40 malicious packages, all built for PyHost Cloud and all carrying the same Telegram bot token. [26]

> the platform lets users install packages from PyPI, and a malicious package runs its code during installation [26]

> PyPI has removed earlier packages, but that hasn’t stopped the campaign. [26]

*Each of these sources supports a different part of the finding.*

*Confidence was lowered by rule, because of the number or rating of sources.*

### Which packages, versions and users were affected, what did the malicious code do, and what is the current status of removal or remediation?

**2. The backdoored pymilvus 3.0.6, released through the project's own publishing workflow, has been removed from PyPI, and its payload failed before sending data.**

Reported. Confidence: moderate. Grade: C2.

The project issue and The Hacker News agree that the release pipeline was abused and that the stealer did not send data. The issue tells users to return to 3.0.5.

> \`3.0.6\` is removed from PyPI ✅, \`3.1.0rc122\` is removed from TestPyPI ✅ [5]

> The \`sre-ci-robot\` account pushed it straight to \`master\` and released it through this repo's own publishing workflow. [5]

> As published, the payload fails before sending anything: see the technical details. [5]

> The package was live for 30 minutes, but a bug prevented data theft. [36]

*Confidence was lowered by rule, because of the number or rating of sources.*

**3. StepSecurity found that adalflow versions 1.1.5 to 1.1.13 on PyPI steal AI API keys, cloud credentials and SSH keys on import; the package is quarantined.**

Reported. Confidence: low. Grade: C3.

The evidence is The Hacker News reporting StepSecurity's findings. The releases were uploaded directly to PyPI, and how publishing access was obtained is unknown.

> according to findings from StepSecurity [14]

> involved backdoored versions 1.1.5 to 1.1.13 that run a credential stealer targeting artificial intelligence (AI) API keys, cloud credentials, SSH keys, and other developer secrets upon importing them [14]

> the entire Python package has been quarantined on the Python Package Index (PyPI) [14]

> It's currently not known how the attackers managed to obtain publishing access. [14]

> Worse, the malware can survive uninstallation. [40]

*Confidence was lowered by rule, because of the number or rating of sources.*

**5. Google found a year-old root backdoor, CVE-2026-159651, in Anacron 2.3-46 through 2.3-53, and Debian removed it in 2.3-53.1.**

Reported. Confidence: moderate. Grade: B3.

BleepingComputer gives detailed version data and The Hacker News reports the same discovery. This is a distribution package rather than a language registry, but it is an attack on an open-source project reported in the period.

> The backdoor, tracked as CVE-2026-159651, affects Anacron versions 2.3-46 through 2.3-53, which were distributed through Debian's unstable, testing, and experimental branches. [38]

> removed the backdoor in Anacron version 2.3-53.1, reverting the malicious commit introduced a year earlier [38]

> The backdoored Anacron package also shipped with Ubuntu 26.10, a stable release of the Linux distribution, and Kali Linux [38]

> Google has uncovered a year-old #Linux root backdoor hidden in Anacron packages [37]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**7. OX Security reports that fourteen PyPI packages posing as cryptocurrency tools steal secrets and wallet files, and that version 1.0.1 runs at every Python start.**

Reported. Confidence: low. Grade: C3.

This comes from one research vendor with specific technical detail. The excerpt does not give download numbers or removal status.

> OX Security researchers identified fourteen PyPI packages published between 13:12 and 13:48 UTC on December 18, 2026 [24]

> Each package names itself after a different piece of cryptocurrency tooling [24]

> At 14:08 UTC the same actor published version 1.0.1 of all fourteen packages in a single 35-second run. [24]

> which makes Python load the stealer on every interpreter start, with no import needed [24]

> searches the home directory for wallet, seed and mnemonic files, reads the clipboard, and sends everything [24]

*Confidence was lowered by rule, because of the number or rating of sources.*

**9. The CryRaster npm packages, which hide a Windows remote access trojan in a logo file, have probably had little real impact so far.**

Judgement. Likelihood: likely (55-80%). Confidence: low. Grade: C4.

SafeDep found no dependents, and the public packages do not start the malware by themselves. The launcher was still private, and download data was not available when SafeDep wrote.

> Impact so far is small. npm reports no download data yet. [12]

> Neither has install scripts, network calls or code that starts a process. [12]

> For the attack to succeed in its present form, a developer must install [13]

> Dubbed CryRaster, the supply chain attack delivers CryBound RAT, capable of stealing passwords, crypto wallets and Discord accounts [39]

> Evidence against: The publisher can make the launcher live at any time. [12]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

### Which indicators of compromise and warning signs should a software team check for in its dependencies, build pipelines and developer machines?

**10. Checking only for install scripts would miss several of these attacks; teams also need to check import-time code, .pth files, setup.py and dependencies given as bare URLs.**

Judgement. Likelihood: almost certain (95-99%). Confidence: moderate. Grade: C2.

The reported packages used each of these triggers. The list is drawn from the described behaviour, not from one published checklist.

> The malicious code is triggered when any one of the malicious versions is imported [14]

> each wheel now installs a .pth file, which makes Python load the stealer on every interpreter start [24]

> Both \`setup.py\` on build and \`centaur\_sdk/\_\_init\_\_.py\` on import trigger \`\_probe.py\` [17]

> Each declares one dependency, f9d6-inner, as the bare URL hxxps://paste.rs/O4fYb instead of a registry version. [6]

> Every malicious release sets a \`postinstall\` script in \`package.json\` that runs \`index.js\`. [18]

*Confidence was lowered by rule, because of the number or rating of sources.*

**11. In build pipelines, unexpected workflow changes, short-lived branches and encoded blobs in job logs are stronger warning signs than network alerts alone.**

Judgement. Likelihood: very likely (80-95%). Confidence: low. Grade: B4.

One Bex stage made no connection, and in Open Mercato the logs outlived the deleted branches. Network checks still matter, because another Bex stage did send data out.

> Egress monitoring and C2 blocklists see nothing. [28]

> pushed secret-dumping workflows to branches that lived for under 30 seconds [28]

> The pull requests were then closed and their branches deleted. The job logs stayed. [30]

> into public job logs in an encoded form that GitHub's log masking did not hide [27]

> Evidence against: Three jobs executed a hook that POSTs the full runner environment and kubeconfig to \`109.238.87.4:46001\` [28]

*Confidence was lowered by rule, because of the number or rating of sources.*

*Second check: only partly supported. The passages show these signs in three incidents and say network monitoring missed the bex-co log leak, but they do not compare warning signs in general, and one bex-co hook did send data to an external IP address.*

### Which protective measures do registries, maintainers and security researchers recommend in response to these incidents?

**12. The sources advise removing affected versions, checking installs and CI logs, and treating exposed machines as compromised; PyMilvus also rotated credentials and now requires release approval.**

Reported. Confidence: moderate. Grade: B1.

These are the measures stated in the excerpts. They are mostly incident-specific, and no registry's own guidance is included.

> remove the packages and lockfile entries, check installs and CI logs, and treat any machine that installed them as compromised [6]

> The maintainers confirmed that the \`sre-ci-robot\` credentials were rotated ✅ and that PyPI releases now need approval from a designated maintainer ✅. [5]

> If you installed 3.0.6 or 3.1.0rc122, please remove it and see the remediation section. [5]

> Users who have installed either of the two packages are advised to remove them, and delete the installer if the decoder was executed. [13]

> Users running affected versions of Anacron should upgrade to a package containing the fix and check their systems for signs of compromise. [38]

## Timeline

| Date | Event | Source |
|---|---|---|
| 2025-12-18 | The backdoored code entered Debian's Anacron package. | [38] |
| 2026-12-14 | An attacker added malicious workflows to Redis repositories. | [11] |
| 2026-12-15 | Malicious commits were pushed to the Bex repository. | [28] |
| 2026-12-16 | Uploads of packages targeting PyHost Cloud began, continuing the next day. | [25] |
| 2026-12-18 | The CryRaster packages were published on npm. | [12] |
| 2026-12-18 | Fourteen fake cryptocurrency packages were published on PyPI. | [24] |
| 2026-12-20 | Twelve npm packages that load code from a paste site were created. | [6] |
| 2026-12-22 | The PyMilvus maintainers had handled the malicious release. | [5] |
| 2026-12-23 | Google reported the Anacron backdoor privately to Debian. | [38] |
| 2026-12-24 | Backdoored AdalFlow versions were published on PyPI. | [14] |
| 2026-12-24 | Two Adoptium bot accounts pushed commits to 11 repositories. | [27] |
| 2026-12-24 | Eight npm packages with install beacons were published. | [18] |
| 2026-12-26 | A maintainer account was used against Open Mercato repositories. | [30] |
| 2026-12-27 | The fake centaur-sdk-py package was uploaded to PyPI and removed the same day. | [17] |
| 2026-12-28 | npm removed the packages that imitated ApmixBot names, after action by GitHub. | [16] |

## Other explanations

- One actor could be behind the Bex, Adoptium and Open Mercato incidents, because the log technique is similar. This is less convincing because no shared infrastructure or identity is reported, and the technique is easy to copy.
- Some dependency-confusion packages could be security research. The mtsso-\* packages carried a disclosure file and only sent a beacon. This does not fit centaur-sdk-py well, because it collected Kubernetes tokens and secrets and the imitated company said it was not part of any test.
- The 19 December packages may have reached piwheels only because it builds PyPI packages automatically. This is plausible for that wave, but not for the 21 December wave, whose code checked for the name piwheels.

## What is still unknown

- Initial access is unknown for AdalFlow and is not explained in the excerpts for Bex, Adoptium, Open Mercato, PyMilvus or Redis. Maintainer phishing is not shown in any case. Full incident reports and account audit logs could answer this.
- The excerpts do not confirm whether all exposed secrets at Bex, Adoptium and Open Mercato were revoked, or whether the public logs were deleted. Maintainer statements would help.
- It is not known how many users installed the malicious AdalFlow, PyMilvus or cryptocurrency packages. Registry download data and victim reports could be collected.
- It is unclear whether the Anacron backdoor was ever used. Forensic checks for matching files in /tmp on affected systems could help.
- The evidence describes no dated incident in this period for RubyGems, crates.io, Maven, NuGet, Go or VS Code extensions. Tracker totals show some malicious packages for several of these, but without details. Advisory feeds filtered by date could fill this gap.
- Reports on faster-axios, the DevGating campaign and the gemini-cli pull requests have no clear incident or publication date in the excerpts, so they were not counted as in the period.
- No official guidance from npm, PyPI or GitHub is included. Question 5 is therefore only partly answered. Registry security posts and the full researcher reports should be collected.

## What to watch

- The raster-run launcher becomes public on npm, or reports of CryBound infections from npm appear. This would overturn the view that CryRaster's impact is small.
- New packages with the same Telegram bot token appear on PyPI. This would show that the PyHost Cloud campaign continues.
- More projects report encoded secrets in public GitHub Actions logs, or the EXFILB64:: prefix appears in other repositories. This would confirm that the technique is spreading.
- Unauthorised releases appear that use publish tokens or signing keys exposed at Open Mercato or Adoptium.
- The owners of the imitated internal package names confirm or deny a match or an authorised test. This would confirm or weaken the dependency-confusion judgement.
- A report from AdalFlow or PyPI explains how publishing access was obtained.

## What could not be read

- GDELT news search: the site could not be reached
- 4 more pages were found but not opened
- 32 pages not opened, the site could not be reached: safedep.io, thehackernews.com, pkgradar.com, helix.ml, vigihq.com, ox.security, blog.piwheels.org, island.io, redis.io, stepsecurity.io, wired.com, tukaani.org, akamai.com, checkmarx.com, thenewstack.io, nodejs-security.com, atlanticcouncil.org, dependencywatch.io, intel.fencer.dev, nichedb.dev
- 2 pages not opened, the site answered 403: github.com

## Sources

| # | Source | Published | Rating |
|---|---|---|---|
| 1 | blog.piwheels.org: piwheels blog - Malicious PyPI packages targeting piwheels builders <https://blog.piwheels.org/2026/12/malicious-pypi-packages-targeting-piwheels-builders/> | no date | F |
| 2 | checkmarx.com: Backdoor Discovered in xz <https://checkmarx.com/blog/backdoor-discovered-in-xz-the-most-advanced-supply-chain-attack-known-to-date/> | no date | F |
| 3 | dependencywatch.io: Compromised package database · DependencyWatch.io <https://dependencywatch.io/package> | no date | F |
| 4 | github.com: Malicious code in faster-axios (npm) · GHSA-f82j-4h3c-47x6 · GitHub Advisory Database · GitHub <https://github.com/advisories/GHSA-f82j-4h3c-47x6> | no date | C |
| 5 | github.com: \[SECURITY\] pymilvus 3.0.6 was compromised (now removed from PyPI): credential stealer in pymilvus/\_\_init\_\_.py, released via sre-ci-robot <https://github.com/milvus-io/pymilvus/issues/4037> | no date | C |
| 6 | helix.ml: npm: 12 fresh malicious packages fetch install code from a… <https://helix.ml/threat-watch/i/paste-rs-dependency-hijack-malicious-npm-packages-phoenix-webpack-aemsync-tdds-tmobile-base-tlife-react-components-tmobi> | no date | F |
| 7 | intel.fencer.dev: Malware · Fencer Intel <https://intel.fencer.dev/malware> | no date | F |
| 8 | nichedb.dev: OSV.dev: malicious packages (OpenSSF) · NicheDB <https://nichedb.dev/s/osv-malicious> | no date | F |
| 9 | pkgradar.com: Known malicious packages: OSV malware list \| PkgRadar <https://pkgradar.com/malware> | no date | F |
| 10 | pkgradar.com: npm malware, December 2026: 336 advisories \| PkgRadar <https://pkgradar.com/malware/npm/2026-12> | no date | F |
| 11 | redis.io: Security Incident: Update on Redis development systems and software releases <https://redis.io/blog/security-incident-redis-development-systems-122026.md> | no date | F |
| 12 | safedep.io: CryRaster: A Four-Stage npm Attack That Drops a Windows RAT \| SafeDep <https://safedep.io/blog/raster-svg-npm-svg-dropper> | no date | C |
| 13 | thehackernews.com: CryRaster Hides 64 MB Windows Installer for CryBound RAT in npm Package's SVG Logo <https://thehackernews.com/2026/12/cryraster-hides-64-mb-windows-installer.html> | no date | C |
| 14 | thehackernews.com: Nine Backdoored AdalFlow Releases on PyPI Target AI API Keys and Cloud Credentials <https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html> | no date | C |
| 15 | thenewstack.io: Unzipping the XZ Backdoor and Its Lessons for Open Source - The New Stack <https://thenewstack.io/unzipping-the-xz-backdoor-and-its-lessons-for-open-source/> | no date | F |
| 16 | vigihq.com: apmixbot and @apmixbot/dsh-api-gateway npm Dependency-Confusion Campaign \| Vigilance <https://vigihq.com/attacks/apmixbot-npm-2026> | no date | F |
| 17 | vigihq.com: centaur-sdk-py PyPI Kubernetes and Secret Stealer \| Vigilance <https://vigihq.com/attacks/centaur-sdk-py-pypi-2026> | no date | F |
| 18 | vigihq.com: mtsso-\* and oa-skill npm Dependency-Confusion Install Beacons \| Vigilance <https://vigihq.com/attacks/mtsso-npm-dependency-confusion-2026> | no date | F |
| 19 | vigihq.com: npm Supply Chain Attacks (124 Cases) \| Vigilance <https://vigihq.com/attacks/npm> | no date | F |
| 20 | akamai.com: XZ Utils Backdoor — Everything You Need to Know, and What You Can Do \| Akamai <https://www.akamai.com/blog/security-research/critical-linux-backdoor-xz-utils-discovered-what-to-know> | no date | F |
| 21 | atlanticcouncil.org: The 5x5—The XZ backdoor: Trust and open source software - Atlantic Council <https://www.atlanticcouncil.org/content-series/the-5x5/the-5x5-the-xz-backdoor-trust-and-open-source-software/> | no date | F |
| 22 | island.io: DevGating: The PyPI Malware That Stays Silent Until It Finds a Developer <https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer> | no date | F |
| 23 | nodejs-security.com: The XZ backdoor CVE-2024-3094: a JavaScript perspective <https://www.nodejs-security.com/blog/xz-backdoor-cve-2024-3094-javascript-perspective> | no date | F |
| 24 | ox.security: 14 Malicious PyPI Packages Target Crypto Developers \| OX Security <https://www.ox.security/blog/one-actor-four-pypi-accounts-fourteen-wallet-themed-packages-steal-credentials-on-import/> | no date | C |
| 25 | ox.security: Malicious PyPI Packages Backdoor PyHost Cloud \| OX Security <https://www.ox.security/blog/pyghost-malicious-pypi-packages-backdoor-pyhost-cloud-for-a-telegram-bot-pushing-illegal-content/> | no date | C |
| 26 | ox.security: PyHost Cloud Attack: 40+ Malicious PyPI Packages \| OX Security <https://www.ox.security/blog/pyhost-cloud-attack-malicious-pypi-packages/> | no date | C |
| 27 | stepsecurity.io: Adoptium CI Incident: Two Bot Accounts Exposed Release Secrets, Reached Azure, and Re-Signed a Temurin Marketplace Listing - StepSecurity <https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin> | no date | B |
| 28 | stepsecurity.io: bex-co/bex Compromised: CI Secrets Exfiltrated Through Public GitHub Actions Logs - StepSecurity <https://www.stepsecurity.io/blog/bex-co-bex-compromise> | no date | B |
| 29 | stepsecurity.io: Twenty Pull Requests, Eleven Projects: How One Account Ran Code in gemini-cli's CI and in Vercel and Netlify Preview Builds - StepSecurity <https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack> | no date | B |
| 30 | stepsecurity.io: Open Mercato CI Incident: A Compromised Maintainer Account Targeted Six Repositories and Exposed 32 Stored CI Secrets, Including npm and Signing Keys - StepSecurity <https://www.stepsecurity.io/blog/open-mercato-ci-incident-maintainer-account-ci-secrets-npm> | no date | B |
| 31 | tukaani.org: XZ Utils backdoor <https://www.tukaani.org/xz-backdoor/> | no date | F |
| 32 | wired.com: The Mystery of ‘Jia Tan,’ the XZ Backdoor Mastermind \| WIRED <https://www.wired.com/story/jia-tan-xz-backdoor/> | no date | F |
| 33 | The Hacker News (Telegram): 🛑 Hackers turned public GitHub Actions logs into a credential theft channel. <https://t.me/thehackernews/10930> | 2026-12-15 | C |
| 34 | The Hacker News (Telegram): 🚨 UPDATE: Redis confirms the GitHub supply chain attack exposed customer data. <https://t.me/thehackernews/10944> | 2026-12-16 | C |
| 35 | The Hacker News (Telegram): 🚨 Fake CBS News and Atlantic Council websites are being used to spread macOS and Windows backdoors. <https://t.me/thehackernews/10972> | 2026-12-18 | C |
| 36 | The Hacker News (Telegram): ⚠️ Hackers compromised the PyMilvus release pipeline to publish a malicious PyPI package designed to steal cloud credent <https://t.me/thehackernews/10999> | 2026-12-22 | C |
| 37 | The Hacker News (Telegram): ‼️ WARNING - Google has uncovered a year-old #Linux root backdoor hidden in Anacron packages shipped with certain Debian <https://t.me/thehackernews/11026> | 2026-12-25 | C |
| 38 | BleepingComputer: Google finds year-old Anacron backdoor affecting Debian, Ubuntu, Kali Linux <https://www.bleepingcomputer.com/news/security/google-finds-year-old-anacron-backdoor-affecting-debian-ubuntu-kali-linux/> | 2026-12-25 | B |
| 39 | The Hacker News (Telegram): ⚠️ An innocent-looking npm logo was hiding a 64 MB Windows malware installer. <https://t.me/thehackernews/11042> | 2026-12-28 | C |
| 40 | The Hacker News (Telegram): 🚨 Nine backdoored versions of the AdalFlow AI framework hit PyPI in under 2 hours. <https://t.me/thehackernews/11043> | 2026-12-28 | C |
