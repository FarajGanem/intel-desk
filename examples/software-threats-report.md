# Current threats to nginx, PAN-OS, SMA1000, PostgreSQL, WordPress, lodash, AdalFlow

Intelligence report

- Task: Which threats and attacks affect this software now: nginx, PAN-OS, SonicWall SMA1000, PostgreSQL, WordPress, npm/lodash, pypi/adalflow?
- Written: 2026-12-28 21:04 UTC
- Based on: 40 items from 28 separate publishers, out of 376 collected
- Analysis: anthropic/claude-opus-5.6

> Written with AI. A person must review it before anyone relies on it.

> TLP:AMBER. This page shows which software you use. Share it only with people who need it.

## Key points

- CISA now lists SMA1000 flaw CVE-2026-152654 as exploited. Users should install 12.4.3-04052 or higher and check exposed appliances for compromise. (Confidence: moderate)
- Exploit attempts against PAN-OS flaw CVE-2026-0342 are reported by the vendor. No actor is identified for this or for the current SMA1000 activity. (Confidence: low)
- AdalFlow versions 1.1.5 to 1.1.13 on PyPI stole credentials on import. For lodash, the evidence shows only a lookalike package. (Confidence: low)
- WordPress sites face poisoned plugin notification feeds that add hidden administrators, and a wide file-upload campaign with few confirmed webshells. (Confidence: low)
- Exploitation of NGINX flaw CVE-2026-123007 is claimed by one agency and disputed. Broad exploitation of the PostgreSQL-related flaws is likely not yet under way. (Confidence: low)

## Your software

| Product | Version | From the internet | Open vulnerabilities | Fixes all that have a fix |
|---|---|---|---|---|
| nginx | 1.30.2 | yes | Fix within 14 days: 22, Fix within 60 days: 5 | 1.30.9 |
| PAN-OS | 11.1.2 | yes | Fix within 3 days: 8, Fix within 14 days: 29, Fix within 60 days: 38 | 11.1.16-h5 |
| SonicWall SMA1000 | – | yes | Fix within 3 days: 1 | – |
| PostgreSQL | 16.1 | no | Fix within 60 days: 3, Fix with the next upgrade: 93 | 16.16 |
| WordPress | 6.4.0 | yes | Fix within 3 days: 2, Fix within 14 days: 2, Fix within 60 days: 2, Not rated yet: 1 | 6.4.14 |
| pkg:npm/lodash | 4.17.20 | not stated, counted as yes | Fix within 14 days: 4 | 4.18.0 |
| pkg:pypi/adalflow | 1.1.5 | not stated, counted as yes | Remove now: 1 | – |

## Vulnerabilities to fix first

| Vulnerability | Product | | Fixed in | CVSS | Chance of exploitation in 30 days |
|---|---|---|---|---|---|
| [MAL-2026-22343](https://osv.dev/vulnerability/MAL-2026-22343) | pkg:pypi/adalflow 1.1.5 | Remove now |  |  |  |
| [CVE-2024-3400](https://nvd.nist.gov/vuln/detail/CVE-2024-3400) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2024-04-12 | 11.1.2-h3 | 10.0 | >99% |
| [CVE-2024-0012](https://nvd.nist.gov/vuln/detail/CVE-2024-0012) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2024-11-18 | 11.1.5-h1 | 9.8 | >99% |
| [CVE-2026-0257](https://nvd.nist.gov/vuln/detail/CVE-2026-0257) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2026-05-29 |  | 9.1 | 96% |
| [CVE-2026-87902](https://nvd.nist.gov/vuln/detail/CVE-2026-87902) | WordPress 6.4.0 | Fix within 3 days. Attacks confirmed by CISA on 2026-09-25 | 6.4.12 | 8.1 | 96% |
| [CVE-2024-9474](https://nvd.nist.gov/vuln/detail/CVE-2024-9474) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2024-11-18 | 11.1.5 | 7.2 | 94% |
| [CVE-2026-119977](https://nvd.nist.gov/vuln/detail/CVE-2026-119977) | WordPress 6.4.0 | Fix within 3 days. Attacks confirmed by CISA on 2026-11-03 | 6.4.14 | 8.1 | 58% |
| [CVE-2026-0300](https://nvd.nist.gov/vuln/detail/CVE-2026-0300) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2026-05-06 | 11.1.4-h33 | 9.8 | 42% |
| [CVE-2026-0322](https://nvd.nist.gov/vuln/detail/CVE-2026-0322) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2026-10-14 | 11.1.16-h3 | 8.6 | 3% |
| [CVE-2026-152654](https://nvd.nist.gov/vuln/detail/CVE-2026-152654) | SonicWall SMA1000 | Fix within 3 days. Attacks confirmed by CISA on 2026-12-28. It is not clear whether your version is affected. |  | 9.8 | 2% |
| [CVE-2025-0108](https://nvd.nist.gov/vuln/detail/CVE-2025-0108) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2025-02-18 | 11.1.2-h18 | 9.1 | >99% |
| [CVE-2024-3393](https://nvd.nist.gov/vuln/detail/CVE-2024-3393) | PAN-OS 11.1.2 | Fix within 3 days. Attacks confirmed by CISA on 2024-12-30 | 11.1.5 | 8.7 | 30% |
| [CVE-2026-0342](https://nvd.nist.gov/vuln/detail/CVE-2026-0342) | PAN-OS 11.1.2 | Fix within 14 days. Attacks confirmed by CISA on 2026-12-10 | 11.1.4-h41 | 8.3 | 5% |
| [CVE-2025-0111](https://nvd.nist.gov/vuln/detail/CVE-2025-0111) | PAN-OS 11.1.2 | Fix within 14 days. Attacks confirmed by CISA on 2025-02-20 | 11.1.2-h18 | 7.1 | 2% |
| [CVE-2026-123007](https://nvd.nist.gov/vuln/detail/CVE-2026-123007) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 9.2 | 91% |
| [CVE-2024-4439](https://nvd.nist.gov/vuln/detail/CVE-2024-4439) | WordPress 6.4.0 | Fix within 14 days |  | 7.2 | 71% |
| [CVE-2026-123633](https://nvd.nist.gov/vuln/detail/CVE-2026-123633) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 9.2 | 35% |
| [CVE-2026-123634](https://nvd.nist.gov/vuln/detail/CVE-2026-123634) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 9.2 | 25% |
| [CVE-2026-113425](https://nvd.nist.gov/vuln/detail/CVE-2026-113425) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 9.2 | 24% |
| [CVE-2026-121810](https://nvd.nist.gov/vuln/detail/CVE-2026-121810) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 9.2 | 23% |
| [CVE-2021-23337](https://nvd.nist.gov/vuln/detail/CVE-2021-23337) | pkg:npm/lodash 4.17.20 | Fix within 14 days | 4.17.21 |  | 21% |
| [CVE-2020-28500](https://nvd.nist.gov/vuln/detail/CVE-2020-28500) | pkg:npm/lodash 4.17.20 | Fix within 14 days | 4.17.21 |  | 7% |
| [CVE-2026-118899](https://nvd.nist.gov/vuln/detail/CVE-2026-118899) | nginx 1.30.2 | Fix within 14 days | 1.30.7 | 8.7 | 7% |
| [CVE-2026-42533](https://nvd.nist.gov/vuln/detail/CVE-2026-42533) | nginx 1.30.2 | Fix within 14 days | 1.30.4 | 9.2 | 7% |
| [CVE-2026-42055](https://nvd.nist.gov/vuln/detail/CVE-2026-42055) | nginx 1.30.2 | Fix within 14 days | 1.30.3 | 9.2 | 5% |

186 more are in vulnerabilities.csv.

The time to fix follows the table in CISA's directive BOD 26-04, which binds US federal agencies and is a sound guide for others. These rows come from rules and official data, without AI. This product uses the NVD API but is not endorsed or certified by the NVD.

## Techniques (MITRE ATT&CK)

- [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application: Attackers exploit or try to exploit flaws in internet-reachable SMA1000 appliances, PAN-OS devices, NGINX servers and WordPress plugins.
- [T1195.001](https://attack.mitre.org/techniques/T1195/001/) Supply Chain Compromise: Compromise Software Dependencies and Development Tools: Malicious packages were distributed through the PyPI and npm registries to developers who install them as dependencies.
- [T1204.005](https://attack.mitre.org/techniques/T1204/005/) User Execution: Malicious Library: The credential stealer runs when a user imports one of the backdoored adalflow versions.
- [T1552](https://attack.mitre.org/techniques/T1552/) Unsecured Credentials: The stealer in adalflow targets AI API keys, cloud credentials and other developer secrets.
- [T1552.004](https://attack.mitre.org/techniques/T1552/004/) Unsecured Credentials: Private Keys: The stealer in adalflow targets SSH keys.
- [T1195](https://attack.mitre.org/techniques/T1195/) Supply Chain Compromise: Attackers poisoned the vendor-controlled notification feeds that the WordPress plugins use, without changing the plugin source code.
- [T1059.007](https://attack.mitre.org/techniques/T1059/007/) Command and Scripting Interpreter: JavaScript: The malicious notices run arbitrary JavaScript in the browser of logged-in users who open the WordPress dashboard.
- [T1136](https://attack.mitre.org/techniques/T1136/) Create Account: The script created rogue administrator accounts on the affected WordPress sites.
- [T1564.002](https://attack.mitre.org/techniques/T1564/002/) Hide Artifacts: Hidden Users: A must-use plugin cloaked the administrator account that the attackers had created.
- [T1505](https://attack.mitre.org/techniques/T1505/) Server Software Component: The attackers installed rogue WordPress plugins that gave them PHP code execution, file management and persistence through hidden accounts.
- [T1036](https://attack.mitre.org/techniques/T1036/) Masquerading: The malicious plugin was disguised as 'WP Uploads Manager'.
- [T1583.001](https://attack.mitre.org/techniques/T1583/001/) Acquire Infrastructure: Domains: The JavaScript payload was hosted on look-alike domains that imitate Popup Maker.
- [T1041](https://attack.mitre.org/techniques/T1041/) Exfiltration Over C2 Channel: The script sent the new administrator credentials to a command-and-control server.
- [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning: The operator scanned hundreds of thousands of sites for WordPress and for plugins with file-upload flaws.
- [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Server Software Component: Web Shell: The operator placed webshells through file-upload flaws, and a webshell answered on six sites.
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location: The malicious npm package lodash-utils-extra mimics the name of the legitimate lodash package.
- Malware: Sou5
- Malware: OrangeTail
- Malware: RootRun
- Malware: lodash-utils-extra

## Technical traces

Addresses and file fingerprints that the sources name. They were not verified. Check them before you block anything.

- IP address: `103[.]69[.]197[.]43` [2]
- IP address: `103[.]69[.]197[.]44` [2]
- Domain: `wpopupmakerr[.]com` [36]

## Findings

### Which threat actors or campaigns are currently exploiting PAN-OS and SonicWall SMA1000 devices, and what do they do after gaining access?

**1. CISA lists the SonicWall SMA1000 authentication bypass CVE-2026-152654 as exploited since 28 December 2026.**

Reported. Confidence: moderate. Grade: A4.

The CISA listing appears in several items. SonicWall's older notice of 17 December had only reported suspected attempts, so the two positions differ in time and in certainty.

> CISA lists CVE-2026-152654 as exploited, based on evidence of active exploitation (December 28, 2026). [9]

> CISA added CVE-2026-152654 to its catalog of known exploited vulnerabilities on 2026-12-28. [40]

> Evidence against: However, exploitation affecting customer systems remains unconfirmed. [8]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**2. Palo Alto Networks says that it is aware of attempts to exploit the PAN-OS SAML flaw CVE-2026-0342 on unpatched devices.**

Reported. Confidence: moderate. Grade: B3.

Several items repeat the vendor statement, and CISA listed the flaw on 10 December. The reported effects are denial of service and forced requests to internal services, not device takeover.

> Palo Alto Networks says it is aware of attempts to exploit unpatched PAN-OS devices that lacked the recommended mitigations. [35]

> CISA added the vulnerability to the Known Exploited Vulnerabilities [14]

> The vulnerability is tracked as CVE-2026-0342 and stems from improper cryptographic signature verification [35]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**7. In earlier July attacks on SMA1000 appliances, threat actors installed custom Sou5, OrangeTail and RootRun malware.**

Reported. Confidence: low. Grade: B3.

This shows what followed access in an earlier campaign that used other flaws. The same source says CISA linked some of those attacks to ransomware gangs. It does not show what follows CVE-2026-152654.

> in July, threat actors abused two SMA1000 zero-days (CVE-2026-15409 and CVE-2026-15410) for weeks to install custom Sou5, OrangeTail, and RootRun malware on vulnerable appliances [37]

> linked some of these attacks to ransomware gangs [37]

*Confidence was lowered by rule, because of the number or rating of sources.*

**8. The public reporting does not identify who is behind the current PAN-OS CVE-2026-0342 and SMA1000 CVE-2026-152654 activity.**

Reported. Confidence: low. Grade: F6.

Reviews of both the vendor and CISA material state that no actor is given. Behaviour after access is also not described for either flaw.

> CISA does not say who is behind the attacks, when they began or how many appliances were hit. [9]

> CISA added CVE-2026-152654 to the KEV catalog on 2026-12-28 [9]

> doesn’t say who made the attempts or whether any succeeded [18]

> CVE-2026-0342 In KEV since Dec 10, 2026 [18]

*Each of these sources supports a different part of the finding.*

*Confidence was lowered by rule, because of the number or rating of sources.*

*Second check: only partly supported. The passages only show that CISA does not name the SMA1000 attackers and that the Palo Alto Networks advisory does not say who made the PAN-OS attempts, not that public reporting as a whole identifies no one.*

### How are attackers currently compromising nginx and PostgreSQL servers, including through misconfiguration, weak credentials, malicious configuration changes and cryptomining malware?

**6. The Cyber Security Agency of Singapore says that the NGINX flaw CVE-2026-123007 is reportedly being actively exploited.**

Reported. Confidence: low. Grade: F4.

The agency gives no observer or technical detail. Tenable found no second source as of 11 December, so exploitation is disputed, although a proof of concept is public.

> CVE-2026-123007 is reportedly being actively exploited, and a proof-of-concept exploit is publicly available. [15]

> Evidence against: There are no confirmed reports of threat actors exploiting these CVEs as of December 11. [25]

**11. The PostgreSQL-related flaws reported here, including the Adminer pre-authentication flaw, are not yet under broad exploitation.**

Judgement. Likelihood: likely (55-80%). Confidence: low. Grade: F6.

Neither source reports exploitation, but the Adminer proof of concept is public and only days old. This assumes that the 14 CVEs in item 1 are those in the November PostgreSQL release, as the excerpt is cut. Attacks through weak credentials are not covered.

> None of the 14 CVEs are confirmed exploited in the wild, and none appear in CISA's Known Exploited Vulnerabilities (KEV) Catalog as of this writing. [1]

> Still no CVE, and no public reports of exploitation. [3]

> a NUL byte in the PostgreSQL database name gives pre-auth RCE up to 6.3.3 [3]

*Each of these sources supports a different part of the finding.*

*Second check: only partly supported. The passages report no confirmed or publicly reported exploitation at the time of writing, but the PostgreSQL statement is undated beyond a reference to the November 12 release and neither passage assesses how broad current exploitation is.*

### Which WordPress core, plugin or theme attacks are active now, at what scale, and what payloads do they deliver?

**4. Attackers poisoned the notification feeds of ExtendThemes plugins and Popup Maker in December to run JavaScript in WordPress dashboards and add hidden administrator accounts.**

Reported. Confidence: moderate. Grade: B3.

Wordfence documented both incidents but did not link them to one actor. Kubio has more than 80,000 installations and about 300,000 Popup Maker sites were reported exposed; these are exposure figures, not victim counts.

> the threat actors poisoned the remote notification feeds that ExtendThemes plugins use to display promotional notices in the WordPress dashboard [26]

> created a hidden administrator account cloaked by a must-use plugin, and sent the new credentials to a command-and-control (C2) server [26]

> The attackers poisoned the vendor-controlled notification feed with a malicious global notice, triggering JavaScript execution when an administrator opened a WordPress dashboard page displaying the notice. [36]

> it also enabled the threat actors to add hidden administrator accounts for persistence [36]

> so about 300,000 sites are currently exposed to the supply-chain attack [36]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**5. Censys says that a mass campaign against WordPress file-upload plugins scanned widely but had a webshell answering on only six sites.**

Reported. Confidence: low. Grade: F6.

Censys read the operator's exposed working directory, which gives direct insight. It is a single source and covers one operator, observed from 12 to 23 December.

> The scanning was wide and the yield was small. [2]

> A webshell answered on six sites. [2]

> The scripts name 14 CVEs from 2026 in 13 WordPress plugins and WordPress core. [2]

*Confidence was lowered by rule, because of the number or rating of sources.*

### Are lodash or AdalFlow affected by exploitation, package compromise, typosquatting or wider npm and PyPI supply chain campaigns?

**3. Malicious AdalFlow versions 1.1.5 to 1.1.13 on PyPI ran a credential stealer when imported.**

Reported. Confidence: moderate. Grade: A1.

The report cites StepSecurity, and OSV separately lists malicious code in the package. The versions were uploaded directly to PyPI, and how publishing access was obtained is unknown.

> involved backdoored versions 1.1.5 to 1.1.13 that run a credential stealer targeting artificial intelligence (AI) API keys, cloud credentials, SSH keys, and other developer secrets upon importing them [11]

> As of writing, the entire Python package has been quarantined on the Python Package Index (PyPI) [11]

> Malicious code in adalflow (PyPI) [39]

*Confidence was lowered by rule, because of the number or rating of sources.*

**12. IT Cares says that the npm package lodash-utils-extra mimics lodash and delivers credential theft and a RAT.**

Reported. Confidence: low. Grade: F6.

This is one source from March 2026 and concerns a lookalike package. No item reports a compromise or exploitation of lodash itself.

> \`lodash-utils-extra\` \| npm \| lodash \| Credential theft + RAT [5]

### What indicators of compromise, detection methods and mitigations do vendors, CERTs and incident responders report for these products?

**9. SonicWall advises SMA1000 users to install 12.4.3-04052 or higher and to check exposed appliances for suspicious management API requests, unfamiliar SSH logins and changed accounts.**

Reported. Confidence: moderate. Grade: B3.

The fixed version appears in the vendor advisory and in press reporting. Users who cannot update are told to restrict the management interface and block inbound SSH.

> Admins who can't immediately install 12.4.3-04052 (platform-hotfix) and higher firmware versions that address these security issues are advised to restrict access to the management interface and block inbound SSH access. [37]

> checking for suspicious management API requests, SSH logins from unfamiliar addresses (especially as root), unknown entries in SSH authorized keys, changes to SSH settings, as well as new or changed accounts [37]

> 12.4.3-04052 (platform-hotfix) and higher versions. [8]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

**10. PAN-OS users can block CVE-2026-0342 attacks with Threat IDs 510056, 510059 and 510060, but these do not protect Captive Portal.**

Reported. Confidence: low. Grade: F6.

Fixes are reported for every affected maintenance release, so the signatures are a stopgap. An unexpected reboot into maintenance mode is a possible sign of attack.

> Threat Prevention subscribers can block attacks with Threat IDs 510056, 510059 and 510060. [18]

> They need SSL decryption only for SAML traffic to a management interface, and they don’t protect Captive Portal. [18]

> Treat a firewall or Panorama appliance that reboots into maintenance mode unexpectedly as a possible attack [18]

> CVE-2026-0342 In KEV since Dec 10, 2026 [18]

*Confidence was lowered by rule, because of the number or rating of sources.*

*Second check: only partly supported. The passages limit this protection to Threat Prevention subscribers and require SSL decryption for SAML traffic to a management interface, so it is not available to all PAN-OS users as the statement implies.*

## Timeline

| Date | Event | Source |
|---|---|---|
| 2026-11-12 | The PostgreSQL project released security updates. | [1] |
| 2026-11-26 | Singapore's cyber agency warned of reported exploitation of an NGINX flaw. | [25] |
| 2026-12-05 | A malicious notice began to be served through the Kubio notification system. | [26] |
| 2026-12-09 | Palo Alto Networks disclosed CVE-2026-0342. | [14] |
| 2026-12-10 | CISA added CVE-2026-0342 to its catalog of exploited vulnerabilities. | [18] |
| 2026-12-13 | The first malicious plugin upload in the Popup Maker attack was reported. | [36] |
| 2026-12-17 | SonicWall published its notice on CVE-2026-152654. | [24] |
| 2026-12-22 | A university firewall began serving a WordPress attacker's toolkit and webshells. | [2] |
| 2026-12-24 | Backdoored AdalFlow versions were published on PyPI. | [11] |
| 2026-12-25 | Adminer 6.3.4 was released with a fix for a pre-authentication flaw. | [3] |
| 2026-12-28 | CISA added CVE-2026-152654 to its catalog of exploited vulnerabilities. | [40] |

## Other explanations

- The SMA1000 activity could be limited to failed attempts, as SonicWall's 17 December notice allows. This is less convincing because CISA later listed the flaw on evidence of active exploitation.
- The two WordPress feed attacks could be the work of one actor, because the technique is very similar. Wordfence did not link them, and the method is easy to copy.
- The NGINX exploitation report could reflect proof-of-concept testing or scanning rather than real attacks. This cannot be excluded, because the Singapore agency gives no technical detail.
- The lack of reported Adminer exploitation could reflect poor visibility over the holiday period rather than an absence of attacks. The evidence cannot settle this.

## What is still unknown

- No item describes what attackers do after exploiting CVE-2026-0342 or CVE-2026-152654. Incident response reports and appliance forensic images could answer this.
- No item covers cryptomining, weak credentials, misconfiguration or malicious configuration changes on nginx or PostgreSQL servers. Honeypot data and cloud incident reports could fill this gap.
- It is not known who observed the NGINX exploitation reported by Singapore. A request to the agency or to F5 could clarify it.
- The number of sites compromised through the Kubio and Popup Maker feeds is not given. Wordfence telemetry or hosting provider data could show it.
- It is not known how attackers obtained publishing access to AdalFlow, or how many users installed the malicious versions. PyPI logs and a SylphAI incident report could help.
- The evidence on lodash is one lookalike package from March 2026. Current npm advisories and lodash vulnerability records were not supplied.
- Few technical indicators are included. Palo Alto Networks had published none as of 11 December, and the SMA1000 indicators mentioned by The Hacker News are not in the supplied text.

## What to watch

- SonicWall updates advisory SNWLID-2026-0024 to confirm or deny customer compromise.
- CISA changes the ransomware field for CVE-2026-152654 from Unknown to Known.
- An incident responder publishes a case with malware or an actor linked to CVE-2026-152654 or CVE-2026-0342.
- CISA adds CVE-2026-123007 to its catalog, or a second source publishes NGINX attack telemetry.
- Web logs show %00 in the Adminer db parameter together with sslkey in the username, or web servers connect to unknown PostgreSQL hosts.
- Another WordPress plugin vendor reports a poisoned notification feed.
- New malicious PyPI or npm releases appear from accounts whose credentials were exposed by the AdalFlow stealer.

## What could not be read

- SonicWall SMA1000: 14 older vulnerabilities could not be checked without a version
- PostgreSQL: 3 older vulnerabilities could not be checked from what the records say
- WordPress: 24359 records mention it. The newest 2000 were read, and 585 that NVD filed under this product
- WordPress: 5 older vulnerabilities could not be checked from what the records say
- GDELT news search: the site could not be reached
- 1 more pages were found but not opened
- 35 pages not opened, the site could not be reached: csoonline.com, defenderdaily.com, caloes.ca.gov, redlegg.com, kpmdecoded.com, kbytechnologies.com, fisac.tw, sonicwall.com, psirt.global.sonicwall.com, cybersecuritydive.com, securityweek.com, cve.circl.lu, previdian.com, searchandshield.com, censys.com, wordfence.com, wpserverguard.com, thehackernews.com, hol.org, intel.threadlinqs.com, corgea.com, csa.gov.sg, tenable.com, badgersignal.com, tlpclear.fr, ibm.com, blackkite.com, trove.briskstack.com, itcares.ca, dependencywatch.io, vulners.com, vigihq.com
- 1 page not opened, not a text page (application/json): api.osv.dev
- Telegram, thehackernews: only the latest messages were read
- 26 of 40 items have no date and may be older

## Sources

| # | Source | Published | Rating |
|---|---|---|---|
| 1 | blackkite.com: TPRM Insights: Java4Shell, Optimizely Supply Chain Attack, NGINX2Root, 4EverAble2Shell, Agent2Shell, PostgreSQL, Oracle TNS Listener, Oracle WebLogic Server <https://blackkite.com/blog/tprm-insights-java4shell-optimizely-supply-chain-attack-nginx2root-4everable2shell-agent2shell-postgresql-oracle-tns-listener-oracle-weblogic-server> | no date | F |
| 2 | censys.com: WordPress File-Upload Plugins Exploited \| Censys <https://censys.com/blog/operator-mass-exploits-wordpress-file-upload-plugins-university-firewall/> | no date | F |
| 3 | corgea.com: Adminer pre-auth RCE through a NUL byte \| Corgea <https://corgea.com/research/adminer-pdo-pgsql-nul-byte-pre-auth-rce-december-2026> | no date | F |
| 4 | cve.circl.lu: CVE-2026-152654 - Vulnerability-Lookup <https://cve.circl.lu/vuln/CVE-2026-152654> | no date | F |
| 5 | itcares.ca: npm Supply Chain Attack 2026: 1,700 Bad Packages Found <https://itcares.ca/en/blog/npm-supply-chain-attack-2026.html> | no date | F |
| 6 | kpmdecoded.com: PAN-OS CVE-2026-0342 exploited: what to do now <https://kpmdecoded.com/palo-alto-pan-os-cve-2026-0342-saml-exploited/> | no date | F |
| 7 | previdian.com: CVE-2026-152654: SMA1000 Authentication Bypass \| Previdian <https://previdian.com/CVE-2026-152654> | no date | F |
| 8 | psirt.global.sonicwall.com: Security Advisory <https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024> | no date | F |
| 9 | searchandshield.com: CVE-2026-152654: SonicWall SMA 1000 auth bypass, patch now <https://searchandshield.com/cve/cve-2026-152654-sonicwall-sma-1000> | no date | F |
| 10 | thehackernews.com: Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts <https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html> | no date | C |
| 11 | thehackernews.com: Nine Backdoored AdalFlow Releases on PyPI Target AI API Keys and Cloud Credentials <https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html> | no date | C |
| 12 | tlpclear.fr: Adminer: pre-auth RCE through the PostgreSQL connection, fixed in 6.3.4, public PoC · Threat Brief 26/12/2026 <https://tlpclear.fr/editions/2026-12-26/a/a-adminer-pre-auth-rce-through-the-postgresql-connection-fixed?lang=en> | no date | F |
| 13 | wpserverguard.com: Exploited WordPress Plugins: Live Tracker &amp; Fixed Versions <https://wpserverguard.com/blog/exploited-wordpress-plugins/> | no date | F |
| 14 | caloes.ca.gov: Improper Signature Validation Vulnerability in Palo Alto Networks PAN-OS <https://www.caloes.ca.gov/wp-content/uploads/CSIC_Cyber_Advisory_Improper-Signature-Validation-Vulnerability-in-Palo-Alto-Networks-PAN-OS.pdf> | no date | F |
| 15 | csa.gov.sg: Active Exploitation of Vulnerability in F5 NGINX \| Cyber Security Agency of Singapore <https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-168/> | no date | F |
| 16 | csoonline.com: Palo Alto Networks fixes actively exploited flaw in PAN-OS firewalls \| CSO Online <https://www.csoonline.com/article/4259711/palo-alto-networks-fixes-actively-exploited-flaw-in-pan-os-firewalls.html> | no date | F |
| 17 | cybersecuritydive.com: SonicWall flags attempted exploitation of critical SMA 1000 flaw \| Cybersecurity Dive <https://www.cybersecuritydive.com/news/sonicwall-critical-flaw-sma-1000-exploitation/886429/> | no date | F |
| 18 | defenderdaily.com: Exploited PAN-OS SAML flaw can knock firewalls into maintenance mode · Defender Daily <https://www.defenderdaily.com/stories/2026/12/pan-os-saml-flaw-exploit-attempts-firewalls> | no date | F |
| 19 | fisac.tw: 金融資安資訊分享與分析中心 <https://www.fisac.tw/STIX_CASE/QueryStixCase/Detail?Uno=e5UMy7nEP3vd40rUZd8QEz__s_imXwTcA6gb19T5b__s_m3vI__e_> | no date | F |
| 20 | ibm.com: Security Bulletin: IBM Cloud Pak for Data is vulnerable to denial of service and remote code execution due to NGINX (CVE-2026-123007, CVE-2026-123633, CVE-2026-123634, CVE-2026-121810, CVE-2026-113425) <https://www.ibm.com/support/pages/node/7302723> | no date | F |
| 21 | kbytechnologies.com: PAN-OS CVE-2026-0342: Exploited SAML Flaw <https://www.kbytechnologies.com/news-security/pan-os-cve-2026-0342-saml-flaw-exploited-cisa-kev-24-december-hotfixes-16-december> | no date | F |
| 22 | redlegg.com: Security Bulletin: Palo Alto Networks PAN-OS SAML Authentication Improper Signature Validation Vulnerability <https://www.redlegg.com/blog/security-bulletin-palo-alto-networks-pan-os-saml-authentication-improper-signature-validation-vulnerability> | no date | F |
| 23 | securityweek.com: SonicWall Fixes SMA 1000 Flaw After Suspected Attacks - SecurityWeek <https://www.securityweek.com/sonicwall-fixes-sma-1000-flaw-after-suspected-attacks/> | no date | F |
| 24 | sonicwall.com: Product Notice: SMA 1000 Series 12.4.3 Firmware affected by Vulnerability <https://www.sonicwall.com/support/notices/product-notice-sma-1000-series-12-4-3-firmware-affected-by-vulnerability/kA1VN000002vTyb0AE> | no date | F |
| 25 | tenable.com: NGINX2Root FAQ: Five vulnerabilities in NGINX (CVE-2026-123007) \| Tenable® <https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx> | no date | F |
| 26 | wordfence.com: PSA: Supply Chain Compromise in ExtendThemes Ecosystem via Poisoned Notification Feeds ExtendThemes Supply Chain Compromise: Kubio Attack <https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/> | no date | F |
| 27 | NVD: CVE-2024-3400: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2024-3400#exploited-2024-04-12> | 2024-04-12 | A |
| 28 | NVD: CVE-2024-0012: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2024-0012#exploited-2024-11-18> | 2024-11-18 | A |
| 29 | NVD: CVE-2024-9474: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2024-9474#exploited-2024-11-18> | 2024-11-18 | A |
| 30 | NVD: CVE-2024-3393: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2024-3393#exploited-2024-12-30> | 2024-12-30 | A |
| 31 | NVD: CVE-2025-0108: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2025-0108#exploited-2025-02-18> | 2025-02-18 | A |
| 32 | NVD: CVE-2026-0300: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2026-0300#exploited-2026-05-06> | 2026-05-06 | A |
| 33 | NVD: CVE-2026-0257: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2026-0257#exploited-2026-05-29> | 2026-05-29 | A |
| 34 | NVD: CVE-2026-0322: PAN-OS <https://nvd.nist.gov/vuln/detail/CVE-2026-0322#exploited-2026-10-14> | 2026-10-14 | A |
| 35 | bleepingcomputer.com: New Palo Alto Networks PAN-OS flaw actively targeted in attacks <https://www.bleepingcomputer.com/news/security/new-palo-alto-networks-pan-os-flaw-actively-targeted-in-attacks/> | 2026-12-10 | B |
| 36 | bleepingcomputer.com: Hackers poison Popup Maker plugin feed to backdoor WordPress websites <https://www.bleepingcomputer.com/news/security/hackers-poison-popup-maker-plugin-feed-to-backdoor-wordpress-websites/> | 2026-12-14 | B |
| 37 | bleepingcomputer.com: SonicWall warns of critical SMA1000 flaw targeted in attacks <https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/> | 2026-12-18 | B |
| 38 | The Hacker News (Telegram): ⚠️ SonicWall warns of suspected attacks targeting a critical SMA 1000 authentication bypass flaw (CVE-2026-152654, CVSS <https://t.me/thehackernews/10965> | 2026-12-18 | C |
| 39 | OSV: MAL-2026-22343: pkg:pypi/adalflow <https://osv.dev/vulnerability/MAL-2026-22343> | 2026-12-24 | A |
| 40 | NVD: CVE-2026-152654: SonicWall SMA1000 <https://nvd.nist.gov/vuln/detail/CVE-2026-152654#exploited-2026-12-28> | 2026-12-28 | A |
