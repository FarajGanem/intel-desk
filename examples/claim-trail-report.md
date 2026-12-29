# Tracing the claim that NGINX flaw CVE-2026-123007 is exploited

Intelligence report

- Task: The NGINX flaw CVE-2026-123007 is being exploited in real attacks
- Written: 2026-12-28 21:22 UTC
- Based on: 40 items from 28 separate publishers, out of 365 collected
- Analysis: anthropic/claude-opus-5.6

> Written with AI. A person must review it before anyone relies on it.

## Key points

- The exploitation claim is very likely based on reports without published technical evidence. F5 says it has found no reliable evidence confirming successful exploitation. (Confidence: low)
- The earliest claim found is the VulnCheck listing of 19 Nov 2026, said to cite one public report. Singapore's agency followed on 26 November without naming who observed attacks. (Confidence: low)
- The flaw was reported as absent from the CISA KEV catalog in a check on 28 Dec 2026. (Confidence: low)
- F5 names 1.30.7 and 1.31.9 as the fixed NGINX Open Source releases. (Confidence: low)

## The claim and its trail

**Claim:** The NGINX flaw CVE-2026-123007 is being exploited in real attacks

**Disputed**. Some texts state it. Others reject it, or the party concerned doubts it.

- Earliest text found: none of these pages gave its date of publication
- Publishers with their own source: 0
- Texts that repeat others: 4
- Named as the source, but not found: VulnCheck

Earliest found is not the same as first published. Deleted posts, closed groups and sites that were not searched can be older. 4 texts have no date and may be older.

### How it spread

| Date | Source | What it does with the claim |
|---|---|---|
| 2026-11-19 (date given in the text) | [caloes.ca.gov](https://www.caloes.ca.gov/wp-content/uploads/CSIC_Cyber_Advisory_Heap-Overflow-Vulnerability-Found-within-F5-NGINX-HTTP-2.pdf) | Doubts it, party concerned or authority: “the sources reviewed report no exploitation in the wild and no listing in the CISA Known Exploited Vulnerabilities catalog.” Different here: Says reviewed sources report no exploitation as of November 19, 2026. |
| 2026-11-24 (date given in the text) | [itdef.net](https://itdef.net/ru/alerts/cve-2026-123007) | Doubts it: “CVE-2026-123007 нет в каталоге KEV (Known Exploited Vulnerabilities) CISA, и сообщений об эксплуатации не найдено.” Different here: Says no exploitation reports were found as of 24 November 2026. |
| 2026-12-02 (date given in the text) | [my.f5.com](https://my.f5.com/manage/s/article/K000163926) | Doubts it, party concerned or authority: “We are therefore assessing active exploitation as reported but not yet technically substantiated and will continue monitoring for corroborating evidence.” Different here: Vendor acknowledges emerging reports but has found no reliable evidence of successful exploitation. |
| 2026-12-23 (date given in the text) | [vulntide.com](https://vulntide.com/vulnerability/cve-2026-123007/) (names VulnCheck KEV as its source) | States it, with a reservation: “Reported, not confirmed by CISA. VulnCheck KEV lists it as exploited in the wild.” Different here: Adds listing since 19 Nov 2026, one cited public report, and no CISA confirmation. |
| 2026-12-28 (date given in the text) | [exploitpulse.com](https://exploitpulse.com/cve/CVE-2026-123007) (names VulnCheck as its source) | States it, with a reservation: “We show VulnCheck's listing as it is and have not confirmed the attacks ourselves.” Different here: Adds VulnCheck listing date of 19 Nov 2026 and absence from CISA and ENISA catalogs. |
| 2026-12-28 (date given in the text) | [exposuresignal.io](https://exposuresignal.io/cve/CVE-2026-123007/) | Comments on it: “As of 2026-12-28, CVE-2026-123007 has 1 public exploitation observation, the most recent on 2026-11-18.” Different here: The only observation shown is a public proof-of-concept, not a real attack. |
| no date | [securitycontext.com](https://securitycontext.com/cve/CVE-2026-123007) (names vulncheck as its source) | States it: “- Known exploited by: vulncheck - Vulncheck known exploited since: 2026-11-19” Different here: Adds the listing date 2026-11-19 and a count of 55 public exploits. |
| no date | [csa.gov.sg](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-168/) | States it, party concerned or authority: “Active Exploitation of Vulnerability in F5 NGINX” Different here: Headline states exploitation without specifying which of two listed CVEs is exploited. |
| no date | ↳ [atarussecurity.com](https://atarussecurity.com/research/nginx-cve-2026-123007-http2-rce/) (names the one above as its source) | States it, with a reservation: “We read that as reported exploitation from a national agency, not yet confirmed by a second body, and we would not wait for the second body.” Different here: Adds that exploitation is reported by one agency, unconfirmed, and not in CISA KEV. |
| no date | [tenable.com](https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx) | Doubts it: “but it did not say who observed the activity or provide technical details. As of December 11, no other source reviewed has reported” Different here: Notes the claim rests on one agency without details or corroboration. |

Claude reads what each text does with the claim, and code checks its quote. Code decides the order, the connections and the status.

## Techniques (MITRE ATT&CK)

- [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application: The passages describe remote, unauthenticated exploitation of CVE-2026-123007 in NGINX web servers over HTTP/2 to execute code, with in-the-wild use reported but not confirmed.
- [T1499.004](https://attack.mitre.org/techniques/T1499/004/) Endpoint Denial of Service: Application or System Exploitation: F5 states that an attacker could exploit the heap buffer overflow to crash the NGINX worker process, which denies service.

## Findings

### Who first said that CVE-2026-123007 is being exploited in real attacks, when, and on what evidence (honeypot data, incident response, vendor telemetry or repetition of others)?

**3. The earliest exploitation claim in the evidence is the VulnCheck KEV listing of 19 Nov 2026, which is said to cite 1 public report and is shown with a link to ess.coalitioninc.com.**

Reported. Confidence: low. Grade: F6.

Three trackers give the same listing date. The cited page is not in the evidence, so it is unknown whether it rests on honeypots, incident response, telemetry or repetition, and an earlier claim cannot be excluded.

> VulnCheck KEV lists it since 19 Nov 2026. It cites 1 public report, the first from 19 Nov 2026. - ess.coalitioninc.com [17]

> VulnCheck listed it on 19 Nov 2026; that is the date it was listed, not when exploitation began. [4]

> Vulncheck known exploited since: 2026-11-19 [15]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

*Second check: only partly supported. The listing date, the single cited report and the link are shown, but no passage states that this is the earliest exploitation claim, and the cited report also dates from 19 Nov 2026.*

**4. The Cyber Security Agency of Singapore said on November 26 that CVE-2026-123007 is reportedly being actively exploited, without saying who observed it.**

Reported. Confidence: low. Grade: F6.

Two security firms describe the alert in the same way, and its title is visible. The word "reportedly" suggests the agency relayed others, but its full text was not available.

> On November 26, the Cyber Security Agency of Singapore said that CVE-2026-123007 is "reportedly being actively exploited," but it did not say who observed the activity or provide technical details. [26]

> CSA does not say who reported it or against whom. [2]

> Active Exploitation of Vulnerability in F5 NGINX \| Cyber Security Agency of Singapore [19]

*All of these sources appear to repeat one original source.*

*Confidence was lowered by rule, because of the number or rating of sources.*

### What do F5/NGINX, the finder of the flaw and national agencies such as CISA say about its existence, affected versions and exploitation status, and have they changed or corrected their statements?

**2. F5 says that it is aware of reports of active exploitation of CVE-2026-123007 but has found no reliable technical evidence confirming successful exploitation.**

Reported. Confidence: low. Grade: F6.

This is the wording of the vendor's own advisory. F5 lists missing victim reports, telemetry and attack artifacts, and it does not deny that exploitation may have occurred.

> We are aware of emerging reports that CVE-2026-123007 is being actively exploited in the wild. [12]

> we have not identified reliable technical evidence or independently verifiable reporting confirming successful exploitation [12]

> we have not seen supporting victim reporting, observed exploitation telemetry, attack artifacts, or other indicators that would allow us to independently validate exploitation in the wild [12]

*Confidence was lowered by rule, because of the number or rating of sources.*

**10. F5 lists NGINX Open Source 1.9.5 - 1.30.6 and 1.31.0 - 1.31.8 as vulnerable, with fixes in 1.30.7 and 1.31.9.**

Reported. Confidence: low. Grade: F2.

The vendor table is the primary source, and Cal-CSIC and Snyk name the same fixed releases. The same table also lists NGINX Plus branches, including R34 to R36 without a fix.

> \| NGINX Open Source \| 1.x \| 1.31.0 - 1.31.8 1.9.5 - 1.30.6 \| 1.31.9 1.30.7 \| [12]

> Upgrade \`nginx\` to version 1.30.7, 1.31.9 or higher. [14]

*Confidence was lowered by rule, because of the number or rating of sources.*

**11. F5 added its exploitation status text after first publishing the advisory on Nov 18, 2026.**

Judgement. Likelihood: very likely (80-95%). Confidence: low. Grade: F2.

The text refers to emerging reports, while the first known listing dates from the day after publication, and the advisory was later updated. No earlier version of the advisory was available for comparison.

> Published Date: Nov 18, 2026 Updated Date: Dec 2, 2026 [12]

> We are aware of emerging reports that CVE-2026-123007 is being actively exploited in the wild. [12]

> Listed as exploited in VulnCheck KEV · 19 Nov 2026 [4]

*Confidence was lowered by rule, because of the number or rating of sources.*

*Second check: only partly supported. The passages show the advisory was published on Nov 18 and updated on Dec 2, 2026, but none says what changed or that the exploitation text was missing from the original version.*

### What independent evidence supports real exploitation, such as observed payloads, attacker addresses, named victims or a listing in the CISA KEV catalog?

**1. The claim that CVE-2026-123007 is exploited in real attacks rests on reports without published technical evidence.**

Judgement. Likelihood: very likely (80-95%). Confidence: moderate. Grade: F4.

The vendor says it cannot substantiate the reports, and Tenable notes that the national agency gave no source or detail. This assumes no key evidence sits in the original report behind the VulnCheck listing, which was not available here.

> We are therefore assessing active exploitation as reported but not yet technically substantiated and will continue monitoring for corroborating evidence. [12]

> On November 26, the Cyber Security Agency of Singapore said that CVE-2026-123007 is "reportedly being actively exploited," but it did not say who observed the activity or provide technical details. [26]

> We show VulnCheck's listing as it is and have not confirmed the attacks ourselves. [4]

> Evidence against: Source: VulnCheck, a vulnerability intelligence company, lists this as exploited in the wild in its free KEV list, citing public reports of attacks. [4]

> Evidence against: Active Exploitation of Vulnerability in F5 NGINX \| Cyber Security Agency of Singapore [19]

**5. ExploitPulse, which checked on 28 Dec 2026, says that the flaw is not yet in the CISA KEV catalog.**

Reported. Confidence: low. Grade: F2.

A second tracker reports the same status as of 23 Dec. The CISA notices supplied do not visibly name this flaw, but several are cut off, so the catalog itself was not checked directly.

> CISA KEV checked for this build · 28 Dec 2026 08:32 CST [4]

> Exploitation confirmed by VulnCheck KEV (not yet in CISA KEV) [4]

> CISA has not added it to its Known Exploited Vulnerabilities catalog as of 23 Dec 2026. [17]

*Confidence was lowered by rule, because of the number or rating of sources.*

### What speaks against the claim, such as denials, corrections, a wrong or mixed-up CVE number, or confusion of scanning and proof-of-concept code with successful attacks?

**6. Cal-CSIC said that the sources it had reviewed as of November 19, 2026 reported no exploitation in the wild.**

Reported. Confidence: low. Grade: F4.

This is a direct statement from a state cyber centre on the day of the VulnCheck listing. It reflects the sources reviewed at that time and does not rule out later or unseen attacks.

> As of November 19, 2026, the sources reviewed report no exploitation in the wild and no listing in the CISA Known Exploited Vulnerabilities catalog. [18]

> Evidence against: VulnCheck KEV lists it since 19 Nov 2026. It cites 1 public report, the first from 19 Nov 2026. [17]

*Confidence was lowered by rule, because of the number or rating of sources.*

**9. Public proof-of-concept code or attempted attacks were treated as real exploitation in at least some of the reports.**

Judgement. Likelihood: roughly even chance (45-55%). Confidence: low. Grade: F4.

Exploit code was public from the first day, and one tracker counts a proof of concept as its only exploitation observation. No source directly shows that VulnCheck or the Singapore agency made this error.

> As of 2026-12-28, CVE-2026-123007 has 1 public exploitation observation, the most recent on 2026-11-18. [5]

> \| Public proof-of-concept \| GitHub PoC \| 2026-11-18 \| View → \| [5]

> These suggest attempted exploitation, not confirmed compromise. [18]

> Evidence against: lists this as exploited in the wild in its free KEV list, citing public reports of attacks [4]

*Each of these sources supports a different part of the finding.*

*Second check: only partly supported. One tracker counts a public proof-of-concept as an "exploitation observation" but leaves open whether it shows active exposure, and no passage shows a report treating attempted attacks as real exploitation.*

### Under which configurations and conditions is the flaw exploitable, and does this fit the attacks that are reported?

**7. Rapid7 says that its code execution method for CVE-2026-123007 needs approximately 128 GB of HTTP/2 data and will not succeed on networks slower than approximately 300 Mbit/s.**

Reported. Confidence: low. Grade: F6.

Rapid7 co-disclosed the flaw and built a working exploit. The limits apply to its own method, and it says other methods may be viable although none are known.

> Leveraging CVE-2026-123007 for RCE requires a significant amount of network traffic to be transmitted, approximately 128 GB of HTTP/2 data. [24]

> a network slower than approximately 300 Mbit/s will take over the one hour connection limit threshold and will not be able to succeed [24]

> Alternative RCE exploitation strategies may be viable, but none are currently known. [24]

*Confidence was lowered by rule, because of the number or rating of sources.*

**8. F5 says that the flaw affects configurations that use HTTP/2, and that code execution is possible where ASLR is disabled or can be bypassed.**

Reported. Confidence: low. Grade: F2.

The vendor states both conditions, and Cal-CSIC repeats them. Cal-CSIC adds that open-source reporting describes an ASLR bypass on official builds, so ASLR alone is not a reliable barrier.

> This issue affects NGINX Plus or NGINX Open Source configurations that use HTTP/2. [12]

> attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR [12]

> code execution requires Address Space Layout Randomization (ASLR) to be disabled or bypassed, which open-source reporting says has been achieved on official builds [18]

*Confidence was lowered by rule, because of the number or rating of sources.*

## Timeline

| Date | Event | Source |
|---|---|---|
| 2026-11-18 | F5 publishes its advisory and fixes for CVE-2026-123007. | [18] |
| 2026-11-18 | A public proof of concept is recorded on GitHub. | [5] |
| 2026-11-18 | Qualys writes that it has seen no public confirmation of exploitation, according to Atarus. | [2] |
| 2026-11-19 | VulnCheck lists the flaw as exploited. | [4] |
| 2026-11-19 | Cal-CSIC reports no exploitation in the sources it reviewed. | [18] |
| 2026-11-26 | The Cyber Security Agency of Singapore says the flaw is reportedly being actively exploited. | [26] |
| 2026-12-02 | F5 updates its advisory. | [12] |

## Other explanations

- Limited, targeted exploitation is real, but victims or responders have shared details only privately. This fits the VulnCheck listing and the Singapore alert, but F5 says it has seen no victim reports, telemetry or artifacts.
- Attackers are crashing NGINX workers rather than executing code. F5 says a worker segmentation fault is the typical result, but no source describes such attacks.
- The Singapore alert repeats the VulnCheck listing or its source. The word "reportedly" and the order of dates fit this, but no source shows the link.
- The reports confuse this flaw with CVE-2026-123633, which the Singapore alert also covers. This is less convincing because VulnCheck lists CVE-2026-123007 itself and no source reports a mix-up.

## What is still unknown

- The report at ess.coalitioninc.com that VulnCheck is said to cite is not in the evidence. Obtaining it, and asking VulnCheck and Coalition, could show whether the claim rests on honeypots, incident response, telemetry or repetition.
- The source behind the Singapore alert is unknown. The full alert text and an enquiry to the agency could clarify it.
- No observed payloads, attacker addresses or named victims appear in the evidence. Honeypot operators, incident responders and hosting providers could be asked for logs, crash dumps and traffic captures.
- The revision history of the F5 advisory is not available. Archived copies would show what changed on or before 2 December.
- The evidence contains no direct CISA statement on this flaw, and several CISA notices are cut off. The current KEV catalog file should be checked directly.
- The available Rapid7 text contains no statement on real-world exploitation or on corrections. Its full post and update log should be checked.
- The start of the affected NGINX Plus range is unclear. F5 lists R34 to R36, while the CVE record shows an entry at R33. F5 could clarify this.
- Without details of the reported attacks, it cannot be tested whether they fit the technical conditions of the flaw.

## What to watch

- CISA or ENISA adds CVE-2026-123007 to its exploited vulnerabilities catalog. This would strengthen the exploitation claim.
- F5 revises its advisory to confirm exploitation, or to withdraw its reference to the reports.
- A responder or honeypot operator publishes payloads, attacker addresses or traffic captures with abnormal WINDOW\_UPDATE sequences and very large HTTP/2 transfers.
- A named organisation reports a compromise through NGINX HTTP/2, with commands launched by an NGINX worker process.
- VulnCheck, Coalition or the Singapore agency corrects or withdraws its claim, or states that it was based on scanning or proof-of-concept code.
- Researchers publish an exploit that needs far less traffic or works through proxies. This would make widespread code execution more plausible.

## What could not be read

- GDELT news search: the site could not be reached
- 27 pages not opened, the site could not be reached: rapid7.com, cve.org, nvd.nist.gov, msrc.microsoft.com, tenable.com, access.redhat.com, csa.gov.sg, my.f5.com, exposuresignal.io, exploitpulse.com, vulntide.com, securitycontext.com, atarussecurity.com, digital.nhs.uk, caloes.ca.gov, govcert.gov.hk, itzine.ru, habr.com, itdef.net, freenginx.org, security.snyk.io, support.huaweicloud.com, nosec.org, xz.aliyun.com, wiz.io
- 1 page not opened, the site answered 403: github.com
- Telegram, thehackernews: only the latest messages were read
- 27 of 40 items have no date and may be older

2 statements were left out because their evidence did not hold up.

## Sources

| # | Source | Published | Rating |
|---|---|---|---|
| 1 | access.redhat.com: CVE-2026-123007 - Red Hat Customer Portal <https://access.redhat.com/security/cve/cve-2026-123007> | no date | F |
| 2 | atarussecurity.com: NGINX CVE-2026-123007 HTTP/2 RCE: patch, then restart \| Atarus Research <https://atarussecurity.com/research/nginx-cve-2026-123007-http2-rce/> | no date | F |
| 3 | digital.nhs.uk: F5 Releases Security Advisory for Critical Vulnerabilities in NGINX Open Source and NGINX Plus - NHS England Digital <https://digital.nhs.uk/cyber-alerts/2026/cc-4897> | no date | F |
| 4 | exploitpulse.com: CVE-2026-123007: exploited, listed by VulnCheck KEV \| ExploitPulse <https://exploitpulse.com/cve/CVE-2026-123007> | no date | F |
| 5 | exposuresignal.io: CVE-2026-123007: Exploited? Exploit, PoC and KEV status \| ESIP <https://exposuresignal.io/cve/CVE-2026-123007/> | no date | F |
| 6 | freenginx.org: nginx: db1e17bc592b <https://freenginx.org/hg/nginx/rev/db1e17bc592b> | no date | F |
| 7 | github.com: sfewer-r7/CVE-2026-123007 <https://github.com/sfewer-r7/cve-2026-123007> | no date | C |
| 8 | habr.com: CVE-2026-123007 и CVE-2026-123633: две критические дыры в HTTP/2 nginx / Хабр <https://habr.com/ru/articles/1109692/> | no date | F |
| 9 | itdef.net: CVE-2026-123007: исправление уязвимости HTTP/2 в NGINX \| ITD <https://itdef.net/ru/alerts/cve-2026-123007> | no date | F |
| 10 | itzine.ru: Уязвимость CVE-2026-123007 в NGINX: какие версии затронуты и как закрыть <https://itzine.ru/smthelse/howto/uyazvimost-cve-2026-123007-v-nginx-kakie-versii-zatronuty-i-kak-zakryt.html> | no date | F |
| 11 | msrc.microsoft.com: CVE-2026-123007 - Security Update Guide - Microsoft - NGINX ngx\_http\_v2\_module vulnerability <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-123007> | no date | F |
| 12 | my.f5.com: NGINX ngx\_http\_v2\_module vulnerability CVE-2026-123007 <https://my.f5.com/manage/s/article/K000163926> | no date | F |
| 13 | nvd.nist.gov: NVD - CVE-2026-123007 <https://nvd.nist.gov/vuln/detail/cve-2026-123007> | no date | A |
| 14 | security.snyk.io: Integer Underflow in nginx \| CVE-2026-123007 \| Snyk <https://security.snyk.io/vuln/SNYK-UNMANAGED-NGINX-22598758> | no date | F |
| 15 | securitycontext.com: CVE-2026-123007: NGINX - Heap Buffer Overflow · SecurityContext <https://securitycontext.com/cve/CVE-2026-123007> | no date | F |
| 16 | support.huaweicloud.com: NGINX ngx\_http\_v2\_module 漏洞（CVE-2026-123007）\_漏洞公告\_服务公告\_Huawei Cloud EulerOS-华为云 <https://support.huaweicloud.com/intl/zh-cn/bulletin-hce/hce_bulletin_0004.html> | no date | F |
| 17 | vulntide.com: CVE-2026-123007: NGINX ngx\_http\_v2\_module vulnerability \| VulnTide <https://vulntide.com/vulnerability/cve-2026-123007/> | no date | F |
| 18 | caloes.ca.gov: Heap Overflow Vulnerability Found within F5 NGINX HTTP/2 <https://www.caloes.ca.gov/wp-content/uploads/CSIC_Cyber_Advisory_Heap-Overflow-Vulnerability-Found-within-F5-NGINX-HTTP-2.pdf> | no date | F |
| 19 | csa.gov.sg: Active Exploitation of Vulnerability in F5 NGINX \| Cyber Security Agency of Singapore <https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-168/> | no date | F |
| 20 | cve.org: CVE Record: CVE-2026-123007 <https://www.cve.org/CVERecord/?id=CVE-2026-123007> | no date | F |
| 21 | cve.org: CVE Record: CVE-2026-123007 <https://www.cve.org/CVERecord?id=CVE-2026-123007> | no date | F |
| 22 | govcert.gov.hk: GovCERT.HK - High Threat Security Alert (A26-11-41): Multiple Vulnerabilities in F5 Products <https://www.govcert.gov.hk/en/alerts_detail.php?id=2196> | no date | F |
| 23 | nosec.org: 【漏洞预警】NGINX HTTP/2 流量控制整数下溢致远程代码执行漏洞（CVE-2026-123007）\|NOSEC安全讯息平台 - 白帽汇安全研究院 <https://www.nosec.org/home/detail/6772.html> | no date | F |
| 24 | rapid7.com: Rapid7 discloses a critical vulnerability affecting NGINX HTTP/2 that can lead to remote code execution <https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/> | no date | F |
| 25 | rapid7.com: CVE-2026-123007: Integer Underflow (Wrap or Wraparound) \| Rapid7 Vulnerability Database <https://www.rapid7.com/db/vulnerabilities/cve-2026-123007/> | no date | F |
| 26 | tenable.com: NGINX2Root FAQ: Five vulnerabilities in NGINX (CVE-2026-123007) \| Tenable® <https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx> | no date | F |
| 27 | xz.aliyun.com: CVE-2026-123007 Nginx HTTP/2 流控窗口整数下溢漏洞分析与利用 · 先知社区 <https://xz.aliyun.com/news/93402> | no date | F |
| 28 | The Hacker News (Telegram): ‼️ BREAKING: A 10-year-old flaw in #NGINX could let attackers execute code on servers — no login required. <https://t.me/thehackernews/10700> | 2026-11-18 | C |
| 29 | The Hacker News (Telegram): ‼️ 126 exploitation attempts in less than 24 hours. <https://t.me/thehackernews/10870> | 2026-12-09 | C |
| 30 | The Hacker News (Telegram): 🚨 Critical Vite bug (CVE-2026-140097, CVSS 9.1) is now being exploited in the wild to backdoor dev servers and steal Cla <https://t.me/thehackernews/10907> | 2026-12-14 | C |
| 31 | The Hacker News (Telegram): 🚨 Mitel just issued a revised MiCollab hardening script for critical flaws that are actively exploited — patches still n <https://t.me/thehackernews/10908> | 2026-12-14 | C |
| 32 | CISA advisories: CISA Adds Two Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/15/cisa-adds-two-known-exploited-vulnerabilities-catalog> | 2026-12-15 | A |
| 33 | The Hacker News (Telegram): 🚨 Two critical 9.8-rated flaws in VMware vCenter and ONLYOFFICE are being actively exploited. <https://t.me/thehackernews/10931> | 2026-12-16 | C |
| 34 | CISA advisories: CISA Adds 22 Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/16/cisa-adds-22-known-exploited-vulnerabilities-catalog> | 2026-12-16 | A |
| 35 | CISA advisories: CISA Adds Three Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/17/cisa-adds-three-known-exploited-vulnerabilities-catalog> | 2026-12-17 | A |
| 36 | The Hacker News (Telegram): 🚨 CISA flags 21 actively exploited vulnerabilities, affecting PingAM, Barracuda ESG, Drupal, Apple, Chromium, and more. <https://t.me/thehackernews/10970> | 2026-12-18 | C |
| 37 | CISA advisories: CISA Adds 10 Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog> | 2026-12-18 | A |
| 38 | CISA advisories: CISA Adds Two Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog> | 2026-12-22 | A |
| 39 | CISA advisories: CISA Adds Four Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog> | 2026-12-23 | A |
| 40 | CISA advisories: CISA Adds Three Known Exploited Vulnerabilities to Catalog <https://www.cisa.gov/news-events/alerts/2026/12/28/cisa-adds-three-known-exploited-vulnerabilities-catalog> | 2026-12-28 | A |
