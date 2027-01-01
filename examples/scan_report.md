# Scan review

Scan date 2026-12-28. 15 findings on 6 hosts, grouped into 12 POA&M items. 5 of them are already past their deadline.

| Timeline | Items |
|---|---|
| 3 days + forensic triage | 2 |
| 3 days | 1 |
| 14 days | 3 |
| 60 days | 3 |
| 90 days (no CVE) | 1 |
| Next system upgrade | 2 |

## Everything, most urgent first

| Finding | CVSS | Hosts | Timeline | Due | Why |
|---|---|---|---|---|---|
| Apache Log4j < 2.15.0 Remote Code Execution (Nix) | 10.0 | 1 | 3 days + forensic triage | **late** (2026-12-07) | CVE-2021-44228: exposed no, KEV yes, automatable yes, control total |
| Microsoft RDP RCE (CVE-2019-0708) (BlueKeep) (uncredentialed check) | 9.8 | 1 | 3 days + forensic triage | **late** (2026-12-07) | CVE-2019-0708: exposed no, KEV yes, automatable yes, control total |
| Apache Tomcat 9.0.0.M1 < 9.0.81 multiple vulnerabilities | 5.3 | 1 | 3 days | **late** (2026-12-07) | CVE-2023-44487: exposed yes, KEV yes, automatable yes, control partial |
| KB5041578: Windows 10 version 1809 / Windows Server 2019 Security Update (August 2024) | 9.8 | 2 | 14 days | **late** (2026-12-07) | CVE-2024-38106: exposed no, KEV yes, automatable no, control total |
| MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) (uncredentialed check) | 8.8 | 1 | 14 days | **late** (2026-12-07) | CVE-2017-0143: exposed no, KEV yes, automatable no, control total |
| OpenSSH < 9.8 RCE | 8.1 | 1 | 14 days | 2027-01-11 | CVE-2024-39894: exposed yes, KEV no, automatable no, control total |
| SSL Medium Strength Cipher Suites Supported (SWEET32) | 7.5 | 2 | 60 days | 2027-02-26 | CVE-2016-2183: exposed no, KEV no, automatable yes, control partial |
| SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795) | 5.9 | 1 | 60 days | 2027-02-26 | CVE-2023-48795: exposed yes, KEV no, automatable no, control partial |
| SSL DROWN Attack Vulnerability (Decrypting RSA with Obsolete and Weakened eNcryption) | 5.9 | 1 | 60 days | 2027-02-26 | CVE-2016-0800: exposed no, KEV no, automatable yes, control total |
| SMB Signing not required | 5.3 | 2 | 90 days (no CVE) | 2027-03-28 | No CVE, so the deadline comes from severity |
| OpenSSH < 9.8 RCE | 8.1 | 1 | Next system upgrade | at next upgrade | CVE-2024-39894: exposed no, KEV no, automatable no, control total |
| SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795) | 5.9 | 1 | Next system upgrade | at next upgrade | CVE-2023-48795: exposed no, KEV no, automatable no, control partial |

## Where CVSS alone would mislead

Rated below 9.0, but due within 14 days:

- Apache Tomcat 9.0.0.M1 < 9.0.81 multiple vulnerabilities (CVSS 5.3)
- MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) (uncredentialed check) (CVSS 8.8)
- OpenSSH < 9.8 RCE (CVSS 8.1)

Rated 7.0 or higher, but can wait:

- SSL Medium Strength Cipher Suites Supported (SWEET32) (CVSS 7.5): 60 days
- OpenSSH < 9.8 RCE (CVSS 8.1): next system upgrade

## Check before you rely on this

- Hosts not on the exposure list were treated as internal.
- CISA has not rated CVE-2016-0800. Worst case assumed.
- False positives, compensating controls and points of contact still need a person.
