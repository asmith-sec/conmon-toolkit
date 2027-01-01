# STIG checklist review

Host: WIN22-LAB01. 40 rules.

| | Before | Now |
|---|---|---|
| CORA score (lower is better) | 64.9% (Very High) | 13.2% (High) |
| Pass rate | 31.2% | 81.8% |
| CAT I open or not reviewed | 70.0% | 10.0% |
| CAT II open or not reviewed | 43.5% | 17.4% |
| CAT III open or not reviewed | 100.0% | 28.6% |
| Open | 22 | 6 |
| Not a Finding | 10 | 27 |
| Not Applicable | 6 | 6 |
| Not Reviewed | 2 | 1 |

## Slipped back open (1)

- **V-254309** (CAT II) Windows Server 2022 must be configured to audit Logon/Logoff - Account Lockout failures.

## Fixed since last time (17)

- **V-254293** (CAT I) Windows Server 2022 reversible password encryption must be disabled.
- **V-254352** (CAT I) Windows Server 2022 Autoplay must be turned off for nonvolume devices.
- **V-254353** (CAT I) Windows Server 2022 default AutoRun behavior must be configured to prevent AutoRun commands.
- **V-254354** (CAT I) Windows Server 2022 AutoPlay must be disabled for all drives.
- **V-254374** (CAT I) Windows Server 2022 must disable the Windows Installer Always install with elevated privileges option.
- **V-254378** (CAT I) Windows Server 2022 Windows Remote Management (WinRM) client must not use Basic authentication.
- **V-254289** (CAT II) Windows Server 2022 maximum password age must be configured to 180 days or less.
- **V-254318** (CAT II) Windows Server 2022 must be configured to audit Object Access - Removable Storage failures.
- **V-254340** (CAT II) Windows Server 2022 hardened Universal Naming Convention (UNC) paths must be defined to require mutual authentication and integrity for at least the \\*\SYSVOL and \\*\NETLOGON shares.
- **V-254349** (CAT II) Windows Server 2022 users must be prompted to authenticate when the system wakes from sleep (on battery).
- **V-254443** (CAT II) Windows Server 2022 must have the DoW Interoperability Root Certificate Authority (CA) cross-certificates installed in the Untrusted Certificates Store on unclassified systems.
- **V-254488** (CAT II) Windows Server 2022 User Account Control (UAC) must run all administrators in Admin Approval Mode, enabling UAC.
- **V-254255** (CAT III) Windows Server 2022 nonadministrative accounts or groups must only have print permissions on printer shares.
- **V-254335** (CAT III) Windows Server 2022 Internet Protocol version 6 (IPv6) source routing must be configured to the highest protection level to prevent IP source routing.
- **V-254336** (CAT III) Windows Server 2022 source routing must be configured to the highest protection level to prevent Internet Protocol (IP) source routing.

## New to this STIG release (0)

None.

## Open CAT I (1)

- **V-254381** (CAT I) Windows Server 2022 Windows Remote Management (WinRM) service must not use Basic authentication.

## What an assessor would send back

- Marked Not Applicable with no explanation: 1
  - V-254279 (CAT II) Windows Server 2022 FTP servers must be configured to prevent anonymous logons.
- Marked Not a Finding with no evidence: 1
  - V-254453 (CAT II) Windows Server 2022 computer account password must not be prevented from being reset.
- Severity lowered with no reason given: 1
  - V-254478 (CAT III) Windows Server 2022 session security for NTLM SSP-based servers must be configured to require NTLMv2 session security and 128-bit encryption.
- Never reviewed: 1
  - V-254327 (CAT II) Windows Server 2022 must be configured to audit System - Other System Events successes.
