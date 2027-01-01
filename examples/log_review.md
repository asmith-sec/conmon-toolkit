# Log review

auth.log: 44 relevant events, 31 failed logins, 5 alerts. Flagging 5 or more failures from one address within 10 minutes.

## Look now (1)

- **backup logged in from 203.0.113.77 after password guessing** (2026-12-03 02:16). Login at Dec 03 02:16, following 19 failures from the same address. Treat as compromised: disable the account, end its sessions, review what it did. `T1078 Valid Accounts`

## Look today (2)

- **Password guessing from 203.0.113.77** (2026-12-03 02:14). 19 failures against 2 account(s), Dec 03 02:14 to 02:16. Block the address and check whether those accounts exist. `T1110.001 Password Guessing`
- **Password spraying from 198.51.100.23** (2026-12-03 11:40). 6 failures against 6 account(s), Dec 03 11:40 to 11:41. Block the address and check whether those accounts exist. `T1110.003 Password Spraying`

## Confirm (2)

- **svc_update: account created** (2026-12-03 02:19). Match it to an approved request. `T1136 Create Account`
- **svc_update: added to group sudo** (2026-12-03 02:20). Match it to an approved request. `T1098 Account Manipulation`

## How the threshold changes the result

| Failures needed | Addresses flagged |
|---|---|
| 3 | 2 |
| 5 (used here) | 2 |
| 10 | 1 |
| 20 | 0 |
