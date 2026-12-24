---
title: Brute force playbook
attack: T1110, T1110.001, T1110.003, T1110.004, T1078, T1133
---
# Brute force playbook

## Signs to look for
- Many failed logins for one account (password guessing), or a few failures for many accounts (password spraying).
- On Windows, event 4625 is a failed login, 4624 a successful one and 4740 a locked account.
- A successful login from the same source right after the failures.

## Confirm or rule out
- Success after many failures from the same external address strongly suggests a compromised account.
- Failures only: an attack attempt without proof of compromise.
- Ruled out when a user forgot a new password, or a service still uses an old one: one internal source, regular timing, one account.

## Response steps
1. Use `disable_user` when a login succeeded after the failures, until the password is reset.
2. Use `block_ip` when the source is external and the attempts continue.
3. Use `create_ticket` to reset the password, enable multi-factor authentication and review what the account did.
4. Do not isolate a VPN gateway or a domain controller: it would disconnect every user.

## Escalate when
- The account has administrator rights, or several accounts had a success.
- The account was used on other hosts after the login.

## Related ATT&CK techniques
T1110, T1110.001, T1110.003, T1110.004, T1078, T1133

## Sources
- MITRE ATT&CK, Brute Force (T1110): https://attack.mitre.org/techniques/T1110
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
