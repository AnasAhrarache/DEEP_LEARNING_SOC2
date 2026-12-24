---
title: Lateral movement playbook
attack: TA0008, T1021.001, T1021.002, T1210, T1003.001, T1550.002, T1078
---
# Lateral movement playbook

## Signs to look for
- One host or account opens remote sessions to several internal hosts within minutes.
- On Windows, event 4624 with logon type 10 is a remote desktop login, and type 3 a network login.
- Use of administrative shares, or tools that read passwords from memory, such as a dump of `lsass.exe`.

## Confirm or rule out
- Check whether this user normally administers these hosts, and at this time.
- Confirmed when remote sessions come with credential dumping, a new service or an earlier compromise of the first host.
- Ruled out for a known jump server, a deployment tool or a planned maintenance.

## Response steps
1. Use `isolate_host` on the host where the movement started, then on a host where credentials were dumped.
2. Use `disable_user` on the account used for the sessions.
3. Use `create_ticket` to reset the passwords used on these hosts, look for persistence and check every destination.

## Escalate when
- A domain controller, file server or administrator account was reached.
- The number of hosts still grows.

## Related ATT&CK techniques
TA0008, T1021.001, T1021.002, T1210, T1003.001, T1550.002, T1078

## Sources
- MITRE ATT&CK, Lateral Movement (TA0008): https://attack.mitre.org/tactics/TA0008
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
