---
title: Endpoint alert playbook
attack: T1210, T1055, T1003.001, T1059, T1486
---
# Endpoint alert playbook

## Signs to look for
- An exploit signature against a workstation or server, such as an attack on SMB port 445.
- A backdoor, code injected into a system process, or access to the memory of `lsass.exe`.
- An unusual parent process, for example an office program that starts a command shell.
- Many files renamed or encrypted in a short time.

## Confirm or rule out
- An exploit attempt alone is not a compromise. Look for a later event on the same host: an implant, a new process or an outgoing connection.
- Check whether the host has the vulnerability named in the alert, and whether it is known to be exploited.
- Ruled out when a security test or an approved administration tool explains the process.

## Response steps
1. Use `isolate_host` when an implant, injected code or credential theft is visible on the host.
2. Use `block_ip` when the attack comes from an external address listed in the alert.
3. Use `create_ticket` to patch the vulnerability, collect memory and disk evidence, and rebuild the host.
4. If the attempt failed and the host is patched, `create_ticket` is enough.

## Escalate when
- Credentials were stolen from memory, or ransomware is suspected.
- The same exploit is seen against other hosts.

## Related ATT&CK techniques
T1210, T1055, T1003.001, T1059, T1486

## Sources
- CISA, #StopRansomware Guide: https://www.cisa.gov/stopransomware/ransomware-guide
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: https://csrc.nist.gov/pubs/sp/800/61/r3/final
