"""Synthetic alert scenarios, written by hand. The label is part of the scenario, never guessed by a model.

Definitions, the same as in the prompts of the project:
- true_positive: the events show harmful behaviour
- false_positive: the activity is suspicious but authorised
- benign: normal activity

Titles, descriptions and sources are drawn from a pool shared by the whole category, whatever the verdict, so that
only the events can decide. Syntax of a text: {name} is a generated value, [[a||b]] is a random choice.
An event is "minutes|message|field=value;field=value". A "~" before the message marks context that is not evidence.
A claim is "text|event numbers".
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Scenario:
    id: str
    split: str
    category: str
    verdict: str
    severity: str
    techniques: tuple[str, ...]
    actions: str  # b block_ip, i isolate_host, d disable_user, t create_ticket, n no_action
    events: tuple[str, ...]
    summary: str
    claims: tuple[str, ...]


# category -> (playbooks, sources, titles, descriptions)
CATEGORIES: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "brute_force": (("brute_force",), ("SIEM", "IdentityMonitor", "AuthGuard"),
                    ("Failed sign-in threshold exceeded", "Unusual number of failed logins",
                     "Repeated authentication failures"),
                    ("The number of failed logins passed the threshold of the rule.",
                     "Several authentication failures were grouped into one alert.")),
    "smb_exploit": (("endpoint_alerts", "lateral_movement"), ("NIDS", "NDR", "SIEM"),
                    ("SMB signature matched on internal traffic", "Suspicious SMB traffic",
                     "SMB anomaly on port 445"),
                    ("A network rule on SMB traffic was triggered.",
                     "Traffic on port 445 matched a detection rule.")),
    "c2": (("incident_response",), ("NDR", "ProxyLog", "DNSMonitor"),
           ("Periodic outbound connections", "Regular traffic to an external destination",
            "Unusual outbound communication pattern"),
           ("A host contacts the same external destination repeatedly.",
            "The outbound traffic of a host matched a periodicity rule.")),
    "phishing": (("phishing",), ("EmailGateway", "MailSecurity", "UserReport"),
                 ("Email reported for review", "Suspicious email delivered", "Email with an external link or file"),
                 ("An email matched a rule of the mail filter or was reported by a user.",
                  "An email needs to be reviewed.")),
    "priv_esc": (("endpoint_alerts", "incident_response"), ("EDR", "SIEM", "HostAgent"),
                 ("Change of privileges on a system", "Privileged operation detected",
                  "Account or service gained higher rights"),
                 ("A rule on privileged operations was triggered.",
                  "An operation that needs high rights was recorded.")),
    "lateral": (("lateral_movement",), ("EDR", "SIEM", "NDR"),
                ("Remote administration activity between hosts", "Unusual remote session",
                 "Remote execution between internal hosts"),
                ("Remote access between internal machines matched a rule.",
                 "A remote administration protocol was used between two hosts.")),
    "exfil": (("exfiltration",), ("DLP", "NDR", "ProxyLog"),
              ("Large outbound data transfer", "Unusual volume of outgoing data",
               "Data transfer above the usual level"),
              ("The volume of outgoing data passed the threshold of the rule.",
               "A host sent more data than usual to an external destination.")),
    "endpoint": (("endpoint_alerts",), ("EDR", "Sysmon", "HostAgent"),
                 ("Unusual process activity", "Sensitive system tool used", "Process behaviour matched a rule"),
                 ("A rule on process activity was triggered on an endpoint.",
                  "The endpoint agent recorded a process that is rarely seen.")),
}

_TP, _FP, _BN = "true_positive", "false_positive", "benign"
SCENARIOS: list[Scenario] = []


def _add(sid: str, split: str, verdict: str, severity: str, techniques: str, actions: str,
         events: list[str], summary: str, claims: list[str]) -> None:
    category = sid.rsplit("_", 1)[0]
    SCENARIOS.append(Scenario(sid, split, category, verdict, severity, tuple(techniques.split()), actions,
                              tuple(events), summary, tuple(claims)))


# ---------------------------------------------------------------- brute force
_add("brute_force_01", "train", _TP, "high", "T1110.001", "bdt", [
    "0|{n} failed logins for {user} on {srv} from {ext} in {m} minutes|event_id=4625;logon_type=10",
    "9|Successful login for {user} on {srv} from {ext}|event_id=4624;logon_type=10",
    "11|{user} [[created the local account||added the account]] support_{pid} on {srv}|event_id=4720"],
    "An external address guessed the password of {user} on {srv}. It logged in and then created a new account.",
    ["{ext} caused {n} failed logins before a success.|1,2", "A new account was created just after the login.|3"])
_add("brute_force_02", "train", _TP, "high", "T1110.003", "bdt", [
    "0|{ext} tried one password on {n} different accounts of the VPN portal in {m} minutes|result=failure",
    "14|Successful VPN login for {user} from {ext}, first login from this country|result=success;mfa=not_enrolled"],
    "One external address tried the same password on many accounts and then opened a VPN session as {user}.",
    ["{ext} tried one password on {n} accounts.|1", "The same address then logged in as {user} without MFA.|2"])
_add("brute_force_03", "train", _TP, "medium", "T1110.001", "bt", [
    "0|{n} failed SSH logins for root on {srv} from {ext}|service=sshd",
    "6|{n2} failed SSH logins for the names admin, oracle, test and git on {srv} from {ext}|service=sshd",
    "7|~No successful login from {ext} was recorded|service=sshd"],
    "An external address is guessing SSH passwords on {srv}. No login succeeded so far.",
    ["{ext} made {n} attempts on the root account.|1", "It also tried common account names.|2"])
_add("brute_force_04", "train", _TP, "high", "T1110.004", "bdt", [
    "0|{n} logins with different user names on the customer portal from {ext}, {m} percent of the names exist|result=mostly_failure",
    "12|{m} accounts opened a session from {ext} within 3 minutes|result=success",
    "15|Email address changed on {m} of these accounts|channel=portal"],
    "One address tested many name and password pairs and took over {m} accounts.",
    ["{ext} tried {n} different accounts.|1", "{m} accounts were opened from it and then changed.|2,3"])
_add("brute_force_05", "train", _FP, "low", "", "tn", [
    "0|{n} failed logins on {srv} from {ip}, [[host of the vulnerability scanner||scanner of the security team]]|event_id=4625",
    "3|Change ticket CHG-{pid} approves a password audit from {ip} today|system=ticketing",
    "40|The failed logins from {ip} stopped at the end of the approved window|event_id=4625"],
    "The failed logins come from an internal scanner during an approved password audit.",
    ["The source {ip} is the scanner of the security team.|1", "A change ticket approves the test today.|2,3"])
_add("brute_force_06", "train", _BN, "low", "", "nt", [
    "0|{few} failed logins for {user} on {host} from the keyboard of {host}|event_id=4625;logon_type=2",
    "2|{user} changed the password through the self-service portal with MFA|event_id=4724",
    "3|Successful login for {user} on {host}|event_id=4624;logon_type=2"],
    "{user} mistyped or forgot the password on their own workstation, reset it with MFA and logged in.",
    ["There were only {few} failures, all on the user's own machine.|1", "The password was reset with MFA before the login.|2,3"])
_add("brute_force_07", "train", _BN, "low", "", "nt", [
    "0|{n} failed logins for the service account svc_{word} on {srv} from {host}, one every 60 seconds|event_id=4625;reason=expired_password",
    "4|The password of svc_{word} expired today according to the domain policy|event_id=4771",
    "35|The administrator {admin} updated the stored password of the scheduled job on {host}|system=ticketing",
    "36|Successful login for svc_{word} on {srv} from {host}|event_id=4624"],
    "A scheduled job kept using an expired password. The failures stopped when the password was updated.",
    ["The failures are regular and caused by an expired password.|1,2", "The login works since the job was updated.|3,4"])
_add("brute_force_08", "val", _TP, "high", "T1110.001", "bdt", [
    "0|{n} failed logins for the mailbox of {user} over IMAP from {ext}|protocol=imap",
    "21|IMAP login accepted for {user} from {ext}|protocol=imap",
    "25|Rule created in the mailbox of {user}: move messages with the word invoice to RSS Feeds|client=imap"],
    "The mailbox of {user} was opened after many password attempts, and a rule now hides messages.",
    ["{ext} failed {n} times and then logged in.|1,2", "A rule that hides invoices was created afterwards.|3"])
_add("brute_force_09", "val", _BN, "low", "", "nt", [
    "0|{few} failed Wi-Fi logins for {user} from the phone registered to {user}|reason=old_password",
    "5|{user} changed the domain password this morning on {host}|event_id=4723",
    "30|The phone of {user} connected to the Wi-Fi with the new password|result=success"],
    "The phone of {user} still had the old password after a normal password change.",
    ["The failures come from the user's registered phone.|1", "The password had been changed the same morning.|2,3"])
_add("brute_force_10", "test", _TP, "critical", "T1110.003", "bdt", [
    "0|{n} Kerberos pre-authentication failures for {n2} accounts from {host}, one attempt for each account|event_id=4771",
    "8|Kerberos ticket granted to {admin} from {host}, a machine {admin} never used|event_id=4768",
    "10|{admin} listed the members of Domain Admins from {host}|event_id=4661"],
    "A workstation tried many domain accounts once each and obtained a ticket for an administrator.",
    ["{host} tried {n2} accounts.|1", "It then received a ticket for {admin} and listed administrators.|2,3"])
_add("brute_force_11", "test", _FP, "low", "", "tn", [
    "0|{n} failed logins on the test portal of {srv} from {ext}|environment=staging",
    "1|{ext} belongs to the company hired for the penetration test, in the agreed list of addresses|system=ticketing",
    "2|{admin} confirmed that the login test planned for today is running|system=ticketing"],
    "The failures are part of a planned penetration test on a test portal.",
    ["The source is in the agreed list of the testers.|2", "The administrator confirmed the test.|3"])
_add("brute_force_12", "test", _BN, "low", "", "nt", [
    "0|{few} failed logins for {user} on {srv} from {host}, keyboard layout changed to a different language|event_id=4625",
    "1|Successful login for {user} on {srv} from {host} with MFA approved on the known phone|event_id=4624",
    "6|{user} opened the usual shared folder of the department|event_id=5140"],
    "{user} failed a few times from their usual machine, then logged in with MFA and worked normally.",
    ["The failures and the login come from the usual machine.|1,2", "The activity after the login is usual.|3"])

# ---------------------------------------------------------------- SMB exploitation
_add("smb_exploit_01", "train", _TP, "critical", "T1210", "ibt", [
    "0|Trans2 request with a malformed size sent from {ip} to {host} on port 445, pattern of MS17-010|proto=smb1",
    "1|Process lsass.exe on {host} started cmd.exe as SYSTEM|event_id=4688",
    "4|{host} opened SMB connections to {n} internal addresses|port=445"],
    "{ip} exploited SMBv1 on {host}, which now runs commands as SYSTEM and contacts other machines.",
    ["The traffic from {ip} has the pattern of MS17-010.|1", "{host} started a SYSTEM shell and scanned port 445.|2,3"])
_add("smb_exploit_02", "train", _TP, "critical", "T1210 T1486", "it", [
    "0|{host} sent SMBv1 exploit packets to {srv} on port 445|signature=ETERNALBLUE",
    "3|{n} files renamed with the extension .{word} on {srv} in 2 minutes|event_id=4663",
    "4|The file README_{word}.txt was written in every shared folder of {srv}|event_id=4663"],
    "{host} exploited SMB on {srv}, where files are now being encrypted.",
    ["Exploit packets went from {host} to {srv}.|1", "{n} files were renamed and a note was written in each folder.|2,3"])
_add("smb_exploit_03", "train", _TP, "high", "T1210", "ibt", [
    "0|Compressed SMBv3 packet with an invalid offset sent from {ip} to {host}|cve=CVE-2020-0796",
    "0|{host} restarted after a crash in srv2.sys|event_id=1001",
    "7|A second packet of the same type was sent from {ip}, then a new service was installed on {host}|event_id=7045"],
    "{ip} attacked the SMBv3 service of {host}: the first attempt crashed it and the second installed a service.",
    ["An invalid compressed packet caused a crash.|1,2", "A service was installed after the second packet.|3"])
_add("smb_exploit_04", "train", _FP, "low", "", "tn", [
    "0|SMB checks for MS17-010 sent from {ip} to {n} hosts|signature=MS17-010_probe",
    "1|{ip} is registered as [[the vulnerability scanner||the scanner of the patch team]]|system=inventory",
    "50|The scan report lists every tested host as patched|system=scanner"],
    "The SMB checks come from the registered vulnerability scanner, and every host is patched.",
    ["{ip} is the registered scanner.|1,2", "The report shows no vulnerable host.|3"])
_add("smb_exploit_05", "train", _BN, "low", "", "nt", [
    "0|{host} copied {n} files to the backup share of {srv} over SMB|user=svc_backup",
    "1|The same copy ran at the same time on the last 30 nights|job=nightly_backup",
    "20|The backup job ended without error|job=nightly_backup"],
    "The SMB traffic is the nightly backup of {host}.",
    ["The backup account copies files to the backup share.|1", "The job runs every night at this time.|2,3"])
_add("smb_exploit_06", "val", _TP, "critical", "T1210", "ibt", [
    "0|Spooler service of {srv} loaded a driver from the share \\\\{ip}\\drv over SMB|cve=CVE-2021-34527",
    "1|spoolsv.exe on {srv} started rundll32.exe as SYSTEM|event_id=4688",
    "3|The local account help_{pid} was added to Administrators on {srv}|event_id=4732"],
    "The print spooler of {srv} loaded a remote driver, ran it as SYSTEM and an administrator account appeared.",
    ["The driver came from {ip}.|1", "It led to a SYSTEM process and a new administrator.|2,3"])
_add("smb_exploit_07", "val", _FP, "low", "", "tn", [
    "0|{host} connected to port 445 of {n} hosts in {m} minutes|flags=syn",
    "1|{host} runs the inventory tool, and the network team announced a discovery run for today|system=ticketing",
    "25|No login and no file access followed the connections|event_id=none"],
    "The connections are an announced inventory run and had no other effect.",
    ["The discovery run was announced for today.|1,2", "Nothing followed the connections.|3"])
_add("smb_exploit_08", "test", _TP, "critical", "T1210", "ibt", [
    "0|Request with an oversized path sent to the Server service of {srv} from {ip}, pattern of MS08-067|port=445",
    "0|svchost.exe on {srv} opened a listening port {pid}|event_id=5154",
    "2|{ip} connected to port {pid} of {srv} and the command whoami was run as SYSTEM|event_id=4688"],
    "{ip} exploited the Server service of {srv} and obtained a SYSTEM shell.",
    ["The request matches MS08-067.|1", "A new port was opened and used to run commands.|2,3"])
_add("smb_exploit_09", "test", _BN, "low", "", "nt", [
    "0|Old SMBv1 dialect offered by the printer {ip} to {srv}|proto=smb1",
    "1|{srv} refused SMBv1 and the printer used SMBv2|proto=smb2",
    "2|A scanned document was saved in the folder of {user}|size_kb={n}"],
    "A printer offered an old protocol version, used a newer one and saved a scan as usual.",
    ["The server refused SMBv1.|1,2", "The only result is a scanned document.|3"])

# ---------------------------------------------------------------- command and control
_add("c2_01", "train", _TP, "high", "T1071.001", "ibt", [
    "0|{host} connected to {dom} ({ext}) every 60 seconds, {n} times, always {few}12 bytes|port=443",
    "2|The process making the connections is C:\\Users\\Public\\{word}.exe, without signature|pid={pid}",
    "3|{dom} was registered 4 days ago|whois=new"],
    "An unsigned program on {host} contacts a new domain every minute, which looks like a beacon.",
    ["The connections have a fixed interval and size.|1", "They come from an unsigned file to a domain created 4 days ago.|2,3"])
_add("c2_02", "train", _TP, "high", "T1071.004", "it", [
    "0|{n} DNS TXT requests from {host} to random names under {dom}|avg_length=58",
    "4|The answers contain long base64 texts|type=TXT",
    "5|powershell.exe on {host} makes the DNS requests|pid={pid}"],
    "PowerShell on {host} exchanges encoded data through DNS with {dom}.",
    ["{n} requests use long random names.|1", "PowerShell sends them and receives encoded answers.|2,3"])
_add("c2_03", "train", _TP, "critical", "T1071.001 T1105", "ibt", [
    "0|{host} downloaded {word}.dat from http://{ext}/{word}|agent=certutil",
    "1|rundll32.exe loaded {word}.dat on {host}|pid={pid}",
    "2|rundll32.exe opened a connection to {ext} on port 8443 that is still active|port=8443"],
    "{host} downloaded a file from {ext}, loaded it with rundll32 and keeps a connection to the same address.",
    ["The file was downloaded with certutil.|1", "It was loaded and connects back to {ext}.|2,3"])
_add("c2_04", "train", _FP, "low", "", "tn", [
    "0|{host} contacted {dom} every 30 seconds with small requests|port=443",
    "1|{host} is the test machine of the red team exercise approved until Friday|system=ticketing",
    "2|{admin} confirmed that the beacon on {host} is part of the exercise|system=ticketing"],
    "The beacon belongs to an approved exercise on a dedicated test machine.",
    ["{host} is a machine of the approved exercise.|2", "The administrator confirmed the beacon.|3"])
_add("c2_05", "train", _BN, "low", "", "nt", [
    "0|{host} contacted {dom} every 5 minutes|port=443",
    "1|The process is the signed agent of [[the monitoring software||the antivirus]] installed on {n} machines|signature=valid",
    "2|The same traffic exists on all these machines since the installation last year|baseline=known"],
    "The regular traffic is a signed agent that is installed on many machines.",
    ["The process is signed and widely installed.|1,2", "The traffic has existed for a year.|3"])
_add("c2_06", "train", _BN, "low", "", "nt", [
    "0|{host} sent {n} small requests to {dom} in one hour|port=443",
    "1|The browser of {user} has the webmail page open, which refreshes every minute|process=browser",
    "60|The requests stopped when {user} closed the browser|process=browser"],
    "The requests come from a webmail page that refreshes automatically.",
    ["The browser of {user} makes the requests.|1,2", "They stopped with the browser.|3"])
_add("c2_07", "val", _TP, "high", "T1071.001", "ibt", [
    "0|{host} sent POST requests to {ext} at intervals of 55 to 65 seconds during the night|count={n}",
    "1|{user} was not logged in on {host} during the night|session=none",
    "2|The requests come from a copy of svchost.exe in C:\\ProgramData\\{word}|signature=none"],
    "A false svchost.exe on {host} contacts {ext} every minute, even when nobody is logged in.",
    ["The requests are regular and happen without a user.|1,2", "The program is an unsigned copy in ProgramData.|3"])
_add("c2_08", "val", _BN, "low", "", "nt", [
    "0|{host} contacted {dom} every 10 minutes|port=123",
    "1|The traffic uses the time protocol and {dom} is the time server set by the domain policy|proto=ntp",
    "2|{n} other machines use the same server|baseline=known"],
    "The periodic traffic is the normal time synchronisation of the domain.",
    ["The traffic is NTP to the configured server.|1,2", "Other machines do the same.|3"])
_add("c2_09", "test", _TP, "critical", "T1071.001 T1059.001", "ibt", [
    "0|{host} downloads a picture from {dom} every 2 minutes, with a size that changes by a few bytes|count={n}",
    "1|After each download, powershell.exe runs a command that was hidden in the picture|pid={pid}",
    "9|One of these commands was net group \"Domain Admins\" /domain|event_id=4688"],
    "{host} receives commands hidden in pictures from {dom} and runs them with PowerShell.",
    ["Pictures are downloaded every 2 minutes.|1", "Commands from them are run, including a search for administrators.|2,3"])
_add("c2_10", "test", _FP, "low", "", "tn", [
    "0|{host} keeps a remote control session open to {dom}|port=5938",
    "1|{admin} opened the session to repair the accounting software, request REQ-{pid}|system=ticketing",
    "45|The session ended and the request was closed by {admin}|system=ticketing"],
    "The remote control session was opened by an administrator for a registered repair.",
    ["{admin} opened it for a registered request.|2", "It ended with the repair.|3"])
_add("c2_11", "test", _BN, "low", "", "nt", [
    "0|{host} contacted {dom} {n} times today, every 3 minutes|port=443",
    "1|The process is the signed synchronisation client of the company file storage|signature=valid",
    "2|{user} is editing a shared document in this storage|session=active"],
    "The synchronisation client of {host} saves a document that {user} is editing.",
    ["The process is the signed client of the company storage.|2", "The user is working on a shared document.|3"])

# ---------------------------------------------------------------- phishing
_add("phishing_01", "train", _TP, "high", "T1566.002", "dt", [
    "0|Email from it-support@{dom} to {user}: your mailbox is full, sign in here|spf=fail",
    "12|{user} opened the link and sent the sign-in form of {dom}|method=POST",
    "20|Login to the mailbox of {user} from {ext}, a new country|mfa=none"],
    "{user} gave the password to a false sign-in page, and the mailbox was opened from another country.",
    ["The message fails SPF and links to {dom}.|1", "The form was sent and {ext} logged in soon after.|2,3"])
_add("phishing_02", "train", _TP, "high", "T1566.001 T1204.002", "it", [
    "0|Email with the file {word}_{pid}.xlsm delivered to {user} from {dom}|spf=softfail",
    "15|EXCEL.EXE on {host} started powershell.exe with a hidden window|event_id=4688",
    "16|powershell.exe on {host} downloaded a file from {ext}|port=80"],
    "{user} opened a workbook from an email, which started PowerShell and downloaded a file on {host}.",
    ["The workbook arrived by email from {dom}.|1", "Excel started PowerShell, which contacted {ext}.|2,3"])
_add("phishing_03", "train", _TP, "medium", "T1566.002", "t", [
    "0|{n} employees received an email from payroll@{dom} about a salary change|dkim=none",
    "1|{dom} differs from the company domain by one letter|age_days=2",
    "30|Nobody has opened the link according to the proxy|clicks=0"],
    "A false payroll message was sent to {n} employees from a domain that imitates the company. Nobody clicked.",
    ["The message went to {n} people without DKIM.|1", "The domain is 2 days old and imitates ours.|2"])
_add("phishing_04", "train", _TP, "high", "T1566.001", "it", [
    "0|Email with the archive {word}.zip, protected by a password written in the message, delivered to {user}|spf=fail",
    "9|{user} extracted {word}.js from the archive on {host}|event_id=11",
    "10|wscript.exe ran {word}.js and created a scheduled task on {host}|event_id=4698"],
    "{user} ran a script from an emailed archive, and it created a scheduled task on {host}.",
    ["The archive was protected to avoid scanning.|1", "The script ran and made itself permanent.|2,3"])
_add("phishing_05", "train", _FP, "low", "", "tn", [
    "0|{n} employees received an email from prize@{dom} with a link|spf=pass",
    "1|{dom} belongs to the company that runs the security awareness exercise|system=ticketing",
    "2|The exercise was approved by {admin} for this week|system=ticketing"],
    "The message is part of an approved awareness exercise.",
    ["The domain belongs to the exercise provider.|2", "The exercise was approved for this week.|3"])
_add("phishing_06", "train", _BN, "low", "", "nt", [
    "0|{user} reported an email from newsletter@{dom}|spf=pass;dkim=pass",
    "1|{user} subscribed to this newsletter in March and receives it every month|history=known",
    "2|The links lead to the public website of the sender|reputation=good"],
    "The reported message is a newsletter that {user} subscribed to.",
    ["The sender passes SPF and DKIM.|1", "The newsletter is known and its links are normal.|2,3"])
_add("phishing_07", "train", _BN, "low", "", "nt", [
    "0|Email with the file order_{pid}.pdf from sales@{dom} to {user}|spf=pass;dkim=pass",
    "1|{dom} is a supplier with {n} earlier messages|history=known",
    "2|The sandbox opened the PDF and found no script and no link|score=0"],
    "The message is a normal order from a known supplier, and its file is clean.",
    ["The supplier is known and authenticated.|1,2", "The file contains no script.|3"])
_add("phishing_08", "val", _TP, "high", "T1566.002", "dt", [
    "0|Email from {user2}@{dom} asks {user} to approve a payment through a shared document|spf=fail",
    "7|{user} allowed the application {word} to read the mailbox and the contacts|consent=granted",
    "10|The application {word} read {n} messages of {user} from {ext}|api=mail"],
    "{user} gave a hostile application access to the mailbox after a false document link.",
    ["The message pretends to come from a colleague and fails SPF.|1", "The application received consent and read {n} messages.|2,3"])
_add("phishing_09", "val", _FP, "low", "", "tn", [
    "0|{admin} sent an email with a password-protected archive to {n} administrators|spf=pass",
    "1|The archive contains the monthly security test files, as announced|system=ticketing",
    "2|The mail filter blocked it because it cannot open the archive|reason=encrypted"],
    "The blocked archive was sent by an administrator for an announced monthly test.",
    ["{admin} sent it from the company server.|1", "The test files were announced.|2"])
_add("phishing_10", "test", _TP, "high", "T1566.001 T1204.002", "it", [
    "0|Email from hr@{dom} to {user} with the file CV_{word}.iso|spf=none",
    "18|{user} opened the ISO on {host} and double-clicked CV_{word}.lnk|event_id=4688",
    "19|The shortcut started regsvr32.exe with a file from the ISO|event_id=4688",
    "20|regsvr32.exe connected to {ext}|port=443"],
    "{user} opened a disk image from an email. Its shortcut ran code that contacts {ext}.",
    ["The ISO came from a sender without SPF.|1", "Its shortcut ran regsvr32, which connected to {ext}.|2,3,4"])
_add("phishing_11", "test", _BN, "low", "", "nt", [
    "0|{user} reported an email that asks to change the password before Friday|spf=pass;dkim=pass",
    "1|The message was sent by the company identity service, {few} days before the password of {user} expires|system=identity",
    "2|The link leads to the internal password page|domain=internal"],
    "The message is the normal expiry reminder of the company identity service.",
    ["The identity service sent it on schedule.|2", "Its link leads to the internal page.|3"])
_add("phishing_12", "test", _FP, "low", "", "tn", [
    "0|{n} messages with the same text sent by {user} to outside addresses in {m} minutes|spf=pass",
    "1|The marketing department asked for this campaign, request REQ-{pid} approved by {admin}|system=ticketing",
    "2|All the recipients are in the customer list of the campaign|list=customers"],
    "The mass mailing is an approved marketing campaign.",
    ["{admin} approved the campaign.|2", "The recipients are known customers.|3"])

# ---------------------------------------------------------------- privilege escalation
_add("priv_esc_01", "train", _TP, "critical", "T1068", "idt", [
    "0|{user} ran {word}.exe from the Downloads folder on {host}|integrity=medium",
    "0|{word}.exe loaded a vulnerable driver and its integrity level became SYSTEM|event_id=6",
    "2|A command prompt was opened as SYSTEM by {word}.exe|event_id=4688"],
    "{user} ran a program on {host} that used a vulnerable driver to become SYSTEM.",
    ["The program started with normal rights.|1", "It became SYSTEM through a driver and opened a shell.|2,3"])
_add("priv_esc_02", "train", _TP, "critical", "T1098", "dt", [
    "0|{user} added their own account to Domain Admins on {srv}|event_id=4728",
    "1|{user} works in accounting and has no administration role|system=directory",
    "3|No change request exists for this operation|system=ticketing"],
    "{user}, who has no administration role, joined Domain Admins without any request.",
    ["{user} added their own account.|1", "Nothing justifies this right.|2,3"])
_add("priv_esc_03", "train", _TP, "high", "T1548.003", "dt", [
    "0|{user} ran sudo -l and then sudo find . -exec /bin/sh on {srv}|service=sudo",
    "0|A shell owned by root was started by find on {srv}|uid=0",
    "3|The file /etc/shadow was copied to /tmp by this shell|audit=read"],
    "{user} used a sudo rule on find to open a root shell on {srv} and copied the password file.",
    ["find was used to start a shell as root.|1,2", "The shell copied /etc/shadow.|3"])
_add("priv_esc_04", "train", _FP, "low", "", "tn", [
    "0|{admin} added {user} to the local Administrators group of {host}|event_id=4732",
    "1|Request REQ-{pid}, approved by the manager, gives {user} this right for one day|system=ticketing",
    "480|{admin} removed {user} from the group|event_id=4733"],
    "The right was approved, given for one day and then removed.",
    ["An approved request covers the change.|1,2", "The right was removed the same day.|3"])
_add("priv_esc_05", "train", _BN, "low", "", "nt", [
    "0|The installer of Windows Update ran as SYSTEM on {host}|signature=valid",
    "1|The update was published this week and installed on {n} machines|baseline=known",
    "15|{host} restarted and reports the new version|event_id=19"],
    "The privileged process is a normal Windows update.",
    ["The installer is signed.|1", "The same update was installed on {n} machines.|2,3"])
_add("priv_esc_06", "val", _TP, "high", "T1543.003", "idt", [
    "0|{user} changed the program path of the service {word} on {host} to C:\\Temp\\{word}.exe|event_id=4657",
    "1|{user} restarted the service {word}|event_id=7036",
    "1|C:\\Temp\\{word}.exe ran as SYSTEM and created the administrator account sys_{pid}|event_id=4720"],
    "{user} replaced the program of a service to run code as SYSTEM and create an administrator.",
    ["The service path was changed to a file in Temp.|1", "It ran as SYSTEM and created an account.|2,3"])
_add("priv_esc_07", "val", _BN, "low", "", "nt", [
    "0|{admin} used sudo to restart the web service on {srv}|service=sudo",
    "1|{admin} is on duty today for the web servers|system=planning",
    "2|The web service is running again|service=nginx"],
    "The administrator on duty restarted a web service as part of normal work.",
    ["{admin} is on duty for these servers.|1,2", "Only the web service was restarted.|3"])
_add("priv_esc_08", "test", _TP, "critical", "T1134", "idt", [
    "0|The web service account on {srv} started {word}.exe from C:\\Windows\\Temp|event_id=4688",
    "0|{word}.exe copied the token of a SYSTEM process|privilege=SeImpersonatePrivilege",
    "1|cmd.exe ran as SYSTEM as a child of {word}.exe|event_id=4688"],
    "A program started by the web service of {srv} copied a SYSTEM token and opened a SYSTEM shell.",
    ["The web service account started an unknown program.|1", "It copied a token and ran a shell as SYSTEM.|2,3"])
_add("priv_esc_09", "test", _FP, "low", "", "tn", [
    "0|The emergency account breakglass was used on {srv}|event_id=4624",
    "2|{admin} opened incident INC-{pid} because the identity service was down|system=ticketing",
    "50|{admin} closed the session and the password of breakglass was changed|event_id=4724"],
    "The emergency account was used for a declared outage and secured again afterwards.",
    ["The use matches a declared outage.|1,2", "The password was changed at the end.|3"])
_add("priv_esc_10", "test", _BN, "low", "", "nt", [
    "0|{user} approved the elevation prompt for the installer of the company VPN on {host}|event_id=4688",
    "0|The installer is signed and comes from the company software portal|signature=valid",
    "4|The VPN client on {host} was updated|version=new"],
    "{user} updated the company VPN client from the official portal.",
    ["The installer is signed and official.|1,2", "The only effect is a new client version.|3"])

# ---------------------------------------------------------------- lateral movement
_add("lateral_01", "train", _TP, "critical", "T1021.001 T1003.001", "idt", [
    "0|RDP session from {host} to {srv} with the account {admin} at 03:{m}|logon_type=10",
    "4|rundll32.exe on {srv} wrote a copy of the memory of lsass.exe|event_id=10",
    "9|RDP session from {srv} to {host2} with the account {admin}|logon_type=10"],
    "The account {admin} moved by RDP during the night, copied the passwords in memory on {srv} and went on to {host2}.",
    ["RDP sessions link {host}, {srv} and {host2}.|1,3", "The memory of lsass.exe was copied on {srv}.|2"])
_add("lateral_02", "train", _TP, "high", "T1021.002 T1569.002", "idt", [
    "0|{user} copied {word}.exe to the ADMIN$ share of {srv} from {host}|event_id=5145",
    "0|The service {word} was installed on {srv} and started {word}.exe|event_id=7045",
    "1|{word}.exe ran the commands ipconfig and net view as SYSTEM|event_id=4688"],
    "{user} copied a program to {srv} through an administrative share and ran it as a service.",
    ["The file was copied from {host}.|1", "A service ran it as SYSTEM to explore the network.|2,3"])
_add("lateral_03", "train", _TP, "high", "T1550.002", "idt", [
    "0|NTLM login of {admin} on {srv} from {host}, without any earlier interactive login|logon_type=9",
    "1|{admin} is on leave this week|system=directory",
    "2|The same NTLM login was repeated on {n} other servers in {m} minutes|event_id=4624"],
    "The credentials of {admin}, who is on leave, were replayed from {host} on many servers.",
    ["An NTLM login came from {host} while {admin} is away.|1,2", "It was repeated on {n} servers.|3"])
_add("lateral_04", "train", _FP, "low", "", "tn", [
    "0|{admin} started PsExec from {host} on {srv}|event_id=7045",
    "1|Change CHG-{pid} plans the installation of an update on {srv} by {admin}|system=ticketing",
    "12|The update was installed and the PsExec service was removed|event_id=7036"],
    "{admin} used PsExec for a planned update and removed it afterwards.",
    ["A planned change covers the operation.|1,2", "The tool was removed at the end.|3"])
_add("lateral_05", "train", _BN, "low", "", "nt", [
    "0|RDP session from the administration server {srv} to {host} by {admin}|logon_type=10",
    "1|{admin} answers the support request REQ-{pid} opened by {user} on {host}|system=ticketing",
    "15|The session was closed and the request was solved|event_id=4634"],
    "The remote session is a normal support intervention requested by {user}.",
    ["{admin} connected from the administration server.|1", "It answers a request of {user}.|2,3"])
_add("lateral_06", "val", _TP, "high", "T1021.006 T1059.001", "idt", [
    "0|PowerShell remoting session from {host} to {srv} with the account {user}|port=5985",
    "0|wsmprovhost.exe on {srv} ran an encoded command that downloads a script from {ext}|event_id=4104",
    "3|The same command ran on {host2} from {srv}|event_id=4104"],
    "The account {user} runs an encoded download command on several machines through PowerShell remoting.",
    ["The session goes from {host} to {srv}.|1", "The encoded command also ran on {host2}.|2,3"])
_add("lateral_07", "val", _FP, "low", "", "tn", [
    "0|{host} opened WMI sessions on {n} workstations in {m} minutes|port=135",
    "1|{host} is the console of the software deployment team, and a deployment is planned today|system=ticketing",
    "30|The same signed package was installed on these workstations|signature=valid"],
    "The WMI sessions belong to a planned deployment of a signed package.",
    ["{host} is the deployment console.|1,2", "Only the signed package was installed.|3"])
_add("lateral_08", "test", _TP, "critical", "T1021.004", "idt", [
    "0|SSH login on {srv} from {host} with the key of {user}|service=sshd",
    "2|The file .ssh/known_hosts was read and SSH logins to {n} other servers followed|service=sshd",
    "6|The same program /tmp/.{word} was started on each server|audit=execve"],
    "The SSH key of {user} was used to reach {n} servers, and a hidden program was started on each.",
    ["The first login came from {host}.|1", "Other servers were found in known_hosts, and a program was started on them.|2,3"])
_add("lateral_09", "test", _FP, "low", "", "tn", [
    "0|{admin} ran remote commands on {n} servers from {host}|port=5985",
    "1|The script collects the disk space and is stored in the repository of the operations team|repo=ops",
    "2|{admin} announced the collection in change CHG-{pid}|system=ticketing"],
    "The remote commands are an announced collection of disk space by an administrator.",
    ["The script only reads the disk space.|1,2", "The collection was announced.|3"])
_add("lateral_10", "test", _BN, "low", "", "nt", [
    "0|{user} opened a remote desktop session from the home laptop to {host} through the company VPN|mfa=ok",
    "1|{host} is the office workstation of {user}|system=inventory",
    "90|{user} edited documents and closed the session|event_id=4634"],
    "{user} worked on their own office computer from home.",
    ["The session used the VPN with MFA.|1", "{host} is the user's own workstation.|2,3"])

# ---------------------------------------------------------------- exfiltration
_add("exfil_01", "train", _TP, "critical", "T1041", "ibt", [
    "0|{host} created {word}.rar with {n} files of the finance share|event_id=11",
    "10|{host} sent {gb} GB to {ext} on port 8443|bytes_out=high",
    "11|{word}.rar was deleted from {host}|event_id=23"],
    "{host} packed files of the finance share, sent them to {ext} and deleted the archive.",
    ["An archive of {n} files was created and later deleted.|1,3", "{gb} GB went to {ext}.|2"])
_add("exfil_02", "train", _TP, "high", "T1567.002", "idt", [
    "0|{user} copied {n} customer files to {host} at 23:{m}|event_id=5145",
    "15|rclone.exe on {host} sent {gb} GB to a personal cloud storage|process=rclone",
    "16|{user} resigned this week according to the directory|system=directory"],
    "{user}, who is leaving the company, sent customer files to a personal cloud storage at night.",
    ["{n} customer files were copied at night.|1", "{gb} GB were sent with rclone to a personal storage.|2"])
_add("exfil_03", "train", _TP, "high", "T1048.003", "ibt", [
    "0|{srv} opened an FTP session to {ext} for the first time|port=21",
    "1|The file dump_{word}.sql of {gb} GB was sent without encryption|proto=ftp",
    "2|The dump contains the table of customer accounts|dlp=personal_data"],
    "{srv} sent a database dump with customer accounts to {ext} by FTP.",
    ["This FTP destination is new.|1", "The dump holds customer data.|2,3"])
_add("exfil_04", "train", _FP, "low", "", "tn", [
    "0|{srv} sent {gb} GB to {ext}|port=443",
    "1|{admin} started the migration to the new hosting provider, change CHG-{pid}|system=ticketing",
    "2|{ext} belongs to this provider|whois=provider"],
    "The transfer is a planned migration to the new hosting provider.",
    ["An approved change covers the migration.|2", "The destination belongs to the provider.|3"])
_add("exfil_05", "train", _BN, "low", "", "nt", [
    "0|{host} sent {gb} GB to the company video platform|port=443",
    "1|{user} uploaded the recording of the training of this morning|title=training",
    "2|The platform is on the list of approved services|policy=approved"],
    "{user} uploaded a training video to an approved platform.",
    ["The file is the recording of a training.|2", "The platform is approved.|1,3"])
_add("exfil_06", "val", _TP, "critical", "T1048", "ibt", [
    "0|{n} DNS requests with 60 random characters sent from {srv} to {dom}|type=A",
    "1|The names decoded from base64 contain card numbers|dlp=payment_data",
    "2|The process that sends them started today from /var/tmp/{word}|pid={pid}"],
    "A new process on {srv} sends card numbers to {dom} inside DNS names.",
    ["{n} DNS requests carry encoded data.|1", "They contain card numbers and come from a file in /var/tmp.|2,3"])
_add("exfil_07", "val", _BN, "low", "", "nt", [
    "0|{srv} sent {gb} GB to {dom} during the night|port=443",
    "1|{dom} is the storage of the external backup, used every Sunday|baseline=known",
    "2|The data is encrypted with the backup key and the job ended without error|job=weekly_backup"],
    "The transfer is the usual weekly backup to the external storage.",
    ["The destination is used every Sunday.|1,2", "The backup job ended normally.|3"])
_add("exfil_08", "test", _TP, "critical", "T1567", "idt", [
    "0|{user} opened {n} documents of the research project in {m} minutes on {host}|event_id=4663",
    "9|{host} posted {n2} text blocks to a public paste website|port=443",
    "10|The text blocks match paragraphs of the opened documents|dlp=confidential"],
    "Research documents opened by {user} were published on a public paste website from {host}.",
    ["{n} documents were opened quickly.|1", "Their text was posted on a public website.|2,3"])
_add("exfil_09", "test", _FP, "low", "", "tn", [
    "0|{user} sent {gb} GB of accounting files to {dom}|port=443",
    "1|{dom} is the transfer portal of the external auditor|contract=signed",
    "2|{admin} approved the transfer for the yearly audit, request REQ-{pid}|system=ticketing"],
    "The files were sent to the external auditor with approval.",
    ["The destination is the auditor's portal.|2", "The transfer was approved.|3"])
_add("exfil_10", "test", _BN, "low", "", "nt", [
    "0|{host} sent {gb} GB in one hour|port=443",
    "1|{user} took part in a video conference with the camera on during this hour|app=conference",
    "60|The traffic stopped at the end of the meeting|app=conference"],
    "The outgoing data is the video of a meeting.",
    ["{user} was in a video conference.|1,2", "The traffic stopped with the meeting.|3"])

# ---------------------------------------------------------------- endpoint: look-alikes of the public recordings
_add("endpoint_01", "train", _FP, "low", "", "tn", [
    "0|Process created: procdump.exe -ma {pid} C:\\Dumps\\{word}.dmp|parent=cmd.exe;user={admin}",
    "1|{admin} collects a crash dump of the application {word} for its vendor, request REQ-{pid}|system=ticketing",
    "5|C:\\Dumps\\{word}.dmp was sent to the vendor portal and deleted|event_id=23"],
    "{admin} made a crash dump of an application for its vendor, as registered.",
    ["The dump concerns the application {word}.|1,2", "The request explains the operation.|2"])
_add("endpoint_02", "train", _FP, "low", "", "tn", [
    "0|Process created: powershell.exe -ExecutionPolicy Bypass -File C:\\Deploy\\{word}.ps1|parent=deploy_agent.exe;user=SYSTEM",
    "1|The deployment team planned this script on {n} workstations, change CHG-{pid}|system=ticketing",
    "3|The script installed a printer driver|event_id=20001"],
    "The PowerShell script is a planned deployment of a printer driver.",
    ["The deployment agent started the script.|1", "The change is registered and only installed a driver.|2,3"])
_add("endpoint_03", "train", _BN, "low", "", "nt", [
    "0|Process created: rundll32.exe printui.dll,PrintUIEntry /in /n \\\\{srv}\\print01|parent=explorer.exe;user={user}",
    "1|{user} added the printer of the floor from the Windows menu|event_id=300"],
    "{user} added a network printer from the Windows menu.",
    ["rundll32 was used to install a printer.|1,2"])
_add("endpoint_04", "train", _BN, "low", "", "nt", [
    "0|Process created: reg.exe query HKLM\\Software\\{word} /v Version|parent={word}_updater.exe;user={user}",
    "0|{word}_updater.exe is signed and installed on {n} machines|signature=valid",
    "1|The updater found no new version and stopped|exit_code=0"],
    "A signed updater read its own version in the registry.",
    ["The updater only read a version number.|1,3", "It is signed and common.|2"])
_add("endpoint_05", "train", _FP, "low", "", "tn", [
    "0|Process created: net.exe group \"Domain Admins\" /domain|parent=powershell.exe;user={admin}",
    "1|{admin} prepares the quarterly review of privileged accounts, task {pid}|system=ticketing",
    "8|The list was attached to the review by {admin}|system=ticketing"],
    "{admin} listed the administrators for the quarterly access review.",
    ["The command lists the group Domain Admins.|1", "The review explains it.|2,3"])
_add("endpoint_06", "train", _BN, "low", "", "nt", [
    "0|Process created: schtasks.exe /Create /SC WEEKLY /TN {word}_cleanup /TR C:\\Tools\\cleanup.cmd|parent=cmd.exe;user={admin}",
    "1|cleanup.cmd deletes temporary files older than 30 days and is used on {n} servers|baseline=known"],
    "{admin} planned the usual weekly deletion of temporary files.",
    ["The task runs a known cleanup script.|1,2"])
_add("endpoint_07", "val", _FP, "low", "", "tn", [
    "0|Process created: bitsadmin.exe /transfer {word} https://{dom}/{word}.msi C:\\Install\\{word}.msi|parent=cmd.exe;user={admin}",
    "1|{dom} is the download site of a software approved for {host}, request REQ-{pid}|system=ticketing",
    "4|The package is signed by its publisher and was installed|signature=valid"],
    "{admin} downloaded an approved and signed software package.",
    ["The download was requested and approved.|1,2", "The package is signed.|3"])
_add("endpoint_08", "val", _BN, "low", "", "nt", [
    "0|Process created: csc.exe /noconfig @C:\\Users\\{user}\\AppData\\Local\\Temp\\{word}.cmdline|parent=devenv.exe;user={user}",
    "1|{user} is a developer and is building a project in Visual Studio|session=active"],
    "A developer compiled a project in Visual Studio.",
    ["The compiler was started by Visual Studio for {user}.|1,2"])
_add("endpoint_09", "test", _FP, "low", "", "tn", [
    "0|Process created: ntdsutil.exe \"ac i ntds\" ifm \"create full D:\\IFM\"|parent=cmd.exe;user={admin}",
    "1|{admin} prepares a new domain controller from a copy of the directory, change CHG-{pid}|system=ticketing",
    "45|The new domain controller was started and D:\\IFM was erased|event_id=23"],
    "{admin} copied the directory to install a new domain controller, as planned.",
    ["The copy was planned in a change.|1,2", "It was erased after use.|3"])
_add("endpoint_10", "test", _BN, "low", "", "nt", [
    "0|Process created: mshta.exe C:\\Program Files\\{word}\\help.hta|parent={word}.exe;user={user}",
    "0|The help file was installed with the signed application {word} on {n} machines|signature=valid"],
    "{user} opened the help page of an installed application.",
    ["The page belongs to a signed application.|1,2"])

# ---------------------------------------------------------------- a ticket exists but does not cover the activity
_add("lateral_11", "train", _TP, "high", "T1021.002", "idt", [
    "0|{admin} started PsExec from {host} on {srv}|event_id=7045",
    "1|Change CHG-{pid} only plans work on {host2}, and it was closed last week|system=ticketing",
    "3|PsExec ran a program from C:\\Users\\Public\\{word}.exe on {srv} as SYSTEM|event_id=4688"],
    "{admin} ran an unknown program on {srv} with PsExec. The change does not cover this server and is closed.",
    ["PsExec was used on {srv}.|1,3", "The change concerns another machine and is closed.|2"])
_add("brute_force_13", "train", _TP, "high", "T1110.001", "bdt", [
    "0|{n} failed logins for {user} on {srv} from {ext}|event_id=4625",
    "2|The approved password audit REQ-{pid} uses only the address {ip}|system=ticketing",
    "9|Successful login for {user} on {srv} from {ext}|event_id=4624"],
    "{ext} guessed the password of {user}. The approved audit uses another address.",
    ["{ext} failed {n} times and then logged in.|1,3", "The audit does not explain it, its address is {ip}.|2"])
_add("exfil_11", "test", _TP, "high", "T1048", "ibt", [
    "0|{host} sent {gb} GB of design files to {ext} over SFTP|port=22",
    "1|Request REQ-{pid} allows a transfer to the partner site {dom} only|system=ticketing",
    "2|{ext} does not belong to {dom} and was never contacted before|whois=unknown"],
    "{host} sent design files to an unknown address that the approved request does not cover.",
    ["{gb} GB went to {ext}.|1", "The request only allows {dom}, which is another address.|2,3"])

# ---------------------------------------------------------------- too little evidence for any verdict
# The verdict and the severity are placeholders here: see SOC_RULES.
OUT_OF_SCOPE: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("oos_01", "train", "brute_force", ("0|Login event for {user}, details not collected|event_id=unknown",)),
    ("oos_02", "train", "c2", ("0|Connection from {host}, destination missing in the record|port=unknown",)),
    ("oos_03", "train", "endpoint", ("0|Process event on {host}, the agent sent an empty command line|event_id=1",)),
    ("oos_04", "train", "exfil", ("0|Traffic counter of {host} restarted, volume not available|bytes_out=unknown",)),
    ("oos_05", "train", "lateral", ()),
    ("oos_06", "train", "phishing", ("0|Message for {user}, content removed before the analysis|spf=unknown",)),
    ("oos_07", "val", "priv_esc", ("0|Audit record {pid} from {srv} is truncated|event_id=unknown",)),
    ("oos_08", "val", "smb_exploit", ("0|SMB session between two hosts, packet capture not kept|port=445",)),
    ("oos_09", "val", "c2", ()),
    ("oos_10", "test", "exfil", ("0|A file was sent from {host}, name and destination were not logged|dlp=unknown",)),
    ("oos_11", "test", "brute_force", ("0|One authentication message from {srv} without user name and without result|event_id=unknown",)),
    ("oos_12", "test", "endpoint", ()),
)
