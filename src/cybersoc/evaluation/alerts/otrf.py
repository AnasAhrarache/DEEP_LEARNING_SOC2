"""Step "preprocess" for the public recordings: pick the events that show the attack in each OTRF recording.

Techniques come from the metadata file of the dataset. The severity, the actions and the choice of events are ours.
Recordings without metadata, or whose metadata names another technique than the one recorded, are not used.
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path.home() / "cybersoc-data" / "otrf"


@dataclass(frozen=True)
class Recording:
    split: str
    category: str
    severity: str
    actions: str
    select: str  # regular expression on the text of an event
    summary: str


_C, _D, _E = "credential_access/host/", "defense_evasion/host/", "execution/host/"
_L, _P = "lateral_movement/host/", "persistence/host/"
RECORDINGS: dict[str, Recording] = {
    # train
    _C + "cmd_psexec_lsa_secrets_dump": Recording(
        "train", "endpoint", "critical", "idt", r"reg save|PSEXESVC",
        "PsExec was used to save the LSA secrets of the machine as SYSTEM."),
    _C + "cmd_sam_copy_esentutl": Recording(
        "train", "endpoint", "critical", "idt", r"esentutl", "esentutl copied the SAM password database."),
    _C + "empire_mimikatz_logonpasswords": Recording(
        "train", "endpoint", "critical", "idt", r"whoami|lsass.*powershell.*0x1010",
        "PowerShell read the memory of lsass.exe, where passwords are kept."),
    _C + "empire_shell_reg_dump_sam": Recording(
        "train", "endpoint", "critical", "idt", r"reg\.exe. save", "PowerShell saved the SAM password database."),
    _D + "cmd_bitsadmin_download_psh_script": Recording(
        "train", "endpoint", "medium", "it", r"bitsadmin", "bitsadmin downloaded a script from the internet."),
    _D + "cmd_disable_eventlog_service_startuptype_modification_via_registry": Recording(
        "train", "endpoint", "high", "idt", r"payload\.exe|Services.EventLog",
        "A downloaded program disabled the Windows event log service."),
    _D + "cmd_mshta_javascript_getobject_sct": Recording(
        "train", "endpoint", "high", "it", r"mshta", "mshta ran a remote script, which started another program."),
    _D + "cmd_mshta_vbscript_execute_psh": Recording(
        "train", "endpoint", "high", "it", r"mshta", "mshta ran a script that started PowerShell."),
    _D + "psh_mshta_html_application_execution": Recording(
        "train", "endpoint", "high", "it", r"mshta", "mshta ran a file of the Startup folder, which opened a shell."),
    _D + "cmd_netsh_fw_mod_open_ports": Recording(
        "train", "endpoint", "medium", "it", r"firewall add", "A firewall rule was added to open an incoming port."),
    _D + "cmd_process_herpaderping_snippingtool": Recording(
        "train", "endpoint", "critical", "idt", r"Herpaderping",
        "A hacking tool was started under the appearance of a system program."),
    _D + "cmd_stop_event_logging_controlset_minint_key": Recording(
        "train", "endpoint", "high", "idt", r"payload\.exe|MiniNt",
        "A downloaded program added a registry key that stops event logging."),
    _D + "empire_launcher_sct_regsvr32": Recording(
        "train", "endpoint", "critical", "it", r"regsvr32", "regsvr32 ran a remote script that started hidden PowerShell."),
    _D + "psh_cmstp_execution_bypassuac": Recording(
        "train", "priv_esc", "high", "idt", r"cmstp|dllhost|whoami", "cmstp loaded a profile that opened a shell without a UAC prompt."),
    _D + "psh_register_cimprovider_execute_dll": Recording(
        "train", "endpoint", "high", "it", r"Register-CimProvider", "Register-CimProvider loaded a library that started a program."),
    _D + "purplesharp_pe_injection_createremotethread": Recording(
        "train", "endpoint", "high", "idt", r"PurpleSharp|ping", "A tool injected code in notepad.exe, which then ran a command."),
    _D + "reg_cmd_process_commandline_logging_disabled": Recording(
        "train", "endpoint", "high", "idt", r"payload\.exe|IncludeCmdLine",
        "A downloaded program turned off the logging of command lines."),
    _E + "cmd_sharpview_pcre_net": Recording(
        "train", "endpoint", "medium", "idt", r"SharpView", "SharpView searched the rights on the group Domain Admins."),
    _L + "covenant_dcom_executeexcel4macro_allowed": Recording(
        "train", "lateral", "critical", "idt", r"MoveExcel4", "A tool ran code on another machine through Excel and DCOM."),
    _L + "covenant_dcom_registerxll": Recording(
        "train", "lateral", "critical", "idt", r"MoveExcelXLL", "A tool made Excel on another machine load a library through DCOM."),
    _L + "covenant_sharpsc_create_dcerpc_smb_svcctl": Recording(
        "train", "lateral", "high", "idt", r"GruntHTTP2", "A service that runs an unknown program was installed remotely."),
    _L + "schtask_create": Recording(
        "train", "lateral", "high", "idt", r"schtasks", "PowerShell created a task with the name of a Windows component."),
    _P + "empire_schtasks_creation_standard_user": Recording(
        "train", "endpoint", "high", "idt", r"schtasks", "A daily task was created to run hidden PowerShell."),
    "privilege_escalation/host/cmd_service_mod_fax": Recording(
        "train", "priv_esc", "high", "idt", r"-noexit|start Fax", "The Fax service was changed to run PowerShell."),
    # validation
    _C + "cmd_dumping_ntds_dit_file_ntdsutil": Recording(
        "val", "endpoint", "critical", "idt", r"ntdsutil", "ntdsutil copied the password database of the domain."),
    _C + "rdp_interactive_taskmanager_lsass_dump": Recording(
        "val", "endpoint", "critical", "idt", r"taskmgr", "Task Manager was used to read the memory of lsass.exe."),
    _D + "covenant_installutil": Recording(
        "val", "endpoint", "high", "idt", r"InstallUtil", "InstallUtil ran a library from ProgramData."),
    _D + "psh_control_panel_execution": Recording(
        "val", "endpoint", "high", "it", r"calc\.cpl", "A false control panel file started a shell."),
    _D + "psh_mavinject_dll_notepad": Recording(
        "val", "endpoint", "high", "idt", r"mavinject", "mavinject injected a library in notepad.exe."),
    _L + "covenant_sharpwmi_create_dcerpc_wmi": Recording(
        "val", "lateral", "high", "idt", r"GruntHTTP2", "WMI started an unknown program on the machine."),
    _L + "covenant_wmi_remote_event_subscription_ActiveScriptEventConsumers": Recording(
        "val", "lateral", "high", "idt", r"MoveWMI|scrcons", "A tool ran a script on another machine through WMI."),
    _P + "proxylogon_ssrf_rce_poc": Recording(
        "val", "endpoint", "critical", "it", r"public-poc|whoami", "The mail web server was exploited and ran a command."),
    # test
    _C + "cmd_lsass_memory_dumpert_syscalls": Recording(
        "test", "endpoint", "critical", "idt", r"Dumpert", "Dumpert copied the memory of lsass.exe."),
    _C + "psh_lsass_memory_dump_comsvcs": Recording(
        "test", "endpoint", "critical", "idt", r"MiniDump|rundll32.*0x1fffff", "rundll32 wrote the memory of lsass.exe to a file."),
    _D + "auditpol_system_user_auditpolicy_modification": Recording(
        "test", "endpoint", "high", "idt", r"payload\.exe|auditpol", "A downloaded program turned off the audit policy."),
    _D + "covenant_lolbin_wuauclt_createremotethread": Recording(
        "test", "endpoint", "high", "idt", r"wuauclt", "The Windows Update client loaded a library from ProgramData."),
    _D + "psh_hh_local_html_payload": Recording(
        "test", "endpoint", "high", "it", r"hh\.exe", "A help file started a shell."),
    _D + "wmic_remote_xsl_jscript": Recording(
        "test", "endpoint", "high", "it", r"wmic|WMIC", "WMIC ran a remote style sheet that started a program."),
    _E + "empire_launcher_vbs": Recording(
        "test", "endpoint", "critical", "idt", r"launcher\.vbs|wscript", "A script started hidden and encoded PowerShell."),
    _L + "empire_psremoting_stager": Recording(
        "test", "lateral", "critical", "idt", r"wsmprovhost", "A remote PowerShell session ran a hidden encoded command."),
    _L + "mimikatz_CVE-2020-1472_Unauthenticated_NetrServerAuthenticate2": Recording(
        "test", "lateral", "critical", "idt", r"zerologon", "Zerologon was used against a domain controller."),
    _P + "cmd_userinitmprlogonscript_batch": Recording(
        "test", "endpoint", "high", "idt", r"UserInitMprLogonScript", "A logon script was registered to run a file from Temp."),
}
MAX_EVENTS, MAX_CHARS = 4, 230


def techniques() -> dict[str, tuple[str, list[str]]]:
    """Recording file -> (dataset id, technique ids), read from the metadata of the dataset."""
    result: dict[str, tuple[str, list[str]]] = {}
    for path in sorted((ROOT / "datasets/atomic/_metadata").glob("SDWIN*.yaml")):
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        ids = [t + (f".{s}" if s else "") for t, s in
               re.findall(r"- technique:\s*(T\d{4})\s*\n\s*sub-technique:\s*[\"']?(\d{3})?", text)]
        for link in re.findall(r"link:\s*\S*/datasets/atomic/windows/(\S+)\.zip", text):
            result[link] = (path.stem, list(dict.fromkeys(ids)))
    return result


def _short(path: str | None) -> str:
    return str(path or "unknown").split("\\")[-1]


def _describe(e: dict) -> tuple[str, dict[str, str]] | None:
    """Text and fields of an event, or None when this kind of event is not used."""
    number, channel = e.get("EventID"), str(e.get("Channel"))
    if number == 7045:
        return (f"Service installed: {e.get('ServiceName')}, program {e.get('ImagePath')}", {"event_id": "7045"})
    if "Sysmon" not in channel:
        return None
    if number == 1:
        return (f"Process created: {' '.join(str(e.get('CommandLine')).split())}",
                {"event_id": "1", "parent": _short(e.get("ParentImage")), "user": _short(e.get("User"))})
    if number == 8:
        target = "an unknown process" if "unknown" in str(e.get("TargetImage")) else _short(e.get("TargetImage"))
        return (f"Remote thread created by {_short(e.get('SourceImage'))} in {target}", {"event_id": "8"})
    if number == 10 and "lsass" in str(e.get("TargetImage")).lower():
        return (f"Access to the memory of lsass.exe by {_short(e.get('SourceImage'))}, rights {e.get('GrantedAccess')}",
                {"event_id": "10"})
    return None


def load(name: str) -> list[tuple[str, str, dict[str, str]]]:
    """Return (time, text, fields) of the selected events, in time order and without repeats."""
    pattern = re.compile(RECORDINGS[name].select)
    found: dict[str, tuple[str, str, dict[str, str]]] = {}
    with zipfile.ZipFile(ROOT / "datasets/atomic/windows" / f"{name}.zip") as archive:
        for member in archive.namelist():
            if not member.endswith(".json"):
                continue
            for line in io.TextIOWrapper(archive.open(member), "utf-8", errors="replace"):
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                described = _describe(event)
                if described and "conhost.exe" in described[0]:
                    continue
                if described and pattern.search(described[0] + " " + described[1].get("parent", "")):
                    time = str(event.get("UtcTime") or event.get("EventTime") or event.get("TimeCreated"))
                    found.setdefault(described[0], (time, *described))
    return sorted(found.values(), key=lambda item: item[0])[:MAX_EVENTS]
