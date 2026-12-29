import re
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.timeutil import utc
from app.database.models import SecurityEvent

Match = tuple[str, list[SecurityEvent]]

NET_EXE = {"net.exe", "net1.exe"}
PS_EXE = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}


def base(path: str | None) -> str:
    return re.split(r"[\\/]", path)[-1].lower() if path else ""


def single(ev: SecurityEvent) -> Match:
    return str(ev.id), [ev]


def process_cmd(ev: SecurityEvent) -> tuple[str, str] | None:
    if ev.source != "sysmon" or ev.category != "process" or not ev.command_line:
        return None
    return base(ev.process_name), f" {ev.command_line} "


_READERS = {"findstr.exe", "find.exe", "notepad.exe", "notepad++.exe", "code.exe", "grep.exe", "rg.exe"}


def _shape(ev: SecurityEvent) -> tuple[str, str] | None:
    pc = process_cmd(ev)
    if not pc or pc[0] in _READERS:
        return None
    return pc[0], pc[1].replace('"', "").replace("^", "")


_SERVICE_PARENTS = {"services.exe", "psexesvc.exe"}
_SERVICE_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_SHELL_PAYLOAD = re.compile(
    r"(?i)(?:%comspec%|\b(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(?:\.exe)?(?=[\s\"']|$)"
    r"|\.(?:bat|cmd|ps1|vbs|vbe|js|hta)\b)"
)
_SERVICE_BINPATH = re.compile(r"(?i)(?:\bbinpath=|\s-BinaryPathName\b)(.*)$")
_REMOTE_SC = re.compile(r"(?i)\s\\\\[^\\\s]+\s+create\s+\S+.*\bbinpath=")
_SERVICE_IMAGEPATH = re.compile(r"(?i)\\(?:CurrentControlSet|ControlSet\d{3})\\Services\\[^\\]+\\ImagePath$")


def service_execution(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if ev.source != "sysmon":
        return None
    if ev.category == "registry":
        hit = (ev.action == "set_value" and _SERVICE_IMAGEPATH.search(ev.registry_key or "")
               and _SHELL_PAYLOAD.search(ev.registry_value or ""))
        return (ev.registry_key or "", [ev]) if hit else None
    if ev.category != "process":
        return None
    if base(ev.parent_process_name) in _SERVICE_PARENTS and base(ev.process_name) in _SERVICE_CHILDREN:
        return single(ev)
    if sh := _shape(ev):
        m = _SERVICE_BINPATH.search(sh[1])
        if m and (_SHELL_PAYLOAD.search(m[1]) or _REMOTE_SC.search(sh[1])):
            return single(ev)
    return None


_TASK_SUSPICIOUS = re.compile(
    r"(?i)(?:%comspec%|%(?:temp|appdata|public|programdata)%"
    r"|\b(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b"
    r"|\.(?:bat|cmd|ps1|vbs|vbe|js|hta|scr)\b|\\(?:Temp|AppData|Users\\Public|ProgramData|Downloads)\\|https?://)"
)
_SCHTASKS_TRIGGER = re.compile(r"(?i)\s/(?:sc\s+(?:onlogon|onstart|onidle)|ru\s+(?:nt authority\\)?system|s\s+\S+)(?=\s)")
_PS_TASK = re.compile(r"(?i)\bRegister-ScheduledTask\b")
_PS_TASK_TRIGGER = re.compile(r"(?i)(?:-AtLogOn\b|-AtStartup\b|-User(?:Id)?\s+(?:nt authority\\)?system\b)")
_PS_IMAGE_TOKEN = re.compile(r"(?i)(?:powershell(?:_ise)?|pwsh)(?:\.exe)?(?=\s)")
_XML_TASK_TRIGGER = re.compile(r"(?i)<(?:LogonTrigger|BootTrigger|IdleTrigger)\b|S-1-5-18")


def scheduled_task(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if ev.category == "scheduled_task":
        line = ev.command_line or ""
        return single(ev) if _TASK_SUSPICIOUS.search(line) or _XML_TASK_TRIGGER.search(line) else None
    sh = _shape(ev)
    if not sh:
        return None
    image, line = sh
    lower = line.lower()
    created = image != "cmd.exe" and " /create " in lower and " /tn " in lower
    if created and (_TASK_SUSPICIOUS.search(line[lower.index(" /create ") :]) or _SCHTASKS_TRIGGER.search(line)):
        return single(ev)
    if image in PS_EXE and _PS_TASK.search(line):
        rest = _PS_IMAGE_TOKEN.split(line, maxsplit=1)[-1]
        if _TASK_SUSPICIOUS.search(rest) or _PS_TASK_TRIGGER.search(line):
            return single(ev)
    return None


_MP_PREFERENCE = re.compile(r"(?i)\b(?:Set|Add)-MpPreference\b")
_MP_WEAKEN = re.compile(
    r"(?i)\s-(?:Disable\w+[\s:]+(?:\$true|1)\b|Exclusion(?:Path|Process|Extension|IpAddress)\b|MAPSReporting\s+(?:0|Disabled)\b"
    r"|SubmitSamplesConsent\s+(?:2|NeverSend)\b|EnableControlledFolderAccess\s+(?:0|Disabled)\b|EnableNetworkProtection\s+(?:0|Disabled)\b)"
)
_MPCMDRUN = re.compile(r"(?i)\bMpCmdRun(?:\.exe)?\s")
_SERVICE_STOP = re.compile(r"(?i)\b(?:sc(?:\.exe)?(?:\s+\\\\\S+)?\s+(?:stop|delete|config)|net1?(?:\.exe)?\s+stop|Stop-Service|Set-Service|Remove-Service)\b")
_SERVICE_RESTORE = re.compile(r"(?i)start=\s*auto|-StartupType\s+Automatic")
_DEFENDER_SERVICE = re.compile(r"(?i)\b(?:WinDefend|WdNisSvc|WdFilter|Sense)\b")
_REG_WRITE = re.compile(r"(?i)\b(?:reg(?:\.exe)?\s+add|(?:Set|New)-ItemProperty)\b")
_DISABLE_NAME = re.compile(r"(?i)\bDisable\w+\b")
_VALUE_ONE = re.compile(r"(?i)(?:/d|-Value)\s+(?:0x0*)?1\b")


def _defender_command(line: str) -> bool:
    if (m := _MP_PREFERENCE.search(line)) and _MP_WEAKEN.search(line, m.end()):
        return True
    if (m := _MPCMDRUN.search(line)) and "-removedefinitions" in line[m.end():].lower():
        return True
    for part in re.split(r"[&|;]", line):
        if ((m := _SERVICE_STOP.search(part)) and not _SERVICE_RESTORE.search(part, m.end())
                and _DEFENDER_SERVICE.search(part, m.end())):
            return True
    if not (m := _REG_WRITE.search(line)):
        return False
    at = line.lower().find("windows defender", m.end())
    if at < 0:
        return False
    rest = line[at:]
    if "\\exclusions\\" in rest.lower():
        return True
    name = _DISABLE_NAME.search(rest)
    return bool(name and _VALUE_ONE.search(rest, name.end()))


_DEFENDER_DISABLE_KEY = re.compile(
    r"(?i)\\Windows Defender\\(?:[^\\]+\\)*Disable(?:AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|OnAccessProtection"
    r"|ScanOnRealtimeEnable|IOAVProtection|ScriptScanning|BlockAtFirstSeen)$"
)
_DEFENDER_EXCLUSION_KEY = re.compile(r"(?i)\\Windows Defender\\Exclusions\\(?:Paths|Processes|Extensions|IpAddresses)\\")
_DWORD_ONE = re.compile(r"(?i)^(?:DWORD \(0x0*1\)|1)$")


def defender_tamper(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if ev.source == "sysmon" and ev.category == "registry":
        if ev.action != "set_value" or base(ev.process_name) == "msmpeng.exe":
            return None
        key = ev.registry_key or ""
        excluded = _DEFENDER_EXCLUSION_KEY.search(key)
        disabled = _DEFENDER_DISABLE_KEY.search(key) and _DWORD_ONE.search(ev.registry_value or "")
        return single(ev) if excluded or disabled else None
    sh = _shape(ev)
    return single(ev) if sh and _defender_command(sh[1]) else None


_BACKUP_DELETE = re.compile(
    r"(?i)(?:\bdelete\s+shadows\b.*\s/(?:all|oldest|for=|shadow=)|\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b"
    r"|\bshadowcopy\b.*\bdelete\b|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)\b"
    r"|\s delete\s+systemstatebackup\b|\bdelete\s+catalog\s+-quiet\b"
    r"|\brecoveryenabled\s+(?:no|off)\b|\bbootstatuspolicy\s+ignoreallfailures\b"
    r"|\bwin32_shadowcopy\b.*(?:\.delete\(|\bremove-(?:wmiobject|ciminstance)\b))"
)
_VSSADMIN_ARGS = re.compile(r"(?i)\s(?:delete\s+shadows|resize\s+shadowstorage)\b")


def backup_deletion(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    sh = _shape(ev)
    if not sh:
        return None
    image, line = sh
    if _BACKUP_DELETE.search(line) or (image == "vssadmin.exe" and _VSSADMIN_ARGS.search(line)):
        return single(ev)
    return None


_LOG_CLEAR = re.compile(
    r"(?i)(?:\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s"
    r"|\s(?:cl|clear-log)\s+(?:security|system|application|setup|windows powershell|microsoft-windows-\S+)(?=\s)"
    r"|\bClear-EventLog\b|\bRemove-EventLog\b|\bcleareventlog\b|\.ClearLog\(|EventLog\b.*\.Clear\(\))"
)
_WEVTUTIL_ARGS = re.compile(r"(?i)\s(?:cl|clear-log)\s")


def log_cleared(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if ev.category == "log" and ev.action == "clear":
        return single(ev)
    sh = _shape(ev)
    if sh and (_LOG_CLEAR.search(sh[1]) or (sh[0] == "wevtutil.exe" and _WEVTUTIL_ARGS.search(sh[1]))):
        return single(ev)
    return None


_COPY_VERBS = {"copy", "sync", "move", "copyto", "moveto"}
_REMOTE = re.compile(
    r"(?i)^(?!(?:con|nul|prn|aux|com\d|lpt\d|hklm|hkcu|env|https?|ftp|file|s3|gs):)(?:[a-z0-9_][\w .-]+:(?!//)|:[a-z0-9]+[,:])"
)
_LOCAL_PATH = re.compile(r"^(?:[A-Za-z]:|\\\\|\.{1,2}\\)")
_RCLONE_FLAG = re.compile(
    r"(?i)^--(?:config|transfers|checkers|multi-thread-streams|no-check-certificate|bwlimit|ignore-existing|max-age|min-age|max-size)\b"
)
_CLOUD_UPLOAD = re.compile(
    r"(?i)(?:\bs3\s+(?:cp|sync|mv)\s+(?!s3://)\S+\s+s3://"
    r"|\b(?:copy|cp|sync)\s+(?!https?://)\S+\s+https://[^\s/]+\.(?:blob|dfs|file)\.core\.windows\.net"
    r"|\bgsutil(?:\.exe|\.cmd|\.py)?\s+(?:-m\s+)?(?:cp|rsync|mv)\s+(?:-\S+\s+)*(?!gs://)\S+\s+gs://"
    r"|\bmega-?put(?:\.exe|\.bat)?\s+\S)"
)


def cloud_transfer(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    sh = _shape(ev)
    if not sh:
        return None
    if _CLOUD_UPLOAD.search(sh[1]):
        return single(ev)
    args = [t.strip('"') for t in re.findall(r'"[^"]*"|\S+', ev.command_line or "")][1:]
    verb = next((i for i, t in enumerate(args) if t.lower() in _COPY_VERBS), None)
    if verb is None:
        return None
    rest = args[verb + 1 :]
    remote = next((i for i, t in enumerate(rest) if _REMOTE.match(t)), None)
    if remote is None:
        return None
    if sh[0] == "rclone.exe" or any(_RCLONE_FLAG.match(t) for t in args) or any(_LOCAL_PATH.match(t) for t in rest[:remote]):
        return single(ev)
    return None


_WINRM_HOSTS = {"wsmprovhost.exe", "winrshost.exe"}


def winrm_execution(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if (ev.source == "sysmon" and ev.category == "process" and base(ev.parent_process_name) in _WINRM_HOSTS
            and base(ev.process_name) not in {"conhost.exe", "werfault.exe"}):
        return single(ev)
    return None


_DISCOVERY_IMAGES = {
    f"{n}.exe"
    for n in ("whoami", "hostname", "systeminfo", "ipconfig", "nltest", "quser", "qwinsta", "tasklist", "netstat", "arp", "dsquery")
}
_DISCOVERY_NET = re.compile(r"(?i)\s(user|group|localgroup|view|accounts)\b")
_NET_CHANGE = re.compile(r"(?i)\s/(?:add|delete)\b")
_DISCOVERY_PS = re.compile(
    r"(?i)\b(Get-(?:LocalUser|LocalGroup|LocalGroupMember|ADUser|ADComputer|ADGroup|ADGroupMember|ADDomain|ComputerInfo"
    r"|NetIPConfiguration|NetIPAddress|NetTCPConnection|NetNeighbor|NetUser|NetComputer|NetGroup|NetDomain))\b"
)
_DISCOVERY_MIN_DISTINCT = 4


def _discovery_keys(ev: SecurityEvent) -> set[str]:
    pc = process_cmd(ev)
    if not pc:
        return set()
    image, line = pc
    if image in _DISCOVERY_IMAGES:
        return {image.removesuffix(".exe")}
    if image in NET_EXE and (m := _DISCOVERY_NET.search(line)) and not _NET_CHANGE.search(line):
        return {f"net {m[1].lower()}"}
    if (image == "query.exe" and re.search(r"(?i)\suser\b", line)) or (image == "route.exe" and re.search(r"(?i)\sprint\b", line)):
        return {image.removesuffix(".exe")}
    if image == "cmdkey.exe" and re.search(r"(?i)\s/list\b", line):
        return {"cmdkey"}
    if image in PS_EXE:
        return {m.lower() for m in _DISCOVERY_PS.findall(line)}
    return set()


def discovery_burst(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if not _discovery_keys(ev):
        return None
    w = timedelta(seconds=cfg.bruteforce_window_seconds)
    rows = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.host == ev.host, SecurityEvent.source == "sysmon", SecurityEvent.category == "process",
            SecurityEvent.timestamp >= ev.timestamp - w, SecurityEvent.timestamp <= ev.timestamp + w,
        ).order_by(SecurityEvent.timestamp)
    )
    found = [(r, k) for r in rows if r.user == ev.user and (k := _discovery_keys(r))]
    for start, _ in found:
        lo = utc(start.timestamp)
        burst = [(r, k) for r, k in found if lo <= utc(r.timestamp) <= lo + w]
        if len(set().union(*(k for _, k in burst))) >= _DISCOVERY_MIN_DISTINCT:
            return ev.user or "", [r for r, _ in burst]
    return None
