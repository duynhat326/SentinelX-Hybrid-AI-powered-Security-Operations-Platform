"""Raw record -> NormalizedEvent. Inputs are untrusted: every field is validated or dropped."""
import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

_SECRET = re.compile(r"(?i)(password|passwd|token|api[_-]?key|secret)(\s*[=:]\s*)\S+")
_SYSLOG = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)|[A-Z][a-z]{2}\s+\d+\s[\d:]{8})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
# The username is attacker-controlled and may contain spaces and a fake " from <ip> port N". sshd appends the real
# " from <ip> port N ssh2" last, so anchor to the end of the line and let the greedy user group absorb everything before it.
_TAIL = r" from (?P<ip>\S+) port \d+(?: ssh2(?:: \S+ \S+)?)?$"
_FAIL = re.compile(r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>.+)" + _TAIL)
_OK = re.compile(r"^Accepted (?:password|publickey) for (?P<user>.+)" + _TAIL)


class NormalizedEvent(BaseModel):
    timestamp: datetime
    source: str
    host: str = Field(max_length=255)  # a longer name is not a hostname; rejected loudly (422) instead of failing in the database
    category: str  # authentication | process | network | registry
    action: str
    user: str | None = None
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    process_name: str | None = None
    parent_process_name: str | None = None
    command_line: str | None = None
    registry_key: str | None = None
    registry_value: str | None = None
    file_path: str | None = None

    @field_validator("user")
    @classmethod
    def _user_fits_column(cls, v: str | None) -> str | None:
        return v[:255] if v else v  # attacker-chosen usernames can be long: keep the event, drop the excess

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return str(ipaddress.ip_address(v)) if v else v


class NormalizationError(ValueError):
    pass


def redact(text: str) -> str:
    return _SECRET.sub(r"\1\2[REDACTED]", text)


def dedup_hash(source: str, raw: str) -> str:
    return hashlib.sha256(f"{source}\0{raw}".encode()).hexdigest()


def _parse_syslog_ts(ts: str, now: datetime) -> datetime:
    if ts[0].isdigit():
        return datetime.fromisoformat(ts).astimezone(UTC)
    # shortcut: classic syslog has no year; assume current UTC year, roll back if that lands in the future.
    dt = datetime.strptime(f"{now.year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
    return dt.replace(year=now.year - 1) if dt > now else dt


def normalize_linux_auth(line: str, now: datetime | None = None) -> NormalizedEvent:
    now = now or datetime.now(UTC)
    m = _SYSLOG.match(line.strip())
    if not m:
        raise NormalizationError("unrecognized sshd syslog line")
    for pat, action in ((_FAIL, "failure"), (_OK, "success")):
        d = pat.match(m["msg"])
        if d:
            try:
                return NormalizedEvent(
                    timestamp=_parse_syslog_ts(m["ts"], now), source="linux_auth", host=m["host"],
                    category="authentication", action=action, user=d["user"], src_ip=d["ip"],
                )
            except ValueError as e:
                raise NormalizationError(str(e)) from e
    raise NormalizationError("sshd message is not a login success/failure")


def _opt(v: object) -> str | None:
    return None if v in (None, "", "-") else str(v)


def _int(v: object) -> int | None:
    o = _opt(v)
    return int(o) if o else None


def _sysmon_ts(v: object) -> datetime:
    s = str(v)
    if "T" in s:
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=UTC)  # naive means UTC, never local time
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)


_REG_ACTIONS = {"CreateKey": "create_key", "DeleteKey": "delete_key", "SetValue": "set_value", "DeleteValue": "delete_value"}


def normalize_sysmon(rec: dict) -> NormalizedEvent:
    """Sysmon events 1 (process create), 3 (network connect), 11 (file create), 12/13 (registry), as JSON."""
    try:
        eid = int(rec["EventID"])
        base: dict = {
            "timestamp": _sysmon_ts(rec["UtcTime"]), "source": "sysmon", "host": str(rec["Computer"]),
            "user": _opt(rec.get("User")), "process_name": _opt(rec.get("Image")),
        }
        if eid == 1:
            return NormalizedEvent(
                **base, category="process", action="create", parent_process_name=_opt(rec.get("ParentImage")),
                command_line=redact(_opt(rec.get("CommandLine")) or "") or None,
            )
        if eid == 3:
            return NormalizedEvent(
                **base, category="network", action="connect", src_ip=_opt(rec.get("SourceIp")),
                src_port=_int(rec.get("SourcePort")), dst_ip=_opt(rec.get("DestinationIp")),
                dst_port=_int(rec.get("DestinationPort")),
            )
        if eid == 11:
            return NormalizedEvent(**base, category="file", action="create", file_path=redact(str(rec["TargetFilename"])))
        if eid in (12, 13):
            return NormalizedEvent(
                **base, category="registry", action=_REG_ACTIONS[str(rec["EventType"])],
                registry_key=redact(str(rec["TargetObject"])),
                registry_value=redact(_opt(rec.get("Details")) or "") or None if eid == 13 else None,
            )
    except (KeyError, ValueError, TypeError) as e:
        raise NormalizationError(f"invalid sysmon record: {e!r}") from e
    raise NormalizationError(f"unsupported Sysmon EventID {rec.get('EventID')!r} (supported: 1, 3, 11, 12, 13)")


def normalize_windows_security(rec: dict) -> NormalizedEvent:
    """Windows Security events 4624/4625 (logon), 4698 (scheduled task created), 1102 and 104 (log cleared)."""
    try:
        eid = int(rec["EventID"])
        base: dict = {
            "timestamp": _sysmon_ts(rec.get("TimeCreated") or rec["UtcTime"]), "source": "windows_security",
            "host": str(rec["Computer"]), "user": _opt(rec.get("TargetUserName")) or _opt(rec.get("SubjectUserName")),
        }
        if eid in (4624, 4625):
            return NormalizedEvent(
                **base, category="authentication", action="success" if eid == 4624 else "failure",
                src_ip=_opt(rec.get("IpAddress")), src_port=_int(rec.get("IpPort")),
            )
        if eid == 4698:
            task = f"{_opt(rec.get('TaskName')) or ''} {_opt(rec.get('TaskContent')) or ''}".strip()
            return NormalizedEvent(**base, category="scheduled_task", action="create", command_line=redact(task) or None)
        if eid in (1102, 104):
            return NormalizedEvent(**base, category="log", action="clear")
    except (KeyError, ValueError, TypeError) as e:
        raise NormalizationError(f"invalid windows security record: {e!r}") from e
    raise NormalizationError(f"unsupported Windows EventID {eid} (supported: 104, 1102, 4624, 4625, 4698)")


def normalize_wazuh(alert: dict, max_raw: int) -> tuple[NormalizedEvent, dict]:
    """A Wazuh alert is only a transport: the event is the wrapped Sysmon record or sshd log line,
    so the normalized `source` stays linux_auth / sysmon and the existing rules apply unchanged."""
    meta = {"via": "wazuh", "wazuh_rule_id": str((alert.get("rule") or {}).get("id"))}
    win = (alert.get("data") or {}).get("win")
    if isinstance(win, dict):
        system, ed = win.get("system") or {}, win.get("eventdata") or {}
        if system.get("providerName") != "Microsoft-Windows-Sysmon":
            raise NormalizationError("only Sysmon-provided Windows events are supported from Wazuh")
        rec = {k[:1].upper() + k[1:]: v for k, v in ed.items()}  # Wazuh lowercases the first letter
        rec["EventID"], rec["Computer"] = system.get("eventID"), system.get("computer")
        return normalize_sysmon(rec), {**meta, "record": {k: str(v)[:max_raw] for k, v in rec.items()}}
    line = alert.get("full_log")
    if isinstance(line, str):
        return normalize_linux_auth(line), {**meta, "line": line[:max_raw]}
    raise NormalizationError("wazuh alert has neither data.win nor full_log")


_BOUNDED_SECRET = re.compile(r"""(?i)(password|passwd|token|api[_-]?key|secret)(\s*[=:]\s*)[^\s&|;<>"']+""")
_AUDIT_ID = re.compile(r"\bmsg=audit\((\d{1,11}\.\d{1,6}):(\d{1,20})\)")
_AUDIT_FIELD = re.compile(r"""(?:^|\s)([A-Za-z_][A-Za-z0-9_\[\]-]{0,32})=("[^"]*"|'[^']*'|\S*)""")
_AUDIT_ARG = re.compile(r"a(\d{1,4})(?:\[(\d{1,4})\])?")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2})+")
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
_NODE = re.compile(r"[A-Za-z0-9._-]{1,255}")
_UID_NAMES = {"0": "root", "33": "www-data", "48": "apache"}
_WEB = re.compile(
    r"^(?P<host>[A-Za-z0-9._-]{1,255})(?::\d{1,5})? (?P<ip>\S{1,45}) \S+ (?P<user>.*?) \[(?P<ts>[^\]]{1,40})\] "
    r'"(?P<req>[^"\\]*(?:\\.[^"\\]*)*)" (?P<status>\d{3}) (?:\d+|-)(?: .*)?$'
)
_METHOD = re.compile(r"[A-Za-z_-]{1,32}")


def redact_bounded(text: str) -> str:
    return _BOUNDED_SECRET.sub(r"\1\2[REDACTED]", text)


def _audit_value(raw: str) -> tuple[str, bool]:
    quoted = len(raw) > 1 and raw[0] in "\"'" and raw[-1] == raw[0]
    return (raw[1:-1] if quoted else raw), quoted


def _audit_text(value: str, quoted: bool) -> str:
    if not quoted and _HEX.fullmatch(value):
        value = bytes.fromhex(value).decode("utf-8", "replace")
    return _CONTROL.sub(" ", value).replace("\n", "; ")


def normalize_linux_auditd(payload: str) -> tuple[NormalizedEvent, dict]:
    ids: set[tuple[str, str]] = set()
    nodes: set[str] = set()
    syscall: dict[str, str] = {}
    chunks: dict[tuple[int, int], tuple[str, bool]] = {}
    cwd = ""
    for line in payload.split("\n"):
        if not line.strip():
            continue
        m = _AUDIT_ID.search(line)
        if not m:
            raise NormalizationError("auditd line without msg=audit(time:serial)")
        ids.add((m[1], m[2]))
        fields = dict(_AUDIT_FIELD.findall(line))
        if "node" in fields:
            nodes.add(fields["node"])
        kind = fields.get("type")
        if kind == "SYSCALL":
            syscall = fields
        elif kind == "CWD" and "cwd" in fields:
            cwd = _audit_text(*_audit_value(fields["cwd"]))
        elif kind == "EXECVE":
            for key, raw in fields.items():
                if a := _AUDIT_ARG.fullmatch(key):
                    chunks[(int(a[1]), int(a[2] or 0))] = _audit_value(raw)
    if len(ids) != 1:
        raise NormalizationError("auditd payload must hold the records of exactly one event")
    if len(nodes) != 1 or not _NODE.fullmatch(node := next(iter(nodes))):
        raise NormalizationError("auditd records need one valid node= host name")
    if not chunks:
        raise NormalizationError("auditd event has no EXECVE record")
    parts: dict[int, list[tuple[str, bool]]] = {}
    for (index, _), value in sorted(chunks.items()):
        parts.setdefault(index, []).append(value)
    argv = [_audit_text("".join(v for v, _ in p), any(q for _, q in p)) for p in parts.values()]
    exe = _audit_text(*_audit_value(syscall["exe"])) if "exe" in syscall else argv[0]
    uid = syscall.get("uid", "")
    user = _audit_value(syscall["UID"])[0] if "UID" in syscall else _UID_NAMES.get(uid, uid)
    command = redact_bounded(" ".join(argv))
    stamp, serial = next(iter(ids))
    try:
        ev = NormalizedEvent(
            timestamp=datetime.fromtimestamp(float(stamp), UTC), source="linux_auditd", host=node,
            category="process", action="create", user=_opt(user), process_name=_opt(exe), command_line=command or None,
        )
    except (ValueError, OverflowError, OSError) as e:
        raise NormalizationError(f"invalid auditd event: {e!r}") from e
    record = {"serial": serial, "time": stamp, "node": node, "exe": exe, "command_line": command, "user": user,
              "cwd": redact_bounded(cwd), "ppid": syscall.get("ppid", ""), "pid": syscall.get("pid", "")}
    return ev, record


def _web_ts(ts: str) -> datetime:
    if "/" in ts:
        return datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    d = datetime.fromisoformat(ts)
    if d.tzinfo is None:
        raise ValueError("web timestamp has no timezone")
    return d.astimezone(UTC)


def normalize_web_access(line: str) -> tuple[NormalizedEvent, dict]:
    line = _CONTROL.sub(" ", line.strip())
    m = _WEB.match(line)
    if not m:
        raise NormalizationError("unrecognized access log line (expected: host, then the combined log format)")
    words = m["req"].split(" ")
    if len(words) > 2 and words[-1].startswith("HTTP/"):
        words.pop()
    if len(words) < 2 or not _METHOD.fullmatch(words[0]):
        raise NormalizationError("access log request has no method and path")
    method, target = words[0].upper(), redact_bounded(" ".join(words[1:]))
    try:
        ev = NormalizedEvent(
            timestamp=_web_ts(m["ts"]), source="web_access",
            host=m["host"], category="web", action=method, user=_opt(m["user"]), src_ip=m["ip"],
            command_line=f"{method} {target}",
        )
    except (ValueError, OverflowError) as e:
        raise NormalizationError(f"invalid access log line: {e!r}") from e
    return ev, {"line": redact_bounded(line), "status": m["status"]}


def redact_obj(o: Any) -> Any:
    if isinstance(o, str):
        return redact(o)
    if isinstance(o, dict):
        return {k: redact_obj(v) for k, v in o.items()}
    if isinstance(o, list):
        return [redact_obj(v) for v in o]
    return o


def prepare(source: str, payload: str, max_raw: int, now: datetime | None = None) -> tuple[NormalizedEvent, dict, str]:
    """Return (event, redacted raw dict, dedup hash)."""
    if source == "linux_auth":
        payload = redact(payload)
        return normalize_linux_auth(payload, now), {"line": payload[:max_raw]}, dedup_hash(source, payload)
    if source == "linux_auditd":
        ev, record = normalize_linux_auditd(payload)
        key = json.dumps(record, sort_keys=True)
        return ev, {"record": {k: v[:max_raw] for k, v in record.items()}}, dedup_hash(source, key)
    if source == "web_access":
        ev, record = normalize_web_access(payload)
        return ev, {**record, "line": record["line"][:max_raw]}, dedup_hash(source, record["line"])
    if source not in ("sysmon", "wazuh", "windows_security"):
        raise NormalizationError(f"unsupported source {source!r}")
    try:
        rec = json.loads(payload)
    except json.JSONDecodeError as e:
        raise NormalizationError(f"{source} payload is not JSON") from e
    if not isinstance(rec, dict):
        raise NormalizationError(f"{source} payload must be an object")
    rec = redact_obj(rec)  # redact values after parsing: redacting the raw JSON text can break the JSON
    if source in ("sysmon", "windows_security"):
        parse = normalize_sysmon if source == "sysmon" else normalize_windows_security
        ev, raw = parse(rec), {"record": {k: str(v)[:max_raw] for k, v in rec.items()}}
    else:
        ev, raw = normalize_wazuh(rec, max_raw)
    return ev, raw, dedup_hash(source, json.dumps(rec, sort_keys=True))
