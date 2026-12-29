import ipaddress
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from typing import Any

from app.api.incidents import IncidentDetail

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]*(?!\w)")
QUOTED = re.compile(r"""(?<!\w)(?:"([^"\n]{2,200})"|'([^'\n]{2,200})'|`([^`\n]{2,200})`|“([^”\n]{2,200})”|‘([^’\n]{2,200})’)(?!\w)""")
WINDOWS_PATH = re.compile(r"""(?:(?<!\w)[A-Za-z]:|\\\\[\w.$-]+)\\[^\s"'`<>|*?“”‘’]*""")
UNIX_PATH = re.compile(r"(?<![\w/.:\\-])/(?:[\w.-]+/)+[\w.-]*")
EXECUTABLE = re.compile(r"(?<![\w.-])\w[\w.-]*\.(?:exe|dll|ps1|bat|cmd|vbs|sh|py|msi|scr|hta|jar)(?!\w)", re.IGNORECASE)
RULE_REF = re.compile(r"T\d{4}(?:\.\d{3})?|SX-\d{3}", re.IGNORECASE)
COMMON_WORDS = {"admin", "guest", "host", "server", "service", "system", "test", "user"}
TRAILING = ".,;:!?)]}"


def _norm(s: str) -> str:
    return re.sub(r"\\{2,}", r"\\", s).casefold()


def _strings(v: Any) -> Iterator[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def _ips(text: str) -> Iterator[tuple[str, str]]:
    for pattern in (IPV4, IPV6):
        for m in pattern.finditer(text):
            shown = m.group().rstrip(".")
            if shown.endswith(":") and not shown.endswith("::"):
                shown = shown[:-1]
            if not any(c.isdigit() for c in shown):
                continue
            try:
                yield shown, ipaddress.ip_address(shown).compressed
            except ValueError:
                continue


def _tool_rows(text: str) -> Iterator[dict[str, Any]]:
    for line in text.splitlines():
        try:
            yield from json.loads(line)["rows"]
        except (ValueError, KeyError, TypeError):
            continue


def _short(name: str) -> str:
    return name.rsplit("\\", 1)[-1]


def _present(value: str, hay: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(_norm(value))}(?!\w)", hay) is not None


def _unsupported(text: str, values: set[str], known: list[str]) -> list[str]:
    hay = "\n".join(sorted(values))
    addresses = {canonical for _, canonical in _ips(hay)}
    missing = [shown for shown, canonical in _ips(text) if canonical not in addresses]

    paths = [m.group().rstrip(TRAILING) for pattern in (WINDOWS_PATH, UNIX_PATH) for m in pattern.finditer(text)]
    for path in paths:
        base = re.split(r"[\\/]", path)[-1]
        if not _present(path, hay) and not ("." in base and _norm(base) in values):
            missing.append(path)

    rest = UNIX_PATH.sub(" ", WINDOWS_PATH.sub(" ", text))
    missing += [name for name in EXECUTABLE.findall(rest) if not _present(name, hay)]

    for groups in QUOTED.findall(text):
        name = "".join(groups).rstrip(TRAILING)
        if (not any(c.isalnum() for c in name) or any(c.isspace() for c in name) or RULE_REF.fullmatch(name)
                or WINDOWS_PATH.fullmatch(name) or UNIX_PATH.fullmatch(name) or list(_ips(name))):
            continue
        principal = name.count("\\") == 1 and not EXECUTABLE.search(name)
        if not _present(name, hay) and not (principal and _present(_short(name), hay)):
            missing.append(name)

    for name in known:
        short = _short(name)
        if short.casefold() in COMMON_WORDS or not any(c.isalnum() for c in short):
            continue
        said = re.search(rf"(?<!\w){re.escape(short)}(?!\w)(?![ -]cause\b)", text, re.IGNORECASE)
        if said and not _present(name, hay) and not _present(short, hay):
            missing.append(said.group())

    return list({_norm(x): x for x in missing}.values())


def checker(detail: IncidentDetail, tool_text: str) -> Callable[[str, list[str]], list[str]]:
    evidence: defaultdict[str, set[str]] = defaultdict(set)
    rows = list(_tool_rows(tool_text))
    for row in rows:
        evidence[str(row.get("event_id") or row.get("id"))] |= {_norm(s) for s in _strings(row)}
    events = [t.model_dump(mode="json") for t in detail.timeline]
    for event in events:
        values = {_norm(s) for s in _strings(event)}
        for key in (event["event_id"], *event["alert_ids"]):
            evidence[key] |= values
    for alert in detail.alerts:
        evidence[str(alert.id)] |= {_norm(s) for s in _strings(alert.model_dump(mode="json"))}
    users = [r.get("user") for r in [*events, *rows]]
    known = sorted({n for n in [*detail.hosts, *detail.entities.get("user", []), *users] if isinstance(n, str) and len(n) > 1})

    def check(text: str, cites: list[str]) -> list[str]:
        return _unsupported(text, set().union(*(evidence.get(c, set()) for c in cites)), known)

    return check
