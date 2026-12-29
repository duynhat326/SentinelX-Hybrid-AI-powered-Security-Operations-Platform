import re
from collections.abc import Iterator
from datetime import timedelta
from itertools import pairwise
from urllib.parse import unquote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.timeutil import utc
from app.database.models import SecurityEvent
from app.detection.windows import Match, base, single

SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh"}
_WRAPPERS = {"sudo", "doas", "env", "nohup", "setsid", "timeout", "nice", "xargs", "exec", "command", "time", "stdbuf", "busybox", "eval"}
_WRAPPER_VALUE_FLAGS = {"-u", "-g", "-n", "-s", "-k"}
_DOWNLOADERS = {"curl", "wget"}
_INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "php", "node"}
_SCRIPT_SPLIT = re.compile(r"\|\||&&|;|\$\(|[`()]|(?<![<>])&(?![>\d])")
_SHELL_C = re.compile(r"-[a-z]{0,8}c[a-z]{0,8}")


def _exec(ev: SecurityEvent) -> tuple[str, list[str], str | None] | None:
    if ev.source != "linux_auditd" or ev.category != "process" or not ev.command_line:
        return None
    argv = ev.command_line.split()
    if not argv:
        return None
    name = base(ev.process_name) or base(argv[0])
    if name == "busybox":
        name = base(argv[0] if base(argv[0]) != "busybox" else argv[min(1, len(argv) - 1)])
    if name in SHELLS or name in {"su", "runuser"}:
        for i, token in enumerate(argv[1:8], 1):
            if _SHELL_C.fullmatch(token):
                return name, argv, " ".join(argv[i + 1 :]).strip("\"'")
    return name, argv, None


def _command(tokens: list[str]) -> tuple[str, list[str]]:
    words = [t.strip("\"'\\{}") for t in tokens]
    i, last = 0, len(words) - 1
    while i < last and (base(words[i]) in _WRAPPERS or (base(words[i]) in SHELLS and _SHELL_C.fullmatch(words[i + 1]))):
        i += 1
        while i < last and (words[i].startswith("-") or "=" in words[i] or words[i].isdigit()):
            i += 2 if words[i] in _WRAPPER_VALUE_FLAGS and i + 1 < last else 1
    return (base(words[i]), words[i + 1 :]) if words else ("", [])


def _commands(name: str, argv: list[str], script: str | None) -> Iterator[tuple[str, list[str], list[str]]]:
    if script is None:
        words = [name, *argv[1:]]
        cmd, args = _command(words)
        yield cmd, args, words
        return
    for part in _SCRIPT_SPLIT.split(script):
        for stage in part.split("|"):
            if words := stage.split():
                cmd, args = _command(words)
                yield cmd, args, words


_REDIRECT = re.compile(r"""(>{1,2})&?\s{0,4}["']?([^\s;|&<>"']{1,512})""")


def _redirects(script: str | None) -> list[tuple[str, str]]:
    return _REDIRECT.findall(script) if script else []


def _plain(args: list[str]) -> list[str]:
    return [a for a in args if not a.startswith(("-", ">", "<", "2>", "1>"))]


_TRAVERSAL = re.compile(r"(?:\.{2,4}/{1,3}){2}")
_LFI_TARGET = re.compile(
    r"(?:\.\./|[=:]/{0,3}|^/{1,3})(?:etc/(?:passwd|shadow|group|hosts)(?![\w-])|proc/self/(?:environ|cmdline|fd/)|windows/win\.ini|boot\.ini)"
)
_LFI_WRAPPER = re.compile(r"=(?:php://(?:filter|input)|(?:expect|phar|zip)://|data://text)")
_MATRIX = re.compile(r";[^/?&;]{0,64}/")
_OVERLONG = (("%c0%ae", "."), ("%c0%af", "/"), ("%c1%9c", "/"))


def _decode(target: str) -> str:
    text = target.lower()
    for _ in range(3):
        for bad, good in _OVERLONG:
            text = text.replace(bad, good)
        text = unquote(text).lower()
    return _MATRIX.sub("/", text.replace("\\", "/"))


def path_traversal(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    if ev.source != "web_access" or not ev.command_line:
        return None
    text = _decode(ev.command_line.partition(" ")[2])
    if _TRAVERSAL.search(text) or _LFI_TARGET.search(text) or _LFI_WRAPPER.search(text):
        return ev.src_ip or str(ev.id), [ev]
    return None


WEB_USERS = {"www-data", "www", "apache", "nginx", "httpd", "tomcat", "wwwrun", "lighttpd", "caddy"}
_RECON = {"whoami", "id", "uname", "nc", "ncat", "netcat", "socat"}
_WEB_SUSPECT = _RECON | _DOWNLOADERS | {"chmod", "base64", "crontab", "ssh"}
_WEB_PATHS = ("/etc/passwd", "/etc/shadow", "/dev/tcp/")
_STAGING = ("/tmp/", "/dev/shm/", "/var/tmp/")


def _inline_code(cmd: str, args: list[str]) -> bool:
    return cmd in _INTERPRETERS and any(a in {"-c", "-e", "-r"} for a in args[:3])


def _runs_staged(cmd: str, args: list[str], words: list[str]) -> bool:
    return words[0].startswith(_STAGING) or (cmd in SHELLS | _INTERPRETERS and any(a.startswith(_STAGING) for a in args[:1]))


def web_shell(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex or (ev.user or "").lower() not in WEB_USERS:
        return None
    name, argv, script = ex
    if name in _RECON or _inline_code(name, argv[1:]):
        hit = True
    elif name not in SHELLS:
        hit = False
    elif script is None:
        hit = all(a.startswith("-") for a in argv[1:])
    else:
        hit = any(p in script for p in _WEB_PATHS) or any(
            cmd in _WEB_SUSPECT or _inline_code(cmd, args) or _runs_staged(cmd, args, words)
            for cmd, args, words in _commands(name, argv, script)
        )
    return (ev.user or "", [ev]) if hit else None


_SUBSTITUTED_DOWNLOAD = re.compile(
    r"""(?:\b(?:ba|da|z|k|a)?sh\s{1,4}-c\s{1,4}["']?\$\(|\b(?:ba|da|z|k|a)?sh\s{1,4}<\(|\bsource\s{1,4}<\(|\beval\s{1,4}["']?\$\()"""
    r"""\s{0,4}(?:curl|wget)\b"""
)
_LEADING_SUBSTITUTION = re.compile(r"""^\s{0,4}["']?\$\(\s{0,4}(?:curl|wget)\b""")
_EXEC_MODE = re.compile(r"[ugoa]{0,4}[+=][rwst]{0,4}x[rwxst]{0,4}|0?[0-7]?[1357][0-7]{2}")


def _made_executable(cmd: str, args: list[str]) -> list[str]:
    if cmd != "chmod" or not any(_EXEC_MODE.fullmatch(a) for a in args):
        return []
    return [a for a in _plain(args) if not _EXEC_MODE.fullmatch(a)]


def _pipes_download_to_interpreter(script: str) -> bool:
    for part in _SCRIPT_SPLIT.split(script):
        downloaded = False
        for stage in part.split("|"):
            words = stage.split()
            if not words:
                continue
            cmd, args = _command(words)
            shell = cmd in SHELLS and ("-s" in args or all(a.startswith("-") or a.isdigit() for a in args))
            interpreter = cmd in _INTERPRETERS and all(a == "-" or a.isdigit() for a in args)
            if downloaded and (shell or interpreter):
                return True
            downloaded = downloaded or cmd in _DOWNLOADERS
    return False


def download_execute(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex:
        return None
    name, argv, script = ex
    if script is not None:
        if (_SUBSTITUTED_DOWNLOAD.search(script) or _LEADING_SUBSTITUTION.search(script)
                or _pipes_download_to_interpreter(script)):
            return single(ev)
        cmds = list(_commands(name, argv, script))
        if any(c in _DOWNLOADERS for c, _, _ in cmds) and any(
            _made_executable(c, a) or _runs_staged(c, a, w) for c, a, w in cmds
        ):
            return single(ev)
        return None
    if name not in _DOWNLOADERS and not _made_executable(name, argv[1:]):
        return None
    w = timedelta(seconds=cfg.bruteforce_window_seconds)
    rows = list(db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.host == ev.host, SecurityEvent.source == "linux_auditd",
            SecurityEvent.timestamp >= ev.timestamp - w, SecurityEvent.timestamp <= ev.timestamp + w,
        ).order_by(SecurityEvent.timestamp).limit(500)
    ))
    parsed = [(r, x) for r in rows if (x := _exec(r)) and x[2] is None]
    downloads = [(r, {base(t) for t in x[1][1:]}) for r, x in parsed if x[0] in _DOWNLOADERS]
    for r, x in parsed:
        for target in _made_executable(x[0], x[1][1:]):
            for d, names in downloads:
                if base(target) in names and utc(d.timestamp) <= utc(r.timestamp) and ev.id in (d.id, r.id):
                    return base(target), [d, r]
    return None


_TCP_SHELL = re.compile(r"(?:>&|&>|\d<>)\s{0,4}/dev/(?:tcp|udp)/")
_DUP_INPUT = re.compile(r"0<&\d")
_CODE_SPAWN = ("subprocess", "os.dup2", "pty.spawn", "/bin/sh", "/bin/bash", "shell_exec", "proc_open", "exec(", "system(", "exec ")


def _code_reverse_shell(line: str) -> bool:
    return ("socket" in line or "fsockopen" in line) and any(s in line for s in _CODE_SPAWN)


def reverse_shell(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex:
        return None
    name, argv, script = ex
    if script is not None and (_TCP_SHELL.search(script) or ("/dev/tcp/" in script and _DUP_INPUT.search(script))):
        return single(ev)
    cmds = list(_commands(name, argv, script))
    names = {c for c, _, _ in cmds}
    if "mkfifo" in names and names & {"nc", "ncat", "netcat", "openssl", "telnet"} and names & SHELLS:
        return single(ev)
    for cmd, args, _ in cmds:
        if cmd in {"nc", "ncat", "netcat"}:
            runs = any(a in {"--exec", "--sh-exec"} or (a[:1] == "-" and a[:2] != "--" and a[-1:] in {"e", "c"}) for a in args)
            if runs and any(base(a) in SHELLS for a in args):
                return single(ev)
        elif cmd == "socat":
            text = " ".join(args).lower()
            if ("exec:" in text or "system:" in text) and ("tcp" in text or "openssl:" in text):
                return single(ev)
        elif _inline_code(cmd, args) and _code_reverse_shell(script if script is not None else " ".join(args)):
            return single(ev)
    return None


_PERSIST_PATH = re.compile(
    r"(?:/etc/cron(?:tab$|\.(?:d|hourly|daily|weekly|monthly)(?:/|$))|/var/spool/cron/|(?:/etc|/usr/lib|/lib|/usr/local/lib)/systemd/system(?:/|$)"
    r"|\.config/systemd/user/|(?:^|/)\.ssh/authorized_keys2?$)"
)


def persistence(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex:
        return None
    name, argv, script = ex
    if any(_PERSIST_PATH.search(target) for _, target in _redirects(script)):
        return single(ev)
    for cmd, args, _ in _commands(name, argv, script):
        plain = _plain(args)
        if cmd in {"cp", "mv", "install", "ln", "rsync", "scp"}:
            written = plain[-1:]
        elif cmd == "tee" or (cmd == "sed" and any(a.startswith(("-i", "--in-place")) for a in args)):
            written = plain
        elif cmd == "dd":
            written = [a[3:] for a in args if a.startswith("of=")]
        elif cmd == "crontab":
            user = args.index("-u") + 1 if "-u" in args else -1
            if not set(args) & {"-l", "-r", "-e"} and (
                "-" in args or any(not a.startswith(("-", ">", "<", "2>")) and i != user for i, a in enumerate(args))
            ):
                return single(ev)
            continue
        elif cmd == "systemctl" and plain[:1] in (["enable"], ["link"]):
            if any(a.startswith((*_STAGING, "/home/")) for a in plain[1:]):
                return single(ev)
            continue
        else:
            continue
        if any(_PERSIST_PATH.search(p) for p in written):
            return single(ev)
    return None


_LOG_TARGET = re.compile(
    r"(?:/var/log/(?:auth\.log|secure|syslog|messages|wtmp|btmp|lastlog|kern\.log|cron|audit/|apache2/|httpd/|nginx/)"
    r"|\.(?:bash|zsh|sh|mysql|python)_history$)"
)
_ROTATED = re.compile(r"(?:\.(?:gz|xz|bz2|zst)|[.-]\d{1,8})$")
_HISTORY_OFF = {"HISTFILE=/dev/null", "HISTSIZE=0", "HISTFILESIZE=0"}
_VACUUM = re.compile(r"--vacuum-(?:time=\d{1,2}s|size=[01][KMG]?)")


def _is_log(path: str) -> bool:
    return bool(_LOG_TARGET.search(path)) and not _ROTATED.search(path)


def log_tampering(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex:
        return None
    name, argv, script = ex
    if any(op == ">" and _is_log(target) for op, target in _redirects(script)):
        return single(ev)
    for cmd, args, words in _commands(name, argv, script):
        plain = _plain(args)
        if (
            (cmd == "history" and any(a.startswith("-") and "c" in a for a in args))
            or (cmd == "unset" and "HISTFILE" in args)
            or (cmd == "set" and args[:2] == ["+o", "history"])
            or (script is not None and any(w.strip("\"'") in _HISTORY_OFF for w in words))
            or (cmd in {"rm", "truncate", "unlink"} and any(_is_log(p) for p in plain))
            or (cmd == "shred" and any(_is_log(p) or p.startswith(_STAGING) for p in plain))
            or (cmd == "ln" and "/dev/null" in plain and any(_is_log(p) for p in plain))
            or (cmd == "journalctl" and any(_VACUUM.fullmatch(a) for a in args))
            or (cmd == "touch" and any(a == "-r" or a.startswith("--reference") for a in args)
                and any(p.startswith("/") for p in plain[1:]))
        ):
            return single(ev)
    return None


_SHADOW = re.compile(r"(?:^|[=@<])/etc/g?shadow-?$")
_SHADOW_READERS = {
    "cat", "less", "more", "head", "tail", "cp", "scp", "rsync", "grep", "egrep", "awk", "sed", "cut", "sort", "nl", "tac", "base64",
    "xxd", "od", "hexdump", "strings", "dd", "tar", "zip", "gzip", "curl", "wget", "nc", "ncat", "vi", "vim", "nano", "unshadow", "john",
    "openssl",
} | _INTERPRETERS


def shadow_read(db: Session, ev: SecurityEvent, cfg: Settings) -> Match | None:
    ex = _exec(ev)
    if not ex:
        return None
    for cmd, args, _ in _commands(*ex):
        if any(a.startswith("<") and _SHADOW.search(a) for a in args) or any(
            a == "<" and _SHADOW.search(b) for a, b in pairwise(args)
        ):
            return single(ev)
        if cmd in {"grep", "egrep"}:
            args = _plain(args)[1:]
        elif cmd in {"cp", "scp", "rsync"}:
            args = _plain(args)[:-1]
        if cmd in _SHADOW_READERS and any(_SHADOW.search(a) for a in args):
            return single(ev)
    return None
