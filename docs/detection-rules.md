# Detection rules

Rules are deterministic Python functions in `backend/app/detection/engine.py`. They run on every ingested event, need no LLM, and each carries an id, severity, MITRE ATT&CK technique ids and references. Their metadata is mirrored into the `detection_rules` table at startup; an operator can switch a rule off with `PATCH /api/v1/rules/{id}` (the sync never overwrites that flag).

| ID | Title | Severity | MITRE | Needs |
|---|---|---|---|---|
| SX-001 | Repeated failed logins from one source | high | T1110 | sshd auth logs or Windows Security 4625 |
| SX-002 | Suspicious PowerShell command line | high | T1059.001 | Sysmon 1 |
| SX-003 | Local account created from the command line | high | T1136.001 | Sysmon 1 |
| SX-004 | Account added to the local Administrators group | high | T1098 | Sysmon 1 |
| SX-005 | Registry Run key persistence | medium | T1547.001 | Sysmon 13 |
| SX-006 | Script host or LOLBin connecting to an external address | medium | T1071 | Sysmon 3 |
| SX-007 | Office application spawning a shell or script host | high | T1204.002 | Sysmon 1 |
| SX-008 | Repeated login failures followed by a success | critical | T1110, T1078 | sshd auth logs or Windows Security 4625/4624 |
| SX-009 | Script host or Office application writing an executable to a user-writable folder | medium | T1105 | Sysmon 11 |
| SX-010 | Shell or script run through a Windows service | high | T1543.003, T1569.002 | Sysmon 1, 13 |
| SX-011 | Suspicious scheduled task created | medium | T1053.005 | Sysmon 1, Security 4698 |
| SX-012 | Microsoft Defender disabled or weakened | high | T1562.001 | Sysmon 1, 13 |
| SX-013 | Shadow copies or backups deleted | critical | T1490 | Sysmon 1 |
| SX-014 | Windows event log cleared | high | T1070.001 | Sysmon 1, Security 1102, System 104 |
| SX-015 | Data transfer with a cloud copy tool | high | T1567.002 | Sysmon 1 |
| SX-016 | Process started through WinRM remoting | medium | T1021.006 | Sysmon 1 |
| SX-017 | Burst of account and host discovery commands | low | T1033, T1087, T1082, T1016 | Sysmon 1 |
| SX-018 | Path traversal or file inclusion attempt in a web request | medium | T1190 | web access log |
| SX-019 | Web service account running a shell or reconnaissance command | high | T1505.003, T1059.004 | auditd execve |
| SX-020 | Downloaded content executed on Linux | high | T1105, T1059.004 | auditd execve |
| SX-021 | Reverse shell command | critical | T1059.004 | auditd execve |
| SX-022 | Linux persistence through cron, systemd or authorized_keys | medium | T1053.003, T1543.002, T1098.004 | auditd execve |
| SX-023 | Linux log, history or file timestamp tampering | high | T1070.002, T1070.003, T1070.006 | auditd execve |
| SX-024 | Password shadow file read | high | T1003.008 | auditd execve |

Events can arrive directly or relayed by Wazuh (`source: "wazuh"`); relayed events are normalized first, so every rule treats them the same. Wazuh relays Sysmon and sshd only, not Windows Security events.

Windows Security events are sent with `source: "windows_security"` as flat JSON: `EventID`, `Computer`, `TimeCreated` (or `UtcTime`), then `TargetUserName`, `IpAddress`, `IpPort` for 4624/4625, `TaskName`, `TaskContent` for 4698, `SubjectUserName` for 1102. Event 104 (System channel, log cleared) is accepted through the same source. Sysmon registry `DeleteValue` events are accepted and stored as `delete_value`.

## Linux auditd and web access sources

**`source: "linux_auditd"`.** One payload is one process execution: every record of the event (`SYSCALL`, `EXECVE`, `CWD`, `PATH`, ...) joined by newlines. All records must carry the same `msg=audit(time:serial)`, the `node=` field is required (set `name_format = HOSTNAME` in `auditd.conf`) and must agree across records, and there must be an `EXECVE` record. Hex-encoded values and chunked arguments (`a2[0]=`, `a2[1]=`) are decoded; control characters become spaces. The user is the enriched `UID="name"` when `log_format = ENRICHED`; otherwise uid 0, 33 and 48 are read as `root`, `www-data` and `apache`, and any other uid stays numeric. Only decoded, redacted fields are stored, never the original lines, so a hex-encoded secret does not survive. auditd logs `execve` only if a rule asks for it, for example `-a always,exit -F arch=b64 -S execve -k exec`.

**`source: "web_access"`.** One payload is one line: the server's configured name, optionally with `:port`, then the nginx/Apache combined format. In Apache use `%v` or `%v:%p` in front of the combined format; in nginx use `$server_name`, not `$host`, which the client controls. The request line is stored as `METHOD target`, the status only in the raw record. Identical lines within one second are one event.

`lab/linux_replay.py` groups an auditd log by serial, keeps events that have `EXECVE`, and sends them and access log lines to the API.

**Limits shared by SX-019 to SX-024.** They read the arguments of one `execve`. A script given to `sh -c`, `su -c` or `runuser -c` is split into commands; argument boundaries are not preserved after joining. What an interactive shell does itself (redirects, `history`, `export`, pipes between separate programs) and the contents of script files are invisible.

**Correlation.** Events of both sources link on host and source IP, so configure the web server name to equal the auditd `node` name if web and process alerts should join. Service accounts (`www-data`, `apache`, `nginx`, `tomcat`, `nobody`, `daemon`, ...) and numeric user ids never link incidents.

## Alert merging

An alert is keyed by `(rule_id, host, group_key)`. A new matching event is added to the existing alert if that alert's evidence window overlaps `+- bruteforce_window_seconds` (default 300 s) around the event; otherwise a new alert is opened. Alerts record `first_event_at` and `last_event_at`. Single-event rules use the event id as group key, so each match is its own alert. Detection tolerates out-of-order arrival: SX-001 and SX-008 look in both time directions.

## Rules

### SX-001 Repeated failed logins from one source
- **Fires when** at least `bruteforce_threshold` (default 5) failed logins from one source IP to one host fall inside `bruteforce_window_seconds` (default 300 s).
- **Expected false positives:** a user or script with a stale password behind one NAT address; vulnerability scanners you own.
- **Known gaps:** low-and-slow attempts (5 failures 2 minutes apart) and password spraying spread over many source IPs.

### SX-002 Suspicious PowerShell command line
- **Fires when** `powershell`/`pwsh` runs with `-e`, `-ec`, `-enc` or `-EncodedCommand`; a download cradle (`DownloadString`, `DownloadData`, `DownloadFile`, `WebClient.OpenRead`, `Start-BitsTransfer` from a URL); `Invoke-Expression`/`iex` (which covers `Invoke-WebRequest | iex`); a hidden window together with no-profile or execution-policy bypass; or no-profile plus bypass with an inline command or a script under Temp, AppData, Public or ProgramData. Long and short forms of those switches are accepted.
- **Expected false positives:** management and deployment tools that use encoded commands, download files or run hidden with bypass.
- **Known gaps:** abbreviated parameters such as `-en` or `-EncodedC`; string-concatenation obfuscation; a download with `Invoke-WebRequest` alone followed by a separate execution.

### SX-003 Local account created from the command line
- **Fires when** `net.exe`/`net1.exe` runs `user <name> ... /add`, or PowerShell runs `New-LocalUser`. When started through `cmd /c`, the child `net.exe` event is what matches.
- **Expected false positives:** helpdesk and provisioning scripts creating local accounts.
- **Known gaps:** renamed binaries, `dsadd` and other directory tooling, API-level account creation.

### SX-004 Account added to the local Administrators group
- **Fires when** `net localgroup administrators <member> /add` or `Add-LocalGroupMember` targeting `Administrators` runs.
- **Expected false positives:** legitimate administration and onboarding scripts.
- **Known gaps:** the group addressed by SID, localized group names, other privileged groups (for example Remote Desktop Users is deliberately out of scope).

### SX-005 Registry Run key persistence
- **Fires when** a registry value is set under `...\CurrentVersion\Run`, `RunOnce`, `RunOnceEx` or `Policies\Explorer\Run`.
- **Expected false positives:** software installers and updaters write Run keys routinely. This is the noisiest rule; baseline per environment before trusting it.
- **Known gaps:** other persistence locations (for example `Winlogon\Userinit`, services, scheduled tasks, startup folder).

### SX-006 Script host or LOLBin connecting to an external address
- **Fires when** `powershell`, `pwsh`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `wscript` or `cscript` opens a connection to an external address. External means globally routable, excluding multicast, plus the RFC 5737 / RFC 3849 documentation ranges so lab fixtures need no real addresses.
- **Expected false positives:** PowerShell fetching modules or updates; `certutil` and `bitsadmin` used by legitimate tooling.
- **Known gaps:** other abusable binaries (for example `msbuild`, `installutil`); inbound connections are not distinguished because the Sysmon `Initiated` field is ignored.

### SX-007 Office application spawning a shell or script host
- **Fires when** Word, Excel, PowerPoint, Outlook, Access, Publisher or OneNote starts `cmd`, PowerShell, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `certutil` or `bitsadmin`.
- **Expected false positives:** macro-enabled business workbooks that legitimately call scripts.
- **Known gaps:** other children such as `msiexec`; web-server parents (planned, not implemented).

### SX-008 Repeated login failures followed by a success
- **Fires when** a successful login from an IP is preceded, within `bruteforce_window_seconds`, by at least `bruteforce_threshold` failures from the same IP on the same host. Evidence is the failures plus the success. Typically fires together with SX-001; correlating the two is Milestone 4.
- **Expected false positives:** a user who forgets a password, tries many times, then succeeds from the same address.
- **Known gaps:** distributed attempts from several IPs followed by a success from another.

### SX-009 Script host or Office application writing an executable to a user-writable folder
- **Fires when** Sysmon event 11 (file create) shows PowerShell, a script host (`wscript`, `cscript`, `mshta`), `rundll32`, `regsvr32`, `certutil`, `bitsadmin` or an Office application writing a file with an executable or script extension (`exe dll scr js jse vbs vbe hta ps1 bat cmd`) under `Users\<name>\AppData`, `Downloads`, `Desktop`, `Documents`, `Users\Public`, `ProgramData` or any `Temp`.
- **Expected false positives:** administration scripts that write tools or scripts to Temp or ProgramData; installers launched through a script host. Browsers and installers themselves are deliberately not droppers.
- **Known gaps:** other writers (for example `msbuild`), archives and other payload types, folders outside that list (for example `C:\Windows\Tasks`).
- **ATT&CK:** the mapping to T1105 (Ingress Tool Transfer) is a heuristic: the rule sees a file written, not where it came from.

### SX-010 Shell or script run through a Windows service
- **Fires when** `services.exe` or `PSEXESVC.exe` starts `cmd`, PowerShell, `wscript`, `cscript` or `mshta`; a command line sets `binPath=` or `-BinaryPathName` to a shell or script; `sc \\host create` creates a service on another host; or a service `ImagePath` registry value points at a shell or script.
- **Expected false positives:** agents and installers that wrap their service in a script; administrators creating services remotely.
- **Known gaps:** a service whose binary is an ordinary executable, services created through the API by custom tools, driver-based persistence.

### SX-011 Suspicious scheduled task created
- **Fires when** `schtasks /create` (also renamed), `Register-ScheduledTask` or a Security 4698 event describes a task that runs a shell, script, URL or file under Temp, AppData, Public, ProgramData or Downloads, or that triggers at logon, startup or idle, runs as SYSTEM, or is created on a remote host.
- **Expected false positives:** software updaters and management agents, which often run at logon or as SYSTEM. Baseline before trusting it.
- **Known gaps:** a calendar-triggered task running an ordinary executable from another folder, COM or API registration without a 4698 event, `schtasks /change`.

### SX-012 Microsoft Defender disabled or weakened
- **Fires when** `Set-MpPreference`/`Add-MpPreference` turns a protection off or adds an exclusion; `MpCmdRun -RemoveDefinitions`; the Defender services are stopped, deleted or reconfigured; `reg add` or `Set-ItemProperty` sets a Defender disable value or exclusion; or Sysmon 13 shows a disable value set to 1 or an exclusion written by something other than `MsMpEng.exe`.
- **Expected false positives:** administrators adding exclusions for build folders or databases; third-party antivirus installers that disable Defender.
- **Known gaps:** abbreviated or aliased parameter names, killing the engine process, tools that change settings through WMI.

### SX-013 Shadow copies or backups deleted
- **Fires when** a command deletes or shrinks volume shadow copies (`vssadmin`, `wmic shadowcopy delete`, PowerShell `Win32_ShadowCopy` deletion, or the `delete shadows /all` shape under another file name), deletes a Windows Backup catalog or backups with `wbadmin`, or turns off boot recovery with `bcdedit`.
- **Expected false positives:** backup software and storage cleanup scripts.
- **Known gaps:** `diskshadow` script files, deleting backup files directly, API-level deletion.

### SX-014 Windows event log cleared
- **Fires when** `wevtutil cl`/`clear-log` (also renamed, for the standard channels), `Clear-EventLog`, `Remove-EventLog`, a `ClearLog` call, `wmic ... cleareventlog`, or Security 1102 / System 104.
- **Expected false positives:** image preparation and lab reset scripts.
- **Known gaps:** deleting the `.evtx` files, stopping or tampering with the event log service.

### SX-015 Data transfer with a cloud copy tool
- **Fires when** `rclone copy/sync/move` names a `remote:` path; a renamed binary uses the same shape with a local source or `rclone` flags; or `azcopy`, `aws s3`, `gsutil` or `mega-put` upload a local path to cloud storage.
- **Expected false positives:** sanctioned backup and data pipelines. Allow-listing those is the operator's job; there is no allow list yet.
- **Known gaps:** other modes such as `rclone rcd`/`serve`, uploads through a browser or HTTP client, scripts whose command line hides the destination.

### SX-016 Process started through WinRM remoting
- **Fires when** `wsmprovhost.exe` or `winrshost.exe` starts any process except `conhost.exe` and `WerFault.exe`.
- **Expected false positives:** every legitimate PowerShell remoting or configuration-management session. Expect this to be common where remoting is normal administration.
- **Known gaps:** code that stays inside `wsmprovhost.exe`, remote execution through WMI or DCOM.

### SX-017 Burst of account and host discovery commands
- **Fires when** one user on one host runs at least 4 different discovery commands (`whoami`, `hostname`, `systeminfo`, `ipconfig`, `nltest`, `net user/group/localgroup/view/accounts`, `quser`, `qwinsta`, `tasklist`, `netstat`, `arp`, `route print`, `cmdkey /list`, `dsquery`, discovery cmdlets) inside `bruteforce_window_seconds` (default 300 s). Repeats of one command count once.
- **Expected false positives:** troubleshooting by an administrator, inventory and logon scripts.
- **Known gaps:** discovery spread out over longer than the window or across users, and discovery through APIs that creates no child process.

### SX-018 Path traversal or file inclusion attempt in a web request
- **Fires when** the request target, after up to three rounds of URL decoding (including the overlong `%c0%ae` forms, `..;/` and backslashes), holds two or more consecutive `../`, a sensitive file (`/etc/passwd`, `shadow`, `group`, `hosts`, `/proc/self/...`, `win.ini`, `boot.ini`) after `../`, `=`, `:` or as the path itself, or a `php://filter`, `php://input`, `expect://`, `phar://`, `zip://` or `data://text` parameter value. Alerts merge per source IP. It reports an attempt, whatever the response status.
- **Expected false positives:** internet scanners (real attempts, rarely successful), search boxes where someone types `/etc/passwd`, applications that pass relative paths with `../../` in parameters.
- **Known gaps:** a single `../` to an ordinary file, payloads in POST bodies, headers or cookies, more than three layers of encoding, `%u002e` style encoding.

### SX-019 Web service account running a shell or reconnaissance command
- **Fires when** `www-data`, `apache`, `nginx`, `httpd`, `tomcat`, `www`, `wwwrun`, `lighttpd` or `caddy` runs `whoami`, `id`, `uname`, `nc`, `socat` or inline interpreter code; starts a shell with no script; or runs a shell script that uses one of those, `curl`, `wget`, `chmod`, `base64`, `crontab`, `ssh`, a program under `/tmp`, `/var/tmp` or `/dev/shm`, `/etc/passwd`, `/etc/shadow` or `/dev/tcp/`. Alerts merge per account.
- **Expected false positives:** applications and plugins that shell out to `curl` or `id`, monitoring agents running as a web account, scheduled jobs run as `www-data`.
- **Known gaps:** web applications under their own account name or an unmapped numeric uid, commands that look ordinary (`ls`, `cat config.php`), code that runs inside the web process.

### SX-020 Downloaded content executed on Linux
- **Fires when** a shell script pipes `curl` or `wget` into a shell or a bare interpreter (also through `base64 -d`), runs the output through `$( )` or `<( )`, or downloads and then makes a file executable or runs one from a temporary directory. Across separate events: a `chmod` adding execute permission on a file named by a `curl` or `wget` command on the same host within `bruteforce_window_seconds` before it (at most 500 events are examined).
- **Expected false positives:** vendor install scripts (`curl ... | sh`), provisioning and CI images.
- **Known gaps:** a pipeline typed in an interactive shell, a downloaded script later run as `sh file` in a separate event, other downloaders (`scp`, `ftp`, interpreter libraries).

### SX-021 Reverse shell command
- **Fires when** a shell script redirects into `/dev/tcp` or `/dev/udp` with `>&`, `&>`, a numbered `<>` or `0<&`; `nc`/`ncat` uses `-e`, `-c` or `--exec` with a shell; `mkfifo`, a network client and a shell appear in one script; `socat` joins `exec:`/`system:` to TCP; or inline Python, Perl, Ruby or PHP code opens a socket and starts a process.
- **Expected false positives:** debugging tunnels and some deployment tools that use `socat` or `nc -e` on purpose.
- **Known gaps:** payloads in script files, compiled implants, the same commands run one by one, other transports.

### SX-022 Linux persistence through cron, systemd or authorized_keys
- **Fires when** a shell redirect, `cp`, `mv`, `install`, `ln`, `rsync`, `scp`, `tee`, `sed -i` or `dd` writes under `/etc/cron*`, `/var/spool/cron`, a systemd unit directory or `.ssh/authorized_keys`; `crontab` loads a file or stdin; or `systemctl enable`/`link` names a unit under a temporary or home directory.
- **Expected false positives:** configuration management, package scripts and administrators installing units, cron files or keys. Baseline before trusting it.
- **Known gaps:** editors (`vi`, `nano`, `crontab -e`), files written by a program's own system calls, `at` jobs, shell profile files, `ld.so.preload`.

### SX-023 Linux log, history or file timestamp tampering
- **Fires when** history is cleared or disabled (`history -c`, `unset HISTFILE`, `HISTFILE=/dev/null`, `HISTSIZE=0`, `set +o history`); a current (not rotated) log or history file is removed, truncated, overwritten, shredded or linked to `/dev/null`; `shred` targets a temporary directory; `journalctl` vacuums to seconds or almost nothing; or `touch -r`/`--reference` changes an absolute path.
- **Expected false positives:** image preparation and reset scripts, custom log rotation, build or packaging steps that copy timestamps.
- **Known gaps:** editing a log in place (`sed -i`), stopping or reconfiguring `auditd`/`rsyslog`, `touch -d`/`-t`.

### SX-024 Password shadow file read
- **Fires when** a tool that reads or copies content (`cat`, `grep`, `head`, `cp`, `tar`, `dd`, `curl`, an interpreter and similar) names `/etc/shadow`, `/etc/gshadow` or their backups, or a shell redirects from them.
- **Expected false positives:** backup jobs and compliance scanners.
- **Known gaps:** relative paths, wildcards, archiving all of `/etc`, programs that open the file without naming it on the command line.

## Labeled corpus

`backend/tests/corpus/sx-NNN.json` holds 442 synthetic cases (643 events): 253 malicious, 189 benign, including 46 **known gaps**, which are malicious techniques a rule deliberately does not cover. The test `test_every_corpus_case_behaves_as_labeled` replays every case through the API and requires each rule to behave as labeled; known gaps must still be missed, so improving a rule means flipping that case on purpose.

Result of the last run (the same table prints with `uv run pytest -s tests/test_corpus.py`):

| Rule | TP | FN | FP | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| SX-001 | 7 | 2 | 0 | 7 | 1.00 | 0.78 |
| SX-002 | 15 | 2 | 0 | 13 | 1.00 | 0.88 |
| SX-003 | 9 | 2 | 0 | 10 | 1.00 | 0.82 |
| SX-004 | 8 | 2 | 0 | 9 | 1.00 | 0.80 |
| SX-005 | 8 | 1 | 0 | 8 | 1.00 | 0.89 |
| SX-006 | 9 | 2 | 0 | 11 | 1.00 | 0.82 |
| SX-007 | 10 | 1 | 0 | 9 | 1.00 | 0.91 |
| SX-008 | 9 | 1 | 0 | 10 | 1.00 | 0.90 |
| SX-009 | 9 | 3 | 0 | 10 | 1.00 | 0.75 |
| SX-010 | 8 | 2 | 0 | 7 | 1.00 | 0.80 |
| SX-011 | 8 | 2 | 0 | 6 | 1.00 | 0.80 |
| SX-012 | 8 | 2 | 0 | 8 | 1.00 | 0.80 |
| SX-013 | 8 | 2 | 0 | 6 | 1.00 | 0.80 |
| SX-014 | 8 | 2 | 0 | 6 | 1.00 | 0.80 |
| SX-015 | 8 | 2 | 0 | 7 | 1.00 | 0.80 |
| SX-016 | 6 | 2 | 0 | 5 | 1.00 | 0.75 |
| SX-017 | 6 | 2 | 0 | 6 | 1.00 | 0.75 |
| SX-018 | 10 | 2 | 0 | 7 | 1.00 | 0.83 |
| SX-019 | 9 | 2 | 0 | 7 | 1.00 | 0.82 |
| SX-020 | 9 | 2 | 0 | 7 | 1.00 | 0.82 |
| SX-021 | 8 | 2 | 0 | 7 | 1.00 | 0.80 |
| SX-022 | 9 | 2 | 0 | 8 | 1.00 | 0.82 |
| SX-023 | 10 | 2 | 0 | 8 | 1.00 | 0.83 |
| SX-024 | 8 | 2 | 0 | 7 | 1.00 | 0.80 |

**How to read this.** These are regression numbers, not an evaluation. The same author wrote the rules and the cases, so precision of 1.00 mostly shows the rules do what they were written to do on cases the author thought of, and says little about real traffic. Recall below the 0.85 initial target for SX-001, SX-003, SX-004, SX-006, SX-009, SX-010, SX-011, SX-012, SX-013, SX-014, SX-015, SX-016, SX-017, SX-018, SX-019, SX-020, SX-021, SX-022, SX-023, SX-024 comes from the deliberate known-gap cases. The real evaluation (Milestone 8) needs independently produced events from the lab. Nothing here was run on real telemetry.

Case format: `events` are compact descriptions (`k` = `p` process create, `n` network connect, `fc` file create, `r` registry set value, `r12` registry key create/delete, `f` failed SSH login, `s` successful SSH login, `w` Windows Security event, `x` auditd execution, `wa` web access line) expanded into raw Sysmon JSON or sshd lines by `backend/tests/corpus_runner.py`. All hosts, users and addresses are fictional or in documentation ranges; nothing in the corpus executes anything.

## Adding a rule
1. Write a `check(db, ev, cfg)` function returning `(group_key, [evidence events])` or `None`, and add a `Rule(...)` entry to `RULES`.
2. Add at least 5 malicious and 5 benign cases in `backend/tests/corpus/` (include known gaps honestly).
3. Add a section here; `test_rule_metadata_and_docs` fails if the id or title is missing.
4. No migration is needed; `detection_rules` syncs from code at startup.

Web access timestamps may be the default `10/Dec/2026:07:00:08 +0700` or ISO 8601 with an offset (`$time_iso8601`).
