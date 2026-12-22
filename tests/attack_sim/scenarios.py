"""Labelled detection scenarios: simulated event streams with known ground truth.

Each scenario is a stream of agent events plus the rules that SHOULD fire
(attacks) or an empty list (benign). The streams are deterministic, so results
are reproducible. Benign scenarios are deliberately hard cases (installers,
developer tools, chatty applications), not easy ones.

`known_gap` / `known_fp` document a miss or false alarm that the current rules
are KNOWN to have, with the reason, so the report is honest about limits.
"""

from dataclasses import dataclass, field

T0 = 1_700_000_000.0
HOST = "PC-LAB"
WATCH_ROOT = r"D:\Fluxo_AI\fluxo\data\watched"
VT_CLEAN = {"kind": "file_hash", "status": "ok", "source": "VirusTotal", "malicious": 0, "engines_total": 70, "verdict": "no detections"}
VT_BAD = {"kind": "file_hash", "status": "ok", "source": "VirusTotal", "malicious": 48, "engines_total": 70, "verdict": "likely malicious"}
VT_UNKNOWN = {"kind": "file_hash", "status": "not_found", "source": "VirusTotal"}
IP_BAD = {"kind": "ip", "status": "ok", "source": "AbuseIPDB", "abuse_score": 92, "total_reports": 310, "country": "RU"}
IP_MID = {"kind": "ip", "status": "ok", "source": "AbuseIPDB", "abuse_score": 71, "total_reports": 54, "country": "CN"}


@dataclass
class Scenario:
    id: str
    title: str
    kind: str                      # "attack" or "benign"
    events: list
    expected: list = field(default_factory=list)   # rule ids that must fire (attacks)
    mitre: str | None = None
    known_gap: str | None = None   # attack the current rules are known to miss
    known_fp: str | None = None    # benign activity the current rules are known to flag
    enrichment: list = field(default_factory=list)  # simulated reputation results (for AI triage tests)


def ev(t, type_, data):
    return {"ts": T0 + t, "type": type_, "host": HOST, "data": data}


def proc(t, exe, pid=4100):
    name = exe.replace("\\", "/").split("/")[-1]
    return ev(t, "process_start", {"pid": pid, "name": name, "exe": exe, "user": r"PC-LAB\student"})


def listen(t, address, port, process, exposed):
    return ev(t, "listen_port_new", {"address": address, "port": port, "process": process, "exposed": exposed})


def fail(t, user, ip="-", logon_type="3"):
    return ev(t, "failed_logon", {"user": user, "ip": ip, "logon_type": logon_type})


def files(kind, count, start, span, pattern="docs/report_{i}.docx"):
    step = span / max(count, 1)
    return [
        ev(start + i * step, kind, {"root": WATCH_ROOT, "path": pattern.format(i=i), "sha256": None})
        for i in range(count)
    ]


def _interleave(a, b):
    out = []
    for x, y in zip(a, b):
        out += [x, y]
    return out


SCENARIOS = [
    # ------------------------------------------------------------------ attacks
    Scenario("A01", "Ransomware: 60 documents modified in 20 s", "attack", files("file_modified", 60, 0, 20),
             ["MASS_FILE_CHANGE"], "T1486"),
    Scenario("A02", "Ransomware: encrypted copies created, originals deleted", "attack",
             _interleave(files("file_created", 25, 0, 25, "docs/f{i}.docx.locked"), files("file_deleted", 25, 0.5, 25, "docs/f{i}.docx")),
             ["MASS_FILE_CHANGE"], "T1486"),
    Scenario("A03", "Ransomware: low-and-slow, 60 files over 15 minutes", "attack", files("file_modified", 60, 0, 900),
             ["MASS_FILE_CHANGE"], "T1486",
             known_gap="stays under the 20-changes-in-30-seconds threshold by design"),
    Scenario("A04", "Malware launched from the Temp folder", "attack",
             [proc(0, r"C:\Users\student\AppData\Local\Temp\update_check.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_BAD]),
    Scenario("A05", "Double-extension 'invoice' run from Downloads", "attack",
             [proc(0, r"C:\Users\student\Downloads\invoice_2026.pdf.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_UNKNOWN]),
    Scenario("A06", "Payload run from the Public folder", "attack",
             [proc(0, r"C:\Users\Public\Libraries\svc.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_BAD]),
    Scenario("A07", "Upper-case path variant of a Temp launch", "attack",
             [proc(0, r"C:\USERS\STUDENT\APPDATA\LOCAL\TEMP\X.EXE")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_BAD]),
    Scenario("A08", "svchost.exe masquerade running from Temp", "attack",
             [proc(0, r"C:\Users\student\AppData\Local\Temp\svchost.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1036.005", enrichment=[VT_UNKNOWN]),
    Scenario("A09", "Payload staged in C:\\Windows\\Temp", "attack",
             [proc(0, r"C:\Windows\Temp\payload.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_BAD]),
    Scenario("A10", "Payload staged in C:\\ProgramData", "attack",
             [proc(0, r"C:\ProgramData\Updater\helper.exe")],
             ["SUSPICIOUS_PROCESS_LOCATION"], "T1204.002", enrichment=[VT_UNKNOWN],
             known_gap="ProgramData is also used by legitimate software, so it is not on the location list"),
    Scenario("A11", "Bind shell: python listening on 0.0.0.0:4444", "attack",
             [listen(0, "0.0.0.0", 4444, "python.exe", True)], ["NEW_LISTENING_PORT"], "T1571"),
    Scenario("A12", "Backdoor listening on all IPv6 addresses", "attack",
             [listen(0, "::", 8443, "update.exe", True)], ["NEW_LISTENING_PORT"], "T1571"),
    Scenario("A13", "RDP brute force: 15 failures for Administrator in 90 s", "attack",
             [fail(i * 6, "Administrator", "198.51.100.23") for i in range(15)], ["FAILED_LOGON_BURST"], "T1110",
             enrichment=[IP_BAD]),
    Scenario("A14", "Password spraying: 12 accounts, one try each", "attack",
             [fail(i * 10, f"user{i}", "198.51.100.77") for i in range(12)], ["FAILED_LOGON_SPRAY"], "T1110.003",
             enrichment=[IP_MID]),
    Scenario("A15", "Slow brute force: 8 failures over 20 minutes", "attack",
             [fail(i * 150, "admin", "198.51.100.9") for i in range(8)], ["FAILED_LOGON_BURST"], "T1110",
             known_gap="stays under 5 failures per 5 minutes"),
    Scenario("A16", "Multi-stage intrusion: dropper, backdoor, then encryption", "attack",
             [proc(0, r"C:\Users\student\AppData\Local\Temp\dropper.exe"), listen(30, "0.0.0.0", 4444, "dropper.exe", True)]
             + files("file_modified", 40, 60, 20),
             ["SUSPICIOUS_PROCESS_LOCATION", "NEW_LISTENING_PORT", "MASS_FILE_CHANGE"], "T1486", enrichment=[VT_BAD]),
    Scenario("A17", "Evasion: encrypting files hidden under node_modules/", "attack",
             files("file_modified", 40, 0, 10, "node_modules/pkg/data_{i}.json"), ["MASS_FILE_CHANGE"], "T1486",
             known_gap="developer folders (node_modules, .git, venv) are excluded to cut noise; an attacker could hide there"),
    # ------------------------------------------------------------------- benign
    Scenario("B01", "Developer edits 10 files in 20 s", "benign", files("file_modified", 10, 0, 20, "src/mod_{i}.py")),
    Scenario("B02", "User mistypes the password 3 times", "benign", [fail(i * 15, "student") for i in range(3)]),
    Scenario("B03", "Local dev server on 127.0.0.1:5000", "benign", [listen(0, "127.0.0.1", 5000, "python.exe", False)]),
    Scenario("B04", "Normal programs: cmd, Chrome, VS Code", "benign",
             [proc(0, r"C:\Windows\System32\cmd.exe", 5001),
              proc(5, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 5002),
              proc(9, r"C:\Users\student\AppData\Local\Programs\Microsoft VS Code\Code.exe", 5003)]),
    Scenario("B05", "Installer run from Downloads (python-3.12-amd64.exe)", "benign",
             [proc(0, r"C:\Users\student\Downloads\python-3.12.0-amd64.exe")], enrichment=[VT_CLEAN],
             known_fp="legitimate installers are usually run from Downloads"),
    Scenario("B06", "Chrome updater running from Temp", "benign",
             [proc(0, r"C:\Users\student\AppData\Local\Temp\GoogleUpdater\updater.exe")], enrichment=[VT_CLEAN],
             known_fp="auto-updaters unpack and run from Temp"),
    Scenario("B07", "npm install: 300 files created in 15 s", "benign",
             files("file_created", 300, 0, 15, "node_modules/pkg{i}/index.js")),
    Scenario("B08", "Python venv creation: 400 files in 20 s", "benign",
             files("file_created", 400, 0, 20, "venv/Lib/site-packages/pkg{i}/mod.py")),
    Scenario("B09", "git clone: 60 working files + 60 .git objects in 10 s", "benign",
             files("file_created", 60, 0, 10, "src/file_{i}.py") + files("file_created", 60, 0, 10, ".git/objects/ab/obj_{i}"),
             known_fp="a clone writes many working-tree files at once"),
    Scenario("B10", "Spotify opens a network port", "benign",
             [listen(0, "0.0.0.0", 57621, "spotify.exe", True)],
             known_fp="music players, game launchers and sync tools listen on the network"),
    Scenario("B11", "Background failed logons (2 in 5 minutes, local)", "benign",
             [fail(0, "student"), fail(200, "svc_backup")]),
]
