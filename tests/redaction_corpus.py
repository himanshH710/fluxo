"""Texts that contain KNOWN sensitive values, for measuring what the redactor leaks.

The redactor is configured with the same identity the samples use (username,
computer name, full name). Each sample lists the values that must not survive.
`limit` marks categories where a leak is a documented limitation, not a bug.
"""

USERS = ["hkuma"]
HOSTS = ["HIMANSHU-PC"]
NAMES = ["Himanshu Kumar"]

# (category, text, [values that must not appear after redaction], documented_limit)
SAMPLES = [
    ("ip address", "Failed login from 198.51.100.23 for admin", ["198.51.100.23"], None),
    (
        "ip address",
        "Outbound traffic to 203.0.113.77 and 8.8.4.4 spiked",
        ["203.0.113.77", "8.8.4.4"],
        None,
    ),
    (
        "ip address",
        "Listening on [2001:db8:85a3::8a2e:370:7334] port 8443",
        ["2001:db8:85a3::8a2e:370:7334"],
        None,
    ),
    ("ip address", "LAN host 192.168.1.44 contacted 10.0.0.9", ["192.168.1.44", "10.0.0.9"], None),
    ("ip address", '{"ip": "172.16.5.20", "port": 445}', ["172.16.5.20"], None),
    ("username", "Process started by HIMANSHU-PC\\hkuma", ["hkuma", "HIMANSHU-PC"], None),
    ("username", "User hkuma logged in; profile folder hkuma", ["hkuma"], None),
    ("username", "Owner: HKUMA", ["HKUMA"], None),
    ("full name", "File created by Himanshu Kumar at 10:02", ["Himanshu Kumar"], None),
    ("computer name", "Alert on host HIMANSHU-PC (domain workgroup)", ["HIMANSHU-PC"], None),
    ("email", "Notification sent to hkumar5694@gmail.com", ["hkumar5694@gmail.com"], None),
    ("email", "From: Alerts <soc@example-corp.com>", ["soc@example-corp.com"], None),
    (
        "file path",
        "Started from C:\\Users\\hkuma\\AppData\\Local\\Temp\\x.exe",
        ["hkuma", "AppData"],
        None,
    ),
    (
        "file path",
        '{"exe": "C:\\\\Users\\\\hkuma\\\\Downloads\\\\setup.exe"}',
        ["hkuma", "Downloads"],
        None,
    ),
    (
        "file path",
        "Opened D:\\Fluxo_AI\\fluxo\\data\\watched\\report.docx",
        ["Fluxo_AI", "report"],
        None,
    ),
    (
        "file path",
        "Opened C:\\Users\\Himanshu Kumar\\Documents\\notes.txt",
        ["Himanshu Kumar", "Documents"],
        None,
    ),
    ("file path", "Opened C:/Users/hkuma/Desktop/plan.pdf", ["hkuma", "Desktop"], None),
    (
        "file name with spaces",
        "Copied C:\\Users\\hkuma\\Documents\\my tax return 2026.pdf",
        ["tax return"],
        "final file name may contain spaces; only the folder part is matched",
    ),
    ("secret", "GEMINI_API_KEY=AIza" + "Sy" + "a" * 33, ["AIzaSy"], None),
    ("secret", "token: AQ." + "Zz9Qq1" + "x" * 30, ["AQ.Zz9Qq1"], None),
    ("secret", "Authorization used sk-" + "proj" + "b" * 30, ["sk-projbbbb"], None),
    ("secret", "password=Hunter2!secret in the command line", ["Hunter2!secret"], None),
    ("secret", "ghp_" + "c" * 36 + " was committed", ["ghp_cccc"], None),
    ("secret", "AbuseIPDB key " + "ab12" * 20, ["ab12ab12ab12ab12"], None),
    ("mac address", "Device MAC 00:1A:2B:3C:4D:5E joined", ["00:1A:2B:3C:4D:5E"], None),
    (
        "person name not on the list",
        "Contract signed with Priya Sharma yesterday",
        ["Priya Sharma"],
        "the redactor only knows names you configure (FLUXO_REDACT_EXTRA)",
    ),
]

# Things that must SURVIVE redaction (otherwise the analysis loses its meaning).
MUST_KEEP = [
    "SHA-256 cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34",
    "loopback 127.0.0.1 and wildcard 0.0.0.0 and ::1",
    "rule SUSPICIOUS_PROCESS_LOCATION severity high mitre T1204.002",
    "file extension .exe and port 4444",
]
