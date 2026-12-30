from agent.collectors.startup import StartupEntryCollector, parse_target
from agent.collectors.traffic import OutboundVolumeCollector
from agent.collectors.usb import UsbCollector
from core.detection.engine import DetectionEngine, load_rules


# ------------------------------------------------------------ startup entries
def test_parse_target_handles_quotes_arguments_and_bare_commands():
    assert parse_target('"C:\\Program Files\\App\\app.exe" --silent') == (
        "C:\\Program Files\\App\\app.exe",
        True,
    )
    assert parse_target("C:\\Users\\x\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe -x") == (
        "C:\\Users\\x\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe",
        True,
    )
    assert parse_target("C:\\a\\b.exe") == ("C:\\a\\b.exe", False)
    assert parse_target("rundll32.exe shell32.dll,Foo")[0] == "rundll32.exe"
    assert parse_target("")[0] == ""


def test_startup_collector_baseline_new_changed_and_no_arguments_kept():
    state = {("HKCU\\Run", "OneDrive"): '"C:\\OneDrive\\od.exe" /background'}
    collector = StartupEntryCollector("pc", reader=lambda: dict(state))
    assert collector.poll() == []
    assert collector.poll() == []
    state[("HKCU\\Run", "Updater")] = "C:\\Users\\s\\AppData\\Local\\Temp\\u.exe --token=SECRET123"
    [event] = collector.poll()
    assert event["type"] == "startup_entry_new" and event["data"]["name"] == "Updater"
    assert (
        event["data"]["target"] == "C:\\Users\\s\\AppData\\Local\\Temp\\u.exe"
        and event["data"]["has_args"] is True
    )
    assert "SECRET123" not in str(event)  # arguments are never collected
    state[("HKCU\\Run", "Updater")] = "C:\\Windows\\System32\\other.exe"  # same name, new program
    assert [e["data"]["target"] for e in collector.poll()] == ["C:\\Windows\\System32\\other.exe"]
    del state[("HKCU\\Run", "OneDrive")]
    assert collector.poll() == []  # removals are not reported


# ----------------------------------------------------------------------- usb
def test_usb_collector_reports_new_drives_only_and_again_after_reinsertion():
    drives = [{"device": "C:\\", "mountpoint": "C:\\", "fstype": "NTFS"}]
    collector = UsbCollector("pc", lister=lambda: list(drives))
    assert collector.poll() == []
    drives.append({"device": "E:\\", "mountpoint": "E:\\", "fstype": "exFAT"})
    [event] = collector.poll()
    assert event["type"] == "usb_device_new" and event["data"] == {
        "mountpoint": "E:\\",
        "fstype": "exFAT",
    }
    assert collector.poll() == []
    drives.pop()
    assert collector.poll() == []
    drives.append({"device": "E:\\", "mountpoint": "E:\\", "fstype": "exFAT"})
    assert len(collector.poll()) == 1


# ---------------------------------------------------------- outbound traffic
class Meter:
    def __init__(self):
        self.total, self.now = 0, 0.0

    def step(self, megabytes, seconds=5.0):
        self.total += int(megabytes * 1024 * 1024)
        self.now += seconds


def make_collector(meter, **kw):
    return OutboundVolumeCollector(
        "pc", counter=lambda: meter.total, clock=lambda: meter.now, min_bytes=50 * 1024 * 1024, **kw
    )


def test_normal_traffic_never_alerts_and_a_large_burst_does():
    meter = Meter()
    collector = make_collector(meter)
    assert collector.poll() == []  # baseline
    for _ in range(20):
        meter.step(0.5)  # a steady 0.5 MB per 5 s
        assert collector.poll() == []
    meter.step(400, seconds=10)
    [event] = collector.poll()
    assert (
        event["type"] == "outbound_spike"
        and event["data"]["mb_sent"] > 400
        and event["data"]["baseline_mbps"] < 1
    )


def test_large_but_normal_for_this_machine_and_small_bursts_do_not_alert():
    meter = Meter()
    collector = make_collector(meter)
    collector.poll()
    for _ in range(40):
        meter.step(40)  # a machine that always uploads ~8 MB/s (e.g. backups)
        assert collector.poll() == []
    quiet = Meter()
    small = make_collector(quiet)
    small.poll()
    quiet.step(20, seconds=1)  # 20 MB in one second: fast, but under the 50 MB floor
    assert small.poll() == []


def test_a_spike_does_not_hide_the_next_spike_and_counter_resets_are_safe():
    meter = Meter()
    collector = make_collector(meter)
    collector.poll()
    for _ in range(5):
        meter.step(0.5)
        collector.poll()
    meter.step(500, seconds=5)
    assert len(collector.poll()) == 1
    meter.step(500, seconds=5)
    assert len(collector.poll()) == 1  # the baseline barely moved, so a repeat is still caught
    meter.total = 1000  # network adapter reset
    meter.now += 5
    assert collector.poll() == []


# --------------------------------------------------------------- rule wiring
def event(type_, data, ts=1000.0):
    return {"ts": ts, "type": type_, "host": "pc", "data": data}


def test_startup_rules_are_mutually_exclusive():
    engine = DetectionEngine(load_rules())
    risky = event(
        "startup_entry_new",
        {
            "location": "HKCU\\Run",
            "name": "A",
            "target": "C:\\Users\\s\\AppData\\Roaming\\a.exe",
            "has_args": False,
        },
    )
    normal = event(
        "startup_entry_new",
        {
            "location": "HKLM\\Run",
            "name": "B",
            "target": "C:\\Program Files\\V\\b.exe",
            "has_args": False,
        },
    )
    assert [a["rule"] for a in engine.process([risky])] == ["PERSISTENCE_SUSPICIOUS_STARTUP"]
    alerts = engine.process([normal])
    assert [a["rule"] for a in alerts] == ["NEW_STARTUP_ENTRY"] and alerts[0]["severity"] == "low"
    assert alerts[0]["tactic"] == "persistence"


def test_usb_and_outbound_rules_and_the_created_versus_modified_split():
    engine = DetectionEngine(load_rules())
    [usb] = engine.process([event("usb_device_new", {"mountpoint": "E:\\", "fstype": "exFAT"})])
    assert (
        usb["rule"] == "NEW_REMOVABLE_DRIVE"
        and usb["tactic"] == "initial-access"
        and usb["entities"] == [["device", "e:\\"]]
    )
    [out] = engine.process(
        [
            event(
                "outbound_spike",
                {"mb_sent": 400.0, "seconds": 10.0, "mbps": 320.0, "baseline_mbps": 0.2},
            )
        ]
    )
    assert (
        out["rule"] == "OUTBOUND_VOLUME_SPIKE"
        and "400.0 MB" in out["summary"]
        and out["tactic"] == "exfiltration"
    )

    created = [
        event("file_created", {"root": "/w", "path": f"f{i}.txt"}, ts=2000 + i * 0.1)
        for i in range(60)
    ]
    assert [a["rule"] for a in DetectionEngine(load_rules()).process(created)] == [
        "MASS_FILE_CREATE"
    ]
    modified = [
        event("file_modified", {"root": "/w", "path": f"f{i}.txt"}, ts=3000 + i * 0.1)
        for i in range(25)
    ]
    assert [a["rule"] for a in DetectionEngine(load_rules()).process(modified)] == [
        "MASS_FILE_CHANGE"
    ]
