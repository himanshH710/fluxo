import datetime as dt
import uuid

import pytest
from pydantic import ValidationError

from core.schema import MAPPING, NormalizedEvent, from_normalized, to_normalized
from tests.attack_sim.scenarios import SCENARIOS


def internal(type_="process_start", **data):
    base = {
        "process_start": {
            "pid": 4100,
            "name": "x.exe",
            "exe": r"C:\Temp\x.exe",
            "user": r"PC\student",
        }
    }
    return {"ts": 1_700_000_000.5, "type": type_, "host": "PC-LAB", "data": data or base[type_]}


def test_every_event_in_every_scenario_survives_the_round_trip():
    count = 0
    for scenario in SCENARIOS:
        for event in scenario.events:
            back = from_normalized(to_normalized(event))
            assert back["type"] == event["type"] and back["host"] == event["host"], scenario.id
            assert back["data"] == event["data"], f"{scenario.id}: {event}"
            assert back["ts"] == pytest.approx(event["ts"], abs=1e-5)
            count += 1
    assert count > 1000


def test_every_internal_event_type_has_a_mapping():
    emitted = {e["type"] for sc in SCENARIOS for e in sc.events}
    assert emitted <= set(MAPPING)


def test_fields_land_in_their_ecs_homes():
    n = to_normalized(internal())
    assert n["process"] == {"name": "x.exe", "pid": 4100, "executable": r"C:\Temp\x.exe"} and n[
        "user"
    ] == {"name": r"PC\student"}
    assert n["event"] == {
        "kind": "event",
        "category": "process",
        "type": "start",
        "action": "process_start",
    }
    assert (
        n["host"] == {"name": "PC-LAB"}
        and n["@timestamp"] == "2023-11-14T22:13:20.500000Z"
        and "fluxo" not in n
    )

    logon = to_normalized(internal("failed_logon", user="admin", ip="198.51.100.9", logon_type="3"))
    assert (
        logon["event"]["outcome"] == "failure"
        and logon["source"] == {"ip": "198.51.100.9"}
        and logon["fluxo"] == {"logon_type": "3"}
    )
    local = to_normalized(internal("failed_logon", user="admin", ip="-", logon_type="3"))
    assert (
        "source" not in local and local["fluxo"]["ip"] == "-"
    )  # "-" is not an IP address, so it travels in the extension bag

    files = to_normalized(
        internal("file_modified", root="D:/w", path="a.txt", sha256="ab" * 8, old_sha256=None)
    )
    assert (
        files["file"] == {"directory": "D:/w", "path": "a.txt", "sha256": "ab" * 8}
        and files["event"]["type"] == "change"
    )

    startup = to_normalized(
        internal(
            "startup_entry_new",
            location=r"HKCU\Run",
            name="Zoom",
            target=r"C:\z.exe",
            has_args=True,
        )
    )
    assert startup["registry"] == {"path": r"HKCU\Run", "value": "Zoom"} and startup["process"] == {
        "executable": r"C:\z.exe"
    }

    listen = to_normalized(
        internal(
            "listen_port_new", address="0.0.0.0", port=4444, process="python.exe", exposed=True
        )
    )
    assert listen["source"] == {"ip": "0.0.0.0", "port": 4444} and listen["fluxo"] == {
        "exposed": True
    }


def test_each_event_gets_a_fresh_id_unless_one_is_given():
    a, b = to_normalized(internal()), to_normalized(internal())
    assert a["event_id"] != b["event_id"] and uuid.UUID(a["event_id"])
    assert to_normalized(internal(), event_id="11111111-1111-1111-1111-111111111111")[
        "event_id"
    ].startswith("11111111")


def test_timestamps_with_other_offsets_are_converted_to_utc():
    n = to_normalized(internal())
    n["@timestamp"] = "2023-11-15T03:43:20.500000+05:30"
    assert from_normalized(n)["ts"] == pytest.approx(1_700_000_000.5)
    assert NormalizedEvent.model_validate(n).timestamp.tzinfo == dt.UTC


@pytest.mark.parametrize(
    "mutate,why",
    [
        (lambda n: n.update(extra_field=1), "unknown top-level field"),
        (lambda n: n["host"].update(ip="1.2.3.4"), "unknown nested field"),
        (
            lambda n: n.update({"@timestamp": "2026-12-23T10:00:00"}),
            "timestamp without a time zone",
        ),
        (lambda n: n.update({"@timestamp": "yesterday"}), "unparseable timestamp"),
        (lambda n: n.update(event_id="not-a-uuid"), "event id is not a UUID"),
        (lambda n: n.update(source={"ip": "999.1.1.1"}), "bad IP address"),
        (lambda n: n.update(source={"port": 70000}), "port out of range"),
        (lambda n: n["process"].update(pid=-1), "negative pid"),
        (lambda n: n["process"].update(name="bad\x00name"), "control character"),
        (lambda n: n["host"].update(name="h" * 256), "host name too long"),
        (lambda n: n["host"].update(name=""), "empty host name"),
        (lambda n: n.update(file={"sha256": "XYZ"}), "bad hash"),
        (lambda n: n.update(fluxo={f"k{i}": 1 for i in range(25)}), "too many extension fields"),
        (lambda n: n.update(fluxo={"Bad-Key": 1}), "bad extension field name"),
        (lambda n: n.update(fluxo={"k": "x" * 501}), "extension value too long"),
        (lambda n: n.update(fluxo={"k": {"nested": 1}}), "non-scalar extension value"),
        (lambda n: n["event"].update(category="malware"), "unknown category"),
        (lambda n: n.update(schema_version="2"), "unsupported schema version"),
        (lambda n: n.pop("host"), "missing host"),
    ],
)
def test_invalid_events_are_rejected(mutate, why):
    n = to_normalized(internal())
    mutate(n)
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(n)


def test_converting_an_unknown_action_fails_clearly():
    n = to_normalized(internal())
    n["event"]["action"] = "teleport"
    with pytest.raises(ValueError, match="unknown event action"):
        from_normalized(n)
