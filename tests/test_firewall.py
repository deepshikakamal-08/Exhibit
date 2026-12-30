"""Sysmon connections against firewall lines: the time zone, the clock error, and which lines are about one connection."""
from datetime import datetime, timedelta

import pytest
from test_splunk import IP, OTHER, PC, Export, investigate, own_folder  # noqa: F401  own_folder is used by every test


def clock(case):
    return next(x for x in case["clocks"] if x["host"].startswith("firewall"))


def pairs(case):
    host = {e["id"]: e["host"] for e in case["events"]}
    return [a["events"] for a in case["actions"] if {host[i] for i in a["events"]} >= {PC, "firewall gate"}]


def lines(n=6, **options):
    x = Export(**options)
    x.program(0)
    for i in range(n):
        x.connection(5 + 7 * i, 50000 + i)
    return x


@pytest.mark.parametrize("zone, fast", [(0, 0), (-6, 0), (-6, 37), (5.5, -200), (5.75, 3), (13, 0)])
def test_time_zone_and_clock_error_are_reported_apart(tmp_path, zone, fast):
    case = investigate(lines(zone=zone, fast=fast).write(tmp_path))
    x = clock(case)
    assert x["status"] == "compared" and x["pairs"] == 6 and x["zone_s"] == zone * 3600 and x["ahead_s"] == fast and x["clock_fix_s"] == 0
    sign = "-" if zone < 0 else "+"
    assert f"UTC{sign}{int(abs(zone)):02d}:{int(abs(zone) % 1 * 60):02d}" in x["note"]
    assert (f"{abs(fast)} seconds {'ahead of' if fast > 0 else 'behind'}" if fast else "no difference") in x["note"]
    assert len(pairs(case)) == 6
    firewall = [e for e in case["events"] if e["host"] != PC]
    # The time zone is taken out, because a time without it means nothing. The difference beside it is only shown
    first = datetime(2026, 3, 2, 10, 0, 5) + timedelta(seconds=fast)
    assert firewall[0]["time_utc"].startswith(first.isoformat()) and firewall[0]["clock_fix_s"] == 0


def test_the_firewall_writes_a_line_when_a_connection_ends(tmp_path):
    x = lines()
    x.connection(100, 60000, duration=1800)
    case = investigate(x.write(tmp_path))
    assert clock(case)["ahead_s"] == 0 and len(pairs(case)) == 7
    assert any("start of the connection" in r for r in case["limitations"])


@pytest.mark.parametrize("change", [dict(dst="203.0.113.6"), dict(dst_port=80), dict(host=OTHER)])
def test_both_addresses_and_both_ports_must_fit(tmp_path, change):
    x = lines()
    x.connection(80, 60000, seen=("sysmon",))
    x.connection(80, 60000, seen=("firewall",), **change)
    assert len(pairs(investigate(x.write(tmp_path)))) == 6
    x = lines()
    x.connection(80, 60000, seen=("sysmon",))
    x.connection(80, 60001, seen=("firewall",))
    assert len(pairs(investigate(x.write(tmp_path)))) == 6


def test_a_port_used_again_hours_later_is_another_connection(tmp_path):
    x = lines()
    x.connection(100, 60000)
    x.connection(20_000, 60000)
    x.connection(40_000, 60000, seen=("sysmon",))
    x.connection(60_000, 60000, seen=("firewall",))
    case = investigate(x.write(tmp_path))
    found = pairs(case)
    assert len(found) == 8 and all(len(p) == 2 for p in found)
    times = {e["id"]: e["time_utc"][:16] for e in case["events"]}
    assert all(times[a] == times[b] for a, b in found)


def test_too_few_pairs_give_no_clock_and_no_match(tmp_path):
    case = investigate(lines(2).write(tmp_path))
    assert clock(case)["status"] == "not_verified" and not pairs(case) and "read as UTC" in clock(case)["note"]


def test_pairs_that_do_not_agree_give_no_clock(tmp_path):
    x = Export()
    for i in range(12):
        x.connection(10 * i, 50000 + i, late=i * i * 700)
    assert clock(investigate(x.write(tmp_path)))["status"] == "not_verified"


def test_some_wrong_pairs_do_not_move_the_clock(tmp_path):
    x = lines(9, fast=4)
    for i in range(3):
        x.connection(1000 * i, 61000 + i, late=5000 + 4000 * i)
    assert clock(investigate(x.write(tmp_path)))["ahead_s"] == 4


def test_what_the_firewall_did_not_see_is_said_and_is_not_a_gap(tmp_path):
    x = lines()
    x.connection(90, 60000, seen=("sysmon",))
    case = investigate(x.write(tmp_path))
    assert any("6 of 7" in r for r in case["limitations"]) and not case["gaps"]


@pytest.mark.parametrize("dst, inside", [("8.8.4.4", False), ("10.0.0.99", True), ("192.168.4.4", True)])
def test_the_reason_for_a_missing_firewall_line_is_never_guessed(tmp_path, dst, inside):
    x = lines()
    for i in range(120):
        x.event(2, 60 + i / 10, Image=r"C:\Tools\tool.exe", ProcessId="40", User="LAB\\mira", TargetFilename=rf"C:\Users\mira\Documents\{i}.doc")
    x.connection(90, 60000, dst=dst, seen=("sysmon",))
    case = investigate(x.write(tmp_path))
    alone = next(c for c in case["claims"] if c["topic"] == "connections" and " more" in c["text"])
    said = alone["why"] + " ".join(r for r in case["limitations"] if "firewall" in r)
    assert "does not see" not in said and "do not pass a firewall" not in said
    assert ("inside one network" in alone["why"]) == inside
    assert ("does not show why" in alone["why"]) == (not inside)


def test_inside_and_outside_addresses():
    from engine.windows.links import is_inside
    assert all(map(is_inside, ("10.1.2.3", "172.16.0.1", "192.168.250.20", "fe80::1", "fd00::1", "127.0.0.1", "224.0.0.252", "255.255.255.255")))
    assert not any(map(is_inside, ("85.93.0.5", "8.8.8.8", "2600::1")))


def test_a_firewall_alone_is_no_case(tmp_path):
    from engine.analyse import CaseError
    x = lines()
    x.sysmon = []
    with pytest.raises(CaseError, match="Sysmon"):
        investigate(x.write(tmp_path))
