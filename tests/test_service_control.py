"""The service control of a computer, opened over the network by another one. Names are invented."""
import pytest
from test_windows import A, B, IP, SYSMON, Log, run

C = "SRV-C.lab.example"


class Control(Log):
    def pipe(self, second, name="svcctl", share=r"\\*\IPC$", host=B, user="mira", ip=IP[A], port=50100, **more):
        self.add(host, "Security", 5145, second, SubjectUserName=user, SubjectLogonId="0xabc", ShareName=share, RelativeTargetName=name, IpAddress=ip, IpPort=str(port), **more)


def base():
    log = Control()
    for i in range(4):
        log.connection(i, 50000 + i)
    log.connection(4, 50050, src=B, dst=A)
    return log


def found(log):
    r = run(log)
    return r, [c for c in r["claims"] if c["topic"] == "services"]


@pytest.mark.parametrize("name", ["svcctl", r"\svcctl", "SVCCTL"])
def test_service_control_from_another_computer_needs_review(name):
    log = base()
    log.connection(9.8, 50100)
    log.pipe(10, name)
    r, claims = found(log)
    assert len(claims) == 1 and claims[0]["status"] == "single_source" and claims[0]["review"] and not claims[0]["attack_ids"]
    assert all(x in claims[0]["text"] for x in ("mira", "service control", "SRV-B"))
    assert r["assessment"]["verdict"] == "review" and any("service control" in x for x in r["assessment"]["reasons"])
    origin = next(c for c in r["claims"] if c["text"].startswith("The requests for service control came from"))
    assert "PC-A" in origin["text"] and origin["status"] == "corroborated"
    assert any(c["status"] == "not_proven" and "service was created" in c["text"] for c in r["claims"])


@pytest.mark.parametrize("change", [dict(name="srvsvc"), dict(name="spoolss"), dict(name="svcctl.txt"), dict(share=r"\\*\Data"), dict(ip=IP[B]), dict(ip="127.0.0.1"), dict(ip="::1"),
                                    dict(ip="-"), dict(user="PC-A$"), dict(user="SYSTEM"), dict(name=None), dict(name=5)])
def test_other_uses_are_not_flagged(change):
    log = base()
    log.pipe(10, **change)
    r, claims = found(log)
    assert not claims and not any("service control" in x for x in r["assessment"]["reasons"])


def test_a_service_started_on_the_computer_itself_is_not_flagged():
    log = base()
    log.program(10, path=r"C:\Windows\System32\sc.exe")
    log.add(B, "System", 7036, 11, param1="Print Spooler", param2="running")
    assert not found(log)[1]


def test_a_tool_that_asks_many_computers_is_one_finding():
    log = base()
    for i in range(30):
        log.pipe(10 + i, host=(B, C)[i % 2], port=51000 + i)
    r, claims = found(log)
    assert len(claims) == 1 and "2 computers" in claims[0]["text"]


def test_two_accounts_are_two_findings():
    log = base()
    log.pipe(10)
    log.pipe(11, user="noor")
    assert len(found(log)[1]) == 2
