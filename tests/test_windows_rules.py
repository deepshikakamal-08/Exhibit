"""Password spraying, Kerberoasting and share discovery, on hand-made lines. Every name here is invented.

The limits and the reasons for them are in engine/config.py. These tests were written before the rules.
"""
import time

import pytest
from test_windows import IP, SYSMON, A, B, Log, claim, run

from engine import config as c

DC, C, D = "DC-1.lab.example", "PC-C.lab.example", "PC-D.lab.example"
IP.update({DC: "10.0.0.5", C: "10.0.0.33", D: "10.0.0.44"})
WRONG, UNKNOWN_USER, EXPIRED = "0xc000006a", "0xc0000064", "0xc0000071"
PEOPLE = ["ada", "ben", "cara", "dev", "eli", "fay", "gus", "hana", "ivo", "jun"]


class Lab(Log):
    def __init__(self, **options):
        super().__init__(**options)
        self.add(B, "Security", 4624, 0, TargetUserName="zoe", TargetLogonId="0x5", LogonType=2, IpAddress="-", IpPort="-")  # an ordinary login

    def failed(self, second, user, host=B, ip=IP[A], status=WRONG, **more):
        """Event 4625 on the computer that was tried."""
        return self.login(second, host, user, ip, 0, "0x0", ok=False, SubStatus=status, Status="0xc000006d", **more)

    def checked(self, second, user, source="PC-A", ok=False, status=WRONG):
        """Event 4776 on the domain controller, which names the computer that asked."""
        return self.add(DC, "Security", 4776, second, TargetUserName=user, Workstation=source, Status="0x0" if ok else status)

    def ticket(self, second, service, user="mira", weak=True, ip=IP[A], port=51000, status="0x0"):
        return self.add(DC, "Security", 4769, second, TargetUserName=f"{user}@LAB.EXAMPLE", ServiceName=service, IpAddress=f"::ffff:{ip}", IpPort=str(port),
                        TicketEncryptionType="0x17" if weak else "0x12", Status=status)

    def share(self, second, host, name="C$", user="mira", ip=IP[A], port=52000, pipe=None):
        self.add(host, "Security", 5140, second, SubjectUserName=user, SubjectLogonId="0x77", IpAddress=ip, IpPort=str(port), ShareName=f"\\\\*\\{name}")
        if pipe:
            self.add(host, "Security", 5145, second, SubjectUserName=user, SubjectLogonId="0x77", IpAddress=ip, IpPort=str(port),
                     ShareName=f"\\\\*\\{name}", RelativeTargetName=pipe)


def verdict(log):
    return run(log)["assessment"]["verdict"]


def topics(log):
    return {x["topic"] for x in run(log)["claims"]} & {"spraying", "tickets", "shares"}


# ---------- password spraying ----------

def spray(people, step=1.0, tries=1, how="failed"):
    log = Lab()
    for n, user in enumerate(people):
        for again in range(tries):
            getattr(log, how)(n * step + again * 0.3 * step, user)
    return log


@pytest.mark.parametrize("how", ["failed", "checked"])
@pytest.mark.parametrize("step", [0.01, 1, 60])  # all at once, one a second, one a minute
@pytest.mark.parametrize("tries", [1, 2])
def test_one_source_failing_on_many_accounts_is_spraying(how, step, tries):
    r = run(spray(PEOPLE[:c.SPRAY_ACCOUNTS], step, tries, how))
    x = claim(r, "Possible password spraying")
    assert r["assessment"]["verdict"] == "review"  # an old saved password on a server looks the same
    assert not x["attack_ids"] and x["topic"] == "spraying" and x["review"]
    assert f"{c.SPRAY_ACCOUNTS} accounts from {'PC-A' if how == 'checked' else IP[A]}" in x["text"]
    assert claim(r, "Whether any of these passwords worked")["status"] == "not_proven"


def test_fewer_accounts_are_not_spraying():
    assert verdict(spray(PEOPLE[:c.SPRAY_ACCOUNTS - 1])) == "nothing"


def test_known_miss_a_very_slow_spray():
    """One account every 5 minutes stays under the limit. Written down in docs/PUBLIC_DATA.md."""
    assert verdict(spray(PEOPLE, step=300)) == "nothing"


def test_a_forgotten_password_is_not_spraying():
    log = Lab()
    for n in range(8):
        log.failed(n * 5, "ada")
        log.checked(n * 5, "ada")
    log.failed(50, "ben")
    assert verdict(log) == "nothing"


def test_accounts_tried_more_than_twice_do_not_count():
    log = spray(PEOPLE[:c.SPRAY_ACCOUNTS - 1])
    for n in range(3):
        log.failed(20 + n, "hana")
    assert topics(log) == set()


def test_many_sources_with_one_mistake_each_are_not_spraying():
    log = Lab()
    for n, user in enumerate(PEOPLE):
        log.failed(n, user, ip=f"10.0.1.{n + 1}")
    assert verdict(log) == "nothing"


def test_a_busy_shared_server_is_not_spraying():
    """A terminal server on a Monday morning: some people mistype, more people get in."""
    log = spray(PEOPLE[:6], how="checked", step=20)
    for n in range(7):
        log.checked(5 + n * 20, f"worker{n}", ok=True)
    assert topics(log) == set()


def test_computers_and_right_passwords_do_not_count():
    log = Lab()
    for n, user in enumerate(PEOPLE):
        log.failed(n, f"PC-{n}$")
        log.failed(n, user, status=EXPIRED)  # the password was right, but too old
    assert verdict(log) == "nothing"


def test_unknown_names_count_too():
    log = Lab()
    for n, user in enumerate(PEOPLE):
        log.failed(n, user, status=UNKNOWN_USER)
    assert topics(log) == {"spraying"}


def test_two_computers_recording_one_failure_are_one_try():
    """The computer writes 4625, the domain controller 4776. Linked, they support each other and are not counted twice."""
    log = Lab()
    for n in range(5):  # PC-A opens connections, so its address is known, and both clocks can be compared
        log.add(A, SYSMON, 3, n, SourceIp=IP[A], SourcePort=50000 + n, DestinationIp=IP[DC], DestinationPort=88, Initiated="true", Image="x.exe")
        log.add(DC, SYSMON, 3, n, SourceIp=IP[A], SourcePort=50000 + n, DestinationIp=IP[DC], DestinationPort=88, Initiated="false", Image="y.exe")
    for n, user in enumerate(PEOPLE[:6]):
        for again in range(2):  # two tries stay two tries
            log.add(A, "Security", 4625, 10 + n * 10 + again * 4, TargetUserName=user, LogonType=2, IpAddress="-", IpPort="-", ProcessName=r"C:\x.exe", SubStatus=WRONG)
            log.checked(10 + n * 10 + again * 4, user)
    r = run(log)
    x = claim(r, "Possible password spraying")
    assert "12 failed logins on 6 accounts from PC-A" in x["text"] and x["status"] == "corroborated"
    assert not any(y["topic"] == "guessing" for y in r["claims"])


def test_a_login_that_worked_after_the_spray_is_shown():
    log = spray(PEOPLE[:6])
    log.login(20, user="cara", session="0x55")
    x = claim(run(log), "1 login from the same source worked")
    assert "cara" in x["text"] and x["review"]


def test_a_large_spray_is_told_once():
    log = Lab()
    for n in range(40):
        log.failed(n, f"person{n}")
    assert [x["topic"] for x in run(log)["claims"] if x["topic"] in ("spraying", "guessing")] == ["spraying"]


def test_a_flood_of_failed_logins_stays_fast():
    """Both computers record 8,000 tries on one account. Comparing every line with every other would take many minutes."""
    log = Lab()
    for n in range(8000):
        log.failed(n * 0.05, "ada")
        log.checked(n * 0.05, "ada")
    start = time.perf_counter()
    r = run(log)
    assert time.perf_counter() - start < 30
    assert r["assessment"]["verdict"] == "attack" and "8,000 failed logins" in claim(r, "Password guessing")["text"]


# ---------- Kerberoasting ----------

def roast(count, step=0.1, **options):
    log = Lab()
    for n in range(count):
        log.ticket(n * step, f"svc_{n}", port=51000 + n, **options)
    return log


@pytest.mark.parametrize("step", [0.0, 1, 100])
def test_weak_tickets_of_several_services_are_kerberoasting(step):
    r = run(roast(c.ROAST_SERVICES, step))
    x = claim(r, f"mira asked for weakly encrypted tickets of {c.ROAST_SERVICES} service accounts")
    assert r["assessment"]["verdict"] == "review"
    assert not x["attack_ids"] and x["review"] and x["topic"] == "tickets" and x["status"] == "single_source"
    assert claim(r, "Whether the tickets were used to guess")["status"] == "not_proven"


@pytest.mark.parametrize("log", [
    roast(c.ROAST_SERVICES - 1), roast(12, weak=False), roast(12, status="0x1b"), roast(12, user="PC-A$"), roast(8, step=400)],
    ids=["fewer services", "strong encryption", "refused", "a computer account", "known miss: very slow"])
def test_ordinary_tickets(log):
    assert verdict(log) == "nothing"


def test_computers_krbtgt_and_repeated_services_do_not_count():
    log = roast(c.ROAST_SERVICES - 1)
    for n in range(10):
        log.ticket(n, f"SRV-{n}$")
        log.ticket(n, "krbtgt")
        log.ticket(n, "svc_0")
    assert verdict(log) == "nothing"


def test_a_shared_service_used_by_many_people():
    log = Lab()
    for n, user in enumerate(PEOPLE):
        log.ticket(n, "svc_web", user=user)
        log.ticket(n, "svc_print", user=user)
    assert verdict(log) == "nothing"


# ---------- share discovery ----------

HOSTS = [B, C, D, DC]


def shares(hosts, step=1, **options):
    log = Lab()
    for n, host in enumerate(hosts):
        log.share(n * step, host, **options)
    return log


@pytest.mark.parametrize("options", [{"name": "C$"}, {"name": "Marks"}, {"name": "IPC$", "pipe": "srvsvc"}], ids=["admin share", "folder", "list of shares"])
@pytest.mark.parametrize("step", [0, 1, 30])
def test_shares_on_several_computers_need_review_and_never_more(options, step):
    r = run(shares(HOSTS[:c.SHARE_COMPUTERS], step, **options))
    x = claim(r, f"mira opened shares on {c.SHARE_COMPUTERS} computers")
    assert r["assessment"]["verdict"] == "review"
    assert x["review"] and x["topic"] == "shares" and not x["attack_ids"]
    assert "backup" in r["assessment"]["note"]


def test_a_backup_server_is_only_ever_a_review():
    log = Lab()
    for turn in range(5):
        for n, host in enumerate(HOSTS):
            log.share(turn * 60 + n, host, name="D$", user="svc_backup")
    r = run(log)
    assert r["assessment"]["verdict"] == "review" and not any(x["attack_ids"] for x in r["claims"])


@pytest.mark.parametrize("log", [
    shares(HOSTS[:c.SHARE_COMPUTERS - 1]), shares(HOSTS, step=100), shares(HOSTS, user="BACKUP-1$"), shares(HOSTS, name="SYSVOL"),
    shares(HOSTS, name="NETLOGON"), shares(HOSTS, name="IPC$"), shares([B] * 9), shares(HOSTS, ip="127.0.0.1"), shares(HOSTS, user="ANONYMOUS LOGON")],
    ids=["an admin on two computers", "an admin at a person's pace", "a computer account", "sysvol", "netlogon", "ipc without a list", "one file server", "itself", "anonymous"])
def test_ordinary_shares(log):
    assert verdict(log) == "nothing"


# ---------- together ----------

def test_an_admin_at_work():
    """Mistypes twice, logs in, uses two services with old encryption and opens shares on two servers."""
    log = Lab()
    log.failed(0, "mira")
    log.failed(3, "mira")
    log.login(6, kind=3)
    log.ticket(8, "svc_sql")
    log.ticket(9, "svc_web")
    log.share(12, B)
    log.share(40, C)
    assert verdict(log) == "nothing"


def test_review_facts_stay_apart_from_an_attack():
    log = shares(HOSTS)
    for n in range(c.ACCOUNT_FAILURES):
        log.failed(n, "ada")
    r = run(log)
    assert r["assessment"]["verdict"] == "attack"
    assert claim(r, "mira opened shares")["review"] and not claim(r, "Password guessing")["review"]


@pytest.mark.parametrize("how", ["failed", "checked"])
@pytest.mark.parametrize("pause", [300, 900])
def test_an_app_server_with_six_old_saved_passwords(how, pause):
    """Six people changed their password, and the server keeps trying the old ones for hours. Nobody attacks anything."""
    log = Lab()
    for turn in range(12):
        for n, user in enumerate(PEOPLE[:6]):
            getattr(log, how)(turn * pause + n, user)
    r = run(log)
    assert r["assessment"]["verdict"] == "review"
    assert "old saved passwords" in r["assessment"]["note"]
    assert not any(x["attack_ids"] or "attacker" in x["text"].lower() for x in r["claims"])


def test_known_false_alarm_an_app_server_that_retries_every_few_seconds():
    """More than 10 tries on one account in 10 minutes is guessing by the older rule, whoever does it. Written down in docs/PUBLIC_DATA.md."""
    log = Lab()
    for turn in range(12):
        for n, user in enumerate(PEOPLE[:6]):
            log.failed(turn * 20 + n, user)
    assert verdict(log) == "attack"


def test_a_monitoring_tool():
    """Checks every service with an old kind of ticket and looks at a share on every computer, every 5 minutes."""
    log = Lab()
    for turn in range(6):
        for n in range(6):
            log.ticket(turn * 300 + n, f"svc_{n}", user="svc_monitor")
        for n, host in enumerate(HOSTS):
            log.share(turn * 300 + 10 + n, host, user="svc_monitor")
    r = run(log)
    assert r["assessment"]["verdict"] == "review" and "monitoring" in r["assessment"]["note"]
    assert topics(log) == {"tickets", "shares"} and not any(x["attack_ids"] for x in r["claims"])


def test_the_new_kinds_are_read_and_marked():
    log = shares(HOSTS)
    log.ticket(1, "svc_a")
    log.checked(1, "ada")
    r = run(log)
    assert r["files"][0]["other_events"] == 0
    assert {a["kind"] for a in r["actions"]} >= {"share", "ticket", "login"}
    ids = {e["id"] for e in r["events"]}
    assert all(set(x["evidence"]) <= ids for x in r["claims"])
