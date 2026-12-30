""""How they got in" for a Windows case: an Office program that started a command or script program, at the start of the chain of a likely attack."""
import pytest
from test_chains import Chain, guid
from test_ransom import COMMANDS
from test_windows import run

from engine.windows import document

OFFICE = r"C:\Program Files\Office\EXCEL.EXE"
SHELL = r"C:\Windows\System32\cmd.exe"
WORK = r"C:\Temp\work.exe"
REMOVE = next(iter(COMMANDS))  # a command of the ransomware pattern, only as text in a log line


def case(first=OFFICE, command=rf'"{OFFICE}" /e "D:\Post\costs may.xlsm"', second=SHELL, signs=2, start=True):
    log = Chain()
    if start:
        log.start(1, 1, 90, first, command, parent_path=r"C:\Windows\explorer.exe")
    log.start(5, 2, 1, second, parent_path=first)
    log.start(9, 3, 2, WORK, parent_path=second)
    log.burst(20, 3, WORK)
    if signs == 2:
        log.start(60, 4, 3, rf"C:\Windows\System32\{COMMANDS[REMOVE]}", REMOVE, parent_path=WORK)
    return run(log)


def card(r):
    return next((x for x in r["claims"] if x["topic"] == "document"), None)


def test_the_card_names_the_program_the_document_and_what_it_started():
    r = case()
    x = card(r)
    assert r["assessment"]["verdict"] == "attack" and x["stage"] == "entry" and not x["review"] and x["status"] == "single_source" and not x["attack_ids"]
    assert all(t in x["text"] for t in ("EXCEL.EXE", '"costs may.xlsm"', "cmd.exe", "SRV-B")) and "D:" not in x["text"]
    assert "The logs do not show how the document reached this computer." in x["why"]
    started = {e["id"]: e["raw"] for e in r["events"]}
    assert len(x["evidence"]) == 2 and guid(1) in started[x["evidence"][0]] and guid(2) in started[x["evidence"][1]]


def test_without_a_document_in_the_command_line_it_says_so():
    x = card(case(command=f'"{OFFICE}"'))
    assert "does not name a document" in x["why"] and "with the document" not in x["text"]


def test_a_start_that_was_not_logged_is_said():
    x = card(case(start=False))
    assert "own start is not in the logs" in x["text"] and len(x["evidence"]) == 1


@pytest.mark.parametrize("more", [{"signs": 1}, {"first": r"C:\Apps\editor.exe"}, {"second": r"C:\Windows\splwow64.exe"}])
def test_otherwise_the_card_stays_as_it_was(more):
    """Only one sign, another program at the start, or Office that started something ordinary."""
    assert card(case(**more)) is None


@pytest.mark.parametrize("line, name", [
    (rf'"{OFFICE}" /n "C:\a b\plan.docx"', "plan.docx"), (rf"{OFFICE} C:\Users\mira\my plan.docm", "my plan.docm"), (r"WINWORD.EXE \\files\share\list.rtf /q", "list.rtf"),
    ("WINWORD.EXE list.doc", "list.doc"), (rf'"{OFFICE}" /password:secret', None), ("", None), (None, None)])
def test_the_name_of_the_document_is_read_from_the_command_line(line, name):
    assert document.named_in(line) == name
