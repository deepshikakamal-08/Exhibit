# Test on Splunk BOTS v1

[Splunk's Boss of the SOC version 1](https://github.com/splunk/botsv1) (CC0) is a **recorded training attack**, made by Splunk for a contest. It is not a real break-in.

**We knew before the test that the computer we8105desk was hit by ransomware.** The rule for many changed files was added for exactly that kind of attack.
The AI model that wrote the code may also know public write-ups of this well-known dataset from its training. So this is a test on lines
we had not looked at, but not a blind test. Before the run only field names, event types and line counts were read from the files.

## How it was tested
1. The Splunk reader, the firewall link and the new rule were built and tested on invented lines only.
2. The code was frozen in commit `98463e5`.
3. It was run **once** on we8105desk. Nothing in the engine was changed afterwards, and mistakes found later are listed below, not fixed.
4. Only then was the result compared with a [published write-up](https://wind-flow.github.io/splunk/splunk-BOTS-v1-part2). It is somebody's solution, not an official answer key.

```powershell
venv\Scripts\python.exe -m engine.import_logs --computer we8105desk botsv1.XmlWinEventLog-Microsoft-Windows-Sysmon-Operational.json.gz botsv1.fgt_traffic.json.gz
```

The exports are not in this repository, and Exhibit A keeps no copy of them, only their size and SHA-256.

## Lines and filters
| | Sysmon | FortiGate traffic |
|---|---|---|
| Lines in the file | 830,390 | 7,675,024 |
| Left out: another computer | 700,036 | |
| Left out: the address of we8105desk is not in the line | | 7,638,735 |
| Left out: Splunk's closing line without a result | 1 | 1 |
| **Kept** | **130,353** | **36,288** |
| of these, read as events | 55,375 | 36,288 |
| of these, only checked against the Sigma rules or only counted | 74,978 | 0 |
| Could not be read | 0 | 0 |

The address was learned from connections that we8105desk itself opened: 192.168.250.100. Two IPv6 addresses came with it. One of them is an odd value that
Sysmon wrote (`c0a8:fa64::...`). Firewall lines with another address were not taken apart, so their sourcetype was not checked.

Time 165 s, most memory 569 MB. No limit was reached.

## Clock and link
| | |
|---|---|
| Time zone of the firewall | **UTC-06:00**. Its lines name none, it was worked out from the pairs |
| Clock error beside that | **none**, to the second |
| Pairs used | 23,049 connections that both logs recorded once. 2 other pairs did not fit |
| Sysmon connections also found in the firewall log | **29,362 of 53,157** |

## Found
Assessment: **Unusual, needs review**. 17 findings. Times are UTC, on 24 August 2016.

| Finding | Label | In the write-up? |
|---|---|---|
| `osk.exe` changed 937 user files in 57 seconds, as bob.smith (17:04:31 to 17:05:28) | Single source | Yes: 406 `.txt` files in that profile. Our 937 files of all kinds hold 405 of them |
| `osk.exe` was started by bob.smith | Single source | Yes, the same program |
| Word started `cmd.exe` (16:43:21), and loaded the parts for macros (2 Sigma rules) | Single source | Yes, the start of the attack |
| `wscript.exe` connected to 37.187.37.150 and 92.222.104.182 (16:48) | **Corroborated** by the firewall | Yes, the download of `mhtr.jpg` |
| `osk.exe` opened 48,197 connections | 28,156 **corroborated**, 20,041 single source | Not mentioned |
| Shadow copies deleted, and recovery at startup switched off (2 Sigma rules) | Single source | Not mentioned, but typical for ransomware |
| `cmd.exe` stopped and deleted `121214.tmp`, and later `osk.exe` (1 Sigma rule) | Single source | Yes, the first of the two |

Exhibit A does not say "ransomware" and does not say that files were encrypted. The lines hold names, not content, so that is "Not proven".

## Missed
- **The files on the file server.** The write-up counts 257 PDF files on we9041srv. They are in another log that was not part of this test
- **The story as one chain.** Word, `cmd.exe`, `wscript.exe`, `121214.tmp` and `osk.exe` started each other. The line of every start was read, but Exhibit A does not follow
  parent programs. A person sees separate findings
- `121214.tmp` and the document `D:\Miranda_Tate_unveiled.dotm` are not findings. They can only be seen in the timeline
- The ransom notes (`# DECRYPT MY FILES #`) opened at 17:15 are not a finding
- 41 more user files changed by `osk.exe` outside the busy minute are not in the number 937
- Domain names, the name of the USB stick and the Suricata alerts are in logs that were not part of this test

## False alarms
3 of the 9 matching Sigma rules, as far as we can tell:
- "Script Interpreter Execution From Suspicious Folder" and "Suspicious SYSTEM User Process Creation": the same 6 script starts by SYSTEM. The write-up
  shows them under backup software and does not count them to the attack
- "Potential System DLL Sideloading From Non System Locations": the Windows search reading a driver folder on the desktop

The new rule for many changed files made no false alarm here. One computer is too little to state a rate.

## Wrong or unclear, found after the run and not fixed
- For connections that only the computer recorded, the screen says that the firewall does not see connections inside one network. **For `osk.exe` that explanation is wrong**:
  its 20,041 unmatched connections went to outside addresses. For 20,039 of them the export holds no firewall line with these addresses and ports. The logs do not say why
- The case shows one gap in the record numbers of 72,918, between 10 and 24 August. It may be a real loss, or lines that are not in the public export

## Size test: all computers
The whole Sysmon file, without the firewall, with the same frozen code. This measures size. Its findings were not compared with a write-up.

| | |
|---|---|
| Lines | 830,390 from 1,760 computers: 624,139 read as events, 169,058 only checked against the Sigma rules or only counted, 37,192 repeated records, 1 closing line |
| Time | **480 s (8 minutes)**, of the 30 allowed. All lines were checked, no limit was reached |
| Most memory | **3.0 GB**. The case takes about 0.9 GB on disk |
| Findings | 16. Those of we8105desk are the same, without the firewall. New: 2 Sigma rules on the web server we1149srv (commands started by the web server, and `whoami`), 1 on we9041srv |

Two weak points showed up here, also not fixed:
- **The times of we8105desk are 51 seconds later than in the first run.** All clocks are compared with one computer, here we9041srv, and its own error is unknown.
  In the first run we8105desk and the firewall agreed to the second, so the clock of we9041srv may be the wrong one. The logs cannot prove it
- The clocks of 1,758 of 1,760 computers could not be checked, which makes a very long list. For 21 of them the note says "Only 3 connections are also in the log
  of a checked computer, 3 needed", which is wrong: their three were with a computer whose own clock could not be checked

## What this shows, and what it does not
- One old, well-known ransomware on one computer, by a rule made for ransomware. It says nothing about other attacks
- The rule needs Sysmon events about files (2, 11, 23 or 26) or event 4663. Without them it sees nothing
- The first run of a file sync, or a backup that is played back, gives the same finding. That is why it is only ever "needs review"

---

# Changes after the test
Everything above is the result of the one run with frozen code, and stays as it was. BOTS v1 is development data now, so nothing below is a test on unseen data.

## Three mistakes fixed (30 December)
- **Missing firewall lines.** The screen no longer says that the firewall cannot see the traffic. It says that the firewall log holds no matching line, how many of
  the addresses are outside, and that the log does not show why
- **Times are never moved to fit another computer.** The difference between two clocks is shown, and used inside the engine to link lines, but every time on the screen is the time in the log.
  For the firewall only the time zone is taken out, because its lines name none
- **The clock note** now names the other computer, and says so when that computer could not be checked either

## The chain of programs (30 December)
Programs are now joined by the ID that Sysmon gives each one, or by a file that one program wrote and another ran. On we8105desk this gives 4 chains.
The longest has **26 programs**, and all 25 links between them are written in the log:

| Time (UTC) | Steps |
|---|---|
| 16:43:12 | Word starts, opened from the desktop |
| 16:43:21 | Word starts `cmd.exe`, which starts `wscript.exe`. It opens connections to 37.187.37.150 and 92.222.104.182 |
| 16:48:21 | `wscript.exe` starts `cmd.exe`, which starts `121214.tmp`. That starts itself again |
| 16:48:41 | `121214.tmp` starts `osk.exe`, and a `cmd.exe` that stops `121214.tmp` |
| 16:48:50 to 16:49:11 | `osk.exe` starts itself again, twice directly and once through `explorer.exe` and `AdapterTroubleshooter.exe` |
| 16:49:23 | The last `osk.exe` starts `vssadmin.exe`, `WMIC.exe` and twice `bcdedit.exe`. It is also the one that changed 937 user files and opened 48,197 connections |
| 17:15:11 | It starts a browser, `notepad.exe` and `wscript.exe`, then a `cmd.exe` that stops `osk.exe` |

- This part of the "Missed" list above is now covered: the story as one chain, with `121214.tmp` in it
- The other three chains are the 6 script starts under `mms_mini.exe` and the Windows search, which we count as false alarms
- Still missing: what the document was called and what the scripts did. The screen names programs only, and the full command is in the line
- The new checks for logging that is switched off and for remote service control have nothing to work on here: no such command is among the 767 program starts
  of all computers, and these logs hold no Security or System log
- No link was made by "wrote a file, then it ran", because these logs hold no file-create events (Sysmon 11)

## All computers again, after the changes (30 December)
- The times of we8105desk are now the same as in the run with one computer. The 51 seconds are only shown: "its clock is 51 seconds behind that of we9041srv.
  It is not known which of the two is right, so the times stay as logged"
- No clock note contradicts itself any more
- Five chains are shown. The longest has 27 programs on the web server we1149srv and begins with `w3wp.exe`. It was not compared with a write-up. The chain on we8105desk is the same 26 programs
- 650 s and 3.0 GB, against 480 s before. Old and new code took the same time side by side on an invented file (69 and 71 s), so we put this down to the laptop

## Ransomware pattern, added after the one frozen run (30 December)
**This is not a test result.** We knew that we8105desk was hit by ransomware, and the rule was written after we had seen this file.
- New rule of our own, not a Sigma rule: a command that removes shadow copies or backups, or switches off startup recovery (ATT&CK T1490), and one program that changes
  at least 100 user files in 60 seconds (T1486). Both on one computer, at most 1 hour apart: "Likely attack". Only one of them: "needs review"
- Why 1 hour: ransomware removes the ways to restore files right before or right after it works on the files, which takes from minutes to about an hour.
  A longer time would join a nightly clean-up of old copies with a file sync of the same night. This is reasoning, not a measured value
- we8105desk, Sysmon only: "Likely attack" now, "needs review" before. 4 commands at 16:49:23 and 16:49:24 UTC, and 937 user files between 17:04:31 and 17:05:28 UTC.
  Label: single source, because only Sysmon recorded it. 261 s, 449 MB, with other tests running at the same time
- Still not proven: whether the commands worked, and whether the files were encrypted. The logs show names, not contents. "Data Encrypted for Impact" is only ATT&CK's name for T1486
- Known mistakes it can make: backup software that removes old copies while it restores files would be called a likely attack. Disguised commands, and programs that
  remove the copies without a command, are missed

## How it began, and "Challenge this", added later the same morning (30 December)
**Not a test result either.** Both were written after we had seen this file.
- "How they got in" now says: `WINWORD.EXE` was started with the document "Miranda_Tate_unveiled.dotm" at 16:43:12 UTC and started `cmd.exe` at 16:43:21 UTC. Single source.
  How the document reached the computer is not in these logs
- "Challenge this" on the ransomware finding: backup software, a file sync and an administrator's clean-up are all "less likely", and none is ruled out
- 6 weaker leads from Sigma rules of level medium. They change nothing else
