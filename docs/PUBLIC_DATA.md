# Test on public Windows logs

Our own portal logs are synthetic, so we also tried Exhibit A on logs that somebody else recorded.
They come from a lab where a known attack tool was run on purpose. They are not from a real break-in.

## Source
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), MIT licence, copyright (c) 2021 Open Threat Research Forge
- Fixed commit `d9d40ef`, folder `datasets/atomic/windows/lateral_movement/host/`
- The data is not in this repository. `tests/get_public_data.py` downloads it to `data/public/` and checks the SHA-256 of each zip:

```powershell
venv\Scripts\python.exe tests\get_public_data.py dev
venv\Scripts\python.exe tests\get_public_data.py final
```

Then press "Upload logs" and choose the file.

## How it was tested
1. The parser and the rules were built with the **development file** only.
2. The code was frozen in commit `142e247`.
3. The **final file** was opened for the first time and run **once**. Nothing in the engine was changed afterwards.

There is no official answer key. What was missed was found by reading both files by hand, so the lists below may be incomplete.

## Lines
| | Development file | Final file |
|---|---|---|
| File | `empire_wmic_add_user_backdoor` | `purplesharp_ad_playbook_I` |
| Size | 27.2 MB | 39.7 MB |
| Lines | 12,278 | 25,993 |
| Read as events | 414 | 1,055 |
| Other kinds, counted only | 11,864 | 24,938 |
| Could not be read | 0 | 0 |
| Computers | 3 | 4 |
| Time covered | about 1 minute | about 1 minute |
| Places where record numbers skip | 42 | 29 |
| Connections used to compare clocks | 29 | 51 |
| Clocks | agree to the second | agree to the second |
| Time to analyse | 0.24 s | 1.0 s, with upload and hashing |

## Result: development file
Assessment: **Unusual, needs review**.

| Finding | Label |
|---|---|
| `pgustavo` logged in to WORKSTATION6 over the network | Single source |
| The login came from 172.18.39.5 | Corroborated, by two logs on each of two computers |
| The connection was opened on WORKSTATION5, by `WMIC.exe` | Corroborated |
| `net.exe`, `conhost.exe` and `net1.exe` were started in that login's session | Corroborated |
| The new account `backdoor` was created in the same session | Single source |

**Missed**
- The account was deleted again in the same second (event 4726). That kind is counted, not read. The screen says that later changes to accounts are not read.
- The hidden PowerShell program that started `WMIC.exe` is not a finding of its own.

**False alarms:** none seen. All three programs and the account belong to the attack. The other logins and 22 program starts were not flagged.

This is the file the rules were built with, so this result shows only that they work, not how well they work elsewhere.

## Result: final file, run once
Assessment: **Unusual, needs review**.

The command line in the log names the four techniques the tool was told to use. Exhibit A found one of them:

| Technique | Found? | What is in the file |
|---|---|---|
| T1021.006, remote control through Windows Remote Management | **Yes, on all 3 computers** | 3 programs on each of WORKSTATION6, WORKSTATION7 and MORDORDC |
| T1110.003, one password tried on many accounts | **No** | 7 failed logins in one second. Our rule needs 10 for one account or 30 in total |
| T1558.003, asking for service tickets to crack later | **No** | Event 4769, which we do not read |
| T1135, looking for shared folders | **No** | Events 5140 and 5145, which we do not read |

**Partly wrong: the link to the login.** The account, the three computers and the source address 172.18.39.5 are right, but the connection is not.
The programs ran in another login session, 1 second later, whose login line names no address. Our weaker rule (same account, within 10 seconds)
linked them to the login from the search for shared folders instead. So "The connection was opened on WORKSTATION5, by System" is true for that login,
but it is not the connection the programs came through. That one was opened by `PurpleSharp.exe`.
The program findings are labelled "Single source" and say "linked to the login by account and time only".

**Also missed**
- `PurpleSharp.exe` itself is not a finding.
- The 7 failed logins are not mentioned in the assessment. They can only be seen in the timeline.

**False alarms:** none seen. All 9 flagged programs were started through the tool. The normal logins between computers were not flagged.

## What this shows, and what it does not
- The parser read every line of both files, and nothing was dropped silently.
- Records of different computers were linked by address and port, and their clocks could be checked.
- Two files of one minute are far too little to state a detection rate or a false alarm rate. Both come from the same lab.
- Both rules also match normal administration. In a company with remote support, false alarms are certain.
- ML stays off, because one minute holds no history.

## Not fixed on purpose
Fixing the wrong link or lowering the limit for failed logins now would be tuning to the final file. Each needs a new, unseen file to test it:
- if the login of a program's own session is in the file but names no address, say so instead of using a nearby login
- count failed logins on many accounts from one program
