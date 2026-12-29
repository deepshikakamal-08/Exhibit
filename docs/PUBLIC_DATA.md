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

## Result: first final file, run once with the code of commit `142e247`
This is the honest result on a file we had never seen. It stays here as it was. The file has been read since, so it is a **development file** now.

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

## Three rules added afterwards
Added on 30 December for the three techniques that were missed. The tests were written first (`tests/test_windows_rules.py`, invented names only).

| Rule | Lines read | Limit | Why this limit |
|---|---|---|---|
| Password spraying, T1110.003 | 4625, 4776 | One source fails on 5 accounts in 10 minutes, 1 or 2 tries on each, and on more accounts than got in | One person has one or two accounts. A shared computer sees perhaps 3 or 4 people mistype. More tries on one account are a forgotten password |
| Kerberoasting, T1558.003 | 4769 | One account asks for tickets of 4 service accounts with encryption 0x17 in 10 minutes | Most services run as a computer account and do not count, nor does krbtgt. An office user may start 2 or 3 old programs at login |
| Share discovery, T1135 | 5140, 5145 | One account opens shares on 3 computers in 2 minutes | Normal is one file server, sometimes two. SYSVOL, NETLOGON and PRINT$ do not count, because every login opens them |

All three are only ever "needs review" and get no ATT&CK tag. Until 30 December the first two said "Likely attack". That was wrong: a server that keeps
trying six old saved passwords looks like spraying, a monitoring tool looks like Kerberoasting, and a backup looks like share discovery.
Only password guessing (10 failures on one account, or 30 in total, in 10 minutes) still says "Likely attack" for a Windows file.
A server that retries an old password every few seconds passes that limit too. This is a known false alarm.
The IDs were checked on attack.mitre.org on 30 December 2026.

The limits come from this reasoning, but they were chosen **after** we knew what the first final file holds: 7 accounts, 5 services, 3 computers.
The share limit is exactly met by it. So its result below is not a test.

### The two development files with the new rules
| | `empire_wmic_add_user_backdoor` | `purplesharp_ad_playbook_I` |
|---|---|---|
| Read as events | 437 | 1,085 |
| Other kinds, counted only | 11,841 | 24,908 |
| Assessment | Unusual, needs review (the same 9 findings) | Unusual, needs review, 33 findings |
| New | nothing | Spraying: 7 accounts, corroborated by two computers. Kerberoasting: 5 services. Shares on 3 computers |

All 4 techniques are found in the second file now, but as a development file this shows only that the rules work.
"7 logins from the same source worked" is also shown there. They belong to the account that ran the tool, so they are not a guessed password.
The finding says it could be the real user.

### Still missed
- The same done slowly: a spray with one account every 5 minutes, or ticket requests spread over hours
- A spray from many addresses at once
- A failed login whose line names no computer, no address and no program
- Tickets with strong encryption
- The wrong link to the login, described above. It is not fixed

### With the public Sigma rules
Added later on 30 December. 2 more rules match in the second file, none in the first. Details, times and misses are in [SIGMA.md](SIGMA.md).

## The two unseen files: 0 of 2 found
Two more files were chosen for one run after freezing the code (commit `7340a28`):
`discovery/host/empire_find_localadmin_smb_svcctl_OpenSCManager` and `lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl`.

**On the project laptop they were not run.** Windows Defender blocked both unzipped files (`Trojan:PowerShell/Boxter.KN!MTB`), because the logs
contain the text of real attack scripts. We did not switch Defender off or work around it.

**In a separate Linux workspace the team ran both once**, with the unchanged code of `7340a28`. The three new rules and the two older ones found **neither attack**:

| File | Found? | Why it was missed |
|---|---|---|
| Find-local-admin | **No** | It left service control access on one computer only. Our share rule needs 3 computers |
| SMBexec | **No** | It started a new service (events 7045 and 4697), which this version does not read |

This is the only result on unseen data for these rules, and it is a miss. The team reported it. The run itself is not in this repository.
Both files are known now, so they can no longer be used as unseen data. Events 7045 and 4697 are read since the Sigma rules were added,
but only by those rules. Neither file was run again, so this result stays 0 of 2.
