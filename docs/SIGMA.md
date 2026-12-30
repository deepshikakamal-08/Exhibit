# Public detection rules (Sigma)

Windows event files are also checked against public rules from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), commit `7e5653f`,
folder `rules/windows`, levels high and critical, and medium as weaker leads. Licence: [DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
[NOTICE](../NOTICE) lists every rule with its title, id, author and link. The screen and the report show them for every match.

**A rule match is a lead, not proof.** On its own it never gives more than "Unusual, needs review".

## Loaded and skipped
1,232 rules: **1,158 loaded, 74 skipped**. Skipped rules are never used in part.

| Rules | Why |
|---|---|
| 56 | They need a log Exhibit A does not read, such as Application (12), Windows Defender (12), Code Integrity (9) or Exchange (6) |
| 18 | Their regular expression could be made slow by hostile log text, because Python cannot stop one that is running |

"Loaded" means the matcher understands the rule. It does not mean that each rule was tried on a real attack.

## Weaker leads: rules of level medium (added 30 December)
1,029 more rules of the same commit, in `weaker.json`: **974 loaded, 55 skipped**. Ordinary work often matches them, so they are a closed list below the other matches.
They have no proof label, give no points, and never change the assessment, a finding or the matches of the stronger rules. They have a time limit of their own.

| | `empire_wmic_add_user_backdoor` | `purplesharp_ad_playbook_I` |
|---|---|---|
| Weaker leads | 4, from 4 rules | 15, from 9 rules |
| Findings and assessment with and without them | the same | the same |
| Analysis without them, with them | 4.4 s, 4.8 s | 6.8 s, 7.3 s |

Times are the middle of three runs each, taken in turn, with both files measured at the same time. So they do not compare with the table below.

## How it works
- `tests/get_sigma.py` copies the rules from YAML into `engine/windows/sigma/rules.json`. Only this script needs PyYAML (`python -m pip install PyYAML`)
- `engine/windows/sigma/matcher.py` turns a rule into simple tests. There is no eval. What it does not know, it refuses with a reason
- Event 4688 is read with the field names of Sysmon. What 4688 cannot hold, such as the original file name, is unknown. A rule does not match because of something unknown
- `engine/windows/leads.py` groups repeats (same rule, computer and account) and links a match to its program by process number, and to its login
  by session number. If only the account and the time fit, the finding says so

## Results on the two development files
Both files were known before this was built, so this is not a test on unseen data.

| | `empire_wmic_add_user_backdoor` | `purplesharp_ad_playbook_I` |
|---|---|---|
| Lines | 12,278 | 25,993 |
| Matching rules | **0** | **4**, as 8 findings |
| Lines of other kinds, checked by the rules only | 11,697 | 24,218 |
| Lines of other kinds, only counted | 132 | 483 |
| Analysis with the rules | 3.7 s | 7.1 s |
| Analysis without them | 0.4 s | 0.7 s |

Times are the middle of three runs on the project laptop, without upload and hashing. Loading the rules takes 0.6 s more, once.

- PurpleSharp: "HackTool - PurpleSharp Execution" (critical) on WORKSTATION5, and "Suspicious Processes Spawned by WinRM" (high) on the 3 other computers.
  The first one names the attack tool, which was a known miss
- PurpleSharp also matches two high rules about connections to the ports of remote PowerShell. **An earlier version of this page said 2 rules.** That version
  lost every match on a connection or file line that belonged to no program start. Found and fixed on 30 December, while Splunk exports were added
- Empire: a new account made with `net user /add` through WMI matches no rule of these two levels. Exhibit A's own rules find it

## Known misses
- An attack that no high, critical or medium rule describes. A medium rule alone gives only a weaker lead, and rules of lower levels are not used
- A renamed tool or another command line, where a rule looks for names
- Rules that count lines or compare several lines
- After 60 seconds (1 hour in the import command) the remaining lines are not checked, and after 60 findings the rest is only counted. The case says both
- Only the first 33,000 characters of a field are checked, and 10,000 by regular expressions
- False alarms were not measured. Rules like "Spawned by WinRM" also match normal remote administration
