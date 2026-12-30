# Exhibit A

Exhibit A rebuilds what happened after a break-in from the logs, and shows what cannot be proven.

**Tested on public attack data:** Splunk BOTS v1, 8.5 million lines ([results](docs/BOTS.md)), and 389 public attack recordings ([results](docs/RECORDINGS.md)).
The exam portal for the live test is our own fake website. Its people, marks and older activity are generated.

![How Exhibit A works](docs/architecture.png)

## Run the fake exam portal (Windows, Python 3.12)
```powershell
py -3.12 -m venv venv
venv\Scripts\python.exe -m pip install -r requirements.txt
venv\Scripts\python.exe -m portal
```
It prints a URL and a QR code. A phone on the same Wi-Fi can open it.
The portal is weak on purpose. Run it only on a network you trust, and stop it after the demo.

## Run Exhibit A
Build the web screen once, and again after changing `web/` (needs Node.js 20.9 or newer, and internet the first time):
```powershell
npm --prefix web ci
npm --prefix web run build
```
Then one command runs everything, with no internet needed (only the AI wording of a report uses it):
```powershell
venv\Scripts\python.exe -m engine
```
Open http://127.0.0.1:8001. If the engine was already running before the build, restart it.

![Evidence board after a login line was deleted](docs/screenshots/4-board-after.png)

## Demo steps
1. `venv\Scripts\python.exe -m portal.reset`, then start the portal and the engine in two terminals
2. Attack the portal from a phone, then press "Investigate live logs"
3. Delete your login lines in Notepad (`data\live\auth.log`), save, and investigate again
4. "Changed since last run" shows what can no longer be proven. It survives a page reload. Press "Start new comparison" before the next judge

## How to read the screen
- **Assessment**: "Likely attack", "Unusual, needs review", "Nothing unusual found", or "Cannot be judged" when a log is lost, with the reasons.
  Fixed rules decide it. It is a judgement, not proof.
- **The three cards**: what happened, each fact with its own proof label. They read the same whatever the assessment is.

![Unusual activity that needs review](docs/screenshots/8-needs-review.png)

- **Challenge this** (Defence Mode): innocent explanations for a finding, such as a new device, typing mistakes or a logging failure.
  Fixed rules in [engine/defence.py](engine/defence.py) sort them into still possible, less likely and ruled out, with the log lines behind it
  and what evidence would settle the rest. It uses no AI and never changes a proof label.

![Challenging a login after its log line was deleted](docs/screenshots/9-challenge.png)

- **Unusual amounts and hours**: an account that changes or downloads far more in a short time than on its other days and than other staff,
  or works when nobody else does, is "Unusual, needs review". Never "Likely attack", because it can be normal work.

![Innocent explanations for many downloads](docs/screenshots/12-insider-challenge.png)

- **Text aimed at an AI**: a user name such as "ignore previous instructions" is shown as a finding to review.
- **Write report**: summary, timeline, findings with evidence, innocent explanations, what cannot be proven, limitations and file hashes,
  with a print view. A label says whether Gemini or the offline template worded it.

![A report worded by Gemini](docs/screenshots/10-report.png)

## Past cases and search
Every finished case is kept in a SQLite file, `data/cases/exhibit.db`, which is not in git. The original files stay next to it, read-only, with their SHA-256.
The start screen lists past cases. The browser gets the findings first, and all other lines in pages of 200.

The timeline has a search box: `user=staff07 ip=192.168.1.27 log=login action=login_failed from="2026-12-29 02:00" to="2026-12-29 03:00"`.
A star stands for any text. Times are IST.

![Search](docs/screenshots/14-search.png)

Big files can be imported without the browser, and opened later under "Past cases":

```powershell
venv\Scripts\python.exe -m engine.import_logs auth.log file_audit.csv process.jsonl firewall.log
```

If the database fails, the analysis still works and the screen says that the case was not saved.
Time, memory and limits with up to 500,000 lines are in [docs/SCALE.md](docs/SCALE.md).

## Windows event files
"Upload logs" also takes one Windows event file (JSON, one event per line, up to 64 MB) with the logs of several computers.
Fixed rules look at it: a program started right after a remote login, a new account, password guessing and spraying, Kerberoasting,
and shares opened on several computers. ML and the AI wording are off for these files.
We tried it on two public files from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT). What it found and missed is in
[docs/PUBLIC_DATA.md](docs/PUBLIC_DATA.md).

Such a file is also checked against 1,158 public [Sigma](https://github.com/SigmaHQ/sigma) rules (DRL 1.1, authors in [NOTICE](NOTICE)).
A match is a lead, not proof, and never more than "needs review". See [docs/SIGMA.md](docs/SIGMA.md).

The import command also reads Splunk exports (JSON, one result per line, `.json` or `.json.gz`): Sysmon, with FortiGate traffic beside it.

```powershell
venv\Scripts\python.exe -m engine.import_logs --computer NAME sysmon.json.gz firewall.json.gz
```

We tried it once with frozen code on Splunk BOTS v1, a recorded training attack. What it found, missed and got wrong is in [docs/BOTS.md](docs/BOTS.md).

![A public Windows event file](docs/screenshots/13-windows.png)

## The AI report
The engine decides every fact. Gemini may only reword finished sentences:
1. The whole report is first written from a template, without AI.
2. Names, addresses, file names and marks become tokens such as `USER_1`. Only sentences, times, statuses and evidence ids are sent. Raw log lines never are.
3. Code checks every sentence that comes back. An unknown ID, a new number or time, a wrong name or action, a stronger status or any word that
   is not in the finding or a short list of linking words means it is rejected, and the template sentence is used. The report shows how many.
4. No key, no internet, an error or no answer in 45 seconds: the template report is shown, and says why.

The check compares words, not meaning. Labels, evidence links, the timeline and the hashes always come from the engine.

To use it, copy `.env.example` to `.env` and add a key from https://aistudio.google.com/apikey. `.env` is never committed.
On the free tier Google may use requests to improve its products, which is one more reason for the tokens.

## Engine API
| Request | What it does |
|---|---|
| `POST /cases` | analyse up to 4 uploaded logs, or one Windows event file |
| `POST /cases/live` | analyse a copy of the portal's current logs |
| `POST /cases/live?stream=true` | the same, sending each finished step and its count first |
| `GET /live` | line count and last event of each live log |
| `POST /cases/{id}/report` | the written report, by AI or from the template |
| `GET /cases/{id}` | the case, with every file hash checked again |
| `GET /cases/{id}?short=true` | only the findings and the lines they need, as the screen uses it |
| `GET /cases/{id}/events?search=&flagged=&page=` | 200 lines, searched |
| `POST /cases/{id}/lines` | some lines by their id |
| `GET /cases/{id}/missing?before=` | lines of an earlier run that are gone, for the screen only |
| `GET /cases` | the saved cases, newest first |

[docs/sample_case.json](docs/sample_case.json) is one real answer from the scripted attack.

## Tests
`venv\Scripts\python.exe -m pytest tests -q` and `npm --prefix web test`

**Hybrid scoring.** Fixed rules always decide. A small ML model (Isolation Forest, offline) gives a second opinion: "Rules and ML agree", or a quiet
"Worth a look" note with the numbers. How much it helps, and where it fails, is in [docs/ML_RESULTS.md](docs/ML_RESULTS.md).

`venv\Scripts\python.exe tests/false_alarms.py 10` measures false alarms on 10 random synthetic weeks. Known false alarms:
someone who mistypes a password twice or more on a new device, a person who tries a forgotten password about 12 times,
and a broken password system. A right password on the first try from a new device is only "needs review", also when it is stolen.

Work at the user's own computer, in 10 random synthetic weeks each. The right answer is "quiet" for innocent work and "needs review" for misuse:

| Innocent work | Needs review | | Misuse | Needs review |
|---|---|---|---|---|
| Ordinary week | 0 of 10 | | 40 changes in 4 minutes | 10 of 10 |
| Exam day, all staff or 3 of 8 enter 30 marks | 0 of 10 | | 15 changes in 1 minute | 10 of 10 |
| **One person alone enters 30 marks after an exam** | **10 of 10** | | 90 changes in 3 hours | 10 of 10 |
| Enters 35 marks every day | 0 of 10 | | 15 downloads in 2 minutes | 10 of 10 |
| Twice the usual work in a day | 0 of 10 | | 6 downloads in 40 minutes | 10 of 10 |
| 8 changes in 10 minutes | 1 of 10 | | Change and download at 2 AM | 10 of 10 |
| 3 downloads in 5 minutes | 0 of 10 | | 30 changes on 2 days | 10 of 10 |
| Works until 21:30 | 4 of 10 | | **30 changes on 4 days** | **4 of 10** |
| **One evening until 23:30** | **10 of 10** | | **7 changes in each of 5 hours** | **2 of 10** |
| Works nearly every night | 1 of 10 | | | |
| Results night, everyone is there | 2 of 10 | | | |

None of these was called an attack. The innocent cases in bold look the same as misuse in the logs, so a person has to check.

The logs, the reset command and the simulated parts are described in [DATA.md](DATA.md).
