# Exhibit A

Exhibit A rebuilds what happened after a break-in from the logs, and shows what cannot be proven.

Work in progress. All data is fake or synthetic.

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
Then one command runs everything, with no internet needed:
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

## Engine API
| Request | What it does |
|---|---|
| `POST /cases` | analyse up to 4 uploaded logs |
| `POST /cases/live` | analyse a copy of the portal's current logs |
| `POST /cases/live?stream=true` | the same, sending each finished step and its count first |
| `GET /live` | line count and last event of each live log |
| `GET /cases/{id}` | the case, with every file hash checked again |

[docs/sample_case.json](docs/sample_case.json) is one real answer from the scripted attack.

## Tests
`venv\Scripts\python.exe -m pytest tests -q` and `npm --prefix web test`

`venv\Scripts\python.exe tests/false_alarms.py 10` measures false alarms on 10 random synthetic weeks. Known false alarms:
someone who mistypes a password twice or more on a new device, a person who tries a forgotten password about 12 times,
and a broken password system. A right password on the first try from a new device is only "needs review", also when it is stolen.

The logs, the reset command and the simulated parts are described in [DATA.md](DATA.md).
