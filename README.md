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

## Run the engine
With the same setup, start `venv\Scripts\python.exe -m engine`, then open http://127.0.0.1:8001/docs
(that test page needs internet, the engine itself works offline).

| Request | What it does |
|---|---|
| `POST /cases` | analyse up to 4 uploaded logs |
| `POST /cases/live` | analyse a copy of the portal's current logs |
| `GET /cases/{id}` | the case, with every file hash checked again |

[docs/sample_case.json](docs/sample_case.json) is one real answer from the scripted attack.

## Tests
`venv\Scripts\python.exe -m pytest tests -q`

The logs, the reset command and the simulated parts are described in [DATA.md](DATA.md).
