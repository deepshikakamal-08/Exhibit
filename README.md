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

The logs, the reset command and the simulated parts are described in [DATA.md](DATA.md).
