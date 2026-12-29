# Data and logs

Everything is fake. Students are "Demo Student 01" to "30". No real exam data is used.

## Commands (PowerShell, from this folder)
| What | Command |
|---|---|
| Start the portal | `venv\Scripts\python.exe -m portal` |
| Restore clean logs and marks (no attack) | `venv\Scripts\python.exe -m portal.reset` |
| Load normal activity + the scripted attack | `venv\Scripts\python.exe -m portal.seed --attack` |
| Run the tests | `venv\Scripts\python.exe -m pytest tests -q` |

Reset replaces the logs, the marks and the exported zips. Copy `data/live/` first if you want to keep it.
Reset between demos, not while someone is clicking.

## What is real and what is simulated
- **Real:** logins, mark edits, client IP and port, and the zip download, which starts a real child process
  with its real pid.
- **Simulated:** `firewall.log`. The portal writes it, pretending to be a second device.
  **Its clock runs 7 minutes (420 seconds) fast on purpose.** Set in `portal/config.py`:
  `FIREWALL_CLOCK_ERROR_SECONDS`. The other three logs use the correct laptop time.
- **Synthetic:** 1,250 normal actions over the last 7 days. Each writes one line to each of the four logs,
  so about 5,000 events. The random seed is fixed. End time is "now" unless you pass
  `--end 2026-12-29T18:00:00+05:30`; the same end time gives the same logs byte for byte.
- **Natural logging failures:** about 2% of normal actions (25 of 1,250) miss one line in one log, with no
  attacker involved. In `process.jsonl` and `firewall.log` the lost line sometimes uses up its number and
  sometimes does not. They are listed in `data/truth/`.
- `staff07` has a weak password on purpose, with a hint on the login page. It is in `portal/config.py`.
  It is "ooty" + the current year, so it always matches the hint. The account is never locked.
  It is a demo value, not a secret. Other staff names appear in the logs but cannot log in.

## The four logs in `data/live/`
Every logged action (login, failed login, view, edit, download) writes one line to each.
Every refresh of the marks page is a new view. After saving a mark the portal opens the marks page again, so an
edit is followed by a view. Seeded edits do not have this extra view.

| File | Time | Fields | Number |
|---|---|---|---|
| `auth.log` | IST, no year, whole seconds | user, client IP and port, message | none |
| `file_audit.csv` | ISO with +05:30, whole seconds | time, user, action, path | none |
| `process.jsonl` | UTC, milliseconds | pid, ppid, command, user | `record_no` |
| `firewall.log` | epoch seconds, 7 minutes fast | src and dst IP and port, bytes | `seq` |

- `bytes` is the response size: body plus headers set by the page (cookie and server headers not counted).
- For login, view and edit, `process.jsonl` shows the portal's own pid. Download shows the child process.
- `record_no` and `seq` are unrelated counters: different devices, different starting numbers.
- The next `seq` and `record_no` are kept in `data/state.json`, not in the logs, so deleting lines never
  makes a number get used twice.
- User names are cut to 64 characters, and newlines, control and invisible characters are removed.

## What the logs cannot show (by design)
- An edit records who, when, which student and which subject. It does **not** record the old or new mark.
- Page visits without a login, and edits refused for a bad mark, are not logged.
- If the **last** lines of a log are deleted and nothing happens afterwards, the numbers alone show no gap.
- An IP address points to a device, not to a person.

## Notepad warning for the demo
Notepad saves the whole file as it was when opened. Anything the portal logged between opening and saving
is lost too. Open the log after the last click, delete, save, then continue.

## Answer key
`data/truth/answer_key.json` lists the 12 scripted attack steps, including the two log lines removed in
step 12, and the natural logging failures. **The engine must never read this folder.** Only tests may.
`data/` is not in git; the commands above create it.
