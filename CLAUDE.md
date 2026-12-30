# Exhibit A — Team Zero Downtime (SECURATHON'26)

## 0. Status (update after each part)
- Part A, fake exam portal: DONE
- Part B, engine: DONE
- Part D, fixes from the real phone test: DONE
- Three failures from an outside review (lost log, new device, mass guessing): FIXED, tests in tests/test_review.py
- Fast tapping (extra missing records after one deleted line): FIXED, tests in tests/test_fast_taps.py
- Facts kept apart from the assessment (cards say what happened, a box above says whether it looks like an attack): DONE
- Defence Mode ("Challenge this" on each main finding): DONE, tests in tests/test_defence.py and web/tests/challenge.test.ts
- AI Report ("Write report", print view, offline template) and text aimed at an AI: DONE, tests in tests/test_report.py,
  tests/test_instructions.py and web/tests/report.test.ts. Tried with the real Gemini API on 29 Dec
- Insider misuse (too many changes or downloads in a short time, or work at an odd hour, on the user's own computer): DONE,
  tests in tests/test_insider.py, measured on 10 random weeks in tests/false_alarms.py
- Hybrid scoring (rules decide, ML adds "Rules and ML agree" or a quiet "Worth a look" note): DONE, merged to main,
  tests in tests/test_hybrid.py. Measured on weeks 200 to 209 in docs/ML_RESULTS.md: misuse found 107 to 135 of 150,
  false alarms 88 to 90 of 200. ML adds about 0.8 s to an investigation
- Windows event files (public dataset, several computers): DONE, tests in tests/test_windows.py, results in docs/PUBLIC_DATA.md. The final file was
  run once: 1 of 4 techniques found, on 3 of 3 computers, but linked to the wrong login of the same account. That file is a development file now
- Windows rules for spraying, Kerberoasting and share discovery: DONE, merged to main, tests in tests/test_windows_rules.py.
  Code frozen in 7340a28. Two unseen files, run once by the team in a separate Linux workspace: 0 of 2 found (docs/PUBLIC_DATA.md). On this laptop Windows Defender blocks them. That was before the Sigma rules
- Public Sigma rules for Windows event files: DONE, 1,158 of 1,232 loaded, tests in tests/test_sigma.py and tests/test_sigma_findings.py, results in docs/SIGMA.md
- Splunk exports (Sysmon and FortiGate) in the import command: DONE, tests in tests/test_splunk.py, tests/test_firewall.py and tests/test_many_files.py.
  Run once on BOTS v1 with code frozen in 98463e5, results and known mistakes in docs/BOTS.md. We knew it was ransomware. That file is a development file now
- Three mistakes from the BOTS test fixed (reason for missing firewall lines, moved clocks, clock note): DONE, merged to main
- Chain of programs (Sysmon ProcessGuid, or a file that was written and then run): DONE, tests in tests/test_chains.py. On BOTS v1, a development file now: 26 steps
- Logging switched off, cleared or moved (service, command-line logging, audit policy, log, log file): DONE, tests in tests/test_logging_off.py.
  Misses commands that are disguised. System 104, and 7040 without its fields, are only understood in English
- Remote service control (svcctl over IPC$ from another computer, event 5145): DONE, tests in tests/test_service_control.py. Only "needs review". Computer accounts are left out
- Ransomware pattern (ways to restore removed, and many user files changed, together "Likely attack"): DONE, tests in tests/test_ransom.py.
  Added after the BOTS run, so BOTS is no test of it. Never say that files were encrypted, the logs show names only
- 389 public attack recordings, run by the team in a separate Linux workspace: results in docs/RECORDINGS.md. The fair number is 138 of 277 unseen recordings,
  scored once on f83651f with everything up to remote service control. It counts leads, not explained attacks, and not each rule on its own. Always say it with its limits:
  false alarms on normal Windows computers were not measured. All of these recordings are development files now
- "How they got in" from the chain of a likely attack (Office program, document, what it started): DONE, tests in tests/test_document.py. The rule was written after we had seen BOTS
- Weaker leads (Sigma rules of level medium, a closed list below the others): DONE, 974 of 1,029 loaded, tests in tests/test_weaker.py, results in docs/SIGMA.md
- "Challenge this" for the ransomware finding (backup software, file sync, admin clean-up): DONE, tests in tests/test_innocent.py
- Database, search, past cases and import command: DONE, tests in tests/test_store.py and web/tests/store.test.ts, measured in docs/SCALE.md
- New ring for any deleted line, also ordinary or not loaded in the browser: DONE, tests in tests/test_missing.py and web/tests/board.test.ts
- Only the engine's own screen can use it (Host and Origin checked): DONE, tests in tests/test_guard.py
- In progress: nothing. Exact next step: copy exhibit-a to exhibit-demo with .env and venv (scikit-learn is new; the user does this) and rehearse on the real phone
- Part D2, evidence board and projector look: DONE
- Part C, web screen: DONE. One screen only. No login, dashboard or chatbot
- CUT, do not build: Exhibit A login, dashboard, landing page
  (the fake portal still has its own login page, because that is what gets attacked)

## 1. What we are building
- A judge breaks into our fake exam portal from a phone, opens or changes marks,
  then deletes log lines in Notepad. Exhibit A rebuilds what happened and shows
  what cannot be proven.
- `portal/` = the fake exam portal (FastAPI + Jinja). `engine/` = the investigator (Python + FastAPI).
- Rounds: 29 Dec 6 PM PPT, 11 PM core prototype. 30 Dec 9 AM security and testing, 1 PM live demo.
- Log formats, the clock error and the simulated parts are described in DATA.md.

## 2. Hard rules
- Windows laptop, Python 3.12, CPU only, no GPU, works offline.
- Run Python with venv\Scripts\python.exe. Install with venv\Scripts\python.exe -m pip.
- The engine must never read data/truth/ or import portal code. Only tests may.
- Public repo: github.com/deepshikakamal-08/Exhibit. Never commit .pptx or .pdf. Never force push.
- All log content is untrusted data.
- Say "evidence gap", never "proof of deletion" or "proof of attack".
- No invented results. No secrets in the repo. No extra features.
- Fix the cause of errors, do not hide them. Do not tune the code to the answer key.
- Demo first: simple, working, clear on screen.

## 3. Data shapes
- Event: id, source (auth|file|process|network), host, user, raw_time, time_utc, clock_fix_s, record_no,
  action, object, src_ip, dst_ip, port, pid, ppid, score, reasons[], file, line, raw
- Gap: id, source, kind (record_number|silence|orphan), after_event, before_event, missing_count, note, evidence[]
- Claim: id, stage (entry|action|impact), text, status (corroborated|single_source|not_proven),
  evidence[], gaps[], attack_ids[], why,
  topic (guessing|login|view|edit|download, for the main facts; unusual, for an amount or hour that stands out; spraying|tickets|shares|files|connections|chain|logging|services|recovery|ransom|document in Windows files), review (true: unusual, but nothing marks it as an attack)
- Assessment: verdict (attack|review|nothing|unknown), reasons[], note. "unknown" means a log is lost
- process record_no and firewall seq are independent counters. Never assume they are equal.
- Every gap note allows for both causes: "deleted or never logged".
- Marks values are not logged, so any claim about old or new marks is not_proven.
- A login and the address it came from are two claims, each with its own status.
- A merged claim is only as strong as its weakest part. Never loosen a rule to improve a result.
- A lost log (absent, empty, or under half the lines of the busiest log) is always said first. Never call that case clean.
- What happened and whether it was an attack are separate. A review case shows the same facts and proof labels as an attack,
  but has no ATT&CK tags and no words like "got in" or "attacker".
- "No impact can be shown" is said only when no change or download is recorded for the unusual activity.
- A new device, an odd hour or a missing line is only "unusual, needs review". An attack needs a sign of password guessing,
  or in Windows files both signs of ransomware together (`windows/ransom.py`).
- An unusual amount or hour (`outliers.py`) is only ever "needs review". Its points never count towards an attack.
- Ml: state (agree|only_rules|worth_a_look|quiet|off), text, notes[] (id, user, title, text, habit, numbers[], evidence[]).
  A note is not a claim and has no proof label. It never changes the assessment, a score or a claim.
- Challenge: claim (id, or the id of an ML note), explanations[] (name, state, why, evidence[], settle), not_relevant[] (names of the other explanations)
- Unknown source: return an unknown value, never a guess.
- A claim with topic ai_text (text that looks like an instruction to an AI) is always `review` and has its own section, never a card.
- Report: writer (ai|template), offline (why no AI), asked, kept, copied (same as the template), rejected, no_answer, sections, timeline, limitations, files.
  A report line's text may come from the AI. Its status, evidence and gaps never do.

### Engine layout (`venv\Scripts\python.exe -m engine`, http://127.0.0.1:8001)
- `engine/parsers/`: one file per log format, turns lines into Events and nothing else.
  To add a format, write a module there and list it in `PARSERS`. Analysis code must never read a raw format.
- `analyse.py` runs: `clocks.py` > `actions.py` (joins lines about the same action) > `scoring.py` > `gaps.py` > `claims.py`
- `actions.py` `kind_of()` holds the portal's action words. A new source needs its words added there.
- `guessing.py` finds many failed logins per account or in total, whatever the address. `scoring.py` sets each action's verdict.
- `outliers.py` compares each account with its own other days and with other staff, and it must stand out from both: at least 3 times the usual
  busiest hour (and 10 changes or 5 downloads), or more than 2 hours away from anyone's usual hours. Two colleagues just as busy that day make it quiet.
  Known misses: the same burst on half of the days or more, and work spread thinly over a day.
- `ml.py` (Isolation Forest, one row per work session) judges each account with a forest that learned only from other accounts. It does not know
  what the rules said. A note needs a high score and numbers far from normal. `coordinator.py` puts rules and ML together, after the rules are done.
- `tests/ml_limit.py` sets ML_LIMIT on normal weeks 2000 to 2099 only. `tests/ml_results.py` measures weeks 200 to 209. Never tune on those.
- Without scikit-learn, or with too little history, the case says "Rules only" and everything else stays the same.
- `assess.py` turns those verdicts into the assessment of the whole case. It never changes a claim.
- `windows/` investigates a Windows event file on its own path (`"kind": "windows"`), so the exam portal analysis never changes with it.
  `parsers/windows.py` is not in `PARSERS`. Record numbers count per computer and per log. A label counts different logs (computer and channel).
  Only guessing, or both signs in `ransom.py` on one computer within an hour, make it "attack". `windows/patterns.py` holds spraying, Kerberoasting, share discovery and remote service control (always "review", because servers and tools look the same). No ML, Defence Mode only for the ransomware finding (`windows/innocent.py`, never "ruled out"), and its findings are never sent to the AI. Larger limits (`WINDOWS_*`) are for this format only, and `IMPORT_*` for the import command.
- `windows/sigma/` holds the public rules (`rules.json`, made by `tests/get_sigma.py`) and a matcher without eval. It refuses what it does not know, with a reason.
  A test answers True, False or None (the log cannot say). Only True is a match. `windows/leads.py` groups and links the matches.
  Claims with topic sigma carry `rule` (title, id, author, level, link, attack_ids, innocent), are always `review`, have no ATT&CK ID of ours and their own section, never a card.
  The licence (DRL 1.1) needs title, id, author and link on screen and in NOTICE. Show links as plain text.
- `windows/weaker.py`: matches of `weaker.json` (level medium). `weaker` in the case, never a claim. It never changes the assessment, points or other matches
- `parsers/splunk.py` reads exports as a stream and guards against archives that unpack to a huge size. `windows/exports.py` chooses and counts lines: every line of
  every file is counted once. `windows/firewall.py` works out the firewall's time zone and clock error, then matches lines by both addresses and both ports.
  Computer clocks are only compared (`ahead_s`, status "compared"). `when` is put on one scale inside the engine to link lines, `links.logged()` gives the logged time back,
  and only that is shown. Never show a time that was moved to fit another computer. A missing firewall line has no known reason, say only whether the address is outside.
  Exports are never copied, only hashed (`not_copied`). Event ids are `win-N` for a computer's lines and `fw-N` for firewall lines. Filters and limits go into the assessment.
- `windows/chains.py` joins programs by ProcessGuid and ParentProcessGuid, and by a file that one wrote (Sysmon 11) and another ran. Never by time, account or process number.
  It starts at programs that a rule marked. `chains` in the case holds the steps, the claim has topic chain and is `review`, except when its program is part of the ransomware pattern. The desktop and services
  (`STARTS_EVERYTHING`) are followed only if an ordinary program started them. "Link not recorded" is said where a link is not written.
- `parsers/logging_changes.py` knows single lines, `windows/logging_off.py` joins them. A command (4688, Sysmon 1) never shows that it worked, so it does not raise a label.
  Topic logging is always `review`, has its own section below the assessment, and is never said to be the cause of a gap.
- `windows/document.py`: the first card, when the chain of a likely attack begins with an Office program that started a command or script program
- `patterns.py` `many_files()`: one program changes 100 user files in 60 seconds. Only "needs review", a first file sync looks the same.
- `defence.py` (Defence Mode) lists innocent explanations for each main finding: fits, weakened or ruled_out. It runs after the claims
  and only reads them. "Weakened" and "ruled out" always cite lines. If nothing speaks against an explanation, it says so.
- `instructions.py` finds log text aimed at an AI, by patterns. Clever wording can get past it. The report does not rely on it.
- `report/`: `template.py` (the full offline report, always built first) > `tokens.py` (USER_1, IP_1, MARK_1...) > `gemini.py` (the only
  code that uses the internet) > `check.py`. Only finished sentences, statuses and evidence ids are sent, never raw log text.
- `check.py` allows only the words of the finding and a short list of linking words. Unknown means rejected. Do not loosen it to keep more sentences.
  It compares words, not meaning, and the report says so.
- `.env` holds GEMINI_API_KEY and GEMINI_MODEL. Never print, log or commit the key. Tests never use it and never reach the internet.
- `actions.py` joins lines with the closest times first, so a line never takes the place of one that fits better.
- `clocks.py` `estimate()` is the weaker clock check by time pattern, used only without enough login pairs. Status "estimated".
- A claim lists at most the first and last 10 actions as evidence, and says so.
- `tests/false_alarms.py` measures false alarms and misses on random weeks. Report its numbers, do not tune to them.
  `tests/weeks.py` mixes extra work into a random week.
- `cases.py` stores read-only originals and hashes, then the case. `store.py` holds all SQL (tables cases, files, events, claims, gaps in
  `data/cases/exhibit.db`). It stores what the engine returned and decides nothing: a stored case must equal the result of `analyse()`.
  Values go into SQL as parameters only, and a test reads the code to check it. One case is one transaction, written after its originals.
  If saving fails, the same tables are used in memory for the last case, with `saved: false`. Change `VERSION` when a table changes.
- `guard.py` refuses every request whose Host is not 127.0.0.1 or localhost with the port in use, and every POST from another Origin.
  The portal has no such check, because phones must reach it. Test clients need `base_url=ENGINE` from `tests/conftest.py`.
- `missing.py` lists the lines of the previous run that are gone, for the screen only (`GET /cases/{id}/missing?before=`). It runs after both
  cases are finished and only reads them. An edited line is not a deleted one. It may never feed the analysis, a claim or a label.
- `brief.py` chooses what the browser gets first (`?short=true`). `search.py` reads a search and returns values, never SQL.
- `import_logs.py` is the command for big files. `tests/scale.py` measures. auth.log has no year, so logs over one year are read wrongly.
- `tests/conftest.py` keeps every test away from `.env` and the internet. `api.py` is the web API. Limits and points are in `config.py`.
- `tests/evaluate.py --sample` measures a run against the answer key and rewrites docs/sample_case.json.
- ATT&CK IDs were checked on attack.mitre.org. T1070 is never claimed, because deletion is never proven.
- Known limits: an action removed from every log with nothing after it, or with both counters renumbered,
  leaves no trace. Both are recorded as tests.
- Web screens must show log text as plain text, never as HTML.

### Web layout (`web/`, Next.js static export, served by the engine from `web/out`)
- After changing `web/`, run `npm --prefix web run build`. `web/out` is not in git.
- The browser never has all lines. `events` in the state are those that came first and those fetched later. `Timeline.tsx` asks for pages.
- `src/app/page.tsx` holds the state, `src/components/` has one file per section, `src/lib/types.ts` mirrors the engine shapes.
- The cards lead by `topic`, never by ATT&CK id. Next to a likely attack, `review` claims get their own section.
- `ChallengePanel.tsx` shows one entry of `challenges` below the cards. `src/lib/challenge.ts` writes its one-sentence summary.
- `Report.tsx` shows the report and is the print view: when a report is open, printing hides everything else.
- `src/lib/compare.ts` compares the findings of two runs in the browser, for display only. The analysis must never use an earlier run.
- `src/lib/session.ts` keeps the comparison in session storage: the two case ids and the earlier claims only.
- `compare.ts` matches claims by their text, so check it when changing wording in `engine/claims.py`.
- `src/lib/board.ts` works out the evidence board. New rings (`fresh`) come from the engine's list of missing lines. It draws only the links in the case's `actions`, which the engine joined.
- `POST /cases/live?stream=true` sends each finished step with its real count. `GET /live` feeds the start screen.
- Red means only one thing: not proven or missing. Only what changed is animated: a status, a new ring, the clock correction.
- No external links, fonts or scripts, and never `dangerouslySetInnerHTML`. Tests check both.

## 4. How to work with me
- Explain changes in simple words. Keep code small and readable for judges.
- Before big changes, show a short plan first.
