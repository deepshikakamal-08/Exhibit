# How it behaves with more log lines

Measured on 30 December 2026 on one Windows 11 laptop, CPU only, with `venv\Scripts\python.exe tests\scale.py 5000 50000 200000 500000`.
The logs are synthetic: the exam portal's usual work repeated further back in time, with the scripted attack in it. Real logs will differ.
One run for each size, in its own process. Search times are the middle of 5 runs through the web API, without the browser's drawing time.

## Import
| | 5,000 lines | 50,000 lines | 200,000 lines | 500,000 lines |
|---|---|---|---|---|
| Real number of lines | 5,018 | 49,793 | 199,043 | 497,543 |
| Size of the four logs | 0.5 MB | 4.6 MB | 18.6 MB | 46.4 MB |
| **Time in all** | **1.3 s** | **8.4 s** | **20.3 s** | **52.9 s** |
| of this, writing the database | 0.1 s | 1.5 s | 5.0 s | 12.6 s |
| **Most memory used** | **156 MB** | **243 MB** | **533 MB** | **1,107 MB** |
| of this, before any log was read | 142 MB | 146 MB | 160 MB | 187 MB |
| **Database size** | **2.2 MB** | **20.5 MB** | **82.9 MB** | **208 MB** |
| Verdict and findings | attack, 17 | attack, 17 | attack, 17 | attack, 17 |
| Evidence gaps | 31 | 310 | 1,261 | 3,147 |
| ML | used | used | **off** | **off** |

## Opening a case, and the first page
| | 5,000 | 50,000 | 200,000 | 500,000 |
|---|---|---|---|---|
| **First page: findings and the lines they need** | **165 KB** | **783 KB** | **1,196 KB** | **1,209 KB** |
| Lines in it | 167 | 1,177 | 1,895 | 1,889 |
| The whole case, as it was sent before | 2.6 MB | 25.7 MB | 103.2 MB | not measured |
| Time to open a saved case, with hashing the originals again | 19 ms | 177 ms | 116 ms | 154 ms |
| One page of 200 lines | about 90 KB | about 90 KB | about 90 KB | about 90 KB |

## Search: time for the first page / for the last page
| Search | 5,000 | 50,000 | 200,000 | 500,000 | Lines found in 500,000 |
|---|---|---|---|---|---|
| all lines | 15 / 8 ms | 18 / 17 ms | 17 / 10 ms | 15 / 12 ms | 497,542 |
| `user=staff07` | 16 / 11 ms | 18 / 13 ms | 19 / 20 ms | 18 / 16 ms | 45,287 |
| `ip=192.168.1.27` | 17 / 12 ms | 39 / 52 ms | 93 / 154 ms | 191 / 352 ms | 30,170 |
| `log=login action=login_failed` | 8 / 9 ms | 19 / 11 ms | 21 / 24 ms | 26 / 33 ms | 1,967 |
| `ip=192.168.1.10 log=firewall` | 16 / 11 ms | 34 / 44 ms | 74 / 131 ms | 164 / 303 ms | 124,396 |
| `user=staff0* action=login_ok` | 18 / 12 ms | 42 / 42 ms | 90 / 111 ms | 241 / 318 ms | 24,496 |
| `user=nobody` | 7 / 7 ms | 9 / 8 ms | 7 / 8 ms | 12 / 12 ms | 0 |
| one day, `from=` and `to=` | 15 / 13 ms | 17 / 14 ms | 15 / 12 ms | 24 / 19 ms | 1,924 |
| `user=*7 ip=192.168.*` | 18 / 11 ms | 40 / 52 ms | 83 / 150 ms | 308 / 395 ms | 15,098 |

## What is slow, and what does not work well
- **Memory grows with the logs**, about 2 MB for every 1,000 lines. All lines are in memory while they are analysed.
- **The browser accepts 20 MB for each exam portal file**, 64 MB for a Windows event file. Larger portal logs need the import command (up to 512 MB each).
- **A Windows event file stops at 200,000 lines in the browser**, and at 2,000,000 with the command. The table above is for exam portal logs only.
  A size test with a Splunk export of 830,390 Sysmon lines is in [BOTS.md](BOTS.md).
- **ML switches itself off above 5,000 work sessions**, so at 200,000 and 500,000 lines only the rules look at the logs. The screen says so.
- **Writing a report loads the whole case**: 0.5 s at 50,000 lines and 2.1 s at 200,000, without the AI. Not measured at 500,000.
- `ip=` and stars are the slowest searches, because `ip=` looks at two columns and a star cannot use an index well.
- The database needs about 4 times the space of the logs, on top of the stored originals. While a case is written it needs up to twice that for a moment.
- Only one case is written at a time. A second one waits up to 60 seconds, and after that it says that it was not saved.
- **`auth.log` has no year.** Logs that reach back more than one year get wrong years, and that makes many false gaps
  (71,469 instead of about 3,000 in a first trial over two years). Split such logs by year.
- Above 500 joined actions or 200 gaps, the screen gets the most important ones first and says how many there are. The full case stays in the database.
- If the engine is killed during an import, the copies of the originals can stay in `data/cases/`, without a case. They are not deleted by themselves.

## Found and fixed while measuring
- At 500,000 lines one step took 105 of 151 seconds: for every change of a mark, `outliers.py` read all earlier work of that account again.
  It now looks that up by minute of the day. The results are the same, checked with hashes of the full result on 18 cases.
  (The logs of that first trial reached back two years, so 151 and 53 seconds are not from exactly the same data.)
- One log line with half a Unicode character made the whole case impossible to open (error 500). It can be opened now.
