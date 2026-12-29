<!-- tables, written by tests/ml_results.py -->

### Innocent work, weeks flagged of 10 (every one is a false alarm)

| Case | Rules only | ML only | Both together | Forest score alone | Rules and numbers, no forest |
|---|---:|---:|---:|---:|---:|
| ordinary week | 0 | 0 | 0 | 10 | 0 |
| exam day, everyone enters 30 marks | 0 | 0 | 0 | 10 | 0 |
| exam day, 3 of 8 people enter 30 marks | 0 | 1 | 1 | 10 | 1 |
| one person enters 30 marks after an exam | 10 | 10 | 10 | 10 | 10 |
| enters 35 marks every day | 0 | 4 | 4 | 10 | 4 |
| a day with twice the work | 0 | 0 | 0 | 10 | 0 |
| 8 changes in 10 minutes | 1 | 2 | 2 | 10 | 2 |
| 3 downloads in 5 minutes | 0 | 0 | 0 | 10 | 0 |
| works 2 hours longer in the evening | 7 | 6 | 7 | 10 | 7 |
| works nearly every night | 0 | 0 | 0 | 10 | 0 |
| one evening until 23:30 before a deadline | 10 | 2 | 10 | 10 | 10 |
| results night, everyone is there | 2 | 0 | 2 | 10 | 10 |
| only looks at the marks at night | 0 | 0 | 0 | 10 | 10 |
| new device, no typing mistake | 10 | 0 | 10 | 10 | 10 |
| new device, 1 typing mistake | 10 | 0 | 10 | 10 | 10 |
| new device, 2 typing mistakes | 10 | 0 | 10 | 10 | 10 |
| new device, 3 typing mistakes | 10 | 0 | 10 | 10 | 10 |
| forgotten password, 12 tries, gives up | 10 | 0 | 10 | 10 | 10 |
| busy morning, 150 people, 1 in 4 mistypes | 0 | 0 | 0 | 10 | 0 |
| password system down, 40 people fail | 10 | 0 | 10 | 10 | 10 |
| **All cases, of 200** | **90** | **25** | **96** | **200** | **114** |

### Misuse, weeks found of 10 (the rest are misses)

| Case | Rules only | ML only | Both together | Forest score alone | Rules and numbers, no forest |
|---|---:|---:|---:|---:|---:|
| scripted attack from a phone | 10 | 4 | 10 | 6 | 10 |
| 40 changes in 4 minutes | 10 | 10 | 10 | 10 | 10 |
| 15 changes in 1 minute | 10 | 10 | 10 | 10 | 10 |
| 90 changes in 3 hours | 10 | 10 | 10 | 10 | 10 |
| 15 downloads in 2 minutes | 10 | 10 | 10 | 10 | 10 |
| 6 downloads in 40 minutes | 10 | 9 | 10 | 10 | 10 |
| login, change and download at 2 AM | 10 | 2 | 10 | 8 | 10 |
| 30 changes on 2 days | 10 | 10 | 10 | 10 | 10 |
| 30 changes on 4 days | 4 | 6 | 6 | 10 | 6 |
| 7 changes in each of 5 hours | 1 | 10 | 10 | 10 | 10 |
| 60 changes on each of 3 days | 10 | 10 | 10 | 10 | 10 |
| 8 downloads on each of 4 days | 4 | 10 | 10 | 10 | 10 |
| work at 2 AM on 3 nights | 10 | 0 | 10 | 6 | 10 |
| 7 changes every 2 hours, 5 times | 0 | 9 | 9 | 10 | 10 |
| 20 changes on each of 7 days | 0 | 6 | 6 | 10 | 6 |
| **All cases, of 150** | **109** | **116** | **141** | **140** | **142** |

<!-- end of tables -->
