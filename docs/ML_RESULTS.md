# Hybrid scoring: does ML help?

**Short answer: yes, as a quiet second opinion next to the rules, not on its own.** On 10 fresh random weeks, rules and ML
together found misuse in 141 of 150 weeks, rules alone in 109. The price is 6 more false alarms in 200 innocent weeks (96 instead
of 90). Those 6 are only quiet "Worth a look" notes. The verdict never changes.

All of this is synthetic data from our own generator. A real school will differ.

## How it was measured

- Rules only: any action the fixed rules flag. ML only: a work session that would get a note or an "ML agrees". Both: either of them.
- In the misuse table only the account that did it counts. In the innocent table any flag counts.
- "Forest score alone" is the Isolation Forest without our condition that the numbers must be far from normal.
- "Rules and numbers, no forest" is that condition without the forest. It shows what the forest itself adds.
- The limit `ML_LIMIT` = 0.62 was set on 100 other normal weeks (`tests/ml_limit.py`): only 1 in 20 normal sessions scores higher.
  LIMIT_LINE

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

## What this shows, including failures

- **ML helps with misuse spread over days or hours.** 7 changes in each of 5 hours: rules 1, together 10. 8 downloads on 4 days: rules 4, together 10.
- **The forest score alone is useless here.** It flags all 200 innocent weeks, because a long normal session looks as rare to it as 50 changes.
  A note therefore also needs numbers far from normal, by the same limits the rules use.
- **Most of the gain comes from comparing whole work sessions with other staff, not from the forest.** Without the forest the same numbers find
  142 of 150, with 114 false alarms. The forest removes 18 of those false alarms, all for work or reading at night, and costs 1 find.
- **ML alone is weak at night work and at the scripted attack** (0 to 4 of 10). The rules find those.
- **Still missed:** 30 changes on each of 4 days in 4 of 10 weeks, and 20 changes on 7 days in 4 of 10. If an account does the same on at least
  half of its other days, it counts as its habit. Without that, somebody who enters marks every day would be noted every week.
- **Still a false alarm:** 35 marks entered every day (4 of 10), and one person alone entering marks after an exam (10 of 10, also by the rules).

## The first measurement, and why there is a second one

The first run used weeks 0 to 9. ML noted an exam day on which everybody entered marks in 9 of 10 weeks, which is wrong. The rules already
ask whether colleagues were just as busy that day, so ML now asks the same. Because we had seen those weeks, the tables above use weeks 100 to
109, once, and nothing was changed afterwards. The first run also noted 2 of 10 ordinary weeks. In both, somebody really made 10 changes in one long
sitting. That was not repaired, and it can happen again.

<details><summary>Tables of the first run, weeks 0 to 9</summary>

#### Innocent work, weeks flagged of 10 (every one is a false alarm)

| Case | Rules only | ML only | Both together | Forest score alone | Numbers alone, no forest |
|---|---:|---:|---:|---:|---:|
| ordinary week | 0 | 2 | 2 | 10 | 2 |
| exam day, everyone enters 30 marks | 0 | 9 | 9 | 10 | 9 |
| exam day, 3 of 8 people enter 30 marks | 0 | 10 | 10 | 10 | 10 |
| one person enters 30 marks after an exam | 10 | 10 | 10 | 10 | 10 |
| enters 35 marks every day | 0 | 4 | 4 | 10 | 4 |
| a day with twice the work | 0 | 3 | 3 | 10 | 3 |
| 8 changes in 10 minutes | 1 | 4 | 4 | 10 | 4 |
| 3 downloads in 5 minutes | 0 | 2 | 2 | 10 | 2 |
| works 2 hours longer in the evening | 4 | 7 | 8 | 10 | 7 |
| works nearly every night | 1 | 2 | 2 | 10 | 2 |
| one evening until 23:30 before a deadline | 10 | 3 | 10 | 10 | 10 |
| results night, everyone is there | 2 | 2 | 3 | 10 | 10 |
| only looks at the marks at night | 0 | 2 | 2 | 10 | 10 |
| new device, no typing mistake | 10 | 2 | 10 | 10 | 2 |
| new device, 1 typing mistake | 10 | 2 | 10 | 10 | 2 |
| new device, 2 typing mistakes | 10 | 2 | 10 | 10 | 2 |
| new device, 3 typing mistakes | 10 | 2 | 10 | 10 | 2 |
| forgotten password, 12 tries, gives up | 10 | 2 | 10 | 10 | 2 |
| busy morning, 150 people, 1 in 4 mistypes | 0 | 2 | 2 | 10 | 2 |
| password system down, 40 people fail | 10 | 2 | 10 | 10 | 2 |
| **All cases, of 200** | **88** | **74** | **131** | **200** | **97** |

#### Misuse, weeks found of 10 (the rest are misses)

| Case | Rules only | ML only | Both together | Forest score alone | Numbers alone, no forest |
|---|---:|---:|---:|---:|---:|
| scripted attack from a phone | 10 | 3 | 10 | 5 | 10 |
| 40 changes in 4 minutes | 10 | 10 | 10 | 10 | 10 |
| 15 changes in 1 minute | 10 | 10 | 10 | 10 | 10 |
| 90 changes in 3 hours | 10 | 10 | 10 | 10 | 10 |
| 15 downloads in 2 minutes | 10 | 10 | 10 | 10 | 10 |
| 6 downloads in 40 minutes | 10 | 8 | 10 | 8 | 10 |
| login, change and download at 2 AM | 10 | 2 | 10 | 4 | 10 |
| 30 changes on 2 days | 10 | 10 | 10 | 10 | 10 |
| 30 changes on 4 days | 4 | 6 | 6 | 10 | 6 |
| 7 changes in each of 5 hours | 2 | 10 | 10 | 10 | 10 |
| 60 changes on each of 3 days | 10 | 10 | 10 | 10 | 10 |
| 8 downloads on each of 4 days | 4 | 9 | 10 | 9 | 10 |
| work at 2 AM on 3 nights | 10 | 0 | 10 | 3 | 10 |
| 7 changes every 2 hours, 5 times | 0 | 6 | 6 | 9 | 6 |
| 20 changes on each of 7 days | 0 | 3 | 3 | 10 | 3 |
| **All cases, of 150** | **110** | **107** | **135** | **128** | **135** |

("Numbers alone" is without the rules here.)

</details>
