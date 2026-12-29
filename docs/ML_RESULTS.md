# Hybrid scoring: does ML help?

**Short answer: yes, as a quiet second opinion next to the rules, not on its own.** On 10 fresh random weeks, rules and ML together
found misuse in 135 of 150 weeks, rules alone in 107. The price is 2 more false alarms in 200 innocent weeks (90 instead of 88).
Those are quiet "Worth a look" notes. The verdict never changes.

All of this is synthetic data from our own generator. A real school will differ. Ten weeks are few: 1 or 2 weeks more or less mean nothing.

## How it was measured

- Rules only: any action the fixed rules flag. ML only: a work session that would get a note or an "ML agrees". Both: either of them.
- In the misuse table only the account that did it counts. In the innocent table any flag counts.
- "Forest score alone" is the Isolation Forest without our condition that the numbers must be far from normal.
- "Rules and numbers, no forest" is that condition without the forest. It shows what the forest itself adds.
- The limit `ML_LIMIT` = 0.62 was set on 100 other normal weeks (`tests/ml_limit.py`): only 1 in 20 normal sessions scores higher.
  1 of those 100 normal weeks gets a note.
- Time for one investigation on our laptop, middle of 7 runs: 0.3 to 0.5 seconds without ML, 1.1 to 1.4 with it. ML adds about 0.8 seconds.
  Loading scikit-learn takes about 2 seconds more, once (12 the very first time). The engine does that in the background when it starts.

<!-- tables, written by tests/ml_results.py -->

### Innocent work, weeks flagged of 10 (every one is a false alarm)

| Case | Rules only | ML only | Both together | Forest score alone | Rules and numbers, no forest |
|---|---:|---:|---:|---:|---:|
| ordinary week | 0 | 0 | 0 | 10 | 0 |
| exam day, everyone enters 30 marks | 0 | 0 | 0 | 10 | 0 |
| exam day, 3 of 8 people enter 30 marks | 0 | 0 | 0 | 10 | 0 |
| one person enters 30 marks after an exam | 10 | 10 | 10 | 10 | 10 |
| enters 35 marks every day | 0 | 0 | 0 | 10 | 0 |
| a day with twice the work | 0 | 0 | 0 | 10 | 0 |
| 8 changes in 10 minutes | 0 | 2 | 2 | 10 | 2 |
| 3 downloads in 5 minutes | 0 | 0 | 0 | 10 | 0 |
| works 2 hours longer in the evening | 7 | 4 | 7 | 10 | 7 |
| works nearly every night | 0 | 0 | 0 | 10 | 0 |
| one evening until 23:30 before a deadline | 10 | 2 | 10 | 10 | 10 |
| results night, everyone is there | 1 | 0 | 1 | 10 | 1 |
| only looks at the marks at night | 0 | 0 | 0 | 10 | 10 |
| new device, no typing mistake | 10 | 0 | 10 | 10 | 10 |
| new device, 1 typing mistake | 10 | 0 | 10 | 10 | 10 |
| new device, 2 typing mistakes | 10 | 0 | 10 | 10 | 10 |
| new device, 3 typing mistakes | 10 | 0 | 10 | 10 | 10 |
| forgotten password, 12 tries, gives up | 10 | 0 | 10 | 10 | 10 |
| busy morning, 150 people, 1 in 4 mistypes | 0 | 0 | 0 | 10 | 0 |
| password system down, 40 people fail | 10 | 0 | 10 | 10 | 10 |
| **All cases, of 200** | **88** | **18** | **90** | **200** | **100** |

### Misuse, weeks found of 10 (the rest are misses)

| Case | Rules only | ML only | Both together | Forest score alone | Rules and numbers, no forest |
|---|---:|---:|---:|---:|---:|
| scripted attack from a phone | 10 | 2 | 10 | 8 | 10 |
| 40 changes in 4 minutes | 10 | 10 | 10 | 10 | 10 |
| 15 changes in 1 minute | 10 | 10 | 10 | 10 | 10 |
| 90 changes in 3 hours | 10 | 10 | 10 | 10 | 10 |
| 15 downloads in 2 minutes | 10 | 10 | 10 | 10 | 10 |
| 6 downloads in 40 minutes | 10 | 8 | 10 | 9 | 10 |
| login, change and download at 2 AM | 10 | 4 | 10 | 6 | 10 |
| 30 changes on 2 days | 10 | 10 | 10 | 10 | 10 |
| 30 changes on 4 days | 3 | 9 | 9 | 10 | 9 |
| 7 changes in each of 5 hours | 1 | 10 | 10 | 10 | 10 |
| 60 changes on each of 3 days | 10 | 10 | 10 | 10 | 10 |
| 8 downloads on each of 4 days | 3 | 9 | 9 | 10 | 9 |
| work at 2 AM on 3 nights | 10 | 3 | 10 | 5 | 10 |
| 7 changes every 2 hours, 5 times | 0 | 7 | 7 | 8 | 7 |
| 20 changes on each of 7 days | 0 | 0 | 0 | 10 | 0 |
| **All cases, of 150** | **107** | **112** | **135** | **136** | **135** |

<!-- end of tables -->

## What this shows, including failures

- **ML helps with misuse spread over days or hours.** 30 changes on 4 days: rules 3, together 9. 7 changes in each of 5 hours: rules 1, together 10.
- **The forest score alone is useless here.** It flags all 200 innocent weeks, because a long normal session looks as rare to it as 50 changes.
  A note therefore also needs numbers far from normal, by the same limits the rules use.
- **Most of the gain comes from comparing whole work sessions with other staff, not from the forest.** Without the forest, the same numbers find
  the same 135. What the forest does is remove 10 of 100 false alarms, all for somebody who only looks at the marks at night.
- **ML alone is weak at night work and at the scripted attack** (2 to 4 of 10). The rules find those.
- **Always missed: 20 changes on each of 7 days.** What an account does on most of its other days counts as its habit. Otherwise somebody
  who enters marks every day would be noted every week. "7 changes every 2 hours" is missed in 3 of 10 weeks.
- **Still a false alarm:** one person alone entering marks after an exam (10 of 10, also by the rules), and 8 changes in 10 minutes (2 of 10).

## Earlier measurements, and what they changed

Each time we changed something, we measured again on weeks we had not seen.

1. **Weeks 0 to 9.** ML noted an exam day on which everybody entered marks in 9 of 10 weeks. The rules already ask whether two colleagues were
   just as busy that day, so ML now asks the same. It also noted 2 of 10 ordinary weeks, where somebody really made 10 changes
   in one long sitting. That was not repaired, and it can happen again.
2. **Weeks 100 to 109.** Better numbers (141 of 150, 96 of 200), but we then saw a wrong sentence on screen: "the same on 0 of 6 other days", when it
   was 3 of 6. One ordinary download that day broke the comparison. Now only what stands out is compared. With the right count, an account that
   does the same on exactly half of its other days would have been called a habit, so a habit now means more than half. This choice
   helps "30 changes on 4 days", so read that row with care.
3. **Weeks 200 to 209.** The tables above. Nothing was changed afterwards.

<details><summary>Tables of weeks 0 to 9</summary>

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

<details><summary>Tables of weeks 100 to 109</summary>

#### Innocent work, weeks flagged of 10 (every one is a false alarm)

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

#### Misuse, weeks found of 10 (the rest are misses)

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

</details>
