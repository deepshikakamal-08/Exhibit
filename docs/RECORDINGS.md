# Test on 389 public attack recordings

Each recording holds the logs of one attack technique, made in a lab by security researchers. Together they have 731,497 lines.
The team ran them on 30 December 2026 in a separate Linux workspace, because some contain the text of real attack scripts. The recordings are not in this repository.

| Set | Source | Recordings | Lines | Signs of the attack found |
|---|---|---|---|---|
| Practice | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), commit `d9d40ef` | 70 | 492,550 | 60 |
| Second set | the same library | 42 | 201,590 | 36 |
| **Unseen** | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), commit `4ceed2f` | 277 | 37,357 | **138** |

**138 of 277 is the fair number.** Nobody on the team had opened those recordings, and they were scored once, on `f83651f`. A repeat on the final code `9016ebd` gave the same count.
The first two rows are on the final code. We looked at their misses to improve it, so they are not a test any more.

## With the weaker leads
Later the same day, 974 public Sigma rules of level medium were added as a separate list of weaker leads (code `3fe4e0e`). They never change the assessment.
In the 277 recordings the main findings stay at 138. Another 49 now show at least one weaker lead, so **187 of 277** show something to look at.
This is not a new unseen test: we had looked at why recordings were missed before we added the list. The rules themselves are public and were not changed.

112 of the 139 recordings that the main findings miss are cut-outs of 10 lines or fewer, and 22 hold only logs that Exhibit A does not read.

## How the second set got better
It was kept locked until the Sigma rules were finished, and run once then.

| Code | Found, of 42 |
|---|---|
| Our own rules only | 3 |
| With 1,158 public Sigma rules (`3433a39`), the one locked run | 25 |
| With chains, logging changes and remote service control (`f83651f`) | 36 |

## How it was counted
- A recording counts if at least one finding points to something in the attack
- "A log was cleared" does not count, because the lab clears the logs before it records. It counts in the unseen set only if clearing is the attack, going by the file name
- A chain of programs alone does not count, because normal programs start each other too
- The lab's own remote desktop login does not count
- The rules for counting were written before the second and the unseen set were opened. The rule about chains was added before the unseen run

## What this does not show
- "Found" means a lead that a person should look at. It does not mean that the whole attack was explained
- Some Sigma rules were written by people who know these libraries, so the test is not fully independent
- **False alarms on normal Windows computers were not measured.** These recordings are nearly all attacks
- One recording of the first library was too big for this test and is not in the table. One file of the second library was used to check the format and is not counted
