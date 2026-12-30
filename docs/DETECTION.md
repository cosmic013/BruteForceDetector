# How the detector decides

This file explains the detection engine (`backend/detector.c`), every threshold it uses, and how
the comparison with the baseline was measured. All numbers in the examples were produced by running
the program; none were typed in by hand.

## 1. The idea in one paragraph

A traditional detector has one rule, for example "block an IP after 5 failures in 1 minute".
An attacker who waits 90 seconds between guesses never trips it. Our detector keeps **three sliding
windows per IP** at the same time (10 seconds, 10 minutes, 1 hour), remembers **which usernames**
each IP tried and **which IPs** attacked each username, and combines all of this into one
**threat score**. IPs are ranked by score in a max heap, high scores lead to a simulated ban in a
circular queue, and alerts go into a linked list.

## 2. What happens for every login event

`detector_process(detector, event, result)` does these steps, in this order:

1. **Clock.** The simulation clock becomes the event's timestamp. (An event older than the clock is
   treated as happening "now" and counted in `out_of_order_events`, because the deques need time order.)
2. **Expire bans.** Bans whose end time has passed are taken off the front of the circular queue.
3. **Find the IP record** in the hash table (create it if new).
4. **Banned IP?** Then the attempt is stopped (simulated): it is counted as a blocked attempt and
   does *not* touch the windows. Label: `Blocked`.
5. **Failed login?** Its timestamp is pushed onto the rear of all three deques; the username's
   failure count for this IP goes up; this IP is recorded in the username's table of failing IPs.
   **Successful login?** That username is removed from the IP's "failed usernames" table, and the IP
   from that username's failing-IP table ("forgiveness", see section 5).
6. **Slide the windows:** timestamps that are too old are popped from the front of each deque.
7. **Recompute the score** and update the IP's place in the max heap (`heap_set`, O(log n)).
8. **After a failure only:** check the four category rules, then ban if `score >= ban score`.
9. **Tick:** every 5 simulated seconds, quiet IPs are rescored so their scores decay.

## 3. The threat score

```
score = weight_short    x failures in the last 10 s
      + weight_medium   x failures in the last 10 min
      + weight_long     x failures in the last 1 h
      + weight_username x (distinct usernames this IP failed on - 1)
      + weight_target   x failures on a username that is under distributed attack
      + weight_recent   x (1 if the IP's last failure was less than 10 s ago, else 0)
      + weight_lookalike x (distinct lookalike usernames this IP failed on)
```

| Weight | Default | Why this size |
|---|---|---|
| `weight_short` | 8 | A burst is the strongest sign of a bot. |
| `weight_medium` | 3 | Each failure counts in all three windows, so the totals add up. |
| `weight_long` | 1.5 | Slow attacks build up points over an hour. |
| `weight_username` | 8 | Real people retry *their own* username; bots try many. |
| `weight_target` | 10 | Joining an attack on a username others are attacking is very suspicious. |
| `weight_recent` | 5 | Small bonus while an IP is active right now. |
| `weight_lookalike` | 15 | Typing `rnicrosoft` is rarely an accident; two lookalike names plus their failures reach the ban score. |

A failure is in all three windows at first, so one fresh failure is worth 8 + 3 + 1.5 + 5 = **17.5 points**.

**Decay.** Nothing is multiplied down. Old timestamps simply fall out of the front of each deque,
so the score shrinks by itself: after 10 s the short part is gone, after 10 min the medium part,
after 1 h everything. When the 1 h window becomes empty, the IP's username table and categories
are cleared (a new "activity period" starts). The heap only contains IPs with a score above 0,
and the tick only revisits those.

All seven weights can be changed on the Settings page (section "Score weights").

## 4. The five categories

Wording is cautious on purpose: an alert says "suspicious" or "possible", never "malicious".

| Category | Rule (default values) | Adjustable? |
|---|---|---|
| Fast brute-force | failures in 10 s >= **5** | yes, "Fast brute-force threshold" |
| Low-and-slow | (failures in 10 min >= **8** OR in 1 h >= **15**) AND the 10 s window is below its threshold | yes, both thresholds |
| Credential stuffing | distinct failed usernames >= **5** AND failures in 1 h >= **5** | fixed (`STUFFING_*` in detector.h) |
| Distributed attack | a username has failures from >= **5** different IPs within 1 h; every IP that failed on it >= **2** times is flagged | fixed (`DISTRIBUTED_*`) |
| Lookalike / Typosquatting | a FAILED login on a username that is a lookalike of a protected or registered name (section 4a) | yes: max edit distance, min similarity, min name length, on/off |

Two more rules:

* **Ban score:** after a failed login, `score >= 60` (default) starts a simulated ban of
  **300 s** (default). Both are adjustable.
* **Category at ban time:** sometimes the score crosses 60 *before* any rule above fires. Example:
  a fast bot that also rotates usernames reaches 71 points after 4 tries, while the fast rule needs 5.
  Then the category becomes the part of the score formula that contributed the most points
  (`flag_dominant_category`). Without this, fast bots were labelled "High threat score" instead of
  "Fast brute-force" (measured: only 6.7 % correctly categorised before the fix, 100 % after).

## 4a. Lookalike usernames (edit distance, `backend/lookalike.c`)

Teacher's example: "microsoft" is attacked as "rnicrosoft". The detector keeps a **reference set**
(a hash table): the protected names from `data/protected_usernames.txt` plus every registered
account. Every username that FAILS is checked against it:

1. **Known name?** One hash lookup: a protected or registered name is never a lookalike.
2. **Normalise** both names: lowercase, then look-alike characters become one representative
   ("skeleton"): `rn`→`m`, `vv`→`w`, `0`→`o`, `1`/`i`/`|`/`!`→`l`, `3`→`e`, `4`/`@`→`a`, `5`/`$`→`s`,
   `7`→`t`, `8`→`b`, `9`→`g`. Example: `rnicrosoft` → `mlcrosoft`, `microsoft` → `mlcrosoft`.
3. **Prune by length:** the edit distance is at least the difference in length, so references whose
   length differs by more than `max_distance` are skipped without any DP work.
4. **Levenshtein distance by dynamic programming** between the two skeletons:

   ```
   D[i][0] = i,  D[0][j] = j
   D[i][j] = min( D[i-1][j] + 1,                      delete a letter
                  D[i][j-1] + 1,                      insert a letter
                  D[i-1][j-1] + (a[i-1] != b[j-1]) )  substitute (or keep if equal)
   similarity = 1 - D[m][n] / max(m, n)
   ```
5. **Decision:** lookalike if distance <= **2**, similarity >= **75 %**, the reference has >= **4**
   letters, and the two are not just numbered accounts (`employee12` / `employee13`).
6. **Reason:** the DP table is walked back from the bottom-right cell (traceback) to find the edits:
   `'rn' looks like 'm'`, `letters swapped ('rc' for 'cr')`, `missing 'p'`, ...

| Username tried | Looks like | Distance (normalised / raw) | Similarity | Reason |
|---|---|---|---|---|
| rnicrosoft | microsoft | 0 / 2 | 100 % | 'rn' looks like 'm' |
| mircosoft | microsoft | 2 / 2 | 78 % | letters swapped ('rc' for 'cr') |
| admln | admin | 0 / 1 | 100 % | 'l' looks like 'i' |
| g00gle | google | 0 / 2 | 100 % | '0' looks like 'o' |
| alice, priya.sharma, employee13 | – | – | – | not flagged |

**Effect on the IP:** the category "Lookalike / Typosquatting" is flagged, an alert names both
usernames, the similarity and the reason, and the score gains `weight_lookalike` per *distinct*
lookalike name. One mistyped login (17.5 + 15 = 32.5 points) never blocks anybody; two different
lookalikes within a few seconds do.

**Avoiding false alarms on real users:** (1) known names are never flagged; (2) short names and
numbered siblings are skipped; (3) **typo forgiveness**: if `micorsoft` fails and then `microsoft`
logs in successfully from the same IP, that was the real user mistyping, so the lookalike name is
removed from the IP's tables and the flag is cleared (same idea as section 5); (4) registration
refuses lookalike names, so two real accounts can never be lookalikes of each other.

**Memoisation:** the result for each username is kept in a hash table (`name_checks`). A bot that
tries `rnicrosoft` 1000 times costs one DP comparison and 999 hash lookups. The memo is recomputed
when the reference set or the thresholds change (a generation counter), and harmless names are
only remembered while the memo has fewer than 50,000 entries.

**Known limit:** Levenshtein counts a swap of two neighbouring letters as 2 edits. In a 9-letter
name (`mircosoft`) that is still 78 % similar; in a 6-letter name (`googel`) it is 67 % and is not
flagged. The evaluation measures this (33 % of generated swaps caught). Damerau-Levenshtein (a swap
= 1 edit, one extra case in the DP) would fix it; it was not used because the task asked for
Levenshtein.

## 5. Why "a successful login forgives typos"

The first evaluation showed 1.54 % false alarms, and **every one** came from the simulated office
router (8 staff members sharing one public IP). Their ordinary typos on 8 different usernames looked
exactly like credential stuffing. The fix: when a username logs in successfully from an IP, that
IP has proven it knows the password, so its earlier failures *for that username* stop counting
towards "many usernames" and towards the distributed-attack table. The time windows are not changed.
Credential-stuffing bots rarely log in successfully, so they are still caught.
After the fix: 0.19 % false alarms and **no** normal IP wrongly blocked.

## 6. Worked example (real output)

`6.6.6.6` is a fast bot trying a different common username every 2 s. `10.0.0.5` is a person who
makes two typos and then logs in. Default settings. Times are seconds from the start.

```
t=0    6.6.6.6   admin  FAILED  short=1 medium=1 long=1 users=1 score=17.5  Failed login
t=2    6.6.6.6   root   FAILED  short=2 medium=2 long=2 users=2 score=38.0  Failed login
t=4    6.6.6.6   admin  FAILED  short=3 medium=3 long=3 users=2 score=50.5  Failed login
t=6    6.6.6.6   test   FAILED  short=4 medium=4 long=4 users=3 score=71.0  Blocked now
t=8    6.6.6.6   admin  FAILED  (stopped, windows unchanged)    score=71.0  Blocked
t=10   6.6.6.6   root   FAILED  (stopped)                       score=71.0  Blocked
t=15   10.0.0.5  alice  FAILED  short=1 medium=1 long=1 users=1 score=17.5  Failed login
t=21   10.0.0.5  alice  FAILED  short=2 medium=2 long=2 users=1 score=30.0  Failed login
t=27   10.0.0.5  alice  SUCCESS short=1 medium=2 long=2 users=0 score=22.0  Normal
```

Check the arithmetic for t=6: 8x4 + 3x4 + 1.5x4 + 8x(3-1) + 0 + 5 = 32 + 12 + 6 + 16 + 5 = **71**.
For t=27: the short window lost the failure from t=15 (older than 10 s); the success removed
"alice" from the usernames table; the last failure (t=21) is 6 s ago, so the recent bonus applies:
8x1 + 3x2 + 1.5x2 + 5 = **22**.

Alerts produced (newest first): `#3 Unblocked` (the ban expired at t=306), `#2 Blocked` (300 s,
score 71.0, Fast brute-force), `#1 Fast brute-force: 4 failures in 10 s`.

## 7. Bans and the circular queue

* Every ban uses the **same** duration, so the ban that started first ends first, and expiry is
  "dequeue from the front while expired": O(1) per ban.
* `cq_enqueue` **refuses** an entry that would end before the entry at the rear (`CQ_OUT_OF_ORDER`),
  so the queue can never become unsorted.
* **Changing the ban duration** applies to new bans only. If it is made *shorter*, a new ban could
  end before an older one. To keep the order, the new ban is extended to end together with the
  newest older ban: it is never shortened, and nothing expires out of order. (Test:
  `test_shorter_duration_keeps_order` in `tests/test_detector.c`.)
* **Manual unblock** marks the queue entry inactive (lazy deletion); it is skipped when it reaches
  the front. Unblocking also clears that IP's windows, so it gets a fresh start.
* Expiry uses the **simulation clock**, never the wall clock, so every run can be repeated exactly.

## 7a. Live mode (real logins)

Real logins (docs/AUTH.md) use exactly this engine. The only difference is the clock: in live mode
it is the computer's local time, moved forward every 100 ms, so bans end in real time. A banned IP
is refused by the login server before its password is checked; the attempt is still passed to
`detector_process`, which counts it as a blocked attempt (step 4 of section 2).

## 8. How the comparison was measured (`backend/evaluation.c`)

**Accuracy.** For each attack type and each of 5 seeds, the simulator generates one stream: normal
background traffic (25 users with their own IP plus one shared office IP with 8 users) and the
attack. Both detectors read exactly the same events. Only afterwards are the ground-truth labels
(kept in a separate array the detectors never see) used to count results per IP:

* *Detected* (proposed) = the IP got any category alert or a ban.
  *Detected* (baseline) = the IP was banned (the baseline can do nothing else).
* *Right category* = the proposed detector gave the matching category.
* *False alarm rate* = normal IPs detected / normal IPs.

Attack sizes vary with the seed (`config_for`): fast, low-and-slow and stuffing use 3-6 attacker
IPs, distributed 12-24 IPs, lookalike 3-6 IPs (target: a random protected name), with normal
background traffic of 20-45 users plus the shared office IP.

**Speed.** A mixed scenario with 150 normal users is repeated (shifted in time) to 300,000 events,
and each detector processes them once, timed with `platform_seconds()` (QueryPerformanceCounter on
Windows, a monotonic clock on Linux).

**Lookalike names.** Separately, every protected name is turned into 4 variants per technique by the
simulator (look-alike characters, swapped letters, missing letter, extra letter, changed letter), and
6,000 ordinary usernames are built from common first and last names (`priya.sharma`, `rgupta`,
`rahul42`, ...). Both sets go through `lk_check`.

**Results** (`detector --evaluate`, default settings, seed 1000, 5 seeds per type; measured on the
Linux build machine with `-O2`. Speed will differ on your laptop; the detection numbers are identical
because the simulator is seeded):

| Attack type | Attacker IPs | Proposed: detected | Right category | Blocked | Baseline: detected |
|---|---|---|---|---|---|
| Fast brute-force | 23 | 100 % | 87.0 % | 100 % | 100 % |
| Low-and-slow | 23 | 91.3 % | 17.4 % | 87.0 % | 0 % |
| Credential stuffing | 20 | 100 % | 100 % | 100 % | 0 % |
| Distributed attack | 84 | 100 % | 100 % | 81.0 % | 0 % |
| Lookalike / Typosquatting | 21 | 100 % | 100 % | 100 % | 0 % |

| Measure | Proposed | Baseline |
|---|---|---|
| False alarms on 785 normal IPs | 0.13 % (1 IP flagged, 0 blocked) | 0 % |
| Mean time to detect: fast / low-and-slow | 4 s / 334 s | 6 s / never |
| stuffing / distributed / lookalike | 124 s / 122 s / 9 s | never |
| Speed (300,000 events) | about 600,000 events/s | about 32,700,000 events/s |

| Lookalike technique | Variants | Detected | Right target |
|---|---|---|---|
| Look-alike characters (`g00gle`) | 59 | 100 % | 100 % |
| Swapped letters (`mircosoft`) | 60 | 33.3 % | 33.3 % |
| Missing letter (`suport`) | 60 | 100 % | 100 % |
| Extra letter (`admiin`) | 60 | 100 % | 100 % |
| Changed letter (`gitbub`) | 60 | 100 % | 100 % |
| Ordinary usernames | 6,000 | 0 flagged | – |

About 1,000,000 username checks per second against the 15 protected names.

**Reading these results honestly**

* These are results on *our own simulated attacks*, whose shapes we designed. Real attackers vary
  more. The point is the *difference*: the single-window rule cannot see four of the five types.
* **Correction to the earlier version of this file.** It reported 100 % for every row and 0.19 %
  false alarms. Re-running `detector --evaluate` on the unchanged detection code gives the numbers
  above for the four original types (the new lookalike code is not involved: the original program
  prints the same values). Why the two rows are lower:
  * *Low-and-slow, right category 17.4 %:* the evaluation gives 3-6 slow attackers the same target
    username. Once 5 of them fail on it, the distributed-attack rule fires first and they are banned
    before the 15-in-an-hour slow rule is reached. They are caught, but under the other name.
    (Checked: of the 23 slow IPs, 17 were labelled distributed, 4 low-and-slow, 2 nothing.)
  * *Low-and-slow, detected 91.3 %:* the 2 missed IPs failed 14 times each, 1-2.5 minutes apart:
    one fewer than the 15-in-an-hour threshold and never 8 in 10 minutes. The thresholds are set
    there on purpose, so that people with a few typos are not blocked.
  * *Fast brute-force, right category 87 %:* the same effect: 3 of the 23 fast bots share their
    target username with other attacker IPs and are labelled "distributed attack" first.
* The one false alarm is the shared office IP (8 people behind one address). It was not blocked.
* Lookalike swaps are the known Levenshtein limit (section 4a).
* The baseline is about 50 times faster because it does much less per event. Even so, ~600,000
  events per second is far more than a login system produces.

## 9. Limitations (say these in the viva before someone else does)

* Real logins are only those made through AuthShield's own login API (docs/AUTH.md). Other programs'
  logins (Windows, SSH, a web shop) are not watched; their logs can be replayed as CSV.
* Blocking is enforced by AuthShield's own server; no firewall rule is created.
* IPv4 addresses only (the parser rejects other formats and counts them as malformed).
* IP-based: an attacker with thousands of IPs, each trying once, would look like normal users.
* Weights and thresholds were chosen by hand and checked on simulated data, not learned from real attacks.
* The ban queue has a fixed capacity (4096); if it were ever full, new bans are counted in
  `bans_dropped` instead of being applied.
