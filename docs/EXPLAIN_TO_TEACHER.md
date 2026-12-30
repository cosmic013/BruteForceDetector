# How to explain this project (one page)

**In one sentence:** AuthShield watches every login, keeps recent failures of each IP in sliding
windows, gives each IP a threat score, and refuses logins from IPs whose score is too high.

## Follow one failed login through the code

| Step | What happens | Data structure | Where |
|---|---|---|---|
| 1 | Is this IP already blocked? Then refuse it, without checking the password | Hash table | `app_auth_login` in `app.c` |
| 2 | Check the password (salted Argon2id hash) | Hash table of accounts | `auth_verify` in `auth.c` |
| 3 | Add the time to the 10 s, 10 min and 1 h windows, drop old times | 3 deques, O(1) amortized | `detector_process`, `slide_windows` |
| 4 | Does the username imitate a real one (`rnicrosoft`)? | Edit distance, dynamic programming | `check_username`, `lk_check` in `lookalike.c` |
| 5 | Calculate the threat score | - | `score_parts`, `compute_score` |
| 6 | Move the IP to its new rank | Max heap, O(log n) | `store_score` -> `heap_set` |
| 7 | Which attack type is it? Add an alert | Linked list, O(1) at the head | `check_categories`, `flag_category` |
| 8 | Score >= 60? Start a ban | Circular queue, O(1) | `start_ban` -> `cq_enqueue` |

The simulator sends its events through steps 3 to 8. Undo in Settings uses a **stack**; the simulator
sorts its events with **merge sort**.

## The score has five parts, one per attack type (`score_parts`)

| Part | Formula | Attack type it points to |
|---|---|---|
| 0 | 8 x failures in 10 s, + 5 if one is recent | Fast brute-force |
| 1 | 3 x failures in 10 min + 1.5 x failures in 1 h | Low-and-slow |
| 2 | 8 x (different usernames - 1) | Credential stuffing |
| 3 | 10 x failures on a username that many IPs attack | Distributed attack |
| 4 | 15 x lookalike usernames tried | Lookalike / typosquatting |

Example: 4 quick failures on one username = (8x4 + 5) + (3x4 + 1.5x4) = 37 + 18 = 55, not blocked.
The 5th gives (8x5 + 5) + (3x5 + 1.5x5) = 45 + 22.5 = 67.5, which is over 60: **blocked**.

## Where the 3D simulations are

Start one first: Attack simulator page, **All attacks**, speed 60x. Each 3D panel appears when there is
data to show. Drag with the mouse to turn it.

| Page | What you see | What to say |
|---|---|---|
| **Attack simulator**, under Run status | Balls are IPs, small balls are login attempts. Red ones turn back at the shield. | "Every packet is a real event from the C program." |
| **Threat intelligence**, under the top 10 | The max heap as a tree, with array index and score | "Parent of i is (i-1)/2. The root is the most dangerous IP." |
| **Blocked IPs**, under the table | The bans as a ring; blocks sink as time runs out | "The front ends first, so removing it is O(1)." |

All three are in `frontend/js/sim3d.js`, without a library. `project()` turns a point with sin/cos and
divides by its distance; far shapes are painted first. The ring shows at least 12 slots for
readability; the real queue in C has 4096.

## Five-minute demo (start with `.\run.bat --dev`)

1. Attack simulator: **All attacks**, speed 60x, Start. Show the 3D attack, the 3D heap and the 3D ring.
2. Live login: create an account, then sign in with a wrong password 5 times quickly from the
   simulated IP 203.0.113.9. It gets blocked, and even the right password is refused.
3. Blocked IPs: press **Unblock**. The IP can sign in again.
4. Threat intelligence: check `rnicrosoft` in the Edit distance explorer and show the DP table.
5. Performance: **Run evaluation**. The simple rule misses four of the five attack types.

## Likely questions

* **Why three windows?** One short window misses an attacker who waits two minutes between tries.
* **Why a heap and not a sorted array?** An update costs O(log n) instead of O(n).
* **How do you find an IP inside the heap?** A hash table stores its array index.
* **What does edit distance mean?** The fewest single-letter changes that turn one name into another.
* **Are passwords stored?** No, only salted Argon2id hashes.
* **Does JavaScript detect anything?** No. It only displays the JSON answer of the C program.
* **Is everything detected?** No: low-and-slow is 91.3 % with the default seed; the other four are 100 %,
  on our own simulated attacks. Real attackers vary more.

More questions for each structure: `docs/DATA_STRUCTURES.md`. All rules: `docs/DETECTION.md`.
Login security: `docs/AUTH.md`.
