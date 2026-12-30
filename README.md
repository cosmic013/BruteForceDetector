# AuthShield: brute-force detection and real login protection
### Multi-window deques, priority queues and edit distance (Data Structures Engineering Lab)

AuthShield watches login attempts and stops attacks that a simple "5 failures in 1 minute" rule
misses: fast brute-force, low-and-slow attacks, credential stuffing, distributed attacks on one
username, and **lookalike usernames** such as `rnicrosoft` for `microsoft`.

It has two sources of login events, both handled by the same C detection engine:
* **Real logins.** A built-in authentication server: register, sign in, and get blocked for real
  (the server refuses the IP) when the threat score reaches the ban score.
* **Simulation and replay.** A seeded attack simulator and CSV log replay, for the evaluation.

* Backend: **C11**, every data structure written by hand (deque, hash table, max heap, circular
  queue, linked list, stack, dynamic programming). Passwords use **Argon2id** from its official
  reference code (bundled, nothing to install).
* The same C program serves a dark dashboard on **127.0.0.1 only**. The JavaScript never detects
  or blocks anything; it shows what C computed.
* Blocking is done by AuthShield itself (its own login refuses the IP). No firewall rule is ever
  changed and no admin rights are needed.

---

## Run it on Windows 10/11 (PowerShell)

**1. Install the compiler (once).**
1. Download and install MSYS2 from https://www.msys2.org (keep the default folder `C:\msys64`).
2. Open **"MSYS2 UCRT64"** from the Start menu and run:
   ```
   pacman -S mingw-w64-ucrt-x86_64-gcc
   ```
3. Add `C:\msys64\ucrt64\bin` to your PATH: Start, type "environment variables",
   "Edit the system environment variables", Environment Variables, select `Path` (user), Edit, New,
   paste `C:\msys64\ucrt64\bin`, OK.
4. Open a **new** PowerShell window and check: `gcc --version`

No other dependency is needed: Argon2id is compiled from `backend\third_party\argon2`, and the two
Windows libraries it links (`ws2_32` for sockets, `bcrypt` for secure random numbers) are part of
Windows.

**2. Build and test.** Unzip the project, open PowerShell in the `BruteForceDetector` folder, then:
```powershell
.\build.bat         # builds detector.exe and the 14 test programs; stops on the first error
.\run_tests.bat     # runs all tests; must end with "ALL UNIT TESTS PASSED"
```

**3. Run.** There is no separate frontend to start: `detector.exe` serves it.
```powershell
.\run.bat --dev     # for the demonstration (allows a simulated client IP on the Live login page)
.\run.bat           # normal mode (the real client IP is always used)
```
Open the address it prints, normally **http://localhost:8080** (if 8080 is busy it uses 8081, ...).
Keep the window open; press **Ctrl+C** in it to stop. Accounts are saved in `data\users.db` and are
still there after a restart.

Other options: `.\run.bat --evaluate` prints the evaluation table, `.\run.bat --make-sample`
regenerates `data\sample_auth.log`, `.\run.bat --port 9000` uses another port.

### If the page looks broken or empty
* **Unstyled page, broken logo, huge black shapes:** `index.html` was opened by itself (often by
  double-clicking it inside the ZIP). Extract the whole ZIP, run `.\run.bat`, and type
  `http://localhost:8080` into the address bar.
* **"Cannot reach detector.exe":** the `run.bat` window was closed or stopped; start it again.
* **"The account could not be saved":** the `data` folder is not writable (for example inside the ZIP).

---

## 3D simulations

They appear once there is data to show; drag to turn them. No library is used (`frontend/js/sim3d.js`).
* **Attack simulator:** login attempts flying to the server; blocked ones turn back at the shield.
* **Threat intelligence:** the max heap as a tree, in its real array order.
* **Blocked IPs:** the circular queue as a ring; a block sinks as its ban runs out.

Presenting the project? Read `docs/EXPLAIN_TO_TEACHER.md` first.

---

## Demonstration (about 5 minutes)

Start with `.\run.bat --dev` and open http://localhost:8080.

1. **Live login, Create account.** Register `demo` with password `Demo-pass-1`. Try registering
   `dem0` or `rnicrosoft`: refused as lookalikes of an existing or protected name.
2. **Sign in** with the correct password: green "Signed in as demo", HTTP 200, a session cookie.
3. In the dev box click **203.0.113.9** (a simulated attacker IP, clearly marked "dev mode").
   Sign in with wrong passwords, quickly one after another. The threat meter climbs
   17.5, 30, 42.5, 55 and the 5th failure crosses the ban line (60). (Typed slowly it takes more
   failures, about 11 at one every 15 s: the 10-second window has emptied in between.)
4. **Live monitoring:** every attempt is there, labelled by the detector.
5. **Threat intelligence:** 203.0.113.9 at the top of the heap, with its three windows.
6. **Blocked IPs:** 203.0.113.9 with "Fast brute-force" and a countdown.
7. Sign in again, **even with the correct password**: "Blocked by AuthShield", HTTP 429. The
   password was not even checked. Click **Random IP** and sign in: works (only the attacker is blocked).
8. **Lookalike:** click **Try "rnicrosoft"**, type any password, sign in. Threat intelligence,
   "Lookalike usernames": `rnicrosoft` looks like `microsoft`, 100 %, reason `'rn' looks like 'm'`.
   In the **Edit distance explorer** check `mircosoft`, `admln`, `g00gle` and show the DP table.
9. **Blocked IPs, Unblock** 203.0.113.9: it can sign in again at once.
10. **Performance, Run evaluation:** multi-window vs baseline on all five attack types, the
    lookalike accuracy table, and the live data-structure statistics.

Without `--dev` the same works from your real IP (127.0.0.1): five wrong passwords block your own
computer for 5 minutes (or press Unblock on the Blocked IPs page).

---

## Results (measured, not typed in)

From `detector --evaluate`, default settings, seed 1000, 5 seeds per attack type. Full method and
an honest discussion of every row: `docs/DETECTION.md`, section 8.

| Attack type | Multi-window detector | Right category | Baseline (5 failures / 60 s) |
|---|---|---|---|
| Fast brute-force | 100 % (4 s on average) | 87 % | 100 % (6 s) |
| Low-and-slow | 91.3 % (about 6 min) | 17 % * | 0 % |
| Credential stuffing | 100 % (about 2 min) | 100 % | 0 % |
| Distributed attack | 100 % (about 2 min) | 100 % | 0 % |
| Lookalike / typosquatting | 100 % (9 s) | 100 % | 0 % |
| False alarms on 785 normal IPs | 0.13 % (one shared office IP flagged, never blocked) | | 0 % |
| Speed | about 600,000 events/s | | about 32 million events/s |

\* Most slow attackers in the test share one target username, so they are caught by the
distributed-attack rule first. **Note:** the previous README showed 100 % in every row and 0.19 %
false alarms; the unchanged detection code does not reproduce those numbers, so they were replaced.

| Lookalike usernames (15 protected names) | Variants | Detected |
|---|---|---|
| Look-alike characters (`g00gle`, `rnicrosoft`) | 59 | 100 % |
| Swapped letters (`mircosoft`) | 60 | 33 % (Levenshtein counts a swap as 2 edits) |
| Missing / extra / changed letter | 180 | 100 % |
| Ordinary usernames (`priya.sharma`, `rahul42`, ...) | 6,000 | 0 flagged |

These are results on **our own simulated attacks**; real attackers vary more.

---

## How it works (short)

For every IP the detector keeps **three deques** of failed-login timestamps: 10 seconds, 10 minutes
and 1 hour. **Hash tables** find each IP's record and track usernames per IP and IPs per username.
A weighted **threat score** combines the windows, distinct usernames, attacks on a shared target,
recent activity and **lookalike usernames** (found with **Levenshtein edit distance by dynamic
programming** against protected and registered names). A **max heap** ranks IPs by score; at the ban
score an IP enters a **circular queue** of bans and the login server refuses it; alerts go into a
**linked list**; a **stack** keeps old settings for Undo. User accounts and sessions are two more
hash tables.

* Detection rules, formula, lookalike check, results: `docs/DETECTION.md`
* Authentication server, API, security decisions: `docs/AUTH.md`
* Every data structure, complexity, viva questions and answers: `docs/DATA_STRUCTURES.md`

### Complexity at a glance

| Structure | Main operations | Time |
|---|---|---|
| Deque (circular array) | push rear / pop front / peek | O(1) amortized / O(1) / O(1) |
| Hash table (chaining, resize at 75 %) | put / get / remove | O(1) average, O(n) worst |
| Max heap + index map | insert or update / extract max / top-k | O(log n) / O(log n) / O(n + k log n) |
| Circular queue | enqueue / dequeue / unblock | O(1) / O(1) / O(n) |
| Linked list (capped at 200) | add newest / get i-th | O(1) + trim / O(i) |
| Stack (20 entries) | push / pop | O(1) |
| Edit distance (DP table) | one pair of names, lengths m, n <= 32 | O(m·n) time and space |
| One login event, whole pipeline | | O(log n) + one DP check per new username |

---

## Project structure

```
BruteForceDetector/
  backend/
    deque.c/.h           circular-array deque (time windows)
    hashtable.c/.h       hash table with separate chaining
    heap.c/.h            max heap + IP-to-index map (ranking)
    circular_queue.c/.h  bans in expiry order
    linkedlist.c/.h      recent alerts, newest first
    stack.c/.h           settings history for Undo
    settings.h           the adjustable values (incl. lookalike thresholds)
    parser.c/.h          CSV parser, portable date conversion, event array
    detector.c/.h        detection engine: windows, score, categories, bans, lookalike integration
    lookalike.c/.h       NEW: Levenshtein edit distance (DP), normalisation, traceback, reference set
    auth.c/.h            NEW: user accounts, Argon2id hashing, users.db, sessions
    simulator.c/.h       seeded attack generator (incl. lookalike variants), merge sort, ground truth
    baseline.c/.h        single-rule detector for comparison
    evaluation.c/.h      accuracy and speed comparison, lookalike accuracy
    platform.c/.h        clocks, secure random bytes, atomic file replace (Windows + POSIX)
    json.c/.h            string builder, JSON escaping, form decoding
    app.c/.h             simulation clock, replay, LIVE mode, login/registration workflow
    api.c/.h             JSON API (/api/...), incl. /api/auth/*
    server.c/.h          HTTP server: Winsock on Windows, POSIX sockets elsewhere
    main.c               entry point and main loop (--dev, --port, --evaluate, --make-sample)
    third_party/argon2/  Argon2id reference code (CC0 / Apache-2.0), see its README.md
  frontend/              index.html, css/style.css, js/app.js, js/sim3d.js (3D views), assets/
  data/sample_auth.log   SAMPLE DATA (simulated), includes 2 deliberately broken lines
  data/protected_usernames.txt   names whose lookalikes are flagged (editable, or use the dashboard)
  data/users.db          created on the first registration (salted Argon2id hashes, no passwords)
  tests/                 14 C test programs + api_smoke.ps1
  docs/                  EXPLAIN_TO_TEACHER.md, DETECTION.md, DATA_STRUCTURES.md, AUTH.md, WINDOWS_UPDATE.md
  build.bat run.bat run_tests.bat Makefile HANDOFF.md
```

**Log format** (one event per line; blank lines and `#` comments are ignored; bad lines are
skipped and counted):
```
2026-11-20 12:30:15,192.168.1.10,admin,FAILED
```

### The main loop (no threads)
```
forever:
    wait up to 100 ms for one browser request (select) and answer it completely
    replay: advance the simulation clock and feed due events to the detector
    live:   move the clock to real time (bans end, sessions expire)
```
One thread means two requests can never change the detector or the account table at the same
time, so no locks are needed (docs/AUTH.md, "Concurrency").

### HTTP API
| Request | Effect |
|---|---|
| `POST /api/auth/register` `username, password[, client_ip]` | create an account (201 / 400 / 409 / 429) |
| `POST /api/auth/login` `username, password[, client_ip]` | sign in (200 + cookie / 401 / 429 + Retry-After / 400) |
| `POST /api/auth/logout`, `GET /api/auth/me` | end the session / who is signed in |
| `GET /api/ip?ip=1.2.3.4` | one IP's detector record |
| `POST /api/lookalike/check` `name[, target][, mode=raw]` | edit distance, reason and the DP table |
| `POST /api/lookalike/protect` / `unprotect` `name` | edit the protected names |
| `GET /api/state` | everything the dashboard shows (JSON) |
| `POST /api/start`, `/pause`, `/reset`, `/clear` | control the replay; clear the live table |
| `POST /api/speed` `speed=60` | simulated seconds per real second |
| `POST /api/simulate` `type=fast&attempts=60&ips=1&username=admin&users=25&seed=7` | type: normal, fast, slow, stuffing, distributed, lookalike, mixed |
| `POST /api/load_sample`, `POST /api/upload?name=x.csv` | replay the sample log / an uploaded CSV (max 4 MB) |
| `POST /api/settings` `short=5&...&lk_distance=2&lk_similarity=75&w_lookalike=15` | change settings (old ones go on the Undo stack) |
| `POST /api/settings/undo`, `/api/settings/defaults` | undo / restore defaults |
| `POST /api/unblock` `ip=1.2.3.4` | manual unblock (in live mode the IP may log in again at once) |
| `POST /api/evaluate` `seeds=5&events=300000` | run the comparison |

Auth POSTs need the header `X-Requested-With: AuthShield` (protection against cross-site request
forgery). Full reference with all answers: `docs/AUTH.md`.

---

## Tests

| Program | Checks | What it covers |
|---|---|---|
| test_deque | 130 | push/pop, wrap-around, growth, window helper |
| test_hashtable | 5038 | insert/search/delete, collisions, resize with 5000 keys |
| test_heap | 38 | ordering, updates up and down, remove, top-k, 20,000 random operations |
| test_circular_queue | 20056 | full/empty, wrap-around, order rule, lazy deletion, batches, random model test |
| test_linkedlist | 66 | newest first, cap, ids, edge cases |
| test_stack | 16 | LIFO, full stack drops the oldest |
| test_parser | 51 | dates (400-year round trip, leap years), valid/invalid lines, files |
| test_detector | 65 | each attack type, ban expiry, shortened duration, unblock, decay |
| test_simulator | 51 | reproducibility, sorting, labels, CSV round trip, detector on each scenario, lookalike variants |
| test_evaluation | 36 | baseline rule; evaluation counts consistent and reproducible; lookalike accuracy |
| test_api | 46 | every original API route, validation, settings/undo, upload, evaluation |
| test_server | 24 | real HTTP over a 127.0.0.1 socket: files, API, broken requests, real login with cookie, 401/429 + Retry-After, security headers |
| test_lookalike | 93 | edit distance (textbook values, DP table, triangle inequality), normalisation, the teacher's 4 examples, no false alarms, thresholds, detector integration, memo, typo forgiveness |
| test_auth | 138 | Argon2id official test vector, user store, salts, file reload with broken lines, sessions (timeouts, digests), full login workflow: register, 200/401/429, blocked IP rejected before the password check, ban expiry, unblock, no username enumeration, dev mode on/off, CSRF, logout, restart persistence |

**25,848 checks in total, 0 failures** on Linux (GCC 13), with no compiler warnings under
`-std=c11 -Wall -Wextra -pedantic`, and no errors or leaks under AddressSanitizer, UBSan and
LeakSanitizer. The running server was also run under AddressSanitizer with 300 random and broken
requests to the auth and lookalike routes, then restarted to check that accounts persist.

---

## Honest status: what is verified and what is not

| Item | Status |
|---|---|
| All C code compiles and all 14 tests pass on Linux, clean under sanitizers | **verified** |
| Register, login, wrong passwords, blocking, 429 rejection, ban expiry, unblock, lookalike detection, restart persistence | **verified** (tests, curl against the running server, headless Chrome) |
| Dashboard pages in headless Chrome on Linux at 1440 px and 390 px: no script errors, no horizontal overflow | **verified** |
| All C code cross-compiles to Windows .exe with MinGW-w64, `-Werror`, linking only Windows system DLLs | **verified** |
| Running `detector.exe` and the tests **on Windows** (including `BCryptGenRandom`, `MoveFileExA`, Winsock) | **not verified** (no Windows machine or Wine was available) |
| `build.bat`, `run.bat`, `run_tests.bat`, `tests/api_smoke.ps1` | **not verified** (written carefully, never executed) |
| Dashboard in Edge/Chrome on Windows | **not verified** |

First thing on the Windows laptop: `.\build.bat`, `.\run_tests.bat`, `.\run.bat --dev`, the
demonstration above, then `powershell -ExecutionPolicy Bypass -File tests\api_smoke.ps1` in a
second window. If something fails, note the first error.
