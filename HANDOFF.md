# HANDOFF: AuthShield, brute-force detector with real login protection (DSA Lab Project)

Read this first if you continue the project in a new session.

## STATUS: phases 1-13 (v1) and 14-18 (v2, teacher feedback) done

| Phase | Item | Status |
|---|---|---|
| 1-13 | v1: workspace, data structures, parser, detector, simulator, baseline, evaluation, dashboard, HTTP server, tests, docs | DONE (see git history / v1 README) |
| 14 | Lookalike / typosquatting usernames: Levenshtein DP, normalisation, traceback reasons, reference set, memo, typo forgiveness, 5th category, simulator scenario, evaluation | DONE, tested (test_lookalike, test_simulator, test_evaluation) |
| 15 | Real authentication: accounts (hash table), Argon2id (vendored reference code), users.db, sessions (HttpOnly cookie, digest keys), live mode, /api/auth/*, dev-mode simulated IP, CSRF header, security headers | DONE, tested (test_auth, test_server) |
| 16 | UI redesign: KPIs, status bar, timeline with hover, Live login page with threat meter, lookalike table, edit distance explorer with DP table, protected names, DSA statistics, tooltips, "How it works" | DONE, tested in headless Chrome (1440 px and 390 px) |
| 17 | Build scripts, Makefile, api_smoke.ps1, README, DETECTION.md, DATA_STRUCTURES.md, AUTH.md | DONE (bat/ps1 not run) |
| 18 | Small fixes in existing code (see "Bugs fixed in v2") | DONE, tested |

**Latest update:** shorter code with the same behaviour (`sb_json` patterns in api.c, `score_parts` and
`get_or_add` in detector.c, `ht_delete`, `read_request` and `answer_api` in server.c) and three 3D views in
`frontend/js/sim3d.js`. The API gained one field, `heap3d` (first 15 slots of the heap array).

## Verified vs not verified
* Verified on Linux (GCC 13): 14 test programs, **25,848 checks, 0 failures**; no warnings with
  `-std=c11 -Wall -Wextra -pedantic`; clean under AddressSanitizer, UBSan, LeakSanitizer.
  Running server under ASan: 300 random/broken requests to auth and lookalike routes, Ctrl+C exit,
  restart with persistence check: no reports.
* End to end with curl and headless Chrome: register, login 200 + cookie, wrong passwords 401,
  block at the ban score, 429 + Retry-After even with the right password, other IPs unaffected,
  unblock, lookalike flagged, logout, restart keeps accounts, dev IP ignored without --dev.
* Cross-compiled for Windows with MinGW-w64 (`-Werror`): detector.exe and all 14 tests; imports only
  bcrypt.dll, kernel32.dll, msvcrt.dll, ws2_32.dll.
* NOT verified on Windows: running any .exe (BCryptGenRandom, MoveFileExA, Winsock paths),
  build.bat/run.bat/run_tests.bat, api_smoke.ps1 (its server-side expectations were checked with a
  Python copy of the same steps), Edge/Chrome on Windows. First thing on the Windows laptop:
  `.\build.bat`, `.\run_tests.bat`, `.\run.bat --dev`, the README demonstration, api_smoke.ps1.

## Bugs found and fixed in v2
1. `form_get` decoded `%00` into a NUL byte, silently cutting the value short. Now refused
   (`FORM_BAD`); `form_get_checked` also reports over-long values instead of truncating them (a
   truncated password would have been a real bug).
2. An upload with no valid line replaced (wiped) the run on screen while answering "No valid events
   found". The old stream is now kept.
3. server.c searched for "content-length:" anywhere in the header block, so a header value such as
   `X-Note: content-length: 5` could fool it. Headers are now matched at the start of a line only.
4. Documentation: the v1 README/DETECTION.md results (100 % everywhere, 0.19 % false alarms) are not
   reproduced by the unchanged v1 code (low-and-slow 91.3 % detected / 17.4 % right category, fast
   87 % right category, 0.13-0.15 % false alarms). Tables replaced with re-measured values and
   explained (DETECTION.md section 8).

## Design decisions to remember
* **Live mode:** the first /api/auth/register or /login switches the engine to live mode (stream
  dropped, detector reset, real local clock via `platform_local_epoch`). Loading a simulation leaves
  it. Real and simulated events are never mixed (different clocks).
* **Blocked IP:** refused before Argon2 runs; the attempt still goes to `detector_process` (counted
  as blocked).
* **Detector feedback** (score, label) appears in login answers only in dev mode.
* **Protected names** are reserved (cannot be registered); lookalikes of protected or registered
  names cannot be registered either.
* **Levenshtein, not Damerau:** the task asked for Levenshtein; swaps cost 2 (33 % of generated swaps
  caught). Documented as a limitation with the one-line fix.
* `/api/state` never lists registered usernames, hashes or tokens.

## Rules that must keep holding
* Backend C11 only, hand-written data structures and algorithms. The only third-party code is
  `backend/third_party/argon2` (password hashing; patches marked "AuthShield patch").
* JavaScript only displays C output and sends user input; no detection or blocking in JS.
* Blocking is enforced by AuthShield's own server; never touch the Windows Firewall; no admin rights.
* Every number shown comes from a real run. Sample data is labelled "sample data".
* Windows-only code behind `#ifdef _WIN32` with a POSIX branch (server.c, platform.c, test_server.c).
* build.bat, run_tests.bat and the Makefile list the same tests and modules: change all three together.
* Tests never write to `data/users.db`: they use temporary files via `app_init_files`.
* One thread. If threads are ever added, every access to `App` needs a lock.

## Possible extensions (not required)
* Damerau-Levenshtein (adjacent swap = 1 edit) as a setting.
* Unicode homoglyphs (Cyrillic "а" for Latin "a"); today non-ASCII usernames are rejected outright.
* HTTPS and a separate admin port for the dashboard API.
* O(1) manual unblock with a hash table IP -> queue slot; IPv6 support in the parser.
