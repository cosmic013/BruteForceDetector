# The real authentication server

AuthShield now has a real login system next to the simulator. You can register an account, sign
in, type wrong passwords, and get blocked by the same detection engine that analyses simulations.
This file explains how it is built, the API, and the security decisions.

## 1. Architecture

```
 Browser (Live login page)                 detector.exe (one C process, one thread)
 ─────────────────────────                 ──────────────────────────────────────────
 POST /api/auth/login  ───── HTTP ─────▶   server.c   reads the request, takes the client IP from
   username, password                                 accept() (the real TCP peer), Cookie header,
   [client_ip, dev mode only]                         X-Requested-With header
                                           api.c      validates the form, decides the IP, calls ▼
                                           app.c      app_auth_login():  the workflow below
                                              ├── detector.c   detector_process(LoginEvent)
                                              │      windows (deques), score, heap, bans (circular
                                              │      queue), alerts (linked list), lookalike check
                                              └── auth.c       accounts (hash table), Argon2id,
                                                     sessions (hash table), data/users.db
 ◀──── 200 + Set-Cookie / 401 / 429 + Retry-After / 400 ────
```

The dashboard pages read the same `App` through `GET /api/state`, so a failed login appears in
Live monitoring, Threat intelligence and Blocked IPs within one second.

### Live mode

The detector normally replays simulated events on a *simulation clock*. The first real login or
registration switches the engine to **live mode** (`app_enter_live`):

* the replay stream is dropped and the detector starts empty (real and simulated events are never
  mixed: their timestamps belong to different clocks);
* from then on the clock is the computer's real local time (`platform_local_epoch()`), moved forward
  every 100 ms by the main loop (`app_live_tick`), so bans end on time even when nobody logs in;
* the top bar shows **Live**; Start/Pause/Speed are hidden because there is nothing to replay.

Starting a simulation or loading a CSV leaves live mode again (accounts and sessions are kept).

## 2. The login workflow (`app_auth_login` in `app.c`)

| Step | What happens | Code |
|---|---|---|
| 1 | Username and password arrive (form data). Missing, too long or containing `%00` → **400**. | `read_credentials` (api.c) |
| 2 | The client IP is the socket peer address. In dev mode only, a valid `client_ip` field may replace it. | `decide_ip` (api.c) |
| 3 | Live mode on; the clock moves to *now*; bans that have ended are lifted. | `app_enter_live`, `app_live_tick` |
| 4 | **Is the IP banned?** Then the attempt is refused at once: **429** with `Retry-After`. The password is *not* checked (no Argon2 work for a blocked attacker). The attempt still goes to `detector_process`, which counts it as blocked. | `ban_seconds_left` |
| 5 | The password is verified with Argon2id. For an unknown username the same Argon2 work is done against a dummy hash, so timing does not reveal which usernames exist. | `auth_verify` (auth.c) |
| 6 | A real `LoginEvent {now, ip, username, success}` is built and sent to **`detector_process()`**: windows, threat score, heap, categories, lookalike check, maybe a ban. | detector.c |
| 7 | The event is stored for Live monitoring and the timeline. | `remember_event` |
| 8 | Success → a new session (**200** + cookie). Failure → **401** "Invalid username or password." (the same text for unknown users). If this failure crossed the ban score the answer says so. | app.c, api.c |

Nothing in the workflow trusts the browser: the JavaScript only shows what the server answered.

### Registration (`app_auth_register`)

Blocked IP → 429. Invalid username or password → 400. Then three refusals (409):
* the name exists (case-insensitive: `Demo` and `demo` are the same account);
* the name is a **protected** name (`admin`, `microsoft`, ... in `data/protected_usernames.txt`);
* the name is a **lookalike** of a protected or registered name (`rnicrosoft`, `dem0`): the same
  edit-distance check as at login. This stops typosquatting at sign-up time.

On success the account is hashed, stored, appended to `data/users.db`, and added to the lookalike
reference set (**201**).

## 3. Storage and hashing

* **Accounts:** `HashTable accounts` (the project's own chaining hash table), key = lowercase
  username, value = `UserAccount {username, password_hash, created_at, ...}`.
* **Argon2id** (RFC 9106; winner of the Password Hashing Competition), from the official reference
  code in `backend/third_party/argon2/` (CC0 / Apache-2.0, compiled with the project; see its
  README). Cost: 19 MiB memory, 2 passes, 1 lane (the OWASP minimum), 16-byte random salt per
  password, 32-byte hash. Encoded form, which contains everything needed to verify:
  `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`. About 20 ms per hash on the build machine
  (shown on the dashboard).
* **Salts and tokens** come from the operating system's secure random generator:
  `BCryptGenRandom` on Windows (`-lbcrypt`), `/dev/urandom` elsewhere (`platform_random_bytes`).
* **`data/users.db`**, one line per account: `username:encoded-hash:created`. New accounts are
  *appended* (a crash can only damage the last line, which the loader skips and counts). Malformed
  lines, duplicates and half-written lines are skipped on start-up; the console prints how many.
* The plaintext password is never stored, printed or logged. Buffers that held it (the request,
  the decoded form field) are overwritten with zeros (`platform_secure_zero`) before being freed.

## 4. Sessions

* On a successful login the server creates 32 random bytes (256 bits) and sends them as a 64-hex-digit
  cookie: `as_session=...; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`.
  *HttpOnly*: page scripts cannot read it. *SameSite=Strict*: other sites cannot make the browser send it.
* The server keeps only a **BLAKE2b digest** of the token as the key of `HashTable sessions`, so even
  a memory dump of the table does not contain usable tokens.
* A session ends after 15 minutes without a request (idle timeout, refreshed by `/api/auth/me`) or
  8 hours after login (absolute timeout). Expired sessions are swept once per second.
* Every login creates a **new** token and ends the one the browser sent (no session fixation).
  `POST /api/auth/logout` ends the session and clears the cookie.
* Sessions live in memory only: restarting the server signs everyone out. Accounts survive restarts.

## 5. API reference

All auth POSTs need the header `X-Requested-With: AuthShield` (otherwise **403**). Bodies are
`application/x-www-form-urlencoded`. Answers are JSON.

| Request | Answers |
|---|---|
| `POST /api/auth/register` `username, password[, client_ip]` | **201** `{ok, message, code:"created", ip}` · **400** invalid input · **409** `code: exists / reserved / lookalike` · **429** IP blocked (`retry_after`) · **500** file not writable |
| `POST /api/auth/login` `username, password[, client_ip]` | **200** `{ok, message, username, ip, session_seconds}` + `Set-Cookie` · **401** `{error:"Invalid username or password.", blocked_now, retry_after}` · **429** `{blocked:true, retry_after}` + `Retry-After` header · **400** invalid input |
| `POST /api/auth/logout` | **200**, clears the cookie |
| `GET /api/auth/me` | **200** `{authenticated, username, seconds_left, since, client_ip, dev_mode}` |
| `GET /api/ip?ip=1.2.3.4` | **200** `{known, ban_score, record:{score, severity, short, medium, long, banned, ban_remaining, ...}}` |
| `POST /api/lookalike/check` `name[, target][, mode=raw]` | **200** `{is_lookalike, target, distance, raw_distance, similarity, reason, table:{a, b, cells, path, steps}}` |
| `POST /api/lookalike/protect` `name` · `POST /api/lookalike/unprotect` `name` | **200**; saved to `data/protected_usernames.txt` |

In **dev mode** (`detector.exe --dev`) login answers also contain
`detector: {score, label, ban_score}` so a demonstration can show the score climbing. Without dev
mode this is left out, because it would tell a real attacker how close he is to the limit.

The existing routes (`/api/state`, `/api/simulate`, `/api/settings`, `/api/unblock`, ...) are
unchanged; `/api/state` now also has `live`, `dev_mode`, `counters.suspicious_ips`, `auth`,
`lookalike` and `dsa` (live data-structure statistics). It never contains password hashes, session
tokens or the list of registered usernames.

## 6. Security decisions

| Topic | Decision |
|---|---|
| Client IP | Always the TCP peer address from `accept()`. `X-Forwarded-For` and similar headers are ignored. A simulated IP is accepted only with `--dev`, is validated as IPv4, and is marked `simulated_ip:true` in answers and with a "Dev mode" badge in the UI. |
| Blocking | Enforced by the C server before the password is checked. The browser cannot unblock itself; `POST /api/unblock` is the dashboard's administrator action. No firewall rule is changed. |
| Username enumeration | Same message and same Argon2 work for unknown usernames and wrong passwords. (Registration necessarily says "not available" for a taken name: a known limitation of every sign-up form.) |
| Input validation | Usernames 3-32 characters `a-z 0-9 . _ -`; passwords 8-128 characters, no control characters, not equal to the username. Over-long fields are **refused**, never silently cut (`form_get_checked`). `%00` is refused. |
| CSRF | `X-Requested-With: AuthShield` required on auth POSTs (a foreign web page cannot add it without a CORS permission we never give) plus `SameSite=Strict` cookies. |
| Response headers | `Content-Security-Policy` (only our own scripts), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. |
| Logging | The server prints nothing per request. Passwords and tokens never appear in logs, files (except the hash) or `/api/state`. |
| Network exposure | The server binds to **127.0.0.1** only, as before. |

### Concurrency

`detector.exe` has **one thread**. The main loop waits up to 100 ms for *one* connection with
`select()`, handles that request completely, then moves the clock. Two requests are never processed
at the same time, so the detector, the account table and the session table cannot be corrupted by
concurrent access and no locks are needed. Argon2id runs with one lane and no threads
(`ARGON2_NO_THREADS`). The cost: while one password is hashed (~20 ms), other requests wait in the
operating system's accept queue. If the server were made multi-threaded, every access to `App`
would need a mutex (or one worker thread owning `App` and a request queue).

## 7. Limitations (say these before the examiner does)

* Plain HTTP on localhost. A real deployment needs HTTPS (then the cookie also gets `Secure`).
* The dashboard API and the login API share one server. In production the dashboard would be on an
  admin-only port with its own login; here anyone who can open the login page can also read
  `/api/state` (only on this computer, because of 127.0.0.1).
* IP-based blocking: users behind one shared IP (an office router) share one threat score, and an
  attacker with many IPs is slowed down only by the distributed-attack rule.
* No rate limit on registrations, no password-strength meter, no account lockout per *username*
  (deliberate: per-username lockout lets anyone lock out a victim), no password reset.
* `users.db` is protected only by file permissions; the hashes are slow to crack but not secret.
* Sessions are lost on restart (memory only).
