/* Tests for the REAL authentication server: Argon2id, the user store and its
 * file, sessions, and the complete login workflow through the API handler
 * (the same code the browser talks to): register, log in, wrong passwords,
 * blocking, blocked-IP rejection, ban expiry, persistence after a restart.
 * Run: make test_auth */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../backend/api.h"
#include "../backend/auth.h"
#include "../backend/platform.h"
#include "../backend/third_party/argon2/argon2.h"

static int checks = 0, failures = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

#define USERS_FILE     "test_auth_users.tmp"
#define PROTECTED_FILE "test_auth_protected.tmp"

static App app;
static StrBuf out;
static ApiExtras extras;
static long long now = 1800000000LL;          /* a fixed "local time" for the tests */

/* One request through the real API router. */
static int call_full(const char *method, const char *path, const char *body, const char *cookie, int csrf,
                     const char *peer) {
    ApiRequest r;
    memset(&r, 0, sizeof r);
    r.method = method;
    r.path = path;
    r.body = body;
    r.wall_now = platform_seconds();
    r.epoch_now = now;
    r.client_ip = peer;
    r.cookie = cookie;
    r.csrf_header = csrf;
    sb_free(&out);
    sb_init(&out);
    return api_handle_request(&app, &r, &out, &extras);
}
static int post(const char *path, const char *body) { return call_full("POST", path, body, NULL, 1, "127.0.0.1"); }
static int has(const char *text) { return out.data != NULL && strstr(out.data, text) != NULL; }

static int file_contains(const char *path, const char *text) {
    char buffer[8192];
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 0;
    size_t n = fread(buffer, 1, sizeof buffer - 1, f);
    fclose(f);
    buffer[n] = '\0';
    return strstr(buffer, text) != NULL;
}

static void test_argon2_vector(void) {
    printf("Argon2id reference test vector (from the official test suite)\n");
    char encoded[128];
    int rc = argon2id_hash_encoded(2, 1 << 16, 1, "password", 8, "somesalt", 8, 32, encoded, sizeof encoded);
    CHECK(rc == ARGON2_OK);
    CHECK(strcmp(encoded, "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc") == 0);
    CHECK(argon2id_verify(encoded, "password", 8) == ARGON2_OK);
    CHECK(argon2id_verify(encoded, "passworD", 8) != ARGON2_OK);
}

static void test_store(void) {
    printf("user store: validation, hashing, salts, verification, file\n");
    AuthStore s;
    remove(USERS_FILE);
    CHECK(auth_init(&s, USERS_FILE));
    CHECK(auth_account_count(&s) == 0 && strncmp(s.dummy_hash, "$argon2id$", 10) == 0);

    char canonical[AUTH_USERNAME_MAX + 1];
    const char *why = NULL;
    CHECK(auth_check_username("Priya.S_01", canonical, &why) && strcmp(canonical, "priya.s_01") == 0);
    CHECK(!auth_check_username("ab", NULL, &why) && strstr(why, "3-32"));
    CHECK(!auth_check_username("_admin", NULL, &why));
    CHECK(!auth_check_username("a b c", NULL, &why) && !auth_check_username("x<script>", NULL, &why));
    CHECK(!auth_check_username("abcdefghijabcdefghijabcdefghijabc", NULL, &why));   /* 33 chars */
    CHECK(!auth_check_password("short", "user", &why));
    CHECK(!auth_check_password("tab\there!", "user", &why));
    CHECK(!auth_check_password("UserName1", "username1", &why));
    CHECK(auth_check_password("a long pass phrase", "user", &why));

    CHECK(auth_register(&s, "Alice", "Wonderland-42", now) == AUTH_OK);
    CHECK(auth_register(&s, "ALICE", "Other-pass-99", now) == AUTH_EXISTS);       /* case-insensitive */
    CHECK(auth_register(&s, "bob", "Wonderland-42", now) == AUTH_OK);             /* same password ... */
    const UserAccount *a = auth_find(&s, "alice"), *b = auth_find(&s, "BOB");
    CHECK(a != NULL && b != NULL && strncmp(a->password_hash, "$argon2id$v=19$m=19456,t=2,p=1$", 31) == 0);
    CHECK(strcmp(a->password_hash, b->password_hash) != 0);                       /* ... different salt + hash */
    CHECK(auth_register(&s, "carol", "short", now) == AUTH_INVALID);
    CHECK(s.last_hash_ms > 0.0);

    CHECK(auth_verify(&s, "alice", "Wonderland-42") == 1);
    CHECK(auth_verify(&s, "ALICE", "Wonderland-42") == 1);
    CHECK(auth_verify(&s, "alice", "wonderland-42") == 0);
    CHECK(auth_verify(&s, "nobody", "Wonderland-42") == 0);                       /* unknown user: still hashes */
    CHECK(auth_verify(&s, "bad name!", "x") == 0);

    /* the file has hashes, never the password */
    CHECK(file_contains(USERS_FILE, "alice:$argon2id$") && file_contains(USERS_FILE, "bob:$argon2id$"));
    CHECK(!file_contains(USERS_FILE, "Wonderland-42"));
    auth_free(&s);

    printf("user store: reload from file, broken lines skipped\n");
    FILE *f = fopen(USERS_FILE, "ab");
    fprintf(f, "garbage line without colons\n");
    fprintf(f, "eve:not-a-hash:5\n");
    fprintf(f, "alice:$argon2id$v=19$m=19456,t=2,p=1$AAAA$BBBB:7\n");                 /* duplicate */
    fprintf(f, "dave:$argon2id$v=19$m=19456,t=2,p=1$AAAA$BBBB:12");                  /* half-written last line */
    fclose(f);
    CHECK(auth_init(&s, USERS_FILE));
    CHECK(auth_account_count(&s) == 3);                     /* alice, bob, dave */
    CHECK(s.file_lines_skipped == 3);
    CHECK(auth_verify(&s, "alice", "Wonderland-42") == 1);  /* the first alice line wins */
    CHECK(auth_verify(&s, "dave", "anything-at-all") == 0); /* corrupt hash never verifies */
    auth_free(&s);
}

static void test_sessions(void) {
    printf("sessions: random tokens, idle and absolute timeout, logout\n");
    AuthStore s;
    char t1[AUTH_TOKEN_HEX], t2[AUTH_TOKEN_HEX];
    CHECK(auth_init(&s, USERS_FILE));
    CHECK(auth_session_create(&s, "alice", "10.0.0.1", now, t1));
    CHECK(auth_session_create(&s, "alice", "10.0.0.1", now, t2));
    CHECK(strlen(t1) == 64 && strcmp(t1, t2) != 0);
    CHECK(auth_session_count(&s) == 2);
    /* the table key is a digest, not the token itself */
    int token_is_key = 0;
    for (int b = 0; b < s.sessions->bucket_count; b++)
        for (HashNode *n = s.sessions->buckets[b]; n != NULL; n = n->next)
            if (strstr(t1, n->key) != NULL || strstr(t2, n->key) != NULL) token_is_key = 1;
    CHECK(!token_is_key);

    const Session *x = auth_session_get(&s, t1, now + 60);
    CHECK(x != NULL && strcmp(x->username, "alice") == 0 && auth_session_seconds_left(x, now + 60) == AUTH_SESSION_IDLE);
    CHECK(auth_session_get(&s, t1, now + 60 + AUTH_SESSION_IDLE - 1) != NULL);    /* idle timer slides */
    CHECK(auth_session_get(&s, t2, now + AUTH_SESSION_IDLE + 5) == NULL);         /* t2 idle too long */
    long long t = now;
    for (int k = 0; k < 40 && auth_session_get(&s, t1, t) != NULL; k++) t += 800; /* keep t1 busy ... */
    CHECK(t - now >= AUTH_SESSION_ABSOLUTE - 800 && auth_session_get(&s, t1, t) == NULL);  /* ... until 8 h */

    CHECK(auth_session_create(&s, "bob", "", now, t1));
    CHECK(auth_session_end(&s, t1) == 1 && auth_session_end(&s, t1) == 0);
    CHECK(auth_session_get(&s, "zz", now) == NULL);
    CHECK(auth_session_get(&s, "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg", now) == NULL);
    CHECK(auth_session_create(&s, "bob", "", now, t1) && auth_sessions_expire(&s, now + AUTH_SESSION_IDLE) == 1);
    auth_free(&s);
}

static void test_api_flow(void) {
    printf("API: register -> login -> wrong passwords -> block -> rejection -> expiry\n");
    remove(USERS_FILE);
    remove(PROTECTED_FILE);
    CHECK(app_init_files(&app, "data", USERS_FILE, PROTECTED_FILE));
    app.dev_mode = 1;

    /* input validation and CSRF */
    CHECK(post("/api/auth/register", "username=demo") == 400 && has("Password is required"));
    CHECK(post("/api/auth/register", "password=Demo-pass-1") == 400 && has("Username is required"));
    CHECK(post("/api/auth/register", "username=demo&password=abc%00defghij") == 400);         /* %00 refused */
    CHECK(call_full("POST", "/api/auth/register", "username=demo&password=Demo-pass-1", NULL, 0, "127.0.0.1") == 403);
    CHECK(post("/api/auth/register", "username=demo&password=Demo-pass-1&client_ip=999.1.1.1") == 400);
    CHECK(call_full("GET", "/api/auth/login", "", NULL, 1, "127.0.0.1") == 405);
    {
        char body[400];
        char longpw[200];
        memset(longpw, 'x', 140); longpw[140] = '\0';
        snprintf(body, sizeof body, "username=demo&password=%s", longpw);
        CHECK(post("/api/auth/register", body) == 400 && has("too long"));               /* never truncated */
    }

    /* 1. register a demo account */
    CHECK(post("/api/auth/register", "username=Demo&password=Demo-pass-1") == 201 && has("\"code\":\"created\""));
    CHECK(app.source_is_live && app.mode == MODE_LIVE);
    CHECK(post("/api/auth/register", "username=demo&password=Demo-pass-2") == 409 && has("not available"));
    CHECK(post("/api/auth/register", "username=admin&password=Admin-pass-1") == 409 && has("protected name"));
    CHECK(post("/api/auth/register", "username=rnicrosoft&password=Micro-pass-1") == 409 && has("'rn' looks like 'm'"));
    CHECK(post("/api/auth/register", "username=dem0&password=Demo-pass-3") == 409 && has("lookalike"));
    CHECK(file_contains(USERS_FILE, "demo:$argon2id$") && !file_contains(USERS_FILE, "Demo-pass-1"));

    /* 2. correct password: 200, session cookie, event recorded as SUCCESS */
    now += 5;
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1") == 200 && has("Signed in as demo"));
    CHECK(strncmp(extras.set_cookie, "as_session=", 11) == 0 && strstr(extras.set_cookie, "HttpOnly") &&
          strstr(extras.set_cookie, "SameSite=Strict"));
    CHECK(!has(extras.set_cookie + 11));                       /* the token is NOT in the JSON body */
    char cookie[200];
    snprintf(cookie, sizeof cookie, "theme=dark; %.*s", 75, extras.set_cookie);   /* "as_session=<64 hex>" */
    CHECK(app.detector->total_success == 1 && app.live_count == 1 && app_live_get(&app, 0)->success == 1);
    CHECK(call_full("GET", "/api/auth/me", "", cookie, 0, "127.0.0.1") == 200 && has("\"authenticated\":true") &&
          has("\"username\":\"demo\""));

    /* 3. wrong password from a (simulated) attacker IP: 401, generic message */
    const char *wrong = "username=demo&password=nope-1&client_ip=203.0.113.9";
    int statuses[8];
    char last_message[256] = "";
    for (int i = 0; i < 8; i++) {
        now += 1;
        statuses[i] = post("/api/auth/login", wrong);
        if (i == 0) copy_text(last_message, (int)sizeof last_message, out.data);
    }
    CHECK(strstr(last_message, "\"error\":\"Invalid username or password.\""));
    CHECK(statuses[0] == 401 && statuses[1] == 401 && statuses[2] == 401 && statuses[3] == 401);
    /* the 5th failure crosses the ban score (17.5, 30, 42.5, 55, 67.5) */
    CHECK(statuses[4] == 401);
    CHECK(statuses[5] == 429 && statuses[6] == 429 && statuses[7] == 429);
    const IpRecord *rec = detector_get_ip(app.detector, "203.0.113.9");
    CHECK(rec != NULL && rec->is_banned && rec->total_failures == 5 && rec->blocked_attempts == 3);
    CHECK(app.detector->total_failed == 8 && app.auth.logins_blocked == 3);

    /* 4. blocked IP: rejected BEFORE the password is checked, even if right */
    double hashes_before = app.auth.last_hash_ms;
    app.auth.last_hash_ms = -1.0;
    now += 1;
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1&client_ip=203.0.113.9") == 429);
    CHECK(app.auth.last_hash_ms == -1.0);                      /* no Argon2 run: password never looked at */
    app.auth.last_hash_ms = hashes_before;
    CHECK(extras.retry_after > 0 && extras.retry_after <= 300 && has("\"blocked\":true"));
    CHECK(post("/api/auth/register", "username=another&password=Another-pass-1&client_ip=203.0.113.9") == 429);

    /* other IPs are not affected */
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1&client_ip=198.51.100.4") == 200);

    /* 5. the dashboard sees it all (real data, no secrets) */
    CHECK(call_full("GET", "/api/state", "", NULL, 0, "127.0.0.1") == 200);
    CHECK(has("\"live\":true") && has("\"mode\":\"live\"") && has("\"ip\":\"203.0.113.9\""));
    CHECK(has("\"reason\":\"Fast brute-force\"") && has("\"logins_blocked\":4"));
    CHECK(!has("$argon2id$") && !has("Demo-pass-1") && !has("\"demo\":"));
    CHECK(call_full("GET", "/api/ip?ip=203.0.113.9", "", NULL, 0, "127.0.0.1") == 200 && has("\"banned\":true"));
    CHECK(call_full("GET", "/api/ip?ip=1.2.3", "", NULL, 0, "127.0.0.1") == 400);

    /* 6. the ban ends on real time: after 300 s the IP may log in again */
    now += 301;
    app_live_tick(&app, now);
    CHECK(!detector_get_ip(app.detector, "203.0.113.9")->is_banned);
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1&client_ip=203.0.113.9") == 200);

    /* manual unblock (from the dashboard) also really lets the IP back in */
    for (int i = 0; i < 5; i++) { now += 1; post("/api/auth/login", "username=demo&password=bad-pass&client_ip=192.0.2.77"); }
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1&client_ip=192.0.2.77") == 429);
    CHECK(post("/api/unblock", "ip=192.0.2.77") == 200);
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1&client_ip=192.0.2.77") == 200);

    /* 7. no username enumeration: unknown user and wrong password look the same */
    now += 1;
    CHECK(post("/api/auth/login", "username=ghost&password=whatever-1&client_ip=192.0.2.8") == 401);
    char unknown_user[512];
    copy_text(unknown_user, (int)sizeof unknown_user, strstr(out.data, "\"error\""));
    now += 1;
    CHECK(post("/api/auth/login", "username=demo&password=whatever-1&client_ip=192.0.2.9") == 401);
    char wrong_pw[512];
    copy_text(wrong_pw, (int)sizeof wrong_pw, strstr(out.data, "\"error\""));
    *strstr(unknown_user, "\"ip\"") = '\0';
    *strstr(wrong_pw, "\"ip\"") = '\0';
    CHECK(strcmp(unknown_user, wrong_pw) == 0);

    /* 8. lookalike username at login: flagged by the engine */
    now += 1;
    CHECK(post("/api/auth/login", "username=rnicrosoft&password=whatever-1&client_ip=192.0.2.50") == 401);
    CHECK(has("\"label\":\"Lookalike / Typosquatting\""));
    CHECK(detector_get_ip(app.detector, "192.0.2.50")->flags & CAT_LOOKALIKE);

    /* 9. dev mode off: a client-supplied IP is ignored */
    app.dev_mode = 0;
    CHECK(post("/api/auth/login", "username=demo&password=bad-pass&client_ip=8.8.8.8") == 401);
    CHECK(has("\"ip\":\"127.0.0.1\"") && has("\"simulated_ip\":false") && !has("\"detector\""));
    CHECK(detector_get_ip(app.detector, "8.8.8.8") == NULL);
    CHECK(call_full("POST", "/api/auth/login", "username=demo&password=bad-pass", NULL, 1, "10.9.8.7") == 401 &&
          has("\"ip\":\"10.9.8.7\""));                        /* the socket address is used */
    app.dev_mode = 1;

    /* 10. a new login replaces the old session; logout ends it */
    char fresh[200];
    CHECK(call_full("POST", "/api/auth/login", "username=demo&password=Demo-pass-1", cookie, 1, "127.0.0.1") == 200);
    snprintf(fresh, sizeof fresh, "%.*s", 75, extras.set_cookie);
    CHECK(call_full("GET", "/api/auth/me", "", cookie, 0, "127.0.0.1") == 200 && has("\"authenticated\":false"));
    copy_text(cookie, (int)sizeof cookie, fresh);
    CHECK(call_full("GET", "/api/auth/me", "", cookie, 0, "127.0.0.1") == 200 && has("\"authenticated\":true"));
    CHECK(call_full("POST", "/api/auth/logout", "", cookie, 1, "127.0.0.1") == 200 && has("Signed out"));
    CHECK(strstr(extras.set_cookie, "Max-Age=0") != NULL);
    CHECK(call_full("GET", "/api/auth/me", "", cookie, 0, "127.0.0.1") == 200 && has("\"authenticated\":false"));
    CHECK(call_full("POST", "/api/auth/logout", "", NULL, 0, "127.0.0.1") == 403);   /* CSRF header needed */

    /* 11. live mode: the replay controls say so; loading a simulation leaves it */
    CHECK(post("/api/start", "") == 409 && has("Live mode"));
    CHECK(post("/api/simulate", "type=fast&attempts=20&autostart=0") == 200 && !app.source_is_live);
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1") == 200 && app.source_is_live);
    CHECK(app.stream.count == 0 && app.detector->total_events == 1);           /* fresh live detector */

    /* 12. restart: accounts survive, sessions do not */
    app_free(&app);
    CHECK(app_init_files(&app, "data", USERS_FILE, PROTECTED_FILE));
    app.dev_mode = 1;
    CHECK(auth_account_count(&app.auth) == 1);
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-1") == 200);
    CHECK(post("/api/auth/login", "username=demo&password=Demo-pass-2&client_ip=192.0.2.1") == 401);
    CHECK(lk_reference_get(app.detector->references, "demo") != NULL);    /* still a lookalike reference */
    CHECK(post("/api/auth/register", "username=demo&password=Demo-pass-1") == 409);
    app_free(&app);
}

static void test_lookalike_api(void) {
    printf("API: lookalike explorer, protected names, settings\n");
    remove(PROTECTED_FILE);
    CHECK(app_init_files(&app, "data", USERS_FILE, PROTECTED_FILE));
    CHECK(post("/api/lookalike/check", "name=rnicrosoft") == 200 && has("\"is_lookalike\":true") &&
          has("\"target\":\"microsoft\"") && has("\"mode\":\"normalized\""));
    CHECK(has("\"a\":\"mlcrosoft\"") && has("\"cells\":[[0,1,2,"));
    CHECK(post("/api/lookalike/check", "name=rnicrosoft&target=microsoft&mode=raw") == 200 &&
          has("\"mode\":\"raw\"") && has("\"distance\":2") && has("\"op\":\"substitute\""));
    CHECK(post("/api/lookalike/check", "name=alice") == 200 && has("\"is_lookalike\":false") && !has("\"table\""));
    CHECK(post("/api/lookalike/check", "name=a b") == 400);

    CHECK(post("/api/lookalike/protect", "name=Paytm") == 200 && file_contains(PROTECTED_FILE, "paytm"));
    CHECK(file_contains(PROTECTED_FILE, "microsoft"));                     /* the defaults were written too */
    CHECK(post("/api/lookalike/check", "name=paytrn") == 200 && has("\"target\":\"paytm\""));
    CHECK(post("/api/lookalike/unprotect", "name=paytm") == 200 && !file_contains(PROTECTED_FILE, "paytm"));
    CHECK(post("/api/lookalike/unprotect", "name=paytm") == 404);
    CHECK(post("/api/lookalike/protect", "name=bad name") == 400);
    app_free(&app);
    CHECK(app_init_files(&app, "data", USERS_FILE, PROTECTED_FILE));       /* the file is read back */
    CHECK(lk_reference_get(app.detector->references, "paytm") == NULL &&
          lk_reference_get(app.detector->references, "google") != NULL);

    CHECK(post("/api/settings", "lk_similarity=90&lk_distance=1&w_lookalike=20&lk_min_length=5") == 200);
    CHECK(app.detector->settings.lookalike_min_similarity == 90.0 && app.detector->settings.lookalike_max_distance == 1);
    CHECK(post("/api/lookalike/check", "name=mircosoft") == 200 && has("\"is_lookalike\":false"));
    CHECK(post("/api/settings/undo", "") == 200 && app.detector->settings.lookalike_min_similarity == 75.0);
    CHECK(post("/api/simulate", "type=lookalike&attempts=6&username=microsoft&autostart=0") == 200);
    CHECK(call_full("GET", "/api/state", "", NULL, 0, "127.0.0.1") == 200 && has("\"hash_tables\"") &&
          has("\"name\":\"Lookalike memo\"") && has("\"suspicious_ips\""));
    app_free(&app);
}

int main(void) {
    sb_init(&out);
    test_argon2_vector();
    test_store();
    test_sessions();
    test_api_flow();
    test_lookalike_api();
    remove(USERS_FILE);
    remove(PROTECTED_FILE);
    sb_free(&out);
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
