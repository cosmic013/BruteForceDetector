/*
 * auth.c - user accounts, Argon2id password hashing and sessions (see auth.h).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "auth.h"
#include "parser.h"
#include "platform.h"
#include "third_party/argon2/argon2.h"
#include "third_party/argon2/blake2/blake2.h"

#define SESSION_DIGEST_BYTES 24              /* 48 hex digits: fits HT_KEY_MAX */

/* ======================= validation ======================= */

int auth_check_username(const char *username, char out[AUTH_USERNAME_MAX + 1], const char **why) {
    const char *dummy;
    if (why == NULL) why = &dummy;
    if (username == NULL) { *why = "Username is required"; return 0; }
    size_t length = strlen(username);
    if (length < AUTH_USERNAME_MIN || length > AUTH_USERNAME_MAX) {
        *why = "Username must be 3-32 characters";
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)tolower((unsigned char)username[i]);
        int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) { *why = "Username may only use letters, digits, '.', '_' and '-'"; return 0; }
        if (i == 0 && !isalnum(c)) { *why = "Username must start with a letter or digit"; return 0; }
        if (out != NULL) out[i] = (char)c;
    }
    if (out != NULL) out[length] = '\0';
    *why = "";
    return 1;
}

int auth_check_password(const char *password, const char *username, const char **why) {
    const char *dummy;
    if (why == NULL) why = &dummy;
    if (password == NULL) { *why = "Password is required"; return 0; }
    size_t length = strlen(password);
    if (length < AUTH_PASSWORD_MIN || length > AUTH_PASSWORD_MAX) {
        *why = "Password must be 8-128 characters";
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)password[i];
        if (c < 0x20 || c == 0x7F) { *why = "Password must not contain control characters"; return 0; }
    }
    if (username != NULL) {
        size_t n = strlen(username);
        int same = n == length;
        for (size_t i = 0; same && i < n; i++)
            if (tolower((unsigned char)username[i]) != tolower((unsigned char)password[i])) same = 0;
        if (same) { *why = "Password must not be the same as the username"; return 0; }
    }
    *why = "";
    return 1;
}

/* ======================= hashing ======================= */

/* Hash password with a NEW random salt. Returns 1 ok. */
static int hash_password(AuthStore *store, const char *password, char out[AUTH_HASH_MAX]) {
    unsigned char salt[AUTH_SALT_BYTES];
    if (!platform_random_bytes(salt, sizeof salt)) return 0;
    double start = platform_seconds();
    int rc = argon2id_hash_encoded(AUTH_ARGON2_T, AUTH_ARGON2_M_KIB, AUTH_ARGON2_P,
                                   password, strlen(password), salt, sizeof salt,
                                   AUTH_HASH_BYTES, out, AUTH_HASH_MAX);
    store->last_hash_ms = (platform_seconds() - start) * 1000.0;
    platform_secure_zero(salt, sizeof salt);
    return rc == ARGON2_OK;
}

/* ======================= persistence ======================= */

/* "username:hash:created" -> account. Returns 1 if the line is valid. */
static int parse_account_line(char *line, UserAccount *out) {
    size_t length = strlen(line);
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) line[--length] = '\0';
    char *first = strchr(line, ':');
    if (first == NULL) return 0;
    char *second = strchr(first + 1, ':');
    if (second == NULL || strchr(second + 1, ':') != NULL) return 0;
    *first = '\0';
    *second = '\0';
    char canonical[AUTH_USERNAME_MAX + 1];
    if (!auth_check_username(line, canonical, NULL) || strcmp(canonical, line) != 0) return 0;
    if (strncmp(first + 1, "$argon2id$", 10) != 0 || strlen(first + 1) >= AUTH_HASH_MAX) return 0;
    char *end;
    long long created = strtoll(second + 1, &end, 10);
    if (end == second + 1 || *end != '\0' || created < 0) return 0;
    memset(out, 0, sizeof *out);
    copy_text(out->username, (int)sizeof out->username, canonical);
    copy_text(out->password_hash, AUTH_HASH_MAX, first + 1);
    out->created_at = created;
    return 1;
}

static void load_accounts(AuthStore *store) {
    char line[512];
    FILE *file = fopen(store->users_file, "rb");
    if (file == NULL) return;                    /* first start: no users yet */
    while (fgets(line, sizeof line, file) != NULL) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        UserAccount parsed;
        if (strchr(line, '\n') == NULL && !feof(file)) {        /* overlong line: skip rest */
            int c;
            while ((c = fgetc(file)) != EOF && c != '\n') { }
            store->file_lines_skipped++;
            continue;
        }
        if (!parse_account_line(line, &parsed) || ht_contains(store->accounts, parsed.username)) {
            store->file_lines_skipped++;
            continue;
        }
        UserAccount *account = (UserAccount *)malloc(sizeof(UserAccount));
        if (account == NULL) break;
        *account = parsed;
        if (!ht_put(store->accounts, account->username, account)) free(account);
    }
    fclose(file);
}

/* Appends one account line; creates the file with a header if needed. */
static int append_account(const AuthStore *store, const UserAccount *account) {
    FILE *probe = fopen(store->users_file, "rb");
    int is_new = probe == NULL;
    if (probe != NULL) fclose(probe);
    FILE *file = fopen(store->users_file, "ab");
    if (file == NULL) return 0;
    if (is_new)
        fprintf(file, "# AuthShield user database. One account per line: username:argon2id-hash:created\n"
                      "# Passwords are NOT stored - only salted Argon2id hashes. Do not edit by hand.\n");
    fprintf(file, "%s:%s:%lld\n", account->username, account->password_hash, account->created_at);
    int ok = fflush(file) == 0 && !ferror(file);
    return fclose(file) == 0 && ok;
}

/* ======================= init / free ======================= */

int auth_init(AuthStore *store, const char *users_file) {
    memset(store, 0, sizeof *store);
    copy_text(store->users_file, (int)sizeof store->users_file, users_file ? users_file : "users.db");
    store->accounts = ht_create(32);
    store->sessions = ht_create(32);
    if (store->accounts == NULL || store->sessions == NULL) { auth_free(store); return 0; }

    /* A hash of a random password nobody knows: used to spend the same
     * time on unknown usernames as on real ones. */
    unsigned char secret[24];
    char random_password[sizeof secret * 2 + 1];
    if (!platform_random_bytes(secret, sizeof secret)) { auth_free(store); return 0; }
    for (size_t i = 0; i < sizeof secret; i++) snprintf(random_password + 2 * i, 3, "%02x", secret[i]);
    int ok = hash_password(store, random_password, store->dummy_hash);
    platform_secure_zero(secret, sizeof secret);
    platform_secure_zero(random_password, sizeof random_password);
    if (!ok) { auth_free(store); return 0; }

    load_accounts(store);
    return 1;
}

void auth_free(AuthStore *store) {
    if (store == NULL) return;
    ht_destroy(store->accounts, free);
    ht_destroy(store->sessions, free);
    store->accounts = NULL;
    store->sessions = NULL;
}

/* ======================= accounts ======================= */

const UserAccount *auth_find(const AuthStore *store, const char *username) {
    char canonical[AUTH_USERNAME_MAX + 1];
    if (store == NULL || !auth_check_username(username, canonical, NULL)) return NULL;
    return (const UserAccount *)ht_get(store->accounts, canonical);
}

int auth_account_count(const AuthStore *store) { return store ? ht_count(store->accounts) : 0; }

AuthCode auth_register(AuthStore *store, const char *username, const char *password, long long now) {
    char canonical[AUTH_USERNAME_MAX + 1];
    if (!auth_check_username(username, canonical, NULL) || !auth_check_password(password, username, NULL))
        return AUTH_INVALID;
    if (ht_contains(store->accounts, canonical)) return AUTH_EXISTS;

    UserAccount *account = (UserAccount *)calloc(1, sizeof(UserAccount));
    if (account == NULL) return AUTH_STORAGE_ERROR;
    copy_text(account->username, (int)sizeof account->username, canonical);
    account->created_at = now;
    if (!hash_password(store, password, account->password_hash)) {
        free(account);
        return AUTH_CRYPTO_ERROR;
    }
    if (!ht_put(store->accounts, canonical, account)) {
        free(account);
        return AUTH_STORAGE_ERROR;
    }
    if (!append_account(store, account)) {      /* not saved: do not keep it either */
        ht_delete(store->accounts, canonical);
        return AUTH_STORAGE_ERROR;
    }
    store->registrations++;
    return AUTH_OK;
}

int auth_verify(AuthStore *store, const char *username, const char *password) {
    char canonical[AUTH_USERNAME_MAX + 1];
    const UserAccount *account = NULL;
    if (store == NULL || password == NULL) return 0;
    if (auth_check_username(username, canonical, NULL))
        account = (const UserAccount *)ht_get(store->accounts, canonical);
    size_t length = strlen(password);
    if (length > AUTH_PASSWORD_MAX) length = AUTH_PASSWORD_MAX;   /* never hash huge inputs */

    /* argon2id_verify recomputes the hash with the stored salt and compares
     * in constant time. Unknown user: same work against dummy_hash. */
    double start = platform_seconds();
    int rc = argon2id_verify(account ? account->password_hash : store->dummy_hash, password, length);
    store->last_hash_ms = (platform_seconds() - start) * 1000.0;
    return account != NULL && rc == ARGON2_OK;
}

/* ======================= sessions ======================= */

static void to_hex(const unsigned char *bytes, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    out[2 * n] = '\0';
}

/* token (64 hex digits) -> key of the session table (48 hex digits). */
static int session_key(const char *token, char key[SESSION_DIGEST_BYTES * 2 + 1]) {
    unsigned char raw[AUTH_TOKEN_BYTES], digest[SESSION_DIGEST_BYTES];
    if (token == NULL || strlen(token) != AUTH_TOKEN_BYTES * 2) return 0;
    for (int i = 0; i < AUTH_TOKEN_BYTES; i++) {
        int hi = (unsigned char)token[2 * i], lo = (unsigned char)token[2 * i + 1];
        if (!isxdigit(hi) || !isxdigit(lo)) return 0;
        hi = isdigit(hi) ? hi - '0' : tolower(hi) - 'a' + 10;
        lo = isdigit(lo) ? lo - '0' : tolower(lo) - 'a' + 10;
        raw[i] = (unsigned char)(hi * 16 + lo);
    }
    if (blake2b(digest, sizeof digest, raw, sizeof raw, NULL, 0) != 0) return 0;
    to_hex(digest, sizeof digest, key);
    platform_secure_zero(raw, sizeof raw);
    return 1;
}

static int session_expired(const Session *s, long long now) {
    return now - s->last_seen >= AUTH_SESSION_IDLE || now - s->created_at >= AUTH_SESSION_ABSOLUTE;
}

long long auth_session_seconds_left(const Session *s, long long now) {
    long long idle_left = AUTH_SESSION_IDLE - (now - s->last_seen);
    long long absolute_left = AUTH_SESSION_ABSOLUTE - (now - s->created_at);
    long long left = idle_left < absolute_left ? idle_left : absolute_left;
    return left > 0 ? left : 0;
}

int auth_session_count(const AuthStore *store) { return store ? ht_count(store->sessions) : 0; }

int auth_session_create(AuthStore *store, const char *username, const char *ip, long long now,
                        char token_out[AUTH_TOKEN_HEX]) {
    unsigned char raw[AUTH_TOKEN_BYTES];
    char key[SESSION_DIGEST_BYTES * 2 + 1];
    token_out[0] = '\0';
    auth_sessions_expire(store, now);
    if (ht_count(store->sessions) >= AUTH_MAX_SESSIONS) return 0;
    if (!platform_random_bytes(raw, sizeof raw)) return 0;
    to_hex(raw, sizeof raw, token_out);
    platform_secure_zero(raw, sizeof raw);
    if (!session_key(token_out, key)) { token_out[0] = '\0'; return 0; }

    Session *s = (Session *)calloc(1, sizeof(Session));
    if (s == NULL) { token_out[0] = '\0'; return 0; }
    copy_text(s->username, (int)sizeof s->username, username);
    copy_text(s->ip, (int)sizeof s->ip, ip ? ip : "");
    s->created_at = s->last_seen = now;
    if (!ht_put(store->sessions, key, s)) {
        free(s);
        platform_secure_zero(token_out, AUTH_TOKEN_HEX);
        return 0;
    }
    store->sessions_created++;
    return 1;
}

const Session *auth_session_get(AuthStore *store, const char *token, long long now) {
    char key[SESSION_DIGEST_BYTES * 2 + 1];
    if (store == NULL || !session_key(token, key)) return NULL;
    Session *s = (Session *)ht_get(store->sessions, key);
    if (s == NULL) return NULL;
    if (session_expired(s, now)) {
        ht_delete(store->sessions, key);
        return NULL;
    }
    s->last_seen = now;                          /* sliding idle timeout */
    return s;
}

int auth_session_end(AuthStore *store, const char *token) {
    char key[SESSION_DIGEST_BYTES * 2 + 1];
    return store != NULL && session_key(token, key) && ht_delete(store->sessions, key);
}

int auth_sessions_expire(AuthStore *store, long long now) {
    if (store == NULL || ht_count(store->sessions) == 0) return 0;
    /* collect first: we may not remove while walking the table */
    int capacity = ht_count(store->sessions), count = 0;
    char (*old)[HT_KEY_MAX] = malloc(sizeof(*old) * (size_t)capacity);
    if (old == NULL) return 0;
    for (int b = 0; b < store->sessions->bucket_count; b++)
        for (HashNode *n = store->sessions->buckets[b]; n != NULL; n = n->next)
            if (count < capacity && session_expired((const Session *)n->value, now)) strcpy(old[count++], n->key);
    for (int i = 0; i < count; i++) ht_delete(store->sessions, old[i]);
    free(old);
    return count;
}
