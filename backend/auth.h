/*
 * auth.h - the REAL authentication server: user accounts, password hashing
 * and sessions.
 *
 * Data structures (all hand-written ones from this project):
 *   HashTable accounts : lowercase username -> UserAccount*   (O(1) lookup)
 *   HashTable sessions : digest of a session token -> Session* (O(1) lookup)
 *
 * Passwords: Argon2id (RFC 9106), from the official reference code in
 * third_party/argon2. Every password gets its own random 16-byte salt.
 * Only the encoded hash is stored:
 *     $argon2id$v=19$m=19456,t=2,p=1$<salt, base64>$<hash, base64>
 * The plaintext password is never written anywhere and is wiped from memory
 * after use.
 *
 * Accounts are saved in a text file (data/users.db), one per line:
 *     username:encoded-hash:created-at
 * New accounts are APPENDED, so a crash can at most leave one half-written
 * last line, which the loader skips.
 *
 * Sessions: the browser gets a random 256-bit token in an HttpOnly cookie.
 * The server keeps only a BLAKE2b digest of the token, so even a memory dump
 * of the session table does not reveal usable tokens.
 */
#ifndef AUTH_H
#define AUTH_H

#include "hashtable.h"

#define AUTH_USERNAME_MIN     3
#define AUTH_USERNAME_MAX     32
#define AUTH_PASSWORD_MIN     8
#define AUTH_PASSWORD_MAX     128
#define AUTH_HASH_MAX         128     /* encoded Argon2id string is about 97 chars */
#define AUTH_TOKEN_BYTES      32      /* 256 random bits                       */
#define AUTH_TOKEN_HEX        (AUTH_TOKEN_BYTES * 2 + 1)
#define AUTH_SESSION_IDLE     900     /* 15 min without a request ends a session */
#define AUTH_SESSION_ABSOLUTE 28800   /* 8 h after login at the latest          */
#define AUTH_MAX_SESSIONS     10000

/* Argon2id cost: the OWASP minimum recommendation (19 MiB, 2 passes, 1 lane).
 * About 20-60 ms per hash on a laptop: unnoticeable for one login, very slow
 * for an attacker who stole users.db and tries billions of guesses. */
#define AUTH_ARGON2_T         2
#define AUTH_ARGON2_M_KIB     19456
#define AUTH_ARGON2_P         1
#define AUTH_SALT_BYTES       16
#define AUTH_HASH_BYTES       32

typedef struct {
    char username[AUTH_USERNAME_MAX + 1];   /* lowercase                        */
    char password_hash[AUTH_HASH_MAX];      /* encoded Argon2id, never plaintext */
    long long created_at;
    long long last_login;                   /* this run only (not saved)        */
    int logins;                             /* this run only                    */
} UserAccount;

typedef struct {
    char username[AUTH_USERNAME_MAX + 1];
    char ip[40];
    long long created_at;
    long long last_seen;
} Session;

typedef struct {
    HashTable *accounts;
    HashTable *sessions;
    char users_file[300];
    char dummy_hash[AUTH_HASH_MAX];         /* verified for unknown usernames    */
    int file_lines_skipped;                 /* malformed lines in users.db       */
    long long registrations, logins_ok, logins_failed, logins_blocked, sessions_created;
    double last_hash_ms;                    /* time of the last Argon2 run       */
} AuthStore;

typedef enum {
    AUTH_OK = 0,
    AUTH_INVALID,          /* username or password breaks the rules */
    AUTH_EXISTS,           /* username already taken                */
    AUTH_STORAGE_ERROR,    /* users.db could not be written         */
    AUTH_CRYPTO_ERROR      /* random numbers or hashing failed      */
} AuthCode;

/* Loads users_file if it exists (a missing file is fine). Returns 1 ok,
 * 0 if memory, the random generator or Argon2 failed. */
int  auth_init(AuthStore *store, const char *users_file);
void auth_free(AuthStore *store);

/* Username: 3-32 characters a-z 0-9 . _ - (any case, stored lowercase),
 * starting with a letter or digit. Password: 8-128 bytes, no control
 * characters, not equal to the username. why gets a short reason. */
int auth_check_username(const char *username, char out[AUTH_USERNAME_MAX + 1], const char **why);
int auth_check_password(const char *password, const char *username, const char **why);

/* Validates, hashes with a fresh salt, stores in the table and appends to
 * the file. The password is not kept. */
AuthCode auth_register(AuthStore *store, const char *username, const char *password, long long now);

/* 1 if the password is right. ALWAYS runs exactly one Argon2id computation,
 * also for unknown usernames (against dummy_hash), so the answer time does
 * not tell an attacker whether a username exists. */
int auth_verify(AuthStore *store, const char *username, const char *password);

const UserAccount *auth_find(const AuthStore *store, const char *username);
int auth_account_count(const AuthStore *store);

/* Sessions. token_out receives the 64-hex-digit token for the cookie.
 * Returns 1 ok, 0 on failure. */
int auth_session_create(AuthStore *store, const char *username, const char *ip, long long now,
                        char token_out[AUTH_TOKEN_HEX]);
/* Returns the session (and refreshes its idle timer) or NULL if the token
 * is unknown, malformed or expired. */
const Session *auth_session_get(AuthStore *store, const char *token, long long now);
int  auth_session_end(AuthStore *store, const char *token);   /* 1 if it existed */
int  auth_sessions_expire(AuthStore *store, long long now);   /* returns how many ended */
long long auth_session_seconds_left(const Session *session, long long now);
int  auth_session_count(const AuthStore *store);

#endif
