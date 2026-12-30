/*
 * detector.h - the multi-window detection engine.
 *
 * For every IP we keep THREE sliding windows of failed-login timestamps
 * (deques): 10 seconds, 10 minutes and 1 hour. Every event updates the
 * windows, the threat score, the IP's place in the max heap, and may start
 * a ban (circular queue) or an alert (linked list).
 *
 * Data structures used here:
 *   HashTable  ips       : IP text      -> IpRecord*
 *   HashTable  users     : username     -> UserStats*
 *   Deque x3 per IP      : failure timestamps in each window
 *   HashTable per IP     : username -> int* failures from this IP
 *   HashTable per user   : IP -> long long* last failure time on this user
 *   MaxHeap    ranking   : IP -> threat score (top-K dangerous IPs)
 *   CircularQueue bans   : active bans in expiry order
 *   AlertList  alerts    : newest-first alert history
 *   HashTable  references: protected + registered names (lookalike.h)
 *   HashTable  name_checks: username -> NameCheck* (memo of lookalike results)
 *
 * Blocking: a ban lives only inside this program. In a replay it is a
 * simulation; in live mode the login server refuses the IP while the ban
 * lasts (app.c). No firewall rule or system setting is ever changed.
 * Wording is cautious: "suspicious", "possible" - never "definitely".
 */
#ifndef DETECTOR_H
#define DETECTOR_H

#include "settings.h"
#include "deque.h"
#include "hashtable.h"
#include "heap.h"
#include "circular_queue.h"
#include "linkedlist.h"
#include "parser.h"
#include "lookalike.h"

/* ---- window lengths (seconds) ---- */
#define SHORT_WINDOW   10
#define MEDIUM_WINDOW  600
#define LONG_WINDOW    3600

/* ---- fixed rule constants (documented in docs/DETECTION.md) ---- */
#define STUFFING_USERNAME_LIMIT  5   /* distinct usernames failed from one IP       */
#define STUFFING_MIN_FAILURES    5   /* ...together with this many failures in 1 h  */
#define DISTRIBUTED_IP_LIMIT     5   /* distinct IPs failing on one username in 1 h */
#define DISTRIBUTED_MIN_FAILURES 2   /* an IP must fail this often on that username */
#define TICK_INTERVAL            5   /* seconds of simulation time between decays   */
#define USER_PRUNE_INTERVAL      60  /* seconds between clean-ups of username tables */
#define BAN_QUEUE_CAPACITY       4096
#define ALERT_HISTORY_MAX        200

/* ---- category flags (bits, so one IP can have several) ---- */
#define CAT_FAST        1
#define CAT_SLOW        2
#define CAT_STUFFING    4
#define CAT_DISTRIBUTED 8
#define CAT_LOOKALIKE   16
#define CATEGORY_COUNT  5

#define LOOKALIKE_CACHE_MAX 50000   /* max remembered NON-lookalike names */

typedef struct {
    char ip[EVENT_IP_MAX];
    Deque *short_window;        /* failure timestamps, last 10 s   */
    Deque *medium_window;       /* failure timestamps, last 10 min */
    Deque *long_window;         /* failure timestamps, last 1 h    */
    HashTable *failed_usernames;/* username -> int* failure count  */
    int target_failures;        /* failures on a username under distributed attack */
    double score;               /* current threat score            */
    int flags;                  /* categories seen in the current activity period */
    int ever_flags;             /* every category ever seen (for statistics)      */
    long long first_seen;
    long long last_activity;
    long long last_failure;     /* 0 = never failed                */
    int total_attempts;         /* attempts that reached the detector (not blocked) */
    int total_failures;
    int total_successes;
    int blocked_attempts;       /* attempts made while banned      */
    int is_banned;
    long long ban_expires_at;
    int times_banned;
    long long first_alert_at;   /* time of the first category flag or ban (0 = none) */
    int lookalike_names;        /* distinct lookalike usernames failed in this activity period */
} IpRecord;

typedef struct {
    char username[EVENT_USER_MAX];
    HashTable *failing_ips;     /* ip -> long long* time of last failure */
    int total_failures;
    int under_attack;           /* 1 while >= DISTRIBUTED_IP_LIMIT IPs fail on it */
    int times_flagged;
} UserStats;

/* One username that was checked against the reference set. The detector
 * keeps these in a hash table: the DP comparison runs ONCE per new username
 * (memoisation); later attempts with the same name are an O(1) lookup.
 * A lookalike entry also collects statistics for the dashboard. */
typedef struct {
    LookalikeMatch match;
    int generation;             /* detector's lookalike_generation when computed */
    int attempts;               /* failed logins with this username              */
    int forgiven;               /* typos forgiven after the real user logged in  */
    char last_ip[EVENT_IP_MAX];
    long long first_seen;
    long long last_seen;
} NameCheck;

/* What the detector says about ONE event (for the live event table). */
typedef struct {
    int blocked;                /* 1 = the IP was already banned          */
    int newly_banned;           /* 1 = this event caused a new ban         */
    int flags;                  /* the IP's categories after the event     */
    double score;               /* the IP's score after the event          */
    char label[32];             /* "Normal", "Failed login", "Blocked", ... */
} EventResult;

typedef struct {
    Settings settings;
    HashTable *ips;
    HashTable *users;
    MaxHeap *ranking;
    CircularQueue *bans;
    AlertList *alerts;

    long long now;              /* simulation clock: newest time seen     */
    long long last_tick;
    long long last_user_prune;

    /* counters for the dashboard */
    long long total_events;
    long long total_failed;
    long long total_success;
    long long blocked_events;
    long long out_of_order_events;
    int total_bans;
    int bans_dropped;           /* only if the ban queue was full          */
    int category_counts[CATEGORY_COUNT];   /* IPs that ever had each category */
    int distributed_usernames;  /* usernames ever flagged                  */

    /* lookalike detection */
    HashTable *references;      /* lowercase name -> LkReference* (kept by reset) */
    HashTable *name_checks;     /* lowercase username -> NameCheck*            */
    int lookalike_generation;   /* +1 whenever references or settings change   */
    LookalikeStats lookalike_stats;
    long long lookalike_events; /* failed logins on a lookalike username       */
    long long name_cache_hits;  /* checks answered from name_checks            */
} Detector;

Detector *detector_create(const Settings *settings);
void detector_destroy(Detector *d);
int  detector_reset(Detector *d);      /* clears all data, keeps the settings */

/* Feed one event. Events should arrive in time order; an older event is
 * treated as happening "now" (and counted in out_of_order_events). */
void detector_process(Detector *d, const LoginEvent *event, EventResult *result);

/* Advance the simulation clock without an event: expires bans and lets the
 * scores of quiet IPs decay. Call it regularly (cheap if nothing changed). */
void detector_tick(Detector *d, long long now);

/* Manual unblock. Also clears the IP's windows so it gets
 * a fresh start. Returns 1 if the IP was banned, 0 otherwise. */
int detector_unblock(Detector *d, const char *ip);

/* New settings. Thresholds apply from the next event; a new ban duration
 * applies to NEW bans only (running bans keep their expiry time). */
void detector_apply_settings(Detector *d, const Settings *settings);

/* Reference names for lookalike detection (protected or registered).
 * Changing them makes every remembered check stale (recomputed lazily). */
int  detector_add_reference(Detector *d, const char *name, int kind);
int  detector_remove_reference(Detector *d, const char *name, int kind);
int  detector_add_default_references(Detector *d);   /* the built-in protected list */
void detector_lookalike_config(const Detector *d, LookalikeConfig *out);

/* Checks one username against the references (uses and fills the memo).
 * Returns the stored NameCheck, or NULL when nothing is checked (no
 * references, feature off, or memo full and the name is harmless). */
const NameCheck *detector_check_username(Detector *d, const char *username);

const IpRecord  *detector_get_ip(const Detector *d, const char *ip);
const UserStats *detector_get_user(const Detector *d, const char *username);
int detector_top(const Detector *d, int k, HeapItem *out);     /* top-K by score */
int detector_active_threats(const Detector *d);  /* IPs with score >= 40% of threshold */

/* Helpers for display */
const char *category_primary_name(int flags);     /* "Fast brute-force", ... or "None" */
const char *category_name_of_bit(int bit_index);  /* 0..CATEGORY_COUNT-1                */
const char *severity_for_score(double score, double threshold);

#endif
