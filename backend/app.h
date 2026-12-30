/*
 * app.h - application state shared by the HTTP API: the detector, the event
 * stream being replayed, the simulation clock, and data for the dashboard.
 *
 * The simulation clock: when running, every real second advances the
 * simulation clock by 'speed' seconds, and every event whose timestamp is
 * <= the clock is fed to the detector. At speed 20, a 10-minute attack
 * plays in 30 real seconds. Bans expire on THIS clock, so runs are
 * reproducible and do not depend on how fast the computer is.
 *
 * LIVE MODE: the first real login or registration (POST /api/auth/...)
 * switches the engine to live mode: the replay stream is dropped, the
 * detector starts empty, and from then on the clock is the computer's
 * real local time. Every real login attempt becomes a LoginEvent for
 * detector_process(), and a ban really refuses logins from that IP.
 * Loading a simulation or a CSV leaves live mode again.
 */
#ifndef APP_H
#define APP_H

#include "detector.h"
#include "simulator.h"
#include "evaluation.h"
#include "stack.h"
#include "auth.h"

#define LIVE_EVENT_MAX     400    /* events kept for the Live Monitoring table */
#define TIMELINE_BUCKETS   60     /* one bucket per simulated minute           */
#define MAX_EVENTS_PER_STEP 5000  /* keeps the server responsive               */

typedef struct {
    long long time;
    char ip[EVENT_IP_MAX];
    char username[EVENT_USER_MAX];
    int success;
    int blocked;
    int flags;
    double score;
    char label[32];
} LiveEvent;

typedef struct {
    long long minute;      /* simulated minute number this bucket belongs to */
    int attempts;
    int failed;
    int suspicious;        /* events from flagged or blocked IPs            */
} TimelineBucket;

typedef enum { MODE_IDLE = 0, MODE_RUNNING, MODE_PAUSED, MODE_FINISHED, MODE_LIVE } AppMode;

typedef struct {
    Detector *detector;
    SettingsStack undo;              /* old settings for "Undo"             */

    EventList stream;                /* events waiting to be replayed       */
    int next_index;                  /* first event not yet processed       */
    char source[96];                 /* text shown in the dashboard         */
    SimConfig sim_config;            /* last simulation request             */
    ParseStats parse_stats;          /* last CSV load                        */
    int source_is_csv;

    AppMode mode;
    double speed;                    /* simulated seconds per real second   */
    long long sim_clock;
    double clock_fraction;           /* part of a second not yet added      */
    double last_wall;                /* platform_seconds() of the last step */

    LiveEvent live[LIVE_EVENT_MAX];  /* circular buffer, oldest at live_start */
    int live_start;
    int live_count;
    TimelineBucket timeline[TIMELINE_BUCKETS];

    EvalResults evaluation;          /* valid == 0 until evaluation is run   */
    char data_dir[256];              /* where sample_auth.log lives          */

    /* real authentication (auth.h) */
    AuthStore auth;
    int source_is_live;              /* 1 = events come from real logins     */
    int dev_mode;                    /* 1 = simulated client IPs accepted    */
    char protected_file[300];        /* data/protected_usernames.txt         */
    long long last_session_sweep;
} App;

/* ---- results of the two auth workflows ---- */
typedef enum { LOGIN_OK = 0, LOGIN_BAD_CREDENTIALS, LOGIN_BLOCKED, LOGIN_INVALID, LOGIN_ERROR } LoginOutcome;
typedef struct {
    LoginOutcome outcome;
    char message[160];
    char ip[EVENT_IP_MAX];           /* the IP the attempt was counted for   */
    long long retry_after;           /* seconds left on the ban (blocked)    */
    int blocked_now;                 /* this failure started the ban         */
    double score;                    /* IP's threat score after the attempt  */
    int flags;
    char label[32];                  /* what the detector said               */
    char token[AUTH_TOKEN_HEX];      /* new session token (LOGIN_OK only)    */
} LoginResult;

typedef enum { REG_OK = 0, REG_INVALID, REG_EXISTS, REG_RESERVED, REG_LOOKALIKE, REG_BLOCKED, REG_ERROR } RegisterOutcome;
typedef struct {
    RegisterOutcome outcome;
    char message[200];
    char ip[EVENT_IP_MAX];
    long long retry_after;
} RegisterResult;

int  app_init(App *app, const char *data_dir);   /* 1 ok, 0 out of memory */
/* Same, with explicit files (tests use temporary ones). NULL = default
 * (data_dir/users.db, data_dir/protected_usernames.txt). */
int  app_init_files(App *app, const char *data_dir, const char *users_file, const char *protected_file);
void app_free(App *app);

/* Advance the clock and feed due events. Call often (every ~100 ms). */
void app_step(App *app, double wall_now);

void app_start(App *app, double wall_now);
void app_pause(App *app);
void app_reset(App *app);          /* rewind the current stream, clear detector */
void app_clear_live(App *app);     /* clear the Live Monitoring table only      */
void app_set_speed(App *app, double speed);

/* Replace the stream. The detector is reset and the replay starts paused. */
int app_load_simulation(App *app, const SimConfig *config);
int app_load_csv_file(App *app, const char *path);     /* -1 cannot open */
int app_load_csv_text(App *app, const char *text, const char *name);

void app_set_settings(App *app, const Settings *settings);  /* pushes the old ones */
int  app_undo_settings(App *app);                          /* 1 ok, 0 nothing   */

int  app_run_evaluation(App *app, unsigned long long base_seed, int seeds, int throughput_events);

const LiveEvent *app_live_get(const App *app, int i);      /* 0 = newest */

/* ---- live authentication ---- */
void app_enter_live(App *app, long long now);   /* no-op if already live */
/* Call often with platform_local_epoch(): moves the live clock (bans end on
 * time) and ends expired sessions. Does nothing to a replay. */
void app_live_tick(App *app, long long now);

/* The full login workflow: live mode -> is the IP banned? -> verify the
 * password (Argon2id) -> LoginEvent -> detector_process -> session.
 * username/password come straight from the request; ip is already decided
 * (socket address, or the simulated one in dev mode). */
void app_auth_login(App *app, const char *username, const char *password, const char *ip,
                    long long now, LoginResult *out);
void app_auth_register(App *app, const char *username, const char *password, const char *ip,
                       long long now, RegisterResult *out);

/* Protected names (lookalike reference set). Saved to protected_file. */
/* All protected names, sorted; free() the result. NULL = out of memory. */
char (*app_protected_names(const App *app, int *count))[LK_NAME_MAX];
int  app_protect_name(App *app, const char *name);    /* 1 ok, 0 invalid / not saved */
int  app_unprotect_name(App *app, const char *name);  /* 1 ok, 0 not protected / not saved */
const char *app_mode_name(AppMode mode);

#endif
