/*
 * app.c - see app.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "app.h"
#include "platform.h"

const char *app_mode_name(AppMode mode) {
    switch (mode) {
    case MODE_RUNNING:  return "running";
    case MODE_PAUSED:   return "paused";
    case MODE_FINISHED: return "finished";
    case MODE_LIVE:     return "live";
    default:            return "idle";
    }
}

static void clear_dashboard_data(App *app) {
    app->live_start = 0;
    app->live_count = 0;
    for (int i = 0; i < TIMELINE_BUCKETS; i++) {
        app->timeline[i].minute = -1;
        app->timeline[i].attempts = app->timeline[i].failed = app->timeline[i].suspicious = 0;
    }
}

/* ---- protected names file ---- */

static void load_protected_names(App *app) {
    char line[128];
    FILE *file = fopen(app->protected_file, "rb");
    if (file == NULL) {                          /* no file yet: built-in list */
        detector_add_default_references(app->detector);
        return;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && isspace((unsigned char)line[n - 1])) line[--n] = '\0';
        char *start = line;
        while (*start == ' ' || *start == '\t') start++;
        if (*start == '\0' || *start == '#') continue;
        detector_add_reference(app->detector, start, LK_REF_PROTECTED);   /* invalid names are ignored */
    }
    fclose(file);
}

static int compare_names(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

/* All protected names, sorted. The caller frees the array (NULL = no memory). */
char (*app_protected_names(const App *app, int *count))[LK_NAME_MAX] {
    const HashTable *refs = app->detector->references;
    char (*names)[LK_NAME_MAX] = malloc(sizeof(*names) * (size_t)(ht_count(refs) + 1));
    *count = 0;
    if (names == NULL) return NULL;
    for (int b = 0; b < refs->bucket_count; b++)
        for (HashNode *n = refs->buckets[b]; n != NULL; n = n->next) {
            const LkReference *ref = (const LkReference *)n->value;
            if (ref->kind & LK_REF_PROTECTED) copy_text(names[(*count)++], LK_NAME_MAX, ref->name);
        }
    qsort(names, (size_t)*count, sizeof *names, compare_names);
    return names;
}

/* Writes the protected names to a temp file, then swaps it in. */
static int save_protected_names(const App *app) {
    int count;
    char (*names)[LK_NAME_MAX] = app_protected_names(app, &count);
    if (names == NULL) return 0;

    char temp[320];
    snprintf(temp, sizeof temp, "%s.tmp", app->protected_file);
    FILE *file = fopen(temp, "wb");
    int ok = file != NULL;
    if (ok) {
        fprintf(file, "# AuthShield protected usernames: lookalikes of these names are flagged as typosquatting.\n"
                      "# One name per line. Registered accounts are checked automatically.\n");
        for (int i = 0; i < count; i++) fprintf(file, "%s\n", names[i]);
        ok = fflush(file) == 0 && !ferror(file);
        ok = fclose(file) == 0 && ok;
    }
    free(names);
    if (ok) ok = platform_replace_file(temp, app->protected_file);
    if (!ok) remove(temp);
    return ok;
}

/* Every registered account is also a reference name. */
static void add_account_reference(const char *key, void *value, void *context) {
    (void)value;
    detector_add_reference((Detector *)context, key, LK_REF_REGISTERED);
}

int app_init(App *app, const char *data_dir) {
    return app_init_files(app, data_dir, NULL, NULL);
}

int app_init_files(App *app, const char *data_dir, const char *users_file, const char *protected_file) {
    Settings defaults;
    char path[300];
    memset(app, 0, sizeof *app);
    settings_set_defaults(&defaults);
    app->detector = detector_create(&defaults);
    if (app->detector == NULL) return 0;
    if (data_dir == NULL) data_dir = "data";
    if (users_file == NULL) {
        snprintf(path, sizeof path, "%s/users.db", data_dir);
        users_file = path;
    }
    if (!auth_init(&app->auth, users_file)) {
        detector_destroy(app->detector);
        app->detector = NULL;
        return 0;
    }
    if (protected_file != NULL) copy_text(app->protected_file, (int)sizeof app->protected_file, protected_file);
    else snprintf(app->protected_file, sizeof app->protected_file, "%s/protected_usernames.txt", data_dir);
    load_protected_names(app);
    ht_for_each(app->auth.accounts, add_account_reference, app->detector);
    stack_init(&app->undo);
    event_list_init(&app->stream);
    sim_config_defaults(&app->sim_config);
    copy_text(app->data_dir, (int)sizeof app->data_dir, data_dir ? data_dir : "data");
    copy_text(app->source, (int)sizeof app->source, "nothing loaded");
    app->speed = 20.0;
    app->mode = MODE_IDLE;
    clear_dashboard_data(app);
    return 1;
}

void app_free(App *app) {
    detector_destroy(app->detector);
    app->detector = NULL;
    event_list_free(&app->stream);
    auth_free(&app->auth);
}

/* ---- dashboard bookkeeping ---- */

static void remember_event(App *app, const LoginEvent *e, const EventResult *r) {
    int slot;
    if (app->live_count < LIVE_EVENT_MAX) {
        slot = (app->live_start + app->live_count) % LIVE_EVENT_MAX;
        app->live_count++;
    } else {                                     /* full: overwrite the oldest */
        slot = app->live_start;
        app->live_start = (app->live_start + 1) % LIVE_EVENT_MAX;
    }
    LiveEvent *le = &app->live[slot];
    le->time = e->timestamp;
    copy_text(le->ip, EVENT_IP_MAX, e->ip);
    copy_text(le->username, EVENT_USER_MAX, e->username);
    le->success = e->success;
    le->blocked = r->blocked;
    le->flags = r->flags;
    le->score = r->score;
    copy_text(le->label, (int)sizeof le->label, r->label);

    long long minute = e->timestamp / 60;
    TimelineBucket *bucket = &app->timeline[minute % TIMELINE_BUCKETS];
    if (bucket->minute != minute) {              /* reuse an old bucket */
        bucket->minute = minute;
        bucket->attempts = bucket->failed = bucket->suspicious = 0;
    }
    bucket->attempts++;
    if (!e->success) bucket->failed++;
    if (r->blocked || r->flags) bucket->suspicious++;
}

const LiveEvent *app_live_get(const App *app, int i) {
    if (i < 0 || i >= app->live_count) return NULL;
    int newest = (app->live_start + app->live_count - 1) % LIVE_EVENT_MAX;
    return &app->live[(newest - i + LIVE_EVENT_MAX) % LIVE_EVENT_MAX];
}

/* ---- replay ---- */

static void rewind_stream(App *app) {
    detector_reset(app->detector);
    clear_dashboard_data(app);
    app->next_index = 0;
    app->clock_fraction = 0.0;
    if (app->source_is_live) {                   /* live: the clock stays real time */
        app->mode = MODE_LIVE;
        return;
    }
    app->sim_clock = app->stream.count > 0 ? app->stream.items[0].timestamp - 1 : 0;
    app->mode = app->stream.count > 0 ? MODE_PAUSED : MODE_IDLE;
}

void app_step(App *app, double wall_now) {
    double elapsed = wall_now - app->last_wall;
    app->last_wall = wall_now;
    if (app->mode != MODE_RUNNING && app->mode != MODE_FINISHED) return;   /* also MODE_LIVE */
    if (elapsed < 0) elapsed = 0;
    if (elapsed > 1.0) elapsed = 1.0;            /* e.g. after a long evaluation */

    /* Once the stream is finished we keep the clock moving (paced like the
     * replay) so that running bans still count down and expire. */
    /* The clock counts whole seconds; keep the leftover fraction for later
     * so that slow speeds still move forward correctly. */
    app->clock_fraction += elapsed * app->speed;
    long long advance = (long long)app->clock_fraction;
    app->clock_fraction -= (double)advance;
    app->sim_clock += advance;

    int processed = 0;
    while (app->next_index < app->stream.count && processed < MAX_EVENTS_PER_STEP &&
           app->stream.items[app->next_index].timestamp <= app->sim_clock) {
        EventResult result;
        const LoginEvent *e = &app->stream.items[app->next_index];
        detector_process(app->detector, e, &result);
        remember_event(app, e, &result);
        app->next_index++;
        processed++;
    }
    if (processed == MAX_EVENTS_PER_STEP && app->next_index < app->stream.count)
        app->sim_clock = app->stream.items[app->next_index].timestamp - 1;   /* catch up next step */
    detector_tick(app->detector, app->sim_clock);
    if (app->next_index >= app->stream.count && app->mode == MODE_RUNNING) app->mode = MODE_FINISHED;
}

void app_start(App *app, double wall_now) {
    if (app->stream.count == 0) return;
    app->mode = MODE_RUNNING;                    /* becomes "finished" again if nothing is left */
    app->last_wall = wall_now;
}

void app_pause(App *app) {
    if (app->mode == MODE_RUNNING || app->mode == MODE_FINISHED) app->mode = MODE_PAUSED;
}

void app_reset(App *app) { rewind_stream(app); }
void app_clear_live(App *app) { app->live_start = 0; app->live_count = 0; }

void app_set_speed(App *app, double speed) {
    if (!(speed >= 0.5)) speed = 0.5;            /* also catches NaN */
    if (speed > 3600.0) speed = 3600.0;
    app->speed = speed;
}

int app_load_simulation(App *app, const SimConfig *config) {
    GroundTruth truth;
    ground_truth_init(&truth);
    int count = sim_generate(config, &app->stream, &truth);
    /* The live dashboard never needs the true labels: free them right away.
     * Only the evaluator (evaluation.c) uses ground truth. */
    ground_truth_free(&truth);
    if (count < 0) {
        event_list_free(&app->stream);
        rewind_stream(app);
        return 0;
    }
    app->sim_config = *config;
    app->source_is_csv = 0;
    app->source_is_live = 0;
    snprintf(app->source, sizeof app->source, "Simulation: %s (seed %llu)",
             sim_label_name(config->attack_type), config->seed);
    rewind_stream(app);
    return count;
}

/* Take over the parsed events and rewind. */
static int finish_csv_load(App *app, const EventList *loaded, const ParseStats *stats, const char *name) {
    event_list_free(&app->stream);
    app->stream = *loaded;
    app->parse_stats = *stats;
    app->source_is_csv = 1;
    app->source_is_live = 0;
    snprintf(app->source, sizeof app->source, "CSV: %.60s", name);
    rewind_stream(app);
    return stats->events_ok;
}

int app_load_csv_file(App *app, const char *path) {
    EventList loaded;
    ParseStats stats = {0, 0, 0, 0, 0};
    event_list_init(&loaded);
    if (parse_file(path, &loaded, &stats) < 0) return -1;      /* keep the old stream */
    const char *slash = strrchr(path, '/');
    return finish_csv_load(app, &loaded, &stats, slash ? slash + 1 : path);
}

int app_load_csv_text(App *app, const char *text, const char *name) {
    EventList loaded;
    ParseStats stats = {0, 0, 0, 0, 0};
    event_list_init(&loaded);
    if (parse_text(text, &loaded, &stats) == 0) {              /* nothing usable: keep the old stream */
        app->parse_stats = stats;
        event_list_free(&loaded);
        return 0;
    }
    return finish_csv_load(app, &loaded, &stats, name ? name : "uploaded file");
}

void app_set_settings(App *app, const Settings *settings) {
    stack_push(&app->undo, &app->detector->settings);   /* remember the old ones */
    detector_apply_settings(app->detector, settings);
}

int app_undo_settings(App *app) {
    Settings previous;
    if (!stack_pop(&app->undo, &previous)) return 0;
    detector_apply_settings(app->detector, &previous);
    return 1;
}

int app_run_evaluation(App *app, unsigned long long base_seed, int seeds, int throughput_events) {
    if (base_seed == 0) base_seed = 1;
    if (seeds < 1) seeds = 1;
    if (seeds > 20) seeds = 20;
    if (throughput_events < 10000) throughput_events = 10000;
    if (throughput_events > 2000000) throughput_events = 2000000;
    return evaluation_run(&app->detector->settings, base_seed, seeds, throughput_events, &app->evaluation);
}

/* ======================= live authentication ======================= */

void app_enter_live(App *app, long long now) {
    if (app->source_is_live) return;
    event_list_free(&app->stream);
    app->source_is_live = 1;
    app->source_is_csv = 0;
    copy_text(app->source, (int)sizeof app->source, "Live authentication");
    rewind_stream(app);                          /* detector + dashboard cleared */
    app->sim_clock = now;
    app->mode = MODE_LIVE;
}

void app_live_tick(App *app, long long now) {
    if (now - app->last_session_sweep >= 1) {
        app->last_session_sweep = now;
        auth_sessions_expire(&app->auth, now);
    }
    if (!app->source_is_live) return;
    if (now > app->sim_clock) app->sim_clock = now;
    detector_tick(app->detector, app->sim_clock);   /* bans end on real time */
}

/* Username as the detector records it: 1-32 printable characters, no
 * spaces, quotes, backslashes or commas, lowercased. */
static int event_username(const char *in, char out[EVENT_USER_MAX]) {
    if (in == NULL) return 0;
    size_t length = strlen(in);
    if (length == 0 || length >= EVENT_USER_MAX) return 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)in[i];
        if (!isgraph(c) || c == '"' || c == '\\' || c == ',') return 0;
        out[i] = (char)tolower(c);
    }
    out[length] = '\0';
    return 1;
}

static long long ban_seconds_left(const Detector *d, const char *ip) {
    const IpRecord *rec = detector_get_ip(d, ip);
    if (rec == NULL || !rec->is_banned) return 0;
    long long left = rec->ban_expires_at - d->now;
    return left > 0 ? left : 0;
}

static void login_result(LoginResult *out, LoginOutcome outcome, const char *message) {
    out->outcome = outcome;
    copy_text(out->message, (int)sizeof out->message, message);
}

static void register_result(RegisterResult *out, RegisterOutcome outcome, const char *message) {
    out->outcome = outcome;
    copy_text(out->message, (int)sizeof out->message, message);
}

/* Feed one real login to the detector and copy its verdict into *out. */
static void process_login(App *app, const LoginEvent *event, EventResult *result, LoginResult *out) {
    detector_process(app->detector, event, result);
    remember_event(app, event, result);
    out->score = result->score;
    out->flags = result->flags;
    copy_text(out->label, (int)sizeof out->label, result->label);
}

void app_auth_login(App *app, const char *username, const char *password, const char *ip,
                    long long now, LoginResult *out) {
    char user[EVENT_USER_MAX];
    EventResult result;
    memset(out, 0, sizeof *out);
    copy_text(out->ip, EVENT_IP_MAX, ip);
    if (!event_username(username, user)) {
        login_result(out, LOGIN_INVALID, "Enter a username (1-32 characters, no spaces)");
        return;
    }
    if (password == NULL || password[0] == '\0' || strlen(password) > AUTH_PASSWORD_MAX) {
        login_result(out, LOGIN_INVALID, "Enter a password (at most 128 characters)");
        return;
    }

    /* 1-2. live mode, real clock; bans that have ended are lifted first */
    app_enter_live(app, now);
    app_live_tick(app, now);
    Detector *d = app->detector;

    LoginEvent event;
    memset(&event, 0, sizeof event);
    event.timestamp = now;
    copy_text(event.ip, EVENT_IP_MAX, ip);
    copy_text(event.username, EVENT_USER_MAX, user);

    /* 3-4. a banned IP is refused BEFORE the password is looked at. The
     * attempt still goes to the detector, which counts it as blocked. */
    if (ban_seconds_left(d, ip) > 0) {
        event.success = 0;
        process_login(app, &event, &result, out);
        app->auth.logins_blocked++;
        out->outcome = LOGIN_BLOCKED;
        out->retry_after = ban_seconds_left(d, ip);
        snprintf(out->message, sizeof out->message,
                 "Blocked by AuthShield: too many suspicious attempts from %s. Try again in %lld s.", ip, out->retry_after);
        return;
    }

    /* 5. verify the password (Argon2id; same cost for unknown usernames) */
    event.success = auth_verify(&app->auth, user, password);

    /* 6-9. the real event goes through the existing detection engine */
    process_login(app, &event, &result, out);

    if (event.success) {
        UserAccount *account = (UserAccount *)ht_get(app->auth.accounts, user);
        if (account != NULL) { account->last_login = now; account->logins++; }
        if (!auth_session_create(&app->auth, user, ip, now, out->token)) {
            login_result(out, LOGIN_ERROR, "Signed in, but no session could be created. Try again.");
            return;
        }
        app->auth.logins_ok++;
        out->outcome = LOGIN_OK;
        snprintf(out->message, sizeof out->message, "Signed in as %s", user);
        return;
    }
    app->auth.logins_failed++;
    /* the same text for "no such user" and "wrong password": no enumeration */
    login_result(out, LOGIN_BAD_CREDENTIALS, "Invalid username or password.");
    if (result.newly_banned) {
        out->blocked_now = 1;
        out->retry_after = ban_seconds_left(d, ip);
        snprintf(out->message, sizeof out->message,
                 "Invalid username or password. This IP is now blocked by AuthShield for %lld s.", out->retry_after);
    }
}

void app_auth_register(App *app, const char *username, const char *password, const char *ip,
                       long long now, RegisterResult *out) {
    char canonical[AUTH_USERNAME_MAX + 1];
    const char *why = "";
    memset(out, 0, sizeof *out);
    copy_text(out->ip, EVENT_IP_MAX, ip);

    app_enter_live(app, now);
    app_live_tick(app, now);
    Detector *d = app->detector;
    if (ban_seconds_left(d, ip) > 0) {
        out->outcome = REG_BLOCKED;
        out->retry_after = ban_seconds_left(d, ip);
        snprintf(out->message, sizeof out->message, "Blocked by AuthShield. Try again in %lld s.", out->retry_after);
        return;
    }
    if (!auth_check_username(username, canonical, &why) || !auth_check_password(password, username, &why)) {
        register_result(out, REG_INVALID, why);
        return;
    }
    if (auth_find(&app->auth, canonical) != NULL) {
        register_result(out, REG_EXISTS, "That username is not available.");
        return;
    }
    const LkReference *ref = lk_reference_get(d->references, canonical);
    if (ref != NULL && (ref->kind & LK_REF_PROTECTED)) {
        out->outcome = REG_RESERVED;
        snprintf(out->message, sizeof out->message, "'%s' is a protected name and cannot be registered.", canonical);
        return;
    }
    /* typosquatting at sign-up: "rnicrosoft" may not be registered at all */
    LookalikeConfig config;
    LookalikeMatch match;
    detector_lookalike_config(d, &config);
    if (lk_check(canonical, d->references, &config, &d->lookalike_stats, &match)) {
        out->outcome = REG_LOOKALIKE;
        snprintf(out->message, sizeof out->message,
                 "Too similar to the existing name '%.32s' (%.0f%% similar: %.70s).",
                 match.target, match.similarity * 100.0, match.reason);
        return;
    }
    AuthCode code = auth_register(&app->auth, canonical, password, now);
    if (code == AUTH_EXISTS) {
        register_result(out, REG_EXISTS, "That username is not available.");
        return;
    }
    if (code != AUTH_OK) {
        register_result(out, REG_ERROR, code == AUTH_STORAGE_ERROR
            ? "The account could not be saved (is the data folder writable?)." : "Password hashing failed.");
        return;
    }
    detector_add_reference(d, canonical, LK_REF_REGISTERED);
    out->outcome = REG_OK;
    snprintf(out->message, sizeof out->message, "Account '%s' created. You can sign in now.", canonical);
}

/* ======================= protected names ======================= */

/* Add or remove a protected name and save the file; rolls back if saving fails. */
static int change_protected_name(App *app, const char *name, int add) {
    char lower[LK_NAME_MAX];
    if (!lk_valid_name(name, lower)) return 0;
    const LkReference *before = lk_reference_get(app->detector->references, lower);
    int had = before != NULL && (before->kind & LK_REF_PROTECTED);
    int ok = add ? detector_add_reference(app->detector, lower, LK_REF_PROTECTED)
                 : detector_remove_reference(app->detector, lower, LK_REF_PROTECTED);
    if (!ok) return 0;
    if (!save_protected_names(app)) {
        if (add && !had) detector_remove_reference(app->detector, lower, LK_REF_PROTECTED);
        else if (!add)   detector_add_reference(app->detector, lower, LK_REF_PROTECTED);
        return 0;
    }
    return 1;
}

int app_protect_name(App *app, const char *name)   { return change_protected_name(app, name, 1); }
int app_unprotect_name(App *app, const char *name) { return change_protected_name(app, name, 0); }
