/*
 * api.c - JSON API used by the dashboard. JavaScript never detects anything:
 * it asks for /api/state and shows what this C code computed.
 *
 *   GET  /api/state              everything the dashboard shows
 *   POST /api/start | pause | reset | clear
 *   POST /api/speed              speed=20
 *   POST /api/simulate           type=fast&attempts=60&ips=1&username=admin&seed=7&users=25
 *   POST /api/load_sample        loads data/sample_auth.log
 *   POST /api/upload             body = raw CSV text (name in ?name=...)
 *   POST /api/settings           short=5&medium=8&long=15&score=60&ban=300 (+ optional weights)
 *   POST /api/settings/undo
 *   POST /api/settings/defaults
 *   POST /api/unblock            ip=1.2.3.4
 *   POST /api/evaluate           seeds=5&events=300000
 *
 * Real authentication (see app.c for the workflow, docs/AUTH.md for details):
 *   POST /api/auth/register      username=..&password=..[&client_ip=.. dev mode only]
 *   POST /api/auth/login         username=..&password=..[&client_ip=..]
 *   POST /api/auth/logout
 *   GET  /api/auth/me            who is signed in (session cookie)
 *   GET  /api/ip?ip=1.2.3.4      one IP's detector record
 *
 * Lookalike usernames:
 *   POST /api/lookalike/check    name=..[&target=..][&mode=raw]  edit distance + DP table
 *   POST /api/lookalike/protect  name=..      add a protected name
 *   POST /api/lookalike/unprotect name=..     remove one
 *
 * Auth POSTs must carry "X-Requested-With: AuthShield". A web page from
 * another site cannot add that header without our permission (CORS), so
 * this blocks cross-site request forgery.
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "parser.h"
#include "platform.h"

/* ======================= helpers ======================= */
/* sb_json (json.c) writes JSON from a pattern: ' means ", %s text, %d int,
 * %l long long, %g double, %b true/false, %t date and time. */

static int ok_message(StrBuf *out, const char *message) {
    sb_json(out, "{'ok':true,'message':%s}", message);
    return 200;
}

static int error_message(StrBuf *out, int status, const char *message) {
    sb_json(out, "{'ok':false,'error':%s}", message);
    return status;
}

/* Comma before every list item except the first one. */
static void comma(StrBuf *out, int *items) {
    if ((*items)++ > 0) sb_append(out, ",");
}

/* ======================= state pieces ======================= */

static void add_settings(StrBuf *out, const Settings *s) {
    sb_json(out, "{'short_threshold':%d,'medium_threshold':%d,'long_threshold':%d,'score_threshold':%g,'ban_duration':%d,",
            s->short_threshold, s->medium_threshold, s->long_threshold, s->score_threshold, s->ban_duration);
    sb_json(out, "'weights':{'short':%g,'medium':%g,'long':%g,'username':%g,'target':%g,'recent':%g,'lookalike':%g},",
            s->weight_short, s->weight_medium, s->weight_long, s->weight_username, s->weight_target,
            s->weight_recent, s->weight_lookalike);
    sb_json(out, "'windows':{'short':%d,'medium':%d,'long':%d},", SHORT_WINDOW, MEDIUM_WINDOW, LONG_WINDOW);
    sb_json(out, "'lookalike':{'enabled':%b,'max_distance':%d,'min_length':%d,'min_similarity':%g},",
            s->lookalike_enabled, s->lookalike_max_distance, s->lookalike_min_length, s->lookalike_min_similarity);
    sb_json(out, "'fixed':{'stuffing_usernames':%d,'stuffing_min_failures':%d,'distributed_ips':%d,'distributed_min_failures':%d}}",
            STUFFING_USERNAME_LIMIT, STUFFING_MIN_FAILURES, DISTRIBUTED_IP_LIMIT, DISTRIBUTED_MIN_FAILURES);
}

static void add_ip_object(StrBuf *out, const Detector *d, const IpRecord *rec) {
    int all_flags = rec->flags | rec->ever_flags, names = 0;
    long long remaining = rec->is_banned ? rec->ban_expires_at - d->now : 0;
    sb_json(out, "{'ip':%s,'score':%g,'severity':%s,'category':%s,'categories':[", rec->ip, rec->score,
            severity_for_score(rec->score, d->settings.score_threshold),
            category_primary_name(rec->flags ? rec->flags : rec->ever_flags));
    for (int bit = 0; bit < CATEGORY_COUNT; bit++) {
        if (!(all_flags & (1 << bit))) continue;
        comma(out, &names);
        sb_json_string(out, category_name_of_bit(bit));
    }
    sb_json(out, "],'short':%d,'medium':%d,'long':%d,'distinct_usernames':%d,'failed':%d,'successes':%d,'attempts':%d,",
            deque_size(rec->short_window), deque_size(rec->medium_window), deque_size(rec->long_window),
            ht_count(rec->failed_usernames), rec->total_failures, rec->total_successes, rec->total_attempts);
    sb_json(out, "'blocked_attempts':%d,'banned':%b,'times_banned':%d,'ban_remaining':%l,'lookalike_names':%d}",
            rec->blocked_attempts, rec->is_banned, rec->times_banned, remaining > 0 ? remaining : 0LL, rec->lookalike_names);
}

/* The ten highest scores, best first (Threat intelligence table). */
static void add_top(StrBuf *out, const Detector *d) {
    HeapItem top[10];
    int count = detector_top(d, 10, top), items = 0;
    sb_append(out, "[");
    for (int i = 0; i < count; i++) {
        const IpRecord *rec = detector_get_ip(d, top[i].key);
        if (rec == NULL) continue;
        comma(out, &items);
        add_ip_object(out, d, rec);
    }
    sb_append(out, "]");
}

/* The first 15 slots of the heap ARRAY in their real order (the 3D tree). */
static void add_heap(StrBuf *out, const MaxHeap *heap) {
    sb_append(out, "[");
    for (int i = 0, items = 0; i < heap->size && i < 15; i++) {
        comma(out, &items);
        sb_json(out, "{'ip':%s,'score':%g}", heap->items[i].key, heap->items[i].priority);
    }
    sb_append(out, "]");
}

/* Walk the circular queue from the front (ends soonest) to the rear. */
static void add_blocked(StrBuf *out, const Detector *d) {
    int items = 0;
    sb_append(out, "[");
    for (int i = 0; i < cq_size(d->bans); i++) {
        const BanEntry *b = cq_get(d->bans, i);
        if (!b->active) continue;                    /* manually unblocked */
        long long remaining = b->expires_at - d->now;
        comma(out, &items);
        sb_json(out, "{'ip':%s,'reason':%s,'score':%g,'blocked_at':%t,'expires_at':%t,'remaining':%l,'duration':%l}",
                b->ip, b->reason, b->score, b->blocked_at, b->expires_at,
                remaining > 0 ? remaining : 0LL, b->expires_at - b->blocked_at);
    }
    sb_append(out, "]");
}

static void add_alerts(StrBuf *out, const Detector *d, int max) {
    int items = 0;
    sb_append(out, "[");
    for (const AlertNode *a = d->alerts->head; a != NULL && items < max; a = a->next) {
        comma(out, &items);
        sb_json(out, "{'id':%d,'time':%t,'ip':%s,'username':%s,'category':%s,'severity':%s,'score':%g,'message':%s}",
                a->id, a->time, a->ip, a->username, a->category, a->severity, a->score, a->message);
    }
    sb_append(out, "]");
}

static void add_events(StrBuf *out, const App *app, int max) {
    int items = 0;
    sb_append(out, "[");
    while (items < app->live_count && items < max) {
        const LiveEvent *e = app_live_get(app, items);
        comma(out, &items);
        sb_json(out, "{'time':%t,'ip':%s,'username':%s,'status':%s,'blocked':%b,'label':%s,'score':%g}",
                e->time, e->ip, e->username, e->success ? "SUCCESS" : "FAILED", e->blocked, e->label, e->score);
    }
    sb_append(out, "]");
}

/* The last 30 simulated minutes, oldest first. */
static void add_timeline(StrBuf *out, const App *app) {
    const char *names[3] = {"attempts", "failed", "suspicious"};
    long long first = app->sim_clock / 60 - 29;
    sb_append(out, "{\"labels\":[");
    for (int k = 0; k < 30; k++) {
        long long minute_of_day = ((first + k) % 1440 + 1440) % 1440;
        sb_appendf(out, "%s\"%02lld:%02lld\"", k ? "," : "", minute_of_day / 60, minute_of_day % 60);
    }
    sb_append(out, "]");
    for (int series = 0; series < 3; series++) {
        sb_appendf(out, ",\"%s\":[", names[series]);
        for (int k = 0; k < 30; k++) {
            long long minute = first + k;
            const TimelineBucket *b = &app->timeline[(minute % TIMELINE_BUCKETS + TIMELINE_BUCKETS) % TIMELINE_BUCKETS];
            int value = series == 0 ? b->attempts : series == 1 ? b->failed : b->suspicious;
            sb_appendf(out, "%s%d", k ? "," : "", b->minute == minute ? value : 0);
        }
        sb_append(out, "]");
    }
    sb_append(out, "}");
}

static void add_lookalike_evaluation(StrBuf *out, const LookalikeEval *k, const Settings *s) {
    int examples = 0, techniques = 0;
    sb_json(out, "{'references':%d,'legit_names':%d,'legit_flagged':%d,'max_distance':%d,'min_similarity':%g,"
            "'checks_per_second':%g,'false_examples':[", k->references, k->legit_names, k->legit_flagged,
            s->lookalike_max_distance, s->lookalike_min_similarity, k->checks_per_second);
    for (int i = 0; i < k->legit_flagged && i < 3; i++) {
        comma(out, &examples);
        sb_json(out, "{'name':%s,'target':%s}", k->false_examples[i], k->false_targets[i]);
    }
    sb_append(out, "],\"techniques\":[");
    for (int t = 0; t < LKV_COUNT; t++) {
        comma(out, &techniques);
        sb_json(out, "{'name':%s,'variants':%d,'detected':%g,'right_target':%g}", sim_lookalike_technique_name(t),
                k->variants[t], eval_rate(k->detected[t], k->variants[t]), eval_rate(k->right_target[t], k->variants[t]));
    }
    sb_append(out, "]}");
}

static void add_evaluation(StrBuf *out, const EvalResults *r) {
    if (!r->valid) { sb_append(out, "null"); return; }
    int attackers = 0, proposed_hits = 0, baseline_hits = 0, items = 0;
    sb_json(out, "{'runs':%d,'events':%l,'seed':%l,'types':[", r->runs, r->accuracy_events, (long long)r->base_seed);
    for (int l = LABEL_FAST; l < LABEL_COUNT; l++) {
        int ips = r->ip_count[l];
        attackers += ips;
        proposed_hits += r->proposed_detected[l];
        baseline_hits += r->baseline_detected[l];
        comma(out, &items);
        sb_json(out, "{'name':%s,'ips':%d,'proposed_detect':%g,'proposed_fnr':%g,'proposed_correct':%g,'proposed_blocked':%g,",
                sim_label_name(l), ips, eval_rate(r->proposed_detected[l], ips), eval_rate(ips - r->proposed_detected[l], ips),
                eval_rate(r->proposed_correct[l], ips), eval_rate(r->proposed_blocked[l], ips));
        sb_json(out, "'baseline_detect':%g,'proposed_delay':%g,'baseline_delay':%g}",     /* NAN is written as null */
                eval_rate(r->baseline_detected[l], ips),
                r->proposed_detected[l] > 0 ? r->proposed_delay[l] : (double)NAN,
                r->baseline_detected[l] > 0 ? r->baseline_delay[l] : (double)NAN);
    }
    int normal = r->ip_count[LABEL_NORMAL];
    sb_json(out, "],'normal_ips':%d,'proposed_fp':%g,'proposed_fp_blocked':%g,'baseline_fp':%g,'proposed_fnr':%g,'baseline_fnr':%g,",
            normal, eval_rate(r->proposed_detected[LABEL_NORMAL], normal), eval_rate(r->proposed_blocked[LABEL_NORMAL], normal),
            eval_rate(r->baseline_detected[LABEL_NORMAL], normal),
            eval_rate(attackers - proposed_hits, attackers), eval_rate(attackers - baseline_hits, attackers));
    sb_json(out, "'throughput_events':%l,'proposed_eps':%g,'baseline_eps':%g,'proposed_seconds':%g,'baseline_seconds':%g,",
            r->throughput_events, r->proposed_eps, r->baseline_eps, r->proposed_seconds, r->baseline_seconds);
    const Settings *s = &r->settings_used;
    sb_json(out, "'short_threshold':%d,'medium_threshold':%d,'long_threshold':%d,'lookalike':",
            s->short_threshold, s->medium_threshold, s->long_threshold);
    add_lookalike_evaluation(out, &r->lookalike, s);
    sb_json(out, ",'score_threshold':%g}", s->score_threshold);
}

/* IPs that look suspicious right now: a category flag, a ban, or a threat
 * score of at least 40 % of the ban score. One pass over the IP table. */
static int count_suspicious_ips(const Detector *d) {
    int count = 0;
    for (int b = 0; b < d->ips->bucket_count; b++)
        for (const HashNode *n = d->ips->buckets[b]; n != NULL; n = n->next) {
            const IpRecord *rec = (const IpRecord *)n->value;
            if (rec->flags || rec->is_banned || rec->score >= d->settings.score_threshold * 0.4) count++;
        }
    return count;
}

/* newest last_seen first */
static int compare_checks(const void *a, const void *b) {
    const NameCheck *x = *(const NameCheck *const *)a, *y = *(const NameCheck *const *)b;
    if (x->last_seen != y->last_seen) return x->last_seen > y->last_seen ? -1 : 1;
    return strcmp(x->match.name, y->match.name);
}

static void add_lookalike(StrBuf *out, const App *app) {
    const Detector *d = app->detector;
    const LookalikeStats *st = &d->lookalike_stats;

    /* protected names, sorted. Registered account names are only COUNTED:
     * a list would let anyone collect valid usernames. */
    int count = 0, registered = 0, total = 0, items = 0;
    char (*names)[LK_NAME_MAX] = app_protected_names(app, &count);
    for (int b = 0; b < d->references->bucket_count; b++)
        for (const HashNode *n = d->references->buckets[b]; n != NULL; n = n->next)
            if (((const LkReference *)n->value)->kind & LK_REF_REGISTERED) registered++;
    sb_append(out, "{\"protected\":[");
    for (int i = 0; i < count; i++) sb_json(out, i ? ",%s" : "%s", names[i]);
    free(names);
    sb_json(out, "],'registered':%d,'references':%d,'events':%l,'memo_entries':%d,'memo_hits':%l,",
            registered, ht_count(d->references), d->lookalike_events, ht_count(d->name_checks), d->name_cache_hits);
    sb_json(out, "'checks':%l,'comparisons':%l,'pruned':%l,'dp_tables':%l,'dp_cells':%l,",
            st->checks, st->comparisons, st->pruned, st->dp_tables, st->dp_cells);

    /* lookalike names that were actually tried, newest first */
    const NameCheck **found = malloc(sizeof(*found) * (size_t)(ht_count(d->name_checks) + 1));
    for (int b = 0; found != NULL && b < d->name_checks->bucket_count; b++)
        for (const HashNode *n = d->name_checks->buckets[b]; n != NULL; n = n->next) {
            const NameCheck *c = (const NameCheck *)n->value;
            if (c->match.is_lookalike && c->attempts > 0) found[total++] = c;
        }
    if (found != NULL) qsort(found, (size_t)total, sizeof *found, compare_checks);
    sb_json(out, "'names_flagged':%d,'recent':[", total);
    while (items < total && items < 40) {
        const NameCheck *c = found[items];
        const LookalikeMatch *m = &c->match;
        comma(out, &items);
        sb_json(out, "{'name':%s,'target':%s,'target_kind':%s,'distance':%d,'raw_distance':%d,'similarity':%g,'reason':%s,",
                m->name, m->target, (m->target_kind & LK_REF_PROTECTED) ? "protected" : "registered",
                m->distance, m->raw_distance, (double)m->similarity, m->reason);
        sb_json(out, "'attempts':%d,'forgiven':%d,'last_ip':%s,'first_seen':%t,'last_seen':%t}",
                c->attempts, c->forgiven, c->last_ip, c->first_seen, c->last_seen);
    }
    free(found);
    sb_append(out, "]}");
}

static void add_auth(StrBuf *out, const App *app) {
    const AuthStore *a = &app->auth;
    sb_json(out, "{'users':%d,'sessions':%d,'registrations':%l,'logins_ok':%l,'logins_failed':%l,'logins_blocked':%l,",
            auth_account_count(a), auth_session_count(a), a->registrations, a->logins_ok, a->logins_failed, a->logins_blocked);
    sb_json(out, "'sessions_created':%l,'file_lines_skipped':%d,", a->sessions_created, a->file_lines_skipped);
    sb_json(out, "'hash':{'algorithm':'Argon2id','memory_kib':%d,'passes':%d,'lanes':%d,'salt_bytes':%d,'last_ms':%g},",
            AUTH_ARGON2_M_KIB, AUTH_ARGON2_T, AUTH_ARGON2_P, AUTH_SALT_BYTES, a->last_hash_ms);
    sb_json(out, "'session_idle':%d,'session_max':%d}", AUTH_SESSION_IDLE, AUTH_SESSION_ABSOLUTE);
}

/* Shape of one hash table: how full it is and how long the chains are. */
static void add_table_stats(StrBuf *out, const char *name, const char *purpose, const HashTable *t) {
    int longest = 0, used = 0;
    for (int b = 0; b < t->bucket_count; b++) {
        int length = 0;
        for (const HashNode *n = t->buckets[b]; n != NULL; n = n->next) length++;
        if (length > 0) used++;
        if (length > longest) longest = length;
    }
    sb_json(out, "{'name':%s,'purpose':%s,'count':%d,'buckets':%d,'used_buckets':%d,'longest_chain':%d,'load':%g}",
            name, purpose, t->count, t->bucket_count, used, longest,
            t->bucket_count ? (double)t->count / t->bucket_count : 0.0);
}

/* Live numbers of every data structure (Performance page). */
static void add_dsa(StrBuf *out, const App *app) {
    const Detector *d = app->detector;
    const LookalikeStats *st = &d->lookalike_stats;
    const struct { const char *name, *purpose; const HashTable *table; } tables[] = {
        {"IP records", "IP -> windows, score, flags", d->ips},
        {"Username stats", "username -> IPs failing on it", d->users},
        {"User accounts", "username -> Argon2id hash", app->auth.accounts},
        {"Sessions", "token digest -> session", app->auth.sessions},
        {"Reference names", "protected + registered names", d->references},
        {"Lookalike memo", "username -> edit-distance result", d->name_checks},
        {"Heap index", "IP -> position in the heap", d->ranking->index_of},
    };
    int items = 0, height = 0;
    long long stamps = 0, slots = 0;
    for (int b = 0; b < d->ips->bucket_count; b++)
        for (const HashNode *n = d->ips->buckets[b]; n != NULL; n = n->next) {
            const IpRecord *rec = (const IpRecord *)n->value;
            stamps += deque_size(rec->short_window) + deque_size(rec->medium_window) + deque_size(rec->long_window);
            slots += rec->short_window->capacity + rec->medium_window->capacity + rec->long_window->capacity;
        }
    for (int size = d->ranking->size; size > 0; size /= 2) height++;

    sb_append(out, "{\"hash_tables\":[");
    while (items < 7) {
        int i = items;
        comma(out, &items);
        add_table_stats(out, tables[i].name, tables[i].purpose, tables[i].table);
    }
    sb_json(out, "],'heap':{'size':%d,'capacity':%d,'height':%d},'deques':{'ips':%d,'timestamps':%l,'slots':%l},",
            d->ranking->size, d->ranking->capacity, height, ht_count(d->ips), stamps, slots);
    sb_json(out, "'ban_queue':{'size':%d,'capacity':%d,'active':%d,'front':%d,'rear':%d},",
            cq_size(d->bans), d->bans->capacity, cq_active_count(d->bans), d->bans->front, d->bans->rear);
    sb_json(out, "'alert_list':{'size':%d,'max':%d,'created':%d},'undo_stack':{'size':%d,'capacity':%d},",
            alert_list_size(d->alerts), d->alerts->max_size, d->alerts->next_id - 1,
            stack_size(&app->undo), SETTINGS_STACK_CAPACITY);
    sb_json(out, "'live_ring':{'size':%d,'capacity':%d},'dp':{'tables':%l,'cells':%l,'pruned':%l,'memo_hits':%l,'max_table':%d}}",
            app->live_count, LIVE_EVENT_MAX, st->dp_tables, st->dp_cells, st->pruned, d->name_cache_hits, LK_NAME_MAX * LK_NAME_MAX);
}

void api_build_state(const App *app, StrBuf *out) {
    const Detector *d = app->detector;
    const ParseStats *p = &app->parse_stats;
    const SimConfig *c = &app->sim_config;
    char clock_text[24] = "";
    if (app->stream.count || app->source_is_live) format_datetime(app->sim_clock, clock_text, sizeof clock_text);

    sb_json(out, "{'mode':%s,'source':%s,'speed':%g,'sim_time':%s,'live':%b,'dev_mode':%b,'progress':{'processed':%d,'total':%d},",
            app_mode_name(app->mode), app->source, app->speed, clock_text, app->source_is_live, app->dev_mode,
            app->next_index, app->stream.count);
    sb_json(out, "'counters':{'total_attempts':%l,'failed':%l,'success':%l,'blocked_events':%l,'active_threats':%d,'blocked_ips':%d,",
            d->total_events, d->total_failed, d->total_success, d->blocked_events,
            detector_active_threats(d), cq_active_count(d->bans));
    sb_json(out, "'total_bans':%d,'tracked_ips':%d,'alerts':%d,'out_of_order':%l,'bans_dropped':%d,",
            d->total_bans, ht_count(d->ips), d->alerts->next_id - 1, d->out_of_order_events, d->bans_dropped);
    sb_json(out, "'suspicious_ips':%d,'lookalike_events':%l},'categories':[", count_suspicious_ips(d), d->lookalike_events);
    for (int bit = 0, items = 0; bit < CATEGORY_COUNT; bit++) {
        comma(out, &items);
        sb_json(out, "{'name':%s,'ips':%d}", category_name_of_bit(bit), d->category_counts[bit]);
    }
    sb_json(out, "],'distributed_usernames':%d", d->distributed_usernames);
    sb_append(out, ",\"timeline\":");  add_timeline(out, app);
    sb_append(out, ",\"top\":");       add_top(out, d);
    sb_append(out, ",\"heap3d\":");    add_heap(out, d->ranking);
    sb_append(out, ",\"blocked\":");   add_blocked(out, d);
    sb_append(out, ",\"alerts\":");    add_alerts(out, d, 60);
    sb_append(out, ",\"events\":");    add_events(out, app, 300);
    sb_append(out, ",\"settings\":");  add_settings(out, &d->settings);
    sb_json(out, ",'undo_available':%d,'parse':{'is_csv':%b,'lines':%d,'events':%d,'ignored':%d,'malformed':%d,'first_bad_line':%d},",
            stack_size(&app->undo), app->source_is_csv, p->lines_read, p->events_ok, p->ignored, p->malformed, p->first_bad_line);
    sb_json(out, "'sim_config':{'type':%d,'attempts':%d,'ips':%d,'users':%d,'seed':%l,'username':%s},'evaluation':",
            c->attack_type, c->attempts, c->attacker_ips, c->normal_users, (long long)c->seed, c->target_username);
    add_evaluation(out, &app->evaluation);
    sb_append(out, ",\"lookalike\":"); add_lookalike(out, app);
    sb_append(out, ",\"auth\":");      add_auth(out, app);
    sb_append(out, ",\"dsa\":");       add_dsa(out, app);
    sb_append(out, "}");
}

/* ======================= actions ======================= */

static int attack_type_from_text(const char *text) {
    /* same order as the LABEL_... numbers; the last one is SIM_MIXED */
    static const char *names[] = {"normal", "fast", "slow", "stuffing", "distributed", "lookalike", "mixed"};
    for (int i = 0; i < 7; i++)
        if (strcmp(text, names[i]) == 0) return i;
    return -1;
}

/* Reads an optional number. Returns 0 only if it is present but out of range. */
static int read_in_range(const char *body, const char *key, int low, int high, int *out) {
    int number;
    if (!form_get_int(body, key, &number)) return 1;
    if (number < low || number > high) return 0;
    *out = number;
    return 1;
}

static int handle_simulate(App *app, const char *body, double wall_now, StrBuf *out) {
    SimConfig c;
    char text[48];
    int number;
    sim_config_defaults(&c);
    if (!form_get(body, "type", text, sizeof text) || (c.attack_type = attack_type_from_text(text)) < 0)
        return error_message(out, 400, "type must be normal, fast, slow, stuffing, distributed, lookalike or mixed");
    if (!read_in_range(body, "attempts", 1, 5000, &c.attempts)) return error_message(out, 400, "attempts must be 1..5000");
    if (!read_in_range(body, "ips", 1, 500, &c.attacker_ips))   return error_message(out, 400, "ips must be 1..500");
    if (!read_in_range(body, "users", 0, 500, &c.normal_users)) return error_message(out, 400, "users must be 0..500");
    if (form_get_int(body, "seed", &number) && number >= 0) c.seed = (unsigned long long)number;
    if (form_get(body, "username", text, sizeof text) && text[0] != '\0') {
        LoginEvent probe;          /* reuse the parser's username rules */
        char line[128];
        snprintf(line, sizeof line, "2026-01-01 00:00:00,1.1.1.1,%s,FAILED", text);
        if (!parse_line(line, &probe)) return error_message(out, 400, "username: 1-32 characters, no spaces");
        copy_text(c.target_username, EVENT_USER_MAX, text);
    }
    if (app_load_simulation(app, &c) < 0) return error_message(out, 500, "out of memory");
    if (!form_get(body, "autostart", text, sizeof text) || strcmp(text, "0") != 0) app_start(app, wall_now);
    sb_json(out, "{'ok':true,'events':%d}", app->stream.count);
    return 200;
}

static int handle_settings(App *app, const char *body, StrBuf *out) {
    Settings s = app->detector->settings;      /* start from the current values */
    const struct { const char *key; int *value; } whole[] = {
        {"short", &s.short_threshold}, {"medium", &s.medium_threshold}, {"long", &s.long_threshold},
        {"ban", &s.ban_duration}, {"lk_enabled", &s.lookalike_enabled},
        {"lk_distance", &s.lookalike_max_distance}, {"lk_min_length", &s.lookalike_min_length},
    };
    const struct { const char *key; double *value; } decimal[] = {
        {"score", &s.score_threshold}, {"w_short", &s.weight_short}, {"w_medium", &s.weight_medium},
        {"w_long", &s.weight_long}, {"w_username", &s.weight_username}, {"w_target", &s.weight_target},
        {"w_recent", &s.weight_recent}, {"w_lookalike", &s.weight_lookalike}, {"lk_similarity", &s.lookalike_min_similarity},
    };
    for (int i = 0; i < 7; i++) form_get_int(body, whole[i].key, whole[i].value);
    for (int i = 0; i < 9; i++) form_get_double(body, decimal[i].key, decimal[i].value);
    int unchanged = settings_validate(&s);
    app_set_settings(app, &s);
    return ok_message(out, unchanged ? "Settings saved" : "Settings saved (some values were adjusted into the allowed range)");
}

/* ======================= authentication ======================= */

/* The session token from "Cookie: a=b; as_session=<64 hex>; c=d". */
static int cookie_token(const char *cookie, char token[AUTH_TOKEN_HEX]) {
    const char *name = SESSION_COOKIE "=";
    size_t name_length = strlen(name);
    token[0] = '\0';
    for (const char *p = cookie; p != NULL && *p != '\0'; ) {
        while (*p == ' ' || *p == ';') p++;
        if (strncmp(p, name, name_length) == 0) {
            const char *v = p + name_length;
            int n = 0;
            while (v[n] != '\0' && v[n] != ';' && v[n] != ' ' && n < AUTH_TOKEN_HEX - 1) { token[n] = v[n]; n++; }
            token[n] = '\0';
            return n == AUTH_TOKEN_HEX - 1;
        }
        p = strchr(p, ';');
    }
    return 0;
}

/* Which IP does this attempt count for? The socket address - except in
 * dev mode, where the Live Login page may name a simulated IP (clearly
 * marked) so that one laptop can play several attackers. A client-supplied
 * IP is NEVER used when dev mode is off. Returns 0 (and writes a 400 error)
 * if a simulated IP is invalid. */
static int decide_ip(const App *app, const ApiRequest *r, char ip[EVENT_IP_MAX], int *simulated, StrBuf *out,
                     int *status) {
    char wanted[48];
    *simulated = 0;
    copy_text(ip, EVENT_IP_MAX, r->client_ip && r->client_ip[0] ? r->client_ip : "127.0.0.1");
    if (form_get(r->body, "client_ip", wanted, sizeof wanted) && wanted[0] != '\0') {
        if (!app->dev_mode) return 1;               /* ignored outside dev mode */
        if (!is_valid_ipv4_text(wanted)) {
            *status = error_message(out, 400, "Simulated IP must look like 203.0.113.7");
            return 0;
        }
        copy_text(ip, EVENT_IP_MAX, wanted);
        *simulated = 1;
    }
    return 1;
}

/* Reads username and password. Returns 0 (and writes a 400 error) if one is
 * missing, too long or contains %00. The password buffer must be wiped by
 * the caller. */
static int read_credentials(const char *body, char user[64], char password[AUTH_PASSWORD_MAX + 2],
                            StrBuf *out, int *status) {
    int u = form_get_checked(body, "username", user, 64);
    int p = form_get_checked(body, "password", password, AUTH_PASSWORD_MAX + 2);
    if (u != FORM_OK || user[0] == '\0') {
        *status = error_message(out, 400, u == FORM_TOO_LONG ? "Username is too long" : "Username is required");
        return 0;
    }
    if (p != FORM_OK || password[0] == '\0') {
        *status = error_message(out, 400, p == FORM_TOO_LONG ? "Password is too long (max 128 characters)"
                                                            : "Password is required");
        return 0;
    }
    return 1;
}

/* Shared start of /register and /login: picks the IP, checks both fields,
 * and wipes the password buffer if anything is invalid. */
static int read_auth_request(const App *app, const ApiRequest *r, char user[64],
                             char password[AUTH_PASSWORD_MAX + 2], char ip[EVENT_IP_MAX],
                             int *simulated, StrBuf *out, int *status) {
    if (!decide_ip(app, r, ip, simulated, out, status)) return 0;
    if (!read_credentials(r->body, user, password, out, status)) {
        platform_secure_zero(password, AUTH_PASSWORD_MAX + 2);
        return 0;
    }
    return 1;
}

static void set_session_cookie(ApiExtras *x, const char *token, int max_age) {
    snprintf(x->set_cookie, sizeof x->set_cookie, "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d",
             SESSION_COOKIE, token, max_age);
}

static int handle_register(App *app, const ApiRequest *r, StrBuf *out, ApiExtras *x) {
    static const char *codes[] = {"created", "invalid", "exists", "reserved", "lookalike", "blocked", "error"};
    char user[64], password[AUTH_PASSWORD_MAX + 2], ip[EVENT_IP_MAX];
    int status = 400, simulated = 0;
    RegisterResult result;
    if (!read_auth_request(app, r, user, password, ip, &simulated, out, &status)) return status;
    app_auth_register(app, user, password, ip, r->epoch_now, &result);
    platform_secure_zero(password, sizeof password);
    switch (result.outcome) {
    case REG_OK:      status = 201; break;
    case REG_INVALID: status = 400; break;
    case REG_BLOCKED: status = 429; x->retry_after = result.retry_after; break;
    case REG_ERROR:   status = 500; break;
    default:          status = 409; break;        /* exists, reserved, lookalike */
    }
    sb_json(out, status == 201 ? "{'ok':true,'message':%s," : "{'ok':false,'error':%s,", result.message);
    sb_json(out, "'code':%s,'ip':%s,'simulated_ip':%b", codes[result.outcome], ip, simulated);
    if (result.outcome == REG_BLOCKED) sb_json(out, ",'retry_after':%l", result.retry_after);
    sb_append(out, "}");
    return status;
}

static int handle_login(App *app, const ApiRequest *r, StrBuf *out, ApiExtras *x) {
    static const char *codes[] = {"ok", "invalid_credentials", "blocked", "invalid", "error"};
    char user[64], password[AUTH_PASSWORD_MAX + 2], ip[EVENT_IP_MAX], old_token[AUTH_TOKEN_HEX];
    int status = 400, simulated = 0;
    LoginResult result;
    if (!read_auth_request(app, r, user, password, ip, &simulated, out, &status)) return status;
    app_auth_login(app, user, password, ip, r->epoch_now, &result);
    platform_secure_zero(password, sizeof password);
    switch (result.outcome) {
    case LOGIN_OK:              status = 200; break;
    case LOGIN_BAD_CREDENTIALS: status = 401; break;
    case LOGIN_BLOCKED:         status = 429; x->retry_after = result.retry_after; break;
    case LOGIN_INVALID:         status = 400; break;
    default:                    status = 500; break;
    }
    if (result.outcome == LOGIN_OK) {
        /* a NEW token on every login (an old cookie is ended: no session fixation) */
        if (cookie_token(r->cookie, old_token)) auth_session_end(&app->auth, old_token);
        set_session_cookie(x, result.token, AUTH_SESSION_ABSOLUTE);
        platform_secure_zero(result.token, sizeof result.token);
    }
    sb_json(out, status == 200 ? "{'ok':true,'message':%s," : "{'ok':false,'error':%s,", result.message);
    sb_json(out, "'code':%s,'ip':%s,'simulated_ip':%b,'blocked':%b,'blocked_now':%b,'retry_after':%l",
            codes[result.outcome], ip, simulated, result.outcome == LOGIN_BLOCKED, result.blocked_now, result.retry_after);
    if (result.outcome == LOGIN_OK) sb_json(out, ",'username':%s,'session_seconds':%d", user, AUTH_SESSION_IDLE);
    /* Detector feedback helps a demonstration, but would help a real
     * attacker tune his speed: only in dev mode. */
    if (app->dev_mode && result.outcome != LOGIN_INVALID)
        sb_json(out, ",'detector':{'score':%g,'label':%s,'ban_score':%g}",
                result.score, result.label, app->detector->settings.score_threshold);
    sb_append(out, "}");
    return status;
}

static int handle_logout(App *app, const ApiRequest *r, StrBuf *out, ApiExtras *x) {
    char token[AUTH_TOKEN_HEX];
    int ended = cookie_token(r->cookie, token) && auth_session_end(&app->auth, token);
    platform_secure_zero(token, sizeof token);
    snprintf(x->set_cookie, sizeof x->set_cookie, "%s=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", SESSION_COOKIE);
    return ok_message(out, ended ? "Signed out" : "No active session");
}

static int handle_me(App *app, const ApiRequest *r, StrBuf *out) {
    char token[AUTH_TOKEN_HEX];
    const Session *s = cookie_token(r->cookie, token) ? auth_session_get(&app->auth, token, r->epoch_now) : NULL;
    platform_secure_zero(token, sizeof token);
    sb_json(out, "{'authenticated':%b,'dev_mode':%b,'client_ip':%s", s != NULL, app->dev_mode, r->client_ip ? r->client_ip : "");
    if (s != NULL)
        sb_json(out, ",'username':%s,'session_ip':%s,'seconds_left':%l,'since':%t",
                s->username, s->ip, auth_session_seconds_left(s, r->epoch_now), s->created_at);
    sb_append(out, "}");
    return 200;
}

static int handle_ip(App *app, const char *query, StrBuf *out) {
    char ip[48];
    if (query == NULL || !form_get(query, "ip", ip, sizeof ip) || !is_valid_ipv4_text(ip))
        return error_message(out, 400, "ip must look like 203.0.113.7");
    const IpRecord *rec = detector_get_ip(app->detector, ip);
    double ban_score = app->detector->settings.score_threshold;
    if (rec == NULL) {
        sb_json(out, "{'known':false,'ip':%s,'ban_score':%g}", ip, ban_score);
        return 200;
    }
    sb_json(out, "{'known':true,'ban_score':%g,'record':", ban_score);
    add_ip_object(out, app->detector, rec);
    sb_append(out, "}");
    return 200;
}

/* ======================= lookalike endpoints ======================= */

/* The DP table, the cheapest path through it and the edit steps, so the page
 * can draw them (Edit distance explorer). */
static void add_dp_table(StrBuf *out, const LookalikeMatch *m, int raw) {
    static const char *names[] = {"match", "substitute", "delete", "insert"};
    char a[LK_NAME_MAX], b[LK_NAME_MAX];
    int table[LK_NAME_MAX][LK_NAME_MAX];
    LkStep steps[2 * LK_NAME_MAX];
    if (raw) { copy_text(a, LK_NAME_MAX, m->name); copy_text(b, LK_NAME_MAX, m->target); }
    else { lk_normalize(m->name, a, LK_NAME_MAX); lk_normalize(m->target, b, LK_NAME_MAX); }
    int distance = lk_edit_distance_table(a, b, table);
    int count = lk_traceback(a, b, table, steps, 2 * LK_NAME_MAX);

    sb_json(out, ",'table':{'mode':%s,'distance':%d,'a':%s,'b':%s,'cells':[", raw ? "raw" : "normalized", distance, a, b);
    for (int i = 0; i <= (int)strlen(a); i++) {
        sb_append(out, i ? ",[" : "[");
        for (int j = 0; j <= (int)strlen(b); j++) sb_appendf(out, j ? ",%d" : "%d", table[i][j]);
        sb_append(out, "]");
    }
    sb_append(out, "],\"path\":[[0,0]");
    for (int k = 0, i = 0, j = 0; k < count; k++) {
        if (steps[k].type != LK_STEP_MISSING) i++;      /* uses a letter of a */
        if (steps[k].type != LK_STEP_EXTRA) j++;        /* uses a letter of b */
        sb_appendf(out, ",[%d,%d]", i, j);
    }
    sb_append(out, "],\"steps\":[");
    for (int k = 0, items = 0; k < count; k++) {
        char from[2] = {steps[k].i >= 0 ? a[steps[k].i] : '\0', '\0'};
        char to[2] = {steps[k].j >= 0 ? b[steps[k].j] : '\0', '\0'};
        comma(out, &items);
        sb_json(out, "{'op':%s,'a':%s,'b':%s}", names[steps[k].type], from, to);
    }
    sb_append(out, "]}");
}

static int handle_lookalike_check(App *app, const char *body, StrBuf *out) {
    char name[64], target[64], mode[16] = "";
    char lname[LK_NAME_MAX], ltarget[LK_NAME_MAX];
    LookalikeConfig config;
    LookalikeMatch m;
    if (!form_get(body, "name", name, sizeof name) || !lk_valid_name(name, lname))
        return error_message(out, 400, "name: 2-32 characters, no spaces");
    int has_target = form_get(body, "target", target, sizeof target) && target[0] != '\0';
    if (has_target && !lk_valid_name(target, ltarget))
        return error_message(out, 400, "target: 2-32 characters, no spaces");
    form_get(body, "mode", mode, sizeof mode);
    int raw = strcmp(mode, "raw") == 0;

    detector_lookalike_config(app->detector, &config);
    if (has_target) lk_compare(lname, ltarget, &config, NULL, &m);
    else lk_check(lname, app->detector->references, &config, NULL, &m);

    sb_json(out, "{'ok':true,'is_lookalike':%b,'is_known':%b,'name':%s,'target':%s,'distance':%d,'raw_distance':%d,'similarity':%g,",
            m.is_lookalike, m.is_known, m.name, m.target, m.distance, m.raw_distance, (double)m.similarity);
    sb_json(out, "'reason':%s,'rule':{'enabled':%b,'max_distance':%d,'min_length':%d,'min_similarity':%g}",
            m.reason, config.enabled, config.max_distance, config.min_length, (double)config.min_similarity);
    if (m.target[0] != '\0') add_dp_table(out, &m, raw);
    sb_append(out, "}");
    return 200;
}

static int handle_protect(App *app, const char *body, int add, StrBuf *out) {
    char name[64], lower[LK_NAME_MAX];
    if (!form_get(body, "name", name, sizeof name) || !lk_valid_name(name, lower))
        return error_message(out, 400, "name: 2-32 characters, no spaces");
    if (add) {
        if (!app_protect_name(app, lower)) return error_message(out, 500, "Could not save the protected names file");
        return ok_message(out, "Protected name added");
    }
    if (!app_unprotect_name(app, lower)) return error_message(out, 404, "That name is not protected (or the file could not be saved)");
    return ok_message(out, "Protected name removed");
}

/* Shared end of "load sample" and "upload": start the replay and answer. */
static int start_csv(App *app, int count, double wall_now, StrBuf *out) {
    app_start(app, wall_now);
    sb_json(out, "{'ok':true,'events':%d,'malformed':%d}", count, app->parse_stats.malformed);
    return 200;
}

/* ======================= router ======================= */

int api_handle(App *app, const char *method, const char *path, const char *body,
               double wall_now, StrBuf *out) {
    ApiRequest r = {method, path, body, wall_now, platform_local_epoch(), "127.0.0.1", NULL, 1};
    ApiExtras x;
    return api_handle_request(app, &r, out, &x);
}

int api_handle_request(App *app, const ApiRequest *request, StrBuf *out, ApiExtras *extras) {
    char text[128], route[128];
    ApiRequest r_copy = *request;
    ApiRequest *r = &r_copy;
    ApiExtras unused;
    if (extras == NULL) extras = &unused;
    memset(extras, 0, sizeof *extras);
    if (r->body == NULL) r->body = "";
    const char *method = r->method ? r->method : "", *body = r->body;
    double wall_now = r->wall_now;
    int is_get = strcmp(method, "GET") == 0, is_post = strcmp(method, "POST") == 0;

    /* strip a query string for matching (/api/upload and /api/ip use one) */
    copy_text(route, (int)sizeof route, r->path ? r->path : "");
    char *query = strchr(route, '?');
    if (query != NULL) *query++ = '\0';

    /* GET endpoints: dashboard state, current session, and single-IP lookup */
    if (strcmp(route, "/api/state") == 0 || strcmp(route, "/api/auth/me") == 0 || strcmp(route, "/api/ip") == 0) {
        if (!is_get) return error_message(out, 405, "use GET");
        if (strcmp(route, "/api/auth/me") == 0) return handle_me(app, r, out);
        if (strcmp(route, "/api/ip") == 0)      return handle_ip(app, query, out);
        api_build_state(app, out);
        return 200;
    }
    if (!is_post) return error_message(out, strncmp(route, "/api/", 5) == 0 ? 405 : 404, "use POST");

    if (strncmp(route, "/api/auth/", 10) == 0) {
        if (!r->csrf_header) return error_message(out, 403, "Missing X-Requested-With: AuthShield header");
        if (strcmp(route, "/api/auth/register") == 0) return handle_register(app, r, out, extras);
        if (strcmp(route, "/api/auth/login") == 0) return handle_login(app, r, out, extras);
        if (strcmp(route, "/api/auth/logout") == 0) return handle_logout(app, r, out, extras);
        return error_message(out, 404, "Unknown API route");
    }
    if (strcmp(route, "/api/lookalike/check") == 0) return handle_lookalike_check(app, body, out);
    if (strcmp(route, "/api/lookalike/protect") == 0) return handle_protect(app, body, 1, out);
    if (strcmp(route, "/api/lookalike/unprotect") == 0) return handle_protect(app, body, 0, out);

    if (strcmp(route, "/api/start") == 0) {
        if (app->source_is_live) return error_message(out, 409, "Live mode: events come from real logins. Start a simulation to replay again.");
        if (app->stream.count == 0) return error_message(out, 409, "Nothing loaded: start a simulation or load a CSV first");
        app_start(app, wall_now);
        return ok_message(out, "Running");
    }
    if (strcmp(route, "/api/pause") == 0)  { app_pause(app); return ok_message(out, "Paused"); }
    if (strcmp(route, "/api/reset") == 0)  { app_reset(app); return ok_message(out, "Reset: stream rewound, detector cleared"); }
    if (strcmp(route, "/api/clear") == 0)  { app_clear_live(app); return ok_message(out, "Live table cleared"); }
    if (strcmp(route, "/api/speed") == 0) {
        double speed;
        if (!form_get_double(body, "speed", &speed)) return error_message(out, 400, "speed missing");
        app_set_speed(app, speed);
        return ok_message(out, "Speed changed");
    }
    if (strcmp(route, "/api/simulate") == 0) return handle_simulate(app, body, wall_now, out);
    if (strcmp(route, "/api/load_sample") == 0) {
        char path_text[300];
        snprintf(path_text, sizeof path_text, "%s/sample_auth.log", app->data_dir);
        int count = app_load_csv_file(app, path_text);
        if (count < 0) return error_message(out, 404, "data/sample_auth.log not found");
        return start_csv(app, count, wall_now, out);
    }
    if (strcmp(route, "/api/upload") == 0) {
        char name[80] = "uploaded.csv";
        if (query != NULL) form_get(query, "name", name, sizeof name);
        int count = app_load_csv_text(app, body, name);
        if (count == 0) {
            sb_appendf(out, "{\"ok\":false,\"error\":\"No valid events found (%d malformed lines)\"}", app->parse_stats.malformed);
            return 400;
        }
        return start_csv(app, count, wall_now, out);
    }
    if (strcmp(route, "/api/settings") == 0) return handle_settings(app, body, out);
    if (strcmp(route, "/api/settings/undo") == 0) {
        if (!app_undo_settings(app)) return error_message(out, 409, "Nothing to undo");
        return ok_message(out, "Previous settings restored");
    }
    if (strcmp(route, "/api/settings/defaults") == 0) {
        Settings s;
        settings_set_defaults(&s);
        app_set_settings(app, &s);
        return ok_message(out, "Default settings restored");
    }
    if (strcmp(route, "/api/unblock") == 0) {
        if (!form_get(body, "ip", text, sizeof text) || text[0] == '\0') return error_message(out, 400, "ip missing");
        if (!detector_unblock(app->detector, text)) return error_message(out, 404, "That IP is not blocked");
        return ok_message(out, app->source_is_live ? "IP unblocked: it may log in again" : "IP unblocked");
    }
    if (strcmp(route, "/api/evaluate") == 0) {
        int seeds = 5, events = 300000, seed_arg = 0;
        unsigned long long seed = 1000;
        form_get_int(body, "seeds", &seeds);
        form_get_int(body, "events", &events);
        if (form_get_int(body, "seed", &seed_arg) && seed_arg >= 1) seed = (unsigned long long)seed_arg;
        if (!app_run_evaluation(app, seed, seeds, events)) return error_message(out, 500, "Evaluation failed (out of memory?)");
        sb_append(out, "{\"ok\":true,\"evaluation\":");
        add_evaluation(out, &app->evaluation);
        sb_append(out, "}");
        return 200;
    }
    return error_message(out, 404, "Unknown API route");
}
