/*
 * evaluation.c - accuracy and speed comparison (see evaluation.h).
 *
 * ACCURACY: for every attack type and every seed, one stream is generated
 * (normal background traffic + that attack). Both detectors read the events;
 * only afterwards do we look at the ground-truth labels to count:
 *   detection rate  = attacker IPs detected / attacker IPs
 *   false positives = normal IPs detected   / normal IPs
 * "Detected" for the proposed detector = any category alert or a ban.
 * "Detected" for the baseline          = a ban (it has nothing else).
 *
 * SPEED: one large stream is replayed through each detector and timed with
 * platform_seconds() (QueryPerformanceCounter on Windows).
 *
 * LOOKALIKE NAMES: every protected name is turned into lookalike variants by
 * the simulator (5 techniques); ordinary usernames are built from common first
 * and last names. Both sets go through lk_check and are counted.
 *
 * The proposed detector gets the built-in protected names as its reference
 * set (like the dashboard); the baseline has no such idea.
 */
#include <stdio.h>
#include <string.h>
#include "evaluation.h"
#include "detector.h"
#include "baseline.h"
#include "platform.h"
#include "hashtable.h"
#include "lookalike.h"

double eval_rate(int part, int whole) {
    return whole > 0 ? (double)part / (double)whole : 0.0;
}

/* Labels are 1..5 and category flags are 1, 2, 4, 8, 16 in the same order. */
static int category_bit_for_label(int label) {
    return label == LABEL_NORMAL ? 0 : 1 << (label - 1);
}

/* Sizes of each attack in the accuracy runs, varied deterministically from seed. */
static void config_for(int type, unsigned long long seed, SimConfig *c) {
    /* {min IPs, max IPs, min tries per IP, max tries per IP} */
    static const int sizes[LABEL_COUNT][4] = {
        [LABEL_FAST] = {3, 6, 4, 25},     [LABEL_SLOW] = {3, 6, 10, 32},
        [LABEL_STUFFING] = {3, 6, 6, 26}, [LABEL_DISTRIBUTED] = {12, 24, 2, 6},
        [LABEL_LOOKALIKE] = {3, 6, 3, 10},
    };
    Rng rng;
    rng_seed(&rng, seed);
    sim_config_defaults(c);
    c->attack_type = type;
    c->seed = seed;
    c->normal_users = rng_range(&rng, 20, 45);
    c->attacker_ips = rng_range(&rng, sizes[type][0], sizes[type][1]);
    c->attempts = c->attacker_ips * rng_range(&rng, sizes[type][2], sizes[type][3]);
    if (type == LABEL_LOOKALIKE)
        copy_text(c->target_username, EVENT_USER_MAX,
                  LK_DEFAULT_PROTECTED[rng_range(&rng, 0, LK_DEFAULT_PROTECTED_COUNT - 1)]);
}

/* Sums for the delay averages */
typedef struct {
    double proposed_total[LABEL_COUNT];
    double baseline_total[LABEL_COUNT];
    int baseline_count[LABEL_COUNT];
    int proposed_count[LABEL_COUNT];
} DelaySums;

/* Score one finished run: walk the events, look at each IP once. */
static void score_run(const EventList *ev, const GroundTruth *tr, const Detector *d,
                      const BaselineDetector *b, EvalResults *r, DelaySums *sums) {
    HashTable *seen = ht_create(64);       /* IPs already counted in this run */
    if (seen == NULL) return;
    for (int i = 0; i < ev->count; i++) {
        const char *ip = ev->items[i].ip;
        if (ht_contains(seen, ip)) continue;
        ht_put(seen, ip, NULL);

        int label = tr->labels[i];
        const IpRecord *p = detector_get_ip(d, ip);
        const BaselineRecord *q = baseline_get(b, ip);
        r->ip_count[label]++;

        if (p != NULL && (p->ever_flags || p->times_banned)) {
            r->proposed_detected[label]++;
            if (p->first_alert_at > 0) {
                sums->proposed_total[label] += (double)(p->first_alert_at - p->first_seen);
                sums->proposed_count[label]++;
            }
        }
        if (p != NULL && (p->ever_flags & category_bit_for_label(label))) r->proposed_correct[label]++;
        if (p != NULL && p->times_banned) r->proposed_blocked[label]++;
        if (q != NULL && q->times_banned) {
            r->baseline_detected[label]++;
            sums->baseline_total[label] += (double)(q->first_ban_at - q->first_seen);
            sums->baseline_count[label]++;
        }
    }
    ht_destroy(seen, NULL);
}

static int accuracy_runs(const Settings *s, unsigned long long base_seed, int seeds, EvalResults *r) {
    DelaySums sums;
    memset(&sums, 0, sizeof sums);
    EventList ev;
    GroundTruth tr;
    event_list_init(&ev);
    ground_truth_init(&tr);

    for (int seed = 0; seed < seeds; seed++) {
        for (int type = LABEL_FAST; type < LABEL_COUNT; type++) {
            SimConfig c;
            config_for(type, base_seed + (unsigned long long)(seed * 10 + type), &c);
            if (sim_generate(&c, &ev, &tr) < 0) goto out_of_memory;

            Detector *d = detector_create(s);
            BaselineDetector *b = baseline_create(s->ban_duration);
            if (d == NULL || b == NULL) {
                detector_destroy(d);
                baseline_destroy(b);
                goto out_of_memory;
            }
            detector_add_default_references(d);
            /* The detectors receive ONLY the events. Labels stay in tr. */
            for (int i = 0; i < ev.count; i++) {
                detector_process(d, &ev.items[i], NULL);
                baseline_process(b, &ev.items[i]);
            }
            score_run(&ev, &tr, d, b, r, &sums);
            r->runs++;
            r->accuracy_events += ev.count;
            detector_destroy(d);
            baseline_destroy(b);
        }
    }
    for (int l = 0; l < LABEL_COUNT; l++) {
        r->proposed_delay[l] = sums.proposed_count[l] ? sums.proposed_total[l] / sums.proposed_count[l] : 0.0;
        r->baseline_delay[l] = sums.baseline_count[l] ? sums.baseline_total[l] / sums.baseline_count[l] : 0.0;
    }
    event_list_free(&ev);
    ground_truth_free(&tr);
    return 1;

out_of_memory:
    event_list_free(&ev);
    ground_truth_free(&tr);
    return 0;
}

/* Build a big stream by repeating a mixed scenario, shifted in time. */
static int build_replay(unsigned long long seed, int target, EventList *big) {
    SimConfig c;
    EventList unit;
    GroundTruth unit_truth;
    sim_config_defaults(&c);
    c.attack_type = SIM_MIXED;
    c.normal_users = 150;
    c.attacker_ips = 12;
    c.seed = seed;
    event_list_init(&unit);
    ground_truth_init(&unit_truth);
    if (sim_generate(&c, &unit, &unit_truth) <= 0) {
        event_list_free(&unit);
        ground_truth_free(&unit_truth);
        return 0;
    }
    long long span = unit.items[unit.count - 1].timestamp - unit.items[0].timestamp + 3600;
    for (int copy = 0; big->count < target; copy++) {
        for (int i = 0; i < unit.count && big->count < target; i++) {
            LoginEvent e = unit.items[i];
            e.timestamp += span * copy;
            if (!event_list_add(big, &e)) {
                event_list_free(&unit);
                ground_truth_free(&unit_truth);
                return 0;
            }
        }
    }
    event_list_free(&unit);
    ground_truth_free(&unit_truth);
    return 1;
}

static int throughput_run(const Settings *s, unsigned long long seed, int target, EvalResults *r) {
    EventList big;
    event_list_init(&big);
    if (target < 1000) target = 1000;
    if (!build_replay(seed, target, &big)) {
        event_list_free(&big);
        return 0;
    }
    Detector *d = detector_create(s);
    BaselineDetector *b = baseline_create(s->ban_duration);
    if (d == NULL || b == NULL) {
        detector_destroy(d);
        baseline_destroy(b);
        event_list_free(&big);
        return 0;
    }
    detector_add_default_references(d);
    double start = platform_seconds();
    for (int i = 0; i < big.count; i++) detector_process(d, &big.items[i], NULL);
    double middle = platform_seconds();
    for (int i = 0; i < big.count; i++) baseline_process(b, &big.items[i]);
    double end = platform_seconds();

    r->throughput_events = big.count;
    r->proposed_seconds = middle - start;
    r->baseline_seconds = end - middle;
    r->proposed_eps = r->proposed_seconds > 0 ? big.count / r->proposed_seconds : 0.0;
    r->baseline_eps = r->baseline_seconds > 0 ? big.count / r->baseline_seconds : 0.0;

    detector_destroy(d);
    baseline_destroy(b);
    event_list_free(&big);
    return 1;
}

/* ---- lookalike names ---- */

static const char *FIRST_NAMES[] = {
    "aarav", "aditi", "akash", "amit", "ananya", "anil", "arjun", "deepa", "divya", "gaurav",
    "isha", "karan", "kavya", "manish", "meera", "neha", "nikhil", "pooja", "priya", "rahul",
    "rajesh", "ravi", "rohan", "sanjay", "shreya", "sneha", "suresh", "tanvi", "varun", "vikram",
    "alice", "bob", "carol", "daniel", "emma", "frank", "grace", "henry", "julia", "kevin",
    "laura", "maria", "nathan", "olivia", "peter", "rachel", "sarah", "thomas", "victor", "william",
    "adrian", "amara", "bruno", "chen", "diego", "elena", "farah", "hiro", "ivan", "jamal"
};
static const char *LAST_NAMES[] = {
    "sharma", "gupta", "patel", "singh", "kumar", "reddy", "iyer", "nair", "das", "joshi",
    "smith", "jones", "brown", "garcia", "miller", "wilson", "taylor", "moore", "lee", "khan"
};
#define FIRST_COUNT ((int)(sizeof FIRST_NAMES / sizeof FIRST_NAMES[0]))
#define LAST_COUNT  ((int)(sizeof LAST_NAMES / sizeof LAST_NAMES[0]))

/* Ordinary username number i, in one of the formats companies use. */
static void ordinary_username(int i, char *out, int size) {
    const char *first = FIRST_NAMES[i % FIRST_COUNT];
    const char *last = LAST_NAMES[(i / FIRST_COUNT) % LAST_COUNT];
    switch ((i / (FIRST_COUNT * LAST_COUNT)) % 5) {
    case 0:  snprintf(out, (size_t)size, "%s", (i / FIRST_COUNT) % LAST_COUNT == 0 ? first : last); break;
    case 1:  snprintf(out, (size_t)size, "%s.%s", first, last); break;
    case 2:  snprintf(out, (size_t)size, "%c%s", first[0], last); break;
    case 3:  snprintf(out, (size_t)size, "%s%s", first, last); break;
    default: snprintf(out, (size_t)size, "%s%d", first, 10 + i % 90); break;
    }
}

static int lookalike_run(const Settings *s, unsigned long long seed, LookalikeEval *out) {
    LookalikeConfig config;
    LookalikeStats stats;
    LookalikeMatch m;
    Rng rng;
    char name[EVENT_USER_MAX];
    memset(&stats, 0, sizeof stats);
    rng_seed(&rng, seed ^ 0x51ED270B1ULL);
    config.enabled = 1;                                  /* measured even if switched off */
    config.max_distance = s->lookalike_max_distance;
    config.min_similarity = s->lookalike_min_similarity / 100.0;
    config.min_length = s->lookalike_min_length;

    HashTable *refs = lk_references_create();
    if (refs == NULL) return 0;
    out->references = lk_reference_add_defaults(refs);

    double start = platform_seconds();
    long long checks = 0;
    for (int r = 0; r < LK_DEFAULT_PROTECTED_COUNT; r++) {
        for (int technique = 0; technique < LKV_COUNT; technique++) {
            for (int k = 0; k < 4; k++) {                /* 4 variants per name and technique */
                if (!sim_lookalike_variant(LK_DEFAULT_PROTECTED[r], technique, &rng, name, sizeof name)) continue;
                if (lk_reference_get(refs, name) != NULL) continue;   /* happens to be another protected name */
                out->variants[technique]++;
                checks++;
                if (lk_check(name, refs, &config, &stats, &m)) {
                    out->detected[technique]++;
                    if (strcmp(m.target, LK_DEFAULT_PROTECTED[r]) == 0) out->right_target[technique]++;
                }
            }
        }
    }
    int legit = FIRST_COUNT * LAST_COUNT * 5;
    for (int i = 0; i < legit; i++) {
        ordinary_username(i, name, sizeof name);
        out->legit_names++;
        checks++;
        if (lk_check(name, refs, &config, &stats, &m)) {
            if (out->legit_flagged < 3) {
                copy_text(out->false_examples[out->legit_flagged], EVENT_USER_MAX, name);
                copy_text(out->false_targets[out->legit_flagged], EVENT_USER_MAX, m.target);
            }
            out->legit_flagged++;
        }
    }
    double seconds = platform_seconds() - start;
    out->checks_per_second = seconds > 0 ? (double)checks / seconds : 0.0;
    out->dp_cells = stats.dp_cells;
    lk_references_destroy(refs);
    return 1;
}

int evaluation_run(const Settings *settings, unsigned long long base_seed, int seeds,
                   int throughput_events, EvalResults *out) {
    if (settings == NULL || out == NULL) return 0;
    memset(out, 0, sizeof *out);
    out->settings_used = *settings;
    out->base_seed = base_seed;
    if (seeds < 1) seeds = 1;
    if (!accuracy_runs(settings, base_seed, seeds, out)) return 0;
    if (!throughput_run(settings, base_seed, throughput_events, out)) return 0;
    if (!lookalike_run(settings, base_seed, &out->lookalike)) return 0;
    out->valid = 1;
    return 1;
}

void evaluation_print(const EvalResults *r) {
    printf("\nEvaluation: %d simulated runs, %lld events (seed base %llu)\n",
           r->runs, r->accuracy_events, r->base_seed);
    printf("%-26s %6s | %-27s | %-18s\n", "", "IPs", "Proposed: detect/correct/blk", "Baseline: detect");
    for (int l = LABEL_FAST; l < LABEL_COUNT; l++) {
        printf("%-26s %6d | %7.1f%% %7.1f%% %7.1f%%  | %7.1f%%\n", sim_label_name(l), r->ip_count[l],
               100 * eval_rate(r->proposed_detected[l], r->ip_count[l]),
               100 * eval_rate(r->proposed_correct[l], r->ip_count[l]),
               100 * eval_rate(r->proposed_blocked[l], r->ip_count[l]),
               100 * eval_rate(r->baseline_detected[l], r->ip_count[l]));
    }
    printf("%-26s %6d | FP %5.2f%% (blocked %5.2f%%)    | FP %5.2f%%\n", "Normal IPs (false pos.)",
           r->ip_count[LABEL_NORMAL],
           100 * eval_rate(r->proposed_detected[LABEL_NORMAL], r->ip_count[LABEL_NORMAL]),
           100 * eval_rate(r->proposed_blocked[LABEL_NORMAL], r->ip_count[LABEL_NORMAL]),
           100 * eval_rate(r->baseline_detected[LABEL_NORMAL], r->ip_count[LABEL_NORMAL]));
    printf("Mean time from an attacker's first attempt to detection (proposed / baseline):\n");
    for (int l = LABEL_FAST; l < LABEL_COUNT; l++) {
        printf("  %-26s %6.0f s / ", sim_label_name(l), r->proposed_delay[l]);
        if (r->baseline_detected[l] > 0) printf("%.0f s\n", r->baseline_delay[l]);
        else printf("never detected\n");
    }
    printf("Throughput on %lld events: proposed %.0f events/s (%.3f s), baseline %.0f events/s (%.3f s)\n\n",
           r->throughput_events, r->proposed_eps, r->proposed_seconds, r->baseline_eps, r->baseline_seconds);

    const LookalikeEval *k = &r->lookalike;
    printf("Lookalike usernames (%d protected names, edit distance <= %d, similarity >= %.0f%%):\n",
           k->references, r->settings_used.lookalike_max_distance, r->settings_used.lookalike_min_similarity);
    for (int t = 0; t < LKV_COUNT; t++)
        printf("  %-24s %4d variants  detected %6.1f%%  right target %6.1f%%\n", sim_lookalike_technique_name(t),
               k->variants[t], 100 * eval_rate(k->detected[t], k->variants[t]),
               100 * eval_rate(k->right_target[t], k->variants[t]));
    printf("  Ordinary usernames: %d checked, %d wrongly flagged (%.2f%%)", k->legit_names, k->legit_flagged,
           100 * eval_rate(k->legit_flagged, k->legit_names));
    for (int i = 0; i < k->legit_flagged && i < 3; i++)
        printf("%s %s~%s", i == 0 ? " e.g." : ",", k->false_examples[i], k->false_targets[i]);
    printf("\n  Speed: %.0f username checks/s against the whole reference set\n\n", k->checks_per_second);
}
