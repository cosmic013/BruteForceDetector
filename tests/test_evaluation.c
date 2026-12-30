/* Unit tests for the baseline detector and the evaluator. Run: make test_evaluation */
#include <stdio.h>
#include <string.h>
#include "../backend/baseline.h"
#include "../backend/evaluation.h"
#include "../backend/detector.h"

static int checks = 0, failures = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

#define T0 1795177815LL

static LoginEvent ev(long long t, const char *ip, int success) {
    LoginEvent e;
    memset(&e, 0, sizeof e);
    e.timestamp = t;
    strcpy(e.ip, ip);
    strcpy(e.username, "admin");
    e.success = success;
    return e;
}

static void test_baseline_rule(void) {
    printf("baseline: 5 failures in 60 s -> ban; slower attacks pass\n");
    BaselineDetector *b = baseline_create(300);
    for (int i = 0; i < 4; i++) { LoginEvent e = ev(T0 + i * 10, "1.1.1.1", 0); baseline_process(b, &e); }
    CHECK(baseline_get(b, "1.1.1.1")->times_banned == 0);          /* only 4 */
    LoginEvent e = ev(T0 + 50, "1.1.1.1", 0);
    baseline_process(b, &e);
    CHECK(baseline_get(b, "1.1.1.1")->is_banned);                   /* 5th within 60 s */
    e = ev(T0 + 51, "1.1.1.1", 0);
    CHECK(baseline_process(b, &e) == 1 && b->blocked_events == 1);
    e = ev(T0 + 50 + 300, "1.1.1.1", 0);                            /* ban over */
    CHECK(baseline_process(b, &e) == 0);

    for (int i = 0; i < 100; i++) {                                 /* one try every 15 s */
        e = ev(T0 + i * 15, "2.2.2.2", 0);
        baseline_process(b, &e);
    }
    CHECK(baseline_get(b, "2.2.2.2")->times_banned == 0);           /* never 5 in 60 s */
    for (int i = 0; i < 20; i++) { e = ev(T0 + i, "3.3.3.3", 1); baseline_process(b, &e); }
    CHECK(baseline_get(b, "3.3.3.3")->times_banned == 0);           /* successes ignored */
    CHECK(baseline_get(b, "9.9.9.9") == NULL);
    CHECK(baseline_process(NULL, &e) == 0 && baseline_process(b, NULL) == 0);
    baseline_destroy(b);
}

static void test_evaluation(void) {
    printf("evaluation produces consistent, reproducible numbers and responds to seed/settings\n");
    Settings s, strict;
    settings_set_defaults(&s);
    EvalResults a, b, c;
    CHECK(evaluation_run(&s, 77, 3, 20000, &a) == 1);
    CHECK(evaluation_run(&s, 77, 3, 20000, &b) == 1);
    CHECK(a.valid && a.runs == 15 && a.throughput_events == 20000);   /* 3 seeds x 5 attack types */
    int counts_ok = 1, same = 1;
    for (int l = 0; l < LABEL_COUNT; l++) {
        if (a.proposed_detected[l] > a.ip_count[l] || a.proposed_correct[l] > a.proposed_detected[l] ||
            a.proposed_blocked[l] > a.ip_count[l] || a.baseline_detected[l] > a.ip_count[l]) counts_ok = 0;
        if (a.proposed_detected[l] != b.proposed_detected[l] || a.ip_count[l] != b.ip_count[l] ||
            a.baseline_detected[l] != b.baseline_detected[l]) same = 0;    /* timing may differ, counts may not */
    }
    CHECK(counts_ok && same);
    CHECK(a.ip_count[LABEL_FAST] >= 9 && a.ip_count[LABEL_DISTRIBUTED] >= 36);
    CHECK(a.ip_count[LABEL_NORMAL] > 0);
    /* different seed generates a different stream */
    CHECK(evaluation_run(&s, 999, 3, 20000, &c) == 1);
    CHECK(a.accuracy_events != c.accuracy_events || a.ip_count[LABEL_NORMAL] != c.ip_count[LABEL_NORMAL]);
    /* raising thresholds/ban score reduces detection/blocking on the same seed */
    strict = s;
    strict.short_threshold = 20;
    strict.long_threshold = 30;
    strict.score_threshold = 90.0;
    EvalResults d;
    CHECK(evaluation_run(&strict, 77, 3, 20000, &d) == 1);
    CHECK(d.proposed_detected[LABEL_FAST] <= a.proposed_detected[LABEL_FAST]);
    CHECK(d.proposed_detected[LABEL_SLOW] <= a.proposed_detected[LABEL_SLOW]);
    CHECK(d.proposed_blocked[LABEL_FAST] <= a.proposed_blocked[LABEL_FAST]);
    /* the claims the project makes - checked, not assumed */
    CHECK(a.baseline_detected[LABEL_FAST] > 0);                             /* baseline catches fast  */
    CHECK(a.baseline_detected[LABEL_SLOW] == 0);                            /* ...but not slow        */
    CHECK(a.proposed_detected[LABEL_SLOW] > 0);
    CHECK(a.proposed_detected[LABEL_DISTRIBUTED] > 0);
    CHECK(a.proposed_eps > 0 && a.baseline_eps > 0);
    CHECK(a.proposed_detected[LABEL_LOOKALIKE] > 0 && a.baseline_detected[LABEL_LOOKALIKE] == 0);
    CHECK(a.proposed_correct[LABEL_LOOKALIKE] > 0);

    printf("lookalike name test: homoglyph variants caught, ordinary names not flagged, reproducible\n");
    const LookalikeEval *k = &a.lookalike;
    CHECK(k->references == 15 && k->variants[LKV_HOMOGLYPH] > 0);
    CHECK(k->detected[LKV_HOMOGLYPH] == k->variants[LKV_HOMOGLYPH]);
    CHECK(k->right_target[LKV_HOMOGLYPH] == k->variants[LKV_HOMOGLYPH]);
    CHECK(k->detected[LKV_TRANSPOSE] < k->variants[LKV_TRANSPOSE]);   /* known Levenshtein limit */
    CHECK(k->legit_names == 6000 && k->legit_flagged * 100 <= k->legit_names);   /* <= 1 % */
    CHECK(k->checks_per_second > 0 && k->dp_cells > 0);
    int lk_same = 1;
    for (int t = 0; t < LKV_COUNT; t++)
        if (k->variants[t] != b.lookalike.variants[t] || k->detected[t] != b.lookalike.detected[t]) lk_same = 0;
    CHECK(lk_same && k->legit_flagged == b.lookalike.legit_flagged);
    CHECK(eval_rate(1, 4) == 0.25 && eval_rate(3, 0) == 0.0);
    CHECK(evaluation_run(NULL, 1, 1, 1000, &a) == 0);
    evaluation_print(&b);
}

int main(void) {
    test_baseline_rule();
    test_evaluation();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
