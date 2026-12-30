/* Unit tests: edit distance (dynamic programming), look-alike normalisation,
 * lookalike / typosquatting detection and its integration in the detector.
 * Run: make test_lookalike */
#include <stdio.h>
#include <string.h>
#include "../backend/lookalike.h"
#include "../backend/detector.h"

static int checks = 0, failures = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

static LoginEvent ev(long long t, const char *ip, const char *user, int success) {
    LoginEvent e;
    memset(&e, 0, sizeof e);
    e.timestamp = t;
    copy_text(e.ip, EVENT_IP_MAX, ip);
    copy_text(e.username, EVENT_USER_MAX, user);
    e.success = success;
    return e;
}

static void test_edit_distance(void) {
    printf("Levenshtein edit distance (textbook values)\n");
    CHECK(lk_edit_distance("kitten", "sitting") == 3);
    CHECK(lk_edit_distance("flaw", "lawn") == 2);
    CHECK(lk_edit_distance("", "") == 0);
    CHECK(lk_edit_distance("", "abc") == 3 && lk_edit_distance("abc", "") == 3);
    CHECK(lk_edit_distance("same", "same") == 0);
    CHECK(lk_edit_distance("intention", "execution") == 5);
    CHECK(lk_edit_distance("ab", "ba") == 2);                     /* a swap is 2 edits */
    CHECK(lk_edit_distance("microsoft", "rnicrosoft") == 2);
    CHECK(lk_edit_distance("abcdef", "azced") == lk_edit_distance("azced", "abcdef"));  /* symmetric */

    /* the table itself: first row/column are 0..n, last cell is the answer */
    int t[LK_NAME_MAX][LK_NAME_MAX];
    CHECK(lk_edit_distance_table("cat", "cut", t) == 1);
    CHECK(t[0][0] == 0 && t[0][3] == 3 && t[3][0] == 3 && t[1][1] == 0 && t[2][2] == 1 && t[3][3] == 1);

    /* triangle inequality on a few names */
    const char *w[] = {"admin", "admln", "adm1n", "root", "r00t", "microsoft"};
    int triangle = 1;
    for (int a = 0; a < 6; a++)
        for (int b = 0; b < 6; b++)
            for (int c = 0; c < 6; c++)
                if (lk_edit_distance(w[a], w[c]) > lk_edit_distance(w[a], w[b]) + lk_edit_distance(w[b], w[c])) triangle = 0;
    CHECK(triangle);

    char long_name[40];
    memset(long_name, 'a', 39); long_name[39] = '\0';
    CHECK(lk_edit_distance(long_name, "a") == -1);                 /* too long: refused, no overflow */
    CHECK(lk_edit_distance(NULL, "a") == -1);
}

static void test_normalize(void) {
    printf("normalisation of look-alike characters\n");
    char out[LK_NAME_MAX];
    CHECK(lk_normalize("rnicrosoft", out, sizeof out) == 9 && strcmp(out, "mlcrosoft") == 0);
    lk_normalize("Microsoft", out, sizeof out);  CHECK(strcmp(out, "mlcrosoft") == 0);
    lk_normalize("g00gle", out, sizeof out);     CHECK(strcmp(out, "google") == 0);
    lk_normalize("ADM1N", out, sizeof out);      CHECK(strcmp(out, "admln") == 0);
    lk_normalize("vvalmart", out, sizeof out);   CHECK(strcmp(out, "walmart") == 0);
    lk_normalize("p4y$4l", out, sizeof out);     CHECK(strcmp(out, "paysal") == 0);
    CHECK(lk_valid_name("Admin", out) && strcmp(out, "admin") == 0);
    CHECK(!lk_valid_name("a", out) && !lk_valid_name("has space", out) && !lk_valid_name("a:b", out));
}

static void test_teacher_examples(void) {
    printf("teacher's examples are detected with the right target and reason\n");
    HashTable *refs = lk_references_create();
    CHECK(lk_reference_add_defaults(refs) == LK_DEFAULT_PROTECTED_COUNT);
    LookalikeMatch m;
    LookalikeStats st;
    memset(&st, 0, sizeof st);

    CHECK(lk_check("rnicrosoft", refs, NULL, &st, &m) == 1);
    CHECK(strcmp(m.target, "microsoft") == 0 && m.distance == 0 && m.raw_distance == 2);
    CHECK(m.similarity > 0.999 && strstr(m.reason, "'rn' looks like 'm'") != NULL);

    CHECK(lk_check("mircosoft", refs, NULL, &st, &m) == 1);
    CHECK(strcmp(m.target, "microsoft") == 0 && m.distance == 2 && strstr(m.reason, "swapped") != NULL);

    CHECK(lk_check("admln", refs, NULL, &st, &m) == 1);
    CHECK(strcmp(m.target, "admin") == 0 && strstr(m.reason, "'l' looks like 'i'") != NULL);

    CHECK(lk_check("g00gle", refs, NULL, &st, &m) == 1);
    CHECK(strcmp(m.target, "google") == 0 && strstr(m.reason, "'0' looks like 'o'") != NULL);
    CHECK(strstr(m.reason, ", '0'") == NULL);                      /* the same pair is named once */

    CHECK(lk_check("RNICROSOFT", refs, NULL, &st, &m) == 1 && strcmp(m.name, "rnicrosoft") == 0);
    CHECK(lk_check("suport", refs, NULL, &st, &m) == 1 && strstr(m.reason, "missing 'p'") != NULL);
    CHECK(lk_check("admiin", refs, NULL, &st, &m) == 1 && strstr(m.reason, "extra") != NULL);
    CHECK(lk_check("gitbub", refs, NULL, &st, &m) == 1 && strstr(m.reason, "'b' instead of 'h'") != NULL);
    CHECK(st.checks == 8 && st.dp_tables > 0 && st.pruned > 0);   /* length pruning skipped some pairs */
    lk_references_destroy(refs);
}

static void test_no_false_alarms(void) {
    printf("legitimate names are not flagged\n");
    HashTable *refs = lk_references_create();
    lk_reference_add_defaults(refs);
    lk_reference_add(refs, "employee12", LK_REF_REGISTERED);
    lk_reference_add(refs, "akash", LK_REF_REGISTERED);
    LookalikeMatch m;

    CHECK(lk_check("admin", refs, NULL, NULL, &m) == 0 && m.is_known);       /* the real name */
    CHECK(lk_check("ADMIN", refs, NULL, NULL, &m) == 0 && m.is_known);       /* case only */
    CHECK(lk_check("employee13", refs, NULL, NULL, &m) == 0);               /* numbered sibling */
    CHECK(lk_check("alice", refs, NULL, NULL, &m) == 0);
    CHECK(lk_check("priya.sharma", refs, NULL, NULL, &m) == 0);
    CHECK(lk_check("adrian", refs, NULL, NULL, &m) == 0);                   /* 2 edits from admin, but only 67 % */
    CHECK(lk_check("guest", refs, NULL, NULL, &m) == 0);
    CHECK(lk_check("oracle", refs, NULL, NULL, &m) == 0);
    CHECK(lk_check("bob", refs, NULL, NULL, &m) == 0);
    /* short reference names are ignored (min_length 4): "akash" is 5, so a
     * typo of it IS checked, but a 3-letter reference would not be */
    lk_reference_add(refs, "sam", LK_REF_REGISTERED);
    CHECK(lk_check("pam", refs, NULL, NULL, &m) == 0);
    CHECK(lk_check("akesh", refs, NULL, NULL, &m) == 1 && strcmp(m.target, "akash") == 0);
    lk_references_destroy(refs);
}

static void test_thresholds(void) {
    printf("thresholds are configurable\n");
    HashTable *refs = lk_references_create();
    lk_reference_add_defaults(refs);
    LookalikeMatch m;
    LookalikeConfig c = {1, 2, 0.75, 4};
    CHECK(lk_check("mircosoft", refs, &c, NULL, &m) == 1);          /* 77.8 % */
    c.min_similarity = 0.80;
    CHECK(lk_check("mircosoft", refs, &c, NULL, &m) == 0);          /* now too strict */
    c.min_similarity = 0.75;
    c.max_distance = 1;
    CHECK(lk_check("mircosoft", refs, &c, NULL, &m) == 0);          /* 2 edits > 1 */
    CHECK(lk_check("rnicrosoft", refs, &c, NULL, &m) == 1);         /* 0 edits after normalising */
    c.max_distance = 0;
    CHECK(lk_check("suport", refs, &c, NULL, &m) == 0 && lk_check("g00gle", refs, &c, NULL, &m) == 1);
    c.enabled = 0;
    CHECK(lk_check("g00gle", refs, &c, NULL, &m) == 0);
    c.enabled = 1;
    c.min_length = 7;
    CHECK(lk_check("adm1n", refs, &c, NULL, &m) == 0 && lk_check("rnicrosoft", refs, &c, NULL, &m) == 1);
    lk_references_destroy(refs);
}

static void test_reference_set(void) {
    printf("reference set: add, kinds, remove\n");
    HashTable *refs = lk_references_create();
    CHECK(lk_reference_add(refs, "Microsoft", LK_REF_PROTECTED));
    CHECK(lk_reference_add(refs, "microsoft", LK_REF_REGISTERED));
    CHECK(ht_count(refs) == 1 && lk_reference_get(refs, "MICROSOFT")->kind == (LK_REF_PROTECTED | LK_REF_REGISTERED));
    CHECK(strcmp(lk_reference_get(refs, "microsoft")->skeleton, "mlcrosoft") == 0);
    CHECK(lk_reference_remove(refs, "microsoft", LK_REF_PROTECTED) && ht_count(refs) == 1);
    CHECK(!lk_reference_remove(refs, "microsoft", LK_REF_PROTECTED));      /* bit already gone */
    CHECK(lk_reference_remove(refs, "microsoft", LK_REF_REGISTERED) && ht_count(refs) == 0);
    CHECK(!lk_reference_add(refs, "bad name", LK_REF_PROTECTED) && !lk_reference_add(refs, NULL, 1));
    lk_references_destroy(refs);
}

static void test_detector_integration(void) {
    printf("detector: lookalike attempts are flagged, scored, ranked and can lead to a ban\n");
    Detector *d = detector_create(NULL);
    detector_add_default_references(d);
    EventResult r;
    LoginEvent e = ev(1000, "6.6.6.6", "rnicrosoft", 0);
    detector_process(d, &e, &r);
    const IpRecord *rec = detector_get_ip(d, "6.6.6.6");
    CHECK(rec->flags & CAT_LOOKALIKE);
    CHECK(rec->lookalike_names == 1 && r.score == 17.5 + 15.0);       /* normal failure + lookalike weight */
    CHECK(strcmp(r.label, "Lookalike / Typosquatting") == 0);
    CHECK(d->category_counts[4] == 1 && d->lookalike_events == 1);
    const AlertNode *a = alert_list_get(d->alerts, 0);
    CHECK(a != NULL && strcmp(a->category, "Lookalike / Typosquatting") == 0);
    CHECK(a != NULL && strstr(a->message, "'rnicrosoft' looks like 'microsoft'") && strstr(a->message, "100%"));

    /* the same name again: answered from the memo, no new DP table */
    long long tables = d->lookalike_stats.dp_tables;
    e = ev(1060, "6.6.6.6", "rnicrosoft", 0);
    detector_process(d, &e, &r);
    CHECK(d->lookalike_stats.dp_tables == tables && d->name_cache_hits >= 1);
    CHECK(rec->lookalike_names == 1);                                   /* same name counts once */
    const NameCheck *check = detector_check_username(d, "rnicrosoft");
    CHECK(check != NULL && check->attempts == 2 && strcmp(check->last_ip, "6.6.6.6") == 0);

    /* more lookalikes of different names: banned for typosquatting */
    e = ev(1070, "6.6.6.6", "g00gle", 0);        /* 8x1 + 3x3 + 1.5x3 + 8x1 + 15x2 + 5 = 64.5 (t=1060 left the 10 s window) */
    detector_process(d, &e, &r);
    CHECK(rec->is_banned && rec->lookalike_names == 2 && r.newly_banned && r.score == 64.5);
    e = ev(1080, "6.6.6.6", "paypa1", 0);        /* stopped: the ban is checked first */
    detector_process(d, &e, &r);
    CHECK(r.blocked && rec->lookalike_names == 2);
    CHECK(strcmp(cq_get(d->bans, 0)->reason, "Lookalike / Typosquatting") == 0);

    /* real names and harmless names are never flagged */
    e = ev(1100, "10.0.0.7", "admin", 0);
    detector_process(d, &e, &r);
    e = ev(1101, "10.0.0.8", "alice", 0);
    detector_process(d, &e, &r);
    CHECK(!(detector_get_ip(d, "10.0.0.7")->flags & CAT_LOOKALIKE));
    CHECK(!(detector_get_ip(d, "10.0.0.8")->flags & CAT_LOOKALIKE));
    CHECK(detector_get_ip(d, "10.0.0.8")->score == 17.5);
    detector_destroy(d);
}

static void test_typo_forgiveness(void) {
    printf("a real user's own typo is forgiven after a successful login\n");
    Detector *d = detector_create(NULL);
    detector_add_default_references(d);
    detector_add_reference(d, "akash", LK_REF_REGISTERED);
    EventResult r;
    LoginEvent e = ev(5000, "10.1.1.1", "aakash", 0);                  /* typo of their own name (extra a) */
    detector_process(d, &e, &r);
    const IpRecord *rec = detector_get_ip(d, "10.1.1.1");
    CHECK((rec->flags & CAT_LOOKALIKE) && rec->lookalike_names == 1);
    e = ev(5010, "10.1.1.1", "akash", 1);                             /* then logs in correctly */
    detector_process(d, &e, &r);
    CHECK(!(rec->flags & CAT_LOOKALIKE) && rec->lookalike_names == 0);
    CHECK(ht_count(rec->failed_usernames) == 0);
    CHECK(detector_check_username(d, "aakash")->forgiven == 1);
    CHECK(r.score < 17.5);                                            /* only the time windows remain */
    detector_destroy(d);
}

static void test_generation(void) {
    printf("memo is recomputed when references or thresholds change\n");
    Detector *d = detector_create(NULL);
    const NameCheck *c = NULL;
    CHECK(detector_check_username(d, "rnicrosoft") == NULL);         /* no references: nothing to do */
    detector_add_default_references(d);
    c = detector_check_username(d, "aakash");
    CHECK(c != NULL && !c->match.is_lookalike);
    detector_add_reference(d, "akash", LK_REF_REGISTERED);           /* a new account appears */
    c = detector_check_username(d, "aakash");
    CHECK(c != NULL && c->match.is_lookalike && strcmp(c->match.target, "akash") == 0);

    Settings s = d->settings;
    s.lookalike_min_similarity = 95.0;
    detector_apply_settings(d, &s);
    c = detector_check_username(d, "aakash");
    CHECK(c != NULL && !c->match.is_lookalike);                       /* 83 % < 95 % now */
    s.lookalike_enabled = 0;
    detector_apply_settings(d, &s);
    CHECK(detector_check_username(d, "rnicrosoft") == NULL);

    Settings bad = s;
    bad.lookalike_max_distance = 99; bad.lookalike_min_similarity = 3; bad.weight_lookalike = -1;
    CHECK(settings_validate(&bad) == 0);
    CHECK(bad.lookalike_max_distance == 5 && bad.lookalike_min_similarity == 50.0 && bad.weight_lookalike == 0.0);

    CHECK(detector_reset(d));                                         /* reset keeps the references */
    CHECK(ht_count(d->references) == LK_DEFAULT_PROTECTED_COUNT + 1 && ht_count(d->name_checks) == 0);
    detector_destroy(d);
}

int main(void) {
    test_edit_distance();
    test_normalize();
    test_teacher_examples();
    test_no_false_alarms();
    test_thresholds();
    test_reference_set();
    test_detector_integration();
    test_typo_forgiveness();
    test_generation();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
