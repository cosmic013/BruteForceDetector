/*
 * lookalike.c - lookalike / typosquatting username detection (see lookalike.h).
 *
 * Worked example, "rnicrosoft" against the protected name "microsoft":
 *   normalise:  rnicrosoft -> tokens [rn][i][c][r][o][s][o][f][t] -> "mlcrosoft"
 *               microsoft  -> tokens [m][i][c][r][o][s][o][f][t]  -> "mlcrosoft"
 *   DP table on the skeletons: distance 0, similarity 100 %
 *   plain Levenshtein on the raw names: distance 2 (r->m, delete n)
 *   traceback: every step is a match, but token 0 is "rn" on one side and "m"
 *              on the other -> reason "'rn' looks like 'm'".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "lookalike.h"

/* ======================= built-in protected names ======================= */

const char *const LK_DEFAULT_PROTECTED[] = {
    "admin", "administrator", "root", "system", "support", "security", "helpdesk",
    "microsoft", "google", "apple", "amazon", "paypal", "facebook", "netflix", "github"
};
const int LK_DEFAULT_PROTECTED_COUNT = (int)(sizeof LK_DEFAULT_PROTECTED / sizeof LK_DEFAULT_PROTECTED[0]);

/* ======================= look-alike characters ======================= */

/* Each rule replaces 'from' by 'to'. Two-letter rules come first so that
 * "rn" is read as one token before 'r' is read on its own. */
static const struct { const char *from; char to; } GLYPHS[] = {
    {"rn", 'm'}, {"vv", 'w'},
    {"0", 'o'}, {"1", 'l'}, {"i", 'l'}, {"|", 'l'}, {"!", 'l'},
    {"3", 'e'}, {"4", 'a'}, {"@", 'a'}, {"5", 's'}, {"$", 's'},
    {"7", 't'}, {"8", 'b'}, {"9", 'g'}
};
#define GLYPH_COUNT ((int)(sizeof GLYPHS / sizeof GLYPHS[0]))

/* One normalised character and where it came from in the lowercase name. */
typedef struct {
    char skel;              /* normalised character            */
    unsigned char start;    /* index of its text in the name   */
    unsigned char len;      /* 1, or 2 for "rn" / "vv"         */
} Token;

static void to_lower_copy(const char *in, char *out, int out_size) {
    int i = 0;
    for (; in[i] != '\0' && i < out_size - 1; i++) out[i] = (char)tolower((unsigned char)in[i]);
    out[i] = '\0';
}

/* Splits a LOWERCASE name into tokens. Returns the number of tokens. */
static int tokenize(const char *lower, Token *tokens, int max_tokens) {
    int count = 0;
    int p = 0;
    while (lower[p] != '\0' && count < max_tokens) {
        Token t;
        t.skel = lower[p];
        t.start = (unsigned char)p;
        t.len = 1;
        for (int g = 0; g < GLYPH_COUNT; g++) {
            size_t n = strlen(GLYPHS[g].from);
            if (strncmp(lower + p, GLYPHS[g].from, n) == 0) {
                t.skel = GLYPHS[g].to;
                t.len = (unsigned char)n;
                break;
            }
        }
        tokens[count++] = t;
        p += t.len;
    }
    return count;
}

static void skeleton_of(const Token *tokens, int count, char *out) {
    for (int i = 0; i < count; i++) out[i] = tokens[i].skel;
    out[count] = '\0';
}

int lk_normalize(const char *name, char *out, int out_size) {
    char lower[LK_NAME_MAX];
    Token tokens[LK_NAME_MAX];
    if (out == NULL || out_size <= 0) return 0;
    to_lower_copy(name ? name : "", lower, (int)sizeof lower);
    int count = tokenize(lower, tokens, LK_NAME_MAX - 1);
    if (count > out_size - 1) count = out_size - 1;
    skeleton_of(tokens, count, out);
    return count;
}

int lk_valid_name(const char *name, char out[LK_NAME_MAX]) {
    if (name == NULL) return 0;
    size_t length = strlen(name);
    if (length < 2 || length >= LK_NAME_MAX) return 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!isgraph(c) || c == '"' || c == '\\' || c == ',' || c == ':') return 0;
    }
    to_lower_copy(name, out, LK_NAME_MAX);
    return 1;
}

/* ======================= dynamic programming ======================= */

static int min3(int a, int b, int c) {
    int m = a < b ? a : b;
    return m < c ? m : c;
}

int lk_edit_distance_table(const char *a, const char *b, int table[LK_NAME_MAX][LK_NAME_MAX]) {
    int local[LK_NAME_MAX][LK_NAME_MAX];
    if (a == NULL || b == NULL) return -1;
    int m = (int)strlen(a), n = (int)strlen(b);
    if (m >= LK_NAME_MAX || n >= LK_NAME_MAX) return -1;
    if (table == NULL) table = local;

    /* base cases: turning a prefix into the empty string costs its length */
    for (int i = 0; i <= m; i++) table[i][0] = i;
    for (int j = 0; j <= n; j++) table[0][j] = j;

    /* fill row by row; every cell only needs the cells above, left and
     * above-left, which are already final (optimal substructure) */
    for (int i = 1; i <= m; i++) {
        for (int j = 1; j <= n; j++) {
            int cost = a[i - 1] == b[j - 1] ? 0 : 1;
            table[i][j] = min3(table[i - 1][j] + 1,          /* delete    */
                               table[i][j - 1] + 1,          /* insert    */
                               table[i - 1][j - 1] + cost);  /* substitute or match */
        }
    }
    return table[m][n];
}

int lk_edit_distance(const char *a, const char *b) {
    return lk_edit_distance_table(a, b, NULL);
}

/* Same DP, but on token skeletons (one char per token). */
static int skeleton_table(const char *sa, const char *sb, int table[LK_NAME_MAX][LK_NAME_MAX],
                          LookalikeStats *stats) {
    int d = lk_edit_distance_table(sa, sb, table);
    if (stats != NULL && d >= 0) {
        stats->dp_tables++;
        stats->dp_cells += (long long)(strlen(sa) + 1) * (long long)(strlen(sb) + 1);
    }
    return d;
}

/* ======================= rules ======================= */

static int trailing_digits(const char *s, int length) {
    int k = 0;
    while (k < length && isdigit((unsigned char)s[length - 1 - k])) k++;
    return k;
}

/* "employee12" vs "employee13": both are numbered accounts with the same
 * stem. Such names are normal in organisations, so they are not flagged. */
static int numbered_siblings(const char *a, const char *b) {
    int la = (int)strlen(a), lb = (int)strlen(b);
    int da = trailing_digits(a, la), db = trailing_digits(b, lb);
    if (da == 0 || db == 0) return 0;
    int stem_a = la - da, stem_b = lb - db;
    return stem_a > 0 && stem_a == stem_b && strncmp(a, b, (size_t)stem_a) == 0;
}

/* ======================= reason (DP traceback) ======================= */

int lk_traceback(const char *a, const char *b, int table[LK_NAME_MAX][LK_NAME_MAX],
                 LkStep *steps, int max_steps) {
    int i = (int)strlen(a), j = (int)strlen(b), count = 0;
    /* Walk back from table[m][n] to table[0][0]. At each cell we ask "which
     * neighbour did this value come from?" - that neighbour is the edit. */
    while ((i > 0 || j > 0) && count < max_steps) {
        LkStep st;
        if (i > 0 && j > 0 && a[i - 1] == b[j - 1] && table[i][j] == table[i - 1][j - 1]) {
            st.type = LK_STEP_MATCH; st.i = i - 1; st.j = j - 1; i--; j--;
        } else if (i > 0 && j > 0 && table[i][j] == table[i - 1][j - 1] + 1) {
            st.type = LK_STEP_SUB; st.i = i - 1; st.j = j - 1; i--; j--;
        } else if (i > 0 && table[i][j] == table[i - 1][j] + 1) {
            st.type = LK_STEP_EXTRA; st.i = i - 1; st.j = -1; i--;
        } else {
            st.type = LK_STEP_MISSING; st.i = -1; st.j = j - 1; j--;
        }
        steps[count++] = st;
    }
    for (int k = 0; k < count / 2; k++) {        /* backwards -> reading order */
        LkStep tmp = steps[k];
        steps[k] = steps[count - 1 - k];
        steps[count - 1 - k] = tmp;
    }
    return count;
}

static void append_part(char *out, int size, const char *part) {
    size_t used = strlen(out);
    if (used > 0 && used + 2 < (size_t)size) { strcat(out, ", "); used += 2; }
    if (used < (size_t)size - 1) {
        strncat(out, part, (size_t)size - 1 - used);
    }
}

static void token_text(const char *lower, const Token *t, char out[4]) {
    int n = t->len > 2 ? 2 : t->len;
    memcpy(out, lower + t->start, (size_t)n);
    out[n] = '\0';
}

static void build_reason(const char *la, const Token *ta, int na,
                         const char *lb, const Token *tb, int nb,
                         int table[LK_NAME_MAX][LK_NAME_MAX], char *out, int out_size) {
    LkStep ops[2 * LK_NAME_MAX];
    char sa[LK_NAME_MAX], sb[LK_NAME_MAX];
    out[0] = '\0';

    /* 1. traceback on the skeletons (the table was filled for them) */
    skeleton_of(ta, na, sa);
    skeleton_of(tb, nb, sb);
    int count = lk_traceback(sa, sb, table, ops, 2 * LK_NAME_MAX);

    /* 2. Look-alike characters: a MATCH of the skeletons whose raw text differs. */
    char seen[8][12];
    int seen_count = 0;
    for (int k = 0; k < count; k++) {
        if (ops[k].type != LK_STEP_MATCH) continue;
        char x[4], y[4], pair[12], part[40];
        token_text(la, &ta[ops[k].i], x);
        token_text(lb, &tb[ops[k].j], y);
        if (strcmp(x, y) == 0) continue;
        snprintf(pair, sizeof pair, "%s|%s", x, y);
        int dup = 0;
        for (int s = 0; s < seen_count; s++) if (strcmp(seen[s], pair) == 0) dup = 1;
        if (dup) continue;
        if (seen_count < 8) strcpy(seen[seen_count++], pair);
        snprintf(part, sizeof part, "'%s' looks like '%s'", x, y);
        append_part(out, out_size, part);
    }

    /* 3. Real edits. Two neighbouring substitutions that cross over are a
     *    transposition ("mircosoft": 'rc' typed for 'cr'). */
    for (int k = 0; k < count; k++) {
        const LkStep *op = &ops[k];
        char x[4] = "", y[4] = "", part[48];
        if (op->type == LK_STEP_MATCH) continue;
        if (op->i >= 0) token_text(la, &ta[op->i], x);
        if (op->j >= 0) token_text(lb, &tb[op->j], y);
        if (op->type == LK_STEP_SUB && k + 1 < count && op[1].type == LK_STEP_SUB &&
            ta[op->i].skel == tb[op->j + 1].skel && ta[op->i + 1].skel == tb[op->j].skel) {
            char x2[4], y2[4];
            token_text(la, &ta[op->i + 1], x2);
            token_text(lb, &tb[op->j + 1], y2);
            snprintf(part, sizeof part, "letters swapped ('%s%s' for '%s%s')", x, x2, y, y2);
            k++;                                     /* both substitutions used */
        }
        else if (op->type == LK_STEP_SUB)   snprintf(part, sizeof part, "'%s' instead of '%s'", x, y);
        else if (op->type == LK_STEP_EXTRA) snprintf(part, sizeof part, "extra '%s'", x);
        else                                snprintf(part, sizeof part, "missing '%s'", y);
        append_part(out, out_size, part);
    }
    if (out[0] == '\0') copy_text(out, out_size, "same name");
}

/* ======================= comparing ======================= */

static void config_defaults_if_null(const LookalikeConfig **c, LookalikeConfig *local) {
    if (*c != NULL) return;
    local->enabled = 1;
    local->max_distance = 2;
    local->min_similarity = 0.75;
    local->min_length = 4;
    *c = local;
}

int lk_compare(const char *suspicious, const char *target, const LookalikeConfig *c,
               LookalikeStats *stats, LookalikeMatch *out) {
    LookalikeConfig local_config;
    char la[LK_NAME_MAX], lb[LK_NAME_MAX], sa[LK_NAME_MAX], sb[LK_NAME_MAX];
    Token ta[LK_NAME_MAX], tb[LK_NAME_MAX];
    int table[LK_NAME_MAX][LK_NAME_MAX];

    config_defaults_if_null(&c, &local_config);
    memset(out, 0, sizeof *out);
    if (suspicious == NULL || target == NULL) return 0;
    if (strlen(suspicious) >= LK_NAME_MAX || strlen(target) >= LK_NAME_MAX) return 0;

    to_lower_copy(suspicious, la, (int)sizeof la);
    to_lower_copy(target, lb, (int)sizeof lb);
    copy_text(out->name, LK_NAME_MAX, la);
    copy_text(out->target, LK_NAME_MAX, lb);

    int na = tokenize(la, ta, LK_NAME_MAX - 1);
    int nb = tokenize(lb, tb, LK_NAME_MAX - 1);
    skeleton_of(ta, na, sa);
    skeleton_of(tb, nb, sb);

    out->raw_distance = lk_edit_distance(la, lb);
    if (stats != NULL) {
        stats->dp_tables++;
        stats->dp_cells += (long long)(strlen(la) + 1) * (long long)(strlen(lb) + 1);
    }
    out->distance = skeleton_table(sa, sb, table, stats);
    int longer = na > nb ? na : nb;
    out->similarity = longer > 0 ? 1.0 - (double)out->distance / (double)longer : 1.0;
    out->is_known = strcmp(la, lb) == 0;
    build_reason(la, ta, na, lb, tb, nb, table, out->reason, LK_REASON_MAX);

    out->is_lookalike = c->enabled && !out->is_known &&
                        (int)strlen(lb) >= c->min_length &&
                        out->distance <= c->max_distance &&
                        out->similarity >= c->min_similarity - 1e-9 &&
                        !numbered_siblings(la, lb);
    return out->is_lookalike;
}

/* Context for walking the reference hash table. */
typedef struct {
    const LookalikeConfig *config;
    LookalikeStats *stats;
    const char *skeleton;              /* of the checked name */
    int skeleton_length;
    const char *lower;
    const LkReference *best;
    int best_distance;
    double best_similarity;
} CheckContext;

static void visit_reference(const char *key, void *value, void *context) {
    CheckContext *cx = (CheckContext *)context;
    const LkReference *ref = (const LkReference *)value;
    int table[LK_NAME_MAX][LK_NAME_MAX];
    (void)key;
    if (cx->stats != NULL) cx->stats->comparisons++;
    if ((int)strlen(ref->name) < cx->config->min_length) return;

    /* PRUNING: the edit distance is at least the difference in length, so
     * a reference that is much longer or shorter can be skipped without
     * filling a DP table at all. */
    int ref_length = (int)strlen(ref->skeleton);
    int difference = ref_length > cx->skeleton_length ? ref_length - cx->skeleton_length
                                                      : cx->skeleton_length - ref_length;
    int longer = ref_length > cx->skeleton_length ? ref_length : cx->skeleton_length;
    if (difference > cx->config->max_distance ||
        (longer > 0 && 1.0 - (double)difference / longer < cx->config->min_similarity - 1e-9)) {
        if (cx->stats != NULL) cx->stats->pruned++;
        return;
    }
    if (numbered_siblings(cx->lower, ref->name)) return;

    int d = skeleton_table(cx->skeleton, ref->skeleton, table, cx->stats);
    if (d < 0 || d > cx->config->max_distance) return;
    double similarity = longer > 0 ? 1.0 - (double)d / longer : 1.0;
    if (similarity < cx->config->min_similarity - 1e-9) return;
    /* keep the closest reference; ties -> alphabetical, so the answer does
     * not depend on the order of the hash table's buckets */
    if (cx->best == NULL || d < cx->best_distance ||
        (d == cx->best_distance && similarity > cx->best_similarity + 1e-12) ||
        (d == cx->best_distance && similarity > cx->best_similarity - 1e-12 && strcmp(ref->name, cx->best->name) < 0)) {
        cx->best = ref;
        cx->best_distance = d;
        cx->best_similarity = similarity;
    }
}

int lk_check(const char *name, const HashTable *references, const LookalikeConfig *c,
             LookalikeStats *stats, LookalikeMatch *out) {
    LookalikeConfig local_config;
    char lower[LK_NAME_MAX], skeleton[LK_NAME_MAX];

    config_defaults_if_null(&c, &local_config);
    memset(out, 0, sizeof *out);
    if (name == NULL || strlen(name) >= LK_NAME_MAX) return 0;
    to_lower_copy(name, lower, (int)sizeof lower);
    copy_text(out->name, LK_NAME_MAX, lower);
    if (stats != NULL) stats->checks++;
    if (!c->enabled || references == NULL || ht_count(references) == 0) return 0;

    /* 1. O(1) hash lookup: a protected or registered name is never a lookalike */
    const LkReference *self = (const LkReference *)ht_get(references, lower);
    if (self != NULL) {
        out->is_known = 1;
        out->target_kind = self->kind;
        copy_text(out->target, LK_NAME_MAX, self->name);
        copy_text(out->reason, LK_REASON_MAX, "known name");
        return 0;
    }

    /* 2. compare with every reference (pruned), keep the closest */
    CheckContext cx;
    memset(&cx, 0, sizeof cx);
    cx.config = c;
    cx.stats = stats;
    cx.lower = lower;
    cx.skeleton_length = lk_normalize(lower, skeleton, (int)sizeof skeleton);
    cx.skeleton = skeleton;
    ht_for_each(references, visit_reference, &cx);
    if (cx.best == NULL) return 0;

    /* 3. full comparison with the winner, for the reason text */
    lk_compare(lower, cx.best->name, c, stats, out);
    out->target_kind = cx.best->kind;
    return out->is_lookalike;
}

/* ======================= reference set ======================= */

HashTable *lk_references_create(void) { return ht_create(32); }

void lk_references_destroy(HashTable *references) { ht_destroy(references, free); }

int lk_reference_add(HashTable *references, const char *name, int kind) {
    char lower[LK_NAME_MAX];
    if (references == NULL || !lk_valid_name(name, lower)) return 0;
    LkReference *ref = (LkReference *)ht_get(references, lower);
    if (ref != NULL) {
        ref->kind |= kind;
        return 1;
    }
    ref = (LkReference *)calloc(1, sizeof(LkReference));
    if (ref == NULL) return 0;
    copy_text(ref->name, LK_NAME_MAX, lower);
    lk_normalize(lower, ref->skeleton, LK_NAME_MAX);
    ref->kind = kind;
    if (!ht_put(references, lower, ref)) {
        free(ref);
        return 0;
    }
    return 1;
}

int lk_reference_remove(HashTable *references, const char *name, int kind) {
    char lower[LK_NAME_MAX];
    if (references == NULL || !lk_valid_name(name, lower)) return 0;
    LkReference *ref = (LkReference *)ht_get(references, lower);
    if (ref == NULL || !(ref->kind & kind)) return 0;
    ref->kind &= ~kind;
    if (ref->kind == 0) ht_delete(references, lower);
    return 1;
}

const LkReference *lk_reference_get(const HashTable *references, const char *name) {
    char lower[LK_NAME_MAX];
    if (references == NULL || name == NULL || strlen(name) >= LK_NAME_MAX) return NULL;
    to_lower_copy(name, lower, (int)sizeof lower);
    return (const LkReference *)ht_get(references, lower);
}

int lk_reference_add_defaults(HashTable *references) {
    int added = 0;
    for (int i = 0; i < LK_DEFAULT_PROTECTED_COUNT; i++)
        added += lk_reference_add(references, LK_DEFAULT_PROTECTED[i], LK_REF_PROTECTED);
    return added;
}
