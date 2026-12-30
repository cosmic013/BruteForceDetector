/*
 * lookalike.h - LOOKALIKE / TYPOSQUATTING username detection.
 *
 * Teacher's example: "microsoft" is attacked as "rnicrosoft" (r + n looks
 * like m). We compare every username that fails a login against a set of
 * REFERENCE names (protected names such as "admin" plus every registered
 * account) and flag names that are almost, but not exactly, the same.
 *
 * Two steps:
 *   1. NORMALISE both names: lowercase, then replace look-alike characters
 *      by one representative ("skeleton"): rn->m, vv->w, 0->o, 1/i/|->l,
 *      3->e, 4/@->a, 5/$->s, 7->t, 8->b, 9->g.
 *        "rnicrosoft" -> "mlcrosoft"      "microsoft" -> "mlcrosoft"
 *   2. LEVENSHTEIN EDIT DISTANCE between the two skeletons, computed with
 *      DYNAMIC PROGRAMMING (table D[i][j] = distance between the first i
 *      letters of one name and the first j letters of the other).
 *      similarity = 1 - distance / length of the longer skeleton.
 *
 * A name is a lookalike of a reference name when
 *      it is not itself a reference name (case-insensitive),
 *      the reference has at least min_length characters,
 *      distance <= max_distance  AND  similarity >= min_similarity,
 *      and the two are not just numbered siblings ("user12" / "user13").
 *
 * The reason text ("'rn' looks like 'm'", "letters swapped ...") is found by
 * walking the DP table BACKWARDS from the bottom-right corner (traceback).
 */
#ifndef LOOKALIKE_H
#define LOOKALIKE_H

#include "hashtable.h"
#include "parser.h"

#define LK_NAME_MAX   EVENT_USER_MAX   /* 33: names up to 32 characters + '\0' */
#define LK_REASON_MAX 112

/* kinds of reference name (bits: a name can be both) */
#define LK_REF_PROTECTED  1            /* from data/protected_usernames.txt */
#define LK_REF_REGISTERED 2            /* a real account in the user store  */

typedef struct {
    char name[LK_NAME_MAX];            /* lowercase                          */
    char skeleton[LK_NAME_MAX];        /* normalised once, when added        */
    int kind;                          /* LK_REF_* bits                      */
} LkReference;

typedef struct {
    int enabled;
    int max_distance;                  /* e.g. 2                              */
    double min_similarity;             /* 0..1, e.g. 0.75                     */
    int min_length;                    /* shorter reference names are ignored */
} LookalikeConfig;

/* Counters shown on the dashboard (DSA statistics). */
typedef struct {
    long long checks;                  /* usernames checked against the set    */
    long long comparisons;             /* (username, reference) pairs looked at */
    long long pruned;                  /* pairs skipped by the length rule      */
    long long dp_tables;               /* DP tables filled                     */
    long long dp_cells;                /* DP cells filled in total             */
} LookalikeStats;

typedef struct {
    int is_lookalike;
    int is_known;                      /* the name IS a reference name          */
    char name[LK_NAME_MAX];            /* checked name, lowercase               */
    char target[LK_NAME_MAX];          /* reference it resembles ("" if none)   */
    int target_kind;
    int distance;                      /* edit distance after normalisation     */
    int raw_distance;                  /* edit distance of the lowercase names  */
    double similarity;                 /* 0..1, after normalisation             */
    char reason[LK_REASON_MAX];
} LookalikeMatch;

/* ---- the dynamic-programming core ---- */

/* Levenshtein distance between a and b (each at most LK_NAME_MAX-1 chars).
 * Fills table[i][j] for 0 <= i <= len(a), 0 <= j <= len(b):
 *     table[i][0] = i, table[0][j] = j
 *     table[i][j] = min( table[i-1][j]   + 1,          delete a[i-1]
 *                        table[i][j-1]   + 1,          insert b[j-1]
 *                        table[i-1][j-1] + (a[i-1] != b[j-1]) )   substitute / match
 * Returns table[len(a)][len(b)], or -1 if a string is too long.
 * O(m*n) time and O(m*n) space. table may be NULL (a local table is used). */
int lk_edit_distance_table(const char *a, const char *b, int table[LK_NAME_MAX][LK_NAME_MAX]);
int lk_edit_distance(const char *a, const char *b);

/* One step of the cheapest way to turn a into b, found by walking the DP
 * table backwards from table[len(a)][len(b)] (the "traceback"). */
#define LK_STEP_MATCH   0     /* same character (cost 0)      */
#define LK_STEP_SUB     1     /* substitute a[i] by b[j]       */
#define LK_STEP_EXTRA   2     /* a[i] is extra (delete it)     */
#define LK_STEP_MISSING 3     /* b[j] is missing (insert it)   */
typedef struct { int type, i, j; } LkStep;   /* i, j: 0-based, -1 if unused */

/* Fills steps (in reading order) from a table made by lk_edit_distance_table
 * for the same a and b. Returns the number of steps. */
int lk_traceback(const char *a, const char *b, int table[LK_NAME_MAX][LK_NAME_MAX],
                 LkStep *steps, int max_steps);

/* Lowercase + look-alike replacement. out gets at most out_size-1 chars.
 * Returns the skeleton length. */
int lk_normalize(const char *name, char *out, int out_size);

/* A valid name for the reference set: 2..32 printable characters, no space,
 * quote, backslash, comma or colon. Writes the lowercase form to out. */
int lk_valid_name(const char *name, char out[LK_NAME_MAX]);

/* ---- comparing names ---- */

/* Compares one suspicious name with one target name (both any case).
 * Fills every field of out (is_lookalike uses config c). Returns is_lookalike. */
int lk_compare(const char *suspicious, const char *target, const LookalikeConfig *c,
               LookalikeStats *stats, LookalikeMatch *out);

/* Checks name against every reference and keeps the closest one.
 * stats may be NULL. Returns out->is_lookalike. */
int lk_check(const char *name, const HashTable *references, const LookalikeConfig *c,
             LookalikeStats *stats, LookalikeMatch *out);

/* ---- the reference set (a HashTable: lowercase name -> LkReference*) ---- */
HashTable *lk_references_create(void);
void lk_references_destroy(HashTable *references);
/* Adds the kind bit for name (creates the entry). 1 ok, 0 invalid name / memory. */
int lk_reference_add(HashTable *references, const char *name, int kind);
/* Clears the kind bit; the entry is removed when no bit is left. 1 if it had the bit. */
int lk_reference_remove(HashTable *references, const char *name, int kind);
const LkReference *lk_reference_get(const HashTable *references, const char *name);

/* The built-in protected names (used when data/protected_usernames.txt is missing). */
extern const char *const LK_DEFAULT_PROTECTED[];
extern const int LK_DEFAULT_PROTECTED_COUNT;
int lk_reference_add_defaults(HashTable *references);

#endif
