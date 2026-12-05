/*
 * test_main.c - the unit test harness shared by every suite.
 *
 * A test binary is this file plus any number of test files. Each test file
 * declares the small interface below (copy the block from
 * tests/test_util_json.c) and defines tests with TEST(name) { ... }; the
 * tests register themselves before main() runs.
 *
 *   ./test-foundation            run everything
 *   ./test-foundation json       run the tests whose "file:name" contains "json"
 *   ./test-foundation -l         list the tests
 *
 * A test fails when it reports at least one failed check. Checks do not
 * abort the test (REQUIRE returns from it), so sanitizer reports stay
 * meaningful and nothing is leaked by a failing test.
 *
 * ws_test_tmpdir() returns a fresh directory that is removed after the
 * current test.
 */
#include <errno.h>
#include <ftw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef void (*ws_test_fn)(void);

void ws_test_register(const char *file, const char *name, ws_test_fn fn);
void ws_test_failf(const char *file, int line, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
const char *ws_test_tmpdir(void);

#define WS_TEST_MAX 2048

typedef struct ws_test {
    const char *file;
    const char *name;
    ws_test_fn fn;
} ws_test_t;

static ws_test_t g_tests[WS_TEST_MAX];
static size_t g_test_count;
static int g_current_failures;
static char g_tmpdir[4096];

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');

    return slash == NULL ? path : slash + 1;
}

void ws_test_register(const char *file, const char *name, ws_test_fn fn) {
    if (g_test_count == WS_TEST_MAX) {
        fprintf(stderr, "test harness: more than %d tests, raise WS_TEST_MAX\n", WS_TEST_MAX);
        abort();
    }
    g_tests[g_test_count].file = base_name(file);
    g_tests[g_test_count].name = name;
    g_tests[g_test_count].fn = fn;
    g_test_count++;
}

void ws_test_failf(const char *file, int line, const char *fmt, ...) {
    va_list ap;

    g_current_failures++;
    fprintf(stderr, "    %s:%d: ", base_name(file), line);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

const char *ws_test_tmpdir(void) {
    if (g_tmpdir[0] == '\0') {
        const char *base = getenv("TMPDIR");
        int n;

        if (base == NULL || base[0] == '\0') {
            base = "/tmp";
        }
        n = snprintf(g_tmpdir, sizeof g_tmpdir, "%s/ws-test-XXXXXX", base);
        if (n < 0 || (size_t)n >= sizeof g_tmpdir || mkdtemp(g_tmpdir) == NULL) {
            fprintf(stderr, "test harness: cannot create a temporary directory under %s: %s\n", base,
                    strerror(errno));
            abort();
        }
    }
    return g_tmpdir;
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *ftw) {
    (void)st;
    (void)type;
    (void)ftw;
    (void)chmod(path, 0700); /* directories a test made read-only */
    return remove(path);
}

static void cleanup_tmpdir(void) {
    if (g_tmpdir[0] != '\0') {
        (void)chmod(g_tmpdir, 0700);
        if (nftw(g_tmpdir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) {
            fprintf(stderr, "test harness: cannot remove %s: %s\n", g_tmpdir, strerror(errno));
        }
        g_tmpdir[0] = '\0';
    }
}

static int matches(const ws_test_t *t, const char *filter) {
    char full[512];

    if (filter == NULL) {
        return 1;
    }
    (void)snprintf(full, sizeof full, "%s:%s", t->file, t->name);
    return strstr(full, filter) != NULL;
}

int main(int argc, char **argv) {
    const char *filter = NULL;
    size_t i, ran = 0, failed = 0;
    int list = 0;

    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && strcmp(argv[1], "-l") == 0) {
        list = 1;
    } else if (argc > 1) {
        filter = argv[1];
    }
    for (i = 0; i < g_test_count; i++) {
        const ws_test_t *t = &g_tests[i];

        if (list) {
            printf("%s:%s\n", t->file, t->name);
            continue;
        }
        if (!matches(t, filter)) {
            continue;
        }
        g_current_failures = 0;
        t->fn();
        cleanup_tmpdir();
        ran++;
        if (g_current_failures != 0) {
            failed++;
            printf("FAIL  %s:%s\n", t->file, t->name);
        } else {
            printf("ok    %s:%s\n", t->file, t->name);
        }
    }
    if (list) {
        return 0;
    }
    if (ran == 0) {
        printf("FAIL: no tests ran (%zu registered)\n", g_test_count);
        return 1;
    }
    if (failed != 0) {
        printf("FAIL: %zu of %zu tests failed\n", failed, ran);
        return 1;
    }
    printf("PASS: %zu tests\n", ran);
    return 0;
}
