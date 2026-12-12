/*
 * test_util_json.c - tests for src/util*.c and src/json.c.
 *
 * Also includes every public header in one translation unit, which proves
 * that they can be used together.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ws_app.h"
#include "ws_cfapi.h"
#include "ws_config.h"
#include "ws_health.h"
#include "ws_hev.h"
#include "ws_identity.h"
#include "ws_json.h"
#include "ws_netsetup.h"
#include "ws_util.h"
#include "ws_watchdog.h"

/* ---- test harness interface (tests/test_main.c); copy this block into a new test file ---- */
typedef void (*ws_test_fn)(void);
void ws_test_register(const char *file, const char *name, ws_test_fn fn);
void ws_test_failf(const char *file, int line, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
const char *ws_test_tmpdir(void);

#define TEST(name) \
    static void test_##name(void); \
    __attribute__((constructor)) static void register_##name(void) { \
        ws_test_register(__FILE__, #name, test_##name); \
    } \
    static void test_##name(void)
#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            ws_test_failf(__FILE__, __LINE__, "CHECK failed: %s", #cond); \
        } \
    } while (0)
#define REQUIRE(cond) \
    do { \
        if (!(cond)) { \
            ws_test_failf(__FILE__, __LINE__, "REQUIRE failed: %s", #cond); \
            return; \
        } \
    } while (0)
#define CHECK_INT(got, want) \
    do { \
        long long got_ = (long long)(got), want_ = (long long)(want); \
        if (got_ != want_) { \
            ws_test_failf(__FILE__, __LINE__, "%s = %lld, want %lld", #got, got_, want_); \
        } \
    } while (0)
#define CHECK_STR(got, want) \
    do { \
        const char *got_ = (got), *want_ = (want); \
        if (got_ == NULL || strcmp(got_, want_) != 0) { \
            ws_test_failf(__FILE__, __LINE__, "%s = \"%s\", want \"%s\"", #got, got_ == NULL ? "(null)" : got_, want_); \
        } \
    } while (0)
/* ---- end of the test harness interface ---- */

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* --------------------------------------------------------------- helpers */

/* Deterministic PRNG (xorshift64*), so that a failing property test can be replayed. */
static uint64_t g_rng;

static void rnd_seed(uint64_t seed) {
    g_rng = seed != 0 ? seed : 0x9e3779b97f4a7c15ull;
}

static uint64_t rnd64(void) {
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return g_rng * 0x2545f4914f6cdd1dull;
}

static uint32_t rnd_below(uint32_t n) {
    return (uint32_t)((rnd64() >> 32) % n);
}

static bool all_zero(const void *p, size_t len) {
    const unsigned char *u = p;
    size_t i;

    for (i = 0; i < len; i++) {
        if (u[i] != 0) {
            return false;
        }
    }
    return true;
}

static int64_t elapsed_ms(int64_t start_ns) {
    return (ws_time_now_ns() - start_ns) / 1000000;
}

/* ================================================================ headers */

TEST(headers_coexist) {
    CHECK_INT(WS_OK, 0);
    CHECK_INT(WS_ERR, -1);
    CHECK_INT(WS_EXIT_OK, 0);
    CHECK_INT(WS_EXIT_ERROR, 1);
    CHECK_INT(WS_EXIT_CONFIG, 2);
    CHECK_INT(WS_ROUTE_TABLE, 51820);
    CHECK_INT(WS_HEV_UID, 65532);
    CHECK_INT(WS_CHECK_INTERVAL_SEC, 10);
    CHECK_INT(WS_HANDSHAKE_MAX_AGE_SEC, 180);
    CHECK_INT(WS_SOCKS5_CMD_UDP_ASSOCIATE, 3);
    CHECK_INT(WS_CF_LICENSE_MAX, WS_LICENSE_MAX);
    CHECK_STR(WS_WG_IFNAME, "wg0");
    CHECK_STR(WS_HEV_CONFIG_PATH, "/run/warpsocks/hev.yml");
    CHECK(strstr(WS_USAGE_TEXT, "Usage: warpsocks <command>\n") != NULL);
    CHECK(strstr(WS_USAGE_TEXT, "  license <key>  bind a WARP+ license (consumer)\n") != NULL);
    CHECK(ws_str_has_suffix(WS_USAGE_TEXT, "See https://github.com/DejavuMoe/warpsocks\n"));
    CHECK(WARPSOCKS_VERSION[0] != '\0');
}

/* ================================================================= memory */

TEST(zeroize) {
    char buf[32];

    memset(buf, 'x', sizeof buf);
    ws_zeroize(buf + 4, 8);
    CHECK(buf[3] == 'x' && buf[12] == 'x');
    CHECK(all_zero(buf + 4, 8));
    ws_zeroize(buf, sizeof buf);
    CHECK(all_zero(buf, sizeof buf));
    ws_zeroize(buf, 0);
    ws_zeroize(NULL, 0);
}

TEST(str_copy) {
    char dst[6];

    CHECK_INT(ws_str_copy(dst, sizeof dst, "abc"), 0);
    CHECK_STR(dst, "abc");
    CHECK_INT(ws_str_copy(dst, sizeof dst, "abcde"), 0);
    CHECK_STR(dst, "abcde");
    CHECK_INT(ws_str_copy(dst, sizeof dst, ""), 0);
    CHECK_STR(dst, "");
    /* Truncation is reported and leaves a terminated prefix. */
    CHECK_INT(ws_str_copy(dst, sizeof dst, "abcdef"), -1);
    CHECK_STR(dst, "abcde");
    CHECK_INT(ws_str_copy(dst, sizeof dst, NULL), -1);
    CHECK_STR(dst, "");
    CHECK_INT(ws_str_copy(dst, 0, "a"), -1);
    CHECK_INT(ws_str_copy(NULL, 4, "a"), -1);
}

TEST(str_copyn) {
    char dst[6];

    CHECK_INT(ws_str_copyn(dst, sizeof dst, "abcdefgh", 3), 0);
    CHECK_STR(dst, "abc");
    CHECK_INT(ws_str_copyn(dst, sizeof dst, "abcdefgh", 5), 0);
    CHECK_STR(dst, "abcde");
    CHECK_INT(ws_str_copyn(dst, sizeof dst, "abcdefgh", 0), 0);
    CHECK_STR(dst, "");
    /* Too long: nothing is stored. */
    CHECK_INT(ws_str_copy(dst, sizeof dst, "keep"), 0);
    CHECK_INT(ws_str_copyn(dst, sizeof dst, "abcdefgh", 6), -1);
    CHECK_STR(dst, "");
    /* An embedded NUL would silently shorten the value. */
    CHECK_INT(ws_str_copyn(dst, sizeof dst, "a\0b", 3), -1);
    CHECK_STR(dst, "");
    CHECK_INT(ws_str_copyn(dst, sizeof dst, NULL, 0), -1);
    CHECK_INT(ws_str_copyn(dst, 0, "a", 1), -1);
}

TEST(str_helpers) {
    char s[] = "MiXeD-Case_123 \xc3\x9c";

    ws_str_ascii_lower(s);
    CHECK_STR(s, "mixed-case_123 \xc3\x9c"); /* non-ASCII bytes are left alone */
    ws_str_ascii_lower(NULL);

    CHECK(ws_str_has_suffix("team.cloudflareaccess.com", ".cloudflareaccess.com"));
    CHECK(ws_str_has_suffix("abc", "abc"));
    CHECK(ws_str_has_suffix("abc", ""));
    CHECK(!ws_str_has_suffix("bc", "abc"));
    CHECK(!ws_str_has_suffix("abc", "ab"));
    CHECK(!ws_str_has_suffix(NULL, "a"));
    CHECK(!ws_str_has_suffix("a", NULL));

    CHECK_STR(ws_bool_str(true), "true");
    CHECK_STR(ws_bool_str(false), "false");
}

TEST(err_set_and_prefix) {
    char err[32];
    char tiny[8];
    char ebuf[128];

    CHECK_INT(ws_err_set(err, sizeof err, "bad %s %d", "thing", 7), WS_ERR);
    CHECK_STR(err, "bad thing 7");
    CHECK_INT(ws_err_set(NULL, 0, "ignored %d", 1), WS_ERR);
    CHECK_INT(ws_err_set(err, 0, "ignored"), WS_ERR);
    CHECK_STR(err, "bad thing 7");

    /* Truncation keeps the buffer terminated. */
    CHECK_INT(ws_err_set(tiny, sizeof tiny, "0123456789"), WS_ERR);
    CHECK_STR(tiny, "0123456");

    (void)ws_err_set(err, sizeof err, "i/o timeout");
    CHECK_INT(ws_err_prefix(err, sizeof err, "dial %s", "tcp"), WS_ERR);
    CHECK_STR(err, "dial tcp: i/o timeout");
    CHECK_INT(ws_err_prefix(err, sizeof err, "probe"), WS_ERR);
    CHECK_STR(err, "probe: dial tcp: i/o timeout");

    /* An empty message gets just the prefix. */
    err[0] = '\0';
    (void)ws_err_prefix(err, sizeof err, "alone");
    CHECK_STR(err, "alone");

    /* The result never overflows. */
    (void)ws_err_set(tiny, sizeof tiny, "abcdefg");
    (void)ws_err_prefix(tiny, sizeof tiny, "xy");
    CHECK_STR(tiny, "xy: abc");
    (void)ws_err_prefix(tiny, sizeof tiny, "0123456789");
    CHECK_STR(tiny, "0123456");
    CHECK_INT(ws_err_prefix(NULL, 0, "x"), WS_ERR);

    CHECK(strstr(ws_strerror(ENOENT, ebuf, sizeof ebuf), "No such file") != NULL);
    CHECK(ws_strerror(EACCES, ebuf, sizeof ebuf) == ebuf);
    CHECK(ebuf[0] != '\0');
    CHECK_STR(ws_strerror(ENOENT, NULL, 0), "");
}

/* ================================================================= buffer */

TEST(buf_basics) {
    ws_buf_t b;

    ws_buf_init(&b, 0);
    CHECK(b.data == NULL);
    CHECK_INT(b.len, 0);
    CHECK_INT(b.max_cap, WS_BUF_DEFAULT_MAX);
    CHECK(!b.oom && !b.secret);
    CHECK_STR(ws_buf_cstr(&b), "");
    CHECK_STR(ws_buf_cstr(NULL), "");

    CHECK_INT(ws_buf_append_str(&b, "hello"), 0);
    CHECK_INT(ws_buf_append_char(&b, ','), 0);
    CHECK_INT(ws_buf_append(&b, " world!", 6), 0);
    CHECK_INT(ws_buf_appendf(&b, " %d-%s", 42, "x"), 0);
    CHECK_STR(ws_buf_cstr(&b), "hello, world 42-x");
    CHECK_INT(b.len, 17);
    CHECK(b.data[b.len] == '\0');

    /* NULL and empty input append nothing. */
    CHECK_INT(ws_buf_append_str(&b, NULL), 0);
    CHECK_INT(ws_buf_append(&b, NULL, 0), 0);
    CHECK_INT(ws_buf_append(&b, "", 0), 0);
    CHECK_INT(b.len, 17);

    ws_buf_reset(&b);
    CHECK_INT(b.len, 0);
    CHECK_STR(ws_buf_cstr(&b), "");
    CHECK(b.data != NULL); /* storage is kept */

    ws_buf_free(&b);
    CHECK(b.data == NULL);
    CHECK_INT(b.len, 0);
    CHECK_INT(b.cap, 0);
    /* Reusable after free, and free is idempotent. */
    CHECK_INT(ws_buf_append_str(&b, "again"), 0);
    CHECK_STR(ws_buf_cstr(&b), "again");
    ws_buf_free(&b);
    ws_buf_free(&b);
    ws_buf_free(NULL);
    ws_buf_free_zero(NULL);
}

TEST(buf_growth_keeps_content) {
    ws_buf_t b;
    size_t i;
    bool ok = true;

    ws_buf_init(&b, 0);
    for (i = 0; i < 20000; i++) {
        char c = (char)('a' + (i % 26));

        if (ws_buf_append_char(&b, c) != 0) {
            ok = false;
            break;
        }
    }
    CHECK(ok);
    REQUIRE(b.len == 20000);
    for (i = 0; i < b.len; i++) {
        if (b.data[i] != (char)('a' + (i % 26))) {
            ok = false;
        }
    }
    CHECK(ok);
    CHECK(b.data[b.len] == '\0');
    CHECK(b.cap > b.len);
    ws_buf_free(&b);
}

TEST(buf_binary_content) {
    ws_buf_t b;
    static const char bin[] = {'a', '\0', 'b', '\0', '\xff'};

    ws_buf_init(&b, 0);
    CHECK_INT(ws_buf_append(&b, bin, sizeof bin), 0);
    CHECK_INT(b.len, 5);
    CHECK(memcmp(b.data, bin, sizeof bin) == 0);
    CHECK(b.data[5] == '\0');
    ws_buf_free(&b);
}

TEST(buf_max_cap_is_enforced) {
    ws_buf_t b;

    ws_buf_init(&b, 10);
    CHECK_INT(b.max_cap, 10);
    CHECK_INT(ws_buf_append_str(&b, "0123456789"), 0);
    CHECK_INT(b.len, 10);
    CHECK(!b.oom);

    /* One byte too many: nothing changes, and the failure sticks. */
    CHECK_INT(ws_buf_append_char(&b, 'x'), -1);
    CHECK(b.oom);
    CHECK_INT(b.len, 10);
    CHECK_STR(ws_buf_cstr(&b), "0123456789");
    CHECK_INT(ws_buf_append(&b, "", 0), -1);
    CHECK_INT(ws_buf_appendf(&b, "%d", 1), -1);
    CHECK_INT(ws_buf_reserve(&b, 0), -1);
    CHECK(ws_buf_steal(&b, NULL) == NULL);
    CHECK_STR(ws_buf_cstr(&b), "0123456789");

    /* reset clears the error. */
    ws_buf_reset(&b);
    CHECK(!b.oom);
    CHECK_INT(ws_buf_append_str(&b, "ok"), 0);
    CHECK_STR(ws_buf_cstr(&b), "ok");
    ws_buf_free(&b);
}

TEST(buf_sticky_oom_contract) {
    ws_buf_t b;

    /* Overflow leaves content intact and sets the sticky oom flag. */
    ws_buf_init(&b, 8);
    CHECK_INT(ws_buf_append_str(&b, "x"), WS_OK);
    CHECK_INT(ws_buf_append(&b, "12345678", 8), WS_ERR); /* 9 > max_cap */
    CHECK(b.oom);
    CHECK_INT(b.len, 1);
    CHECK_STR(ws_buf_cstr(&b), "x");

    /* Sticky: even a fitting 1-byte append fails and changes nothing. */
    CHECK_INT(ws_buf_append_char(&b, 'y'), WS_ERR);
    CHECK(b.oom);
    CHECK_INT(b.len, 1);
    CHECK_STR(ws_buf_cstr(&b), "x");

    /* ws_buf_reset empties the buffer and clears oom (ws_util.h). */
    ws_buf_reset(&b);
    CHECK(!b.oom);
    CHECK_INT(b.len, 0);
    CHECK_INT(ws_buf_append_char(&b, 'y'), WS_OK);
    CHECK_STR(ws_buf_cstr(&b), "y");
    ws_buf_free(&b);

    /* Fresh empty buffer: oversized append leaves no partial bytes. */
    ws_buf_init(&b, 4);
    CHECK_INT(ws_buf_append(&b, "12345", 5), WS_ERR);
    CHECK(b.oom);
    CHECK_INT(b.len, 0);
    CHECK_STR(ws_buf_cstr(&b), "");
    ws_buf_free(&b);
}

TEST(buf_append_is_all_or_nothing) {
    ws_buf_t b;

    ws_buf_init(&b, 8);
    CHECK_INT(ws_buf_append_str(&b, "abcde"), 0);
    CHECK_INT(ws_buf_append_str(&b, "fghi"), -1); /* would be 9 bytes */
    CHECK_STR(ws_buf_cstr(&b), "abcde");
    ws_buf_reset(&b);

    CHECK_INT(ws_buf_append_str(&b, "abcde"), 0);
    CHECK_INT(ws_buf_appendf(&b, "%s", "fghi"), -1);
    CHECK_STR(ws_buf_cstr(&b), "abcde");
    CHECK(b.oom);
    ws_buf_free(&b);
    CHECK(!b.oom); /* free resets the state too */

    /* A huge request must not overflow the size computation. */
    ws_buf_init(&b, 0);
    CHECK_INT(ws_buf_reserve(&b, SIZE_MAX), -1);
    CHECK(b.oom);
    ws_buf_free(&b);
    ws_buf_init(&b, 0);
    CHECK_INT(ws_buf_append_str(&b, "x"), 0);
    CHECK_INT(ws_buf_reserve(&b, SIZE_MAX - 1), -1);
    ws_buf_free(&b);
}

TEST(buf_hard_cap) {
    ws_buf_t b;

    ws_buf_init(&b, SIZE_MAX);
    CHECK_INT(b.max_cap, WS_BUF_HARD_MAX);
    ws_buf_free(&b);
    ws_buf_init(&b, WS_BUF_HARD_MAX + 1);
    CHECK_INT(b.max_cap, WS_BUF_HARD_MAX);
    ws_buf_free(&b);
}

TEST(buf_reserve) {
    ws_buf_t b;

    ws_buf_init(&b, 1000);
    CHECK_INT(ws_buf_reserve(&b, 500), 0);
    CHECK(b.data != NULL);
    CHECK(b.cap >= 501);
    CHECK_INT(b.len, 0);
    CHECK_STR(b.data, "");
    CHECK_INT(ws_buf_reserve(&b, 1000), 0);
    CHECK_INT(b.cap, 1001); /* never more than max_cap + NUL */
    CHECK_INT(ws_buf_reserve(&b, 1001), -1);
    ws_buf_free(&b);
}

TEST(buf_steal) {
    ws_buf_t b;
    size_t len = 99;
    char *p;

    ws_buf_init(&b, 0);
    CHECK_INT(ws_buf_append_str(&b, "stolen"), 0);
    p = ws_buf_steal(&b, &len);
    REQUIRE(p != NULL);
    CHECK_STR(p, "stolen");
    CHECK_INT(len, 6);
    CHECK(b.data == NULL);
    CHECK_INT(b.len, 0);
    free(p);

    /* An empty buffer yields an empty string, not NULL. */
    p = ws_buf_steal(&b, &len);
    REQUIRE(p != NULL);
    CHECK_STR(p, "");
    CHECK_INT(len, 0);
    free(p);

    /* The buffer is usable again. */
    CHECK_INT(ws_buf_append_str(&b, "next"), 0);
    p = ws_buf_steal(&b, NULL);
    REQUIRE(p != NULL);
    CHECK_STR(p, "next");
    free(p);
    ws_buf_free(&b);
}

TEST(buf_secret) {
    ws_buf_t b;
    size_t i;
    bool ok = true;

    ws_buf_init_secret(&b, 4096);
    CHECK(b.secret);
    /* Growth moves the content through fresh allocations. */
    for (i = 0; i < 3000; i++) {
        if (ws_buf_append_char(&b, (char)('0' + (i % 10))) != 0) {
            ok = false;
        }
    }
    REQUIRE(ok && b.len == 3000);
    for (i = 0; i < b.len; i++) {
        if (b.data[i] != (char)('0' + (i % 10))) {
            ok = false;
        }
    }
    CHECK(ok);

    /* reset wipes the whole allocation. */
    ws_buf_reset(&b);
    CHECK_INT(b.len, 0);
    CHECK(all_zero(b.data, b.cap));
    CHECK_INT(ws_buf_append_str(&b, "s3cret"), 0);
    ws_buf_free(&b);
    CHECK(b.data == NULL);
    CHECK(b.secret); /* still a secret buffer */

    ws_buf_init(&b, 0);
    CHECK_INT(ws_buf_append_str(&b, "wipe me"), 0);
    ws_buf_free_zero(&b);
    CHECK(b.data == NULL);
}

TEST(buf_append_quoted) {
    static const struct {
        const char *in;
        size_t len;
        const char *want;
    } cases[] = {
        {"", 0, "\"\""},
        {"hello", 5, "\"hello\""},
        {"a\"b\\c", 5, "\"a\\\"b\\\\c\""},
        {"\a\b\f\n\r\t\v", 7, "\"\\a\\b\\f\\n\\r\\t\\v\""},
        {"\x01\x1f\x7f", 3, "\"\\x01\\x1f\\x7f\""},
        {"a\0b", 3, "\"a\\x00b\""},
        {"a\xff" "b", 3, "\"a\\xff" "b\""},
        {"\xc3", 1, "\"\\xc3\""},                          /* truncated sequence */
        {"\xed\xa0\x80", 3, "\"\\xed\\xa0\\x80\""},        /* a surrogate is not UTF-8 */
        {"\xc3\xbcser", 5, "\"\xc3\xbcser\""},             /* printable non-ASCII stays */
        {"\xe4\xb8\xad\xe6\x96\x87", 6, "\"\xe4\xb8\xad\xe6\x96\x87\""},
        {"a\xc2\xa0" "b", 4, "\"a\\u00a0b\""},             /* no-break space */
        {"\xc2\x85", 2, "\"\\u0085\""},                    /* C1 control */
        {"\xe2\x80\xa8", 3, "\"\\u2028\""},                /* line separator */
        {"\xef\xbb\xbf", 3, "\"\\ufeff\""},                /* byte order mark */
        {"\xf3\xa0\x80\x81", 4, "\"\\U000e0001\""},        /* language tag */
        {"fe80::1%eth0\nnameserver 192.0.2.1", 33, "\"fe80::1%eth0\\nnameserver 192.0.2.1\""},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_buf_t b;

        ws_buf_init(&b, 0);
        CHECK_INT(ws_buf_append_quoted(&b, cases[i].in, cases[i].len), 0);
        CHECK_STR(ws_buf_cstr(&b), cases[i].want);
        ws_buf_free(&b);
    }
    {
        ws_buf_t b;

        /* Overflow is reported. */
        ws_buf_init(&b, 4);
        CHECK_INT(ws_buf_append_quoted(&b, "abcdef", 6), -1);
        CHECK(b.oom);
        ws_buf_free(&b);
    }
}

/* ================================================================== UTF-8 */

TEST(utf8_decode_valid) {
    static const struct {
        const char *in;
        size_t len;
        uint32_t cp;
    } cases[] = {
        {"A", 1, 0x41},
        {"\x00", 1, 0x00},
        {"\x7f", 1, 0x7f},
        {"\xc2\x80", 2, 0x80},
        {"\xc3\xbc", 2, 0xfc},
        {"\xdf\xbf", 2, 0x7ff},
        {"\xe0\xa0\x80", 3, 0x800},
        {"\xe2\x82\xac", 3, 0x20ac},
        {"\xed\x9f\xbf", 3, 0xd7ff},
        {"\xee\x80\x80", 3, 0xe000},
        {"\xef\xbf\xbf", 3, 0xffff},
        {"\xf0\x90\x80\x80", 4, 0x10000},
        {"\xf0\x9f\x98\x80", 4, 0x1f600},
        {"\xf4\x8f\xbf\xbf", 4, 0x10ffff},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        uint32_t cp = 0xdeadbeef;

        CHECK_INT(ws_utf8_decode(cases[i].in, cases[i].len, &cp), cases[i].len);
        CHECK_INT(cp, cases[i].cp);
        CHECK(ws_utf8_valid(cases[i].in, cases[i].len));
        /* The length is taken from the lead byte; extra input is ignored. */
        CHECK_INT(ws_utf8_decode(cases[i].in, cases[i].len, NULL), cases[i].len);
    }
    {
        uint32_t cp = 0;

        CHECK_INT(ws_utf8_decode("\xc3\xbcxyz", 5, &cp), 2);
        CHECK_INT(cp, 0xfc);
    }
}

TEST(utf8_decode_invalid) {
    static const struct {
        const char *in;
        size_t len;
    } cases[] = {
        {"", 0},
        {"\x80", 1},                 /* lone continuation byte */
        {"\xbf", 1},
        {"\xc0\x80", 2},             /* overlong NUL */
        {"\xc1\xbf", 2},             /* overlong U+007F */
        {"\xc3", 1},                 /* truncated */
        {"\xc3\x28", 2},             /* bad continuation */
        {"\xe0\x80\x80", 3},         /* overlong */
        {"\xe0\x9f\xbf", 3},         /* overlong U+07FF */
        {"\xe2\x82", 2},             /* truncated */
        {"\xe2\x28\xa1", 3},
        {"\xe2\x82\x28", 3},
        {"\xed\xa0\x80", 3},         /* U+D800 */
        {"\xed\xbf\xbf", 3},         /* U+DFFF */
        {"\xf0\x80\x80\x80", 4},     /* overlong */
        {"\xf0\x8f\xbf\xbf", 4},     /* overlong U+FFFF */
        {"\xf0\x9f\x98", 3},         /* truncated */
        {"\xf0\x9f\x98\x28", 4},
        {"\xf4\x90\x80\x80", 4},     /* U+110000 */
        {"\xf5\x80\x80\x80", 4},
        {"\xf8\x88\x80\x80\x80", 5}, /* five-byte form */
        {"\xfc\x84\x80\x80\x80\x80", 6},
        {"\xfe", 1},
        {"\xff", 1},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        if (ws_utf8_decode(cases[i].in, cases[i].len, NULL) != 0) {
            ws_test_failf(__FILE__, __LINE__, "case %zu was decoded", i);
        }
        if (cases[i].len > 0) {
            CHECK(!ws_utf8_valid(cases[i].in, cases[i].len));
        }
    }
    CHECK_INT(ws_utf8_decode(NULL, 0, NULL), 0);
    CHECK(ws_utf8_valid("", 0));
    CHECK(ws_utf8_valid(NULL, 0));
    CHECK(ws_utf8_valid("plain \xc3\xbc \xe2\x82\xac \xf0\x9f\x98\x80", 17));
    CHECK(!ws_utf8_valid("ok\xff" "ok", 5));
    CHECK(!ws_utf8_valid("truncated \xe2\x82", 12));
    CHECK(ws_utf8_valid("a\0b", 3)); /* NUL is a valid code point */
}

/* Property: every code point encodes to a sequence that decodes back to it. */
TEST(utf8_roundtrip_all_code_points) {
    uint32_t cp;
    size_t bad = 0;

    for (cp = 0; cp <= 0x10ffff; cp++) {
        char enc[4];
        uint32_t back = 0;
        size_t n = ws_utf8_encode(cp, enc);

        if (cp >= 0xd800 && cp <= 0xdfff) {
            if (n != 0) {
                bad++;
            }
            continue;
        }
        if (n == 0 || ws_utf8_decode(enc, n, &back) != n || back != cp) {
            bad++;
        }
        /* The shortest form is used. */
        if (n != (size_t)(cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4)) {
            bad++;
        }
    }
    CHECK_INT(bad, 0);
    {
        char enc[4];

        CHECK_INT(ws_utf8_encode(0x110000, enc), 0);
        CHECK_INT(ws_utf8_encode(0xffffffffu, enc), 0);
    }
}

/* ======================================================= text and numbers */

TEST(trim_span) {
    static const struct {
        const char *in;
        const char *want;
    } cases[] = {
        {"", ""},
        {"hi", "hi"},
        {"  hi  ", "hi"},
        {"\t\n\v\f\r hi \r\n", "hi"},
        {"  two words  ", "two words"},
        {"   ", ""},
        {"\n", ""},
        {"s3cret\n", "s3cret"},
        {"\xc2\xa0hi\xc2\xa0", "hi"},                         /* U+00A0 */
        {"\xc2\x85hi\xc2\x85", "hi"},                         /* U+0085 */
        {"\xe3\x80\x80hi\xe3\x80\x80", "hi"},                 /* U+3000 */
        {"\xe2\x80\x83hi\xe2\x80\xa8\xe2\x80\xa9", "hi"},     /* U+2003, U+2028, U+2029 */
        {"\xe1\x9a\x80\xe2\x80\xaf\xe2\x81\x9fhi", "hi"},     /* U+1680, U+202F, U+205F */
        {" \xc2\xa0 \xe3\x80\x80 ", ""},
        {"\xe2\x80\x8bhi\xe2\x80\x8b", "\xe2\x80\x8bhi\xe2\x80\x8b"}, /* U+200B is not white space */
        {"\xef\xbb\xbfhi", "\xef\xbb\xbfhi"},                 /* nor is U+FEFF */
        {"hi\xa0", "hi\xa0"},                                 /* a stray byte is not U+00A0 */
        {"\xa0hi", "\xa0hi"},
        {"h\xc3\xbc ", "h\xc3\xbc"},
        {" \xc3\xbc", "\xc3\xbc"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        size_t out_len = 99;
        const char *p = ws_trim_span(cases[i].in, strlen(cases[i].in), &out_len);
        char copy[64];

        REQUIRE(p != NULL);
        if (out_len != strlen(cases[i].want) || memcmp(p, cases[i].want, out_len) != 0) {
            ws_test_failf(__FILE__, __LINE__, "case %zu: got %zu bytes \"%.*s\"", i, out_len, (int)out_len, p);
        }
        /* The in-place variant agrees. */
        REQUIRE(ws_str_copy(copy, sizeof copy, cases[i].in) == 0);
        CHECK(ws_trim_whitespace(copy) == copy);
        CHECK_STR(copy, cases[i].want);
    }
    {
        size_t out_len = 99;
        const char *s = "untouched";

        CHECK(ws_trim_span(s, 9, &out_len) == s);
        CHECK_INT(out_len, 9);
        /* Only the given range is looked at. */
        CHECK(ws_trim_span("  ab  cd", 6, &out_len) != NULL);
        CHECK_INT(out_len, 2);
        (void)ws_trim_span(NULL, 0, &out_len);
        CHECK_INT(out_len, 0);
        CHECK(ws_trim_whitespace(NULL) == NULL);
    }
}

TEST(parse_i64) {
    static const struct {
        const char *in;
        int64_t want;
    } good[] = {
        {"0", 0},
        {"-0", 0},
        {"+0", 0},
        {"7", 7},
        {"+5", 5},
        {"-5", -5},
        {"007", 7},
        {"1280", 1280},
        {"9223372036854775807", INT64_MAX},
        {"-9223372036854775808", INT64_MIN},
        {"+9223372036854775807", INT64_MAX},
        {"000000000000000000000000001", 1},
    };
    static const char *const bad[] = {
        "",    "+",    "-",   "+-1",  "--1", " 1",   "1 ",   "1.0",  "1e3", "0x10", "1_000", "abc",
        "12a", "a12",  "1,0", "\t1",  "1\n", "\xd9\xa3", /* Arabic-Indic digit three */
        "9223372036854775808", "-9223372036854775809", "99999999999999999999999999",
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(good); i++) {
        int64_t v = 12345;

        CHECK_INT(ws_parse_i64(good[i].in, strlen(good[i].in), &v), 0);
        CHECK(v == good[i].want);
    }
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        int64_t v = 0;

        if (ws_parse_i64(bad[i], strlen(bad[i]), &v) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", bad[i]);
        }
    }
    {
        int64_t v = 0;

        /* The length bounds the input. */
        CHECK_INT(ws_parse_i64("123abc", 3, &v), 0);
        CHECK_INT(v, 123);
        CHECK_INT(ws_parse_i64(NULL, 0, &v), -1);
    }
}

TEST(parse_u16) {
    static const struct {
        const char *in;
        uint16_t want;
    } good[] = {{"0", 0}, {"1", 1}, {"80", 80}, {"080", 80}, {"2408", 2408}, {"65535", 65535}, {"0000065535", 65535}};
    static const char *const bad[] = {"",      "65536", "70000", "-1",  "+1", " 1", "1 ",
                                      "1a",    "0x50",  "1.0",   "http", "99999999999999999999"};
    size_t i;

    for (i = 0; i < ARRAY_LEN(good); i++) {
        uint16_t v = 12345;

        CHECK_INT(ws_parse_u16(good[i].in, strlen(good[i].in), &v), 0);
        CHECK_INT(v, good[i].want);
    }
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        uint16_t v = 0;

        if (ws_parse_u16(bad[i], strlen(bad[i]), &v) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", bad[i]);
        }
    }
}

TEST(human_bytes) {
    static const struct {
        int64_t n;
        const char *want;
    } cases[] = {
        {0, "0 B"},
        {1, "1 B"},
        {512, "512 B"},
        {1023, "1023 B"},
        {1024, "1.0 KiB"},
        {1536, "1.5 KiB"},
        {1048575, "1024.0 KiB"},
        {1048576, "1.0 MiB"},
        {123456789, "117.7 MiB"},
        {2147483648LL, "2.0 GiB"},
        {1099511627776LL, "1.0 TiB"},
        {1125899906842624LL, "1.0 PiB"},
        {INT64_MAX, "8.0 EiB"},
    };
    char buf[32];
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        CHECK_INT(ws_human_bytes(cases[i].n, buf, sizeof buf), 0);
        CHECK_STR(buf, cases[i].want);
    }
    CHECK_INT(ws_human_bytes(1536, buf, 4), -1);
    CHECK_INT(ws_human_bytes(1, NULL, 0), -1);
}

TEST(duration_format) {
    static const struct {
        int64_t sec;
        const char *want;
    } cases[] = {
        {0, "0s"},          {1, "1s"},          {45, "45s"},         {59, "59s"},
        {60, "1m0s"},       {61, "1m1s"},       {600, "10m0s"},      {1800, "30m0s"},
        {3599, "59m59s"},   {3600, "1h0m0s"},   {3605, "1h0m5s"},    {21600, "6h0m0s"},
        {86400, "24h0m0s"}, {90061, "25h1m1s"}, {-5, "-5s"},         {-3600, "-1h0m0s"},
    };
    char buf[32];
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        CHECK_INT(ws_duration_format_sec(cases[i].sec, buf, sizeof buf), 0);
        CHECK_STR(buf, cases[i].want);
    }
    CHECK_INT(ws_duration_format_sec(INT64_MIN, buf, sizeof buf), 0);
    CHECK_STR(buf, "-2562047788015215h30m8s");
    CHECK_INT(ws_duration_format_sec(3605, buf, 4), -1);
}

/* =========================================================== IP addresses */

TEST(ip_parse_v4) {
    static const struct {
        const char *in;
        uint8_t b[4];
    } good[] = {
        {"0.0.0.0", {0, 0, 0, 0}},
        {"1.2.3.4", {1, 2, 3, 4}},
        {"127.0.0.1", {127, 0, 0, 1}},
        {"162.159.192.1", {162, 159, 192, 1}},
        {"255.255.255.255", {255, 255, 255, 255}},
        {"10.0.200.9", {10, 0, 200, 9}},
    };
    static const char *const bad[] = {
        "",          "1",          "1.2",        "1.2.3",      "1.2.3.4.5",  "256.1.1.1",   "1.2.3.256",
        "1.2.3.1000", "01.2.3.4",   "1.02.3.4",   "1.2.3.04",   "00.0.0.0",   "1.2.3.4 ",    " 1.2.3.4",
        "1..3.4",    ".1.2.3",     "1.2.3.",     "1.2.3.a",    "a.b.c.d",    "0x1.2.3.4",   "1.2.3.4/24",
        "-1.2.3.4",  "1.2.3.+4",   "1.2.3.4.",   "1,2,3,4",    "1.2.3.4\n",  "1.2.3.4:80",  "localhost",
        "1234",      "not-an-ip",  "1.2.3.4%eth0",
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(good); i++) {
        ws_ip_t ip;
        char text[WS_IP_STR_MAX];

        CHECK_INT(ws_ip_parse(good[i].in, &ip), 0);
        CHECK(ws_ip_is_valid(&ip) && ws_ip_is_v4(&ip) && !ws_ip_is_v6(&ip));
        CHECK(memcmp(ip.addr.v4, good[i].b, 4) == 0);
        CHECK_INT(ws_ip_bit_len(&ip), 32);
        CHECK_INT(ws_ip_format(&ip, text, sizeof text), 0);
        CHECK_STR(text, good[i].in);
    }
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        ws_ip_t ip;

        if (ws_ip_parse(bad[i], &ip) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", bad[i]);
        }
        CHECK(!ws_ip_is_valid(&ip));
        CHECK_INT(ip.family, 0);
    }
    {
        ws_ip_t ip;

        CHECK_INT(ws_ip_parse(NULL, &ip), -1);
        CHECK_INT(ws_ip_parsen("1.2.3.4xyz", 7, &ip), 0);
        CHECK_INT(ws_ip_parsen("1.2.3.4\0", 8, &ip), -1); /* a NUL inside the range */
        CHECK_INT(ws_ip_parsen("1.2.3.4", 0, &ip), -1);
    }
}

TEST(ip_parse_v6) {
    /* Input and its canonical (RFC 5952) form, as Go's netip prints it. */
    static const struct {
        const char *in;
        const char *want;
    } good[] = {
        {"::", "::"},
        {"::1", "::1"},
        {"1::", "1::"},
        {"fe80::1", "fe80::1"},
        {"2606:4700:4700::1111", "2606:4700:4700::1111"},
        {"2606:4700:d0::a29f:c001", "2606:4700:d0::a29f:c001"},
        {"2001:db8:0:0:0:0:0:1", "2001:db8::1"},
        {"2001:DB8::ABCD", "2001:db8::abcd"},
        {"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
        {"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"},
        {"0:0:0:0:0:0:0:0", "::"},
        {"0:0:0:0:0:0:0:1", "::1"},
        {"1:0:0:0:0:0:0:0", "1::"},
        {"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},   /* a single zero group is not shortened */
        {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},             /* the longest run wins */
        {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},       /* the first of equal runs wins */
        {"1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"},
        {"::2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"},
        {"1::8", "1::8"},
        {"::1.2.3.4", "::102:304"},
        {"64:ff9b::192.0.2.33", "64:ff9b::c000:221"},
        {"1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"},
        {"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
        {"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
    };
    static const char *const bad[] = {
        ":",          ":::",        "::::",        "1:2:3:4:5:6:7",   "1:2:3:4:5:6:7:8:9", "1::2::3",
        "12345::",    "g::1",       "::g",         "::1 ",            " ::1",              "[::1]",
        "1:2:3:4:5:6:7:", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1::2:3:4:5:6:7:8",
        "::ffff:1.2.3", "::ffff:256.1.1.1", "::01.2.3.4",  "1.2.3.4::",       "::1.2.3.4:5",       "1:2:3:4:5:6:7:1.2.3.4",
        "1:2:3:4:5:6:7:8:1.2.3.4", "::1%eth0", "fe80::1%eth0", "fe80::1%",   "::1%",              "%eth0",
        "::1/128",    "1:2",        "::-1",        "0x1::",           "1:::2",             "::00000",
        "fe80::1\n",  "2606:4700:4700::1111::",
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(good); i++) {
        ws_ip_t ip, again;
        char text[WS_IP_STR_MAX];

        if (ws_ip_parse(good[i].in, &ip) != 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was rejected", good[i].in);
            continue;
        }
        CHECK(ws_ip_is_v6(&ip) && !ws_ip_is_v4(&ip));
        CHECK_INT(ws_ip_bit_len(&ip), 128);
        CHECK_INT(ws_ip_format(&ip, text, sizeof text), 0);
        CHECK_STR(text, good[i].want);
        /* The canonical form parses back to the same address. */
        CHECK_INT(ws_ip_parse(text, &again), 0);
        CHECK(ws_ip_equal(&ip, &again));
    }
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        ws_ip_t ip;

        if (ws_ip_parse(bad[i], &ip) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", bad[i]);
        }
        CHECK(!ws_ip_is_valid(&ip));
    }
}

TEST(ip_v4_mapped_is_unmapped) {
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1};
    static const uint8_t plain6[16] = {0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
    static const uint8_t v4[4] = {192, 0, 2, 1};
    ws_ip_t ip, other;
    char text[WS_IP_STR_MAX];

    CHECK_INT(ws_ip_parse("::ffff:192.0.2.1", &ip), 0);
    CHECK(ws_ip_is_v4(&ip));
    CHECK_INT(ws_ip_format(&ip, text, sizeof text), 0);
    CHECK_STR(text, "192.0.2.1");

    CHECK_INT(ws_ip_parse("::ffff:c000:201", &other), 0);
    CHECK(ws_ip_is_v4(&other));
    CHECK(ws_ip_equal(&ip, &other));
    CHECK_INT(ws_ip_parse("0:0:0:0:0:ffff:192.0.2.1", &other), 0);
    CHECK(ws_ip_equal(&ip, &other));

    other = ws_ip_from_v6(mapped);
    CHECK(ws_ip_is_v4(&other) && ws_ip_equal(&ip, &other));
    other = ws_ip_from_v4(v4);
    CHECK(ws_ip_equal(&ip, &other));

    other = ws_ip_from_v6(plain6);
    CHECK(ws_ip_is_v6(&other));
    CHECK_INT(ws_ip_format(&other, text, sizeof text), 0);
    CHECK_STR(text, "2606:4700:4700::1111");

    /* ws_ip_unmap on a hand-built mapped address. */
    memset(&other, 0, sizeof other);
    other.family = AF_INET6;
    memcpy(other.addr.v6, mapped, 16);
    ws_ip_unmap(&other);
    CHECK(ws_ip_is_v4(&other) && ws_ip_equal(&ip, &other));
    ws_ip_unmap(&other); /* no effect on IPv4 */
    CHECK(ws_ip_is_v4(&other));
    ws_ip_unmap(NULL);
}

TEST(ip_predicates) {
    static const struct {
        const char *in;
        bool unspecified, loopback, link_local, multicast;
    } cases[] = {
        {"0.0.0.0", true, false, false, false},
        {"::", true, false, false, false},
        {"0.0.0.1", false, false, false, false},
        {"127.0.0.1", false, true, false, false},
        {"127.255.255.254", false, true, false, false},
        {"126.255.255.255", false, false, false, false},
        {"128.0.0.1", false, false, false, false},
        {"::1", false, true, false, false},
        {"::2", false, false, false, false},
        {"169.254.0.1", false, false, true, false},
        {"169.254.255.255", false, false, true, false},
        {"169.253.0.1", false, false, false, false},
        {"169.255.0.1", false, false, false, false},
        {"fe80::1", false, false, true, false},
        {"febf:ffff::1", false, false, true, false},
        {"fec0::1", false, false, false, false},
        {"fe7f::1", false, false, false, false},
        {"224.0.0.1", false, false, false, true},
        {"239.255.255.255", false, false, false, true},
        {"223.255.255.255", false, false, false, false},
        {"240.0.0.1", false, false, false, false},
        {"ff02::1", false, false, false, true},
        {"ff00::", false, false, false, true},
        {"feff::1", false, false, false, false},
        {"172.16.0.2", false, false, false, false},
        {"2606:4700:110::1", false, false, false, false},
    };
    size_t i;
    ws_ip_t invalid;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_ip_t ip;

        REQUIRE(ws_ip_parse(cases[i].in, &ip) == 0);
        if (ws_ip_is_unspecified(&ip) != cases[i].unspecified || ws_ip_is_loopback(&ip) != cases[i].loopback ||
            ws_ip_is_link_local(&ip) != cases[i].link_local || ws_ip_is_multicast(&ip) != cases[i].multicast) {
            ws_test_failf(__FILE__, __LINE__, "wrong classification of %s", cases[i].in);
        }
    }
    memset(&invalid, 0, sizeof invalid);
    CHECK(!ws_ip_is_valid(&invalid) && !ws_ip_is_v4(&invalid) && !ws_ip_is_v6(&invalid));
    CHECK(!ws_ip_is_unspecified(&invalid) && !ws_ip_is_loopback(&invalid));
    CHECK(!ws_ip_is_link_local(&invalid) && !ws_ip_is_multicast(&invalid));
    CHECK_INT(ws_ip_bit_len(&invalid), 0);
    CHECK(!ws_ip_is_valid(NULL));
    CHECK_INT(ws_ip_bit_len(NULL), 0);
}

TEST(ip_equal_and_format_errors) {
    ws_ip_t a, b, c, v6, invalid;
    char text[WS_IP_STR_MAX];
    char small[8];

    REQUIRE(ws_ip_parse("1.2.3.4", &a) == 0);
    REQUIRE(ws_ip_parse("1.2.3.4", &b) == 0);
    REQUIRE(ws_ip_parse("1.2.3.5", &c) == 0);
    REQUIRE(ws_ip_parse("::102:304", &v6) == 0);
    CHECK(ws_ip_equal(&a, &b));
    CHECK(!ws_ip_equal(&a, &c));
    CHECK(!ws_ip_equal(&a, &v6)); /* same low bytes, different family */
    CHECK(!ws_ip_equal(&a, NULL));
    CHECK(!ws_ip_equal(NULL, &a));

    memset(&invalid, 0, sizeof invalid);
    CHECK_INT(ws_ip_format(&invalid, text, sizeof text), -1);
    CHECK_STR(text, "invalid IP");
    CHECK_INT(ws_ip_format(NULL, text, sizeof text), -1);

    CHECK_INT(ws_ip_format(&a, small, sizeof small), 0); /* "1.2.3.4" needs 8 bytes */
    CHECK_STR(small, "1.2.3.4");
    CHECK_INT(ws_ip_format(&a, small, 7), -1);
    CHECK_INT(ws_ip_format(&a, NULL, 0), -1);
    REQUIRE(ws_ip_parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &v6) == 0);
    CHECK_INT(ws_ip_format(&v6, text, 39), -1);
    CHECK_INT(ws_ip_format(&v6, text, 40), 0);
    CHECK(WS_IP_STR_MAX >= 40);
}

/*
 * Property: formatting any 16 bytes gives text that this parser and the C
 * library's parser both read back as the same address, and (on glibc, whose
 * inet_ntop follows RFC 5952) the same text the C library prints.
 */
TEST(ip_v6_format_roundtrip_property) {
    int iter;
    size_t bad = 0;

    rnd_seed(0x5eed0001);
    for (iter = 0; iter < 20000; iter++) {
        uint8_t raw[16], sys[16];
        char text[WS_IP_STR_MAX];
        ws_ip_t ip, back;
        int g;
        bool embeds_v4;

        /* Groups are zero half of the time, so that "::" shortening is exercised. */
        for (g = 0; g < 8; g++) {
            uint32_t v = rnd_below(2) == 0 ? 0 : rnd_below(4) == 0 ? rnd_below(16) : rnd_below(65536);

            raw[g * 2] = (uint8_t)(v >> 8);
            raw[g * 2 + 1] = (uint8_t)(v & 0xff);
        }
        embeds_v4 = all_zero(raw, 10) && ((raw[10] == 0xff && raw[11] == 0xff) || (raw[10] == 0 && raw[11] == 0));
        ip = ws_ip_from_v6(raw);
        if (ws_ip_format(&ip, text, sizeof text) != 0 || ws_ip_parse(text, &back) != 0 || !ws_ip_equal(&ip, &back)) {
            bad++;
            continue;
        }
        if (ws_ip_is_v4(&ip)) {
            continue; /* IPv4-mapped input */
        }
        if (inet_pton(AF_INET6, text, sys) != 1 || memcmp(sys, raw, 16) != 0) {
            bad++;
            continue;
        }
#ifdef __GLIBC__
        if (!embeds_v4) {
            char systext[INET6_ADDRSTRLEN];

            if (inet_ntop(AF_INET6, raw, systext, sizeof systext) == NULL || strcmp(systext, text) != 0) {
                bad++;
            }
        }
#else
        (void)embeds_v4;
#endif
    }
    CHECK_INT(bad, 0);
}

TEST(endpoint_parse) {
    static const struct {
        const char *in;
        const char *want; /* canonical form; NULL = must be rejected */
        uint16_t port;
    } cases[] = {
        {"1.2.3.4:80", "1.2.3.4:80", 80},
        {"162.159.192.1:2408", "162.159.192.1:2408", 2408},
        {"1.2.3.4:0", "1.2.3.4:0", 0},
        {"1.2.3.4:65535", "1.2.3.4:65535", 65535},
        {"1.2.3.4:080", "1.2.3.4:80", 80}, /* Go parses the port with ParseUint */
        {"[::1]:443", "[::1]:443", 443},
        {"[2606:4700:d0::a29f:c001]:2408", "[2606:4700:d0::a29f:c001]:2408", 2408},
        {"[2606:4700:D0:0:0:0:A29F:C001]:500", "[2606:4700:d0::a29f:c001]:500", 500},
        {"[::]:0", "[::]:0", 0},
        {"[::ffff:1.2.3.4]:80", "1.2.3.4:80", 80}, /* unmapped */
        {"", NULL, 0},
        {":", NULL, 0},
        {":80", NULL, 0},
        {"1.2.3.4", NULL, 0},
        {"1.2.3.4:", NULL, 0},
        {"1.2.3.4:65536", NULL, 0},
        {"1.2.3.4:-1", NULL, 0},
        {"1.2.3.4:+80", NULL, 0},
        {"1.2.3.4:80 ", NULL, 0},
        {" 1.2.3.4:80", NULL, 0},
        {"1.2.3.4:http", NULL, 0},
        {"1.2.3.4:8o", NULL, 0},
        {"01.2.3.4:80", NULL, 0},
        {"1.2.3:80", NULL, 0},
        {"[1.2.3.4]:80", NULL, 0},        /* brackets are for IPv6 only */
        {"::1:80", NULL, 0},              /* IPv6 needs brackets */
        {"2606:4700::1:2408", NULL, 0},
        {"::ffff:1.2.3.4:80", NULL, 0},
        {"[::1]", NULL, 0},
        {"[::1]:", NULL, 0},
        {"[::1]80", NULL, 0},
        {"[::1:80", NULL, 0},
        {"::1]:80", NULL, 0},
        {"[[::1]]:80", NULL, 0},
        {"[]:80", NULL, 0},
        {"[::1%eth0]:80", NULL, 0},       /* zones are not supported */
        {"[fe80::1%25eth0]:80", NULL, 0},
        {"[::1]:80x", NULL, 0},
        {"localhost:80", NULL, 0},
        {"engage.cloudflareclient.com:2408", NULL, 0},
        {"nonsense", NULL, 0},
        {"auto", NULL, 0},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_endpoint_t ep, back;
        char text[WS_ENDPOINT_STR_MAX];
        int rc = ws_endpoint_parse(cases[i].in, &ep);

        if (cases[i].want == NULL) {
            if (rc == 0) {
                ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", cases[i].in);
            }
            CHECK(!ws_ip_is_valid(&ep.ip));
            continue;
        }
        if (rc != 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was rejected", cases[i].in);
            continue;
        }
        CHECK_INT(ep.port, cases[i].port);
        CHECK_INT(ws_endpoint_format(&ep, text, sizeof text), 0);
        CHECK_STR(text, cases[i].want);
        CHECK_INT(ws_endpoint_parse(text, &back), 0);
        CHECK(ws_endpoint_equal(&ep, &back));
    }
    {
        ws_endpoint_t ep, other;
        char text[WS_ENDPOINT_STR_MAX];

        CHECK_INT(ws_endpoint_parse(NULL, &ep), -1);
        CHECK_INT(ws_endpoint_parsen("1.2.3.4:8080", 10, &ep), 0);
        CHECK_INT(ep.port, 80);
        CHECK_INT(ws_endpoint_parsen("1.2.3.4:80\0", 11, &ep), -1);

        REQUIRE(ws_endpoint_parse("1.2.3.4:80", &ep) == 0);
        REQUIRE(ws_endpoint_parse("1.2.3.4:81", &other) == 0);
        CHECK(!ws_endpoint_equal(&ep, &other));
        REQUIRE(ws_endpoint_parse("1.2.3.5:80", &other) == 0);
        CHECK(!ws_endpoint_equal(&ep, &other));
        CHECK(!ws_endpoint_equal(&ep, NULL));

        /* Formatting errors. */
        CHECK_INT(ws_endpoint_format(&ep, text, 10), -1); /* "1.2.3.4:80" needs 11 bytes */
        CHECK_INT(ws_endpoint_format(&ep, text, 11), 0);
        memset(&other, 0, sizeof other);
        CHECK_INT(ws_endpoint_format(&other, text, sizeof text), -1);
        CHECK_STR(text, "invalid AddrPort");
        CHECK_INT(ws_endpoint_format(NULL, text, sizeof text), -1);

        /* The longest endpoint fits the documented size. */
        REQUIRE(ws_endpoint_parse("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", &ep) == 0);
        CHECK_INT(ws_endpoint_format(&ep, text, sizeof text), 0);
        CHECK_STR(text, "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535");
    }
}

TEST(endpoint_sockaddr) {
    ws_endpoint_t ep, back;
    struct sockaddr_storage ss;
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    struct sockaddr_un sau;
    socklen_t slen = 0;
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 2, 3};

    REQUIRE(ws_endpoint_parse("192.0.2.7:8080", &ep) == 0);
    REQUIRE(ws_endpoint_to_sockaddr(&ep, &ss, &slen) == 0);
    CHECK_INT(slen, sizeof(struct sockaddr_in));
    memcpy(&sa4, &ss, sizeof sa4);
    CHECK_INT(sa4.sin_family, AF_INET);
    CHECK_INT(ntohs(sa4.sin_port), 8080);
    CHECK_INT(ntohl(sa4.sin_addr.s_addr), 0xc0000207u);
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&ss, slen, &back), 0);
    CHECK(ws_endpoint_equal(&ep, &back));

    REQUIRE(ws_endpoint_parse("[2606:4700:d0::a29f:c001]:2408", &ep) == 0);
    REQUIRE(ws_endpoint_to_sockaddr(&ep, &ss, &slen) == 0);
    CHECK_INT(slen, sizeof(struct sockaddr_in6));
    memcpy(&sa6, &ss, sizeof sa6);
    CHECK_INT(sa6.sin6_family, AF_INET6);
    CHECK_INT(ntohs(sa6.sin6_port), 2408);
    CHECK(memcmp(sa6.sin6_addr.s6_addr, ep.ip.addr.v6, 16) == 0);
    CHECK_INT(sa6.sin6_scope_id, 0);
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&ss, slen, &back), 0);
    CHECK(ws_endpoint_equal(&ep, &back));

    /* A dual-stack socket reports IPv4 peers as IPv4-mapped. */
    memset(&sa6, 0, sizeof sa6);
    sa6.sin6_family = AF_INET6;
    sa6.sin6_port = htons(53);
    memcpy(sa6.sin6_addr.s6_addr, mapped, 16);
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&sa6, sizeof sa6, &back), 0);
    CHECK(ws_ip_is_v4(&back.ip));
    CHECK_INT(back.port, 53);
    CHECK_INT(back.ip.addr.v4[0], 10);
    CHECK_INT(back.ip.addr.v4[3], 3);

    /* Short and foreign addresses are rejected. */
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&sa6, sizeof(struct sockaddr_in6) - 1, &back), -1);
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&sa6, 1, &back), -1);
    memset(&sau, 0, sizeof sau);
    sau.sun_family = AF_UNIX;
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&sau, sizeof sau, &back), -1);
    CHECK_INT(ws_endpoint_from_sockaddr(NULL, 0, &back), -1);

    memset(&ep, 0, sizeof ep);
    CHECK_INT(ws_endpoint_to_sockaddr(&ep, &ss, &slen), -1);
}

/* ================================================================= base64 */

TEST(b64_rfc4648_vectors) {
    static const struct {
        const char *plain;
        const char *std;
        const char *raw;
    } cases[] = {
        {"", "", ""},
        {"f", "Zg==", "Zg"},
        {"fo", "Zm8=", "Zm8"},
        {"foo", "Zm9v", "Zm9v"},
        {"foob", "Zm9vYg==", "Zm9vYg"},
        {"fooba", "Zm9vYmE=", "Zm9vYmE"},
        {"foobar", "Zm9vYmFy", "Zm9vYmFy"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        const uint8_t *plain = (const uint8_t *)cases[i].plain;
        size_t plen = strlen(cases[i].plain);
        char enc[32];
        uint8_t dec[32];
        size_t dlen = 99;

        CHECK_INT(ws_b64_encoded_len(plen, WS_B64_STD), strlen(cases[i].std));
        CHECK_INT(ws_b64_encoded_len(plen, WS_B64_STD_RAW), strlen(cases[i].raw));
        CHECK_INT(ws_b64_encoded_len(plen, WS_B64_URL_RAW), strlen(cases[i].raw));

        CHECK_INT(ws_b64_encode(plain, plen, WS_B64_STD, enc, sizeof enc), 0);
        CHECK_STR(enc, cases[i].std);
        CHECK_INT(ws_b64_encode(plain, plen, WS_B64_STD_RAW, enc, sizeof enc), 0);
        CHECK_STR(enc, cases[i].raw);
        CHECK_INT(ws_b64_encode(plain, plen, WS_B64_URL_RAW, enc, sizeof enc), 0);
        CHECK_STR(enc, cases[i].raw);

        CHECK_INT(ws_b64_decode(cases[i].std, strlen(cases[i].std), WS_B64_STD, dec, sizeof dec, &dlen), 0);
        CHECK(dlen == plen && memcmp(dec, plain, plen) == 0);
        CHECK_INT(ws_b64_decode(cases[i].raw, strlen(cases[i].raw), WS_B64_STD_RAW, dec, sizeof dec, &dlen), 0);
        CHECK(dlen == plen && memcmp(dec, plain, plen) == 0);
        CHECK_INT(ws_b64url_decode(cases[i].raw, strlen(cases[i].raw), dec, sizeof dec, &dlen), 0);
        CHECK(dlen == plen && memcmp(dec, plain, plen) == 0);
        CHECK(ws_b64_decoded_max(strlen(cases[i].std)) >= plen);
    }
}

TEST(b64_alphabets) {
    static const uint8_t bin[] = {0xfb, 0xff, 0xbe, 0xfb, 0xef, 0xbe};
    char enc[16];
    uint8_t dec[16];
    size_t dlen = 0;

    CHECK_INT(ws_b64_encode(bin, sizeof bin, WS_B64_STD, enc, sizeof enc), 0);
    CHECK_STR(enc, "+/++++++");
    CHECK_INT(ws_b64_encode(bin, sizeof bin, WS_B64_URL_RAW, enc, sizeof enc), 0);
    CHECK_STR(enc, "-_------");
    CHECK_INT(ws_b64_encode(bin, 2, WS_B64_STD, enc, sizeof enc), 0);
    CHECK_STR(enc, "+/8=");
    CHECK_INT(ws_b64_encode(bin, 2, WS_B64_URL_RAW, enc, sizeof enc), 0);
    CHECK_STR(enc, "-_8");

    CHECK_INT(ws_b64url_decode("-_8", 3, dec, sizeof dec, &dlen), 0);
    CHECK(dlen == 2 && memcmp(dec, bin, 2) == 0);
    /* Each alphabet rejects the other one's characters. */
    CHECK_INT(ws_b64url_decode("+/8", 3, dec, sizeof dec, &dlen), -1);
    CHECK_INT(ws_b64_decode("-_8=", 4, WS_B64_STD, dec, sizeof dec, &dlen), -1);
    CHECK_INT(ws_b64_decode("-_8", 3, WS_B64_STD_RAW, dec, sizeof dec, &dlen), -1);

    /* A JWT payload segment. */
    CHECK_INT(ws_b64url_decode("eyJhIjoxfQ", 10, dec, sizeof dec, &dlen), 0);
    CHECK(dlen == 7 && memcmp(dec, "{\"a\":1}", 7) == 0);
}

TEST(b64_decode_rejects_malformed) {
    static const struct {
        const char *in;
        ws_b64_variant_t variant;
    } cases[] = {
        {"Zg", WS_B64_STD},          /* padding missing */
        {"Zg=", WS_B64_STD},         /* padding too short */
        {"Zm8", WS_B64_STD},
        {"Zg===", WS_B64_STD},
        {"Zm9v====", WS_B64_STD},
        {"Zm9v=", WS_B64_STD},
        {"Z", WS_B64_STD},
        {"Z===", WS_B64_STD},
        {"====", WS_B64_STD},
        {"=", WS_B64_STD},
        {"=Zm9", WS_B64_STD},
        {"Zm=9", WS_B64_STD},
        {"Z=g=", WS_B64_STD},
        {"Zh==", WS_B64_STD},        /* non-zero trailing bits */
        {"Zm9=", WS_B64_STD},
        {"Zm 9v", WS_B64_STD},       /* white space */
        {"Zm9v\n", WS_B64_STD},
        {" Zm9v", WS_B64_STD},
        {"Zm9v\r\nYmFy", WS_B64_STD},
        {"Zm9*", WS_B64_STD},
        {"Zm9v.", WS_B64_STD},
        {"Zg==Zg==", WS_B64_STD},    /* data after padding */
        {"Zg==", WS_B64_STD_RAW},    /* padding not allowed */
        {"Zm8=", WS_B64_STD_RAW},
        {"Z", WS_B64_STD_RAW},
        {"Zm9vY", WS_B64_STD_RAW},   /* 1 mod 4 */
        {"Zh", WS_B64_STD_RAW},      /* non-zero trailing bits */
        {"Zm9", WS_B64_STD_RAW},
        {"Zg==", WS_B64_URL_RAW},
        {"Zh", WS_B64_URL_RAW},
        {"Zm 8", WS_B64_URL_RAW},
        {"Zm8\n", WS_B64_URL_RAW},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        uint8_t dec[32];
        size_t dlen = 99;

        memset(dec, 0xaa, sizeof dec);
        if (ws_b64_decode(cases[i].in, strlen(cases[i].in), cases[i].variant, dec, sizeof dec, &dlen) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", cases[i].in);
        }
        CHECK_INT(dlen, 0);
        CHECK(all_zero(dec, sizeof dec)); /* partial output is wiped */
    }
    {
        uint8_t dec[32];
        size_t dlen = 0;

        /* An embedded NUL is just another invalid character. */
        CHECK_INT(ws_b64_decode("Zm9v\0mFy", 8, WS_B64_STD, dec, sizeof dec, &dlen), -1);
    }
}

TEST(b64_buffer_sizes) {
    static const uint8_t key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    char enc[45];
    uint8_t dec[32];
    uint8_t small[31];
    size_t dlen = 0;

    /* A WireGuard key: 32 bytes <-> 44 characters. */
    CHECK_INT(ws_b64_encoded_len(32, WS_B64_STD), 44);
    CHECK_INT(ws_b64_encode(key, sizeof key, WS_B64_STD, enc, sizeof enc), 0);
    CHECK_STR(enc, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=");
    CHECK_INT(ws_b64_decode(enc, 44, WS_B64_STD, dec, sizeof dec, &dlen), 0);
    CHECK(dlen == 32 && memcmp(dec, key, 32) == 0);
    CHECK_INT(ws_b64_decode(enc, 44, WS_B64_STD, small, sizeof small, &dlen), -1);
    CHECK_INT(dlen, 0);
    CHECK_INT(ws_b64_encode(key, sizeof key, WS_B64_STD, enc, 44), -1); /* no room for the NUL */
    CHECK_INT(ws_b64_encode(key, sizeof key, WS_B64_STD, NULL, 0), -1);

    /* Empty input. */
    CHECK_INT(ws_b64_encode(NULL, 0, WS_B64_STD, enc, sizeof enc), 0);
    CHECK_STR(enc, "");
    CHECK_INT(ws_b64_decode("", 0, WS_B64_STD, dec, sizeof dec, &dlen), 0);
    CHECK_INT(dlen, 0);
    CHECK_INT(ws_b64_encoded_len(0, WS_B64_STD), 0);
    CHECK_INT(ws_b64_encoded_len(1, WS_B64_STD), 4);
    CHECK_INT(ws_b64_encoded_len(4, WS_B64_STD), 8);
    CHECK_INT(ws_b64_encoded_len(4, WS_B64_STD_RAW), 6);
    CHECK_INT(ws_b64_encoded_len(5, WS_B64_URL_RAW), 7);
}

/* Property: decode(encode(x)) == x for every variant and length. */
TEST(b64_roundtrip_property) {
    static const ws_b64_variant_t variants[] = {WS_B64_STD, WS_B64_STD_RAW, WS_B64_URL_RAW};
    size_t len, v;
    size_t bad = 0;

    rnd_seed(0x5eed0002);
    for (len = 0; len <= 200; len++) {
        for (v = 0; v < ARRAY_LEN(variants); v++) {
            uint8_t plain[200], dec[200];
            char enc[272];
            size_t i, dlen = 0, elen;

            for (i = 0; i < len; i++) {
                plain[i] = (uint8_t)rnd_below(256);
            }
            if (ws_b64_encode(plain, len, variants[v], enc, sizeof enc) != 0) {
                bad++;
                continue;
            }
            elen = strlen(enc);
            if (elen != ws_b64_encoded_len(len, variants[v]) || ws_b64_decoded_max(elen) < len ||
                ws_b64_decode(enc, elen, variants[v], dec, sizeof dec, &dlen) != 0 || dlen != len ||
                memcmp(dec, plain, len) != 0) {
                bad++;
            }
            /* The exact output size is enough; one byte less is not. */
            if (len > 0 && (ws_b64_decode(enc, elen, variants[v], dec, len, &dlen) != 0 ||
                            ws_b64_decode(enc, elen, variants[v], dec, len - 1, &dlen) == 0)) {
                bad++;
            }
        }
    }
    CHECK_INT(bad, 0);
}

/* =================================================================== time */

TEST(time_format_rfc3339) {
    static const struct {
        int64_t epoch;
        const char *want;
    } cases[] = {
        {0, "1970-01-01T00:00:00Z"},
        {-1, "1969-12-31T23:59:59Z"},
        {86399, "1970-01-01T23:59:59Z"},
        {951782400, "2000-02-29T00:00:00Z"},
        {1700000000, "2023-11-14T22:13:20Z"},
        {1795953600, "2026-11-29T12:00:00Z"},
        {2147483647, "2038-01-19T03:14:07Z"},
        {4102444800LL, "2100-01-01T00:00:00Z"},
        {WS_TIME_GO_ZERO_SEC, "0001-01-01T00:00:00Z"},
        {-62167219200LL, "0000-01-01T00:00:00Z"},
        {253402300799LL, "9999-12-31T23:59:59Z"},
    };
    char buf[WS_RFC3339_MAX];
    char small[20];
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        int64_t back = 12345;

        CHECK_INT(ws_time_format_rfc3339(cases[i].epoch, buf, sizeof buf), 0);
        CHECK_STR(buf, cases[i].want);
        CHECK_INT(ws_time_parse_rfc3339(cases[i].want, &back), 0);
        CHECK(back == cases[i].epoch);
    }
    /* Years outside 0000..9999 cannot be written in RFC 3339. */
    CHECK_INT(ws_time_format_rfc3339(253402300800LL, buf, sizeof buf), -1);
    CHECK_INT(ws_time_format_rfc3339(-62167219201LL, buf, sizeof buf), -1);
    CHECK_INT(ws_time_format_rfc3339(INT64_MAX, buf, sizeof buf), -1);
    CHECK_INT(ws_time_format_rfc3339(INT64_MIN, buf, sizeof buf), -1);
    CHECK_STR(buf, "");

    CHECK_INT(ws_time_format_rfc3339(0, small, sizeof small), -1); /* needs 21 bytes */
    CHECK_INT(ws_time_format_rfc3339(0, NULL, 0), -1);

    CHECK_INT(ws_time_format_compact_utc(1795953600, buf, sizeof buf), 0);
    CHECK_STR(buf, "20261129T120000Z");
    CHECK_INT(ws_time_format_compact_utc(0, buf, sizeof buf), 0);
    CHECK_STR(buf, "19700101T000000Z");
    CHECK_INT(ws_time_format_compact_utc(INT64_MAX, buf, sizeof buf), -1);
}

TEST(time_format_rfc3339_nano) {
    static const struct {
        int64_t epoch;
        int32_t nsec;
        const char *want;
    } cases[] = {
        {0, 0, "1970-01-01T00:00:00Z"},
        {0, 500000000, "1970-01-01T00:00:00.5Z"},
        {0, 120000000, "1970-01-01T00:00:00.12Z"},
        {0, 123456789, "1970-01-01T00:00:00.123456789Z"},
        {0, 1000, "1970-01-01T00:00:00.000001Z"},
        {0, 1, "1970-01-01T00:00:00.000000001Z"},
        {0, 999999999, "1970-01-01T00:00:00.999999999Z"},
        {1700000000, 345000000, "2023-11-14T22:13:20.345Z"},
        {253402300799LL, 999999999, "9999-12-31T23:59:59.999999999Z"},
    };
    char buf[WS_RFC3339_MAX];
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        int64_t sec = 1;
        int32_t nsec = 1;

        CHECK_INT(ws_time_format_rfc3339_ns(cases[i].epoch, cases[i].nsec, buf, sizeof buf), 0);
        CHECK_STR(buf, cases[i].want);
        CHECK(strlen(buf) < WS_RFC3339_MAX);
        CHECK_INT(ws_time_parse_rfc3339_ns(cases[i].want, &sec, &nsec), 0);
        CHECK(sec == cases[i].epoch && nsec == cases[i].nsec);
    }
    CHECK_INT(ws_time_format_rfc3339_ns(0, -1, buf, sizeof buf), -1);
    CHECK_INT(ws_time_format_rfc3339_ns(0, 1000000000, buf, sizeof buf), -1);
}

TEST(time_parse_rfc3339) {
    static const struct {
        const char *in;
        int64_t epoch;
        int32_t nsec;
    } good[] = {
        {"1970-01-01T00:00:00Z", 0, 0},
        {"2023-11-14T22:13:20Z", 1700000000, 0},
        {"2023-11-15T00:13:20+02:00", 1700000000, 0},
        {"2023-11-14T17:13:20-05:00", 1700000000, 0},
        {"2023-11-15T03:58:20+05:45", 1700000000, 0},
        {"2023-11-14T22:13:20+00:00", 1700000000, 0},
        {"2023-11-14T22:13:20-00:00", 1700000000, 0},
        {"2023-11-14T22:13:20.5Z", 1700000000, 500000000},
        {"2023-11-14T22:13:20.123456789Z", 1700000000, 123456789},
        {"2023-11-14T22:13:20.1234567891234Z", 1700000000, 123456789}, /* cut, not rounded */
        {"2023-11-14T22:13:20.999999999999Z", 1700000000, 999999999},
        {"2023-11-15T00:13:20.25+02:00", 1700000000, 250000000},
        {"2024-02-29T12:00:00Z", 1709208000, 0},
        {"2000-02-29T00:00:00Z", 951782400, 0},
        {"0001-01-01T00:00:00Z", WS_TIME_GO_ZERO_SEC, 0},
        {"9999-12-31T23:59:59Z", 253402300799LL, 0},
        {"1969-12-31T23:59:59Z", -1, 0},
    };
    static const char *const bad[] = {
        "",
        "Z",
        "2023",
        "2023-11-14",
        "2023-11-14T22:13:20",        /* no zone */
        "2023-11-14 22:13:20Z",       /* space instead of T */
        "2023-11-14t22:13:20Z",
        "2023-11-14T22:13:20z",
        "2023-11-14T22:13Z",          /* seconds are required */
        "2023-11-14T22:13:20+0200",
        "2023-11-14T22:13:20+02",
        "2023-11-14T22:13:20+2:00",
        "2023-11-14T22:13:20+02:0",
        "2023-11-14T22:13:20+02:60",
        "2023-11-14T22:13:20.Z",      /* empty fraction */
        "2023-11-14T22:13:20,5Z",
        "2023-11-14T22:13:20Z ",
        " 2023-11-14T22:13:20Z",
        "2023-11-14T22:13:20ZZ",
        "2023-11-14T22:13:20+02:00x",
        "2023-13-01T00:00:00Z",
        "2023-00-10T00:00:00Z",
        "2023-11-00T00:00:00Z",
        "2023-11-31T00:00:00Z",
        "2023-02-29T00:00:00Z",       /* not a leap year */
        "1900-02-29T00:00:00Z",       /* nor is 1900 */
        "2023-11-14T24:00:00Z",
        "2023-11-14T22:60:00Z",
        "2023-11-14T22:13:60Z",       /* Go rejects leap seconds */
        "23-11-14T22:13:20Z",
        "02023-11-14T22:13:20Z",
        "10000-01-01T00:00:00Z",
        "2023-1-14T22:13:20Z",
        "2023-11-4T22:13:20Z",
        "2023-11-14T2:13:20Z",
        "2023/11/14T22:13:20Z",
        "2023-11-14T22-13-20Z",
        "-023-11-14T22:13:20Z",
        "+2023-11-14T22:13:20Z",
        "202a-11-14T22:13:20Z",
        "now",
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(good); i++) {
        int64_t sec = 12345, sec_only = 12345;
        int32_t nsec = 12345;

        if (ws_time_parse_rfc3339_ns(good[i].in, &sec, &nsec) != 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was rejected", good[i].in);
            continue;
        }
        if (sec != good[i].epoch || nsec != good[i].nsec) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" -> %" PRId64 ".%09d", good[i].in, sec, (int)nsec);
        }
        /* The seconds-only variant drops the fraction. */
        CHECK_INT(ws_time_parse_rfc3339(good[i].in, &sec_only), 0);
        CHECK(sec_only == good[i].epoch);
    }
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        int64_t sec = 0;
        int32_t nsec = 0;

        if (ws_time_parse_rfc3339_ns(bad[i], &sec, &nsec) == 0) {
            ws_test_failf(__FILE__, __LINE__, "\"%s\" was accepted", bad[i]);
        }
    }
    {
        int64_t sec = 0;

        CHECK_INT(ws_time_parse_rfc3339(NULL, &sec), -1);
        CHECK_INT(ws_time_parse_rfc3339("1970-01-01T00:00:00Z", NULL), -1);
    }
}

/*
 * Property: for random instants in the supported range the formatter agrees
 * with the C library's calendar and the parser inverts it.
 */
TEST(time_roundtrip_property) {
    const int64_t lo = -62167219200LL, hi = 253402300799LL;
    int iter;
    size_t bad = 0;

    rnd_seed(0x5eed0003);
    for (iter = 0; iter < 20000; iter++) {
        int64_t epoch = lo + (int64_t)(rnd64() % (uint64_t)(hi - lo + 1));
        int32_t nsec = rnd_below(3) == 0 ? 0 : (int32_t)rnd_below(1000000000);
        int64_t sec_back = 0;
        int32_t nsec_back = 0;
        char buf[WS_RFC3339_MAX], want[96]; /* room for any int: -Wformat-truncation */
        time_t t = (time_t)epoch;
        struct tm tm;

        if (ws_time_format_rfc3339(epoch, buf, sizeof buf) != 0) {
            bad++;
            continue;
        }
        memset(&tm, 0, sizeof tm);
        if (gmtime_r(&t, &tm) == NULL) {
            bad++;
            continue;
        }
        (void)snprintf(want, sizeof want, "%04d-%02d-%02dT%02d:%02d:%02dZ", tm.tm_year + 1900, tm.tm_mon + 1,
                       tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
        if (strcmp(buf, want) != 0) {
            if (bad == 0) {
                ws_test_failf(__FILE__, __LINE__, "epoch %" PRId64 ": got %s, libc says %s", epoch, buf, want);
            }
            bad++;
            continue;
        }
        if (ws_time_format_rfc3339_ns(epoch, nsec, buf, sizeof buf) != 0 ||
            ws_time_parse_rfc3339_ns(buf, &sec_back, &nsec_back) != 0 || sec_back != epoch || nsec_back != nsec) {
            bad++;
        }
    }
    CHECK_INT(bad, 0);
}

TEST(time_clocks_and_deadlines) {
    int64_t a = ws_time_now_ns(), b, wall_sec, wall_ns, parsed = 0;
    int32_t nsec = 0;
    char buf[WS_RFC3339_MAX];

    CHECK(a > 0);
    b = ws_time_now_ns();
    CHECK(b >= a);

    wall_sec = ws_wall_now_sec();
    wall_ns = ws_wall_now_ns();
    CHECK(wall_sec > 1700000000); /* after 2023 */
    CHECK(wall_ns / 1000000000 - wall_sec >= 0 && wall_ns / 1000000000 - wall_sec <= 2);

    CHECK_INT(ws_time_format_rfc3339_now(buf, sizeof buf), 0);
    CHECK_INT(ws_time_parse_rfc3339_ns(buf, &parsed, &nsec), 0);
    CHECK(parsed - wall_sec >= 0 && parsed - wall_sec <= 2);
    CHECK(nsec >= 0 && nsec <= 999999999);

    b = ws_deadline_after_ms(1000);
    CHECK(b - a >= 1000000000LL && b - a < 3000000000LL);
    CHECK(ws_deadline_after_ms(0) >= a);

    CHECK_INT(ws_deadline_min(0, 0), 0);
    CHECK_INT(ws_deadline_min(0, 5), 5);
    CHECK_INT(ws_deadline_min(5, 0), 5);
    CHECK_INT(ws_deadline_min(3, 5), 3);
    CHECK_INT(ws_deadline_min(5, 3), 3);
    CHECK_INT(ws_deadline_min(4, 4), 4);
}

/* ================================================================ logging */

typedef struct log_capture {
    int rfd;
    int wfd;
    int old_fd;
    ws_log_level_t old_level;
    char text[16384];
} log_capture_t;

static int capture_begin(log_capture_t *c) {
    int fds[2];

    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -1;
    }
    c->rfd = fds[0];
    c->wfd = fds[1];
    c->old_level = ws_log_get_level();
    c->old_fd = ws_log_set_fd(c->wfd);
    c->text[0] = '\0';
    return 0;
}

/* Everything logged since the last call, as one string. */
static const char *capture_read(log_capture_t *c) {
    size_t len = 0;

    for (;;) {
        ssize_t n = read(c->rfd, c->text + len, sizeof c->text - 1 - len);

        if (n <= 0) {
            break;
        }
        len += (size_t)n;
    }
    c->text[len] = '\0';
    return c->text;
}

/* The single line logged since the last call, without the time attribute. */
static const char *capture_line(log_capture_t *c) {
    const char *text = capture_read(c);
    const char *level = strstr(text, " level=");

    return level == NULL ? text : level + 1;
}

static void capture_end(log_capture_t *c) {
    (void)ws_log_set_fd(c->old_fd);
    ws_log_set_level(c->old_level);
    (void)close(c->rfd);
    (void)close(c->wfd);
}

static bool is_digits(const char *s, size_t n) {
    size_t i;

    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

/* "time=2026-12-05T10:11:12.345Z " or the same with a "+08:00" style offset. */
static bool log_time_ok(const char *line) {
    const char *p = line;

    if (strncmp(p, "time=", 5) != 0 || strlen(p) < 5 + 23 + 2) {
        return false;
    }
    p += 5;
    if (!is_digits(p, 4) || p[4] != '-' || !is_digits(p + 5, 2) || p[7] != '-' || !is_digits(p + 8, 2) ||
        p[10] != 'T' || !is_digits(p + 11, 2) || p[13] != ':' || !is_digits(p + 14, 2) || p[16] != ':' ||
        !is_digits(p + 17, 2) || p[19] != '.' || !is_digits(p + 20, 3)) {
        return false;
    }
    p += 23;
    if (*p == 'Z') {
        p++;
    } else if ((*p == '+' || *p == '-') && strlen(p) >= 7 && is_digits(p + 1, 2) && p[3] == ':' &&
               is_digits(p + 4, 2)) {
        p += 6;
    } else {
        return false;
    }
    return *p == ' ';
}

TEST(log_line_format) {
    log_capture_t c;
    const char *text;

    REQUIRE(capture_begin(&c) == 0);
    ws_log_set_level(WS_LOG_INFO);

    ws_log(WS_LOG_INFO, "tunnel configured", "mtu=%d", 1280);
    text = capture_read(&c);
    CHECK(log_time_ok(text));
    CHECK(ws_str_has_suffix(text, " level=INFO msg=\"tunnel configured\" mtu=1280\n"));
    CHECK(strchr(text, '\n') == text + strlen(text) - 1); /* exactly one line */

    ws_info("ready", "tcp=%d udp=%d-%d auth=%s", 1080, 1080, 1111, ws_bool_str(true));
    CHECK_STR(capture_line(&c), "level=INFO msg=ready tcp=1080 udp=1080-1111 auth=true\n");

    ws_warn("SOCKS5 authentication is disabled", NULL);
    CHECK_STR(capture_line(&c), "level=WARN msg=\"SOCKS5 authentication is disabled\"\n");

    ws_error("fatal", "err=%s", "dial tcp 1.2.3.4:80: i/o timeout");
    CHECK_STR(capture_line(&c), "level=ERROR msg=fatal err=\"dial tcp 1.2.3.4:80: i/o timeout\"\n");

    /* Literal text and several conversions in one value. */
    ws_info("probe", "target=%s:%u took=%dms", "1.1.1.1", 443u, 12);
    CHECK_STR(capture_line(&c), "level=INFO msg=probe target=1.1.1.1:443 took=12ms\n");

    capture_end(&c);
}

TEST(log_quoting) {
    log_capture_t c;

    REQUIRE(capture_begin(&c) == 0);
    ws_log_set_level(WS_LOG_INFO);

    ws_info("m", "a=%s b=%s c=%s d=%s", "", "x=y", "say \"hi\"", "line1\nline2");
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=\"\" b=\"x=y\" c=\"say \\\"hi\\\"\" d=\"line1\\nline2\"\n");

    ws_info("m", "a=%s b=%s c=%s", "tab\there", "back\\slash", "plain-value_1.2/3:4");
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=\"tab\\there\" b=back\\slash c=plain-value_1.2/3:4\n");

    /* Non-ASCII text is kept; invalid UTF-8 and invisible characters are escaped. */
    ws_info("m", "a=%s b=%s c=%s", "\xc3\xbcser", "bad\xff", "nb\xc2\xa0sp");
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=\xc3\xbcser b=\"bad\\xff\" c=\"nb\\u00a0sp\"\n");

    /* An attacker-controlled value cannot forge a second log line. */
    ws_info("m", "err=%s", "x\ntime=2026-01-01T00:00:00Z level=ERROR msg=forged");
    CHECK_STR(capture_line(&c), "level=INFO msg=m err=\"x\\ntime=2026-01-01T00:00:00Z level=ERROR msg=forged\"\n");

    ws_info("", NULL);
    CHECK_STR(capture_line(&c), "level=INFO msg=\"\"\n");
    ws_log(WS_LOG_INFO, NULL, NULL);
    CHECK_STR(capture_line(&c), "level=INFO msg=\"\"\n");
    ws_info("with=equals", NULL);
    CHECK_STR(capture_line(&c), "level=INFO msg=\"with=equals\"\n");

    {
        /* volatile: the compiler must not see that the argument is NULL (-Wformat-overflow). */
        const char *volatile nil = NULL;

        ws_info("m", "s=%s", nil);
    }
    CHECK_STR(capture_line(&c), "level=INFO msg=m s=(null)\n");

    capture_end(&c);
}

TEST(log_conversions) {
    log_capture_t c;

    REQUIRE(capture_begin(&c) == 0);
    ws_log_set_level(WS_LOG_INFO);

    ws_info("m", "a=%.*s b=%c c=%u d=%x e=%ld f=%lld g=%zu h=%jd i=%g j=100%% k=%i", 3, "abcdef", 'x', 42u, 255u, -5L,
            1LL << 40, (size_t)7, (intmax_t)-9, 1.5, -3);
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=abc b=x c=42 d=ff e=-5 f=1099511627776 g=7 h=-9 i=1.5 j=100% k=-3\n");

    ws_info("m", "a=%lu b=%llu c=%zd d=%ju e=%lx f=%f", 4000000000UL, 18446744073709551615ULL, (ssize_t)-1,
            (uintmax_t)9, 0xdeadbeefUL, 0.25);
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=4000000000 b=18446744073709551615 c=-1 d=9 e=deadbeef f=0.250000\n");

    ws_info("m", "min=%d max=%d big=%lld", INT_MIN, INT_MAX, LLONG_MIN);
    CHECK_STR(capture_line(&c), "level=INFO msg=m min=-2147483648 max=2147483647 big=-9223372036854775808\n");

    /* %.*s with a zero or short precision. */
    ws_info("m", "a=%.*s b=%.*s", 0, "abc", 10, "ab");
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=\"\" b=ab\n");

    /* Extra spaces between tokens are ignored. */
    ws_info("m", "  a=%d   b=%d  ", 1, 2);
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=1 b=2\n");

    /* A field width is valid printf but not supported here: the line says so and stops. */
    ws_info("m", "a=%d b=%5d c=%d", 1, 2, 3);
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=1 b=!BADFMT\n");
    ws_info("m", "a=%d novalue", 1);
    CHECK_STR(capture_line(&c), "level=INFO msg=m a=1 !BADKEY\n");

    capture_end(&c);
}

TEST(log_levels) {
    log_capture_t c;

    REQUIRE(capture_begin(&c) == 0);

    ws_log_set_level(WS_LOG_WARN);
    CHECK_INT(ws_log_get_level(), WS_LOG_WARN);
    CHECK(!ws_log_enabled(WS_LOG_DEBUG) && !ws_log_enabled(WS_LOG_INFO));
    CHECK(ws_log_enabled(WS_LOG_WARN) && ws_log_enabled(WS_LOG_ERROR));
    ws_debug("hidden", NULL);
    ws_info("hidden", NULL);
    CHECK_STR(capture_read(&c), "");
    ws_warn("shown", NULL);
    CHECK_STR(capture_line(&c), "level=WARN msg=shown\n");

    ws_log_set_level(WS_LOG_DEBUG);
    ws_debug("details", "n=%d", 1);
    CHECK_STR(capture_line(&c), "level=DEBUG msg=details n=1\n");

    ws_log_set_level(WS_LOG_ERROR);
    ws_warn("hidden", NULL);
    CHECK_STR(capture_read(&c), "");
    ws_error("shown", NULL);
    CHECK_STR(capture_line(&c), "level=ERROR msg=shown\n");

    /* The same numbers as Go's slog levels. */
    CHECK_INT(WS_LOG_DEBUG, -4);
    CHECK_INT(WS_LOG_INFO, 0);
    CHECK_INT(WS_LOG_WARN, 4);
    CHECK_INT(WS_LOG_ERROR, 8);

    capture_end(&c);
}

TEST(log_long_lines_and_disabled_output) {
    log_capture_t c;
    char *big = malloc(20001);
    const char *text;
    int prev;

    REQUIRE(big != NULL);
    memset(big, 'v', 20000);
    big[20000] = '\0';
    if (capture_begin(&c) != 0) {
        free(big);
        REQUIRE(false);
    }
    ws_log_set_level(WS_LOG_INFO);

    ws_info("m", "a=%d big=%s after=%d", 1, big, 2);
    text = capture_read(&c);
    CHECK(strlen(text) > 0 && strlen(text) < 8192 + 64);
    CHECK(ws_str_has_suffix(text, " !TRUNCATED\n"));
    CHECK(strstr(text, " level=INFO msg=m a=1 ") != NULL);

    /* A value just below the limit is logged whole. */
    big[4000] = '\0';
    ws_info("m", "big=%s", big);
    text = capture_read(&c);
    CHECK(strlen(text) > 4000);
    CHECK(strstr(text, "!TRUNCATED") == NULL);

    /* fd -1 turns logging off. */
    prev = ws_log_set_fd(-1);
    CHECK_INT(prev, c.wfd);
    ws_error("nowhere", "k=%d", 1);
    CHECK_INT(ws_log_set_fd(c.wfd), -1);
    CHECK_STR(capture_read(&c), "");

    capture_end(&c);
    free(big);
}

/* ============================================================ cancellation */

static void *trigger_after_delay(void *arg) {
    struct timespec ts = {0, 50 * 1000 * 1000};

    (void)nanosleep(&ts, NULL);
    ws_stop_trigger(arg);
    return NULL;
}

TEST(stop_token) {
    ws_stop_t unset = WS_STOP_UNSET;
    ws_stop_t s;
    int64_t start;
    int flags;

    /* An unset token and NULL are both "never stopped". */
    CHECK(!ws_stop_is_set(&unset));
    CHECK_INT(ws_stop_fd(&unset), -1);
    ws_stop_close(&unset);
    CHECK(!ws_stop_is_set(NULL));
    CHECK_INT(ws_stop_fd(NULL), -1);
    start = ws_time_now_ns();
    CHECK_INT(ws_stop_wait(NULL, 30), 0);
    CHECK(elapsed_ms(start) >= 25);
    CHECK_INT(ws_stop_wait(NULL, 0), 0);

    REQUIRE(ws_stop_init(&s) == 0);
    CHECK(!ws_stop_is_set(&s));
    CHECK(ws_stop_fd(&s) >= 0);
    flags = fcntl(s.rfd, F_GETFD);
    CHECK(flags >= 0 && (flags & FD_CLOEXEC) != 0);
    flags = fcntl(s.wfd, F_GETFD);
    CHECK(flags >= 0 && (flags & FD_CLOEXEC) != 0);

    start = ws_time_now_ns();
    CHECK_INT(ws_stop_wait(&s, 30), 0);
    CHECK(elapsed_ms(start) >= 25);

    ws_stop_trigger(&s);
    CHECK(ws_stop_is_set(&s));
    ws_stop_trigger(&s); /* idempotent */
    ws_stop_trigger(&s);
    CHECK(ws_stop_is_set(&s));
    start = ws_time_now_ns();
    CHECK_INT(ws_stop_wait(&s, 10000), WS_ERR_STOPPED);
    CHECK_INT(ws_stop_wait(&s, 0), WS_ERR_STOPPED);
    CHECK(elapsed_ms(start) < 5000);

    ws_stop_close(&s);
    CHECK_INT(s.rfd, -1);
    CHECK_INT(s.wfd, -1);
    ws_stop_close(&s);
    ws_stop_trigger(&s); /* harmless after close */
}

TEST(stop_wakes_a_waiting_thread) {
    ws_stop_t s;
    pthread_t th;
    int64_t start;
    int saved;

    REQUIRE(ws_stop_init(&s) == 0);
    REQUIRE(pthread_create(&th, NULL, trigger_after_delay, &s) == 0);
    start = ws_time_now_ns();
    CHECK_INT(ws_stop_wait(&s, 20000), WS_ERR_STOPPED);
    CHECK(elapsed_ms(start) < 10000);
    (void)pthread_join(th, NULL);

    /* trigger keeps errno, as a signal handler must. */
    errno = EDOM;
    ws_stop_trigger(&s);
    saved = errno;
    CHECK_INT(saved, EDOM);
    ws_stop_close(&s);
}

/* ====================================================== deadline-bound I/O */

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);

    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

TEST(io_wait) {
    int sv[2];
    ws_stop_t s;
    int64_t start;

    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    if (ws_stop_init(&s) != 0) {
        (void)close(sv[0]);
        (void)close(sv[1]);
        REQUIRE(false);
    }

    /* Writable at once, not readable until the peer writes. */
    CHECK_INT(ws_io_wait(sv[0], POLLOUT, ws_deadline_after_ms(1000), &s), 0);
    start = ws_time_now_ns();
    CHECK_INT(ws_io_wait(sv[0], POLLIN, ws_deadline_after_ms(40), &s), WS_ERR_TIMEOUT);
    CHECK(elapsed_ms(start) >= 30 && elapsed_ms(start) < 5000);
    /* A deadline in the past is a timeout, not a hang. */
    CHECK_INT(ws_io_wait(sv[0], POLLIN, ws_time_now_ns() - 1000000, NULL), WS_ERR_TIMEOUT);

    CHECK_INT(write(sv[1], "x", 1), 1);
    CHECK_INT(ws_io_wait(sv[0], POLLIN, ws_deadline_after_ms(1000), &s), 0);
    CHECK_INT(ws_io_wait(sv[0], POLLIN, 0, NULL), 0); /* no deadline, no token */

    /* A triggered token wins over waiting. */
    ws_stop_trigger(&s);
    start = ws_time_now_ns();
    CHECK_INT(ws_io_wait(sv[1], POLLIN, ws_deadline_after_ms(10000), &s), WS_ERR_STOPPED);
    CHECK_INT(ws_io_wait(sv[1], POLLIN, 0, &s), WS_ERR_STOPPED);
    CHECK(elapsed_ms(start) < 5000);

    /* A closed peer makes the descriptor ready, so the read reports it. */
    (void)close(sv[1]);
    CHECK_INT(ws_io_wait(sv[0], POLLIN, ws_deadline_after_ms(1000), NULL), 0);

    ws_stop_close(&s);
    (void)close(sv[0]);
}

TEST(fd_read_write) {
    int sv[2];
    char buf[16];
    char err[WS_ERR_MAX] = "";
    ws_stop_t s;
    int64_t start;

    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    REQUIRE(set_nonblocking(sv[0]) == 0 && set_nonblocking(sv[1]) == 0);
    REQUIRE(ws_stop_init(&s) == 0);

    CHECK_INT(ws_fd_write_full(sv[0], "hello world", 11, ws_deadline_after_ms(1000), &s, err, sizeof err), WS_OK);
    CHECK_INT(ws_fd_read_full(sv[1], buf, 5, ws_deadline_after_ms(1000), &s, err, sizeof err), WS_OK);
    CHECK(memcmp(buf, "hello", 5) == 0);
    CHECK_INT(ws_fd_read(sv[1], buf, sizeof buf, ws_deadline_after_ms(1000), &s, err, sizeof err), 6);
    CHECK(memcmp(buf, " world", 6) == 0);
    CHECK_INT(ws_fd_write_full(sv[0], "", 0, 0, NULL, err, sizeof err), WS_OK);

    /* Nothing to read: the deadline ends the wait. */
    start = ws_time_now_ns();
    CHECK_INT(ws_fd_read(sv[1], buf, sizeof buf, ws_deadline_after_ms(40), &s, err, sizeof err), WS_ERR_TIMEOUT);
    CHECK_STR(err, "read: i/o timeout");
    CHECK(elapsed_ms(start) >= 30 && elapsed_ms(start) < 5000);
    CHECK_INT(ws_fd_read_full(sv[1], buf, 4, ws_deadline_after_ms(40), &s, err, sizeof err), WS_ERR_TIMEOUT);

    /* A partial message followed by silence is still a timeout. */
    CHECK_INT(write(sv[0], "ab", 2), 2);
    CHECK_INT(ws_fd_read_full(sv[1], buf, 4, ws_deadline_after_ms(40), &s, err, sizeof err), WS_ERR_TIMEOUT);

    /* Cancellation. */
    ws_stop_trigger(&s);
    CHECK_INT(ws_fd_read(sv[1], buf, sizeof buf, ws_deadline_after_ms(10000), &s, err, sizeof err), WS_ERR_STOPPED);
    CHECK_STR(err, "read: operation canceled");

    /* End of stream: read returns 0, read_full reports the short message. */
    CHECK_INT(write(sv[0], "xy", 2), 2);
    (void)close(sv[0]);
    CHECK_INT(ws_fd_read_full(sv[1], buf, 4, ws_deadline_after_ms(1000), NULL, err, sizeof err), WS_ERR);
    CHECK_STR(err, "read: unexpected EOF");
    CHECK_INT(ws_fd_read(sv[1], buf, sizeof buf, ws_deadline_after_ms(1000), NULL, err, sizeof err), 0);

    /* Writing to a closed peer is an error, not a SIGPIPE. */
    CHECK_INT(ws_fd_write_full(sv[1], "data", 4, ws_deadline_after_ms(1000), NULL, err, sizeof err), WS_ERR);
    CHECK(strncmp(err, "write: ", 7) == 0);

    CHECK_INT(ws_fd_read(-1, buf, sizeof buf, 0, NULL, err, sizeof err), WS_ERR);
    CHECK(strncmp(err, "read: ", 6) == 0);

    ws_stop_close(&s);
    (void)close(sv[1]);
}

TEST(fd_write_full_to_a_pipe) {
    int fds[2];
    char buf[8];
    char err[WS_ERR_MAX] = "";

    /* Not a socket: the function falls back from send() to write(). */
    REQUIRE(pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0);
    CHECK_INT(ws_fd_write_full(fds[1], "abc", 3, ws_deadline_after_ms(1000), NULL, err, sizeof err), WS_OK);
    CHECK_INT(ws_fd_read_full(fds[0], buf, 3, ws_deadline_after_ms(1000), NULL, err, sizeof err), WS_OK);
    CHECK(memcmp(buf, "abc", 3) == 0);
    (void)close(fds[0]);
    (void)close(fds[1]);
}

typedef struct drain_ctx {
    int fd;
    size_t want;
    size_t got;
    uint32_t sum;
} drain_ctx_t;

static void *drain_thread(void *arg) {
    drain_ctx_t *d = arg;
    struct timespec ts = {0, 30 * 1000 * 1000};
    unsigned char chunk[8192];

    (void)nanosleep(&ts, NULL); /* let the writer fill the socket buffer first */
    while (d->got < d->want) {
        ssize_t n = read(d->fd, chunk, sizeof chunk);
        ssize_t i;

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        for (i = 0; i < n; i++) {
            d->sum = d->sum * 31 + chunk[i];
        }
        d->got += (size_t)n;
    }
    return NULL;
}

/* A write larger than the socket buffer has to wait for the reader several times. */
TEST(fd_write_full_large) {
    const size_t size = (size_t)1 << 20;
    int sv[2];
    unsigned char *data = malloc(size);
    char err[WS_ERR_MAX] = "";
    drain_ctx_t d;
    pthread_t th;
    uint32_t sum = 0;
    size_t i;
    int rc;

    REQUIRE(data != NULL);
    rnd_seed(0x5eed0004);
    for (i = 0; i < size; i++) {
        data[i] = (unsigned char)rnd_below(256);
        sum = sum * 31 + data[i];
    }
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0 || set_nonblocking(sv[0]) != 0) {
        free(data);
        REQUIRE(false);
    }
    memset(&d, 0, sizeof d);
    d.fd = sv[1];
    d.want = size;
    if (pthread_create(&th, NULL, drain_thread, &d) != 0) {
        free(data);
        REQUIRE(false);
    }
    rc = ws_fd_write_full(sv[0], data, size, ws_deadline_after_ms(30000), NULL, err, sizeof err);
    (void)close(sv[0]);
    (void)pthread_join(th, NULL);
    CHECK_INT(rc, WS_OK);
    CHECK_INT(d.got, size);
    CHECK_INT(d.sum, sum);
    (void)close(sv[1]);
    free(data);
}

/* A TCP socket bound to 127.0.0.1 and a port chosen by the kernel; optionally listening. */
static int bind_loopback(uint16_t *port_out, bool listening) {
    struct sockaddr_in sa;
    socklen_t slen = sizeof sa;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

    if (fd < 0) {
        return -1;
    }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (const struct sockaddr *)&sa, sizeof sa) != 0 || (listening && listen(fd, 8) != 0) ||
        getsockname(fd, (struct sockaddr *)&sa, &slen) != 0) {
        (void)close(fd);
        return -1;
    }
    *port_out = ntohs(sa.sin_port);
    return fd;
}

TEST(tcp_dial) {
    uint16_t port = 0;
    int lfd = bind_loopback(&port, true);
    int fd = -1, peer, flags;
    char err[WS_ERR_MAX] = "";
    char buf[8];
    struct sockaddr_storage ss;
    socklen_t slen = sizeof ss;
    ws_endpoint_t remote;

    REQUIRE(lfd >= 0);
    if (ws_tcp_dial("127.0.0.1", port, ws_deadline_after_ms(5000), NULL, &fd, err, sizeof err) != WS_OK) {
        ws_test_failf(__FILE__, __LINE__, "dial failed: %s", err);
        (void)close(lfd);
        return;
    }
    CHECK(fd >= 0);
    flags = fcntl(fd, F_GETFL);
    CHECK(flags >= 0 && (flags & O_NONBLOCK) != 0);
    flags = fcntl(fd, F_GETFD);
    CHECK(flags >= 0 && (flags & FD_CLOEXEC) != 0);
    CHECK_INT(getpeername(fd, (struct sockaddr *)&ss, &slen), 0);
    CHECK_INT(ws_endpoint_from_sockaddr((const struct sockaddr *)&ss, slen, &remote), 0);
    CHECK_INT(remote.port, port);
    CHECK(ws_ip_is_loopback(&remote.ip));

    peer = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    if (peer >= 0) {
        /* Data flows both ways through the ws_fd_* functions. */
        CHECK_INT(ws_fd_write_full(fd, "ping", 4, ws_deadline_after_ms(5000), NULL, err, sizeof err), WS_OK);
        CHECK_INT(read(peer, buf, sizeof buf), 4);
        CHECK(memcmp(buf, "ping", 4) == 0);
        CHECK_INT(write(peer, "pong", 4), 4);
        CHECK_INT(ws_fd_read_full(fd, buf, 4, ws_deadline_after_ms(5000), NULL, err, sizeof err), WS_OK);
        CHECK(memcmp(buf, "pong", 4) == 0);
        (void)close(peer);
        CHECK_INT(ws_fd_read(fd, buf, sizeof buf, ws_deadline_after_ms(5000), NULL, err, sizeof err), 0);
    } else {
        CHECK(peer >= 0);
    }
    (void)close(fd);

    /* A host name goes through the resolver; every address is tried. */
    fd = -1;
    if (ws_tcp_dial("localhost", port, ws_deadline_after_ms(5000), NULL, &fd, err, sizeof err) != WS_OK) {
        ws_test_failf(__FILE__, __LINE__, "dial localhost failed: %s", err);
    } else {
        CHECK(fd >= 0);
        (void)close(fd);
    }
    (void)close(lfd);
}

TEST(tcp_dial_errors) {
    uint16_t port = 0;
    int bfd = bind_loopback(&port, false);
    int fd = 99;
    char err[WS_ERR_MAX] = "";
    char want[64];

    /*
     * A bound socket that does not listen refuses connections. (A port that
     * was merely released would not do: on Linux a connect to a free
     * loopback port can pick that same port as its source and connect to
     * itself.)
     */
    REQUIRE(bfd >= 0);
    CHECK_INT(ws_tcp_dial("127.0.0.1", port, ws_deadline_after_ms(5000), NULL, &fd, err, sizeof err), WS_ERR);
    CHECK_INT(fd, -1);
    (void)snprintf(want, sizeof want, "dial tcp 127.0.0.1:%u: ", (unsigned)port);
    CHECK(strncmp(err, want, strlen(want)) == 0);
    CHECK(strstr(err, "refused") != NULL);
    (void)close(bfd);

    fd = 99;
    CHECK_INT(ws_tcp_dial("", 80, 0, NULL, &fd, err, sizeof err), WS_ERR);
    CHECK_STR(err, "dial tcp: missing address");
    CHECK_INT(fd, -1);
    CHECK_INT(ws_tcp_dial(NULL, 80, 0, NULL, &fd, err, sizeof err), WS_ERR);
    CHECK_INT(ws_tcp_dial("127.0.0.1", 80, 0, NULL, NULL, err, sizeof err), WS_ERR);
    /* The error buffer is optional. */
    CHECK_INT(ws_tcp_dial("", 80, 0, NULL, &fd, NULL, 0), WS_ERR);
}

/* ============================================================ files and OS */

static int write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int rc;

    if (fd < 0) {
        return -1;
    }
    rc = ws_write_all(fd, data, len);
    if (close(fd) != 0) {
        rc = -1;
    }
    return rc;
}

TEST(read_file) {
    char path[WS_PATH_MAX];
    char err[WS_ERR_MAX] = "";
    char want[WS_PATH_MAX + 64];
    ws_buf_t b;

    (void)snprintf(path, sizeof path, "%s/file.txt", ws_test_tmpdir());
    REQUIRE(write_file(path, "s3cret\n", 7) == 0);

    ws_buf_init(&b, 0);
    CHECK_INT(ws_read_file(path, 64, &b, err, sizeof err), 0);
    CHECK_STR(ws_buf_cstr(&b), "s3cret\n");
    CHECK_INT(b.len, 7);

    /* The content is appended to what is already there. */
    CHECK_INT(ws_read_file(path, 64, &b, err, sizeof err), 0);
    CHECK_STR(ws_buf_cstr(&b), "s3cret\ns3cret\n");

    /* Exactly max_bytes is fine; one byte less is too large and changes nothing. */
    ws_buf_reset(&b);
    CHECK_INT(ws_buf_append_str(&b, "keep:"), 0);
    CHECK_INT(ws_read_file(path, 7, &b, err, sizeof err), 0);
    CHECK_STR(ws_buf_cstr(&b), "keep:s3cret\n");
    ws_buf_reset(&b);
    CHECK_INT(ws_buf_append_str(&b, "keep:"), 0);
    errno = 0;
    CHECK_INT(ws_read_file(path, 6, &b, err, sizeof err), -1);
    CHECK_INT(errno, EFBIG);
    CHECK_STR(ws_buf_cstr(&b), "keep:");
    CHECK(!b.oom);
    CHECK(strstr(err, "s3cret") == NULL);
    CHECK(strstr(err, "larger than 6 bytes") != NULL);

    /* A missing file keeps ENOENT for the caller. */
    (void)snprintf(path, sizeof path, "%s/missing", ws_test_tmpdir());
    errno = 0;
    CHECK_INT(ws_read_file(path, 64, &b, err, sizeof err), -1);
    CHECK_INT(errno, ENOENT);
    (void)snprintf(want, sizeof want, "open %s: No such file or directory", path);
    CHECK_STR(err, want);
    CHECK_STR(ws_buf_cstr(&b), "keep:");

    /* An empty file is not an error. */
    (void)snprintf(path, sizeof path, "%s/empty", ws_test_tmpdir());
    REQUIRE(write_file(path, "", 0) == 0);
    ws_buf_reset(&b);
    CHECK_INT(ws_read_file(path, 64, &b, err, sizeof err), 0);
    CHECK_INT(b.len, 0);

    /* A directory cannot be read. */
    CHECK_INT(ws_read_file(ws_test_tmpdir(), 64, &b, err, sizeof err), -1);
    CHECK_INT(ws_read_file(NULL, 64, &b, err, sizeof err), -1);
    CHECK_INT(ws_read_file(path, 64, NULL, err, sizeof err), -1);
    ws_buf_free(&b);
}

TEST(read_file_large_and_capped) {
    const size_t size = 100000;
    char path[WS_PATH_MAX];
    char err[WS_ERR_MAX] = "";
    char *data = malloc(size);
    ws_buf_t b;
    size_t i;

    REQUIRE(data != NULL);
    for (i = 0; i < size; i++) {
        data[i] = (char)(i % 251);
    }
    (void)snprintf(path, sizeof path, "%s/big.bin", ws_test_tmpdir());
    if (write_file(path, data, size) != 0) {
        free(data);
        REQUIRE(false);
    }

    /* Several read() chunks, binary content with NUL bytes. */
    ws_buf_init_secret(&b, 0);
    CHECK_INT(ws_read_file(path, size, &b, err, sizeof err), 0);
    CHECK(b.len == size && memcmp(b.data, data, size) == 0);
    ws_buf_free(&b);

    /* The buffer's own cap applies too, and a failed read leaves no partial content. */
    ws_buf_init(&b, 5000);
    errno = 0;
    CHECK_INT(ws_read_file(path, size, &b, err, sizeof err), -1);
    CHECK_INT(errno, EFBIG);
    CHECK_INT(b.len, 0);
    CHECK(!b.oom);
    ws_buf_free(&b);

    ws_buf_init(&b, 0);
    CHECK_INT(ws_read_file(path, size - 1, &b, err, sizeof err), -1);
    CHECK_INT(b.len, 0);
    ws_buf_free(&b);
    free(data);
}

TEST(write_all_and_mkdir_p) {
    char path[WS_PATH_MAX];
    char file[WS_PATH_MAX];
    struct stat st;

    CHECK_INT(ws_write_all(-1, "x", 1), -1);
    CHECK_INT(ws_write_all(-1, "", 0), 0); /* nothing to write */

    (void)snprintf(path, sizeof path, "%s/a/b/c", ws_test_tmpdir());
    CHECK_INT(ws_mkdir_p(path, 0700), 0);
    CHECK(stat(path, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK_INT(st.st_mode & 0777, 0700);
    CHECK_INT(ws_mkdir_p(path, 0700), 0); /* already there */

    (void)snprintf(path, sizeof path, "%s/a/trailing/", ws_test_tmpdir());
    CHECK_INT(ws_mkdir_p(path, 0755), 0);
    CHECK(stat(path, &st) == 0 && S_ISDIR(st.st_mode));

    /* A regular file in the way. */
    (void)snprintf(file, sizeof file, "%s/a/file", ws_test_tmpdir());
    REQUIRE(write_file(file, "x", 1) == 0);
    CHECK_INT(ws_mkdir_p(file, 0700), -1);
    CHECK_INT(errno, ENOTDIR);
    (void)snprintf(path, sizeof path, "%s/a/file/below", ws_test_tmpdir());
    CHECK_INT(ws_mkdir_p(path, 0700), -1);

    CHECK_INT(ws_mkdir_p("", 0700), -1);
    CHECK_INT(ws_mkdir_p(NULL, 0700), -1);
    CHECK_INT(ws_mkdir_p("/", 0700), 0);
}

TEST(random_bytes) {
    uint8_t a[32], b[32];

    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    CHECK_INT(ws_random_bytes(a, sizeof a), 0);
    CHECK_INT(ws_random_bytes(b, sizeof b), 0);
    CHECK(!all_zero(a, sizeof a));
    CHECK(memcmp(a, b, sizeof a) != 0);
    CHECK_INT(ws_random_bytes(a, 0), 0);
    CHECK_INT(ws_random_bytes(NULL, 0), 0);
    CHECK_INT(ws_random_bytes(NULL, 1), -1);
}

/* =================================================================== JSON */

static ws_json_t *parse_ok(const char *text) {
    ws_json_t *v = NULL;
    char err[WS_ERR_MAX] = "";

    if (ws_json_parse(text, strlen(text), &v, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "parsing %s failed: %s", text, err);
        return NULL;
    }
    if (v == NULL) {
        ws_test_failf(__FILE__, __LINE__, "parsing %s returned no value", text);
    }
    return v;
}

/* Whether parsing fails cleanly; `reason` (optional) must be the end of the message. */
static bool parse_fails(const char *text, size_t len, const char *reason) {
    ws_json_t *v = (ws_json_t *)(uintptr_t)1;
    char err[WS_ERR_MAX] = "";
    int rc = ws_json_parse(text, len, &v, err, sizeof err);

    if (rc == 0) {
        ws_json_free(v);
        return false;
    }
    if (v != NULL || strncmp(err, "invalid JSON", 12) != 0) {
        ws_test_failf(__FILE__, __LINE__, "bad failure state, message \"%s\"", err);
        return false;
    }
    if (reason != NULL && !ws_str_has_suffix(err, reason)) {
        ws_test_failf(__FILE__, __LINE__, "message \"%s\" does not end with \"%s\"", err, reason);
        return false;
    }
    return true;
}

/* The text of v as a malloc'd string, or NULL on failure. */
static char *to_text(const ws_json_t *v, bool pretty) {
    ws_buf_t b;

    ws_buf_init(&b, 0);
    if (ws_json_stringify(v, pretty, &b) != 0) {
        ws_buf_free(&b);
        return NULL;
    }
    return ws_buf_steal(&b, NULL);
}

TEST(json_literals) {
    static const char *const nulls[] = {"null", " null", "null ", "\t\r\n null \n"};
    ws_json_t *v;
    bool b = false;
    size_t i;

    for (i = 0; i < ARRAY_LEN(nulls); i++) {
        v = parse_ok(nulls[i]);
        REQUIRE(v != NULL);
        CHECK_INT(ws_json_type(v), WS_JSON_NULL);
        CHECK(ws_json_is_null(v));
        ws_json_free(v);
    }
    v = parse_ok("true");
    REQUIRE(v != NULL);
    CHECK_INT(ws_json_type(v), WS_JSON_BOOL);
    CHECK(!ws_json_is_null(v));
    CHECK_INT(ws_json_as_bool(v, &b), 0);
    CHECK(b);
    ws_json_free(v);

    v = parse_ok(" false ");
    REQUIRE(v != NULL);
    b = true;
    CHECK_INT(ws_json_as_bool(v, &b), 0);
    CHECK(!b);
    ws_json_free(v);

    /* NULL is handled everywhere. */
    CHECK_INT(ws_json_type(NULL), WS_JSON_NULL);
    CHECK(ws_json_is_null(NULL));
    CHECK(ws_json_obj_get(NULL, "a") == NULL);
    CHECK_INT(ws_json_array_len(NULL), 0);
    CHECK(ws_json_array_get(NULL, 0) == NULL);
    CHECK_INT(ws_json_as_bool(NULL, &b), -1);
    ws_json_free(NULL);
}

TEST(json_numbers) {
    static const struct {
        const char *in;
        bool is_int;
        int64_t i;
        double d;
    } cases[] = {
        {"0", true, 0, 0.0},
        {"-0", true, 0, 0.0},
        {"7", true, 7, 7.0},
        {"-123", true, -123, -123.0},
        {"1280", true, 1280, 1280.0},
        {"9223372036854775807", true, INT64_MAX, 9223372036854775807.0},
        {"-9223372036854775808", true, INT64_MIN, -9223372036854775808.0},
        {"9223372036854775808", false, 0, 9223372036854775808.0}, /* beyond int64: kept as a double */
        {"123456789012345678901234567890", false, 0, 123456789012345678901234567890.0},
        {"1.5", false, 0, 1.5},
        {"-0.25", false, 0, -0.25},
        {"0.0", false, 0, 0.0},
        {"1e3", false, 0, 1000.0},
        {"1E3", false, 0, 1000.0},
        {"1e+3", false, 0, 1000.0},
        {"125e-2", false, 0, 1.25},
        {"-1.25E-2", false, 0, -0.0125},
        {"1.7976931348623157e308", false, 0, 1.7976931348623157e308},
        {"5e-324", false, 0, 5e-324},
        {"0e0", false, 0, 0.0},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_json_t *v = parse_ok(cases[i].in);
        int64_t iv = 12345;
        double dv = 12345.0;

        if (v == NULL) {
            continue;
        }
        CHECK_INT(ws_json_type(v), WS_JSON_NUMBER);
        CHECK(v->u.num.is_int == cases[i].is_int);
        CHECK_INT(ws_json_as_f64(v, &dv), 0);
        if (dv != cases[i].d) {
            ws_test_failf(__FILE__, __LINE__, "%s read as %.17g", cases[i].in, dv);
        }
        if (cases[i].is_int) {
            CHECK_INT(ws_json_as_i64(v, &iv), 0);
            CHECK(iv == cases[i].i);
        } else {
            CHECK_INT(ws_json_as_i64(v, &iv), -1); /* a fraction is not silently cut */
            CHECK_INT(iv, 12345);
        }
        ws_json_free(v);
    }
}

TEST(json_invalid_numbers) {
    static const struct {
        const char *in;
        const char *reason;
    } cases[] = {
        {"01", NULL},
        {"-01", NULL},
        {"00", NULL},
        {"-", "invalid number"},
        {"+1", NULL},
        {"1.", "invalid number"},
        {".5", NULL},
        {"-.5", "invalid number"},
        {"1e", "invalid number"},
        {"1e+", "invalid number"},
        {"1e-", "invalid number"},
        {"1.e3", "invalid number"},
        {"0x10", NULL},
        {"1.5.2", NULL},
        {"--1", "invalid number"},
        {"1 2", "unexpected data after the value"},
        {"NaN", NULL},
        {"nan", NULL},
        {"Infinity", NULL},
        {"-Infinity", "invalid number"},
        {"1e999", "number out of range"},
        {"-1e999", "number out of range"},
        {"1_000", NULL},
        {"1,000", NULL},
        {"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "number too long"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        if (!parse_fails(cases[i].in, strlen(cases[i].in), cases[i].reason)) {
            ws_test_failf(__FILE__, __LINE__, "%s: not a clean failure", cases[i].in);
        }
    }
}

TEST(json_strings) {
    static const struct {
        const char *in;
        const char *want;
        size_t want_len;
    } cases[] = {
        {"\"\"", "", 0},
        {"\"hello\"", "hello", 5},
        {"\"with space\"", "with space", 10},
        {"\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", "\"\\/\b\f\n\r\t", 8},
        {"\"\\u0041\\u00e9\\u20AC\"", "A\xc3\xa9\xe2\x82\xac", 6},
        {"\"\\ud83d\\ude00\"", "\xf0\x9f\x98\x80", 4},     /* a surrogate pair */
        {"\"\\uD83D\\uDE00!\"", "\xf0\x9f\x98\x80!", 5},
        {"\"\\udbff\\udfff\"", "\xf4\x8f\xbf\xbf", 4},     /* U+10FFFF */
        {"\"\xc3\xbc \xe4\xb8\xad \xf0\x9f\x98\x80\"", "\xc3\xbc \xe4\xb8\xad \xf0\x9f\x98\x80", 11},
        {"\"\\u007f\x7f\"", "\x7f\x7f", 2},                /* DEL is allowed raw */
        {"\"a\\u0000b\"", "a\0b", 3},
        {"\"\\uffff\"", "\xef\xbf\xbf", 3},
        {"\"<>&'\"", "<>&'", 4},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_json_t *v = parse_ok(cases[i].in);

        if (v == NULL) {
            continue;
        }
        CHECK_INT(ws_json_type(v), WS_JSON_STRING);
        if (v->u.str.len != cases[i].want_len || memcmp(v->u.str.ptr, cases[i].want, cases[i].want_len) != 0) {
            ws_test_failf(__FILE__, __LINE__, "%s decoded wrongly (%zu bytes)", cases[i].in, v->u.str.len);
        }
        CHECK(v->u.str.ptr[v->u.str.len] == '\0');
        ws_json_free(v);
    }
    {
        /* A string with an embedded NUL cannot be handed out as a C string. */
        ws_json_t *v = parse_ok("\"a\\u0000b\"");
        const char *s = "untouched";
        size_t len = 99;
        int64_t n = 0;

        REQUIRE(v != NULL);
        CHECK_INT(ws_json_as_str(v, &s, &len), -1);
        CHECK_STR(s, "untouched");
        ws_json_free(v);

        v = parse_ok("\"plain\"");
        REQUIRE(v != NULL);
        CHECK_INT(ws_json_as_str(v, &s, &len), 0);
        CHECK_STR(s, "plain");
        CHECK_INT(len, 5);
        CHECK_INT(ws_json_as_str(v, &s, NULL), 0);
        CHECK_INT(ws_json_as_i64(v, &n), -1);
        ws_json_free(v);
        CHECK_INT(ws_json_as_str(NULL, &s, NULL), -1);
    }
}

TEST(json_invalid_strings) {
    static const struct {
        const char *in;
        size_t len;
        const char *reason;
    } cases[] = {
        {"\"abc", 4, "unterminated string"},
        {"\"", 1, "unterminated string"},
        {"\"abc\\", 5, NULL},
        {"\"abc\\\"", 6, "unterminated string"},
        {"\"a\nb\"", 5, "control character in string"},
        {"\"a\tb\"", 5, "control character in string"},
        {"\"a\x01" "b\"", 5, "control character in string"},
        {"\"a\0b\"", 5, "control character in string"},
        {"\"\\x41\"", 6, "invalid escape sequence"},
        {"\"\\a\"", 4, "invalid escape sequence"},
        {"\"\\'\"", 4, "invalid escape sequence"},
        {"\"\\0\"", 4, "invalid escape sequence"},
        {"\"\\U0041\"", 8, "invalid escape sequence"},
        {"\"\\u\"", 4, "invalid \\u escape"},
        {"\"\\u12\"", 6, "invalid \\u escape"},
        {"\"\\u12g4\"", 8, "invalid \\u escape"},
        {"\"\\u+123\"", 8, "invalid \\u escape"},
        {"\"\\u 123\"", 8, "invalid \\u escape"},
        {"\"\\u123", 6, NULL},
        {"\"\\ud83d\"", 8, "unpaired surrogate in \\u escape"},
        {"\"\\ude00\"", 8, "unpaired surrogate in \\u escape"},
        {"\"\\ud83d\\u0041\"", 14, "unpaired surrogate in \\u escape"},
        {"\"\\ud83dx\"", 9, "unpaired surrogate in \\u escape"},
        {"\"\\ud83d\\ud83d\"", 14, "unpaired surrogate in \\u escape"},
        {"\"\\ude00\\ud83d\"", 14, "unpaired surrogate in \\u escape"},
        {"\"\xff\"", 3, "invalid UTF-8 in string"},
        {"\"\xc0\x80\"", 4, "invalid UTF-8 in string"},
        {"\"\xed\xa0\x80\"", 5, "invalid UTF-8 in string"},
        {"\"\xe2\x82\"", 4, "invalid UTF-8 in string"},
        {"\"\xf4\x90\x80\x80\"", 6, "invalid UTF-8 in string"},
        {"\"ok\x80\"", 5, "invalid UTF-8 in string"},
        {"'single'", 8, "unexpected character"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        if (!parse_fails(cases[i].in, cases[i].len, cases[i].reason)) {
            ws_test_failf(__FILE__, __LINE__, "case %zu: not a clean failure", i);
        }
    }
}

TEST(json_containers) {
    ws_json_t *v = parse_ok(" { \"a\" : 1 , \"b\" : [ true , null , \"x\" , [ ] , { } ] , \"c\" : { \"d\" : \"e\" } , "
                            "\"\" : -2.5 } ");
    const ws_json_t *a, *b, *c, *item;
    const char *s = NULL;
    int64_t n = 0;
    double d = 0;

    REQUIRE(v != NULL);
    CHECK_INT(ws_json_type(v), WS_JSON_OBJECT);
    CHECK_INT(v->u.obj.len, 4);
    CHECK_STR(v->u.obj.members[0].key, "a"); /* document order */
    CHECK_STR(v->u.obj.members[1].key, "b");
    CHECK_STR(v->u.obj.members[3].key, "");
    CHECK_INT(v->u.obj.members[3].key_len, 0);

    a = ws_json_obj_get(v, "a");
    CHECK_INT(ws_json_as_i64(a, &n), 0);
    CHECK_INT(n, 1);

    b = ws_json_obj_get(v, "b");
    CHECK_INT(ws_json_type(b), WS_JSON_ARRAY);
    CHECK_INT(ws_json_array_len(b), 5);
    CHECK_INT(ws_json_type(ws_json_array_get(b, 0)), WS_JSON_BOOL);
    CHECK(ws_json_is_null(ws_json_array_get(b, 1)));
    CHECK_INT(ws_json_as_str(ws_json_array_get(b, 2), &s, NULL), 0);
    CHECK_STR(s, "x");
    item = ws_json_array_get(b, 3);
    CHECK_INT(ws_json_type(item), WS_JSON_ARRAY);
    CHECK_INT(ws_json_array_len(item), 0);
    item = ws_json_array_get(b, 4);
    CHECK_INT(ws_json_type(item), WS_JSON_OBJECT);
    CHECK(ws_json_array_get(b, 5) == NULL);
    CHECK(ws_json_array_get(b, SIZE_MAX) == NULL);

    c = ws_json_obj_get(v, "c");
    CHECK_STR(ws_json_get_str(c, "d", "?"), "e");
    CHECK_INT(ws_json_as_f64(ws_json_obj_get(v, ""), &d), 0);
    CHECK(d == -2.5);

    /* Lookups on the wrong kind of value. */
    CHECK(ws_json_obj_get(v, "missing") == NULL);
    CHECK(ws_json_obj_get(v, "A") == NULL); /* keys are matched exactly */
    CHECK(ws_json_obj_get(b, "a") == NULL);
    CHECK(ws_json_obj_get(v, NULL) == NULL);
    CHECK_INT(ws_json_array_len(v), 0);
    CHECK(ws_json_array_get(v, 0) == NULL);
    ws_json_free(v);

    v = parse_ok("[]");
    REQUIRE(v != NULL);
    CHECK_INT(ws_json_array_len(v), 0);
    ws_json_free(v);
    v = parse_ok("{}");
    REQUIRE(v != NULL);
    CHECK_INT(v->u.obj.len, 0);
    ws_json_free(v);
    v = parse_ok("[[[[[1]]]],{\"k\":[{\"k\":[]}]}]");
    REQUIRE(v != NULL);
    ws_json_free(v);
}

TEST(json_duplicate_keys_last_wins) {
    ws_json_t *v = parse_ok("{\"a\":1,\"b\":true,\"a\":2,\"a\":\"three\"}");

    REQUIRE(v != NULL);
    CHECK_STR(ws_json_get_str(v, "a", "?"), "three");
    CHECK_INT(ws_json_get_i64(v, "a", -1), -1); /* the earlier values are gone */
    CHECK(ws_json_get_bool(v, "b", false));
    ws_json_free(v);
}

TEST(json_invalid_documents) {
    static const struct {
        const char *in;
        const char *reason;
    } cases[] = {
        {"", "unexpected end of input"},
        {" ", "unexpected end of input"},
        {"\n\t", "unexpected end of input"},
        {"[", NULL},
        {"{", NULL},
        {"]", "unexpected character"},
        {"}", "unexpected character"},
        {",", "unexpected character"},
        {":", "unexpected character"},
        {"[1,]", NULL},
        {"[,1]", NULL},
        {"[1 2]", "expected ',' or ']'"},
        {"[1,,2]", NULL},
        {"[1;2]", "expected ',' or ']'"},
        {"[1,2", NULL},
        {"[1}", "expected ',' or ']'"},
        {"[1]]", "unexpected data after the value"},
        {"{\"a\":1,}", "expected a string key"},
        {"{,}", "expected a string key"},
        {"{a:1}", "expected a string key"},
        {"{1:1}", "expected a string key"},
        {"{\"a\" 1}", "expected ':'"},
        {"{\"a\"}", "expected ':'"},
        {"{\"a\":}", "unexpected character"},
        {"{\"a\":1 \"b\":2}", "expected ',' or '}'"},
        {"{\"a\":1]", "expected ',' or '}'"},
        {"{\"a\":1", NULL},
        {"{\"a\"", NULL},
        {"{\"a\":", NULL},
        {"{\"a\":1}{\"b\":2}", "unexpected data after the value"},
        {"{\"a\":1} x", "unexpected data after the value"},
        {"\"a\" \"b\"", "unexpected data after the value"},
        {"nul", "unexpected character"},
        {"tru", "unexpected character"},
        {"truex", "unexpected data after the value"},
        {"True", "unexpected character"},
        {"NULL", "unexpected character"},
        {"undefined", "unexpected character"},
        {"// comment\n1", "unexpected character"},
        {"/* c */1", "unexpected character"},
        {"1 // c", "unexpected data after the value"},
        {"\xef\xbb\xbf" "1", "unexpected character"}, /* byte order mark */
        {"[1,\x0c" "2]", NULL},                        /* form feed is not JSON white space */
        {"\xc2\xa0" "1", "unexpected character"},      /* nor is U+00A0 */
    };
    size_t i;
    char err[WS_ERR_MAX] = "";
    ws_json_t *v = NULL;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        if (!parse_fails(cases[i].in, strlen(cases[i].in), cases[i].reason)) {
            ws_test_failf(__FILE__, __LINE__, "%s: not a clean failure", cases[i].in);
        }
    }

    /* The message gives the position and never quotes the input. */
    CHECK_INT(ws_json_parse("{\"a\":1} x", 9, &v, err, sizeof err), -1);
    CHECK_STR(err, "invalid JSON at offset 8: unexpected data after the value");
    CHECK_INT(ws_json_parse("{\"token\":\"hunter2-secret\",\"x\":tru}", 34, &v, err, sizeof err), -1);
    CHECK(strstr(err, "hunter2") == NULL);
    CHECK(strncmp(err, "invalid JSON at offset 30: ", 27) == 0);

    /* An embedded NUL outside a string ends nothing: it is an error. */
    CHECK(parse_fails("1\0", 2, "unexpected data after the value"));
    CHECK(parse_fails("\0", 1, "unexpected character"));
    /* Arguments. */
    CHECK_INT(ws_json_parse(NULL, 0, &v, err, sizeof err), -1);
    CHECK_INT(ws_json_parse("1", 1, NULL, err, sizeof err), -1);
    /* The error buffer is optional. */
    CHECK_INT(ws_json_parse("[", 1, &v, NULL, 0), -1);
    CHECK(v == NULL);
}

/* Property: no proper prefix of a document is itself a document. */
TEST(json_every_prefix_fails) {
    static const char doc[] =
        "{\"version\":1,\"source\":\"consumer\",\"private_key\":\"AAAA\",\"n\":[-1.5e3,0,12],\"t\":true,\"f\":false,"
        "\"z\":null,\"u\":\"\\u00e9\\ud83d\\ude00\\n\xc3\xbc\",\"o\":{\"k\":{\"deep\":[[],{}]}}}";
    size_t len = sizeof doc - 1, i, bad = 0;
    ws_json_t *v = NULL;
    char err[WS_ERR_MAX] = "";

    REQUIRE(ws_json_parse(doc, len, &v, err, sizeof err) == 0);
    ws_json_free(v);
    for (i = 0; i < len; i++) {
        char *copy = malloc(i + 1); /* an exact-size copy, so that reading past the end is caught */

        REQUIRE(copy != NULL);
        memcpy(copy, doc, i);
        v = NULL;
        if (ws_json_parse(copy, i, &v, err, sizeof err) == 0) {
            ws_json_free(v);
            bad++;
        }
        free(copy);
    }
    CHECK_INT(bad, 0);
}

static char *nested_doc(size_t depth, char open, char close) {
    char *s = malloc(depth * 2 + 1);

    if (s != NULL) {
        memset(s, open, depth);
        memset(s + depth, close, depth);
        s[depth * 2] = '\0';
    }
    return s;
}

TEST(json_depth_limit) {
    char *ok = nested_doc(WS_JSON_MAX_DEPTH, '[', ']');
    char *deep = nested_doc(WS_JSON_MAX_DEPTH + 1, '[', ']');
    char *huge = nested_doc(100000, '[', ']');
    ws_json_t *v;
    ws_buf_t b;
    int i;

    REQUIRE(ok != NULL && deep != NULL && huge != NULL);
    v = parse_ok(ok);
    if (v != NULL) {
        char *text = to_text(v, false);

        CHECK(text != NULL && strcmp(text, ok) == 0);
        free(text);
        ws_json_free(v);
    }
    CHECK(parse_fails(deep, strlen(deep), "nesting too deep"));
    /* Deep nesting is rejected before it can exhaust the stack. */
    CHECK(parse_fails(huge, strlen(huge), "nesting too deep"));
    free(ok);
    free(deep);
    free(huge);

    /* The same limit for objects. */
    ws_buf_init(&b, 0);
    for (i = 0; i < WS_JSON_MAX_DEPTH; i++) {
        (void)ws_buf_append_str(&b, "{\"k\":");
    }
    (void)ws_buf_append_str(&b, "1");
    for (i = 0; i < WS_JSON_MAX_DEPTH; i++) {
        (void)ws_buf_append_char(&b, '}');
    }
    REQUIRE(!b.oom);
    v = parse_ok(ws_buf_cstr(&b));
    ws_json_free(v);
    ws_buf_reset(&b);
    for (i = 0; i < WS_JSON_MAX_DEPTH + 1; i++) {
        (void)ws_buf_append_str(&b, "{\"k\":");
    }
    (void)ws_buf_append_str(&b, "1");
    for (i = 0; i < WS_JSON_MAX_DEPTH + 1; i++) {
        (void)ws_buf_append_char(&b, '}');
    }
    REQUIRE(!b.oom);
    CHECK(parse_fails(ws_buf_cstr(&b), b.len, "nesting too deep"));
    ws_buf_free(&b);
}

TEST(json_size_and_node_limits) {
    size_t max = WS_JSON_MAX_SIZE;
    char *doc = malloc(max + 2);
    ws_json_t *v = NULL;
    char err[WS_ERR_MAX] = "";
    ws_buf_t b;
    size_t i;

    REQUIRE(doc != NULL);
    /* A string that fills the limit exactly, then one byte more. */
    memset(doc, 'a', max + 1);
    doc[0] = '"';
    doc[max - 1] = '"';
    CHECK_INT(ws_json_parse(doc, max, &v, err, sizeof err), 0);
    if (v != NULL) {
        CHECK_INT(v->u.str.len, max - 2);
        ws_json_free(v);
    }
    doc[max - 1] = 'a';
    doc[max] = '"';
    v = NULL;
    CHECK_INT(ws_json_parse(doc, max + 1, &v, err, sizeof err), -1);
    CHECK_STR(err, "invalid JSON: document is larger than 1048576 bytes");
    CHECK(v == NULL);
    free(doc);

    /* Many small values: the node count is bounded as well. */
    ws_buf_init(&b, 0);
    (void)ws_buf_append_char(&b, '[');
    for (i = 0; i < 60000; i++) {
        (void)ws_buf_append_str(&b, i == 0 ? "0" : ",0");
    }
    (void)ws_buf_append_char(&b, ']');
    REQUIRE(!b.oom);
    CHECK_INT(ws_json_parse(b.data, b.len, &v, err, sizeof err), 0);
    CHECK_INT(ws_json_array_len(v), 60000);
    ws_json_free(v);

    ws_buf_reset(&b);
    (void)ws_buf_append_char(&b, '[');
    for (i = 0; i < 70000; i++) {
        (void)ws_buf_append_str(&b, i == 0 ? "0" : ",0");
    }
    (void)ws_buf_append_char(&b, ']');
    REQUIRE(!b.oom);
    CHECK(parse_fails(b.data, b.len, "too many values"));
    ws_buf_free(&b);
}

TEST(json_lenient_getters) {
    ws_json_t *v = parse_ok("{\"s\":\"text\",\"i\":42,\"f\":1.5,\"t\":true,\"n\":null,\"o\":{},\"a\":[],"
                            "\"nul\":\"a\\u0000b\"}");

    REQUIRE(v != NULL);
    CHECK_STR(ws_json_get_str(v, "s", "def"), "text");
    CHECK_STR(ws_json_get_str(v, "missing", "def"), "def");
    CHECK_STR(ws_json_get_str(v, "i", "def"), "def");
    CHECK_STR(ws_json_get_str(v, "n", "def"), "def");
    CHECK_STR(ws_json_get_str(v, "nul", "def"), "def");
    CHECK(ws_json_get_str(v, "missing", NULL) == NULL);
    CHECK_STR(ws_json_get_str(NULL, "s", "def"), "def");

    CHECK_INT(ws_json_get_i64(v, "i", -1), 42);
    CHECK_INT(ws_json_get_i64(v, "missing", -1), -1);
    CHECK_INT(ws_json_get_i64(v, "f", -1), -1);
    CHECK_INT(ws_json_get_i64(v, "s", -1), -1);
    CHECK_INT(ws_json_get_i64(v, "n", -1), -1);

    CHECK(ws_json_get_bool(v, "t", false));
    CHECK(ws_json_get_bool(v, "missing", true));
    CHECK(!ws_json_get_bool(v, "missing", false));
    CHECK(!ws_json_get_bool(v, "i", false));
    CHECK(ws_json_get_bool(v, "n", true));
    ws_json_free(v);
}

TEST(json_strict_fields) {
    ws_json_t *v = parse_ok("{\"s\":\"text\",\"i\":42,\"f\":1.5,\"t\":true,\"n\":null,\"o\":{\"k\":1},\"a\":[1,2],"
                            "\"nul\":\"a\\u0000b\",\"big\":9223372036854775808}");
    char dst[8];
    int64_t n = 7;
    bool b = true;
    const ws_json_t *sub = NULL;

    REQUIRE(v != NULL);

    /* Present with the right type: 1. */
    CHECK_INT(ws_json_field_str(v, "s", dst, sizeof dst), 1);
    CHECK_STR(dst, "text");
    CHECK_INT(ws_json_field_i64(v, "i", &n), 1);
    CHECK_INT(n, 42);
    b = false;
    CHECK_INT(ws_json_field_bool(v, "t", &b), 1);
    CHECK(b);
    CHECK_INT(ws_json_field_obj(v, "o", &sub), 1);
    CHECK(sub == ws_json_obj_get(v, "o"));
    CHECK_INT(ws_json_field_arr(v, "a", &sub), 1);
    CHECK_INT(ws_json_array_len(sub), 2);

    /* Missing or null: 0, and the destination keeps its value (Go leaves the field alone). */
    REQUIRE(ws_str_copy(dst, sizeof dst, "keep") == 0);
    CHECK_INT(ws_json_field_str(v, "missing", dst, sizeof dst), 0);
    CHECK_STR(dst, "keep");
    CHECK_INT(ws_json_field_str(v, "n", dst, sizeof dst), 0);
    CHECK_STR(dst, "keep");
    n = 7;
    CHECK_INT(ws_json_field_i64(v, "missing", &n), 0);
    CHECK_INT(ws_json_field_i64(v, "n", &n), 0);
    CHECK_INT(n, 7);
    b = true;
    CHECK_INT(ws_json_field_bool(v, "missing", &b), 0);
    CHECK_INT(ws_json_field_bool(v, "n", &b), 0);
    CHECK(b);
    sub = v;
    CHECK_INT(ws_json_field_obj(v, "missing", &sub), 0);
    CHECK_INT(ws_json_field_arr(v, "n", &sub), 0);
    CHECK(sub == v);

    /* Another type: -1 (Go: UnmarshalTypeError). */
    CHECK_INT(ws_json_field_str(v, "i", dst, sizeof dst), -1);
    CHECK_INT(ws_json_field_str(v, "o", dst, sizeof dst), -1);
    CHECK_INT(ws_json_field_i64(v, "s", &n), -1);
    CHECK_INT(ws_json_field_i64(v, "f", &n), -1);
    CHECK_INT(ws_json_field_i64(v, "big", &n), -1);
    CHECK_INT(ws_json_field_i64(v, "t", &n), -1);
    CHECK_INT(ws_json_field_bool(v, "i", &b), -1);
    CHECK_INT(ws_json_field_bool(v, "s", &b), -1);
    CHECK_INT(ws_json_field_obj(v, "a", &sub), -1);
    CHECK_INT(ws_json_field_arr(v, "o", &sub), -1);
    CHECK_INT(ws_json_field_obj(v, "s", &sub), -1);

    /* A string that does not fit, or that hides a NUL, is an error rather than a cut value. */
    CHECK_INT(ws_json_field_str(v, "s", dst, 5), 1);
    CHECK_INT(ws_json_field_str(v, "s", dst, 4), -1);
    CHECK_STR(dst, "");
    CHECK_INT(ws_json_field_str(v, "nul", dst, sizeof dst), -1);
    CHECK_STR(dst, "");

    /* Not an object at all. */
    CHECK_INT(ws_json_field_i64(ws_json_obj_get(v, "a"), "i", &n), 0);
    CHECK_INT(ws_json_field_i64(NULL, "i", &n), 0);
    ws_json_free(v);
}

static const char *const k_built_compact =
    "{\"version\":1,\"name\":\"a\\u003cb\\u003e\\u0026\",\"list\":[1,true,null],\"empty_obj\":{},\"empty_arr\":[],"
    "\"nested\":{\"k\":\"v\"},\"ok\":false,\"none\":null}";

static const char *const k_built_pretty =
    "{\n"
    "  \"version\": 1,\n"
    "  \"name\": \"a\\u003cb\\u003e\\u0026\",\n"
    "  \"list\": [\n"
    "    1,\n"
    "    true,\n"
    "    null\n"
    "  ],\n"
    "  \"empty_obj\": {},\n"
    "  \"empty_arr\": [],\n"
    "  \"nested\": {\n"
    "    \"k\": \"v\"\n"
    "  },\n"
    "  \"ok\": false,\n"
    "  \"none\": null\n"
    "}";

/* The output must be byte-identical to Go's json.Marshal and json.MarshalIndent(v, "", "  "). */
TEST(json_builder_and_writer) {
    ws_json_t *obj = ws_json_new_obj();
    ws_json_t *list = ws_json_new_arr();
    ws_json_t *nested = ws_json_new_obj();
    ws_json_t *again = NULL;
    char err[WS_ERR_MAX] = "";
    char *text;
    int rc = 0;

    REQUIRE(obj != NULL && list != NULL && nested != NULL);
    rc |= ws_json_obj_set_i64(obj, "version", 1);
    rc |= ws_json_obj_set_str(obj, "name", "a<b>&");
    rc |= ws_json_arr_push(list, ws_json_new_i64(1));
    rc |= ws_json_arr_push(list, ws_json_new_bool(true));
    rc |= ws_json_arr_push(list, ws_json_new_null());
    rc |= ws_json_obj_set(obj, "list", list);
    rc |= ws_json_obj_set(obj, "empty_obj", ws_json_new_obj());
    rc |= ws_json_obj_set(obj, "empty_arr", ws_json_new_arr());
    rc |= ws_json_obj_set_str(nested, "k", "v");
    rc |= ws_json_obj_set(obj, "nested", nested);
    rc |= ws_json_obj_set_bool(obj, "ok", false);
    rc |= ws_json_obj_set_null(obj, "none");
    CHECK_INT(rc, 0);

    text = to_text(obj, false);
    CHECK_STR(text, k_built_compact);
    /* What was written parses back to the same document. */
    if (text != NULL && ws_json_parse(text, strlen(text), &again, err, sizeof err) == 0) {
        char *text2 = to_text(again, false);

        CHECK_STR(text2, k_built_compact);
        free(text2);
        ws_json_free(again);
    } else {
        CHECK(false);
    }
    free(text);

    text = to_text(obj, true);
    CHECK_STR(text, k_built_pretty);
    if (text != NULL && ws_json_parse(text, strlen(text), &again, err, sizeof err) == 0) {
        char *text2 = to_text(again, true);

        CHECK_STR(text2, k_built_pretty);
        free(text2);
        ws_json_free(again);
    } else {
        CHECK(false);
    }
    free(text);
    ws_json_free(obj);

    /* Scalars and empty containers at the top level. */
    text = to_text(NULL, false);
    CHECK_STR(text, "null");
    free(text);
    obj = ws_json_new_arr();
    text = to_text(obj, true);
    CHECK_STR(text, "[]");
    free(text);
    ws_json_free(obj);
    obj = ws_json_new_obj();
    text = to_text(obj, true);
    CHECK_STR(text, "{}");
    free(text);
    ws_json_free(obj);
    obj = ws_json_new_str("x");
    text = to_text(obj, true);
    CHECK_STR(text, "\"x\"");
    free(text);
    ws_json_free(obj);
}

TEST(json_builder_ownership) {
    ws_json_t *obj = ws_json_new_obj();
    ws_json_t *arr = ws_json_new_arr();
    ws_json_t *str = ws_json_new_str("scalar");
    char *text;

    REQUIRE(obj != NULL && arr != NULL && str != NULL);

    /* Replacing a member keeps its position and releases the old value. */
    CHECK_INT(ws_json_obj_set_str(obj, "a", "first"), 0);
    CHECK_INT(ws_json_obj_set_i64(obj, "b", 2), 0);
    CHECK_INT(ws_json_obj_set_str(obj, "a", "second"), 0);
    CHECK_INT(obj->u.obj.len, 2);
    text = to_text(obj, false);
    CHECK_STR(text, "{\"a\":\"second\",\"b\":2}");
    free(text);

    /* A failed constructor (NULL) is a failure of the whole expression. */
    CHECK_INT(ws_json_obj_set(obj, "c", NULL), -1);
    CHECK_INT(ws_json_arr_push(arr, NULL), -1);
    CHECK_INT(obj->u.obj.len, 2);
    CHECK_INT(ws_json_array_len(arr), 0);

    /* The value is consumed even when the container is unusable (LeakSanitizer checks this). */
    CHECK_INT(ws_json_obj_set(str, "k", ws_json_new_str("dropped")), -1);
    CHECK_INT(ws_json_arr_push(str, ws_json_new_str("dropped")), -1);
    CHECK_INT(ws_json_obj_set(arr, "k", ws_json_new_i64(1)), -1);
    CHECK_INT(ws_json_arr_push(obj, ws_json_new_i64(1)), -1);
    CHECK_INT(ws_json_obj_set(NULL, "k", ws_json_new_obj()), -1);
    CHECK_INT(ws_json_arr_push(NULL, ws_json_new_arr()), -1);
    CHECK_INT(ws_json_obj_set(obj, NULL, ws_json_new_i64(1)), -1);
    CHECK_INT(ws_json_obj_set_str(str, "k", "v"), -1);

    /* Many members and elements force the containers to grow. */
    {
        int i;
        int rc = 0;

        for (i = 0; i < 300; i++) {
            char key[16];

            (void)snprintf(key, sizeof key, "k%d", i);
            rc |= ws_json_obj_set_i64(obj, key, i);
            rc |= ws_json_arr_push(arr, ws_json_new_i64(i));
        }
        CHECK_INT(rc, 0);
        CHECK_INT(obj->u.obj.len, 302);
        CHECK_INT(ws_json_array_len(arr), 300);
        CHECK_INT(ws_json_get_i64(obj, "k299", -1), 299);
        CHECK_INT(ws_json_get_i64(obj, "k0", -1), 0);
    }

    ws_json_free(obj);
    ws_json_free(arr);
    ws_json_free(str);
}

TEST(json_write_string) {
    static const struct {
        const char *in;
        size_t len;
        const char *want;
    } cases[] = {
        {"", 0, "\"\""},
        {"plain", 5, "\"plain\""},
        {"a\"b\\c/d", 7, "\"a\\\"b\\\\c/d\""},
        {"\b\f\n\r\t", 5, "\"\\b\\f\\n\\r\\t\""},
        {"\x01\x1f", 2, "\"\\u0001\\u001f\""},
        {"a\0b", 3, "\"a\\u0000b\""},
        {"\x7f", 1, "\"\x7f\""},
        {"<script>&", 9, "\"\\u003cscript\\u003e\\u0026\""}, /* Go escapes these by default */
        {"\xc3\xbc\xe4\xb8\xad\xf0\x9f\x98\x80", 9, "\"\xc3\xbc\xe4\xb8\xad\xf0\x9f\x98\x80\""},
        {"\xe2\x80\xa8\xe2\x80\xa9", 6, "\"\\u2028\\u2029\""},
        {"a\xff" "b", 3, "\"a\\ufffdb\""},                   /* Go substitutes U+FFFD */
        {"\xe2\x82", 2, "\"\\ufffd\\ufffd\""},
        {"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", 44, "\"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\""},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_buf_t b;

        ws_buf_init(&b, 0);
        CHECK_INT(ws_json_write_string(&b, cases[i].in, cases[i].len), 0);
        CHECK_STR(ws_buf_cstr(&b), cases[i].want);
        ws_buf_free(&b);
    }
    {
        ws_json_t *v = ws_json_new_strn("a\0b", 3);
        ws_json_t *empty = ws_json_new_str(NULL);
        char *text = to_text(v, false);

        CHECK_STR(text, "\"a\\u0000b\"");
        free(text);
        text = to_text(empty, false);
        CHECK_STR(text, "\"\"");
        free(text);
        ws_json_free(v);
        ws_json_free(empty);
    }
}

TEST(json_write_numbers) {
    static const struct {
        double d;
        const char *want;
    } doubles[] = {
        {1.5, "1.5"}, {0.1, "0.1"}, {-0.25, "-0.25"}, {3.0, "3"}, {1e21, "1e+21"}, {123456.789, "123456.789"},
        {0.30000000000000004, "0.30000000000000004"}, {5e-324, "5e-324"},
    };
    size_t i;
    ws_json_t *v;
    char *text;
    ws_buf_t b;

    v = ws_json_new_i64(INT64_MAX);
    text = to_text(v, false);
    CHECK_STR(text, "9223372036854775807");
    free(text);
    ws_json_free(v);
    v = ws_json_new_i64(INT64_MIN);
    text = to_text(v, false);
    CHECK_STR(text, "-9223372036854775808");
    free(text);
    ws_json_free(v);

    for (i = 0; i < ARRAY_LEN(doubles); i++) {
        ws_json_t *back;

        v = ws_json_new_f64(doubles[i].d);
        text = to_text(v, false);
        CHECK_STR(text, doubles[i].want);
        /* The shortest form reads back as the same double. */
        if (text != NULL && (back = parse_ok(text)) != NULL) {
            CHECK(back->u.num.f64 == doubles[i].d);
            ws_json_free(back);
        }
        free(text);
        ws_json_free(v);
    }

    /* JSON has no NaN or infinity. */
    v = ws_json_new_f64(NAN);
    ws_buf_init(&b, 0);
    CHECK_INT(ws_json_stringify(v, false, &b), -1);
    ws_buf_free(&b);
    ws_json_free(v);
    v = ws_json_new_f64(INFINITY);
    ws_buf_init(&b, 0);
    CHECK_INT(ws_json_stringify(v, true, &b), -1);
    ws_buf_free(&b);
    ws_json_free(v);

    /* Output that does not fit the buffer is an error. */
    v = parse_ok("{\"key\":\"a long enough value\"}");
    ws_buf_init(&b, 8);
    CHECK_INT(ws_json_stringify(v, false, &b), -1);
    ws_buf_free(&b);
    CHECK_INT(ws_json_stringify(v, false, NULL), -1);
    ws_json_free(v);
}

/* Documents in Go's canonical compact form come out exactly as they went in. */
TEST(json_roundtrip_canonical) {
    static const char *const docs[] = {
        "null",
        "true",
        "-17",
        "\"text\"",
        "[]",
        "{}",
        "[1,2.5,\"three\",null,true,false,[],{}]",
        "{\"version\":1,\"source\":\"zerotrust:myteam\",\"private_key\":\"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\","
        "\"device_id\":\"t.0123-4567\",\"token\":\"\",\"account\":{\"id\":\"abc\",\"account_type\":\"team\","
        "\"license\":\"\"},\"config\":{\"client_id\":\"AAAA\",\"peers\":[{\"public_key\":\"x\",\"endpoint\":{\"v4\":"
        "\"162.159.192.1:0\",\"v6\":\"[2606:4700:d0::a29f:c001]:0\",\"host\":\"engage.cloudflareclient.com:2408\","
        "\"ports\":[2408,500,1701,4500]}}],\"interface\":{\"addresses\":{\"v4\":\"172.16.0.2\",\"v6\":"
        "\"2606:4700:110:8f77:1ca9:6f7e:b0b3:1a2b\"}}},\"created_at\":\"2026-11-29T12:00:00Z\"}",
        "{\"peers\":null,\"unicode\":\"\xc3\xbc\xe4\xb8\xad\",\"esc\":\"\\\"\\\\\\n\\u003c\\u2028\"}",
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(docs); i++) {
        ws_json_t *v = parse_ok(docs[i]);
        char *text, *pretty;
        ws_json_t *again;

        if (v == NULL) {
            continue;
        }
        text = to_text(v, false);
        CHECK_STR(text, docs[i]);
        /* Pretty output is the same document. */
        pretty = to_text(v, true);
        if (pretty != NULL && (again = parse_ok(pretty)) != NULL) {
            char *text2 = to_text(again, false);

            CHECK_STR(text2, docs[i]);
            free(text2);
            ws_json_free(again);
        } else {
            CHECK(pretty != NULL);
        }
        free(pretty);
        free(text);
        ws_json_free(v);
    }
}

/*
 * Robustness: randomly damaged documents never crash, leak or read out of
 * bounds (the sanitizers watch), and whatever is accepted can be written
 * and read again.
 */
TEST(json_mutation_fuzz) {
    static const char *const corpus[] = {
        "{\"version\":1,\"source\":\"consumer\",\"private_key\":\"AAAA\",\"config\":{\"peers\":[{\"public_key\":\"x\","
        "\"endpoint\":{\"v4\":\"162.159.192.1:0\",\"v6\":\"[2606:4700:d0::a29f:c001]:0\",\"ports\":[2408,500,1701,4500]}}],"
        "\"interface\":{\"addresses\":{\"v4\":\"172.16.0.2\",\"v6\":\"2606:4700:110::1\"}}}}",
        "[-1.5e3,0,12,9223372036854775807,1E-2,true,false,null,\"\\u00e9\\ud83d\\ude00\\n\\t\\\\\"]",
        "{\"errors\":[{\"code\":1000,\"message\":\"Invalid \\\"token\\\"\"}],\"success\":false,\"result\":null}",
        "\"just a string with \xc3\xbc and \xf0\x9f\x98\x80\"",
        " [ [ [ ] ] , { \"a\" : { } } ] ",
    };
    static const unsigned char interesting[] = {'"', '\\', '{', '}', '[', ']', ',', ':', '0', '1', '9', 'e', 'E', '.',
                                                '+', '-', 'u', 't', 'f', 'n', ' ', '\t', '\n', 0x00, 0x1f, 0x7f, 0x80,
                                                0xc3, 0xed, 0xa0, 0xf0, 0xff, 'd', '8', 'D'};
    int iter;
    size_t accepted = 0, unstable = 0;

    rnd_seed(0x5eed0005);
    for (iter = 0; iter < 30000; iter++) {
        const char *base = corpus[rnd_below((uint32_t)ARRAY_LEN(corpus))];
        size_t len = strlen(base);
        size_t cap = len + 8;
        char *doc = malloc(cap);
        uint32_t edits = 1 + rnd_below(3), e;
        ws_json_t *v = NULL;
        char err[WS_ERR_MAX];

        REQUIRE(doc != NULL);
        memcpy(doc, base, len);
        for (e = 0; e < edits && len > 0; e++) {
            size_t pos = rnd_below((uint32_t)len);
            unsigned char byte = rnd_below(4) == 0 ? (unsigned char)rnd_below(256)
                                                   : interesting[rnd_below((uint32_t)ARRAY_LEN(interesting))];

            switch (rnd_below(4)) {
            case 0: /* replace */
                doc[pos] = (char)byte;
                break;
            case 1: /* delete */
                memmove(doc + pos, doc + pos + 1, len - pos - 1);
                len--;
                break;
            case 2: /* insert */
                if (len < cap) {
                    memmove(doc + pos + 1, doc + pos, len - pos);
                    doc[pos] = (char)byte;
                    len++;
                }
                break;
            default: /* truncate */
                len = pos;
                break;
            }
        }
        {
            /* An exact-size copy puts the end of the input next to an ASan red zone. */
            char *exact = malloc(len == 0 ? 1 : len);

            REQUIRE(exact != NULL);
            memcpy(exact, doc, len);
            if (ws_json_parse(exact, len, &v, err, sizeof err) == 0) {
                char *text = to_text(v, false);
                ws_json_t *again = NULL;

                accepted++;
                if (text == NULL || ws_json_parse(text, strlen(text), &again, err, sizeof err) != 0) {
                    unstable++;
                } else {
                    /* Written text is a fixed point: "-0.0" becomes "-0" once, then stays what it is. */
                    char *text2 = to_text(again, false);
                    ws_json_t *third = NULL;

                    if (text2 == NULL || ws_json_parse(text2, strlen(text2), &third, err, sizeof err) != 0) {
                        unstable++;
                    } else {
                        char *text3 = to_text(third, false);

                        if (text3 == NULL || strcmp(text2, text3) != 0) {
                            unstable++;
                        }
                        free(text3);
                        ws_json_free(third);
                    }
                    free(text2);
                    ws_json_free(again);
                }
                free(text);
                ws_json_free(v);
            } else if (v != NULL) {
                unstable++;
            }
            free(exact);
        }
        free(doc);
    }
    CHECK_INT(unstable, 0);
    CHECK(accepted > 100);     /* the mutations are not all fatal ... */
    CHECK(accepted < 29000);   /* ... and most of them are detected */
}

/* The reference for the double writer: the first "%.*g" precision (1..17) that reads back exactly. */
static void shortest_g_reference(double d, char *out, size_t cap) {
    int prec;

    for (prec = 1; prec <= 17; prec++) {
        double back;

        (void)snprintf(out, cap, "%.*g", prec, d);
        back = strtod(out, NULL);
        if (memcmp(&back, &d, sizeof d) == 0) {
            return;
        }
    }
}

/*
 * The writer finds the shortest precision with one or two formatting
 * rounds instead of up to 17. Its output must stay byte-for-byte that of
 * the exhaustive search: normal values of every magnitude, values with
 * 15/16/17 significant digits, powers of ten (where "%g" switches to an
 * exponent), subnormals and pseudo-random bit patterns.
 */
TEST(json_write_double_matches_exhaustive_search) {
    static const double fixed[] = {
        0.0, -0.0, 1.0, -1.0, 0.1, 0.2, 0.3, 1e10, 1e15, 1e16, 1e17, 1e21, 1e22, 1e-5, 1e-4, 123456789012345.0,
        1234567890123456.0, 12345678901234567.0, 0.1 + 0.2, 1.0 / 3.0, 2.0 / 3.0, 3.141592653589793,
        2.718281828459045, 1.7976931348623157e308, 2.2250738585072014e-308, 2.2250738585072009e-308,
        4.9406564584124654e-324, 1e-320, 9007199254740993.0, 5e-324, 123.456, 9.999999999999999e22,
    };
    uint64_t x = 0x9e3779b97f4a7c15ULL;
    size_t i;

    for (i = 0; i < ARRAY_LEN(fixed) + 20000; i++) {
        double d;
        char want[64];
        char *text;
        ws_json_t *v;

        if (i < ARRAY_LEN(fixed)) {
            d = fixed[i];
        } else {
            uint64_t bits;

            x ^= x << 13; /* xorshift64 */
            x ^= x >> 7;
            x ^= x << 17;
            bits = x;
            memcpy(&d, &bits, sizeof d);
            if (!isfinite(d)) {
                continue;
            }
        }
        shortest_g_reference(d, want, sizeof want);
        v = ws_json_new_f64(d);
        REQUIRE(v != NULL);
        text = to_text(v, false);
        if (text == NULL || strcmp(text, want) != 0) {
            ws_test_failf(__FILE__, __LINE__, "double %a: got \"%s\", want \"%s\"", d, text ? text : "(null)", want);
            free(text);
            ws_json_free(v);
            break;
        }
        free(text);
        ws_json_free(v);
    }
}
