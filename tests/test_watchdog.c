/*
 * test_watchdog.c - tests for src/watchdog.c: the monitor, the repair plan
 * and the params planning helpers (Go: internal/app/watchdog_test.go and
 * params_test.go).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ws_cfapi.h"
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

#define SEC INT64_C(1000000000)
#define MS INT64_C(1000000)
#define T0 (INT64_C(1795953600) * SEC) /* 2026-11-29T12:00:00Z */

#define GRACE ((int64_t)WS_HANDSHAKE_GRACE_SEC * SEC)
#define MAX_AGE ((int64_t)WS_HANDSHAKE_MAX_AGE_SEC * SEC)
#define PROBE_INTERVAL ((int64_t)WS_PROBE_INTERVAL_SEC * SEC)
#define CHECK_INTERVAL ((int64_t)WS_CHECK_INTERVAL_SEC * SEC)

/* ------------------------------------------------------------------ probes */

typedef struct probe_rec {
    int calls;
    int fail; /* 1: fail with "timeout" */
} probe_rec_t;

static int probe_fn(void *ctx, char *err, size_t err_cap) {
    probe_rec_t *r = ctx;

    r->calls++;
    if (r->fail) {
        return ws_err_set(err, err_cap, "timeout");
    }
    return 0;
}

static ws_verdict_t check(ws_monitor_t *m, int64_t now, int64_t applied, int64_t hs, probe_rec_t *r) {
    char reason[256];

    return ws_monitor_check(m, now, applied, hs, probe_fn, r, reason, sizeof reason);
}

/* ---------------------------------------------------------------- monitor */

TEST(check_waits_during_grace) {
    ws_monitor_t m = {0};
    probe_rec_t must_not = {0, 0};

    CHECK_INT(check(&m, T0 + GRACE - SEC, T0, 0, &must_not), WS_VERDICT_WAIT);
    CHECK_INT(must_not.calls, 0);
}

/* Regression: the handshake can complete before apply returns. */
TEST(check_handshake_right_after_apply_is_fresh) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0};
    char reason[256] = "x";

    CHECK_INT(ws_monitor_check(&m, T0 + GRACE, T0, T0 + MS, probe_fn, &ok, reason, sizeof reason),
              WS_VERDICT_HEALTHY);
    CHECK_STR(reason, "");
    CHECK(m.healthy);
}

/* Regression: after switching endpoints, an old handshake must not count. */
TEST(check_ignores_handshake_before_reconfiguration) {
    ws_monitor_t m = {0};
    probe_rec_t must_not = {0, 0};
    int64_t applied = T0 + 60 * SEC;
    char reason[256];

    CHECK_INT(ws_monitor_check(&m, applied + GRACE, applied, T0, probe_fn, &must_not, reason, sizeof reason),
              WS_VERDICT_UNHEALTHY);
    CHECK_STR(reason, "no handshake since reconfiguration");
    CHECK_INT(must_not.calls, 0);
}

TEST(check_stale_handshake) {
    ws_monitor_t m = {0};
    probe_rec_t must_not = {0, 0};
    int64_t now = T0 + 3600 * SEC;
    char reason[256];

    m.healthy = true;
    CHECK_INT(ws_monitor_check(&m, now, T0, now - MAX_AGE, probe_fn, &must_not, reason, sizeof reason),
              WS_VERDICT_UNHEALTHY);
    CHECK(!m.healthy);
    CHECK_STR(reason, "no recent handshake");
    CHECK_INT(must_not.calls, 0);
}

TEST(check_no_handshake_at_all) {
    ws_monitor_t m = {0};
    probe_rec_t must_not = {0, 0};
    char reason[256];

    CHECK_INT(ws_monitor_check(&m, T0 + GRACE, T0, 0, probe_fn, &must_not, reason, sizeof reason),
              WS_VERDICT_UNHEALTHY);
    CHECK_STR(reason, "no recent handshake");
    CHECK_INT(must_not.calls, 0);
}

/* Regression: a deleted registration keeps handshaking while carrying no data. One failure is tolerated. */
TEST(check_probe_failure_tolerated_once) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0}, bad = {0, 1};
    int64_t now = T0 + GRACE;
    char reason[256];

    REQUIRE(check(&m, now, T0, now, &ok) == WS_VERDICT_HEALTHY);
    now += PROBE_INTERVAL;
    CHECK_INT(ws_monitor_check(&m, now, T0, now, probe_fn, &bad, reason, sizeof reason), WS_VERDICT_TOLERATE);
    CHECK_STR(reason, "timeout");
    CHECK_INT(m.last_probe_ns, 0);
    now += CHECK_INTERVAL; /* re-probed on the next tick, not after the probe interval */
    CHECK_INT(ws_monitor_check(&m, now, T0, now, probe_fn, &bad, reason, sizeof reason), WS_VERDICT_UNHEALTHY);
    CHECK_STR(reason, "probe failed: timeout");
    CHECK_INT(bad.calls, 2);
}

TEST(check_tolerance_resets_after_success) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0}, bad = {0, 1};
    int64_t now = T0 + GRACE;
    int i;

    (void)check(&m, now, T0, now, &ok);
    for (i = 0; i < 3; i++) {
        now += PROBE_INTERVAL;
        CHECK_INT(check(&m, now, T0, now, &bad), WS_VERDICT_TOLERATE);
        now += CHECK_INTERVAL;
        CHECK_INT(check(&m, now, T0, now, &ok), WS_VERDICT_HEALTHY);
    }
}

TEST(check_probe_rate_limited_while_healthy) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0}, must_not = {0, 0};
    int64_t now = T0 + GRACE;

    (void)check(&m, now, T0, now, &ok);
    CHECK_INT(check(&m, now + PROBE_INTERVAL - SEC, T0, now, &must_not), WS_VERDICT_HEALTHY);
    CHECK_INT(must_not.calls, 0);
    CHECK_INT(m.last_probe_ns, now);
}

TEST(unhealthy_never_tolerates) {
    ws_monitor_t m = {0}; /* starts unhealthy */
    probe_rec_t bad = {0, 1};
    int64_t now = T0 + GRACE;

    CHECK_INT(check(&m, now, T0, now, &bad), WS_VERDICT_UNHEALTHY);
}

/* Turning unhealthy from healthy restarts the repair cycle; staying unhealthy keeps the stage. */
TEST(check_stage_reset_only_when_was_healthy) {
    ws_monitor_t m = {0};
    probe_rec_t bad = {0, 1};
    int64_t now = T0 + GRACE;

    m.stage = 3;
    CHECK_INT(check(&m, now, T0, now, &bad), WS_VERDICT_UNHEALTHY);
    CHECK_INT(m.stage, 3);
    m.healthy = true;
    m.tolerated = true;
    CHECK_INT(check(&m, now, T0, 0, &bad), WS_VERDICT_UNHEALTHY);
    CHECK_INT(m.stage, 0);
    CHECK(!m.tolerated);
}

/* Extreme clock values must not overflow (the sanitizer would abort). */
TEST(check_extreme_times) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0};

    CHECK_INT(check(&m, INT64_MAX, INT64_MIN, 1, &ok), WS_VERDICT_UNHEALTHY);
    CHECK_INT(check(&m, INT64_MIN, INT64_MAX, 1, &ok), WS_VERDICT_WAIT);
    m.healthy = true;
    m.last_probe_ns = INT64_MIN;
    CHECK_INT(check(&m, INT64_MAX - 1, INT64_MAX - GRACE - 1, INT64_MAX - 2, &ok), WS_VERDICT_HEALTHY);
    CHECK_INT(ok.calls, 1);
}

/* A small deterministic generator for the property tests (Go: testing/quick). */
static uint64_t rng_next(uint64_t *s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return *s;
}

/*
 * Property: check never calls the probe during the grace period and
 * returns unhealthy without probing when the handshake is stale.
 */
TEST(check_properties) {
    uint64_t seed = 0x9e3779b97f4a7c15u;
    int i;

    for (i = 0; i < 10000; i++) {
        ws_monitor_t m;
        probe_rec_t r = {0, 0};
        uint64_t x = rng_next(&seed);
        int64_t now = T0 + 3600 * SEC;
        int64_t since_apply = (int64_t)(x & 0xffff), hs_age = (int64_t)((x >> 16) & 0xffff);
        int64_t applied = now - since_apply * SEC, hs = now - hs_age * SEC;
        ws_verdict_t v;
        bool ok;

        memset(&m, 0, sizeof m);
        m.healthy = (x >> 32) & 1;
        m.tolerated = (x >> 33) & 1;
        v = check(&m, now, applied, hs, &r);
        if (now - applied < GRACE) {
            ok = v == WS_VERDICT_WAIT && r.calls == 0;
        } else if (now - hs >= MAX_AGE) {
            ok = v == WS_VERDICT_UNHEALTHY && r.calls == 0 && !m.healthy;
        } else {
            ok = v != WS_VERDICT_WAIT;
        }
        if (!ok) {
            ws_test_failf(__FILE__, __LINE__, "property violated: since_apply=%lld hs_age=%lld verdict=%d",
                          (long long)since_apply, (long long)hs_age, (int)v);
            return;
        }
    }
}

/* ------------------------------------------------------------ repair plan */

TEST(plan_step) {
    static const struct {
        int stage;
        size_t n;
        ws_repair_step_t want;
    } cases[] = {
        {0, 8, WS_STEP_CHECK_REGISTRATION},
        {1, 8, WS_STEP_ROTATE_ENDPOINT},
        {7, 8, WS_STEP_ROTATE_ENDPOINT},
        {8, 8, WS_STEP_REBUILD},
        {9, 8, WS_STEP_EXIT},
        {0, 1, WS_STEP_CHECK_REGISTRATION}, /* fixed endpoint: no rotation */
        {1, 1, WS_STEP_REBUILD},
        {2, 1, WS_STEP_EXIT},
        {-5, 4, WS_STEP_CHECK_REGISTRATION},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_repair_step_t got = ws_plan_step(cases[i].stage, cases[i].n);

        if (got != cases[i].want) {
            ws_test_failf(__FILE__, __LINE__, "plan_step(%d, %zu) = %s, want %s", cases[i].stage, cases[i].n,
                          ws_repair_step_str(got), ws_repair_step_str(cases[i].want));
        }
    }
}

TEST(repair_step_str) {
    CHECK_STR(ws_repair_step_str(WS_STEP_CHECK_REGISTRATION), "check registration");
    CHECK_STR(ws_repair_step_str(WS_STEP_ROTATE_ENDPOINT), "rotate endpoint");
    CHECK_STR(ws_repair_step_str(WS_STEP_REBUILD), "rebuild");
    CHECK_STR(ws_repair_step_str(WS_STEP_EXIT), "exit");
}

/* Property: a full cycle checks the registration, rotates through every other endpoint once, rebuilds, exits. */
TEST(repair_cycle_property) {
    size_t n;

    for (n = 1; n <= 16; n++) {
        ws_monitor_t m = {0};
        int counts[4] = {0, 0, 0, 0};
        ws_repair_step_t first = WS_STEP_EXIT, last = WS_STEP_CHECK_REGISTRATION;
        size_t i;

        for (i = 0; i < n + 2; i++) {
            ws_repair_step_t s = ws_monitor_next_step(&m, n);

            counts[s]++;
            if (i == 0) {
                first = s;
            }
            last = s;
        }
        if (first != WS_STEP_CHECK_REGISTRATION || counts[WS_STEP_ROTATE_ENDPOINT] != (int)n - 1 ||
            counts[WS_STEP_REBUILD] != 1 || last != WS_STEP_EXIT) {
            ws_test_failf(__FILE__, __LINE__, "bad cycle for n=%zu", n);
        }
    }
}

/* A new failure after recovery starts the cycle from the registration check. */
TEST(stage_resets_after_recovery) {
    ws_monitor_t m = {0};
    probe_rec_t ok = {0, 0}, bad = {0, 1};
    int64_t now = T0 + GRACE;

    (void)check(&m, now, T0, now, &bad);
    (void)ws_monitor_next_step(&m, 4);
    (void)ws_monitor_next_step(&m, 4);
    CHECK_INT(m.stage, 2);
    (void)check(&m, now, T0, now, &ok);
    CHECK_INT(m.stage, 0);
}

/* ------------------------------------------------------------------ params */

static void sample_endpoint(ws_cf_endpoint_t *ep) {
    static const int ports[] = {2408, 500, 1701, 4500};

    memset(ep, 0, sizeof *ep);
    (void)ws_str_copy(ep->v4, sizeof ep->v4, "162.159.192.7:0");
    (void)ws_str_copy(ep->v6, sizeof ep->v6, "[2606:4700:d0::a29f:c007]:0");
    memcpy(ep->ports, ports, sizeof ports);
    ep->port_count = ARRAY_LEN(ports);
}

static const char *ep_str(const ws_endpoint_t *ep, char buf[WS_ENDPOINT_STR_MAX]) {
    if (ws_endpoint_format(ep, buf, WS_ENDPOINT_STR_MAX) != 0) {
        (void)ws_str_copy(buf, WS_ENDPOINT_STR_MAX, "invalid");
    }
    return buf;
}

TEST(endpoint_candidates_order) {
    static const char *const want[] = {
        "162.159.192.7:2408", "[2606:4700:d0::a29f:c007]:2408",
        "162.159.192.7:500",  "[2606:4700:d0::a29f:c007]:500",
        "162.159.192.7:1701", "[2606:4700:d0::a29f:c007]:1701",
        "162.159.192.7:4500", "[2606:4700:d0::a29f:c007]:4500",
    };
    ws_cf_endpoint_t ep;
    ws_endpoint_t out[WS_MAX_ENDPOINTS];
    char buf[WS_ENDPOINT_STR_MAX], err[256];
    size_t n = 99, i;

    sample_endpoint(&ep);
    REQUIRE(ws_endpoint_candidates(&ep, WS_ENDPOINT_AUTO, NULL, true, true, out, &n, err, sizeof err) == 0);
    REQUIRE(n == 8);
    for (i = 0; i < ARRAY_LEN(want); i++) {
        CHECK_STR(ep_str(&out[i], buf), want[i]);
    }
}

TEST(endpoint_candidates_modes) {
    static const struct {
        ws_endpoint_mode_t mode;
        const char *fixed;
        bool v4, v6;
        size_t n;
        const char *first;
    } cases[] = {
        {WS_ENDPOINT_AUTO, NULL, true, false, 4, "162.159.192.7:2408"},
        {WS_ENDPOINT_AUTO, NULL, false, true, 4, "[2606:4700:d0::a29f:c007]:2408"},
        {WS_ENDPOINT_AUTO, NULL, false, false, 4, "162.159.192.7:2408"}, /* no route info: assume v4 */
        {WS_ENDPOINT_V6, NULL, true, true, 4, "[2606:4700:d0::a29f:c007]:2408"},
        {WS_ENDPOINT_V4, NULL, false, true, 4, "162.159.192.7:2408"},
        {WS_ENDPOINT_FIXED, "162.159.192.1:500", true, true, 1, "162.159.192.1:500"},
    };
    ws_cf_endpoint_t ep;
    size_t i;

    sample_endpoint(&ep);
    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_endpoint_t out[WS_MAX_ENDPOINTS], fixed;
        char buf[WS_ENDPOINT_STR_MAX], err[256];
        size_t n = 0;

        memset(&fixed, 0, sizeof fixed);
        if (cases[i].fixed != NULL) {
            REQUIRE(ws_endpoint_parse(cases[i].fixed, &fixed) == 0);
        }
        if (ws_endpoint_candidates(&ep, cases[i].mode, &fixed, cases[i].v4, cases[i].v6, out, &n, err, sizeof err) !=
            0) {
            ws_test_failf(__FILE__, __LINE__, "case %zu: %s", i, err);
            continue;
        }
        if (n != cases[i].n || strcmp(ep_str(&out[0], buf), cases[i].first) != 0) {
            ws_test_failf(__FILE__, __LINE__, "case %zu: n=%zu first=%s", i, n, buf);
        }
    }
}

TEST(endpoint_candidates_no_address) {
    ws_cf_endpoint_t ep;
    ws_endpoint_t out[WS_MAX_ENDPOINTS];
    char err[256];
    size_t n = 7;

    memset(&ep, 0, sizeof ep);
    (void)ws_str_copy(ep.v4, sizeof ep.v4, "162.159.192.7:0");
    CHECK(ws_endpoint_candidates(&ep, WS_ENDPOINT_V6, NULL, true, true, out, &n, err, sizeof err) != 0);
    CHECK_STR(err, "no usable endpoint for WARP_ENDPOINT=v6");
    CHECK_INT(n, 0);
}

/* No ports in the registration: the default port list is used. */
TEST(endpoint_candidates_default_ports) {
    ws_cf_endpoint_t ep;
    ws_endpoint_t out[WS_MAX_ENDPOINTS];
    char buf[WS_ENDPOINT_STR_MAX], err[256];
    size_t n = 0, i;

    sample_endpoint(&ep);
    ep.port_count = 0;
    REQUIRE(ws_endpoint_candidates(&ep, WS_ENDPOINT_V4, NULL, false, false, out, &n, err, sizeof err) == 0);
    REQUIRE(n == WS_CF_DEFAULT_PORT_COUNT);
    for (i = 0; i < n; i++) {
        CHECK_INT(out[i].port, ws_cf_default_ports[i]);
    }
    CHECK_STR(ep_str(&out[0], buf), "162.159.192.7:2408");
}

/* Property: candidates are unique and number ports x families. */
TEST(endpoint_candidates_property) {
    uint64_t seed = 0x2545f4914f6cdd1du;
    int round;

    for (round = 0; round < 2000; round++) {
        ws_cf_endpoint_t ep;
        ws_endpoint_t out[WS_MAX_ENDPOINTS];
        int plist[WS_CF_MAX_PORTS];
        char err[256];
        uint64_t x = rng_next(&seed);
        bool v4 = x & 1, v6 = (x >> 1) & 1;
        size_t want_ports, fams, n = 0, i, j, k;

        sample_endpoint(&ep);
        ep.port_count = 0;
        k = (size_t)((x >> 2) % (WS_CF_MAX_PORTS + 1));
        for (i = 0; i < k; i++) {
            int p = (int)(rng_next(&seed) % 65536);
            bool dup = false;

            for (j = 0; j < ep.port_count; j++) {
                dup = dup || ep.ports[j] == p;
            }
            if (p != 0 && !dup) {
                ep.ports[ep.port_count++] = p;
            }
        }
        if (ws_endpoint_candidates(&ep, WS_ENDPOINT_AUTO, NULL, v4, v6, out, &n, err, sizeof err) != 0) {
            ws_test_failf(__FILE__, __LINE__, "round %d: %s", round, err);
            return;
        }
        want_ports = ws_cf_endpoint_port_list(&ep, plist);
        fams = (size_t)v4 + (size_t)v6;
        if (fams == 0) {
            fams = 1;
        }
        if (n != want_ports * fams) {
            ws_test_failf(__FILE__, __LINE__, "round %d: %zu candidates, want %zu", round, n, want_ports * fams);
            return;
        }
        for (i = 0; i < n; i++) {
            for (j = i + 1; j < n; j++) {
                if (ws_endpoint_equal(&out[i], &out[j])) {
                    ws_test_failf(__FILE__, __LINE__, "round %d: duplicate candidate %zu/%zu", round, i, j);
                    return;
                }
            }
        }
    }
}

TEST(default_dns) {
    static const struct {
        bool v4, v6;
        size_t n;
    } cases[] = {{true, true, 4}, {true, false, 2}, {false, true, 2}, {false, false, 0}};
    size_t i, j;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_ip_t out[4];
        size_t n = ws_default_dns(cases[i].v4, cases[i].v6, out);

        CHECK_INT(n, cases[i].n);
        for (j = 0; j < n; j++) {
            if ((ws_ip_is_v4(&out[j]) && !cases[i].v4) || (ws_ip_is_v6(&out[j]) && !cases[i].v6)) {
                ws_test_failf(__FILE__, __LINE__, "case %zu: resolver of a disabled family", i);
            }
        }
    }
    {
        ws_ip_t out[4];
        char buf[WS_IP_STR_MAX];

        REQUIRE(ws_default_dns(true, true, out) == 4);
        (void)ws_ip_format(&out[0], buf, sizeof buf);
        CHECK_STR(buf, "1.1.1.1");
        (void)ws_ip_format(&out[1], buf, sizeof buf);
        CHECK_STR(buf, "1.0.0.1");
        (void)ws_ip_format(&out[2], buf, sizeof buf);
        CHECK_STR(buf, "2606:4700:4700::1111");
        (void)ws_ip_format(&out[3], buf, sizeof buf);
        CHECK_STR(buf, "2606:4700:4700::1001");
    }
}

TEST(pick_udp_listen_prefers_ipv4) {
    ws_ip_t local[2], got;
    char buf[WS_IP_STR_MAX];

    REQUIRE(ws_ip_parse("fd00::2", &local[0]) == 0);
    REQUIRE(ws_ip_parse("172.18.0.2", &local[1]) == 0);
    got = ws_pick_udp_listen(local, 2);
    (void)ws_ip_format(&got, buf, sizeof buf);
    CHECK_STR(buf, "172.18.0.2");
    got = ws_pick_udp_listen(local, 1);
    (void)ws_ip_format(&got, buf, sizeof buf);
    CHECK_STR(buf, "fd00::2");
    got = ws_pick_udp_listen(NULL, 0);
    CHECK(!ws_ip_is_valid(&got));
}

TEST(domain_type) {
    static const struct {
        bool v4, v6;
        const char *want;
    } cases[] = {{true, true, "unspec"}, {true, false, "ipv4"}, {false, true, "ipv6"}, {false, false, "ipv4"}};
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_net_params_t p;

        memset(&p, 0, sizeof p);
        p.egress_v4 = cases[i].v4;
        p.egress_v6 = cases[i].v6;
        CHECK_STR(ws_domain_type(&p), cases[i].want);
    }
}
