/*
 * test_config.c - tests for src/config.c.
 *
 * Every test of the Go version's internal/config/config_test.go is ported
 * here under the same name (go_...), followed by tests for the rest of the
 * validation rules.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ws_config.h"
#include "ws_util.h"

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

/* Every variable the configuration reads. */
static const char *const k_env_keys[] = {
    "WARP_MODE",       "WARP_LICENSE",     "ZT_TEAM",        "ZT_CLIENT_ID",   "ZT_CLIENT_ID_FILE",
    "ZT_CLIENT_SECRET", "ZT_CLIENT_SECRET_FILE", "ZT_JWT",   "ZT_JWT_FILE",    "WARP_EGRESS",
    "WARP_ENDPOINT",   "WARP_MTU",         "WARP_RESERVED",  "WARP_DNS",       "SOCKS_PORT",
    "UDP_PORT_COUNT",  "UDP_PORT_LAST",    "SOCKS_UDP_ADDR",   "SOCKS_USER",     "SOCKS_USER_FILE", "SOCKS_PASS",
    "SOCKS_PASS_FILE", "SOCKS_WORKERS",    "DATA_DIR",       "HEV_BIN",        "LOG_LEVEL",
};

/* Each test starts from an empty environment (Go: t.Setenv is undone after the test). */
static void clear_env(void) {
    size_t i;

    for (i = 0; i < ARRAY_LEN(k_env_keys); i++) {
        (void)unsetenv(k_env_keys[i]);
    }
}

static void set(const char *key, const char *value) {
    if (setenv(key, value, 1) != 0) {
        ws_test_failf(__FILE__, __LINE__, "setenv %s failed", key);
    }
}

/* The configuration is about 17 KiB, so one static instance serves all tests. */
static ws_config_t g_cfg;
static char g_err[WS_CONFIG_ERR_MAX];

static int load(void) {
    g_err[0] = '\0';
    return ws_config_load(&g_cfg, g_err, sizeof g_err);
}

/* Loads and expects exactly this error text. */
static void expect_error(const char *file, int line, const char *want) {
    if (load() == 0) {
        ws_test_failf(file, line, "configuration accepted, want error \"%s\"", want);
        return;
    }
    if (strcmp(g_err, want) != 0) {
        ws_test_failf(file, line, "error is \"%s\", want \"%s\"", g_err, want);
    }
}
#define EXPECT_ERROR(want) expect_error(__FILE__, __LINE__, (want))

static void expect_ok(const char *file, int line) {
    if (load() != 0) {
        ws_test_failf(file, line, "configuration rejected: %s", g_err);
    }
}
#define EXPECT_OK() expect_ok(__FILE__, __LINE__)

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

/* A malloc'd string of n copies of c. */
static char *repeat(char c, size_t n) {
    char *s = malloc(n + 1);

    if (s != NULL) {
        memset(s, c, n);
        s[n] = '\0';
    }
    return s;
}

static uint64_t g_rng;

static uint32_t rnd_below(uint32_t n) {
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return (uint32_t)(((g_rng * 0x2545f4914f6cdd1dull) >> 32) % n);
}

/* ================================================ ports of config_test.go */

/* Go: TestDefaults */
TEST(go_defaults) {
    int first = 0, last = 0;
    char source[WS_CONFIG_SOURCE_MAX];

    clear_env();
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_CONSUMER);
    CHECK_INT(g_cfg.egress, WS_EGRESS_AUTO);
    CHECK_INT(g_cfg.socks_port, 1080);
    CHECK_INT(g_cfg.udp_port_count, 32);
    CHECK(g_cfg.reserved);
    ws_config_udp_port_range(&g_cfg, &first, &last);
    CHECK_INT(first, 1080);
    CHECK_INT(last, 1111);

    /* The remaining defaults. */
    CHECK_STR(g_cfg.license, "");
    CHECK_STR(g_cfg.zt_team, "");
    CHECK_STR(g_cfg.zt_client_id, "");
    CHECK_STR(g_cfg.zt_client_secret, "");
    CHECK_STR(g_cfg.zt_jwt, "");
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_AUTO);
    CHECK(!ws_ip_is_valid(&g_cfg.endpoint.ip));
    CHECK_INT(g_cfg.mtu, 1280);
    CHECK_INT(g_cfg.dns_count, 0);
    CHECK(!ws_ip_is_valid(&g_cfg.udp_addr));
    CHECK_STR(g_cfg.socks_user, "");
    CHECK_STR(g_cfg.socks_pass, "");
    CHECK(!ws_config_auth_enabled(&g_cfg));
    CHECK_INT(g_cfg.workers, 0);
    CHECK_STR(g_cfg.data_dir, "/data");
    CHECK_STR(g_cfg.hev_bin, "/usr/local/bin/hev-socks5-server");
    CHECK_INT(g_cfg.log_level, WS_LOG_INFO);
    CHECK_INT(ws_config_source(&g_cfg, source, sizeof source), 0);
    CHECK_STR(source, "consumer");
    CHECK_STR(g_err, "");
    ws_config_free(&g_cfg);
}

/* ws_config_init gives the same values without reading the environment. */
TEST(init_matches_defaults) {
    static ws_config_t init;

    clear_env();
    REQUIRE(load() == 0);
    set("SOCKS_PORT", "9999"); /* must not be looked at */
    ws_config_init(&init);
    CHECK(memcmp(&init, &g_cfg, sizeof init) == 0);
    ws_config_free(&g_cfg);
    clear_env();
}

/* Go: TestZeroTrustNeedsCredentials */
TEST(go_zero_trust_needs_credentials) {
    char source[WS_CONFIG_SOURCE_MAX];

    clear_env();
    set("WARP_MODE", "zerotrust");
    set("ZT_TEAM", "myteam.cloudflareaccess.com");
    EXPECT_ERROR("zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)");

    set("ZT_CLIENT_ID", "id.access");
    set("ZT_CLIENT_SECRET", "s");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_ZEROTRUST);
    CHECK_STR(g_cfg.zt_team, "myteam");
    CHECK_STR(g_cfg.zt_client_id, "id.access");
    CHECK_STR(g_cfg.zt_client_secret, "s");
    CHECK_INT(ws_config_source(&g_cfg, source, sizeof source), 0);
    CHECK_STR(source, "zerotrust:myteam");
    ws_config_free(&g_cfg);
    clear_env();
}

/* Go: TestValidation */
TEST(go_validation) {
    static const struct {
        const char *key;
        const char *value;
        const char *want;
    } cases[] = {
        {"WARP_EGRESS", "both", "WARP_EGRESS must be auto, ipv4 or ipv6, got \"both\""},
        {"WARP_ENDPOINT", "nonsense", "WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"nonsense\""},
        {"SOCKS_PORT", "70000", "SOCKS_PORT must be an integer in [1, 65535], got \"70000\""},
        {"SOCKS_UDP_ADDR", "not-an-ip", "SOCKS_UDP_ADDR: \"not-an-ip\" is not an IP address"},
        {"WARP_RESERVED", "maybe", "WARP_RESERVED must be on or off, got \"maybe\""},
        /* An attempt to smuggle a second line into resolv.conf. */
        {"WARP_DNS", "1.1.1.1,fe80::1%eth0\nnameserver 192.0.2.1",
         "WARP_DNS: \"fe80::1%eth0\\nnameserver 192.0.2.1\": zones are not supported"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        clear_env();
        set(cases[i].key, cases[i].value);
        EXPECT_ERROR(cases[i].want);
        /* One problem, one line: nothing from the value can start a new one. */
        CHECK(strchr(g_err, '\n') == NULL);
    }

    /* "user without pass" */
    clear_env();
    set("SOCKS_USER", "u");
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be set together");
    clear_env();
    set("SOCKS_PASS", "p");
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be set together");
    clear_env();
}

/* Go: TestUnspecifiedUDPAddrIgnored */
TEST(go_unspecified_udp_addr_ignored) {
    char text[WS_IP_STR_MAX];

    clear_env();
    set("SOCKS_UDP_ADDR", "0.0.0.0");
    REQUIRE(load() == 0);
    CHECK(!ws_ip_is_valid(&g_cfg.udp_addr));

    set("SOCKS_UDP_ADDR", "::");
    REQUIRE(load() == 0);
    CHECK(!ws_ip_is_valid(&g_cfg.udp_addr));

    set("SOCKS_UDP_ADDR", " 192.0.2.7 ");
    REQUIRE(load() == 0);
    CHECK(ws_ip_is_v4(&g_cfg.udp_addr));
    CHECK_INT(ws_ip_format(&g_cfg.udp_addr, text, sizeof text), 0);
    CHECK_STR(text, "192.0.2.7");

    set("SOCKS_UDP_ADDR", "2001:db8::7");
    REQUIRE(load() == 0);
    CHECK(ws_ip_is_v6(&g_cfg.udp_addr));

    set("SOCKS_UDP_ADDR", "fe80::1%eth0");
    EXPECT_ERROR("SOCKS_UDP_ADDR: \"fe80::1%eth0\": zones are not supported");
    clear_env();
}

/*
 * Go: TestUDPPortRangeProperty. Every accepted SOCKS_PORT/UDP_PORT_COUNT
 * pair yields a valid, in-range UDP port range starting at the TCP port;
 * in addition, exactly the documented pairs are accepted.
 */
TEST(go_udp_port_range_property) {
    static const uint16_t edges[] = {0, 1, 2, 31, 32, 33, 1023, 1024, 1025, 1080, 64511, 64512, 64513, 65534, 65535};
    size_t violations = 0, accepted = 0;
    int iter;

    clear_env();
    g_rng = 0x5eed0101;
    for (iter = 0; iter < 2000; iter++) {
        uint32_t port, count;
        char pbuf[16], cbuf[16];
        bool should_accept;
        int first = 0, last = 0;

        if (iter < (int)(ARRAY_LEN(edges) * ARRAY_LEN(edges))) {
            port = edges[(size_t)iter / ARRAY_LEN(edges)];
            count = edges[(size_t)iter % ARRAY_LEN(edges)];
        } else {
            port = rnd_below(65536);
            /* Mostly small counts, so that many pairs are accepted. */
            count = rnd_below(4) == 0 ? rnd_below(65536) : rnd_below(1100);
        }
        (void)snprintf(pbuf, sizeof pbuf, "%u", (unsigned)port);
        (void)snprintf(cbuf, sizeof cbuf, "%u", (unsigned)count);
        set("SOCKS_PORT", pbuf);
        set("UDP_PORT_COUNT", cbuf);
        should_accept = port >= 1 && count >= 1 && count <= 1024 && port + count - 1 <= 65535;
        if (load() != 0) {
            if (should_accept) {
                violations++;
            }
            continue; /* rejected inputs are fine; accepted ones must be valid */
        }
        accepted++;
        ws_config_udp_port_range(&g_cfg, &first, &last);
        if (!should_accept || first != g_cfg.socks_port || first != (int)port || first < 1 || last > 65535 ||
            last - first + 1 != g_cfg.udp_port_count || g_cfg.udp_port_count != (int)count) {
            violations++;
        }
    }
    CHECK_INT(violations, 0);
    CHECK(accepted > 100);

    /* The boundary, spelled out. */
    set("SOCKS_PORT", "65535");
    set("UDP_PORT_COUNT", "1");
    EXPECT_OK();
    set("UDP_PORT_COUNT", "2");
    EXPECT_ERROR("SOCKS_PORT + UDP_PORT_COUNT exceeds 65535");
    set("SOCKS_PORT", "64512");
    set("UDP_PORT_COUNT", "1024");
    EXPECT_OK();
    set("SOCKS_PORT", "64513");
    EXPECT_ERROR("SOCKS_PORT + UDP_PORT_COUNT exceeds 65535");
    /* The ports may be given to ws_config_udp_port_range piecewise. */
    set("SOCKS_PORT", "2000");
    set("UDP_PORT_COUNT", "10");
    REQUIRE(load() == 0);
    {
        int first = 0, last = 0;

        ws_config_udp_port_range(&g_cfg, &first, NULL);
        ws_config_udp_port_range(&g_cfg, NULL, &last);
        CHECK_INT(first, 2000);
        CHECK_INT(last, 2009);
    }
    clear_env();
}

/*
 * UDP_PORT_LAST (what compose.yaml publishes) decides the relay range when
 * UDP_PORT_COUNT is unset, and must agree with it when both are set.
 */
TEST(udp_port_last) {
    int first = 0, last = 0;

    clear_env();
    set("UDP_PORT_LAST", "1111");
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 32);

    set("SOCKS_PORT", "2000");
    set("UDP_PORT_LAST", "2063");
    EXPECT_OK();
    ws_config_udp_port_range(&g_cfg, &first, &last);
    CHECK_INT(first, 2000);
    CHECK_INT(last, 2063);
    CHECK_INT(g_cfg.udp_port_count, 64);

    set("UDP_PORT_LAST", "2000"); /* one port: the TCP port number itself */
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 1);
    set("UDP_PORT_LAST", "3023");
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 1024);
    set("UDP_PORT_LAST", "3024");
    EXPECT_ERROR("UDP_PORT_LAST must be in [2000, 3023], got 3024");
    set("UDP_PORT_LAST", "1999");
    EXPECT_ERROR("UDP_PORT_LAST must be in [2000, 3023], got 1999");
    set("UDP_PORT_LAST", "x");
    EXPECT_ERROR("UDP_PORT_LAST must be an integer in [1, 65535], got \"x\"");

    /* Near 65535: upper bound is clamped to 65535, and no bogus UDP_PORT_COUNT overflow error is added. */
    set("SOCKS_PORT", "65530");
    set("UDP_PORT_LAST", "65535");
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 6);
    set("UDP_PORT_LAST", "65000");
    EXPECT_ERROR("UDP_PORT_LAST must be in [65530, 65535], got 65000");
    set("UDP_PORT_LAST", "abc");
    EXPECT_ERROR("UDP_PORT_LAST must be an integer in [1, 65535], got \"abc\"");

    /* Both set: they have to describe the same range. */
    set("SOCKS_PORT", "1080");
    set("UDP_PORT_COUNT", "32");
    set("UDP_PORT_LAST", "1111");
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 32);
    set("UDP_PORT_COUNT", "64");
    EXPECT_ERROR("UDP_PORT_LAST (1111) must equal SOCKS_PORT + UDP_PORT_COUNT - 1 (1143); "
                 "leave UDP_PORT_COUNT unset to derive it from UDP_PORT_LAST");
    /* A blank UDP_PORT_COUNT (compose.yaml's ${UDP_PORT_COUNT:-}) counts as unset. */
    set("UDP_PORT_COUNT", "");
    set("UDP_PORT_LAST", "1143");
    EXPECT_OK();
    CHECK_INT(g_cfg.udp_port_count, 64);
    /* An invalid count is reported once, without a second message about the range. */
    set("UDP_PORT_COUNT", "0");
    EXPECT_ERROR("UDP_PORT_COUNT must be an integer in [1, 1024], got \"0\"");
    clear_env();
}

/* Go: TestSecretFromFile */
TEST(go_secret_from_file) {
    char path[WS_PATH_MAX];

    clear_env();
    (void)snprintf(path, sizeof path, "%s/secret", ws_test_tmpdir());
    REQUIRE(write_file(path, "s3cret\n", 7) == 0);
    set("SOCKS_USER", "u");
    set("SOCKS_PASS_FILE", path);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_pass, "s3cret");
    CHECK_STR(g_cfg.socks_user, "u");
    CHECK(ws_config_auth_enabled(&g_cfg));
    ws_config_free(&g_cfg);
    clear_env();
}

/*
 * Go: TestZeroTrustTeamMustBeAName. The service token is sent to
 * https://<ZT_TEAM>.cloudflareaccess.com, so the team must not be able to
 * name another host.
 */
TEST(go_zero_trust_team_must_be_a_name) {
    static const char *const bad[] = {"evil.example/", "https://myteam", "user@evil.example", "my team",
                                      "evil.example#"};
    char source[WS_CONFIG_SOURCE_MAX];
    char want[256];
    size_t i;

    clear_env();
    set("WARP_MODE", "zerotrust");
    set("ZT_CLIENT_ID", "id.access");
    set("ZT_CLIENT_SECRET", "s");
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        set("ZT_TEAM", bad[i]);
        (void)snprintf(want, sizeof want,
                       "ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got \"%s\"", bad[i]);
        EXPECT_ERROR(want);
        CHECK(!ws_config_valid_team(bad[i]));
    }
    set("ZT_TEAM", "My-Team_1");
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.zt_team, "My-Team_1");
    CHECK_INT(ws_config_source(&g_cfg, source, sizeof source), 0);
    CHECK_STR(source, "zerotrust:my-team_1"); /* Go: strings.ToLower */
    CHECK(ws_config_valid_team("My-Team_1"));
    clear_env();
}

/*
 * Go: TestSocksCredentialValidation. Credentials hev or a SOCKS5 client
 * cannot represent are rejected up front, without echoing them.
 */
TEST(go_socks_credential_validation) {
    static const char *const bad[] = {"a\nb", "a\x01" "b", "a\xff" "b"};
    const char *want = "SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters";
    char *too_long = repeat('p', 256);
    char *longest = repeat('p', 255);
    size_t i;

    REQUIRE(too_long != NULL && longest != NULL);
    clear_env();
    set("SOCKS_USER", "u");

    /* "too long" */
    set("SOCKS_PASS", too_long);
    EXPECT_ERROR(want);
    CHECK(strstr(g_err, too_long) == NULL);
    CHECK(strstr(g_err, "pppp") == NULL);

    /* "newline", "control char", "invalid utf8" */
    for (i = 0; i < ARRAY_LEN(bad); i++) {
        set("SOCKS_PASS", bad[i]);
        EXPECT_ERROR(want);
        CHECK(strstr(g_err, bad[i]) == NULL);
    }

    set("SOCKS_USER", "\xc3\xbcser");
    set("SOCKS_PASS", longest);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_user, "\xc3\xbcser");
    CHECK_STR(g_cfg.socks_pass, longest);
    CHECK(ws_config_auth_enabled(&g_cfg));
    ws_config_free(&g_cfg);
    clear_env();
    free(too_long);
    free(longest);
}

/* ======================================================= more validation */

/* Every problem is reported at once, one per line, in the order Go checks them (errors.Join). */
TEST(all_errors_are_joined_in_order) {
    clear_env();
    set("WARP_MODE", "Bogus");
    set("WARP_EGRESS", "both");
    set("WARP_ENDPOINT", "nonsense");
    set("WARP_MTU", "1");
    set("SOCKS_PORT", "70000");
    set("UDP_PORT_COUNT", "0");
    set("SOCKS_WORKERS", "65");
    set("WARP_RESERVED", "maybe");
    set("WARP_DNS", "x, 1.1.1.1 ,y");
    set("SOCKS_UDP_ADDR", "z");
    set("SOCKS_USER", "u");
    set("LOG_LEVEL", "loud");
    EXPECT_ERROR("WARP_MODE must be \"consumer\" or \"zerotrust\", got \"bogus\"\n"
                 "WARP_EGRESS must be auto, ipv4 or ipv6, got \"both\"\n"
                 "WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"nonsense\"\n"
                 "WARP_MTU must be an integer in [1280, 1500], got \"1\"\n"
                 "SOCKS_PORT must be an integer in [1, 65535], got \"70000\"\n"
                 "UDP_PORT_COUNT must be an integer in [1, 1024], got \"0\"\n"
                 "SOCKS_WORKERS must be an integer in [0, 64], got \"65\"\n"
                 "WARP_RESERVED must be on or off, got \"maybe\"\n"
                 "WARP_DNS: \"x\" is not an IP address\n"
                 "WARP_DNS: \"y\" is not an IP address\n"
                 "SOCKS_UDP_ADDR: \"z\" is not an IP address\n"
                 "SOCKS_USER and SOCKS_PASS must be set together\n"
                 "LOG_LEVEL must be debug, info, warn or error, got \"loud\"");
    /* Nothing of a rejected configuration is left behind. */
    CHECK(all_zero(&g_cfg, sizeof g_cfg));

    /* Zero Trust problems come first. */
    clear_env();
    set("WARP_MODE", "zerotrust");
    set("WARP_EGRESS", "both");
    EXPECT_ERROR("ZT_TEAM is required when WARP_MODE=zerotrust\n"
                 "zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)\n"
                 "WARP_EGRESS must be auto, ipv4 or ipv6, got \"both\"");
    clear_env();
}

TEST(error_buffer_handling) {
    char small[24];

    clear_env();
    set("WARP_EGRESS", "both");
    /* A short buffer gets a terminated prefix; no buffer at all is fine too. */
    memset(small, 'x', sizeof small);
    CHECK_INT(ws_config_load(&g_cfg, small, sizeof small), -1);
    CHECK_STR(small, "WARP_EGRESS must be aut");
    CHECK_INT(ws_config_load(&g_cfg, NULL, 0), -1);
    CHECK_INT(ws_config_load(NULL, small, sizeof small), -1);
    clear_env();
}

TEST(mode) {
    clear_env();
    set("WARP_MODE", "  Consumer ");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_CONSUMER);

    set("WARP_MODE", "   "); /* blank counts as unset */
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_CONSUMER);

    set("WARP_MODE", "ZeroTrust");
    set("ZT_TEAM", "team");
    set("ZT_JWT", "header.payload.signature"); /* a one-off JWT replaces the service token */
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_ZEROTRUST);
    CHECK_STR(g_cfg.zt_jwt, "header.payload.signature");
    CHECK_STR(g_cfg.zt_client_id, "");

    set("WARP_MODE", "zero-trust");
    EXPECT_ERROR("WARP_MODE must be \"consumer\" or \"zerotrust\", got \"zero-trust\"");
    set("WARP_MODE", "consumer\ninjected");
    EXPECT_ERROR("WARP_MODE must be \"consumer\" or \"zerotrust\", got \"consumer\\ninjected\"");

    CHECK_STR(ws_mode_str(WS_MODE_CONSUMER), "consumer");
    CHECK_STR(ws_mode_str(WS_MODE_ZEROTRUST), "zerotrust");
    clear_env();
}

TEST(zero_trust_requirements) {
    char source[WS_CONFIG_SOURCE_MAX];
    char small[12];

    clear_env();
    set("WARP_MODE", "zerotrust");
    set("ZT_CLIENT_ID", "id.access");
    set("ZT_CLIENT_SECRET", "s");
    EXPECT_ERROR("ZT_TEAM is required when WARP_MODE=zerotrust");
    set("ZT_TEAM", ".cloudflareaccess.com"); /* nothing but the suffix */
    EXPECT_ERROR("ZT_TEAM is required when WARP_MODE=zerotrust");

    /* Half a service token is not enough. */
    set("ZT_TEAM", "team");
    (void)unsetenv("ZT_CLIENT_SECRET");
    EXPECT_ERROR("zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)");
    (void)unsetenv("ZT_CLIENT_ID");
    set("ZT_CLIENT_SECRET", "s");
    EXPECT_ERROR("zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)");

    /* The suffix is removed once, and only at the end. */
    set("ZT_CLIENT_ID", "id.access");
    set("ZT_TEAM", "a.cloudflareaccess.com.cloudflareaccess.com");
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.zt_team, "a.cloudflareaccess.com");
    set("ZT_TEAM", "sub.team");
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.zt_team, "sub.team");
    CHECK_INT(ws_config_source(&g_cfg, source, sizeof source), 0);
    CHECK_STR(source, "zerotrust:sub.team");
    CHECK_INT(ws_config_source(&g_cfg, small, sizeof small), -1); /* does not fit */
    CHECK_INT(ws_config_source(&g_cfg, NULL, 0), -1);
    CHECK_INT(ws_config_source(NULL, source, sizeof source), -1);

    /* A team that is not valid UTF-8 or carries a control character is quoted safely. */
    set("ZT_TEAM", "te\xff" "am");
    EXPECT_ERROR("ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got \"te\\xffam\"");
    set("ZT_TEAM", "te\tam");
    EXPECT_ERROR("ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got \"te\\tam\"");
    set("ZT_TEAM", "t\xc3\xa9" "am");
    EXPECT_ERROR("ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got \"t\xc3\xa9" "am\"");

    /* In consumer mode ZT_TEAM is not used and therefore not validated. */
    clear_env();
    set("ZT_TEAM", "evil.example/");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_CONSUMER);
    CHECK_INT(ws_config_source(&g_cfg, source, sizeof source), 0);
    CHECK_STR(source, "consumer");
    clear_env();
}

TEST(valid_team) {
    CHECK(ws_config_valid_team("a"));
    CHECK(ws_config_valid_team("my-team"));
    CHECK(ws_config_valid_team("My_Team.01"));
    CHECK(ws_config_valid_team("0123456789"));
    CHECK(!ws_config_valid_team(""));
    CHECK(!ws_config_valid_team(NULL));
    CHECK(!ws_config_valid_team("a b"));
    CHECK(!ws_config_valid_team("a/b"));
    CHECK(!ws_config_valid_team("a:b"));
    CHECK(!ws_config_valid_team("a@b"));
    CHECK(!ws_config_valid_team("a#b"));
    CHECK(!ws_config_valid_team("a?b"));
    CHECK(!ws_config_valid_team("a\\b"));
    CHECK(!ws_config_valid_team("a%2fb"));
    CHECK(!ws_config_valid_team("t\xc3\xa9" "am"));
    CHECK(!ws_config_valid_team("team\n"));
}

TEST(egress) {
    static const struct {
        const char *value;
        ws_egress_t want;
    } cases[] = {{"auto", WS_EGRESS_AUTO}, {"ipv4", WS_EGRESS_IPV4}, {"ipv6", WS_EGRESS_IPV6},
                 {"IPv4", WS_EGRESS_IPV4}, {" IPV6\t", WS_EGRESS_IPV6}, {"AUTO", WS_EGRESS_AUTO}};
    size_t i;

    clear_env();
    for (i = 0; i < ARRAY_LEN(cases); i++) {
        set("WARP_EGRESS", cases[i].value);
        REQUIRE(load() == 0);
        CHECK_INT(g_cfg.egress, cases[i].want);
    }
    set("WARP_EGRESS", "v4");
    EXPECT_ERROR("WARP_EGRESS must be auto, ipv4 or ipv6, got \"v4\"");
    set("WARP_EGRESS", "IPv5");
    EXPECT_ERROR("WARP_EGRESS must be auto, ipv4 or ipv6, got \"ipv5\""); /* shown as compared */
    CHECK_STR(ws_egress_str(WS_EGRESS_AUTO), "auto");
    CHECK_STR(ws_egress_str(WS_EGRESS_IPV4), "ipv4");
    CHECK_STR(ws_egress_str(WS_EGRESS_IPV6), "ipv6");
    clear_env();
}

TEST(endpoint) {
    char text[WS_ENDPOINT_STR_MAX];

    clear_env();
    set("WARP_ENDPOINT", "auto");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_AUTO);
    set("WARP_ENDPOINT", "v4");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_V4);
    set("WARP_ENDPOINT", " V6 ");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_V6);
    CHECK(!ws_ip_is_valid(&g_cfg.endpoint.ip));

    set("WARP_ENDPOINT", "162.159.192.1:2408");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_FIXED);
    CHECK_INT(ws_endpoint_format(&g_cfg.endpoint, text, sizeof text), 0);
    CHECK_STR(text, "162.159.192.1:2408");

    set("WARP_ENDPOINT", "[2606:4700:D0::A29F:C001]:500");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_FIXED);
    CHECK_INT(ws_endpoint_format(&g_cfg.endpoint, text, sizeof text), 0);
    CHECK_STR(text, "[2606:4700:d0::a29f:c001]:500");

    set("WARP_ENDPOINT", "162.159.192.1");
    EXPECT_ERROR("WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"162.159.192.1\"");
    set("WARP_ENDPOINT", "2606:4700:d0::a29f:c001:2408");
    EXPECT_ERROR("WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"2606:4700:d0::a29f:c001:2408\"");
    set("WARP_ENDPOINT", "engage.cloudflareclient.com:2408");
    EXPECT_ERROR("WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"engage.cloudflareclient.com:2408\"");
    set("WARP_ENDPOINT", "1.2.3.4:70000");
    EXPECT_ERROR("WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"1.2.3.4:70000\"");
    set("WARP_ENDPOINT", "ipv4");
    EXPECT_ERROR("WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port \"ipv4\"");

    CHECK_STR(ws_endpoint_mode_str(WS_ENDPOINT_AUTO), "auto");
    CHECK_STR(ws_endpoint_mode_str(WS_ENDPOINT_V4), "v4");
    CHECK_STR(ws_endpoint_mode_str(WS_ENDPOINT_V6), "v6");
    CHECK_STR(ws_endpoint_mode_str(WS_ENDPOINT_FIXED), "fixed");
    clear_env();
}

TEST(integer_settings) {
    static const struct {
        const char *key;
        const char *value;
        int want;          /* expected value when accepted */
        const char *range; /* "[lo, hi]" when it must be rejected */
    } cases[] = {
        {"WARP_MTU", "1280", 1280, NULL},
        {"WARP_MTU", "1500", 1500, NULL},
        {"WARP_MTU", " 1420 ", 1420, NULL},
        {"WARP_MTU", "+1300", 1300, NULL}, /* strconv.Atoi takes a sign */
        {"WARP_MTU", "1279", 0, "[1280, 1500]"},
        {"WARP_MTU", "1501", 0, "[1280, 1500]"},
        {"WARP_MTU", "-1280", 0, "[1280, 1500]"},
        {"WARP_MTU", "1280.0", 0, "[1280, 1500]"},
        {"WARP_MTU", "0x500", 0, "[1280, 1500]"},
        {"WARP_MTU", "1 280", 0, "[1280, 1500]"},
        {"WARP_MTU", "abc", 0, "[1280, 1500]"},
        {"WARP_MTU", "99999999999999999999", 0, "[1280, 1500]"},
        {"SOCKS_PORT", "1", 1, NULL},
        {"SOCKS_PORT", "65504", 65504, NULL},
        {"SOCKS_PORT", "0", 0, "[1, 65535]"},
        {"SOCKS_PORT", "65536", 0, "[1, 65535]"},
        {"SOCKS_PORT", "socks", 0, "[1, 65535]"},
        {"UDP_PORT_COUNT", "1", 1, NULL},
        {"UDP_PORT_COUNT", "1024", 1024, NULL},
        {"UDP_PORT_COUNT", "0", 0, "[1, 1024]"},
        {"UDP_PORT_COUNT", "1025", 0, "[1, 1024]"},
        {"SOCKS_WORKERS", "0", 0, NULL},
        {"SOCKS_WORKERS", "1", 1, NULL},
        {"SOCKS_WORKERS", "64", 64, NULL},
        {"SOCKS_WORKERS", "65", 0, "[0, 64]"},
        {"SOCKS_WORKERS", "-1", 0, "[0, 64]"},
        {"SOCKS_WORKERS", "auto", 0, "[0, 64]"},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        const char *key = cases[i].key;
        char want[160];
        int got;

        clear_env();
        set(key, cases[i].value);
        if (cases[i].range != NULL) {
            size_t vlen = 0;
            const char *trimmed = ws_trim_span(cases[i].value, strlen(cases[i].value), &vlen);

            (void)snprintf(want, sizeof want, "%s must be an integer in %s, got \"%.*s\"", key, cases[i].range,
                           (int)vlen, trimmed);
            EXPECT_ERROR(want);
            continue;
        }
        if (load() != 0) {
            ws_test_failf(__FILE__, __LINE__, "%s=%s rejected: %s", key, cases[i].value, g_err);
            continue;
        }
        got = strcmp(key, "WARP_MTU") == 0     ? g_cfg.mtu
              : strcmp(key, "SOCKS_PORT") == 0 ? g_cfg.socks_port
              : strcmp(key, "UDP_PORT_COUNT") == 0 ? g_cfg.udp_port_count
                                                   : g_cfg.workers;
        if (got != cases[i].want) {
            ws_test_failf(__FILE__, __LINE__, "%s=%s read as %d", key, cases[i].value, got);
        }
    }
    clear_env();
}

TEST(reserved) {
    static const char *const on[] = {"on", "true", "1", "yes", "ON", "True", "YES", " on "};
    static const char *const off[] = {"off", "false", "0", "no", "OFF", "False", "No", "\toff\n"};
    size_t i;

    clear_env();
    for (i = 0; i < ARRAY_LEN(on); i++) {
        set("WARP_RESERVED", on[i]);
        REQUIRE(load() == 0);
        CHECK(g_cfg.reserved);
    }
    for (i = 0; i < ARRAY_LEN(off); i++) {
        set("WARP_RESERVED", off[i]);
        REQUIRE(load() == 0);
        CHECK(!g_cfg.reserved);
    }
    set("WARP_RESERVED", "2");
    EXPECT_ERROR("WARP_RESERVED must be on or off, got \"2\"");
    set("WARP_RESERVED", "enabled");
    EXPECT_ERROR("WARP_RESERVED must be on or off, got \"enabled\"");
    clear_env();
}

TEST(dns) {
    char text[WS_IP_STR_MAX];
    ws_buf_t list;
    int i;

    clear_env();
    set("WARP_DNS", "1.1.1.1, 2606:4700:4700::1111 ,8.8.8.8");
    REQUIRE(load() == 0);
    REQUIRE(g_cfg.dns_count == 3);
    CHECK_INT(ws_ip_format(&g_cfg.dns[0], text, sizeof text), 0);
    CHECK_STR(text, "1.1.1.1");
    CHECK_INT(ws_ip_format(&g_cfg.dns[1], text, sizeof text), 0);
    CHECK_STR(text, "2606:4700:4700::1111");
    CHECK_INT(ws_ip_format(&g_cfg.dns[2], text, sizeof text), 0);
    CHECK_STR(text, "8.8.8.8");

    set("WARP_DNS", "9.9.9.9");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.dns_count, 1);

    /* An IPv4-mapped address is stored as IPv4. */
    set("WARP_DNS", "::ffff:1.0.0.1");
    REQUIRE(load() == 0);
    REQUIRE(g_cfg.dns_count == 1);
    CHECK(ws_ip_is_v4(&g_cfg.dns[0]));

    /* Empty items are errors, as in Go. */
    set("WARP_DNS", "1.1.1.1,");
    EXPECT_ERROR("WARP_DNS: \"\" is not an IP address");
    set("WARP_DNS", "1.1.1.1,,8.8.8.8");
    EXPECT_ERROR("WARP_DNS: \"\" is not an IP address");
    set("WARP_DNS", "1.1.1.1 8.8.8.8");
    EXPECT_ERROR("WARP_DNS: \"1.1.1.1 8.8.8.8\" is not an IP address");
    set("WARP_DNS", "dns.example");
    EXPECT_ERROR("WARP_DNS: \"dns.example\" is not an IP address");
    set("WARP_DNS", "fe80::1%eth0");
    EXPECT_ERROR("WARP_DNS: \"fe80::1%eth0\": zones are not supported");

    /* Up to WS_CONFIG_MAX_DNS addresses. */
    ws_buf_init(&list, 0);
    for (i = 0; i < WS_CONFIG_MAX_DNS; i++) {
        (void)ws_buf_appendf(&list, "%s10.0.0.%d", i == 0 ? "" : ",", i + 1);
    }
    REQUIRE(!list.oom);
    set("WARP_DNS", ws_buf_cstr(&list));
    if (load() == 0) {
        CHECK_INT(g_cfg.dns_count, WS_CONFIG_MAX_DNS);
        CHECK_INT(g_cfg.dns[WS_CONFIG_MAX_DNS - 1].addr.v4[3], WS_CONFIG_MAX_DNS);
    } else {
        ws_test_failf(__FILE__, __LINE__, "16 addresses rejected: %s", g_err);
    }
    (void)ws_buf_append_str(&list, ",10.0.0.17,10.0.0.18");
    set("WARP_DNS", ws_buf_cstr(&list));
    EXPECT_ERROR("WARP_DNS: at most 16 addresses are supported"); /* reported once */
    ws_buf_free(&list);
    clear_env();
}

TEST(log_level) {
    static const struct {
        const char *value;
        ws_log_level_t want;
    } cases[] = {{"debug", WS_LOG_DEBUG}, {"info", WS_LOG_INFO},   {"warn", WS_LOG_WARN}, {"warning", WS_LOG_WARN},
                 {"error", WS_LOG_ERROR}, {"DEBUG", WS_LOG_DEBUG}, {" Warn ", WS_LOG_WARN}};
    size_t i;

    clear_env();
    for (i = 0; i < ARRAY_LEN(cases); i++) {
        set("LOG_LEVEL", cases[i].value);
        REQUIRE(load() == 0);
        CHECK_INT(g_cfg.log_level, cases[i].want);
    }
    set("LOG_LEVEL", "verbose");
    EXPECT_ERROR("LOG_LEVEL must be debug, info, warn or error, got \"verbose\"");
    set("LOG_LEVEL", "0");
    EXPECT_ERROR("LOG_LEVEL must be debug, info, warn or error, got \"0\"");
    /* Loading must not change the process log level by itself. */
    CHECK_INT(ws_log_get_level(), WS_LOG_INFO);
    clear_env();
}

TEST(strings_and_trimming) {
    char *long_dir = repeat('d', WS_PATH_MAX);
    char *max_dir = repeat('d', WS_PATH_MAX - 1);
    char *long_license = repeat('L', WS_LICENSE_MAX);
    char *max_license = repeat('L', WS_LICENSE_MAX - 1);

    REQUIRE(long_dir != NULL && max_dir != NULL && long_license != NULL && max_license != NULL);
    long_dir[0] = '/';
    max_dir[0] = '/';

    clear_env();
    set("DATA_DIR", "  /var/lib/warpsocks\n");
    set("HEV_BIN", "/opt/hev");
    set("WARP_LICENSE", " abcd1234-efgh5678-ijkl9012 ");
    set("SOCKS_PORT", "\xc2\xa0" "1081\xe3\x80\x80"); /* Go trims Unicode white space too */
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.data_dir, "/var/lib/warpsocks");
    CHECK_STR(g_cfg.hev_bin, "/opt/hev");
    CHECK_STR(g_cfg.license, "abcd1234-efgh5678-ijkl9012");
    CHECK_INT(g_cfg.socks_port, 1081);

    /* Blank values are the same as unset ones. */
    set("DATA_DIR", " \t ");
    set("HEV_BIN", "");
    set("WARP_LICENSE", "\n");
    set("SOCKS_PORT", "   ");
    set("WARP_DNS", " ");
    set("SOCKS_UDP_ADDR", "");
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.data_dir, "/data");
    CHECK_STR(g_cfg.hev_bin, "/usr/local/bin/hev-socks5-server");
    CHECK_STR(g_cfg.license, "");
    CHECK_INT(g_cfg.socks_port, 1080);
    CHECK_INT(g_cfg.dns_count, 0);

    /* Values are never cut to fit: the longest ones are stored whole, longer ones are errors. */
    clear_env();
    set("DATA_DIR", max_dir);
    set("WARP_LICENSE", max_license);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.data_dir, max_dir);
    CHECK_STR(g_cfg.license, max_license);
    set("DATA_DIR", long_dir);
    EXPECT_ERROR("DATA_DIR is too long (at most 4095 bytes)");
    set("DATA_DIR", "/data");
    set("HEV_BIN", long_dir);
    EXPECT_ERROR("HEV_BIN is too long (at most 4095 bytes)");
    (void)unsetenv("HEV_BIN");
    set("WARP_LICENSE", long_license);
    EXPECT_ERROR("WARP_LICENSE is too long (at most 127 bytes)");
    CHECK(strstr(g_err, "LLLL") == NULL); /* the license is a secret */

    clear_env();
    free(long_dir);
    free(max_dir);
    free(long_license);
    free(max_license);
}

TEST(secret_lengths) {
    char *long_jwt = repeat('j', WS_ZT_JWT_MAX);
    char *max_jwt = repeat('j', WS_ZT_JWT_MAX - 1);
    char *long_secret = repeat('s', WS_ZT_CLIENT_SECRET_MAX);
    char *long_id = repeat('i', WS_ZT_CLIENT_ID_MAX);

    REQUIRE(long_jwt != NULL && max_jwt != NULL && long_secret != NULL && long_id != NULL);
    clear_env();
    set("WARP_MODE", "zerotrust");
    set("ZT_TEAM", "team");
    set("ZT_JWT", max_jwt);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.zt_jwt, max_jwt);

    set("ZT_JWT", long_jwt);
    EXPECT_ERROR("ZT_JWT is too long (at most 8191 bytes)");
    CHECK(strstr(g_err, "jjjj") == NULL);

    (void)unsetenv("ZT_JWT");
    set("ZT_CLIENT_ID", long_id);
    set("ZT_CLIENT_SECRET", long_secret);
    EXPECT_ERROR("ZT_CLIENT_ID is too long (at most 255 bytes)\n"
                 "ZT_CLIENT_SECRET is too long (at most 511 bytes)");
    CHECK(strstr(g_err, "ssss") == NULL);
    clear_env();
    free(long_jwt);
    free(max_jwt);
    free(long_secret);
    free(long_id);
}

TEST(secret_files) {
    char id_path[WS_PATH_MAX], secret_path[WS_PATH_MAX], jwt_path[WS_PATH_MAX];
    char user_path[WS_PATH_MAX], pass_path[WS_PATH_MAX], other[WS_PATH_MAX];
    char want[WS_PATH_MAX + 128];
    const char *dir = ws_test_tmpdir();

    (void)snprintf(id_path, sizeof id_path, "%s/id", dir);
    (void)snprintf(secret_path, sizeof secret_path, "%s/secret", dir);
    (void)snprintf(jwt_path, sizeof jwt_path, "%s/jwt", dir);
    (void)snprintf(user_path, sizeof user_path, "%s/user", dir);
    (void)snprintf(pass_path, sizeof pass_path, "%s/pass", dir);
    (void)snprintf(other, sizeof other, "%s/other", dir);
    REQUIRE(write_file(id_path, "  id.access\r\n", 13) == 0);
    REQUIRE(write_file(secret_path, "\n\nfile-secret\n\n", 15) == 0);
    REQUIRE(write_file(jwt_path, "a.b.c", 5) == 0);
    REQUIRE(write_file(user_path, "file user\n", 10) == 0); /* inner spaces are kept */
    REQUIRE(write_file(pass_path, "p\xc3\xa4ss w\tord\n", 12) == 0);
    REQUIRE(write_file(other, "ignored\n", 8) == 0);

    /* Every secret can come from a file (Docker secrets). */
    clear_env();
    set("WARP_MODE", "zerotrust");
    set("ZT_TEAM", "team");
    set("ZT_CLIENT_ID_FILE", id_path);
    set("ZT_CLIENT_SECRET_FILE", secret_path);
    set("ZT_JWT_FILE", jwt_path);
    set("SOCKS_USER_FILE", user_path);
    set("SOCKS_PASS_FILE", pass_path);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.zt_client_id, "id.access");
    CHECK_STR(g_cfg.zt_client_secret, "file-secret");
    CHECK_STR(g_cfg.zt_jwt, "a.b.c");
    CHECK_STR(g_cfg.socks_user, "file user");
    CHECK_STR(g_cfg.socks_pass, "p\xc3\xa4ss w\tord");

    /* The variable itself wins over its _FILE twin, which is then not even opened. */
    set("SOCKS_PASS", "from-env");
    set("SOCKS_PASS_FILE", "/nonexistent/never/read");
    set("ZT_CLIENT_SECRET", "env-secret");
    set("ZT_CLIENT_SECRET_FILE", other);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_pass, "from-env");
    CHECK_STR(g_cfg.zt_client_secret, "env-secret");

    /* A blank variable does not count, so the file is used. */
    set("SOCKS_PASS", "  ");
    set("SOCKS_PASS_FILE", pass_path);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_pass, "p\xc3\xa4ss w\tord");

    /* The path is trimmed like any other value. */
    (void)unsetenv("SOCKS_PASS");
    (void)snprintf(want, sizeof want, "  %s\n", pass_path);
    set("SOCKS_PASS_FILE", want);
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_pass, "p\xc3\xa4ss w\tord");
    clear_env();
}

TEST(secret_file_errors) {
    char path[WS_PATH_MAX];
    char want[WS_PATH_MAX + 128];
    char *big = repeat('S', WS_SECRET_FILE_MAX + 1);
    const char *dir = ws_test_tmpdir();

    REQUIRE(big != NULL);
    clear_env();
    set("SOCKS_USER", "u");

    /* A missing file is a configuration error that names the variable and the path. */
    (void)snprintf(path, sizeof path, "%s/missing", dir);
    set("SOCKS_PASS_FILE", path);
    (void)snprintf(want, sizeof want,
                   "SOCKS_PASS_FILE: open %s: No such file or directory\n"
                   "SOCKS_USER and SOCKS_PASS must be set together",
                   path);
    EXPECT_ERROR(want);

    /* An empty or blank file is the same as no value. */
    (void)snprintf(path, sizeof path, "%s/empty", dir);
    REQUIRE(write_file(path, "", 0) == 0);
    set("SOCKS_PASS_FILE", path);
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be set together");
    REQUIRE(write_file(path, " \n\t\r\n", 5) == 0);
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be set together");

    /* A NUL byte would silently shorten the secret. */
    (void)snprintf(path, sizeof path, "%s/nul", dir);
    REQUIRE(write_file(path, "top\0secret\n", 11) == 0);
    set("SOCKS_PASS_FILE", path);
    EXPECT_ERROR("SOCKS_PASS_FILE: file contains a NUL byte\n"
                 "SOCKS_USER and SOCKS_PASS must be set together");
    CHECK(strstr(g_err, "top") == NULL);

    /* Path traversal in a *_FILE value is rejected before any open. */
    set("SOCKS_PASS_FILE", "/run/secrets/../../etc/passwd");
    EXPECT_ERROR("SOCKS_PASS_FILE: path must not contain '..'\n"
                 "SOCKS_USER and SOCKS_PASS must be set together");

    /* Control characters inside a file are rejected like those in the variable. */
    (void)snprintf(path, sizeof path, "%s/multiline", dir);
    REQUIRE(write_file(path, "line1\nline2\n", 12) == 0);
    set("SOCKS_PASS_FILE", path);
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters");
    CHECK(strstr(g_err, "line1") == NULL);

    /* An oversized file is refused without reading it into the message. */
    (void)snprintf(path, sizeof path, "%s/big", dir);
    REQUIRE(write_file(path, big, WS_SECRET_FILE_MAX + 1) == 0);
    set("SOCKS_PASS_FILE", path);
    CHECK_INT(load(), -1);
    CHECK(strncmp(g_err, "SOCKS_PASS_FILE: read ", 22) == 0);
    CHECK(strstr(g_err, "SSSS") == NULL);
    /* Exactly the limit is read, and then fails only because no password is that long. */
    REQUIRE(write_file(path, big, WS_SECRET_FILE_MAX) == 0);
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters");

    /* A directory is not a secret. */
    set("SOCKS_PASS_FILE", dir);
    CHECK_INT(load(), -1);
    CHECK(strncmp(g_err, "SOCKS_PASS_FILE: ", 17) == 0);

    /*
     * Audit #4: a FIFO without a writer must not hang startup in open();
     * it is opened non-blocking and refused as not a regular file.
     */
    (void)snprintf(path, sizeof path, "%s/fifo", dir);
    REQUIRE(mkfifo(path, 0600) == 0);
    set("SOCKS_PASS_FILE", path);
    (void)snprintf(want, sizeof want,
                   "SOCKS_PASS_FILE: read %s: not a regular file\n"
                   "SOCKS_USER and SOCKS_PASS must be set together",
                   path);
    EXPECT_ERROR(want);
    REQUIRE(unlink(path) == 0);

    clear_env();
    free(big);
}

/* The environment path of a secret needs no file and keeps the value exactly (trimmed). */
TEST(secret_from_environment_is_trimmed_and_bounded) {
    char *big = repeat('P', WS_SECRET_FILE_MAX + 1);

    REQUIRE(big != NULL);
    clear_env();
    set("SOCKS_USER", "  user\t");
    set("SOCKS_PASS", "\npass word \r\n");
    CHECK_INT(load(), 0);
    CHECK_STR(g_cfg.socks_user, "user");
    CHECK_STR(g_cfg.socks_pass, "pass word");
    ws_config_free(&g_cfg);

    /* Over the secret limit: refused without quoting it. */
    set("SOCKS_PASS", big);
    CHECK_INT(load(), -1);
    CHECK(strstr(g_err, "SOCKS_PASS is too long") != NULL);
    CHECK(strstr(g_err, "PPPP") == NULL);

    clear_env();
    free(big);
}

TEST(socks_credentials) {
    static const char *const bad_users[] = {"line\nbreak", "bell\a", "del\x7f", "nul-like\x1f", "\xc3", "\xed\xa0\x80"};
    const char *want = "SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters";
    char *user256 = repeat('u', 256);
    char *user255 = repeat('u', 255);
    size_t i;

    REQUIRE(user256 != NULL && user255 != NULL);
    clear_env();
    set("SOCKS_PASS", "p");
    for (i = 0; i < ARRAY_LEN(bad_users); i++) {
        set("SOCKS_USER", bad_users[i]);
        EXPECT_ERROR(want);
    }
    /* The user name is not echoed either. */
    set("SOCKS_USER", "SECRETUSER\x01" "x");
    EXPECT_ERROR(want);
    CHECK(strstr(g_err, "SECRETUSER") == NULL);

    set("SOCKS_USER", user256);
    EXPECT_ERROR(want);
    set("SOCKS_USER", user255);
    REQUIRE(load() == 0);
    CHECK_INT(strlen(g_cfg.socks_user), 255);

    /* Tabs, spaces, quotes and non-ASCII text are fine. */
    set("SOCKS_USER", "us er\t\"'\\ \xe4\xb8\xad\xe6\x96\x87 \xf0\x9f\x98\x80");
    set("SOCKS_PASS", "p:a@s#s/w?o&r=d");
    REQUIRE(load() == 0);
    CHECK_STR(g_cfg.socks_user, "us er\t\"'\\ \xe4\xb8\xad\xe6\x96\x87 \xf0\x9f\x98\x80");
    CHECK_STR(g_cfg.socks_pass, "p:a@s#s/w?o&r=d");
    CHECK(ws_config_auth_enabled(&g_cfg));

    /* Both problems at once: two lines. */
    clear_env();
    set("SOCKS_USER", "bad\x01");
    EXPECT_ERROR("SOCKS_USER and SOCKS_PASS must be set together\n"
                 "SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters");

    CHECK(!ws_config_auth_enabled(NULL));
    clear_env();
    free(user256);
    free(user255);
}

TEST(valid_credential) {
    char *s255 = repeat('x', 255);
    char *s256 = repeat('x', 256);

    REQUIRE(s255 != NULL && s256 != NULL);
    CHECK(ws_config_valid_credential("", 0));
    CHECK(ws_config_valid_credential(NULL, 0));
    CHECK(!ws_config_valid_credential(NULL, 1));
    CHECK(ws_config_valid_credential("user", 4));
    CHECK(ws_config_valid_credential("with space", 10));
    CHECK(ws_config_valid_credential("tab\there", 8));
    CHECK(ws_config_valid_credential("\xc3\xbcser", 5));
    CHECK(ws_config_valid_credential("\xc2\x80", 2)); /* Go only rejects C0 controls and DEL */
    CHECK(ws_config_valid_credential(s255, 255));
    CHECK(!ws_config_valid_credential(s256, 256));
    CHECK(!ws_config_valid_credential("a\nb", 3));
    CHECK(!ws_config_valid_credential("a\rb", 3));
    CHECK(!ws_config_valid_credential("a\0b", 3));
    CHECK(!ws_config_valid_credential("a\x01" "b", 3));
    CHECK(!ws_config_valid_credential("a\x1f" "b", 3));
    CHECK(!ws_config_valid_credential("a\x7f" "b", 3));
    CHECK(!ws_config_valid_credential("a\xff" "b", 3));
    CHECK(!ws_config_valid_credential("\xc3", 1));
    CHECK(!ws_config_valid_credential("\xc0\x80", 2));
    /* Only the given length counts. */
    CHECK(ws_config_valid_credential("ok\nrest", 2));
    free(s255);
    free(s256);
}

TEST(free_wipes_everything) {
    clear_env();
    set("WARP_LICENSE", "license-key");
    set("SOCKS_USER", "u");
    set("SOCKS_PASS", "hunter2");
    REQUIRE(load() == 0);
    CHECK(!all_zero(&g_cfg, sizeof g_cfg));
    ws_config_free(&g_cfg);
    CHECK(all_zero(&g_cfg, sizeof g_cfg));
    ws_config_free(&g_cfg);
    ws_config_free(NULL);
    clear_env();
}

/* A full, realistic environment as compose.yaml would pass it. */
TEST(complete_configuration) {
    char text[WS_ENDPOINT_STR_MAX];
    int first = 0, last = 0;

    clear_env();
    set("WARP_MODE", "consumer");
    set("WARP_LICENSE", "abcd1234-efgh5678-ijkl9012");
    set("WARP_EGRESS", "ipv6");
    set("WARP_ENDPOINT", "162.159.193.5:4500");
    set("WARP_MTU", "1380");
    set("WARP_RESERVED", "off");
    set("WARP_DNS", "1.1.1.1,1.0.0.1");
    set("SOCKS_PORT", "11080");
    set("UDP_PORT_COUNT", "64");
    set("SOCKS_UDP_ADDR", "203.0.113.9");
    set("SOCKS_USER", "proxy");
    set("SOCKS_PASS", "secret");
    set("SOCKS_WORKERS", "2");
    set("DATA_DIR", "/srv/warp");
    set("HEV_BIN", "/usr/bin/hev");
    set("LOG_LEVEL", "debug");
    REQUIRE(load() == 0);
    CHECK_INT(g_cfg.mode, WS_MODE_CONSUMER);
    CHECK_STR(g_cfg.license, "abcd1234-efgh5678-ijkl9012");
    CHECK_INT(g_cfg.egress, WS_EGRESS_IPV6);
    CHECK_INT(g_cfg.endpoint_mode, WS_ENDPOINT_FIXED);
    CHECK_INT(ws_endpoint_format(&g_cfg.endpoint, text, sizeof text), 0);
    CHECK_STR(text, "162.159.193.5:4500");
    CHECK_INT(g_cfg.mtu, 1380);
    CHECK(!g_cfg.reserved);
    CHECK_INT(g_cfg.dns_count, 2);
    CHECK_INT(g_cfg.socks_port, 11080);
    CHECK_INT(g_cfg.udp_port_count, 64);
    ws_config_udp_port_range(&g_cfg, &first, &last);
    CHECK_INT(first, 11080);
    CHECK_INT(last, 11143);
    CHECK_INT(ws_ip_format(&g_cfg.udp_addr, text, sizeof text), 0);
    CHECK_STR(text, "203.0.113.9");
    CHECK_STR(g_cfg.socks_user, "proxy");
    CHECK_STR(g_cfg.socks_pass, "secret");
    CHECK_INT(g_cfg.workers, 2);
    CHECK_STR(g_cfg.data_dir, "/srv/warp");
    CHECK_STR(g_cfg.hev_bin, "/usr/bin/hev");
    CHECK_INT(g_cfg.log_level, WS_LOG_DEBUG);
    ws_config_free(&g_cfg);
    clear_env();
}
