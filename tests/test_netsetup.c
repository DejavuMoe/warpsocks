/*
 * test_netsetup.c - tests for src/netsetup*.c.
 *
 * Three groups:
 *
 *   - the pure plans (ports of the Go version's plan_test.go), resolv.conf
 *     and the netlink builder, parser and transaction logic: no privileges;
 *   - "live_" tests that talk to the kernel read-only: no privileges
 *     either, they only need AF_NETLINK;
 *   - "kernel_" tests that create wg0, rules, routes and the nf_tables
 *     table for real. They change the network namespace, so they run only
 *     with WS_NETSETUP_LIVE=1 and are meant for a throw-away namespace
 *     with CAP_NET_ADMIN:
 *
 *       docker run --rm --cap-add NET_ADMIN -e WS_NETSETUP_LIVE=1 ... test-netsetup kernel_
 *       sudo unshare -n env WS_NETSETUP_LIVE=1 ./test-netsetup kernel_
 */
#include "../src/netsetup_priv.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/fib_rules.h>
#include <linux/genetlink.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>

#include "ws_netsetup.h"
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

#define NFT_TYPE(msg) ((uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | (msg)))

/* --------------------------------------------------------------- helpers */

static ws_ip_t ip_of(const char *s) {
    ws_ip_t ip;

    if (ws_ip_parse(s, &ip) != 0) {
        ws_test_failf(__FILE__, __LINE__, "bad test address %s", s);
        memset(&ip, 0, sizeof ip);
    }
    return ip;
}

static ws_endpoint_t ep_of(const char *s) {
    ws_endpoint_t ep;

    if (ws_endpoint_parse(s, &ep) != 0) {
        ws_test_failf(__FILE__, __LINE__, "bad test endpoint %s", s);
        memset(&ep, 0, sizeof ep);
    }
    return ep;
}

/* A fixed-seed generator: the "random" inputs are the same on every run. */
static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;

static uint64_t rng_next(void) {
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return g_rng * 0x2545f4914f6cdd1dULL;
}

static bool live_enabled(void) {
    const char *v = getenv("WS_NETSETUP_LIVE");

    return v != NULL && strcmp(v, "1") == 0;
}

/* The first attribute of a type. */
static bool attr_find(const uint8_t *buf, size_t len, uint16_t type, ws_nl_attr_t *out) {
    size_t off = 0;

    while (ws_nl_attr_next(buf, len, &off, out) == 1) {
        if (out->type == type) {
            return true;
        }
    }
    memset(out, 0, sizeof *out);
    return false;
}

/* The number of attributes, or -1 when the range is malformed. */
static int attr_count(const uint8_t *buf, size_t len) {
    ws_nl_attr_t a;
    size_t off = 0;
    int n = 0, rc;

    while ((rc = ws_nl_attr_next(buf, len, &off, &a)) == 1) {
        n++;
    }
    return rc == 0 ? n : -1;
}

static bool attr_is_str(const ws_nl_attr_t *a, const char *want) {
    size_t n = strlen(want);

    /* NUL-terminated on the wire. */
    return a->len == n + 1 && memcmp(a->data, want, n + 1) == 0;
}

static bool attr_is_bytes(const ws_nl_attr_t *a, const void *want, size_t n) {
    return a->len == n && memcmp(a->data, want, n) == 0;
}

/* A 32-bit nf_tables attribute: exactly 4 bytes, network byte order. */
static bool attr_be32(const uint8_t *buf, size_t len, uint16_t type, uint32_t *out) {
    ws_nl_attr_t a;

    if (!attr_find(buf, len, type, &a) || a.len != 4) {
        return false;
    }
    *out = ((uint32_t)a.data[0] << 24) | ((uint32_t)a.data[1] << 16) | ((uint32_t)a.data[2] << 8) | a.data[3];
    return true;
}

/* Splits a buffer into its messages. Returns the count, or -1 when it is malformed. */
static int split_msgs(const uint8_t *buf, size_t len, ws_nl_msg_view_t *out, size_t cap) {
    size_t off = 0, n = 0;
    ws_nl_msg_view_t v;
    int rc;

    while ((rc = ws_nl_msg_next(buf, len, &off, &v)) == 1) {
        if (n == cap) {
            return -1;
        }
        out[n++] = v;
    }
    return rc == 0 ? (int)n : -1;
}

/* Reads a whole stream into a NUL-terminated heap string. */
static char *slurp(FILE *f) {
    size_t cap = 4096, len = 0, n;
    char *buf = malloc(cap);

    if (buf == NULL) {
        return NULL;
    }
    rewind(f);
    while ((n = fread(buf + len, 1, cap - len - 1, f)) > 0) {
        len += n;
        if (cap - len < 2) {
            char *grown = realloc(buf, cap * 2);

            if (grown == NULL) {
                free(buf);
                return NULL;
            }
            buf = grown;
            cap *= 2;
        }
    }
    buf[len] = '\0';
    return buf;
}

static char *diag_text(void) {
    FILE *f = tmpfile();
    char *text;

    if (f == NULL) {
        return NULL;
    }
    if (ws_net_diag_dump(f) != 0) {
        (void)fclose(f);
        return NULL;
    }
    text = slurp(f);
    (void)fclose(f);
    return text;
}

static size_t count_substr(const char *text, const char *needle) {
    size_t n = 0, step = strlen(needle);
    const char *p = text;

    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += step;
    }
    return n;
}

/*
 * The number of lines of text that are exactly line. Unlike count_substr
 * with a "\n...\n" needle this also counts a line that follows itself, so
 * it is the one to use when looking for duplicates.
 */
static size_t count_lines(const char *text, const char *line) {
    size_t n = 0, want = strlen(line);
    const char *p = text;

    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol != NULL ? (size_t)(eol - p) : strlen(p);

        if (len == want && memcmp(p, line, len) == 0) {
            n++;
        }
        if (eol == NULL) {
            break;
        }
        p = eol + 1;
    }
    return n;
}

/* ===================================================== plans (plan_test.go) */

/*
 * Go: TestRoutePlanInvariant. The WARP table has exactly one default route
 * per family, and a disabled family is unreachable (never falls through to
 * eth0).
 */
TEST(route_plan_invariant) {
    int bits;

    for (bits = 0; bits < 16; bits++) {
        bool e4 = (bits & 1) != 0, e6 = (bits & 2) != 0, a4 = (bits & 4) != 0, a6 = (bits & 8) != 0;
        ws_net_params_t p;
        ws_route_spec_t plan[2];

        memset(&p, 0, sizeof p);
        memset(plan, 0xff, sizeof plan);
        p.egress_v4 = e4;
        p.egress_v6 = e6;
        if (a4) {
            p.addr_v4 = ip_of("172.16.0.2");
        }
        if (a6) {
            p.addr_v6 = ip_of("2606:4700:110::1");
        }
        ws_net_route_plan(&p, plan);
        CHECK(ws_ip_is_v4(&plan[0].dst));
        CHECK(ws_ip_is_v6(&plan[1].dst));
        CHECK(ws_ip_is_unspecified(&plan[0].dst));
        CHECK(ws_ip_is_unspecified(&plan[1].dst));
        CHECK_INT(plan[0].prefix_len, 0);
        CHECK_INT(plan[1].prefix_len, 0);
        CHECK_INT(plan[0].unreachable, !e4 || !a4);
        CHECK_INT(plan[1].unreachable, !e6 || !a6);
    }
}

/*
 * Go: TestRulePlanInvariant. Replies to SOCKS clients (from a container
 * address) are routed by the main table before the uid rule can capture
 * them.
 */
TEST(rule_plan_invariant) {
    int iter;

    for (iter = 0; iter < 300; iter++) {
        ws_ip_t local[40];
        size_t n_local = (size_t)(rng_next() % (ARRAY_LEN(local) + 1)), i, count = 0, from_count = 0;
        ws_rule_spec_t *plan = NULL;
        int uid_prio = -1;

        for (i = 0; i < n_local; i++) {
            uint8_t raw[16];
            size_t k;

            for (k = 0; k < sizeof raw; k++) {
                raw[k] = (uint8_t)rng_next();
            }
            if ((rng_next() & 3) == 0) {
                memset(raw, 0, 10); /* an IPv4-mapped address: must come out as IPv4 */
                raw[10] = 0xff;
                raw[11] = 0xff;
            }
            local[i] = (rng_next() & 1) != 0 ? ws_ip_from_v4(raw) : ws_ip_from_v6(raw);
        }
        REQUIRE(ws_net_rule_plan(local, n_local, &plan, &count) == 0);
        REQUIRE(plan != NULL);
        CHECK_INT(count, n_local + 2);
        for (i = 0; i < count; i++) {
            const ws_rule_spec_t *r = &plan[i];

            if (r->uid) {
                CHECK_INT(r->table, WS_ROUTE_TABLE);
                CHECK(!r->has_src);
                uid_prio = r->priority;
                continue;
            }
            CHECK_INT(r->table, WS_ROUTE_TABLE_MAIN);
            CHECK(r->has_src);
            /* a single address: /32 or /128 */
            CHECK_INT(r->src_prefix_len, ws_ip_bit_len(&r->src));
            CHECK_INT(r->family == 4, ws_ip_is_v4(&r->src));
            CHECK(r->family == 4 || r->family == 6);
            if (from_count < n_local) {
                CHECK(ws_ip_equal(&r->src, &local[from_count])); /* in order */
            }
            from_count++;
        }
        for (i = 0; i < count; i++) {
            if (!plan[i].uid) {
                CHECK(plan[i].priority < uid_prio);
            }
        }
        CHECK(uid_prio > 0);
        CHECK_INT(from_count, n_local);
        free(plan);
    }
}

/* Go: TestRulePlanHasUIDRuleForBothFamilies. */
TEST(rule_plan_has_uid_rule_for_both_families) {
    ws_rule_spec_t *plan = NULL;
    size_t count = 0, i;
    bool fam4 = false, fam6 = false;

    REQUIRE(ws_net_rule_plan(NULL, 0, &plan, &count) == 0);
    REQUIRE(plan != NULL);
    CHECK_INT(count, 2);
    for (i = 0; i < count; i++) {
        if (plan[i].uid) {
            CHECK_INT(plan[i].priority, WS_PRIO_UID);
            fam4 = fam4 || plan[i].family == 4;
            fam6 = fam6 || plan[i].family == 6;
        }
    }
    CHECK(fam4);
    CHECK(fam6);
    free(plan);
}

TEST(rule_plan_values_and_errors) {
    ws_ip_t local[2], bad[2];
    ws_rule_spec_t *plan = NULL;
    size_t count = 7;

    local[0] = ip_of("172.17.0.2");
    local[1] = ip_of("fd00::2");
    REQUIRE(ws_net_rule_plan(local, 2, &plan, &count) == 0);
    REQUIRE(count == 4);
    CHECK_INT(plan[0].priority, 90);
    CHECK_INT(plan[0].family, 4);
    CHECK_INT(plan[0].src_prefix_len, 32);
    CHECK_INT(plan[0].table, 254);
    CHECK(!plan[0].uid);
    CHECK_INT(plan[1].priority, 90);
    CHECK_INT(plan[1].family, 6);
    CHECK_INT(plan[1].src_prefix_len, 128);
    CHECK_INT(plan[2].priority, 100);
    CHECK_INT(plan[2].family, 4);
    CHECK_INT(plan[2].table, 51820);
    CHECK(plan[2].uid);
    CHECK_INT(plan[3].family, 6);
    CHECK(plan[3].uid);
    free(plan);

    /* An invalid address, or no place for the result, is refused. */
    bad[0] = ip_of("10.0.0.1");
    memset(&bad[1], 0, sizeof bad[1]);
    plan = (ws_rule_spec_t *)&count;
    CHECK(ws_net_rule_plan(bad, 2, &plan, &count) != 0);
    CHECK(plan == NULL);
    CHECK_INT(count, 0);
    CHECK(ws_net_rule_plan(NULL, 1, &plan, &count) != 0);
    CHECK(ws_net_rule_plan(local, 2, NULL, &count) != 0);
    CHECK(ws_net_rule_plan(local, 2, &plan, NULL) != 0);
    CHECK(ws_net_rule_plan(local, SIZE_MAX, &plan, &count) != 0);
}

/*
 * Go: TestRewriteExprs. The reserved-byte rule matches only UDP to
 * (outbound) or from (inbound) the endpoint and rewrites exactly bytes
 * 1..3 of the WireGuard message, updating the UDP checksum.
 */
TEST(rewrite_exprs) {
    static const struct {
        const char *ep;
        bool outbound;
        uint32_t addr_off, addr_len, port_off;
        uint8_t nfproto;
    } cases[] = {
        {"162.159.192.7:2408", true, 16, 4, 2, NFPROTO_IPV4},
        {"162.159.192.7:2408", false, 12, 4, 0, NFPROTO_IPV4},
        {"[2606:4700:d0::a29f:c007]:500", true, 24, 16, 2, NFPROTO_IPV6},
        {"[2606:4700:d0::a29f:c007]:500", false, 8, 16, 0, NFPROTO_IPV6},
    };
    static const uint8_t value[3] = {93, 18, 7};
    size_t c, i;

    for (c = 0; c < ARRAY_LEN(cases); c++) {
        ws_endpoint_t ap = ep_of(cases[c].ep);
        ws_nft_expr_desc_t ex[WS_NFT_REWRITE_EXPRS];
        const ws_nft_expr_desc_t *cmps[4], *loads[2], *write = NULL, *imm = NULL;
        const uint8_t *addr = ws_ip_is_v4(&ap.ip) ? ap.ip.addr.v4 : ap.ip.addr.v6;
        size_t n_cmp = 0, n_load = 0, n_meta = 0;
        uint8_t port_be[2];

        port_be[0] = (uint8_t)(ap.port >> 8);
        port_be[1] = (uint8_t)(ap.port & 0xff);
        memset(ex, 0xa5, sizeof ex);
        REQUIRE(ws_nft_build_rewrite_plan(&ap.ip, ap.port, cases[c].outbound, value, ex) == 0);

        /* The shape, found the way the Go test finds it. */
        for (i = 0; i < WS_NFT_REWRITE_EXPRS; i++) {
            switch (ex[i].kind) {
            case WS_NFT_EXPR_CMP:
                if (n_cmp < ARRAY_LEN(cmps)) {
                    cmps[n_cmp] = &ex[i];
                }
                n_cmp++;
                break;
            case WS_NFT_EXPR_PAYLOAD_LOAD:
                if (n_load < ARRAY_LEN(loads)) {
                    loads[n_load] = &ex[i];
                }
                n_load++;
                break;
            case WS_NFT_EXPR_PAYLOAD_WRITE:
                write = &ex[i];
                break;
            case WS_NFT_EXPR_IMMEDIATE:
                imm = &ex[i];
                break;
            case WS_NFT_EXPR_META:
                n_meta++;
                break;
            default:
                CHECK(!"unknown expression kind");
                break;
            }
        }
        REQUIRE(n_cmp == 4 && n_load == 2 && n_meta == 2 && write != NULL && imm != NULL);

        CHECK_INT(cmps[0]->data_len, 1);
        CHECK_INT(cmps[0]->data[0], cases[c].nfproto);
        CHECK_INT(cmps[1]->data_len, 1);
        CHECK_INT(cmps[1]->data[0], IPPROTO_UDP);

        CHECK_INT(loads[0]->base, NFT_PAYLOAD_NETWORK_HEADER);
        CHECK_INT(loads[0]->offset, cases[c].addr_off);
        CHECK_INT(loads[0]->len, cases[c].addr_len);
        CHECK_INT(cmps[2]->data_len, cases[c].addr_len);
        CHECK(memcmp(cmps[2]->data, addr, cases[c].addr_len) == 0);

        CHECK_INT(loads[1]->base, NFT_PAYLOAD_TRANSPORT_HEADER);
        CHECK_INT(loads[1]->offset, cases[c].port_off);
        CHECK_INT(loads[1]->len, 2);
        CHECK_INT(cmps[3]->data_len, 2);
        CHECK(memcmp(cmps[3]->data, port_be, 2) == 0);

        CHECK_INT(write->base, NFT_PAYLOAD_TRANSPORT_HEADER);
        CHECK_INT(write->offset, 9);
        CHECK_INT(write->len, 3);
        CHECK_INT(write->csum_type, NFT_PAYLOAD_CSUM_INET);
        CHECK_INT(write->csum_offset, 6);
        CHECK_INT(imm->data_len, 3);
        CHECK(memcmp(imm->data, value, 3) == 0);

        /* The exact order documented in ws_netsetup.h. */
        CHECK_INT(ex[0].kind, WS_NFT_EXPR_META);
        CHECK_INT(ex[0].meta_key, NFT_META_NFPROTO);
        CHECK_INT(ex[1].kind, WS_NFT_EXPR_CMP);
        CHECK_INT(ex[2].kind, WS_NFT_EXPR_META);
        CHECK_INT(ex[2].meta_key, NFT_META_L4PROTO);
        CHECK_INT(ex[3].kind, WS_NFT_EXPR_CMP);
        CHECK_INT(ex[4].kind, WS_NFT_EXPR_PAYLOAD_LOAD);
        CHECK_INT(ex[5].kind, WS_NFT_EXPR_CMP);
        CHECK_INT(ex[6].kind, WS_NFT_EXPR_PAYLOAD_LOAD);
        CHECK_INT(ex[7].kind, WS_NFT_EXPR_CMP);
        CHECK_INT(ex[8].kind, WS_NFT_EXPR_IMMEDIATE);
        CHECK_INT(ex[9].kind, WS_NFT_EXPR_PAYLOAD_WRITE);
        for (i = 0; i < WS_NFT_REWRITE_EXPRS; i++) {
            CHECK_INT(ex[i].reg, NFT_REG_1);
            if (ex[i].kind == WS_NFT_EXPR_CMP) {
                CHECK_INT(ex[i].cmp_op, NFT_CMP_EQ);
            }
            CHECK(ex[i].data_len <= sizeof ex[i].data);
        }
    }
}

TEST(rewrite_exprs_rejects_invalid_endpoint) {
    static const uint8_t value[3] = {1, 2, 3};
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 162, 159, 192, 7};
    ws_nft_expr_desc_t ex[WS_NFT_REWRITE_EXPRS];
    ws_ip_t invalid, raw;

    memset(&invalid, 0, sizeof invalid);
    CHECK(ws_nft_build_rewrite_plan(&invalid, 2408, true, value, ex) != 0);
    CHECK(ws_nft_build_rewrite_plan(NULL, 2408, true, value, ex) != 0);

    /* An IPv4-mapped address that reaches us unmapped-in-name-only is matched as IPv4. */
    memset(&raw, 0, sizeof raw);
    raw.family = AF_INET6;
    memcpy(raw.addr.v6, mapped, sizeof mapped);
    REQUIRE(ws_nft_build_rewrite_plan(&raw, 2408, true, value, ex) == 0);
    CHECK_INT(ex[1].data[0], NFPROTO_IPV4);
    CHECK_INT(ex[4].len, 4);
    CHECK_INT(ex[5].data_len, 4);
    CHECK(memcmp(ex[5].data, mapped + 12, 4) == 0);
}

/* ============================================================ resolv.conf */

TEST(render_resolv_conf) {
    ws_ip_t dns[3], bad[2];
    ws_buf_t b;

    dns[0] = ip_of("1.1.1.1");
    dns[1] = ip_of("2606:4700:4700::1111");
    dns[2] = ip_of("1.0.0.1");
    ws_buf_init(&b, 0);
    REQUIRE(ws_net_render_resolv_conf(dns, 3, &b) == 0);
    CHECK_STR(ws_buf_cstr(&b), "# written by warpsocks: queries from the SOCKS server go through WARP\n"
                               "nameserver 1.1.1.1\n"
                               "nameserver 2606:4700:4700::1111\n"
                               "nameserver 1.0.0.1\n"
                               "options timeout:2 attempts:2\n");
    ws_buf_free(&b);

    ws_buf_init(&b, 0);
    REQUIRE(ws_net_render_resolv_conf(dns, 1, &b) == 0);
    CHECK_STR(ws_buf_cstr(&b), "# written by warpsocks: queries from the SOCKS server go through WARP\n"
                               "nameserver 1.1.1.1\n"
                               "options timeout:2 attempts:2\n");
    ws_buf_free(&b);

    /* No server: only the frame. */
    ws_buf_init(&b, 0);
    REQUIRE(ws_net_render_resolv_conf(NULL, 0, &b) == 0);
    CHECK_STR(ws_buf_cstr(&b), "# written by warpsocks: queries from the SOCKS server go through WARP\n"
                               "options timeout:2 attempts:2\n");
    ws_buf_free(&b);

    /* An invalid address fails before anything is written. */
    bad[0] = ip_of("9.9.9.9");
    memset(&bad[1], 0, sizeof bad[1]);
    ws_buf_init(&b, 0);
    CHECK(ws_net_render_resolv_conf(bad, 2, &b) != 0);
    CHECK_INT(b.len, 0);
    CHECK(ws_net_render_resolv_conf(NULL, 1, &b) != 0);
    CHECK(ws_net_render_resolv_conf(dns, 1, NULL) != 0);
    ws_buf_free(&b);

    /* A buffer that is too small reports the failure. */
    ws_buf_init(&b, 16);
    CHECK(ws_net_render_resolv_conf(dns, 3, &b) != 0);
    ws_buf_free(&b);
}

TEST(write_resolv_conf_truncates_in_place) {
    char path[4096], err[WS_ERR_MAX] = "";
    ws_ip_t dns[2];
    ws_buf_t b;
    struct stat before, after;
    int fd;

    dns[0] = ip_of("1.1.1.1");
    dns[1] = ip_of("2606:4700:4700::1111");
    REQUIRE(snprintf(path, sizeof path, "%s/resolv.conf", ws_test_tmpdir()) > 0);

    /* Nothing to write: the file is not even created. */
    CHECK(ws_net_write_resolv_conf_path(path, dns, 0, err, sizeof err) == 0);
    CHECK(stat(path, &before) != 0 && errno == ENOENT);
    /* The public function shares the early return, so this cannot touch /etc. */
    CHECK(ws_net_write_resolv_conf(dns, 0, err, sizeof err) == 0);

    /* An existing, longer file is overwritten in place: same inode, no leftovers. */
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    REQUIRE(fd >= 0);
    {
        char filler[1024];

        memset(filler, 'x', sizeof filler);
        CHECK(ws_write_all(fd, filler, sizeof filler) == 0);
    }
    CHECK(close(fd) == 0);
    REQUIRE(stat(path, &before) == 0);

    REQUIRE(ws_net_write_resolv_conf_path(path, dns, 2, err, sizeof err) == 0);
    REQUIRE(stat(path, &after) == 0);
    CHECK(before.st_ino == after.st_ino);
    CHECK_INT(after.st_mode & 0777, 0600); /* the mode of an existing file is kept */
    ws_buf_init(&b, 0);
    REQUIRE(ws_read_file(path, 4096, &b, err, sizeof err) == 0);
    CHECK_STR(ws_buf_cstr(&b), "# written by warpsocks: queries from the SOCKS server go through WARP\n"
                               "nameserver 1.1.1.1\n"
                               "nameserver 2606:4700:4700::1111\n"
                               "options timeout:2 attempts:2\n");
    ws_buf_free(&b);

    /* A new file is created with mode 0644 (less the umask). */
    REQUIRE(unlink(path) == 0);
    {
        mode_t old = umask(0);

        CHECK(ws_net_write_resolv_conf_path(path, dns, 1, err, sizeof err) == 0);
        (void)umask(old);
    }
    REQUIRE(stat(path, &after) == 0);
    CHECK_INT(after.st_mode & 0777, 0644);

    /* Failures are reported with the path. */
    REQUIRE(snprintf(path, sizeof path, "%s/missing/resolv.conf", ws_test_tmpdir()) > 0);
    err[0] = '\0';
    CHECK(ws_net_write_resolv_conf_path(path, dns, 1, err, sizeof err) != 0);
    CHECK(strstr(err, "open ") == err);
    CHECK(strstr(err, "/missing/resolv.conf: ") != NULL);
    memset(&dns[1], 0, sizeof dns[1]);
    CHECK(ws_net_write_resolv_conf_path(path, dns, 2, err, sizeof err) != 0);
}

/* Audit #2: only a regular file is truncated, and a failed write puts the old content back. */
TEST(write_resolv_conf_refuses_non_regular_files_and_restores_on_failure) {
    char path[4096], err[WS_ERR_MAX] = "";
    static const char old[] = "nameserver 192.0.2.53\n";
    ws_ip_t dns[2];
    ws_buf_t b;
    struct rlimit saved_lim, small;
    struct sigaction ign, saved_sa;
    int fd, rc;

    dns[0] = ip_of("1.1.1.1");
    dns[1] = ip_of("2606:4700:4700::1111");

    /* A FIFO is refused at once (no blocking open, nothing written). */
    REQUIRE(snprintf(path, sizeof path, "%s/resolv.fifo", ws_test_tmpdir()) > 0);
    REQUIRE(mkfifo(path, 0600) == 0);
    CHECK(ws_net_write_resolv_conf_path(path, dns, 2, err, sizeof err) != 0);
    CHECK(strstr(err, "not a regular file") != NULL);
    REQUIRE(unlink(path) == 0);

    /* A directory cannot be opened for writing. */
    REQUIRE(snprintf(path, sizeof path, "%s/resolv.dir", ws_test_tmpdir()) > 0);
    REQUIRE(mkdir(path, 0700) == 0);
    CHECK(ws_net_write_resolv_conf_path(path, dns, 2, err, sizeof err) != 0);
    REQUIRE(rmdir(path) == 0);

    /*
     * A write that fails halfway (RLIMIT_FSIZE below the new content's
     * size, SIGXFSZ ignored so write() returns EFBIG) must not leave the
     * file empty or partial: the previous content is written back.
     */
    REQUIRE(snprintf(path, sizeof path, "%s/resolv.conf", ws_test_tmpdir()) > 0);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(fd >= 0);
    CHECK(ws_write_all(fd, old, sizeof old - 1) == 0);
    CHECK(close(fd) == 0);
    REQUIRE(getrlimit(RLIMIT_FSIZE, &saved_lim) == 0);
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;
    (void)sigemptyset(&ign.sa_mask);
    REQUIRE(sigaction(SIGXFSZ, &ign, &saved_sa) == 0);
    small = saved_lim;
    small.rlim_cur = 64; /* the rendered file is longer; the old one fits */
    REQUIRE(setrlimit(RLIMIT_FSIZE, &small) == 0);
    rc = ws_net_write_resolv_conf_path(path, dns, 2, err, sizeof err);
    (void)setrlimit(RLIMIT_FSIZE, &saved_lim);
    (void)sigaction(SIGXFSZ, &saved_sa, NULL);
    CHECK(rc != 0);
    CHECK(strstr(err, "write ") == err);
    CHECK(strstr(err, "previous contents restored") != NULL);
    ws_buf_init(&b, 0);
    REQUIRE(ws_read_file(path, 4096, &b, err, sizeof err) == 0);
    CHECK_STR(ws_buf_cstr(&b), old);
    ws_buf_free(&b);
    REQUIRE(unlink(path) == 0);
}

TEST(params_free_wipes_everything) {
    ws_net_params_t p;
    const uint8_t *bytes = (const uint8_t *)&p;
    size_t i, nonzero = 0;

    memset(&p, 0x5a, sizeof p);
    memset(p.private_key, 0xee, sizeof p.private_key);
    ws_net_params_free(&p);
    for (i = 0; i < sizeof p; i++) {
        nonzero += bytes[i] != 0;
    }
    CHECK_INT(nonzero, 0);
    for (i = 0; i < sizeof p.private_key; i++) {
        CHECK_INT(p.private_key[i], 0);
    }
    CHECK(!ws_ip_is_valid(&p.addr_v4));
    CHECK(!p.has_reserved);
    ws_net_params_free(NULL); /* allowed */
}

TEST(format_ipnet_matches_go) {
    static const uint8_t v4[4] = {172, 16, 0, 2};
    static const uint8_t ll[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t zero[16] = {0};
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 0};
    char buf[64];

    ws_net_format_ipnet(v4, 4, 32, buf, sizeof buf);
    CHECK_STR(buf, "172.16.0.2/32");
    ws_net_format_ipnet(v4, 4, 12, buf, sizeof buf);
    CHECK_STR(buf, "172.16.0.2/12"); /* Go prints the address as it is, not the network */
    ws_net_format_ipnet(zero, 4, 0, buf, sizeof buf);
    CHECK_STR(buf, "0.0.0.0/0");
    ws_net_format_ipnet(zero, 16, 0, buf, sizeof buf);
    CHECK_STR(buf, "::/0");
    ws_net_format_ipnet(ll, 16, 64, buf, sizeof buf);
    CHECK_STR(buf, "fe80::1/64");
    ws_net_format_ipnet(ll, 16, 128, buf, sizeof buf);
    CHECK_STR(buf, "fe80::1/128");
    /* Go's net.IPNet prints an IPv4-mapped network as IPv4 when the mask covers ::ffff:0:0/96. */
    ws_net_format_ipnet(mapped, 16, 104, buf, sizeof buf);
    CHECK_STR(buf, "10.0.0.0/8");
    ws_net_format_ipnet(mapped, 16, 64, buf, sizeof buf);
    CHECK_STR(buf, "<nil>");
    /* What Go cannot print. */
    ws_net_format_ipnet(v4, 4, 33, buf, sizeof buf);
    CHECK_STR(buf, "<nil>");
    ws_net_format_ipnet(ll, 16, 129, buf, sizeof buf);
    CHECK_STR(buf, "<nil>");
    ws_net_format_ipnet(v4, 3, 8, buf, sizeof buf);
    CHECK_STR(buf, "<nil>");
    ws_net_format_ipnet(NULL, 4, 8, buf, sizeof buf);
    CHECK_STR(buf, "<nil>");
    ws_net_format_ipnet(v4, 4, 32, buf, 0); /* no room: untouched, no crash */
}

/* ========================================================= message builder */

TEST(nl_builder_layout_and_padding) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;
    struct nlmsghdr h;
    ws_nl_msg_view_t v;
    ws_nl_attr_t a;
    size_t off = 0, i;
    uint16_t u16 = 0;
    uint32_t u32 = 0;

    /* Dirty memory: the builder must zero every byte it claims. */
    memset(buf, 0xaa, sizeof buf);
    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_index = 7;
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(!ws_nl_msg_ok(&m)); /* nothing written yet */
    REQUIRE(ws_nl_msg_begin(&m, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 0x01020304) == 0);
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_put_u8(&m, 1, 0x11) == 0);         /* 1 byte + 3 padding */
    REQUIRE(ws_nl_put_u16(&m, 2, 0x2233) == 0);      /* 2 bytes + 2 padding */
    REQUIRE(ws_nl_put_strz(&m, 3, "wg0") == 0);      /* 4 bytes, no padding */
    REQUIRE(ws_nl_put_str(&m, 4, "wireguard") == 0); /* 9 bytes + 3 padding */
    REQUIRE(ws_nl_put_be32(&m, 5, 0xfffffe6aU) == 0);
    REQUIRE(ws_nl_put_u32(&m, 6, 51820) == 0);
    REQUIRE(ws_nl_put(&m, 7, NULL, 0) == 0); /* an empty attribute */
    CHECK(!ws_nl_msg_ok(&m));                /* still open */
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_msg_ok(&m));

    CHECK_INT(m.len, 16 + 16 + 8 + 8 + 8 + 16 + 8 + 8 + 4);
    CHECK_INT(m.len % 4, 0);
    memcpy(&h, buf, sizeof h);
    CHECK_INT(h.nlmsg_len, m.len);
    CHECK_INT(h.nlmsg_type, RTM_NEWLINK);
    CHECK_INT(h.nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
    CHECK_INT(h.nlmsg_seq, 0x01020304);
    CHECK_INT(h.nlmsg_pid, 0);
    for (i = m.len; i < sizeof buf; i++) {
        CHECK_INT(buf[i], 0xaa); /* nothing beyond the message was touched */
    }

    REQUIRE(ws_nl_msg_next(buf, m.len, &off, &v) == 1);
    CHECK_INT(v.payload_len, m.len - 16);
    CHECK_INT(off, m.len);
    CHECK(ws_nl_msg_next(buf, m.len, &off, &v) == 0);

    /* The padding after each attribute is zero. */
    CHECK_INT(buf[32 + 4], 0x11);
    CHECK(buf[32 + 5] == 0 && buf[32 + 6] == 0 && buf[32 + 7] == 0);
    CHECK(buf[40 + 6] == 0 && buf[40 + 7] == 0);
    CHECK(memcmp(buf + 48 + 4, "wg0\0", 4) == 0);
    CHECK(memcmp(buf + 56 + 4, "wireguard\0\0\0", 12) == 0);

    v.payload += sizeof ifi;
    v.payload_len -= sizeof ifi;
    CHECK_INT(attr_count(v.payload, v.payload_len), 7);
    REQUIRE(attr_find(v.payload, v.payload_len, 2, &a));
    CHECK(ws_nl_attr_u16(&a, &u16) == 0 && u16 == 0x2233);
    REQUIRE(attr_find(v.payload, v.payload_len, 4, &a));
    CHECK_INT(a.len, 9); /* no NUL */
    REQUIRE(attr_find(v.payload, v.payload_len, 5, &a));
    CHECK(attr_is_bytes(&a, "\xff\xff\xfe\x6a", 4)); /* network byte order, whatever the host is */
    REQUIRE(attr_find(v.payload, v.payload_len, 6, &a));
    CHECK(ws_nl_attr_u32(&a, &u32) == 0 && u32 == 51820);
    REQUIRE(attr_find(v.payload, v.payload_len, 7, &a));
    CHECK_INT(a.len, 0);
}

/* Builds the same message into a buffer of exactly cap bytes. */
static int build_sample(uint8_t *buf, size_t cap, size_t *len) {
    ws_nl_msg_t m;
    struct rtmsg r;

    memset(&r, 0, sizeof r);
    ws_nl_msg_init(&m, buf, cap);
    (void)ws_nl_msg_begin(&m, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK, 1);
    (void)ws_nl_msg_put_raw(&m, &r, sizeof r);
    (void)ws_nl_put_u32(&m, RTA_TABLE, 51820);
    (void)ws_nl_nest_begin(&m, 9);
    (void)ws_nl_put_strz(&m, 1, "filter");
    (void)ws_nl_nest_begin(&m, 2 | NLA_F_NESTED);
    (void)ws_nl_put_u8(&m, 3, 1);
    (void)ws_nl_nest_end(&m);
    (void)ws_nl_nest_end(&m);
    (void)ws_nl_put_u16(&m, 4, 25);
    if (ws_nl_msg_end(&m) != 0) {
        CHECK(m.failed);
        CHECK(!ws_nl_msg_ok(&m));
        CHECK(m.len <= cap);
        return -1;
    }
    *len = m.len;
    return 0;
}

/*
 * Every buffer that is too small must make the builder fail without
 * writing past it. The buffers are exact-size heap blocks, so the address
 * sanitizer sees a write that is one byte too far.
 */
TEST(nl_builder_never_overflows) {
    uint8_t full[256];
    size_t need = 0, cap, len;

    REQUIRE(build_sample(full, sizeof full, &need) == 0);
    CHECK_INT(need, 16 + 12 + 8 + (4 + 12 + (4 + 8)) + 8);
    for (cap = 0; cap < need; cap++) {
        uint8_t *buf = malloc(cap == 0 ? 1 : cap);

        REQUIRE(buf != NULL);
        len = 0;
        CHECK(build_sample(buf, cap, &len) != 0);
        free(buf);
    }
    {
        uint8_t *buf = malloc(need);

        REQUIRE(buf != NULL);
        len = 0;
        CHECK(build_sample(buf, need, &len) == 0);
        CHECK_INT(len, need);
        CHECK(memcmp(buf, full, need) == 0);
        free(buf);
    }
}

TEST(nl_builder_nesting) {
    uint8_t buf[256];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v;
    ws_nl_attr_t outer, inner, leaf;
    size_t off = 0;
    int i;

    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 8 | NLA_F_NESTED) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 0 | NLA_F_NESTED) == 0);
    REQUIRE(ws_nl_put_u8(&m, 3, 9) == 0);
    REQUIRE(ws_nl_nest_end(&m) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 5) == 0); /* an empty nest is allowed */
    REQUIRE(ws_nl_nest_end(&m) == 0);
    REQUIRE(ws_nl_nest_end(&m) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);

    REQUIRE(ws_nl_msg_next(buf, m.len, &off, &v) == 1);
    CHECK_INT(attr_count(v.payload, v.payload_len), 1);
    REQUIRE(attr_find(v.payload, v.payload_len, 8, &outer));
    CHECK(outer.nested);
    CHECK_INT(outer.len, (4 + 8) + 4);
    CHECK_INT(attr_count(outer.data, outer.len), 2);
    REQUIRE(attr_find(outer.data, outer.len, 0, &inner));
    CHECK(inner.nested);
    REQUIRE(attr_find(inner.data, inner.len, 3, &leaf));
    CHECK(!leaf.nested);
    CHECK(leaf.len == 1 && leaf.data[0] == 9);
    REQUIRE(attr_find(outer.data, outer.len, 5, &inner));
    CHECK(!inner.nested);
    CHECK_INT(inner.len, 0);

    /* Closing more than was opened fails. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_nest_end(&m) != 0);
    CHECK(m.failed);

    /* A message cannot end with an open nest. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 1) == 0);
    CHECK(ws_nl_msg_end(&m) != 0);
    CHECK(!ws_nl_msg_ok(&m));

    /* Depth is bounded. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    for (i = 0; i < WS_NL_MAX_NEST; i++) {
        REQUIRE(ws_nl_nest_begin(&m, 1) == 0);
    }
    CHECK(ws_nl_nest_begin(&m, 1) != 0);
    CHECK(m.failed);
}

TEST(nl_builder_length_limits) {
    size_t cap = 200000;
    uint8_t *buf = malloc(cap), *blob = calloc(1, 70000);
    ws_nl_msg_t m;
    int i;

    REQUIRE(buf != NULL && blob != NULL);

    /* The largest attribute: nla_len is 16 bits and includes the 4-byte header. */
    ws_nl_msg_init(&m, buf, cap);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put(&m, 1, blob, 65531) == 0);
    CHECK(ws_nl_msg_end(&m) == 0);
    {
        struct nlattr a;

        memcpy(&a, buf + 16, sizeof a);
        CHECK_INT(a.nla_len, 65535);
    }

    ws_nl_msg_init(&m, buf, cap);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put(&m, 1, blob, 65532) != 0);
    CHECK(m.failed);
    CHECK_INT(m.len, 16); /* nothing was appended */

    ws_nl_msg_init(&m, buf, cap);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put(&m, 1, blob, SIZE_MAX) != 0);

    /* A nest that outgrows 16 bits cannot be closed. */
    ws_nl_msg_init(&m, buf, cap);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 1) == 0);
    for (i = 0; i < 7; i++) {
        REQUIRE(ws_nl_put(&m, 2, blob, 10000) == 0);
    }
    CHECK(ws_nl_nest_end(&m) != 0);
    CHECK(ws_nl_msg_end(&m) != 0);

    /* Just below the limit it closes: 4 + 6 * 10004 + (4 + 5504) = 65536 - 4. */
    ws_nl_msg_init(&m, buf, cap);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 1) == 0);
    for (i = 0; i < 6; i++) {
        REQUIRE(ws_nl_put(&m, 2, blob, 10000) == 0);
    }
    REQUIRE(ws_nl_put(&m, 2, blob, 5500) == 0);
    CHECK(ws_nl_nest_end(&m) == 0);
    CHECK(ws_nl_msg_end(&m) == 0);

    free(blob);
    free(buf);
}

TEST(nl_builder_rejects_misuse) {
    uint8_t buf[64];
    ws_nl_msg_t m;
    uint32_t x = 5;

    /* Attributes need an open message. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_nl_put_u32(&m, 1, 1) != 0);
    CHECK(m.failed);

    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_nl_msg_put_raw(&m, &x, sizeof x) != 0);
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_nl_nest_begin(&m, 1) != 0);
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_nl_msg_end(&m) != 0);

    /* One message at a time. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 2) != 0);

    /* The family header comes before the attributes of a nest. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    REQUIRE(ws_nl_nest_begin(&m, 1) == 0);
    CHECK(ws_nl_msg_put_raw(&m, &x, sizeof x) != 0);

    /* NULL data with a length, NULL strings, NULL buffer. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put(&m, 1, NULL, 4) != 0);
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put_strz(&m, 1, NULL) != 0);
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put_str(&m, 1, NULL) != 0);
    ws_nl_msg_init(&m, NULL, 64);
    CHECK(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) != 0);

    /* A failure is sticky: later calls fail and write nothing. */
    memset(buf, 0, sizeof buf);
    ws_nl_msg_init(&m, buf, 20);
    REQUIRE(ws_nl_msg_begin(&m, 100, NLM_F_REQUEST, 1) == 0);
    CHECK(ws_nl_put_u32(&m, 1, 0xdeadbeef) != 0); /* 8 bytes do not fit in the 4 that are left */
    CHECK_INT(m.len, 16);
    CHECK(ws_nl_put_u8(&m, 1, 1) != 0); /* would fit, but the message is already broken */
    CHECK_INT(m.len, 16);
    CHECK(buf[16] == 0 && buf[19] == 0);
    CHECK(ws_nl_msg_end(&m) != 0);
    CHECK(!ws_nl_msg_ok(&m));
}

TEST(nl_builder_several_messages) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v[4];

    ws_nl_msg_init(&m, buf, sizeof buf);
    m.pid = 77;
    REQUIRE(ws_nl_msg_begin(&m, 16, NLM_F_REQUEST, 10) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    REQUIRE(ws_nl_msg_begin(&m, 17, NLM_F_REQUEST | NLM_F_ACK, 11) == 0);
    REQUIRE(ws_nl_put_u8(&m, 1, 1) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    REQUIRE(ws_nl_msg_begin(&m, 18, NLM_F_REQUEST, 12) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_msg_ok(&m));

    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 3);
    CHECK_INT(v[0].type, 16);
    CHECK_INT(v[0].seq, 10);
    CHECK_INT(v[0].pid, 77);
    CHECK_INT(v[0].payload_len, 0);
    CHECK_INT(v[1].type, 17);
    CHECK_INT(v[1].flags, NLM_F_REQUEST | NLM_F_ACK);
    CHECK_INT(v[1].payload_len, 8);
    CHECK_INT(v[2].seq, 12);
}

/* ================================================================== parser */

TEST(nl_msg_next_validates_lengths) {
    uint8_t buf[64];
    struct nlmsghdr h;
    ws_nl_msg_view_t v;
    size_t off;

    memset(buf, 0, sizeof buf);
    memset(&h, 0, sizeof h);
    h.nlmsg_type = 20;

    /* Empty input is a clean end. */
    off = 0;
    CHECK(ws_nl_msg_next(buf, 0, &off, &v) == 0);
    off = 0;
    CHECK(ws_nl_msg_next(NULL, 0, &off, &v) == 0);

    /* A header that does not fit. */
    off = 0;
    CHECK(ws_nl_msg_next(buf, 15, &off, &v) == -1);

    /* nlmsg_len smaller than the header. */
    h.nlmsg_len = 15;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 32, &off, &v) == -1);
    h.nlmsg_len = 0;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 32, &off, &v) == -1);

    /* nlmsg_len larger than what is there. */
    h.nlmsg_len = 33;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 32, &off, &v) == -1);
    h.nlmsg_len = UINT32_MAX;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 32, &off, &v) == -1);

    /* The last message may lack its padding. */
    h.nlmsg_len = 18;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 18, &off, &v) == 1);
    CHECK_INT(v.payload_len, 2);
    CHECK_INT(off, 18);
    CHECK(ws_nl_msg_next(buf, 18, &off, &v) == 0);

    /* A second header that is cut off. */
    h.nlmsg_len = 16;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 24, &off, &v) == 1);
    CHECK(ws_nl_msg_next(buf, 24, &off, &v) == -1);

    /* An offset beyond the buffer, missing arguments. */
    off = 65;
    CHECK(ws_nl_msg_next(buf, 64, &off, &v) == -1);
    CHECK(ws_nl_msg_next(buf, 64, NULL, &v) == -1);
    off = 0;
    CHECK(ws_nl_msg_next(buf, 64, &off, NULL) == -1);
}

TEST(nl_attr_next_validates_lengths) {
    uint8_t buf[32];
    struct nlattr a;
    ws_nl_attr_t out;
    size_t off;

    memset(buf, 0, sizeof buf);
    off = 0;
    CHECK(ws_nl_attr_next(buf, 0, &off, &out) == 0);
    off = 0;
    CHECK(ws_nl_attr_next(buf, 3, &off, &out) == -1); /* no room for a header */

    a.nla_type = 1;
    a.nla_len = 3; /* smaller than the header */
    memcpy(buf, &a, sizeof a);
    off = 0;
    CHECK(ws_nl_attr_next(buf, 8, &off, &out) == -1);

    a.nla_len = 9; /* larger than what is there */
    memcpy(buf, &a, sizeof a);
    off = 0;
    CHECK(ws_nl_attr_next(buf, 8, &off, &out) == -1);

    a.nla_len = 5; /* the last attribute without padding */
    a.nla_type = (uint16_t)(7 | NLA_F_NESTED | NLA_F_NET_BYTEORDER);
    memcpy(buf, &a, sizeof a);
    buf[4] = 0x42;
    off = 0;
    CHECK(ws_nl_attr_next(buf, 5, &off, &out) == 1);
    CHECK_INT(out.type, 7); /* the flag bits are not part of the type */
    CHECK(out.nested);
    CHECK_INT(out.len, 1);
    CHECK_INT(out.data[0], 0x42);
    CHECK(ws_nl_attr_next(buf, 5, &off, &out) == 0);

    /* Trailing bytes that cannot be an attribute. */
    a.nla_len = 4;
    memcpy(buf, &a, sizeof a);
    off = 0;
    CHECK(ws_nl_attr_next(buf, 6, &off, &out) == 1);
    CHECK(ws_nl_attr_next(buf, 6, &off, &out) == -1);
    CHECK_INT(attr_count(buf, 6), -1);
}

TEST(nl_attr_getters) {
    static const uint8_t bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    ws_nl_attr_t a;
    uint8_t u8 = 0;
    uint16_t u16 = 0, want16;
    uint32_t u32 = 0, want32;
    uint64_t u64 = 0, want64;
    char s[5];

    memset(&a, 0, sizeof a);
    a.data = bytes;
    memcpy(&want16, bytes, sizeof want16);
    memcpy(&want32, bytes, sizeof want32);
    memcpy(&want64, bytes, sizeof want64);

    a.len = 8;
    CHECK(ws_nl_attr_u8(&a, &u8) == 0 && u8 == 1);
    CHECK(ws_nl_attr_u16(&a, &u16) == 0 && u16 == want16);
    CHECK(ws_nl_attr_u32(&a, &u32) == 0 && u32 == want32);
    CHECK(ws_nl_attr_u64(&a, &u64) == 0 && u64 == want64);
    a.len = 7;
    CHECK(ws_nl_attr_u64(&a, &u64) != 0);
    a.len = 3;
    CHECK(ws_nl_attr_u32(&a, &u32) != 0);
    a.len = 1;
    CHECK(ws_nl_attr_u16(&a, &u16) != 0);
    a.len = 0;
    CHECK(ws_nl_attr_u8(&a, &u8) != 0);

    /* Strings come with or without the NUL, and must fit. */
    a.data = (const uint8_t *)"wg0\0junk";
    a.len = 8;
    CHECK(ws_nl_attr_str(&a, s, sizeof s) == 0);
    CHECK_STR(s, "wg0");
    a.data = (const uint8_t *)"veth";
    a.len = 4;
    CHECK(ws_nl_attr_str(&a, s, sizeof s) == 0);
    CHECK_STR(s, "veth");
    a.data = (const uint8_t *)"bridge";
    a.len = 6;
    CHECK(ws_nl_attr_str(&a, s, sizeof s) != 0);
    CHECK_STR(s, "");
    a.len = 0;
    CHECK(ws_nl_attr_str(&a, s, sizeof s) == 0);
    CHECK_STR(s, "");
    CHECK(ws_nl_attr_str(&a, s, 0) != 0);
}

/*
 * NLMSG_ALIGN / NLA_ALIGN wrap to 0 for the last three values of size_t. A
 * length that is aligned before it is compared with what is left must not
 * come out small: the builder would then "fit" anything and a parser would
 * never advance.
 */
TEST(nl_align_never_wraps) {
    static const size_t top[] = {SIZE_MAX, SIZE_MAX - 1, SIZE_MAX - 2};
    uint8_t buf[64], data[4] = {1, 2, 3, 4};
    ws_nl_msg_t m;
    ws_nl_msg_view_t v;
    ws_nl_attr_t a;
    struct nlmsghdr h;
    struct nlattr na;
    size_t i, off;

    CHECK(ws_nl_align(0) == 0);
    CHECK(ws_nl_align(1) == 4);
    CHECK(ws_nl_align(4) == 4);
    CHECK(ws_nl_align(5) == 8);
    CHECK(ws_nl_align(65535) == 65536);
    CHECK(ws_nl_align(SIZE_MAX - 3) == SIZE_MAX - 3); /* the largest multiple of 4 */
    for (i = 0; i < ARRAY_LEN(top); i++) {
        CHECK(ws_nl_align(top[i]) == SIZE_MAX); /* saturated, not 0 */
        CHECK(ws_nl_align(top[i]) >= top[i]);

        /* The builder refuses such a length and writes nothing. */
        ws_nl_msg_init(&m, buf, sizeof buf);
        REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST, 1) == 0);
        CHECK(ws_nl_msg_put_raw(&m, data, top[i]) != 0);
        CHECK_INT(m.len, 16);
        CHECK(m.failed);
        ws_nl_msg_init(&m, buf, sizeof buf);
        REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST, 1) == 0);
        CHECK(ws_nl_put(&m, 1, data, top[i]) != 0);
        CHECK_INT(m.len, 16);
    }

    /* A parser always moves on: an unpadded last message or attribute ends the iteration. */
    memset(buf, 0, sizeof buf);
    memset(&h, 0, sizeof h);
    h.nlmsg_len = 17;
    memcpy(buf, &h, sizeof h);
    off = 0;
    CHECK_INT(ws_nl_msg_next(buf, 17, &off, &v), 1);
    CHECK_INT(off, 17);
    CHECK_INT(v.payload_len, 1);
    CHECK_INT(ws_nl_msg_next(buf, 17, &off, &v), 0);
    na.nla_len = 5;
    na.nla_type = 7;
    memcpy(buf, &na, sizeof na);
    off = 0;
    CHECK_INT(ws_nl_attr_next(buf, 5, &off, &a), 1);
    CHECK_INT(off, 5);
    CHECK_INT(ws_nl_attr_next(buf, 5, &off, &a), 0);
}

/* ============================================================ transactions */

#define TEST_PORTID 4242U

static int g_cb_calls;
static int g_cb_fail_at;

static int count_cb(const ws_nl_msg_view_t *v, void *arg) {
    int *sum = arg;

    g_cb_calls++;
    *sum += (int)v->type;
    return g_cb_calls == g_cb_fail_at ? -1 : 0;
}

/* Appends an NLMSG_ERROR (the ACK when code is 0) as the kernel would send it. */
static void put_error(ws_nl_msg_t *m, uint32_t seq, int code, const char *extack, bool capped) {
    struct nlmsgerr e;
    uint16_t flags = 0;

    memset(&e, 0, sizeof e);
    e.error = -code;
    e.msg.nlmsg_len = 16 + 8;
    e.msg.nlmsg_seq = seq;
    if (capped) {
        flags |= NLM_F_CAPPED;
    }
    if (extack != NULL) {
        flags |= NLM_F_ACK_TLVS;
    }
    (void)ws_nl_msg_begin(m, NLMSG_ERROR, flags, seq);
    (void)ws_nl_msg_put_raw(m, &e, sizeof e);
    if (!capped) {
        static const uint8_t echoed[8] = {0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};

        (void)ws_nl_msg_put_raw(m, echoed, sizeof echoed); /* the request's payload */
    }
    if (extack != NULL) {
        (void)ws_nl_put_u32(m, NLMSGERR_ATTR_OFFS, 20);
        (void)ws_nl_put_strz(m, NLMSGERR_ATTR_MSG, extack);
    }
    (void)ws_nl_msg_end(m);
}

static void put_data(ws_nl_msg_t *m, uint16_t type, uint32_t seq) {
    static const uint8_t body[4] = {1, 2, 3, 4};

    (void)ws_nl_msg_begin(m, type, NLM_F_MULTI, seq);
    (void)ws_nl_msg_put_raw(m, body, sizeof body);
    (void)ws_nl_msg_end(m);
}

/* One part of a dump with the given flags (NLM_F_MULTI, NLM_F_DUMP_INTR). */
static void put_part(ws_nl_msg_t *m, uint16_t type, uint32_t seq, uint16_t flags) {
    static const uint8_t body[4] = {1, 2, 3, 4};

    (void)ws_nl_msg_begin(m, type, flags, seq);
    (void)ws_nl_msg_put_raw(m, body, sizeof body);
    (void)ws_nl_msg_end(m);
}

static void put_done_flags(ws_nl_msg_t *m, uint32_t seq, int code, uint16_t flags) {
    int32_t v = -code;

    (void)ws_nl_msg_begin(m, NLMSG_DONE, flags, seq);
    (void)ws_nl_msg_put_raw(m, &v, sizeof v);
    (void)ws_nl_msg_end(m);
}

static void put_done(ws_nl_msg_t *m, uint32_t seq, int code) { put_done_flags(m, seq, code, NLM_F_MULTI); }

static void reply_init(ws_nl_msg_t *m, uint8_t *buf, size_t cap) {
    ws_nl_msg_init(m, buf, cap);
    m->pid = TEST_PORTID;
}

TEST(txn_ack_ends_a_request) {
    uint8_t buf[256];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    int sum = 0;

    g_cb_calls = 0;
    g_cb_fail_at = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    REQUIRE(ws_nl_txn_expect(&t, 100) == 0);
    CHECK(!ws_nl_txn_done(&t));

    /* A reply message followed by the ACK, in one datagram. */
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWLINK, 100);
    put_error(&m, 100, 0, NULL, true);
    REQUIRE(ws_nl_msg_ok(&m));
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, 0);
    CHECK_INT(g_cb_calls, 1);
    CHECK_INT(sum, RTM_NEWLINK);
    CHECK(!t.cb_failed);

    /* What arrives after the end is ignored. */
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWLINK, 100);
    put_error(&m, 100, ENOENT, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK_INT(g_cb_calls, 1);
    CHECK_INT(t.kerr, 0);
}

TEST(txn_error_and_extack) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    ws_nl_txn_t t;

    /* NETLINK_CAP_ACK: only the request's header is echoed. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 7) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 7, EEXIST, "Chain already exists", true);
    REQUIRE(ws_nl_msg_ok(&m));
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EEXIST);
    CHECK_STR(t.extack, "Chain already exists");

    /* Without it the whole request comes back before the attributes. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 8) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 8, ENODEV, "No such \x01 device", false);
    REQUIRE(ws_nl_msg_ok(&m));
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK_INT(t.kerr, ENODEV);
    CHECK_STR(t.extack, "No such ? device"); /* control characters do not reach the log */

    /* No explanation. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 9) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 9, EPERM, NULL, false);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK_INT(t.kerr, EPERM);
    CHECK_STR(t.extack, "");

    /* A very long explanation is cut, not overflowed. */
    {
        char longmsg[400];

        memset(longmsg, 'e', sizeof longmsg - 1);
        longmsg[sizeof longmsg - 1] = '\0';
        ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
        REQUIRE(ws_nl_txn_expect(&t, 10) == 0);
        reply_init(&m, buf, sizeof buf);
        put_error(&m, 10, EINVAL, longmsg, true);
        REQUIRE(ws_nl_msg_ok(&m));
        CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
        CHECK_INT(t.kerr, EINVAL);
        CHECK_INT(strlen(t.extack), WS_NL_EXTACK_MAX - 1);
    }

    /* An error message too short for its code, and codes that are not errnos. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 11) == 0);
    reply_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, NLMSG_ERROR, 0, 11);
    (void)ws_nl_msg_end(&m);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EBADMSG);

    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 12) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 12, -5, NULL, true); /* a positive "error" field */
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK_INT(t.kerr, EPROTO);

    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 13) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 13, 70000, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK_INT(t.kerr, EPROTO);
}

TEST(txn_skips_foreign_messages) {
    uint8_t buf[256];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    int sum = 0;

    g_cb_calls = 0;
    g_cb_fail_at = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    REQUIRE(ws_nl_txn_expect(&t, 50) == 0);

    /* Another sequence number: the leftovers of a request that timed out. */
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWLINK, 49);
    put_error(&m, 49, ENOENT, NULL, true);
    put_done(&m, 51, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, 0);
    CHECK_INT(g_cb_calls, 0);

    /* The right sequence number for another port id. */
    reply_init(&m, buf, sizeof buf);
    m.pid = TEST_PORTID + 1;
    put_data(&m, RTM_NEWLINK, 50);
    put_error(&m, 50, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    CHECK_INT(g_cb_calls, 0);
    reply_init(&m, buf, sizeof buf);
    m.pid = 0; /* a notification */
    put_error(&m, 50, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));

    /* NLMSG_NOOP is not an answer. */
    reply_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, NLMSG_NOOP, 0, 50);
    (void)ws_nl_msg_end(&m);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));

    reply_init(&m, buf, sizeof buf);
    put_error(&m, 50, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, 0);
}

TEST(txn_dump) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    int sum = 0;

    /* Two datagrams of parts, then NLMSG_DONE. */
    g_cb_calls = 0;
    g_cb_fail_at = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    REQUIRE(ws_nl_txn_expect(&t, 5) == 0);
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWROUTE, 5);
    put_data(&m, RTM_NEWROUTE, 5);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWROUTE, 5);
    put_done(&m, 5, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(g_cb_calls, 3);
    CHECK_INT(sum, 3 * RTM_NEWROUTE);
    CHECK_INT(t.kerr, 0);

    /* The end of a dump can report that the dump failed. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 6) == 0);
    reply_init(&m, buf, sizeof buf);
    put_done(&m, 6, ENOMEM);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, ENOMEM);

    /* An NLMSG_DONE without a payload is fine too. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 6) == 0);
    reply_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, NLMSG_DONE, NLM_F_MULTI, 6);
    (void)ws_nl_msg_end(&m);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, 0);

    /* A dump that is refused outright. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 6) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 6, EPERM, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EPERM);

    /* A failing callback is remembered and not called again; the dump is still read to its end. */
    g_cb_calls = 0;
    g_cb_fail_at = 2;
    sum = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    REQUIRE(ws_nl_txn_expect(&t, 7) == 0);
    reply_init(&m, buf, sizeof buf);
    put_data(&m, RTM_NEWROUTE, 7);
    put_data(&m, RTM_NEWROUTE, 7);
    put_data(&m, RTM_NEWROUTE, 7);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(t.cb_failed);
    CHECK(!ws_nl_txn_done(&t));
    CHECK_INT(g_cb_calls, 2);
    reply_init(&m, buf, sizeof buf);
    put_done(&m, 7, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    g_cb_fail_at = 0;

    /* The kernel lost messages. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 8) == 0);
    reply_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, NLMSG_OVERRUN, 0, 8);
    (void)ws_nl_msg_end(&m);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EOVERFLOW);
}

/*
 * NLM_F_DUMP_INTR: the table changed while the kernel dumped it. The reply
 * state machine has to notice the flag on whichever message carries it,
 * stop handing parts to the callback, and still read the dump to its end
 * so that the caller can ask again on a socket that is in step.
 */
TEST(txn_dump_interrupted) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    int sum = 0;

    /* The flag sits on one part in the middle; the kernel sets it only once. */
    g_cb_calls = 0;
    g_cb_fail_at = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    t.dump = true;
    REQUIRE(ws_nl_txn_expect(&t, 30) == 0);
    CHECK(!t.dump_intr);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 30, NLM_F_MULTI);
    put_part(&m, RTM_NEWROUTE, 30, NLM_F_MULTI | NLM_F_DUMP_INTR);
    put_part(&m, RTM_NEWROUTE, 30, NLM_F_MULTI);
    REQUIRE(ws_nl_msg_ok(&m));
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(t.dump_intr);
    CHECK(!ws_nl_txn_done(&t)); /* not an end: the rest is still to be read */
    CHECK_INT(g_cb_calls, 1);   /* the part before the flag; nothing from it on */
    CHECK_INT(sum, RTM_NEWROUTE);
    CHECK(!t.cb_failed);
    CHECK_INT(t.kerr, 0);
    /* A later datagram without the flag does not clear it, and its parts are not delivered. */
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 30, NLM_F_MULTI);
    put_done(&m, 30, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(t.dump_intr);
    CHECK_INT(g_cb_calls, 1);
    CHECK_INT(t.kerr, 0); /* not an error of the kernel: the caller reads the dump again */

    /* The flag on the very first part: the callback sees nothing at all. */
    g_cb_calls = 0;
    sum = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    t.dump = true;
    REQUIRE(ws_nl_txn_expect(&t, 31) == 0);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 31, NLM_F_MULTI | NLM_F_DUMP_INTR);
    put_part(&m, RTM_NEWROUTE, 31, NLM_F_MULTI);
    put_done(&m, 31, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(t.dump_intr);
    CHECK_INT(g_cb_calls, 0);

    /* The change can be noticed as late as NLMSG_DONE. */
    g_cb_calls = 0;
    sum = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    t.dump = true;
    REQUIRE(ws_nl_txn_expect(&t, 32) == 0);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 32, NLM_F_MULTI);
    put_done_flags(&m, 32, 0, NLM_F_MULTI | NLM_F_DUMP_INTR);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(t.dump_intr);
    CHECK_INT(g_cb_calls, 1);

    /* An interrupted dump that also failed: the kernel's error is kept. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    t.dump = true;
    REQUIRE(ws_nl_txn_expect(&t, 33) == 0);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 33, NLM_F_MULTI | NLM_F_DUMP_INTR);
    put_done(&m, 33, ENOMEM);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(t.dump_intr);
    CHECK_INT(t.kerr, ENOMEM);

    /* The flag on messages that are not ours (another sequence number, another port) means nothing. */
    g_cb_calls = 0;
    sum = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    t.dump = true;
    REQUIRE(ws_nl_txn_expect(&t, 34) == 0);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 99, NLM_F_MULTI | NLM_F_DUMP_INTR);
    put_done_flags(&m, 99, 0, NLM_F_MULTI | NLM_F_DUMP_INTR);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    reply_init(&m, buf, sizeof buf);
    m.pid = TEST_PORTID + 1;
    put_part(&m, RTM_NEWROUTE, 34, NLM_F_MULTI | NLM_F_DUMP_INTR);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!t.dump_intr);
    CHECK(!ws_nl_txn_done(&t));
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWROUTE, 34, NLM_F_MULTI);
    put_done(&m, 34, 0);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(!t.dump_intr); /* an undisturbed dump is delivered whole */
    CHECK_INT(g_cb_calls, 1);

    /* Outside a dump the bit has no meaning: a plain request is not held up by it. */
    g_cb_calls = 0;
    sum = 0;
    ws_nl_txn_init(&t, TEST_PORTID, count_cb, &sum);
    REQUIRE(ws_nl_txn_expect(&t, 35) == 0);
    reply_init(&m, buf, sizeof buf);
    put_part(&m, RTM_NEWLINK, 35, NLM_F_DUMP_INTR);
    put_error(&m, 35, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(!t.dump_intr);
    CHECK_INT(g_cb_calls, 1);
}

/*
 * The echoed request in an extended ACK is skipped by its aligned length.
 * A length whose alignment reaches past the message must end the search
 * for the explanation, not move the offset out of the buffer (the buffer
 * is exactly as long as the message, so ASan sees any step too far).
 */
TEST(txn_extack_alignment_stays_inside) {
    const size_t total = 16 + 4 + 19; /* nlmsghdr, error code, echoed request of 19 bytes */
    uint8_t *buf = calloc(1, total);
    struct nlmsghdr h, orig;
    int32_t code = -EINVAL;
    ws_nl_txn_t t;

    REQUIRE(buf != NULL);
    memset(&h, 0, sizeof h);
    h.nlmsg_len = (uint32_t)total;
    h.nlmsg_type = NLMSG_ERROR;
    h.nlmsg_flags = NLM_F_ACK_TLVS; /* not capped: the payload of the request is said to follow */
    h.nlmsg_seq = 40;
    h.nlmsg_pid = TEST_PORTID;
    memcpy(buf, &h, sizeof h);
    memcpy(buf + 16, &code, sizeof code);
    memset(&orig, 0, sizeof orig);
    orig.nlmsg_len = 19; /* fits; aligned to 20 it would not */
    memcpy(buf + 20, &orig, sizeof orig);
    memset(buf + 36, 'x', 3);

    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 40) == 0);
    CHECK(ws_nl_txn_feed(&t, buf, total) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EINVAL);
    CHECK_STR(t.extack, "");
    free(buf);
}

/* An nfnetlink batch: begin (seq 20), three messages (21..23), end (24). */
TEST(txn_batch) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    uint32_t seq;

    /* All three acknowledged, in two datagrams. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    ws_nl_txn_set_fatal(&t, 20);
    for (seq = 21; seq <= 23; seq++) {
        REQUIRE(ws_nl_txn_expect(&t, seq) == 0);
    }
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 20, 0, NULL, true); /* newer kernels acknowledge the begin: not counted */
    put_error(&m, 21, 0, NULL, true);
    put_error(&m, 22, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 22, 0, NULL, true); /* a repeated ACK does not count twice */
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 23, 0, NULL, true);
    put_error(&m, 24, 0, NULL, true); /* and the end */
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(!t.aborted);
    CHECK_INT(t.kerr, 0);

    /* One message is refused: the first error is the one reported, and all answers are awaited. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    ws_nl_txn_set_fatal(&t, 20);
    for (seq = 21; seq <= 23; seq++) {
        REQUIRE(ws_nl_txn_expect(&t, seq) == 0);
    }
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 21, 0, NULL, true);
    put_error(&m, 22, EEXIST, "first", true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(!ws_nl_txn_done(&t));
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 23, ENOENT, "second", true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EEXIST);
    CHECK_STR(t.extack, "first");

    /* The batch as a whole is refused (no nf_tables): nothing else will come. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    ws_nl_txn_set_fatal(&t, 20);
    for (seq = 21; seq <= 23; seq++) {
        REQUIRE(ws_nl_txn_expect(&t, seq) == 0);
    }
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 20, EOPNOTSUPP, NULL, true);
    put_error(&m, 21, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK(t.aborted);
    CHECK_INT(t.kerr, EOPNOTSUPP);
    CHECK_INT(t.remaining, 3);

    /* More sequence numbers than a transaction holds. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    for (seq = 0; seq < WS_NL_TXN_MAX; seq++) {
        REQUIRE(ws_nl_txn_expect(&t, seq + 1) == 0);
    }
    CHECK(ws_nl_txn_expect(&t, 99) != 0);
    CHECK_INT(t.remaining, WS_NL_TXN_MAX);
}

TEST(txn_rejects_malformed_datagrams) {
    uint8_t buf[64];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    struct nlmsghdr h;

    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 1) == 0);

    CHECK(ws_nl_txn_feed(&t, buf, 0) == 0); /* an empty datagram is harmless */
    memset(buf, 0xff, sizeof buf);
    CHECK(ws_nl_txn_feed(&t, buf, 7) != 0);
    CHECK(ws_nl_txn_feed(&t, buf, sizeof buf) != 0); /* nlmsg_len 0xffffffff */

    /* A good message followed by a broken one: the good one counts, the datagram is still bad. */
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 1, 0, NULL, true);
    REQUIRE(ws_nl_msg_ok(&m));
    memset(&h, 0, sizeof h);
    h.nlmsg_len = 8;
    memcpy(buf + m.len, &h, sizeof h);
    CHECK(ws_nl_txn_feed(&t, buf, m.len + sizeof h) != 0);
    CHECK(ws_nl_txn_done(&t));
}

/* ================================================================ WireGuard */

static void fill_key(uint8_t key[32], uint8_t first) {
    int i;

    for (i = 0; i < 32; i++) {
        key[i] = (uint8_t)(first + i);
    }
}

TEST(wg_set_device_message) {
    static const struct {
        const char *ep;
        size_t sockaddr_len;
        int family;
    } cases[] = {
        {"162.159.192.7:2408", sizeof(struct sockaddr_in), AF_INET},
        {"[2606:4700:d0::a29f:c007]:500", sizeof(struct sockaddr_in6), AF_INET6},
    };
    uint8_t priv[32], pub[32];
    size_t c;

    fill_key(priv, 0x10);
    fill_key(pub, 0x80);
    for (c = 0; c < ARRAY_LEN(cases); c++) {
        ws_endpoint_t ep = ep_of(cases[c].ep);
        uint8_t buf[1024];
        ws_nl_msg_t m;
        ws_nl_msg_view_t v[2];
        struct genlmsghdr gh;
        ws_nl_attr_t a, peers, peer, ips, ip, f;
        const uint8_t *attrs;
        size_t attrs_len, off;
        uint16_t u16 = 0;
        uint32_t u32 = 0;
        uint8_t u8 = 1;

        ws_nl_msg_init(&m, buf, sizeof buf);
        REQUIRE(ws_wg_build_set_device(&m, 0x1c, 99, priv, pub, &ep) == 0);
        REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 1);
        CHECK_INT(v[0].type, 0x1c);
        CHECK_INT(v[0].flags, NLM_F_REQUEST | NLM_F_ACK);
        CHECK_INT(v[0].seq, 99);
        CHECK_INT(v[0].pid, 0);
        REQUIRE(v[0].payload_len >= GENL_HDRLEN);
        memcpy(&gh, v[0].payload, sizeof gh);
        CHECK_INT(gh.cmd, WG_CMD_SET_DEVICE);
        CHECK_INT(gh.version, WG_GENL_VERSION);
        CHECK_INT(gh.reserved, 0);
        attrs = v[0].payload + GENL_HDRLEN;
        attrs_len = v[0].payload_len - GENL_HDRLEN;
        CHECK_INT(attr_count(attrs, attrs_len), 4);

        REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_IFNAME, &a));
        CHECK(attr_is_str(&a, "wg0"));
        REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_PRIVATE_KEY, &a));
        CHECK(attr_is_bytes(&a, priv, 32));
        REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_FLAGS, &a));
        CHECK(a.len == 4 && ws_nl_attr_u32(&a, &u32) == 0 && u32 == WGDEVICE_F_REPLACE_PEERS);

        /* Exactly one peer, as a nested array element. */
        REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_PEERS, &peers));
        CHECK(peers.nested);
        CHECK_INT(attr_count(peers.data, peers.len), 1);
        off = 0;
        REQUIRE(ws_nl_attr_next(peers.data, peers.len, &off, &peer) == 1);
        CHECK(peer.nested);
        CHECK_INT(peer.type, 0);
        CHECK_INT(attr_count(peer.data, peer.len), 5);

        REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_PUBLIC_KEY, &a));
        CHECK(attr_is_bytes(&a, pub, 32));
        REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_FLAGS, &a));
        CHECK(a.len == 4 && ws_nl_attr_u32(&a, &u32) == 0 && u32 == WGPEER_F_REPLACE_ALLOWEDIPS);
        REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &a));
        CHECK(a.len == 2 && ws_nl_attr_u16(&a, &u16) == 0 && u16 == 25);

        /* The endpoint is exactly a sockaddr_in or a sockaddr_in6: the kernel ignores other sizes. */
        REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_ENDPOINT, &a));
        REQUIRE(a.len == cases[c].sockaddr_len);
        if (cases[c].family == AF_INET) {
            struct sockaddr_in sin;

            memcpy(&sin, a.data, sizeof sin);
            CHECK_INT(sin.sin_family, AF_INET);
            CHECK_INT(ntohs(sin.sin_port), 2408);
            CHECK(memcmp(&sin.sin_addr, ep.ip.addr.v4, 4) == 0);
        } else {
            struct sockaddr_in6 sin6;

            memcpy(&sin6, a.data, sizeof sin6);
            CHECK_INT(sin6.sin6_family, AF_INET6);
            CHECK_INT(ntohs(sin6.sin6_port), 500);
            CHECK(memcmp(&sin6.sin6_addr, ep.ip.addr.v6, 16) == 0);
            CHECK_INT(sin6.sin6_scope_id, 0);
            CHECK_INT(sin6.sin6_flowinfo, 0);
        }

        /* Allowed IPs: 0.0.0.0/0 and ::/0. */
        REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_ALLOWEDIPS, &ips));
        CHECK(ips.nested);
        CHECK_INT(attr_count(ips.data, ips.len), 2);
        off = 0;
        REQUIRE(ws_nl_attr_next(ips.data, ips.len, &off, &ip) == 1);
        CHECK(ip.nested);
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_FAMILY, &f));
        CHECK(f.len == 2 && ws_nl_attr_u16(&f, &u16) == 0 && u16 == AF_INET);
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_IPADDR, &f));
        CHECK(attr_is_bytes(&f, "\0\0\0\0", 4));
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_CIDR_MASK, &f));
        CHECK(f.len == 1 && ws_nl_attr_u8(&f, &u8) == 0 && u8 == 0);
        REQUIRE(ws_nl_attr_next(ips.data, ips.len, &off, &ip) == 1);
        CHECK(ip.nested);
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_FAMILY, &f));
        CHECK(f.len == 2 && ws_nl_attr_u16(&f, &u16) == 0 && u16 == AF_INET6);
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_IPADDR, &f));
        CHECK(attr_is_bytes(&f, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16));
        u8 = 1;
        REQUIRE(attr_find(ip.data, ip.len, WGALLOWEDIP_A_CIDR_MASK, &f));
        CHECK(f.len == 1 && ws_nl_attr_u8(&f, &u8) == 0 && u8 == 0);
    }
}

TEST(wg_set_device_endpoint_forms) {
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 162, 159, 192, 7};
    uint8_t buf[1024], priv[32], pub[32];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v[2];
    ws_nl_attr_t peers, peer, a;
    ws_endpoint_t ep;
    size_t off = 0;

    fill_key(priv, 1);
    fill_key(pub, 2);

    /* An IPv4-mapped endpoint is sent as IPv4, like the Go version's Unmap(). */
    memset(&ep, 0, sizeof ep);
    ep.ip.family = AF_INET6;
    memcpy(ep.ip.addr.v6, mapped, sizeof mapped);
    ep.port = 2408;
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_wg_build_set_device(&m, 0x1c, 1, priv, pub, &ep) == 0);
    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 1);
    REQUIRE(attr_find(v[0].payload + GENL_HDRLEN, v[0].payload_len - GENL_HDRLEN, WGDEVICE_A_PEERS, &peers));
    REQUIRE(ws_nl_attr_next(peers.data, peers.len, &off, &peer) == 1);
    REQUIRE(attr_find(peer.data, peer.len, WGPEER_A_ENDPOINT, &a));
    CHECK_INT(a.len, sizeof(struct sockaddr_in));

    /* No endpoint, no message. */
    memset(&ep, 0, sizeof ep);
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_wg_build_set_device(&m, 0x1c, 1, priv, pub, &ep) != 0);
    CHECK(!ws_nl_msg_ok(&m));
    ep = ep_of("162.159.192.7:2408");
    CHECK(ws_wg_build_set_device(NULL, 0x1c, 1, priv, pub, &ep) != 0);
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_wg_build_set_device(&m, 0x1c, 1, NULL, pub, &ep) != 0);
    CHECK(ws_wg_build_set_device(&m, 0x1c, 1, priv, NULL, &ep) != 0);
    CHECK(ws_wg_build_set_device(&m, 0x1c, 1, priv, pub, NULL) != 0);
}

TEST(wg_reset_and_get_messages) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v[2];
    struct genlmsghdr gh;
    ws_nl_attr_t a;
    const uint8_t *attrs;
    size_t attrs_len;
    uint32_t u32 = 0;

    /* Reset: the device name and the replace flag, and no peer. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_wg_build_reset_peers(&m, 0x1c, 5) == 0);
    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 1);
    CHECK_INT(v[0].type, 0x1c);
    CHECK_INT(v[0].flags, NLM_F_REQUEST | NLM_F_ACK);
    memcpy(&gh, v[0].payload, sizeof gh);
    CHECK_INT(gh.cmd, WG_CMD_SET_DEVICE);
    CHECK_INT(gh.version, WG_GENL_VERSION);
    attrs = v[0].payload + GENL_HDRLEN;
    attrs_len = v[0].payload_len - GENL_HDRLEN;
    CHECK_INT(attr_count(attrs, attrs_len), 2);
    REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_IFNAME, &a));
    CHECK(attr_is_str(&a, "wg0"));
    REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_FLAGS, &a));
    CHECK(ws_nl_attr_u32(&a, &u32) == 0 && u32 == WGDEVICE_F_REPLACE_PEERS);
    CHECK(!attr_find(attrs, attrs_len, WGDEVICE_A_PRIVATE_KEY, &a));
    CHECK(!attr_find(attrs, attrs_len, WGDEVICE_A_PEERS, &a));

    /* Get: a dump of the named device. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_wg_build_get_device(&m, 0x1c, 6) == 0);
    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 1);
    CHECK_INT(v[0].flags, NLM_F_REQUEST | NLM_F_DUMP);
    CHECK_INT(v[0].seq, 6);
    memcpy(&gh, v[0].payload, sizeof gh);
    CHECK_INT(gh.cmd, WG_CMD_GET_DEVICE);
    attrs = v[0].payload + GENL_HDRLEN;
    attrs_len = v[0].payload_len - GENL_HDRLEN;
    CHECK_INT(attr_count(attrs, attrs_len), 1);
    REQUIRE(attr_find(attrs, attrs_len, WGDEVICE_A_IFNAME, &a));
    CHECK(attr_is_str(&a, "wg0"));

    CHECK(ws_wg_build_reset_peers(NULL, 0x1c, 1) != 0);
    CHECK(ws_wg_build_get_device(NULL, 0x1c, 1) != 0);
}

TEST(wg_builders_never_overflow) {
    uint8_t full[1024], priv[32], pub[32];
    ws_endpoint_t ep = ep_of("[2606:4700:d0::a29f:c007]:500");
    ws_nl_msg_t m;
    size_t need, cap;

    fill_key(priv, 3);
    fill_key(pub, 4);
    ws_nl_msg_init(&m, full, sizeof full);
    REQUIRE(ws_wg_build_set_device(&m, 0x1c, 1, priv, pub, &ep) == 0);
    need = m.len;
    CHECK(need > 150 && need < sizeof full);
    for (cap = 0; cap <= need; cap++) {
        uint8_t *buf = malloc(cap == 0 ? 1 : cap);
        int rc;

        REQUIRE(buf != NULL);
        ws_nl_msg_init(&m, buf, cap);
        rc = ws_wg_build_set_device(&m, 0x1c, 1, priv, pub, &ep);
        CHECK_INT(rc == 0, cap == need);
        if (rc == 0) {
            CHECK(memcmp(buf, full, need) == 0);
        }
        free(buf);
    }

    ws_nl_msg_init(&m, full, sizeof full);
    REQUIRE(ws_wg_build_reset_peers(&m, 0x1c, 1) == 0);
    need = m.len;
    for (cap = 0; cap < need; cap++) {
        uint8_t *buf = malloc(cap == 0 ? 1 : cap);

        REQUIRE(buf != NULL);
        ws_nl_msg_init(&m, buf, cap);
        CHECK(ws_wg_build_reset_peers(&m, 0x1c, 1) != 0);
        ws_nl_msg_init(&m, buf, cap);
        CHECK(ws_wg_build_get_device(&m, 0x1c, 1) != 0 || cap >= 28);
        free(buf);
    }
}

/* Builds a WG_CMD_GET_DEVICE reply the way the kernel does. */
static size_t build_device_reply(uint8_t *buf, size_t cap, int peers, const void *endpoint, size_t endpoint_len,
                                 const void *handshake, size_t handshake_len) {
    static const uint8_t secret[32] = {0x53, 0x45, 0x43, 0x52, 0x45, 0x54};
    ws_nl_msg_t m;
    struct genlmsghdr gh;
    uint64_t rx = 123456789012ULL, tx = 9876543210ULL;
    ws_nl_msg_view_t v;
    size_t off = 0;
    int i;

    memset(&gh, 0, sizeof gh);
    gh.cmd = WG_CMD_GET_DEVICE;
    gh.version = WG_GENL_VERSION;
    ws_nl_msg_init(&m, buf, cap);
    (void)ws_nl_msg_begin(&m, 0x1c, NLM_F_MULTI, 1);
    (void)ws_nl_msg_put_raw(&m, &gh, sizeof gh);
    (void)ws_nl_put_u32(&m, WGDEVICE_A_IFINDEX, 7);
    (void)ws_nl_put_strz(&m, WGDEVICE_A_IFNAME, "wg0");
    (void)ws_nl_put(&m, WGDEVICE_A_PRIVATE_KEY, secret, sizeof secret);
    (void)ws_nl_put_u16(&m, WGDEVICE_A_LISTEN_PORT, 51820);
    if (peers > 0) {
        (void)ws_nl_nest_begin(&m, WGDEVICE_A_PEERS | NLA_F_NESTED);
        for (i = 0; i < peers; i++) {
            (void)ws_nl_nest_begin(&m, 0 | NLA_F_NESTED);
            (void)ws_nl_put(&m, WGPEER_A_PUBLIC_KEY, secret, sizeof secret);
            if (endpoint != NULL) {
                (void)ws_nl_put(&m, WGPEER_A_ENDPOINT, endpoint, endpoint_len);
            }
            if (handshake != NULL) {
                (void)ws_nl_put(&m, WGPEER_A_LAST_HANDSHAKE_TIME, handshake, handshake_len);
            }
            (void)ws_nl_put(&m, WGPEER_A_RX_BYTES, &rx, sizeof rx);
            (void)ws_nl_put(&m, WGPEER_A_TX_BYTES, &tx, sizeof tx);
            (void)ws_nl_nest_end(&m);
            rx = 1; /* a second peer has other counters: it must be ignored */
            tx = 2;
        }
        (void)ws_nl_nest_end(&m);
    }
    if (ws_nl_msg_end(&m) != 0 || ws_nl_msg_next(buf, m.len, &off, &v) != 1) {
        return 0;
    }
    /* The parser gets what follows the nlmsghdr. */
    memmove(buf, v.payload, v.payload_len);
    return v.payload_len;
}

TEST(wg_parse_device) {
    uint8_t buf[1024];
    struct sockaddr_in sin;
    struct sockaddr_in6 sin6;
    int64_t ts64[2] = {1796470272, 123456789};
    int32_t ts32[2] = {1700000000, 5};
    int64_t never[2] = {0, 0};
    ws_wg_peer_stats_t st;
    ws_endpoint_t want;
    char text[WS_ENDPOINT_STR_MAX];
    bool have;
    size_t len;

    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(2408);
    want = ep_of("162.159.192.7:2408");
    memcpy(&sin.sin_addr, want.ip.addr.v4, 4);

    /* One peer with everything. */
    len = build_device_reply(buf, sizeof buf, 1, &sin, sizeof sin, ts64, sizeof ts64);
    REQUIRE(len > 0);
    memset(&st, 0xff, sizeof st);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(have);
    CHECK(st.has_endpoint);
    CHECK(ws_endpoint_equal(&st.endpoint, &want));
    CHECK(ws_endpoint_format(&st.endpoint, text, sizeof text) == 0);
    CHECK_STR(text, "162.159.192.7:2408");
    CHECK_INT(st.last_handshake_sec, 1796470272);
    CHECK_INT(st.last_handshake_nsec, 123456789);
    CHECK_INT(st.rx_bytes, 123456789012LL);
    CHECK_INT(st.tx_bytes, 9876543210LL);

    /* Two peers: the first one is reported. A later message does not replace it. */
    len = build_device_reply(buf, sizeof buf, 2, &sin, sizeof sin, ts64, sizeof ts64);
    REQUIRE(len > 0);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK_INT(st.rx_bytes, 123456789012LL);
    len = build_device_reply(buf, sizeof buf, 1, NULL, 0, never, sizeof never);
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(st.has_endpoint);
    CHECK_INT(st.last_handshake_sec, 1796470272);

    /* An IPv6 endpoint, a peer that never shook hands. */
    memset(&sin6, 0, sizeof sin6);
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(500);
    want = ep_of("[2606:4700:d0::a29f:c007]:500");
    memcpy(&sin6.sin6_addr, want.ip.addr.v6, 16);
    len = build_device_reply(buf, sizeof buf, 1, &sin6, sizeof sin6, never, sizeof never);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(have && st.has_endpoint);
    CHECK(ws_endpoint_equal(&st.endpoint, &want));
    CHECK_INT(st.last_handshake_sec, 0);
    CHECK_INT(st.last_handshake_nsec, 0);

    /* A 32-bit timespec, and a peer without endpoint and handshake attributes. */
    len = build_device_reply(buf, sizeof buf, 1, NULL, 0, ts32, sizeof ts32);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(have);
    CHECK(!st.has_endpoint);
    CHECK_INT(st.last_handshake_sec, 1700000000);
    CHECK_INT(st.last_handshake_nsec, 5);
    len = build_device_reply(buf, sizeof buf, 1, NULL, 0, NULL, 0);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(have && !st.has_endpoint);
    CHECK_INT(st.last_handshake_sec, 0);

    /* An endpoint of a family the kernel does not use is no endpoint. */
    sin.sin_family = AF_UNIX;
    len = build_device_reply(buf, sizeof buf, 1, &sin, sizeof sin, never, sizeof never);
    have = false;
    REQUIRE(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(have && !st.has_endpoint);

    /* No peer at all: not an error here, the caller reports "wg0 has no peer". */
    len = build_device_reply(buf, sizeof buf, 0, NULL, 0, NULL, 0);
    REQUIRE(len > 0);
    have = false;
    CHECK(ws_wg_parse_device(buf, len, &st, &have) == 0);
    CHECK(!have);

    /* Broken replies. */
    len = build_device_reply(buf, sizeof buf, 1, &sin, sizeof sin, ts64, 12); /* odd timespec size */
    have = false;
    CHECK(ws_wg_parse_device(buf, len, &st, &have) != 0);
    CHECK(!have);
    len = build_device_reply(buf, sizeof buf, 1, &sin, sizeof sin, ts64, sizeof ts64);
    have = false;
    CHECK(ws_wg_parse_device(buf, len - 3, &st, &have) != 0); /* cut inside the last attribute */
    CHECK(ws_wg_parse_device(buf, 3, &st, &have) != 0);       /* shorter than the genl header */
    CHECK(ws_wg_parse_device(NULL, len, &st, &have) != 0);
    CHECK(ws_wg_parse_device(buf, len, NULL, &have) != 0);
    CHECK(ws_wg_parse_device(buf, len, &st, NULL) != 0);
}

/* ================================================================ nftables */

/* Decodes one NFTA_LIST_ELEM back into the description it was built from. */
static bool decode_expr(const ws_nl_attr_t *elem, ws_nft_expr_desc_t *d) {
    ws_nl_attr_t name, data, nest, value;
    char kind[16];

    memset(d, 0, sizeof *d);
    if (!elem->nested || elem->type != NFTA_LIST_ELEM || attr_count(elem->data, elem->len) != 2 ||
        !attr_find(elem->data, elem->len, NFTA_EXPR_NAME, &name) || ws_nl_attr_str(&name, kind, sizeof kind) != 0 ||
        name.len != strlen(kind) + 1 || !attr_find(elem->data, elem->len, NFTA_EXPR_DATA, &data) || !data.nested) {
        return false;
    }
    if (strcmp(kind, "meta") == 0) {
        d->kind = WS_NFT_EXPR_META;
        return attr_count(data.data, data.len) == 2 && attr_be32(data.data, data.len, NFTA_META_KEY, &d->meta_key) &&
               attr_be32(data.data, data.len, NFTA_META_DREG, &d->reg);
    }
    if (strcmp(kind, "cmp") == 0) {
        d->kind = WS_NFT_EXPR_CMP;
        if (attr_count(data.data, data.len) != 3 || !attr_be32(data.data, data.len, NFTA_CMP_SREG, &d->reg) ||
            !attr_be32(data.data, data.len, NFTA_CMP_OP, &d->cmp_op) ||
            !attr_find(data.data, data.len, NFTA_CMP_DATA, &nest) || !nest.nested ||
            attr_count(nest.data, nest.len) != 1 || !attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &value) ||
            value.len > sizeof d->data) {
            return false;
        }
        memcpy(d->data, value.data, value.len);
        d->data_len = (uint32_t)value.len;
        return true;
    }
    if (strcmp(kind, "immediate") == 0) {
        d->kind = WS_NFT_EXPR_IMMEDIATE;
        if (attr_count(data.data, data.len) != 2 || !attr_be32(data.data, data.len, NFTA_IMMEDIATE_DREG, &d->reg) ||
            !attr_find(data.data, data.len, NFTA_IMMEDIATE_DATA, &nest) || !nest.nested ||
            attr_count(nest.data, nest.len) != 1 || !attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &value) ||
            value.len > sizeof d->data) {
            return false;
        }
        memcpy(d->data, value.data, value.len);
        d->data_len = (uint32_t)value.len;
        return true;
    }
    if (strcmp(kind, "payload") == 0) {
        if (!attr_be32(data.data, data.len, NFTA_PAYLOAD_BASE, &d->base) ||
            !attr_be32(data.data, data.len, NFTA_PAYLOAD_OFFSET, &d->offset) ||
            !attr_be32(data.data, data.len, NFTA_PAYLOAD_LEN, &d->len)) {
            return false;
        }
        if (attr_find(data.data, data.len, NFTA_PAYLOAD_SREG, &nest)) {
            d->kind = WS_NFT_EXPR_PAYLOAD_WRITE;
            /* A write must not name a destination register: the kernel rejects both. */
            return attr_count(data.data, data.len) == 6 && !attr_find(data.data, data.len, NFTA_PAYLOAD_DREG, &nest) &&
                   attr_be32(data.data, data.len, NFTA_PAYLOAD_SREG, &d->reg) &&
                   attr_be32(data.data, data.len, NFTA_PAYLOAD_CSUM_TYPE, &d->csum_type) &&
                   attr_be32(data.data, data.len, NFTA_PAYLOAD_CSUM_OFFSET, &d->csum_offset);
        }
        d->kind = WS_NFT_EXPR_PAYLOAD_LOAD;
        return attr_count(data.data, data.len) == 4 && attr_be32(data.data, data.len, NFTA_PAYLOAD_DREG, &d->reg);
    }
    return false;
}

static bool expr_equal(const ws_nft_expr_desc_t *a, const ws_nft_expr_desc_t *b) {
    return a->kind == b->kind && a->reg == b->reg && a->meta_key == b->meta_key && a->cmp_op == b->cmp_op &&
           a->base == b->base && a->offset == b->offset && a->len == b->len && a->csum_type == b->csum_type &&
           a->csum_offset == b->csum_offset && a->data_len == b->data_len &&
           memcmp(a->data, b->data, sizeof a->data) == 0;
}

/* The attributes of an nf_tables message, after checking its nfgenmsg. */
static bool nft_attrs(const ws_nl_msg_view_t *v, uint8_t family, uint16_t res_id, const uint8_t **attrs,
                      size_t *len) {
    /* struct nfgenmsg: family, version, res_id in network byte order */
    if (v->payload_len < 4 || v->payload[0] != family || v->payload[1] != NFNETLINK_V0 ||
        v->payload[2] != (uint8_t)(res_id >> 8) || v->payload[3] != (uint8_t)(res_id & 0xff)) {
        return false;
    }
    *attrs = v->payload + 4;
    *len = v->payload_len - 4;
    return true;
}

static void check_chain_msg(const ws_nl_msg_view_t *v, const char *name, const char *hook_bytes) {
    const uint8_t *attrs;
    size_t len;
    ws_nl_attr_t a, hook, f;

    CHECK_INT(v->type, NFT_TYPE(NFT_MSG_NEWCHAIN));
    CHECK_INT(v->flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE); /* no NLM_F_EXCL: idempotent */
    REQUIRE(nft_attrs(v, NFPROTO_INET, 0, &attrs, &len));
    CHECK_INT(attr_count(attrs, len), 4);
    REQUIRE(attr_find(attrs, len, NFTA_CHAIN_TABLE, &a));
    CHECK(attr_is_str(&a, "warpsocks"));
    REQUIRE(attr_find(attrs, len, NFTA_CHAIN_NAME, &a));
    CHECK(attr_is_str(&a, name));
    REQUIRE(attr_find(attrs, len, NFTA_CHAIN_TYPE, &a));
    CHECK(attr_is_str(&a, "filter"));
    /* The policy is left to the kernel's default, NF_ACCEPT. */
    CHECK(!attr_find(attrs, len, NFTA_CHAIN_POLICY, &a));
    REQUIRE(attr_find(attrs, len, NFTA_CHAIN_HOOK, &hook));
    CHECK(hook.nested);
    CHECK_INT(attr_count(hook.data, hook.len), 2);
    REQUIRE(attr_find(hook.data, hook.len, NFTA_HOOK_HOOKNUM, &f));
    CHECK(attr_is_bytes(&f, hook_bytes, 4));
    REQUIRE(attr_find(hook.data, hook.len, NFTA_HOOK_PRIORITY, &f));
    CHECK(attr_is_bytes(&f, "\xff\xff\xff\x6a", 4)); /* htonl(-150), NF_IP_PRI_MANGLE */
}

static void check_flush_msg(const ws_nl_msg_view_t *v, const char *chain) {
    const uint8_t *attrs;
    size_t len;
    ws_nl_attr_t a;

    CHECK_INT(v->type, NFT_TYPE(NFT_MSG_DELRULE));
    CHECK_INT(v->flags, NLM_F_REQUEST | NLM_F_ACK);
    REQUIRE(nft_attrs(v, NFPROTO_INET, 0, &attrs, &len));
    /* Table and chain and nothing else: no handle means "every rule of the chain". */
    CHECK_INT(attr_count(attrs, len), 2);
    REQUIRE(attr_find(attrs, len, NFTA_RULE_TABLE, &a));
    CHECK(attr_is_str(&a, "warpsocks"));
    REQUIRE(attr_find(attrs, len, NFTA_RULE_CHAIN, &a));
    CHECK(attr_is_str(&a, chain));
}

static void check_rule_msg(const ws_nl_msg_view_t *v, const char *chain, const ws_endpoint_t *ep, bool outbound,
                           const uint8_t value[3]) {
    const uint8_t *attrs;
    size_t len, off = 0, i = 0;
    ws_nl_attr_t a, exprs, elem;
    ws_nft_expr_desc_t want[WS_NFT_REWRITE_EXPRS], got;

    CHECK_INT(v->type, NFT_TYPE(NFT_MSG_NEWRULE));
    CHECK_INT(v->flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND);
    REQUIRE(nft_attrs(v, NFPROTO_INET, 0, &attrs, &len));
    CHECK_INT(attr_count(attrs, len), 3);
    REQUIRE(attr_find(attrs, len, NFTA_RULE_TABLE, &a));
    CHECK(attr_is_str(&a, "warpsocks"));
    REQUIRE(attr_find(attrs, len, NFTA_RULE_CHAIN, &a));
    CHECK(attr_is_str(&a, chain));
    REQUIRE(attr_find(attrs, len, NFTA_RULE_EXPRESSIONS, &exprs));
    CHECK(exprs.nested);
    CHECK_INT(attr_count(exprs.data, exprs.len), WS_NFT_REWRITE_EXPRS);

    REQUIRE(ws_nft_build_rewrite_plan(&ep->ip, ep->port, outbound, value, want) == 0);
    while (ws_nl_attr_next(exprs.data, exprs.len, &off, &elem) == 1 && i < WS_NFT_REWRITE_EXPRS) {
        if (!decode_expr(&elem, &got)) {
            ws_test_failf(__FILE__, __LINE__, "%s: expression %zu does not decode", chain, i);
        } else if (!expr_equal(&got, &want[i])) {
            ws_test_failf(__FILE__, __LINE__, "%s: expression %zu differs from the plan", chain, i);
        }
        i++;
    }
    CHECK_INT(i, WS_NFT_REWRITE_EXPRS);
}

TEST(nft_apply_batch) {
    static const char *eps[] = {"162.159.192.7:2408", "[2606:4700:d0::a29f:c007]:500"};
    static const uint8_t reserved[3] = {93, 18, 7};
    static const uint8_t zero[3] = {0, 0, 0};
    size_t c;

    for (c = 0; c < ARRAY_LEN(eps); c++) {
        ws_endpoint_t ep = ep_of(eps[c]);
        uint8_t buf[WS_NFT_BATCH_CAP];
        ws_nl_msg_t m;
        ws_nl_msg_view_t v[16];
        const uint8_t *attrs;
        size_t len;
        ws_nl_attr_t a;
        uint32_t seq = 1000;
        int n, i;

        memset(buf, 0xaa, sizeof buf);
        ws_nl_msg_init(&m, buf, sizeof buf);
        REQUIRE(ws_nft_build_apply_batch(&m, &seq, &ep, reserved) == 0);
        CHECK(ws_nl_msg_ok(&m));
        n = split_msgs(buf, m.len, v, ARRAY_LEN(v));
        REQUIRE(n == 9);
        CHECK_INT(seq, 1009);
        for (i = 0; i < n; i++) {
            CHECK_INT(v[i].seq, 1000 + i); /* every message has its own sequence number */
            CHECK_INT(v[i].pid, 0);
        }

        /*
         * The frame: NFNL_MSG_BATCH_BEGIN and _END with the nf_tables
         * subsystem in res_id (network byte order). They do not ask for an
         * ACK; everything in between does.
         */
        CHECK_INT(v[0].type, NFNL_MSG_BATCH_BEGIN);
        CHECK_INT(v[0].flags, NLM_F_REQUEST);
        CHECK_INT(v[0].payload_len, 4);
        CHECK(memcmp(v[0].payload, "\x00\x00\x00\x0a", 4) == 0);
        CHECK_INT(v[8].type, NFNL_MSG_BATCH_END);
        CHECK_INT(v[8].flags, NLM_F_REQUEST);
        CHECK_INT(v[8].payload_len, 4);
        CHECK(memcmp(v[8].payload, "\x00\x00\x00\x0a", 4) == 0);
        for (i = 1; i < 8; i++) {
            CHECK((v[i].flags & (NLM_F_REQUEST | NLM_F_ACK)) == (NLM_F_REQUEST | NLM_F_ACK));
            CHECK_INT(v[i].type >> 8, NFNL_SUBSYS_NFTABLES);
            CHECK_INT(v[i].flags & NLM_F_EXCL, 0);
        }

        /* table inet warpsocks */
        CHECK_INT(v[1].type, NFT_TYPE(NFT_MSG_NEWTABLE));
        CHECK_INT(v[1].flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE);
        REQUIRE(nft_attrs(&v[1], NFPROTO_INET, 0, &attrs, &len));
        CHECK_INT(attr_count(attrs, len), 1);
        REQUIRE(attr_find(attrs, len, NFTA_TABLE_NAME, &a));
        CHECK(attr_is_str(&a, "warpsocks"));

        /* chain wg_out: hook output (3); chain wg_in: hook input (1) */
        check_chain_msg(&v[2], "wg_out", "\x00\x00\x00\x03");
        check_chain_msg(&v[3], "wg_in", "\x00\x00\x00\x01");
        /* the old rules go ... */
        check_flush_msg(&v[4], "wg_out");
        check_flush_msg(&v[5], "wg_in");
        /* ... and the new ones come, in the same transaction */
        check_rule_msg(&v[6], "wg_out", &ep, true, reserved);
        check_rule_msg(&v[7], "wg_in", &ep, false, zero);
    }
}

/* Spot checks of the raw bytes, independent of the decoder above. */
TEST(nft_rule_attributes_are_big_endian) {
    static const uint8_t reserved[3] = {93, 18, 7};
    ws_endpoint_t ep = ep_of("162.159.192.7:2408");
    uint8_t buf[WS_NFT_BATCH_CAP];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v[16];
    ws_nl_attr_t exprs, elem, data, a, nest;
    size_t off = 0;
    uint32_t seq = 1;
    int i;

    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nft_build_apply_batch(&m, &seq, &ep, reserved) == 0);
    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 9);
    REQUIRE(attr_find(v[6].payload + 4, v[6].payload_len - 4, NFTA_RULE_EXPRESSIONS, &exprs));

    for (i = 0; i < WS_NFT_REWRITE_EXPRS; i++) {
        REQUIRE(ws_nl_attr_next(exprs.data, exprs.len, &off, &elem) == 1);
        REQUIRE(attr_find(elem.data, elem.len, NFTA_EXPR_DATA, &data));
        switch (i) {
        case 0: /* meta nfproto => reg 1 */
            REQUIRE(attr_find(elem.data, elem.len, NFTA_EXPR_NAME, &a));
            CHECK(attr_is_str(&a, "meta"));
            REQUIRE(attr_find(data.data, data.len, NFTA_META_KEY, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x0f", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_META_DREG, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x01", 4));
            break;
        case 1: /* cmp eq reg 1 0x02: one raw byte */
            REQUIRE(attr_find(data.data, data.len, NFTA_CMP_OP, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x00", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_CMP_DATA, &nest));
            REQUIRE(attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &a));
            CHECK(attr_is_bytes(&a, "\x02", 1));
            break;
        case 3: /* cmp eq reg 1 0x11 (udp) */
            REQUIRE(attr_find(data.data, data.len, NFTA_CMP_DATA, &nest));
            REQUIRE(attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &a));
            CHECK(attr_is_bytes(&a, "\x11", 1));
            break;
        case 4: /* payload load 4b @ network header + 16 => reg 1 */
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_BASE, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x01", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_OFFSET, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x10", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_LEN, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x04", 4));
            break;
        case 5: /* the address, as on the wire */
            REQUIRE(attr_find(data.data, data.len, NFTA_CMP_DATA, &nest));
            REQUIRE(attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &a));
            CHECK(attr_is_bytes(&a, "\xa2\x9f\xc0\x07", 4));
            break;
        case 7: /* port 2408 = 0x0968, as on the wire */
            REQUIRE(attr_find(data.data, data.len, NFTA_CMP_DATA, &nest));
            REQUIRE(attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &a));
            CHECK(attr_is_bytes(&a, "\x09\x68", 2));
            break;
        case 8: /* immediate reg 1 <client_id> */
            REQUIRE(attr_find(elem.data, elem.len, NFTA_EXPR_NAME, &a));
            CHECK(attr_is_str(&a, "immediate"));
            REQUIRE(attr_find(data.data, data.len, NFTA_IMMEDIATE_DATA, &nest));
            REQUIRE(attr_find(nest.data, nest.len, NFTA_DATA_VALUE, &a));
            CHECK(attr_is_bytes(&a, reserved, 3));
            break;
        case 9: /* payload write reg 1 => 3b @ transport header + 9 csum_type 1 csum_off 6 */
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_SREG, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x01", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_BASE, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x02", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_OFFSET, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x09", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_LEN, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x03", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_CSUM_TYPE, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x01", 4));
            REQUIRE(attr_find(data.data, data.len, NFTA_PAYLOAD_CSUM_OFFSET, &a));
            CHECK(attr_is_bytes(&a, "\x00\x00\x00\x06", 4));
            break;
        default:
            break;
        }
    }
    CHECK(ws_nl_attr_next(exprs.data, exprs.len, &off, &elem) == 0);
}

TEST(nft_delete_batch) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    ws_nl_msg_view_t v[4];
    const uint8_t *attrs;
    size_t len;
    ws_nl_attr_t a;
    uint32_t seq = 7;

    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nft_build_delete_batch(&m, &seq) == 0);
    REQUIRE(split_msgs(buf, m.len, v, ARRAY_LEN(v)) == 3);
    CHECK_INT(seq, 10);
    CHECK_INT(v[0].type, NFNL_MSG_BATCH_BEGIN);
    CHECK(memcmp(v[0].payload, "\x00\x00\x00\x0a", 4) == 0);
    CHECK_INT(v[2].type, NFNL_MSG_BATCH_END);
    CHECK_INT(v[1].type, NFT_TYPE(NFT_MSG_DELTABLE));
    CHECK_INT(v[1].flags, NLM_F_REQUEST | NLM_F_ACK);
    CHECK_INT(v[1].seq, 8);
    /* Family and name are both there: without them the kernel would delete every table. */
    REQUIRE(nft_attrs(&v[1], NFPROTO_INET, 0, &attrs, &len));
    CHECK_INT(attr_count(attrs, len), 1);
    REQUIRE(attr_find(attrs, len, NFTA_TABLE_NAME, &a));
    CHECK(attr_is_str(&a, "warpsocks"));
}

TEST(nft_batches_never_overflow) {
    static const uint8_t reserved[3] = {93, 18, 7};
    ws_endpoint_t ep = ep_of("[2606:4700:d0::a29f:c007]:500");
    ws_endpoint_t invalid;
    uint8_t full[WS_NFT_BATCH_CAP];
    ws_nl_msg_t m;
    size_t need, cap;
    uint32_t seq = 1;

    ws_nl_msg_init(&m, full, sizeof full);
    REQUIRE(ws_nft_build_apply_batch(&m, &seq, &ep, reserved) == 0);
    need = m.len;
    /* The IPv6 batch is the larger one and must leave room in the buffer the runtime uses. */
    CHECK(need > 1000 && need < WS_NFT_BATCH_CAP / 2);
    for (cap = 0; cap <= need; cap++) {
        uint8_t *buf = malloc(cap == 0 ? 1 : cap);
        int rc;

        REQUIRE(buf != NULL);
        seq = 1;
        ws_nl_msg_init(&m, buf, cap);
        rc = ws_nft_build_apply_batch(&m, &seq, &ep, reserved);
        CHECK_INT(rc == 0, cap == need);
        if (rc == 0) {
            CHECK(memcmp(buf, full, need) == 0);
        }
        free(buf);
    }

    seq = 1;
    ws_nl_msg_init(&m, full, sizeof full);
    REQUIRE(ws_nft_build_delete_batch(&m, &seq) == 0);
    need = m.len;
    for (cap = 0; cap < need; cap++) {
        uint8_t *buf = malloc(cap == 0 ? 1 : cap);

        REQUIRE(buf != NULL);
        ws_nl_msg_init(&m, buf, cap);
        CHECK(ws_nft_build_delete_batch(&m, &seq) != 0);
        free(buf);
    }

    /* No endpoint: nothing is built. */
    memset(&invalid, 0, sizeof invalid);
    ws_nl_msg_init(&m, full, sizeof full);
    CHECK(ws_nft_build_apply_batch(&m, &seq, &invalid, reserved) != 0);
    CHECK_INT(m.len, 0);
    CHECK(ws_nft_build_apply_batch(NULL, &seq, &ep, reserved) != 0);
    CHECK(ws_nft_build_apply_batch(&m, NULL, &ep, reserved) != 0);
    CHECK(ws_nft_build_delete_batch(&m, NULL) != 0);
}

/* ============================================ live: read-only, unprivileged */

static int count_links_cb(const ws_nl_msg_view_t *v, void *arg) {
    int *n = arg;

    if (v->type == RTM_NEWLINK) {
        (*n)++;
    }
    return 0;
}

/* Opens a route socket, or reports why the live tests cannot run here. */
static bool live_open(ws_nl_sock_t *s) {
    char err[WS_ERR_MAX] = "";

    if (ws_nl_open(s, NETLINK_ROUTE, err, sizeof err) != 0) {
        (void)fprintf(stderr, "    note: no netlink here (%s), live test skipped\n", err);
        return false;
    }
    return true;
}

TEST(live_socket_options) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    struct timeval tv;
    socklen_t len = (socklen_t)sizeof tv;
    uint32_t a, b;

    ws_nl_close(&s); /* closing an unset socket is harmless */
    if (!live_open(&s)) {
        return;
    }
    CHECK(s.fd >= 0);
    CHECK(s.rbuf != NULL);
    CHECK_INT(s.rcap, WS_NL_RECV_BUF);
    CHECK(s.portid != 0);
    /* Nothing leaks into the hev child, and nothing blocks forever. */
    CHECK((fcntl(s.fd, F_GETFD) & FD_CLOEXEC) != 0);
    memset(&tv, 0, sizeof tv);
    REQUIRE(getsockopt(s.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    CHECK_INT(tv.tv_sec, WS_NL_TIMEOUT_SEC);
    memset(&tv, 0, sizeof tv);
    len = (socklen_t)sizeof tv;
    REQUIRE(getsockopt(s.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    CHECK_INT(tv.tv_sec, WS_NL_TIMEOUT_SEC);

    a = ws_nl_seq(&s);
    b = ws_nl_seq(&s);
    CHECK(a != 0 && b != 0 && a != b);
    s.seq = UINT32_MAX;
    CHECK_INT(ws_nl_seq(&s), 1); /* 0 is skipped */

    ws_nl_close(&s);
    CHECK_INT(s.fd, -1);
    CHECK(s.rbuf == NULL);
    ws_nl_close(&s); /* twice is harmless */
    ws_nl_close(NULL);
}

TEST(live_request_dump_and_errors) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    uint8_t buf[256];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;
    char err[WS_ERR_MAX] = "";
    int kerr = 0, links = 0;

    if (!live_open(&s)) {
        return;
    }
    memset(&ifi, 0, sizeof ifi);

    /* A request the kernel refuses: the errno and a text come back. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, ws_nl_seq(&s)) == 0);
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_put_strz(&m, IFLA_IFNAME, "ws-absent-0") == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_request(&s, &m, count_links_cb, &links, &kerr, err, sizeof err) != 0);
    CHECK_INT(kerr, ENODEV);
    CHECK(err[0] != '\0');
    CHECK_INT(links, 0);

    /* The same for a link that exists: one RTM_NEWLINK, then the ACK. */
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, ws_nl_seq(&s)) == 0);
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_put_strz(&m, IFLA_IFNAME, "lo") == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    err[0] = '\0';
    CHECK(ws_nl_request(&s, &m, count_links_cb, &links, &kerr, err, sizeof err) == 0);
    CHECK_STR(err, "");
    CHECK_INT(kerr, 0);
    CHECK_INT(links, 1);

    /* A dump: at least "lo". */
    links = 0;
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, ws_nl_seq(&s)) == 0);
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_dump(&s, &m, count_links_cb, &links, &kerr, err, sizeof err) == 0);
    CHECK(links >= 1);

    /* The exchange functions refuse what they could wait on forever. */
    CHECK(ws_nl_request(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0); /* a dump is not a request */
    CHECK_INT(kerr, EINVAL);
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST, ws_nl_seq(&s)) == 0); /* no NLM_F_ACK */
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_request(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0);
    CHECK(ws_nl_dump(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0);
    CHECK(ws_nl_batch(&s, &m, &kerr, err, sizeof err) != 0); /* not a batch */
    ws_nl_msg_init(&m, buf, sizeof buf);
    CHECK(ws_nl_request(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0); /* nothing built */
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, 1) == 0);
    CHECK(ws_nl_request(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0); /* not finished */
    CHECK(ws_nl_request(NULL, &m, NULL, NULL, &kerr, err, sizeof err) != 0);

    /* The socket is still in step after all that. */
    links = 0;
    ws_nl_msg_init(&m, buf, sizeof buf);
    REQUIRE(ws_nl_msg_begin(&m, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, ws_nl_seq(&s)) == 0);
    REQUIRE(ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) == 0);
    REQUIRE(ws_nl_msg_end(&m) == 0);
    CHECK(ws_nl_dump(&s, &m, count_links_cb, &links, NULL, NULL, 0) == 0);
    CHECK(links >= 1);

    ws_nl_close(&s);
    CHECK(ws_nl_request(&s, &m, NULL, NULL, &kerr, err, sizeof err) != 0); /* closed */
}

/* Whether the routes section of the family has a default route in the main table. */
static bool diag_has_default(const char *text, const char *section, const char *next_section, const char *dst) {
    const char *p = strstr(text, section), *end;
    char needle[64];

    if (p == NULL) {
        return false;
    }
    end = next_section != NULL ? strstr(p, next_section) : NULL;
    if (end == NULL) {
        end = p + strlen(p);
    }
    (void)snprintf(needle, sizeof needle, " dst=%s dev=", dst);
    while ((p = strstr(p, "\ntable=254")) != NULL && p < end) {
        const char *eol = strchr(p + 1, '\n');
        const char *hit = strstr(p, needle);

        if (hit != NULL && (eol == NULL || hit < eol)) {
            return true;
        }
        p++;
    }
    return false;
}

TEST(live_queries) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    ws_ip_t addrs[WS_NET_MAX_LOCAL_ADDRS], one[1];
    size_t count = 99, count1 = 99, i;
    char err[WS_ERR_MAX] = "";
    char *text;
    const char *p, *q;

    if (!live_open(&s)) {
        return;
    }
    ws_nl_close(&s);

    /* The container's own addresses: never loopback, link-local or multicast. */
    REQUIRE(ws_net_local_addrs(addrs, ARRAY_LEN(addrs), &count, err, sizeof err) == 0);
    CHECK(count <= ARRAY_LEN(addrs));
    for (i = 0; i < count; i++) {
        CHECK(ws_ip_is_valid(&addrs[i]));
        CHECK(!ws_ip_is_loopback(&addrs[i]));
        CHECK(!ws_ip_is_link_local(&addrs[i]));
        CHECK(!ws_ip_is_multicast(&addrs[i]));
    }
    /* A smaller array gets the first ones. */
    REQUIRE(ws_net_local_addrs(one, 1, &count1, err, sizeof err) == 0);
    CHECK_INT(count1, count < 1 ? count : 1);
    if (count >= 1) {
        CHECK(ws_ip_equal(&one[0], &addrs[0]));
    }
    REQUIRE(ws_net_local_addrs(NULL, 0, &count1, err, sizeof err) == 0);
    CHECK_INT(count1, 0);
    CHECK(ws_net_local_addrs(addrs, ARRAY_LEN(addrs), NULL, err, sizeof err) != 0);
    CHECK(ws_net_local_addrs(NULL, 4, &count1, err, sizeof err) != 0);

    (void)ws_net_ipv6_available(); /* either answer is right; it must not crash */

    /* The dump has its five sections, in order, and knows the loopback device. */
    text = diag_text();
    REQUIRE(text != NULL);
    p = text;
    CHECK(strncmp(p, "== links\n", 9) == 0);
    CHECK(strstr(text, "\nlo type=device mtu=") != NULL);
    CHECK(strstr(text, " state=") != NULL);
    q = strstr(p, "\n== rules v4\n");
    REQUIRE(q != NULL);
    p = strstr(q, "\n== routes v4 (main + 51820)\n");
    REQUIRE(p != NULL);
    q = strstr(p, "\n== rules v6\n");
    REQUIRE(q != NULL);
    p = strstr(q, "\n== routes v6 (main + 51820)\n");
    REQUIRE(p != NULL);
    CHECK(text[strlen(text) - 1] == '\n');
    CHECK(strstr(text, "<nil>/") == NULL);
    CHECK(strstr(text, "(null)") == NULL);
    /* The kernel's own first rule: priority 0, the local table. */
    CHECK(strstr(text, "\n0: lookup 255\n") != NULL);

    /* Two views of the same table agree. */
    CHECK_INT(ws_net_has_default_route(4),
              diag_has_default(text, "\n== routes v4 (main + 51820)\n", "\n== rules v6\n", "0.0.0.0/0"));
    CHECK_INT(ws_net_has_default_route(6), diag_has_default(text, "\n== routes v6 (main + 51820)\n", NULL, "::/0"));
    CHECK_INT(ws_net_has_default_route(0), ws_net_has_default_route(4)); /* anything but 6 means IPv4 */
    free(text);

    CHECK(ws_net_diag_dump(NULL) != 0);
}

TEST(live_wireguard_and_nftables_without_a_tunnel) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    ws_wg_peer_stats_t st;
    ws_nft_chain_count_t counts[4];
    size_t n = 99;
    char err[WS_ERR_MAX] = "";

    if (!live_open(&s)) {
        return;
    }
    ws_nl_close(&s);
    if (live_enabled() || if_nametoindex(WS_WG_IFNAME) != 0) {
        return; /* the kernel_ tests own wg0 */
    }

    /* No wg0: an error with a reason, and no statistics. */
    memset(&st, 0xff, sizeof st);
    CHECK(ws_net_wg_stats(&st, err, sizeof err) != 0);
    CHECK(err[0] != '\0');
    CHECK(!st.has_endpoint);
    CHECK_INT(st.rx_bytes, 0);
    CHECK(ws_net_wg_stats(NULL, err, sizeof err) != 0);

    /* nf_tables needs CAP_NET_ADMIN even to list: either an empty list or a reason. */
    err[0] = '\0';
    if (ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0) {
        CHECK(n <= ARRAY_LEN(counts));
    } else {
        CHECK(err[0] != '\0');
        CHECK_INT(n, 0);
    }
    CHECK(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), NULL, err, sizeof err) != 0);
    CHECK(ws_net_nft_rule_counts(NULL, 1, &n, err, sizeof err) != 0);
}

/* ============================== kernel: CAP_NET_ADMIN, throw-away namespace */

/* A new network namespace has "lo" down; the packet tests need it up. */
static bool loopback_up(void) {
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool ok = false;

    if (fd < 0) {
        return false;
    }
    memset(&ifr, 0, sizeof ifr);
    (void)ws_str_copy(ifr.ifr_name, sizeof ifr.ifr_name, "lo");
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP);
        ok = ioctl(fd, SIOCSIFFLAGS, &ifr) == 0;
    }
    (void)close(fd);
    return ok;
}

/* A UDP socket bound to the loopback address of the family, with a receive timeout. */
static int udp_bound(int family, ws_endpoint_t *self) {
    struct sockaddr_storage ss;
    socklen_t len = 0;
    struct timeval tv;
    ws_endpoint_t any = ep_of(family == AF_INET ? "127.0.0.1:0" : "[::1]:0");
    int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    if (fd < 0) {
        return -1;
    }
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof tv) != 0 ||
        ws_endpoint_to_sockaddr(&any, &ss, &len) != 0 || bind(fd, (const struct sockaddr *)&ss, len) != 0) {
        (void)close(fd);
        return -1;
    }
    len = (socklen_t)sizeof ss;
    if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0 ||
        ws_endpoint_from_sockaddr((const struct sockaddr *)&ss, len, self) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

/*
 * Sends a 32-byte datagram from one socket to another and reports bytes
 * 1..3 as they arrived. Every other byte must arrive unchanged.
 */
static bool udp_roundtrip(int from_fd, int to_fd, const ws_endpoint_t *to, uint8_t got[3]) {
    struct sockaddr_storage ss;
    socklen_t len = 0;
    uint8_t out[32], in[64];
    ssize_t n;
    size_t i;

    for (i = 0; i < sizeof out; i++) {
        out[i] = (uint8_t)(0xa0 + i);
    }
    if (ws_endpoint_to_sockaddr(to, &ss, &len) != 0 ||
        sendto(from_fd, out, sizeof out, 0, (const struct sockaddr *)&ss, len) != (ssize_t)sizeof out) {
        return false;
    }
    n = recv(to_fd, in, sizeof in, 0);
    if (n != (ssize_t)sizeof out) {
        return false; /* lost, e.g. dropped for a bad checksum */
    }
    for (i = 0; i < sizeof out; i++) {
        if ((i < 1 || i > 3) && in[i] != out[i]) {
            return false;
        }
    }
    memcpy(got, in + 1, 3);
    return true;
}

static int chain_rules(const ws_nft_chain_count_t *c, size_t n, const char *chain) {
    size_t i;

    for (i = 0; i < n; i++) {
        if (strcmp(c[i].chain, chain) == 0) {
            return c[i].rules;
        }
    }
    return -1;
}

/*
 * The rules do in the kernel what the plan says: datagrams to the endpoint
 * get the reserved bytes, datagrams from it get zeros, everything else is
 * left alone - and replacing the endpoint leaves exactly one rule per chain.
 */
static void run_rewrite_test(int family) {
    static const uint8_t reserved[3] = {93, 18, 7}, other[3] = {1, 2, 3}, untouched[3] = {0xa1, 0xa2, 0xa3};
    static const uint8_t zero[3] = {0, 0, 0};
    ws_endpoint_t ep_a, ep_b, ep_c;
    ws_nft_chain_count_t counts[8];
    size_t n = 0;
    uint8_t got[3];
    char err[WS_ERR_MAX] = "";
    int a, b, c;

    a = udp_bound(family, &ep_a); /* the "WARP endpoint" */
    b = udp_bound(family, &ep_b); /* a second endpoint to switch to */
    c = udp_bound(family, &ep_c); /* the "WireGuard socket" */
    if (a < 0 || b < 0 || c < 0) {
        if (family == AF_INET6) {
            (void)fprintf(stderr, "    note: no IPv6 loopback here, IPv6 rewrite not tested\n");
        } else {
            CHECK(!"cannot open UDP sockets on 127.0.0.1");
        }
        goto out;
    }

    /* Without the table nothing is rewritten. */
    REQUIRE(ws_nft_delete(err, sizeof err) == 0);
    CHECK(udp_roundtrip(c, a, &ep_a, got) && memcmp(got, untouched, 3) == 0);

    /* First apply: the table does not exist yet. */
    if (ws_nft_apply(&ep_a, true, reserved, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_nft_apply: %s", err);
        goto out;
    }
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(n, 2);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_OUT), 1);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_IN), 1);
    CHECK(udp_roundtrip(c, a, &ep_a, got) && memcmp(got, reserved, 3) == 0); /* to the endpoint */
    CHECK(udp_roundtrip(a, c, &ep_c, got) && memcmp(got, zero, 3) == 0);     /* from the endpoint */
    CHECK(udp_roundtrip(c, b, &ep_b, got) && memcmp(got, untouched, 3) == 0); /* to someone else */
    CHECK(udp_roundtrip(b, c, &ep_c, got) && memcmp(got, untouched, 3) == 0); /* from someone else */

    /* The same apply again changes nothing. */
    REQUIRE(ws_nft_apply(&ep_a, true, reserved, err, sizeof err) == 0);
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_OUT), 1);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_IN), 1);

    /* Endpoint switch: the table exists, the rules are replaced in one transaction. */
    REQUIRE(ws_nft_apply(&ep_b, true, other, err, sizeof err) == 0);
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(n, 2);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_OUT), 1);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_IN), 1);
    CHECK(udp_roundtrip(c, b, &ep_b, got) && memcmp(got, other, 3) == 0);
    CHECK(udp_roundtrip(b, c, &ep_c, got) && memcmp(got, zero, 3) == 0);
    CHECK(udp_roundtrip(c, a, &ep_a, got) && memcmp(got, untouched, 3) == 0); /* the old endpoint: no more */
    CHECK(udp_roundtrip(a, c, &ep_c, got) && memcmp(got, untouched, 3) == 0);

    /* WARP_RESERVED=off removes the table. */
    REQUIRE(ws_nft_apply(&ep_b, false, other, err, sizeof err) == 0);
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(n, 0);
    CHECK(udp_roundtrip(c, b, &ep_b, got) && memcmp(got, untouched, 3) == 0);
    CHECK(ws_nft_delete(err, sizeof err) == 0); /* deleting what is not there is fine */

out:
    if (a >= 0) {
        (void)close(a);
    }
    if (b >= 0) {
        (void)close(b);
    }
    if (c >= 0) {
        (void)close(c);
    }
}

TEST(kernel_nft_rewrites_reserved_bytes) {
    if (!live_enabled()) {
        return;
    }
    REQUIRE(loopback_up());
    run_rewrite_test(AF_INET);
    run_rewrite_test(AF_INET6);
}

static void live_params(ws_net_params_t *p) {
    memset(p, 0, sizeof *p);
    fill_key(p->private_key, 0x40);
    p->private_key[0] &= 248; /* a clamped Curve25519 scalar */
    p->private_key[31] = (uint8_t)((p->private_key[31] & 127) | 64);
    fill_key(p->peer_key, 0x90);
    p->endpoint = ep_of("192.0.2.1:2408");
    p->addr_v4 = ip_of("172.16.0.2");
    p->addr_v6 = ip_of("2606:4700:110:8a36::2");
    p->egress_v4 = true;
    p->egress_v6 = true;
    p->mtu = 1280;
    p->has_reserved = true;
    p->reserved[0] = 93;
    p->reserved[1] = 18;
    p->reserved[2] = 7;
    p->local_addrs[0] = ip_of("10.123.0.2");
    p->local_addrs[1] = ip_of("fd00:123::2");
    p->local_count = 2;
    p->dns_count = 0; /* /etc/resolv.conf of the machine running the test is left alone */
}

TEST(kernel_apply_set_endpoint_teardown) {
    ws_net_t *net = NULL;
    ws_net_params_t p;
    const ws_net_params_t *cur;
    ws_wg_peer_stats_t st;
    ws_nft_chain_count_t counts[8];
    ws_endpoint_t ep2 = ep_of("[2606:4700:d0::a29f:c007]:500");
    char err[WS_ERR_MAX] = "", line[128];
    char *text;
    size_t n = 0;
    bool v6;

    if (!live_enabled()) {
        return;
    }
    REQUIRE(ws_net_init(&net, err, sizeof err) == 0);
    REQUIRE(net != NULL);
    CHECK(ws_net_current(net) == NULL);
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) != 0); /* nothing applied yet */

    live_params(&p);
    if (ws_net_apply(net, &p, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_net_apply: %s", err);
        ws_net_teardown(net);
        ws_net_close(net);
        return;
    }
    cur = ws_net_current(net);
    REQUIRE(cur != NULL);
    CHECK(cur != &p);
    CHECK(memcmp(cur->private_key, p.private_key, 32) == 0);
    CHECK(ws_endpoint_equal(&cur->endpoint, &p.endpoint));
    CHECK(cur->egress_v4);
    v6 = cur->egress_v6; /* off when the namespace has IPv6 disabled */
    if (!v6) {
        (void)fprintf(stderr, "    note: IPv6 is disabled here, the IPv6 address of wg0 is not tested\n");
    }

    /* The peer, as the kernel reports it. */
    REQUIRE(ws_net_stats(net, &st, err, sizeof err) == 0);
    CHECK(st.has_endpoint);
    CHECK(ws_endpoint_equal(&st.endpoint, &p.endpoint));
    CHECK_INT(st.last_handshake_sec, 0);
    CHECK_INT(st.last_handshake_nsec, 0);
    CHECK_INT(st.rx_bytes, 0);
    memset(&st, 0, sizeof st);
    REQUIRE(ws_net_wg_stats(&st, err, sizeof err) == 0); /* the stand-alone query sees the same */
    CHECK(ws_endpoint_equal(&st.endpoint, &p.endpoint));

    /* Link, addresses, rules and routes, in the Go version's diag format. */
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK(strstr(text, "\nwg0 type=wireguard mtu=1280 state=") != NULL);
    CHECK(strstr(text, "\n    172.16.0.2/32\n") != NULL);
    CHECK_INT(strstr(text, "\n    2606:4700:110:8a36::2/128\n") != NULL, v6);
    CHECK_INT(count_substr(text, "\n90: from 10.123.0.2/32 lookup 254\n"), 1);
    CHECK_INT(count_substr(text, "\n100: uidrange 65532-65532 lookup 51820\n"), ws_net_ipv6_available() ? 2 : 1);
    CHECK_INT(count_substr(text, "\n90: from fd00:123::2/128 lookup 254\n"), ws_net_ipv6_available() ? 1 : 0);
    (void)snprintf(line, sizeof line, "\ntable=51820 dst=0.0.0.0/0 dev=%u gw=<nil>\n", if_nametoindex("wg0"));
    CHECK_INT(count_substr(text, line), 1);
    if (v6) {
        (void)snprintf(line, sizeof line, "\ntable=51820 dst=::/0 dev=%u gw=<nil>\n", if_nametoindex("wg0"));
        CHECK_INT(count_substr(text, line), 1);
    } else if (ws_net_ipv6_available()) {
        CHECK_INT(count_substr(text, "\ntable=51820 unreachable dst=::/0 dev="), 1);
    }
    free(text);

    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(n, 2);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_OUT), 1);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_IN), 1);

    /* Endpoint switch: the peer is replaced and the rules follow. */
    if (ws_net_set_endpoint(net, &ep2, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_net_set_endpoint: %s", err);
    }
    cur = ws_net_current(net);
    REQUIRE(cur != NULL);
    CHECK(ws_endpoint_equal(&cur->endpoint, &ep2));
    REQUIRE(ws_net_stats(net, &st, err, sizeof err) == 0);
    CHECK(st.has_endpoint);
    CHECK(ws_endpoint_equal(&st.endpoint, &ep2));
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_OUT), 1);
    CHECK_INT(chain_rules(counts, n, WS_NFT_CHAIN_IN), 1);

    /* Applying the current parameters again rebuilds everything once, not twice. */
    REQUIRE(ws_net_apply(net, ws_net_current(net), err, sizeof err) == 0);
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK_INT(count_substr(text, "\nwg0 type=wireguard"), 1);
    CHECK_INT(count_substr(text, "\n90: from 10.123.0.2/32 lookup 254\n"), 1);
    CHECK_INT(count_substr(text, "\ntable=51820 dst=0.0.0.0/0 dev="), 1);
    free(text);

    /* IPv4 only, no rewrite: the IPv6 default becomes unreachable and the table goes away. */
    live_params(&p);
    p.egress_v6 = false;
    p.has_reserved = false;
    REQUIRE(ws_net_apply(net, &p, err, sizeof err) == 0);
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK(strstr(text, "2606:4700:110:8a36::2") == NULL);
    CHECK_INT(count_substr(text, "\ntable=51820 dst=0.0.0.0/0 dev="), 1);
    if (ws_net_ipv6_available()) {
        CHECK_INT(count_substr(text, "\ntable=51820 unreachable dst=::/0 dev="), 1);
    }
    CHECK(strstr(text, "\ntable=51820 dst=::/0 dev=") == NULL);
    free(text);
    REQUIRE(ws_net_nft_rule_counts(counts, ARRAY_LEN(counts), &n, err, sizeof err) == 0);
    CHECK_INT(n, 0);

    /* Teardown leaves nothing behind. */
    ws_net_teardown(net);
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK(strstr(text, "wg0") == NULL);
    CHECK(strstr(text, "lookup 51820") == NULL);
    CHECK(strstr(text, "table=51820") == NULL);
    CHECK(strstr(text, "\n90: from ") == NULL);
    CHECK(strstr(text, "prohibit") == NULL); /* the fail-closed rules go with a teardown, and only then */
    free(text);
    CHECK_INT(if_nametoindex("wg0"), 0);
    err[0] = '\0';
    CHECK(ws_net_stats(net, &st, err, sizeof err) != 0);
    CHECK(err[0] != '\0');
    ws_net_teardown(net); /* twice is harmless */
    CHECK(ws_net_current(net) == NULL); /* nothing is in effect any more */
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) != 0);

    ws_net_close(net);
    ws_net_close(NULL);
    ws_net_teardown(NULL);
}

/* ------------------------------------------- the fail-closed rule (rebuilds) */

#define GUARD_LINE "110: uidrange 65532-65532 prohibit"
#define UID_LINE "100: uidrange 65532-65532 lookup 51820"

/* The "== rules v4" / "== rules v6" section of a diag dump, without its heading; free() it. */
static char *rules_section(const char *text, const char *family) {
    char head[32];
    const char *p, *end;
    char *copy;
    size_t len;

    (void)snprintf(head, sizeof head, "== rules %s\n", family);
    p = strstr(text, head);
    if (p == NULL) {
        return NULL;
    }
    p += strlen(head);
    end = strstr(p, "== ");
    len = end != NULL ? (size_t)(end - p) : strlen(p);
    copy = malloc(len + 1);
    if (copy != NULL) {
        memcpy(copy, p, len);
        copy[len] = '\0';
    }
    return copy;
}

/*
 * The rules of both families right now. Whatever else is installed, the
 * fail-closed rule must be there exactly once per family (when want_guard)
 * and sort behind the uid rule, which is there want_uid times.
 */
static void check_rules(int line, bool want_guard, size_t want_uid, const char *from_v4, size_t want_from_v4) {
    static const char *const families[] = {"v4", "v6"};
    char *text = diag_text();
    size_t f;

    if (text == NULL) {
        ws_test_failf(__FILE__, line, "no diag dump");
        return;
    }
    for (f = 0; f < 2; f++) {
        char *rules = rules_section(text, families[f]);
        bool v6 = f == 1, v6_on = ws_net_ipv6_available();
        size_t guards, uids;

        if (rules == NULL) {
            ws_test_failf(__FILE__, line, "no rules %s section", families[f]);
            continue;
        }
        guards = count_lines(rules, GUARD_LINE);
        uids = count_lines(rules, UID_LINE);
        /* Without IPv6 in the namespace the IPv6 rules are optional; they are never doubled. */
        if (guards != (want_guard ? 1U : 0U) && !(v6 && !v6_on && guards == 0)) {
            ws_test_failf(__FILE__, line, "%s: %zu fail-closed rules, want %d\n%s", families[f], guards,
                          want_guard ? 1 : 0, rules);
        }
        if (uids != want_uid && !(v6 && !v6_on && uids == 0)) {
            ws_test_failf(__FILE__, line, "%s: %zu uid rules, want %zu\n%s", families[f], uids, want_uid, rules);
        }
        if (guards == 1 && uids == 1 && strstr(rules, UID_LINE) > strstr(rules, GUARD_LINE)) {
            ws_test_failf(__FILE__, line, "%s: the fail-closed rule sorts before the uid rule\n%s", families[f],
                          rules);
        }
        if (!v6 && from_v4 != NULL && count_lines(rules, from_v4) != want_from_v4) {
            ws_test_failf(__FILE__, line, "v4: %zu \"%s\" rules, want %zu\n%s", count_lines(rules, from_v4),
                          from_v4, want_from_v4, rules);
        }
        free(rules);
    }
    free(text);
}

#define PROBE_UNAVAILABLE (-1)

/*
 * How a route lookup made by the SOCKS server's uid ends: a child drops to
 * WS_HEV_UID and connects a UDP socket to a public address, which looks
 * the route up and sends nothing. Returns 0 when there is a route, the
 * errno when there is none (EACCES is the fail-closed rule answering), or
 * PROBE_UNAVAILABLE when the child could not change its uid.
 */
static int route_errno_as_hev(const char *dst) {
    struct sockaddr_storage ss;
    socklen_t len = 0;
    ws_endpoint_t ep = ep_of(dst);
    int status = 0;
    pid_t pid;

    if (ws_endpoint_to_sockaddr(&ep, &ss, &len) != 0) {
        return PROBE_UNAVAILABLE;
    }
    (void)fflush(NULL);
    pid = fork();
    if (pid < 0) {
        return PROBE_UNAVAILABLE;
    }
    if (pid == 0) {
        int fd, e;

        if (setgid((gid_t)WS_HEV_UID) != 0 || setuid((uid_t)WS_HEV_UID) != 0) {
            _exit(250);
        }
        fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            _exit(251);
        }
        if (connect(fd, (const struct sockaddr *)&ss, len) == 0) {
            _exit(0);
        }
        e = errno;
        _exit(e > 0 && e < 250 ? e : 252);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return PROBE_UNAVAILABLE;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) >= 250) {
        return PROBE_UNAVAILABLE;
    }
    return WEXITSTATUS(status);
}

#define PROBE_V4 "192.0.2.55:9"
#define PROBE_V6 "[2001:db8::55]:9"

/*
 * H3: a rebuild while the SOCKS server runs. Its uid may use the tunnel or
 * nothing: from the first apply to the final teardown there is no moment
 * in which its traffic reaches the main table - not between the steps of a
 * rebuild, and not after a rebuild that failed and left no tunnel at all.
 * M7: such a failure also leaves no "current" parameters behind.
 */
TEST(kernel_fail_closed_guard_survives_rebuild) {
    ws_net_t *net = NULL;
    ws_net_params_t p, bad;
    ws_endpoint_t ep2 = ep_of("192.0.2.2:2408");
    char err[WS_ERR_MAX] = "";
    char *text;
    bool probe, v6;
    int rc;

    if (!live_enabled()) {
        return;
    }
    REQUIRE(ws_net_init(&net, err, sizeof err) == 0);
    ws_net_teardown(net); /* whatever an earlier run left behind */
    check_rules(__LINE__, false, 0, NULL, 0);

    /* Before there is a tunnel, the uid is like any other: no rule of ours answers. */
    rc = route_errno_as_hev(PROBE_V4);
    probe = rc != PROBE_UNAVAILABLE;
    if (!probe) {
        (void)fprintf(stderr, "    note: cannot switch to uid %d here, the route lookups are not tested\n", WS_HEV_UID);
    } else {
        CHECK(rc != EACCES);
    }

    live_params(&p);
    if (ws_net_apply(net, &p, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_net_apply: %s", err);
        ws_net_teardown(net);
        ws_net_close(net);
        return;
    }
    REQUIRE(ws_net_current(net) != NULL);
    v6 = ws_net_current(net)->egress_v6;
    check_rules(__LINE__, true, 1, "90: from 10.123.0.2/32 lookup 254", 1);
    if (probe) {
        CHECK_INT(route_errno_as_hev(PROBE_V4), 0); /* into wg0 */
        if (v6) {
            CHECK_INT(route_errno_as_hev(PROBE_V6), 0);
        }
    }

    /*
     * A rebuild that is refused before anything is touched: the plan is
     * checked first. The tunnel stays exactly as it was and so does the
     * phase: still READY, parameters still current, set_endpoint still works.
     */
    bad = p;
    memset(&bad.local_addrs[0], 0, sizeof bad.local_addrs[0]);
    err[0] = '\0';
    CHECK(ws_net_apply(net, &bad, err, sizeof err) != 0);
    CHECK_STR(err, "rules: invalid local address");
    CHECK(ws_net_current(net) != NULL);
    CHECK_INT(ws_net_phase(net), WS_NET_READY);
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) == 0);
    CHECK(if_nametoindex("wg0") != 0);
    check_rules(__LINE__, true, 1, "90: from 10.123.0.2/32 lookup 254", 1);
    if (probe) {
        CHECK_INT(route_errno_as_hev(PROBE_V4), 0);
    }

    /*
     * A rebuild that fails halfway: the old tunnel is gone, wg0 is back
     * but cannot be configured (no endpoint). There is no uid rule and no
     * table 51820 any more - exactly the state in which the uid used to
     * fall through to the main table.
     */
    bad = p;
    memset(&bad.endpoint, 0, sizeof bad.endpoint);
    err[0] = '\0';
    CHECK(ws_net_apply(net, &bad, err, sizeof err) != 0);
    CHECK(strstr(err, "configure wg0") != NULL);
    CHECK(ws_net_current(net) == NULL); /* M7: not the parameters of the tunnel that is gone */
    CHECK_INT(ws_net_phase(net), WS_NET_FAILED_CLOSED);
    CHECK_INT(if_nametoindex("wg0"), 0); /* the half-configured tunnel was removed, not left to carry traffic */
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) != 0);
    CHECK_STR(err, "set endpoint: the tunnel is not configured");
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK(strstr(text, "lookup 51820") == NULL);
    CHECK(strstr(text, "table=51820") == NULL);
    free(text);
    check_rules(__LINE__, true, 0, "90: from 10.123.0.2/32 lookup 254", 1); /* replies keep their route */
    if (probe) {
        CHECK_INT(route_errno_as_hev(PROBE_V4), EACCES); /* refused, not routed through the main table */
        if (ws_net_ipv6_available()) {
            CHECK_INT(route_errno_as_hev(PROBE_V6), EACCES);
        }
    }

    /* Failing again changes nothing about that, and adds no second rule. */
    CHECK(ws_net_apply(net, &bad, err, sizeof err) != 0);
    check_rules(__LINE__, true, 0, "90: from 10.123.0.2/32 lookup 254", 1);
    if (probe) {
        CHECK_INT(route_errno_as_hev(PROBE_V4), EACCES);
    }

    /* The next good rebuild restores the tunnel; every rule is there once. */
    if (ws_net_apply(net, &p, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_net_apply after a failed rebuild: %s", err);
    }
    CHECK(ws_net_current(net) != NULL);
    check_rules(__LINE__, true, 1, "90: from 10.123.0.2/32 lookup 254", 1);
    if (probe) {
        CHECK_INT(route_errno_as_hev(PROBE_V4), 0);
    }
    REQUIRE(ws_net_apply(net, ws_net_current(net), err, sizeof err) == 0); /* in place, from its own parameters */
    check_rules(__LINE__, true, 1, "90: from 10.123.0.2/32 lookup 254", 1);

    /* The container got another address: its "from" rule is added, the stale one removed. */
    p.local_addrs[0] = ip_of("10.123.0.3");
    REQUIRE(ws_net_apply(net, &p, err, sizeof err) == 0);
    check_rules(__LINE__, true, 1, "90: from 10.123.0.3/32 lookup 254", 1);
    check_rules(__LINE__, true, 1, "90: from 10.123.0.2/32 lookup 254", 0);

    /* Only the final teardown removes the fail-closed rules, with everything else. */
    ws_net_teardown(net);
    CHECK(ws_net_current(net) == NULL);
    check_rules(__LINE__, false, 0, "90: from 10.123.0.3/32 lookup 254", 0);
    text = diag_text();
    REQUIRE(text != NULL);
    CHECK(strstr(text, "prohibit") == NULL);
    CHECK(strstr(text, "\n110:") == NULL);
    CHECK(strstr(text, "wg0") == NULL);
    free(text);
    if (probe) {
        CHECK(route_errno_as_hev(PROBE_V4) != EACCES);
    }
    ws_net_close(net);
}

/* ------------------------------------------------ interrupted dumps (M11) */

#define INTR_ADDRS 1500U /* enough IPv4 addresses on "lo" for a dump of several datagrams */

/* RTM_NEWADDR / RTM_DELADDR for 10.250.<i / 256>.<i % 256>/32 on "lo". */
static int lo_addr(ws_nl_sock_t *s, uint16_t type, uint32_t i) {
    uint8_t buf[128], ip[4];
    ws_nl_msg_t m;
    struct ifaddrmsg ifa;
    uint16_t flags = NLM_F_REQUEST | NLM_F_ACK;

    ip[0] = 10;
    ip[1] = 250;
    ip[2] = (uint8_t)(i >> 8);
    ip[3] = (uint8_t)i;
    memset(&ifa, 0, sizeof ifa);
    ifa.ifa_family = AF_INET;
    ifa.ifa_prefixlen = 32;
    ifa.ifa_index = if_nametoindex("lo");
    if (type == RTM_NEWADDR) {
        flags |= NLM_F_CREATE | NLM_F_EXCL;
    }
    ws_nl_msg_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, type, flags, ws_nl_seq(s));
    (void)ws_nl_msg_put_raw(&m, &ifa, sizeof ifa);
    (void)ws_nl_put(&m, IFA_LOCAL, ip, sizeof ip);
    (void)ws_nl_put(&m, IFA_ADDRESS, ip, sizeof ip);
    if (ws_nl_msg_end(&m) != 0) {
        return -1;
    }
    return ws_nl_request(s, &m, NULL, NULL, NULL, NULL, 0);
}

typedef struct intr_ctx {
    ws_nl_sock_t *mut;  /* a second socket: the dump socket is busy */
    uint32_t next;      /* the next address to add */
    int addrs;          /* RTM_NEWADDR parts of the current attempt */
    int restarts;
    int mutations;
    int budget;         /* how many attempts still change the table */
    bool armed;         /* this attempt has not changed it yet */
} intr_ctx_t;

/*
 * Changes the table from inside the dump, once per attempt while there is
 * budget: at the first part, i.e. after the first datagram was received.
 * The kernel fills the next datagram during each receive, so the one after
 * that is the first it builds knowing of the change.
 */
static int intr_cb(const ws_nl_msg_view_t *v, void *arg) {
    intr_ctx_t *c = arg;

    if (v->type != RTM_NEWADDR) {
        return 0;
    }
    c->addrs++;
    if (c->armed && c->budget > 0) {
        c->armed = false;
        c->budget--;
        if (lo_addr(c->mut, RTM_NEWADDR, c->next++) == 0) {
            c->mutations++;
        }
    }
    return 0;
}

static void intr_restart(void *arg) {
    intr_ctx_t *c = arg;

    c->restarts++;
    c->addrs = 0;
    c->armed = true;
}

static int count_addrs_cb(const ws_nl_msg_view_t *v, void *arg) {
    int *n = arg;

    if (v->type == RTM_NEWADDR) {
        (*n)++;
    }
    return 0;
}

static void addr_dump_request(ws_nl_sock_t *s, ws_nl_msg_t *m, uint8_t *buf, size_t cap) {
    struct ifaddrmsg ifa;

    memset(&ifa, 0, sizeof ifa);
    ifa.ifa_family = AF_INET;
    ws_nl_msg_init(m, buf, cap);
    (void)ws_nl_msg_begin(m, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, ws_nl_seq(s));
    (void)ws_nl_msg_put_raw(m, &ifa, sizeof ifa);
    (void)ws_nl_msg_end(m);
}

/*
 * M11 against the real kernel: a dump whose table changes underneath it
 * is flagged NLM_F_DUMP_INTR, thrown away and read again, and what the
 * caller ends up with is one state of the table - every address once.
 * When the table changes during every attempt the dump fails; it never
 * returns a partial view.
 */
TEST(kernel_interrupted_dump_is_read_again) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET, mut = WS_NL_SOCK_UNSET;
    uint8_t buf[64];
    ws_nl_msg_t m;
    intr_ctx_t c;
    char err[WS_ERR_MAX] = "";
    uint32_t i, first_seq, seq_after;
    struct nlmsghdr h;
    int base = 0, n = 0, kerr = 0, rc;

    if (!live_enabled()) {
        return;
    }
    REQUIRE(ws_nl_open(&s, NETLINK_ROUTE, err, sizeof err) == 0);
    REQUIRE(ws_nl_open(&mut, NETLINK_ROUTE, err, sizeof err) == 0);
    for (i = 0; i < INTR_ADDRS; i++) {
        if (lo_addr(&mut, RTM_NEWADDR, i) != 0) {
            ws_test_failf(__FILE__, __LINE__, "cannot add test address %u to lo", (unsigned)i);
            goto out;
        }
    }
    addr_dump_request(&s, &m, buf, sizeof buf);
    REQUIRE(ws_nl_dump(&s, &m, count_addrs_cb, &base, &kerr, err, sizeof err) == 0);
    CHECK(base >= (int)INTR_ADDRS);

    /* One change during the first attempt: read again, and then whole. */
    memset(&c, 0, sizeof c);
    c.mut = &mut;
    c.next = INTR_ADDRS;
    c.budget = 1;
    c.armed = true;
    addr_dump_request(&s, &m, buf, sizeof buf);
    memcpy(&h, buf, sizeof h);
    first_seq = h.nlmsg_seq;
    rc = ws_nl_dump_stream(&s, &m, intr_cb, intr_restart, &c, &kerr, err, sizeof err);
    CHECK_INT(c.mutations, 1);
    if (rc == 0 && c.restarts == 0) {
        /* Which dumps a kernel checks for consistency is its own business. */
        (void)fprintf(stderr, "    note: this kernel did not flag the changed address dump, the retry is not tested\n");
        CHECK(c.addrs == base || c.addrs == base + 1);
        i = c.next;
        goto cleanup;
    }
    CHECK_INT(rc, 0);
    CHECK_INT(kerr, 0);
    CHECK_INT(c.restarts, 1);
    CHECK_INT(c.addrs, base + 1); /* nothing twice, nothing missing, nothing from the abandoned attempt */
    memcpy(&h, buf, sizeof h);
    seq_after = h.nlmsg_seq;
    CHECK(seq_after != first_seq); /* the second request went out under its own sequence number */

    /* The buffering form delivers the same, and only once the dump is whole. */
    n = 0;
    addr_dump_request(&s, &m, buf, sizeof buf);
    CHECK(ws_nl_dump(&s, &m, count_addrs_cb, &n, &kerr, err, sizeof err) == 0);
    CHECK_INT(n, base + 1);

    /* A change during every attempt: the dump gives up instead of returning what it has. */
    memset(&c, 0, sizeof c);
    c.mut = &mut;
    c.next = INTR_ADDRS + 1;
    c.budget = 1000;
    c.armed = true;
    addr_dump_request(&s, &m, buf, sizeof buf);
    err[0] = '\0';
    CHECK(ws_nl_dump_stream(&s, &m, intr_cb, intr_restart, &c, &kerr, err, sizeof err) != 0);
    CHECK_INT(kerr, EINTR);
    CHECK(strstr(err, "interrupted") != NULL);
    CHECK_INT(c.mutations, WS_NL_DUMP_ATTEMPTS);
    CHECK_INT(c.restarts, WS_NL_DUMP_ATTEMPTS); /* told to forget every attempt, the last one too */
    CHECK_INT(c.addrs, 0);
    i = c.next;

    /* The socket is in step afterwards: every abandoned dump was read to its end. */
    n = 0;
    addr_dump_request(&s, &m, buf, sizeof buf);
    CHECK(ws_nl_dump(&s, &m, count_addrs_cb, &n, &kerr, err, sizeof err) == 0);
    CHECK_INT(n, base + 1 + WS_NL_DUMP_ATTEMPTS);
    /* And the queries built on it see one state too. */
    {
        ws_ip_t addrs[WS_NET_MAX_LOCAL_ADDRS];
        size_t count = 0;

        CHECK(ws_net_local_addrs(addrs, ARRAY_LEN(addrs), &count, err, sizeof err) == 0);
    }

cleanup:
    while (i > INTR_ADDRS) {
        (void)lo_addr(&mut, RTM_DELADDR, --i);
    }
out:
    for (i = 0; i < INTR_ADDRS; i++) {
        (void)lo_addr(&mut, RTM_DELADDR, i);
    }
    ws_nl_close(&mut);
    ws_nl_close(&s);
}

/* --------------------------------------------- SM-02: manager phase machine */

TEST(net_phase_names) {
    CHECK_STR(ws_net_phase_name(WS_NET_EMPTY), "empty");
    CHECK_STR(ws_net_phase_name(WS_NET_GUARDED), "guarded");
    CHECK_STR(ws_net_phase_name(WS_NET_READY), "ready");
    CHECK_STR(ws_net_phase_name(WS_NET_FAILED_CLOSED), "failed-closed");
    CHECK_STR(ws_net_phase_name((ws_net_phase_t)42), "unknown");
    CHECK_INT(ws_net_phase(NULL), WS_NET_EMPTY);
}

TEST(net_phase_transition_table) {
    static const struct {
        ws_net_phase_t from;
        ws_net_event_t ev;
        ws_net_phase_t to;
    } cases[] = {
        /* apply begin: the old parameters stop being current; an old guard stays */
        {WS_NET_EMPTY, WS_NET_EV_APPLY_BEGIN, WS_NET_EMPTY},
        {WS_NET_READY, WS_NET_EV_APPLY_BEGIN, WS_NET_GUARDED},
        {WS_NET_FAILED_CLOSED, WS_NET_EV_APPLY_BEGIN, WS_NET_GUARDED},
        {WS_NET_GUARDED, WS_NET_EV_APPLY_BEGIN, WS_NET_GUARDED},
        /* the guard comes up from anywhere */
        {WS_NET_EMPTY, WS_NET_EV_GUARD_UP, WS_NET_GUARDED},
        {WS_NET_GUARDED, WS_NET_EV_GUARD_UP, WS_NET_GUARDED},
        {WS_NET_READY, WS_NET_EV_GUARD_UP, WS_NET_GUARDED},
        {WS_NET_FAILED_CLOSED, WS_NET_EV_GUARD_UP, WS_NET_GUARDED},
        /* success: only from a guarded rebuild or a ready tunnel (set_endpoint) */
        {WS_NET_GUARDED, WS_NET_EV_CONFIGURED, WS_NET_READY},
        {WS_NET_READY, WS_NET_EV_CONFIGURED, WS_NET_READY},
        {WS_NET_EMPTY, WS_NET_EV_CONFIGURED, WS_NET_FAILED_CLOSED},
        {WS_NET_FAILED_CLOSED, WS_NET_EV_CONFIGURED, WS_NET_FAILED_CLOSED},
        /* failure: closed when a guard exists, empty when none ever came up */
        {WS_NET_EMPTY, WS_NET_EV_FAILED, WS_NET_EMPTY},
        {WS_NET_GUARDED, WS_NET_EV_FAILED, WS_NET_FAILED_CLOSED},
        {WS_NET_READY, WS_NET_EV_FAILED, WS_NET_FAILED_CLOSED},
        {WS_NET_FAILED_CLOSED, WS_NET_EV_FAILED, WS_NET_FAILED_CLOSED},
        /* teardown always empties */
        {WS_NET_EMPTY, WS_NET_EV_TEARDOWN, WS_NET_EMPTY},
        {WS_NET_GUARDED, WS_NET_EV_TEARDOWN, WS_NET_EMPTY},
        {WS_NET_READY, WS_NET_EV_TEARDOWN, WS_NET_EMPTY},
        {WS_NET_FAILED_CLOSED, WS_NET_EV_TEARDOWN, WS_NET_EMPTY},
        /* garbage never yields READY */
        {(ws_net_phase_t)42, WS_NET_EV_CONFIGURED, WS_NET_FAILED_CLOSED},
        {(ws_net_phase_t)42, WS_NET_EV_TEARDOWN, WS_NET_EMPTY},
        {WS_NET_GUARDED, (ws_net_event_t)42, WS_NET_FAILED_CLOSED},
    };
    size_t i;

    for (i = 0; i < ARRAY_LEN(cases); i++) {
        ws_net_phase_t got = ws_net_phase_next(cases[i].from, cases[i].ev);
        if (got != cases[i].to) {
            ws_test_failf(__FILE__, __LINE__, "case %zu: %s --%d--> %s, want %s", i,
                          ws_net_phase_name(cases[i].from), (int)cases[i].ev, ws_net_phase_name(got),
                          ws_net_phase_name(cases[i].to));
        }
    }
}

TEST(net_phase_fail_closed_invariants_exhaustive) {
    /* Over every reachable phase and every event: READY only via CONFIGURED, EMPTY never "closed" by itself. */
    int from, ev;

    for (from = WS_NET_EMPTY; from <= WS_NET_FAILED_CLOSED; from++) {
        for (ev = WS_NET_EV_APPLY_BEGIN; ev <= WS_NET_EV_TEARDOWN; ev++) {
            ws_net_phase_t to = ws_net_phase_next((ws_net_phase_t)from, (ws_net_event_t)ev);

            CHECK(to >= WS_NET_EMPTY && to <= WS_NET_FAILED_CLOSED);
            if (to == WS_NET_READY) {
                CHECK_INT(ev, WS_NET_EV_CONFIGURED);
                CHECK(from == WS_NET_GUARDED || from == WS_NET_READY);
            }
            if (from != WS_NET_EMPTY && ev != WS_NET_EV_TEARDOWN) {
                CHECK(to != WS_NET_EMPTY); /* a guard, once up, is only removed by a teardown */
            }
        }
    }
}

/* B2: a failed IPv6 guard is skipped only when the kernel error proves IPv6 is unavailable. */
TEST(ipv6_guard_error_must_prove_no_ipv6) {
    static const int proves[] = {EAFNOSUPPORT, EOPNOTSUPP, ENOPROTOOPT, EPROTONOSUPPORT};
    static const int proves_not[] = {0, EPERM, EACCES, EINVAL, ENOMEM, ENOBUFS, EBUSY, ENOENT, EEXIST, EMSGSIZE, EIO};
    size_t i;

    for (i = 0; i < sizeof proves / sizeof proves[0]; i++) {
        CHECK(ws_net_errno_means_no_ipv6(proves[i]));
    }
    for (i = 0; i < sizeof proves_not / sizeof proves_not[0]; i++) {
        CHECK(!ws_net_errno_means_no_ipv6(proves_not[i])); /* fail closed */
    }
}

/* An errno that qualifies is still not enough: the socket probe must agree that IPv6 is gone. */
TEST(ipv6_absent_needs_independent_probe) {
    static const int qualifying[] = {EAFNOSUPPORT, EOPNOTSUPP, ENOPROTOOPT, EPROTONOSUPPORT};
    static const int not_qualifying[] = {0, EPERM, EINVAL, ENOMEM, EEXIST};
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool v6_works = fd >= 0;
    size_t i;

    if (fd >= 0) {
        (void)close(fd);
    }
    CHECK(ws_net_socket_errno_means_no_ipv6(EAFNOSUPPORT));
    CHECK(ws_net_socket_errno_means_no_ipv6(EPROTONOSUPPORT));
    CHECK(!ws_net_socket_errno_means_no_ipv6(EACCES));
    CHECK(!ws_net_socket_errno_means_no_ipv6(EMFILE));
    for (i = 0; i < sizeof qualifying / sizeof qualifying[0]; i++) {
        if (v6_works) {
            CHECK(!ws_net_ipv6_absent(qualifying[i])); /* IPv6 enabled, no multiple tables: fail closed */
        }
    }
    for (i = 0; i < sizeof not_qualifying / sizeof not_qualifying[0]; i++) {
        CHECK(!ws_net_ipv6_absent(not_qualifying[i]));
    }
}

TEST(net_manager_phase_without_privileges) {
    ws_net_t *net = NULL;
    ws_net_params_t p;
    ws_endpoint_t ep = ep_of("192.0.2.1:2408");
    char err[WS_ERR_MAX] = "";

    if (ws_net_init(&net, err, sizeof err) != 0) {
        (void)fprintf(stderr, "    note: no netlink here (%s), manager phase test skipped\n", err);
        return;
    }
    REQUIRE(net != NULL);
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);
    CHECK(ws_net_current(net) == NULL);

    /* set_endpoint needs READY */
    err[0] = '\0';
    CHECK(ws_net_set_endpoint(net, &ep, err, sizeof err) != 0);
    CHECK(strstr(err, "not configured") != NULL);
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);

    /* rejected before the lock: the phase is untouched */
    memset(&p, 0, sizeof p);
    p.local_count = WS_NET_MAX_LOCAL_ADDRS + 1;
    CHECK(ws_net_apply(net, &p, err, sizeof err) != 0);
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);

    /* an invalid plan fails before anything is touched: from EMPTY it stays EMPTY */
    memset(&p, 0, sizeof p);
    p.local_count = 1; /* local_addrs[0] is the invalid zero address */
    err[0] = '\0';
    CHECK(ws_net_apply(net, &p, err, sizeof err) != 0);
    CHECK(strstr(err, "invalid local address") != NULL);
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);
    CHECK(ws_net_current(net) == NULL);

    ws_net_close(net);
}

TEST(kernel_net_phase_lifecycle) {
    ws_net_t *net = NULL;
    ws_net_params_t p, bad;
    ws_endpoint_t ep2 = ep_of("[2606:4700:d0::a29f:c007]:500");
    char err[WS_ERR_MAX] = "";

    if (!live_enabled()) {
        return;
    }
    REQUIRE(ws_net_init(&net, err, sizeof err) == 0);
    ws_net_teardown(net); /* whatever an earlier run left behind */
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);

    live_params(&p);
    if (ws_net_apply(net, &p, err, sizeof err) != 0) {
        ws_test_failf(__FILE__, __LINE__, "ws_net_apply: %s", err);
        ws_net_teardown(net);
        ws_net_close(net);
        return;
    }
    CHECK_INT(ws_net_phase(net), WS_NET_READY);
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) == 0);
    CHECK_INT(ws_net_phase(net), WS_NET_READY);

    /* a rebuild refused up front (invalid plan) changes nothing: READY, parameters current */
    bad = p;
    memset(&bad.local_addrs[0], 0, sizeof bad.local_addrs[0]);
    CHECK(ws_net_apply(net, &bad, err, sizeof err) != 0);
    CHECK_INT(ws_net_phase(net), WS_NET_READY);
    CHECK(ws_net_current(net) != NULL);

    /* a rebuild that fails after the tunnel was touched is failed-closed, with nothing current */
    bad = p;
    memset(&bad.endpoint, 0, sizeof bad.endpoint);
    CHECK(ws_net_apply(net, &bad, err, sizeof err) != 0);
    CHECK_INT(ws_net_phase(net), WS_NET_FAILED_CLOSED);
    CHECK(ws_net_current(net) == NULL);
    CHECK(ws_net_set_endpoint(net, &ep2, err, sizeof err) != 0);
    CHECK_INT(ws_net_phase(net), WS_NET_FAILED_CLOSED);

    /* recovery */
    CHECK(ws_net_apply(net, &p, err, sizeof err) == 0);
    CHECK_INT(ws_net_phase(net), WS_NET_READY);

    ws_net_teardown(net);
    CHECK_INT(ws_net_phase(net), WS_NET_EMPTY);
    CHECK(ws_net_current(net) == NULL);
    ws_net_close(net);
}

/*
 * Audit #11: NLMSG_ERROR needs the whole struct nlmsgerr (code and the
 * request's header); a zero code alone no longer settles a request. An
 * empty NLMSG_DONE is still fine, a partial status field is not.
 */
TEST(txn_rejects_truncated_completion_messages) {
    uint8_t buf[64];
    ws_nl_msg_t m;
    ws_nl_txn_t t;
    struct nlmsghdr h;
    int32_t zero = 0;

    /* NLMSG_ERROR with a zero code but no echoed header. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 21) == 0);
    reply_init(&m, buf, sizeof buf);
    (void)ws_nl_msg_begin(&m, NLMSG_ERROR, 0, 21);
    (void)ws_nl_msg_put_raw(&m, &zero, sizeof zero);
    (void)ws_nl_msg_end(&m);
    REQUIRE(ws_nl_msg_ok(&m));
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EBADMSG);

    /* The complete ACK still settles cleanly. */
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 22) == 0);
    reply_init(&m, buf, sizeof buf);
    put_error(&m, 22, 0, NULL, true);
    CHECK(ws_nl_txn_feed(&t, buf, m.len) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, 0);

    /* NLMSG_DONE with a 2-byte payload: shorter than its int status. */
    memset(buf, 0, sizeof buf);
    memset(&h, 0, sizeof h);
    h.nlmsg_len = (uint32_t)sizeof h + 2;
    h.nlmsg_type = NLMSG_DONE;
    h.nlmsg_flags = NLM_F_MULTI;
    h.nlmsg_seq = 23;
    h.nlmsg_pid = TEST_PORTID;
    memcpy(buf, &h, sizeof h);
    ws_nl_txn_init(&t, TEST_PORTID, NULL, NULL);
    REQUIRE(ws_nl_txn_expect(&t, 23) == 0);
    CHECK(ws_nl_txn_feed(&t, buf, sizeof h + 2) == 0);
    CHECK(ws_nl_txn_done(&t));
    CHECK_INT(t.kerr, EBADMSG);
}
