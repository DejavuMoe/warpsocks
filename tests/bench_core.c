/*
 * bench_core.c - micro-benchmarks for the CPU/memory hot paths of warpsocks.
 *
 *   make bench            build (release flags, no sanitizers) and run
 *
 * Zero dependencies: no OpenSSL, no network, no root. It links the same
 * modules as the unit tests (util, json, config, netsetup, health.c).
 * ws_prober_trace itself (src/health_trace.c) needs TLS and the network; the
 * part of it that is pure CPU, ws_trace_parse(), lives in health.c and is
 * what is measured here.
 *
 * Reproducible: every benchmark runs a fixed number of iterations on fixed
 * input (no time-based calibration, no randomness, no wall clock reads), so
 * two runs differ only by machine noise. Output is CSV on stdout:
 *
 *   name,iterations,total_ms,ns_per_op,ops_per_sec,max_rss_kb
 *
 * max_rss_kb is the process-wide high-water mark (getrusage RUSAGE_SELF) at
 * the end of that benchmark, so it is monotonic. Diagnostics go to stderr.
 * Exit status is non-zero when any benchmark's self-check fails.
 */
#include "../src/netsetup_priv.h"

#include <inttypes.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "ws_config.h"
#include "ws_health.h"
#include "ws_json.h"
#include "ws_netsetup.h"
#include "ws_util.h"

/* ---------------------------------------------------------------- harness */

static volatile uint64_t g_sink; /* defeats dead-code elimination */

static void die(const char *what) {
    fprintf(stderr, "bench_core: self-check failed: %s\n", what);
    exit(1);
}

#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            die(#cond);                                                                                                \
        }                                                                                                              \
    } while (0)

static uint64_t now_ns(void) {
    struct timespec ts;

    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef void (*bench_fn)(uint64_t iters);

static void run(const char *name, uint64_t iters, bench_fn fn) {
    struct rusage ru;
    uint64_t t0;
    uint64_t t1;
    double total_ns;

    fn(iters / 20U + 1U); /* warm-up: caches, branch predictors, allocator */
    t0 = now_ns();
    fn(iters);
    t1 = now_ns();
    total_ns = (double)(t1 - t0);
    CHECK(getrusage(RUSAGE_SELF, &ru) == 0);
    printf("%s,%" PRIu64 ",%.3f,%.1f,%.0f,%ld\n", name, iters, total_ns / 1e6, total_ns / (double)iters,
           total_ns > 0 ? (double)iters * 1e9 / total_ns : 0.0, ru.ru_maxrss);
    fflush(stdout);
}

/* ------------------------------------------------------------- fixtures */

/*
 * A POST /reg style Cloudflare WARP device + account response: nested
 * objects, arrays, escapes (\" \\ \n \/ \u00e9 and a surrogate pair), numbers,
 * booleans, nulls. About 3 KB.
 */
static const char g_warp_json[] =
    "{\"id\":\"6a1f3c52-9b7e-4d21-8c0a-5e4b7f9d1a23\",\"type\":\"a\",\"model\":\"PC\","
    "\"name\":\"warpsocks \\\"edge\\\" n\\u00f6de \\\\ \\ud83d\\ude80\",\"key_type\":\"curve25519\","
    "\"tunnel_type\":\"wireguard\",\"key\":\"bmFtZXNwYWNlLXByb2JlLWtleS0wMDAxMjM0NTY3ODk=\","
    "\"account\":{\"id\":\"b0b0cafe-1234-4abc-9def-0123456789ab\",\"account_type\":\"limited\","
    "\"created\":\"2026-11-29T12:00:00.123456Z\",\"updated\":\"2026-12-05T10:11:12+08:00\","
    "\"premium_data\":0,\"quota\":0,\"warp_plus\":false,\"referral_count\":0,\"referral_renewal_countdown\":0,"
    "\"role\":\"child\",\"license\":\"a1B2c3D4-e5F6g7H8-i9J0k1L2\"},"
    "\"config\":{\"client_id\":\"AbCd\",\"peers\":[{\"public_key\":\"bmFtZXNwYWNlLXBlZXIta2V5LTAwMDEyMzQ1Njc4OTA=\","
    "\"endpoint\":{\"v4\":\"162.159.192.1:0\",\"v6\":\"[2606:4700:d0::a29f:c001]:0\","
    "\"host\":\"engage.cloudflareclient.com:2408\",\"ports\":[2408,500,1701,4500,854,859,864,878,880,890,891,894,"
    "903,908,928,934,939,942,943,945,946,955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1387,3138,3476,3581,"
    "3854,4177,4198,4233,5279,5956,7103,7152,7156,7281,7559,8319,8742,8854,8886]}}],"
    "\"interface\":{\"addresses\":{\"v4\":\"172.16.0.2\",\"v6\":\"2606:4700:110:8a36:df92:102a:9602:fa18\"}},"
    "\"services\":{\"http_proxy\":\"172.16.0.1:3128\"},"
    "\"metrics\":{\"ping\":60,\"report\":300}},"
    "\"policy\":{\"tunnel_protocol\":\"wireguard\",\"allow_mode_switch\":true,\"disable_auto_fallback\":false,"
    "\"fallback_domains\":[\"intranet\",\"internal\",\"private\",\"localdomain\",\"domain\",\"lan\",\"home\","
    "\"host\",\"corp\",\"local\",\"localhost\",\"invalid\",\"test\",\"example\",\"home.arpa\","
    "\"10.in-addr.arpa\",\"168.192.in-addr.arpa\",\"16.172.in-addr.arpa\",\"17.172.in-addr.arpa\","
    "\"18.172.in-addr.arpa\",\"19.172.in-addr.arpa\",\"20.172.in-addr.arpa\",\"21.172.in-addr.arpa\","
    "\"22.172.in-addr.arpa\",\"23.172.in-addr.arpa\",\"24.172.in-addr.arpa\",\"25.172.in-addr.arpa\"],"
    "\"exclude\":[{\"address\":\"10.0.0.0/8\",\"description\":\"RFC1918\"},"
    "{\"address\":\"172.16.0.0/12\",\"description\":\"RFC1918\"},"
    "{\"address\":\"192.168.0.0/16\",\"description\":\"RFC1918\"},"
    "{\"address\":\"fe80::/10\",\"description\":\"link-local\"},"
    "{\"address\":\"fd00::/8\",\"description\":\"ULA\"}],\"include\":[],\"proxy\":null},"
    "\"tos\":\"2026-11-29T12:00:00.5Z\",\"locale\":\"en_US\",\"enabled\":true,\"warp_enabled\":true,"
    "\"waitlist_enabled\":false,\"created\":\"2026-11-29T12:00:00Z\",\"updated\":\"2026-12-05T10:11:12Z\","
    "\"place\":0,\"fcm_token\":\"\",\"install_id\":\"\",\"serial_number\":\"4f8e1a9c-0b7d-4c35-a6e2-91d3f05b78c4\","
    "\"policy_notes\":\"line1\\nline2\\tTabbed \\/ slash <tag> & amp \\u2028\","
    "\"score\":1.5,\"big\":9007199254740993,\"neg\":-42,\"exp\":1.25e3}";

#define PAYLOAD_BYTES 4096U
#define B64_4K_MAX 5472U /* 4096 bytes -> 5464 chars + NUL, rounded */

static ws_json_t *g_doc;
static uint8_t g_key[32];
static char g_key_b64[64];
static uint8_t g_payload[PAYLOAD_BYTES];
static char g_payload_b64[B64_4K_MAX];

static const char g_trace_body[] =
    "fl=481f23\nh=www.cloudflare.com\nip=2606:4700:110:8a36:df92:102a:9602:fa18\nts=1764929472.123\n"
    "visit_scheme=https\nuag=Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\n"
    "colo=HKG\nsliver=none\nhttp=http/2\nloc=HK\ntls=TLSv1.3\nsni=plaintext\nwarp=on\ngateway=off\nrbi=off\n"
    "kex=X25519MLKEM768\n";

static const char g_ip4_text[] = "162.159.192.1";
static const char g_ip6_text[] = "2606:4700:110:8a36:df92:102a:9602:fa18";
static const char g_ep4_text[] = "162.159.192.1:2408";
static const char g_ep6_text[] = "[2606:4700:d0::a29f:c001]:2408";
static const char g_time_z[] = "2026-11-29T12:00:00Z";
static const char g_time_off[] = "2026-12-05T10:11:12.123456789+08:00";

static ws_ip_t g_ip4;
static ws_ip_t g_ip6;
static ws_endpoint_t g_ep4;
static ws_endpoint_t g_ep6;
static uint8_t g_nl_wire[2048]; /* a WG_CMD_SET_DEVICE message for the parser benchmark */
static size_t g_nl_wire_len;

static void setup(void) {
    char err[WS_ERR_MAX];
    ws_nl_msg_t m;
    uint8_t pk[32];

    CHECK(ws_json_parse(g_warp_json, sizeof g_warp_json - 1, &g_doc, err, sizeof err) == 0);
    fprintf(stderr, "# json payload: %zu bytes\n", sizeof g_warp_json - 1);
    CHECK(sizeof g_warp_json - 1 >= 2048 && sizeof g_warp_json - 1 <= 4096);

    for (size_t i = 0; i < sizeof g_key; i++) {
        g_key[i] = (uint8_t)(i * 7U + 3U);
    }
    CHECK(ws_b64_encode(g_key, sizeof g_key, WS_B64_STD, g_key_b64, sizeof g_key_b64) == 0);

    {
        uint32_t x = 0x9E3779B9U; /* xorshift32, fixed seed */

        for (size_t i = 0; i < sizeof g_payload; i++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            g_payload[i] = (uint8_t)(x >> 24);
        }
    }
    CHECK(ws_b64_encode(g_payload, sizeof g_payload, WS_B64_STD, g_payload_b64, sizeof g_payload_b64) == 0);

    CHECK(ws_ip_parse(g_ip4_text, &g_ip4) == 0);
    CHECK(ws_ip_parse(g_ip6_text, &g_ip6) == 0);
    CHECK(ws_endpoint_parse(g_ep4_text, &g_ep4) == 0);
    CHECK(ws_endpoint_parse(g_ep6_text, &g_ep6) == 0);

    for (size_t i = 0; i < sizeof pk; i++) {
        pk[i] = (uint8_t)(0xA0U + i);
    }
    ws_nl_msg_init(&m, g_nl_wire, sizeof g_nl_wire);
    CHECK(ws_wg_build_set_device(&m, 0x1234, 1, pk, g_key, &g_ep4) == 0);
    CHECK(ws_nl_msg_ok(&m));
    g_nl_wire_len = m.len;
    ws_zeroize(pk, sizeof pk);
}

/* --------------------------------------------------------------- JSON */

static void b_json_parse_free(uint64_t iters) {
    uint64_t acc = 0;
    char err[WS_ERR_MAX];

    for (uint64_t i = 0; i < iters; i++) {
        ws_json_t *v = NULL;

        if (ws_json_parse(g_warp_json, sizeof g_warp_json - 1, &v, err, sizeof err) != 0) {
            die("json parse");
        }
        acc += ws_json_array_len(ws_json_obj_get(v, "policy")) + 1U;
        ws_json_free(v);
    }
    g_sink = acc;
}

static void stringify(uint64_t iters, bool pretty) {
    ws_buf_t b;
    uint64_t acc = 0;

    ws_buf_init(&b, 0);
    for (uint64_t i = 0; i < iters; i++) {
        ws_buf_reset(&b);
        if (ws_json_stringify(g_doc, pretty, &b) != 0) {
            die("json stringify");
        }
        acc += b.len;
    }
    ws_buf_free(&b);
    g_sink = acc;
}

static void b_json_write_compact(uint64_t iters) { stringify(iters, false); }
static void b_json_write_pretty(uint64_t iters) { stringify(iters, true); }

static void b_json_parse_write_roundtrip(uint64_t iters) {
    uint64_t acc = 0;
    char err[WS_ERR_MAX];
    ws_buf_t b;

    ws_buf_init(&b, 0);
    for (uint64_t i = 0; i < iters; i++) {
        ws_json_t *v = NULL;

        if (ws_json_parse(g_warp_json, sizeof g_warp_json - 1, &v, err, sizeof err) != 0) {
            die("json parse");
        }
        ws_buf_reset(&b);
        if (ws_json_stringify(v, false, &b) != 0) {
            die("json stringify");
        }
        acc += b.len;
        ws_json_free(v);
    }
    ws_buf_free(&b);
    g_sink = acc;
}

static void b_json_lookup(uint64_t iters) {
    uint64_t acc = 0;
    char dst[64];

    for (uint64_t i = 0; i < iters; i++) {
        const ws_json_t *cfg = NULL;
        const ws_json_t *iface = NULL;
        const ws_json_t *addrs = NULL;

        if (ws_json_field_obj(g_doc, "config", &cfg) != 1 || ws_json_field_obj(cfg, "interface", &iface) != 1 ||
            ws_json_field_obj(iface, "addresses", &addrs) != 1 || ws_json_field_str(addrs, "v4", dst, sizeof dst) != 1) {
            die("json lookup");
        }
        acc += (uint64_t)dst[0] + (uint64_t)ws_json_get_i64(g_doc, "neg", 0) + ws_json_get_bool(g_doc, "enabled", false);
    }
    g_sink = acc;
}

/* ------------------------------------------------------------- base64 */

static void b_b64_encode_32(uint64_t iters) {
    char out[64];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        g_key[0] = (uint8_t)i; /* keeps the loop body from being hoisted */
        if (ws_b64_encode(g_key, sizeof g_key, WS_B64_STD, out, sizeof out) != 0) {
            die("b64 encode 32");
        }
        acc += (uint8_t)out[0];
    }
    g_key[0] = 3;
    g_sink = acc;
}

static void b_b64_decode_32(uint64_t iters) {
    uint8_t out[64];
    size_t n = 0;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_b64_decode(g_key_b64, strlen(g_key_b64), WS_B64_STD, out, sizeof out, &n) != 0 || n != 32) {
            die("b64 decode 32");
        }
        acc += out[0] + n;
    }
    g_sink = acc;
}

static void b_b64_encode_4k(uint64_t iters) {
    char out[B64_4K_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_b64_encode(g_payload, sizeof g_payload, WS_B64_STD, out, sizeof out) != 0) {
            die("b64 encode 4k");
        }
        acc += (uint8_t)out[i % 64U];
    }
    g_sink = acc;
}

static void b_b64_decode_4k(uint64_t iters) {
    uint8_t out[PAYLOAD_BYTES + 8U];
    size_t n = 0;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_b64_decode(g_payload_b64, strlen(g_payload_b64), WS_B64_STD, out, sizeof out, &n) != 0 ||
            n != PAYLOAD_BYTES) {
            die("b64 decode 4k");
        }
        acc += out[i % 64U];
    }
    g_sink = acc;
}

/* ------------------------------------------------------------ util.c */

static void b_ip4_parse(uint64_t iters) {
    ws_ip_t ip;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_ip_parse(g_ip4_text, &ip) != 0) {
            die("ip4 parse");
        }
        acc += ip.addr.v4[3];
    }
    g_sink = acc;
}

static void b_ip6_parse(uint64_t iters) {
    ws_ip_t ip;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_ip_parse(g_ip6_text, &ip) != 0) {
            die("ip6 parse");
        }
        acc += ip.addr.v6[15];
    }
    g_sink = acc;
}

static void b_ip4_format(uint64_t iters) {
    char buf[WS_IP_STR_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        g_ip4.addr.v4[3] = (uint8_t)i;
        if (ws_ip_format(&g_ip4, buf, sizeof buf) != 0) {
            die("ip4 format");
        }
        acc += (uint8_t)buf[12];
    }
    g_sink = acc;
}

static void b_ip6_format(uint64_t iters) {
    char buf[WS_IP_STR_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        g_ip6.addr.v6[15] = (uint8_t)i;
        if (ws_ip_format(&g_ip6, buf, sizeof buf) != 0) {
            die("ip6 format");
        }
        acc += (uint8_t)buf[10];
    }
    g_sink = acc;
}

static void b_endpoint4_parse(uint64_t iters) {
    ws_endpoint_t ep;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_endpoint_parse(g_ep4_text, &ep) != 0) {
            die("endpoint4 parse");
        }
        acc += ep.port;
    }
    g_sink = acc;
}

static void b_endpoint6_parse(uint64_t iters) {
    ws_endpoint_t ep;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_endpoint_parse(g_ep6_text, &ep) != 0) {
            die("endpoint6 parse");
        }
        acc += ep.port;
    }
    g_sink = acc;
}

static void b_endpoint_format(uint64_t iters) {
    char buf[WS_ENDPOINT_STR_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        const ws_endpoint_t *ep = (i & 1U) != 0 ? &g_ep6 : &g_ep4;

        if (ws_endpoint_format(ep, buf, sizeof buf) != 0) {
            die("endpoint format");
        }
        acc += (uint8_t)buf[5];
    }
    g_sink = acc;
}

static void b_rfc3339_parse(uint64_t iters) {
    int64_t sec = 0;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_time_parse_rfc3339(g_time_z, &sec) != 0) {
            die("rfc3339 parse");
        }
        acc += (uint64_t)sec;
    }
    g_sink = acc;
}

static void b_rfc3339_parse_ns_offset(uint64_t iters) {
    int64_t sec = 0;
    int32_t ns = 0;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_time_parse_rfc3339_ns(g_time_off, &sec, &ns) != 0) {
            die("rfc3339 parse ns");
        }
        acc += (uint64_t)sec + (uint64_t)ns;
    }
    g_sink = acc;
}

static void b_rfc3339_format(uint64_t iters) {
    char buf[WS_RFC3339_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_time_format_rfc3339(1764417600 + (int64_t)(i & 0xFFFFU), buf, sizeof buf) != 0) {
            die("rfc3339 format");
        }
        acc += (uint8_t)buf[18];
    }
    g_sink = acc;
}

static void b_rfc3339_format_ns(uint64_t iters) {
    char buf[WS_RFC3339_MAX];
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        if (ws_time_format_rfc3339_ns(1764417600 + (int64_t)(i & 0xFFFFU), 123456789, buf, sizeof buf) != 0) {
            die("rfc3339 format ns");
        }
        acc += (uint8_t)buf[18];
    }
    g_sink = acc;
}

/* ------------------------------------------------------------ netsetup */

static void b_nl_build_newlink(uint64_t iters) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    uint64_t acc = 0;
    struct ifinfomsg ifi;

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    for (uint64_t i = 0; i < iters; i++) {
        ws_nl_msg_init(&m, buf, sizeof buf);
        if (ws_nl_msg_begin(&m, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, (uint32_t)i + 1U) != 0 ||
            ws_nl_msg_put_raw(&m, &ifi, sizeof ifi) != 0 || ws_nl_put_strz(&m, IFLA_IFNAME, WS_WG_IFNAME) != 0 ||
            ws_nl_put_u32(&m, IFLA_MTU, 1280U) != 0 || ws_nl_nest_begin(&m, IFLA_LINKINFO) != 0 ||
            ws_nl_put_str(&m, IFLA_INFO_KIND, "wireguard") != 0 || ws_nl_nest_end(&m) != 0 ||
            ws_nl_msg_end(&m) != 0 || !ws_nl_msg_ok(&m)) {
            die("nl build newlink");
        }
        acc += m.len;
    }
    g_sink = acc;
}

static void b_nl_parse_attrs(uint64_t iters) {
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        size_t off = 0;
        ws_nl_msg_view_t v;
        ws_nl_attr_t a;
        size_t aoff = 0;
        int rc = ws_nl_msg_next(g_nl_wire, g_nl_wire_len, &off, &v);

        if (rc != 1 || v.payload_len < 4U) {
            die("nl parse msg");
        }
        while (ws_nl_attr_next(v.payload + 4, v.payload_len - 4, &aoff, &a) == 1) {
            acc += a.type + a.len;
        }
    }
    g_sink = acc;
}

static void b_wg_build_set_device(uint64_t iters) {
    uint8_t buf[2048];
    ws_nl_msg_t m;
    uint8_t pk[32];
    uint64_t acc = 0;

    memset(pk, 0xA5, sizeof pk);
    for (uint64_t i = 0; i < iters; i++) {
        ws_nl_msg_init(&m, buf, sizeof buf);
        if (ws_wg_build_set_device(&m, 0x1234, (uint32_t)i + 1U, pk, g_key, (i & 1U) != 0 ? &g_ep6 : &g_ep4) != 0 ||
            !ws_nl_msg_ok(&m)) {
            die("wg build set_device");
        }
        acc += m.len;
    }
    ws_zeroize(buf, sizeof buf);
    ws_zeroize(pk, sizeof pk);
    g_sink = acc;
}

static void b_wg_build_get_device(uint64_t iters) {
    uint8_t buf[256];
    ws_nl_msg_t m;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        ws_nl_msg_init(&m, buf, sizeof buf);
        if (ws_wg_build_get_device(&m, 0x1234, (uint32_t)i + 1U) != 0 || !ws_nl_msg_ok(&m)) {
            die("wg build get_device");
        }
        acc += m.len;
    }
    g_sink = acc;
}

static void b_nft_rewrite_plan(uint64_t iters) {
    ws_nft_expr_desc_t out[WS_NFT_REWRITE_EXPRS];
    const uint8_t reserved[3] = {0x12, 0x34, 0x56};
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        bool v6 = (i & 1U) != 0;

        if (ws_nft_build_rewrite_plan(v6 ? &g_ep6.ip : &g_ep4.ip, 2408, (i & 2U) != 0, reserved, out) != 0) {
            die("nft rewrite plan");
        }
        acc += out[4].offset + out[9].len;
    }
    g_sink = acc;
}

static void b_nft_build_apply_batch(uint64_t iters) {
    uint8_t buf[WS_NFT_BATCH_CAP];
    ws_nl_msg_t m;
    const uint8_t reserved[3] = {0x12, 0x34, 0x56};
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        uint32_t seq = 100;

        ws_nl_msg_init(&m, buf, sizeof buf);
        if (ws_nft_build_apply_batch(&m, &seq, (i & 1U) != 0 ? &g_ep6 : &g_ep4, reserved) != 0 || !ws_nl_msg_ok(&m)) {
            die("nft build apply batch");
        }
        acc += m.len + seq;
    }
    g_sink = acc;
}

static void b_nft_build_delete_batch(uint64_t iters) {
    uint8_t buf[512];
    ws_nl_msg_t m;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        uint32_t seq = 100;

        ws_nl_msg_init(&m, buf, sizeof buf);
        if (ws_nft_build_delete_batch(&m, &seq) != 0 || !ws_nl_msg_ok(&m)) {
            die("nft build delete batch");
        }
        acc += m.len + seq;
    }
    g_sink = acc;
}

static void b_net_plans(uint64_t iters) {
    ws_ip_t local[4];
    ws_net_params_t *p = calloc(1, sizeof *p);
    uint64_t acc = 0;

    CHECK(p != NULL);
    for (size_t i = 0; i < 4; i++) {
        local[i] = g_ip4;
        local[i].addr.v4[3] = (uint8_t)(i + 2U);
    }
    p->addr_v4 = g_ip4;
    p->addr_v6 = g_ip6;
    p->egress_v4 = true;
    p->egress_v6 = true;
    for (uint64_t i = 0; i < iters; i++) {
        ws_route_spec_t routes[2];
        ws_rule_spec_t *rules = NULL;
        size_t n = 0;

        ws_net_route_plan(p, routes);
        if (ws_net_rule_plan(local, 4, &rules, &n) != 0 || n != 6) {
            die("net rule plan");
        }
        acc += n + routes[0].prefix_len;
        free(rules);
    }
    ws_net_params_free(p);
    free(p);
    g_sink = acc;
}

static void b_net_render_resolv_conf(uint64_t iters) {
    ws_ip_t dns[3];
    ws_buf_t b;
    uint64_t acc = 0;

    CHECK(ws_ip_parse("1.1.1.1", &dns[0]) == 0);
    CHECK(ws_ip_parse("1.0.0.1", &dns[1]) == 0);
    CHECK(ws_ip_parse("2606:4700:4700::1111", &dns[2]) == 0);
    ws_buf_init(&b, 0);
    for (uint64_t i = 0; i < iters; i++) {
        ws_buf_reset(&b);
        if (ws_net_render_resolv_conf(dns, 3, &b) != 0) {
            die("render resolv.conf");
        }
        acc += b.len;
    }
    ws_buf_free(&b);
    g_sink = acc;
}

/* -------------------------------------------------------------- health */

static void b_health_trace_parse(uint64_t iters) {
    ws_trace_t t;
    uint64_t acc = 0;

    for (uint64_t i = 0; i < iters; i++) {
        ws_trace_parse(g_trace_body, sizeof g_trace_body - 1, &t);
        if (!ws_trace_ok(&t)) {
            die("trace parse");
        }
        acc += (uint8_t)t.colo[0] + strlen(t.ip);
    }
    g_sink = acc;
}

/* -------------------------------------------------------------- config */

static const char *const g_env_names[] = {
    "WARP_MODE",    "WARP_LICENSE", "ZT_TEAM",       "ZT_CLIENT_ID",      "ZT_CLIENT_SECRET", "ZT_JWT",
    "ZT_CLIENT_ID_FILE", "ZT_CLIENT_SECRET_FILE", "ZT_JWT_FILE", "WARP_EGRESS", "WARP_ENDPOINT", "WARP_MTU",
    "WARP_RESERVED", "WARP_DNS",    "SOCKS_PORT",    "UDP_PORT_COUNT",    "SOCKS_UDP_ADDR",   "SOCKS_USER",
    "SOCKS_PASS",   "SOCKS_USER_FILE", "SOCKS_PASS_FILE", "SOCKS_WORKERS", "DATA_DIR", "HEV_BIN", "LOG_LEVEL"};

static void config_env(void) {
    for (size_t i = 0; i < sizeof g_env_names / sizeof g_env_names[0]; i++) {
        CHECK(unsetenv(g_env_names[i]) == 0);
    }
    CHECK(setenv("WARP_MODE", "zerotrust", 1) == 0);
    CHECK(setenv("ZT_TEAM", "Example-Team.cloudflareaccess.com", 1) == 0);
    CHECK(setenv("ZT_CLIENT_ID", "0123456789abcdef0123456789abcdef.access", 1) == 0);
    CHECK(setenv("ZT_CLIENT_SECRET", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 1) == 0);
    CHECK(setenv("WARP_EGRESS", "auto", 1) == 0);
    CHECK(setenv("WARP_ENDPOINT", "162.159.192.1:2408", 1) == 0);
    CHECK(setenv("WARP_MTU", "1420", 1) == 0);
    CHECK(setenv("WARP_RESERVED", "yes", 1) == 0);
    CHECK(setenv("WARP_DNS", "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001", 1) == 0);
    CHECK(setenv("SOCKS_PORT", "1080", 1) == 0);
    CHECK(setenv("UDP_PORT_COUNT", "32", 1) == 0);
    CHECK(setenv("SOCKS_UDP_ADDR", "172.18.0.2", 1) == 0);
    CHECK(setenv("SOCKS_USER", "benchmark-user-\xC3\xA9", 1) == 0);
    CHECK(setenv("SOCKS_PASS", "correct horse battery staple 0123456789", 1) == 0);
    CHECK(setenv("SOCKS_WORKERS", "4", 1) == 0);
    CHECK(setenv("DATA_DIR", "/data", 1) == 0);
    CHECK(setenv("LOG_LEVEL", "warn", 1) == 0);
}

static void b_config_load(uint64_t iters) {
    ws_config_t *cfg = malloc(sizeof *cfg);
    char err[WS_CONFIG_ERR_MAX];
    uint64_t acc = 0;

    CHECK(cfg != NULL);
    for (uint64_t i = 0; i < iters; i++) {
        if (ws_config_load(cfg, err, sizeof err) != 0) {
            fprintf(stderr, "config error: %s\n", err);
            die("config load");
        }
        acc += (uint64_t)cfg->mtu + cfg->dns_count + (ws_config_auth_enabled(cfg) ? 1U : 0U);
    }
    ws_config_free(cfg);
    free(cfg);
    g_sink = acc;
}

static void b_config_validate(uint64_t iters) {
    ws_config_t *cfg = malloc(sizeof *cfg);
    char err[WS_CONFIG_ERR_MAX];
    char src[WS_CONFIG_SOURCE_MAX];
    uint64_t acc = 0;
    static const char user[] = "benchmark-user-\xC3\xA9";
    static const char pass[] = "correct horse battery staple 0123456789";

    CHECK(cfg != NULL);
    CHECK(ws_config_load(cfg, err, sizeof err) == 0);
    for (uint64_t i = 0; i < iters; i++) {
        int first = 0;
        int last = 0;

        if (!ws_config_valid_team("Example-Team") || !ws_config_valid_credential(user, sizeof user - 1) ||
            !ws_config_valid_credential(pass, sizeof pass - 1) || ws_config_source(cfg, src, sizeof src) != 0) {
            die("config validate");
        }
        ws_config_udp_port_range(cfg, &first, &last);
        acc += (uint64_t)(last - first) + (uint8_t)src[10];
    }
    ws_config_free(cfg);
    free(cfg);
    g_sink = acc;
}

/* ---------------------------------------------------------------- main */

int main(void) {
    printf("name,iterations,total_ms,ns_per_op,ops_per_sec,max_rss_kb\n");
    setup();
    config_env();

    run("json_parse_free_3k", 20000, b_json_parse_free);
    run("json_write_compact_3k", 100000, b_json_write_compact);
    run("json_write_pretty_3k", 100000, b_json_write_pretty);
    run("json_parse_write_roundtrip_3k", 10000, b_json_parse_write_roundtrip);
    run("json_lookup_nested", 5000000, b_json_lookup);

    run("b64_encode_32B", 5000000, b_b64_encode_32);
    run("b64_decode_32B", 5000000, b_b64_decode_32);
    run("b64_encode_4KiB", 200000, b_b64_encode_4k);
    run("b64_decode_4KiB", 200000, b_b64_decode_4k);

    run("ip4_parse", 10000000, b_ip4_parse);
    run("ip6_parse", 5000000, b_ip6_parse);
    run("ip4_format", 10000000, b_ip4_format);
    run("ip6_format", 5000000, b_ip6_format);
    run("endpoint4_parse", 10000000, b_endpoint4_parse);
    run("endpoint6_parse", 5000000, b_endpoint6_parse);
    run("endpoint_format_v4v6", 5000000, b_endpoint_format);
    run("rfc3339_parse", 5000000, b_rfc3339_parse);
    run("rfc3339_parse_ns_offset", 5000000, b_rfc3339_parse_ns_offset);
    run("rfc3339_format", 5000000, b_rfc3339_format);
    run("rfc3339_format_ns", 5000000, b_rfc3339_format_ns);

    run("nl_build_newlink", 5000000, b_nl_build_newlink);
    run("nl_parse_attrs_wg_set_device", 5000000, b_nl_parse_attrs);
    run("wg_build_set_device", 2000000, b_wg_build_set_device);
    run("wg_build_get_device", 10000000, b_wg_build_get_device);
    run("nft_rewrite_plan", 5000000, b_nft_rewrite_plan);
    run("nft_build_apply_batch", 500000, b_nft_build_apply_batch);
    run("nft_build_delete_batch", 5000000, b_nft_build_delete_batch);
    run("net_route_rule_plan", 2000000, b_net_plans);
    run("net_render_resolv_conf", 2000000, b_net_render_resolv_conf);

    run("health_trace_parse", 1000000, b_health_trace_parse);

    run("config_load_zerotrust", 200000, b_config_load);
    run("config_validate_cred_team_src", 5000000, b_config_validate);

    ws_json_free(g_doc);
    return 0;
}
