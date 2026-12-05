/*
 * test_health.c - tests for src/health.c.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "ws_health.h"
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

/* How the fake server misbehaves (FAKE_NORMAL = a correct RFC 1928/1929 server). */
typedef enum fake_mode {
    FAKE_NORMAL = 0,
    FAKE_FORCE_NOAUTH,    /* selects "no authentication" whatever the client offered */
    FAKE_BAD_AUTH_VERSION, /* answers the RFC 1929 request with version 5 instead of 1 */
    FAKE_BAD_REPLY_VERSION, /* answers CONNECT with VER 4 */
    FAKE_BAD_REPLY_RSV     /* answers CONNECT with a non-zero RSV byte */
} fake_mode_t;

typedef struct fake_socks {
    int listen_fd;
    uint16_t port;
    pthread_t thread;
    char user[256];
    char pass[256];
    bool udp;
    fake_mode_t mode;
    pthread_mutex_t mu;
    char target[512];
    bool has_target;
    int udp_requests;
    uint8_t methods[256]; /* methods offered by the last client */
    size_t method_count;
    uint8_t after[64]; /* bytes the last client sent after its CONNECT request, up to EOF */
    size_t after_len;
} fake_socks_t;

static ssize_t recv_exact(int fd, void *buf, size_t len) {
    size_t got = 0;

    while (got < len) {
        ssize_t n = recv(fd, (char *)buf + got, len - got, 0);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return n < 0 ? -1 : (ssize_t)got;
        }
        got += (size_t)n;
    }
    return (ssize_t)got;
}

static int send_all(int fd, const void *buf, size_t len) {
    size_t done = 0;

    while (done < len) {
        ssize_t n = send(fd, (const char *)buf + done, len - done, MSG_NOSIGNAL);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static bool has_method(const uint8_t *methods, size_t count, uint8_t want) {
    size_t i;

    for (i = 0; i < count; i++) {
        if (methods[i] == want) {
            return true;
        }
    }
    return false;
}

static void set_target(fake_socks_t *s, const char *host, uint16_t port) {
    char text[512];

    if (strchr(host, ':') != NULL) {
        (void)snprintf(text, sizeof text, "[%s]:%u", host, (unsigned)port);
    } else {
        (void)snprintf(text, sizeof text, "%s:%u", host, (unsigned)port);
    }
    (void)pthread_mutex_lock(&s->mu);
    (void)ws_str_copy(s->target, sizeof s->target, text);
    s->has_target = true;
    (void)pthread_mutex_unlock(&s->mu);
}

static void handle_udp_associate(fake_socks_t *s, int fd) {
    struct sockaddr_in sa;
    socklen_t slen = sizeof sa;
    uint8_t reply[10];
    uint8_t buf[2048];
    uint8_t out[64];
    struct sockaddr_storage from;
    socklen_t from_len = sizeof from;
    ssize_t n;
    int ufd;
    uint16_t port;

    ufd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ufd < 0) {
        return;
    }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ufd, (struct sockaddr *)&sa, sizeof sa) != 0 || getsockname(ufd, (struct sockaddr *)&sa, &slen) != 0) {
        (void)close(ufd);
        return;
    }
    port = ntohs(sa.sin_port);
    reply[0] = 5;
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = WS_SOCKS5_ATYP_IPV4;
    reply[4] = 127;
    reply[5] = 0;
    reply[6] = 0;
    reply[7] = 1;
    reply[8] = (uint8_t)(port >> 8);
    reply[9] = (uint8_t)(port & 0xff);
    if (send_all(fd, reply, sizeof reply) != 0) {
        (void)close(ufd);
        return;
    }
    {
        struct timeval tv = {.tv_sec = 3, .tv_usec = 0};

        (void)setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    n = recvfrom(ufd, buf, sizeof buf, 0, (struct sockaddr *)&from, &from_len);
    if (n > 0) {
        const uint8_t *payload = NULL;
        size_t payload_len = 0;
        char err[64];

        if (ws_socks5_strip_udp_header(buf, (size_t)n, &payload, &payload_len, err, sizeof err) == WS_OK &&
            payload_len >= 12) {
            out[0] = 0;
            out[1] = 0;
            out[2] = 0;
            out[3] = WS_SOCKS5_ATYP_IPV4;
            out[4] = 1;
            out[5] = 1;
            out[6] = 1;
            out[7] = 1;
            out[8] = 0;
            out[9] = 53;
            out[10] = payload[0];
            out[11] = payload[1];
            out[12] = 0x81;
            out[13] = 0x80;
            out[14] = 0;
            out[15] = 1;
            out[16] = 0;
            out[17] = 1;
            memset(out + 18, 0, 4);
            if (sendto(ufd, out, 22, MSG_NOSIGNAL, (struct sockaddr *)&from, from_len) >= 0) {
                (void)pthread_mutex_lock(&s->mu);
                s->udp_requests++;
                (void)pthread_mutex_unlock(&s->mu);
            }
        }
    }
    (void)close(ufd);
}

static void handle_client(fake_socks_t *s, int fd) {
    uint8_t h[2];
    uint8_t methods[256];
    uint8_t reply[2];
    uint8_t req[4];
    uint8_t addr[256];
    uint8_t portb[2];
    char host[256];
    uint16_t port;
    uint8_t want;
    size_t n;

    {
        struct timeval tv = {.tv_sec = 3, .tv_usec = 0};

        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    if (recv_exact(fd, h, sizeof h) != (ssize_t)sizeof h) {
        return;
    }
    n = h[1];
    if (recv_exact(fd, methods, n) != (ssize_t)n) {
        return;
    }
    (void)pthread_mutex_lock(&s->mu);
    memcpy(s->methods, methods, n);
    s->method_count = n;
    (void)pthread_mutex_unlock(&s->mu);
    want = s->user[0] == '\0' ? 0 : 2;
    if (s->mode == FAKE_FORCE_NOAUTH) {
        reply[0] = 5;
        reply[1] = 0;
        (void)send_all(fd, reply, sizeof reply);
        return;
    }
    if (!has_method(methods, n, want)) {
        reply[0] = 5;
        reply[1] = 0xff;
        (void)send_all(fd, reply, sizeof reply);
        return;
    }
    reply[0] = 5;
    reply[1] = want;
    if (send_all(fd, reply, sizeof reply) != 0) {
        return;
    }
    if (want == 2) {
        uint8_t v[2];
        uint8_t user[256];
        uint8_t pass[256];

        if (recv_exact(fd, v, sizeof v) != (ssize_t)sizeof v) {
            return;
        }
        n = v[1];
        if (recv_exact(fd, user, n) != (ssize_t)n) {
            return;
        }
        user[n] = '\0';
        if (recv_exact(fd, v, 1) != 1) {
            return;
        }
        n = v[0];
        if (recv_exact(fd, pass, n) != (ssize_t)n) {
            return;
        }
        pass[n] = '\0';
        if (strcmp((char *)user, s->user) != 0 || strcmp((char *)pass, s->pass) != 0) {
            reply[0] = 1;
            reply[1] = 1;
            (void)send_all(fd, reply, sizeof reply);
            return;
        }
        reply[0] = s->mode == FAKE_BAD_AUTH_VERSION ? 5 : 1;
        reply[1] = 0;
        if (send_all(fd, reply, sizeof reply) != 0) {
            return;
        }
    }
    if (recv_exact(fd, req, sizeof req) != (ssize_t)sizeof req) {
        return;
    }
    switch (req[3]) {
    case WS_SOCKS5_ATYP_IPV4:
        if (recv_exact(fd, addr, 4) != 4) {
            return;
        }
        if (inet_ntop(AF_INET, addr, host, sizeof host) == NULL) {
            return;
        }
        break;
    case WS_SOCKS5_ATYP_IPV6:
        if (recv_exact(fd, addr, 16) != 16) {
            return;
        }
        if (inet_ntop(AF_INET6, addr, host, sizeof host) == NULL) {
            return;
        }
        break;
    case WS_SOCKS5_ATYP_DOMAIN:
        if (recv_exact(fd, addr, 1) != 1) {
            return;
        }
        n = addr[0];
        if (recv_exact(fd, addr, n) != (ssize_t)n) {
            return;
        }
        addr[n] = '\0';
        (void)ws_str_copy(host, sizeof host, (const char *)addr);
        break;
    default:
        return;
    }
    if (recv_exact(fd, portb, sizeof portb) != (ssize_t)sizeof portb) {
        return;
    }
    port = (uint16_t)(((uint16_t)portb[0] << 8) | portb[1]);
    set_target(s, host, port);
    if (req[1] == WS_SOCKS5_CMD_UDP_ASSOCIATE) {
        handle_udp_associate(s, fd);
        return;
    }
    {
        uint8_t ok[] = {5, 0, 0, 1, 10, 0, 0, 1, 0x04, 0x38};

        if (s->mode == FAKE_BAD_REPLY_VERSION) {
            ok[0] = 4;
        } else if (s->mode == FAKE_BAD_REPLY_RSV) {
            ok[2] = 1;
        }
        if (send_all(fd, ok, sizeof ok) != 0) {
            return;
        }
    }
    /* Record what the client sends after the request until it shuts down its side. */
    {
        uint8_t after[sizeof s->after];
        size_t got = 0;

        while (got < sizeof after) {
            ssize_t r = recv(fd, after + got, sizeof after - got, 0);

            if (r < 0 && errno == EINTR) {
                continue;
            }
            if (r <= 0) {
                break;
            }
            got += (size_t)r;
        }
        (void)pthread_mutex_lock(&s->mu);
        memcpy(s->after, after, got);
        s->after_len = got;
        (void)pthread_mutex_unlock(&s->mu);
    }
}

static void *fake_main(void *arg) {
    fake_socks_t *s = arg;

    for (;;) {
        int fd = accept(s->listen_fd, NULL, NULL);

        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        handle_client(s, fd);
        (void)close(fd);
    }
    return NULL;
}

static int fake_start_mode(fake_socks_t *s, const char *user, const char *pass, bool udp, fake_mode_t mode) {
    struct sockaddr_in sa;
    socklen_t slen = sizeof sa;

    memset(s, 0, sizeof *s);
    s->listen_fd = -1;
    s->udp = udp;
    s->mode = mode;
    if (user != NULL) {
        (void)ws_str_copy(s->user, sizeof s->user, user);
    }
    if (pass != NULL) {
        (void)ws_str_copy(s->pass, sizeof s->pass, pass);
    }
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        return -1;
    }
    s->listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->listen_fd < 0) {
        return -1;
    }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s->listen_fd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(s->listen_fd, 8) != 0 || getsockname(s->listen_fd, (struct sockaddr *)&sa, &slen) != 0) {
        (void)close(s->listen_fd);
        s->listen_fd = -1;
        return -1;
    }
    s->port = ntohs(sa.sin_port);
    if (pthread_create(&s->thread, NULL, fake_main, s) != 0) {
        (void)close(s->listen_fd);
        s->listen_fd = -1;
        return -1;
    }
    return 0;
}

static int fake_start(fake_socks_t *s, const char *user, const char *pass, bool udp) {
    return fake_start_mode(s, user, pass, udp, FAKE_NORMAL);
}

static void fake_stop(fake_socks_t *s) {
    if (s->listen_fd >= 0) {
        (void)shutdown(s->listen_fd, SHUT_RDWR);
        (void)close(s->listen_fd);
        s->listen_fd = -1;
        (void)pthread_join(s->thread, NULL);
    }
    (void)pthread_mutex_destroy(&s->mu);
}

static void prober_from(fake_socks_t *s, const char *user, const char *pass, ws_prober_t *p) {
    memset(p, 0, sizeof *p);
    (void)ws_str_copy(p->host, sizeof p->host, "127.0.0.1");
    p->port = s->port;
    if (user != NULL) {
        (void)ws_str_copy(p->user, sizeof p->user, user);
    }
    if (pass != NULL) {
        (void)ws_str_copy(p->pass, sizeof p->pass, pass);
    }
}

static void fake_target(fake_socks_t *s, char *out, size_t cap) {
    (void)pthread_mutex_lock(&s->mu);
    (void)ws_str_copy(out, cap, s->target);
    (void)pthread_mutex_unlock(&s->mu);
}

TEST(connect_no_auth) {
    fake_socks_t s;
    ws_prober_t p;
    char err[WS_ERR_MAX] = "";
    char target[512];

    REQUIRE(fake_start(&s, "", "", false) == 0);
    prober_from(&s, "", "", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_OK);
    fake_target(&s, target, sizeof target);
    CHECK_STR(target, "1.1.1.1:443");
    fake_stop(&s);
    ws_prober_free(&p);
}

TEST(connect_domain_is_resolved_by_proxy) {
    fake_socks_t s;
    ws_prober_t p;
    char err[WS_ERR_MAX] = "";
    char target[512];

    REQUIRE(fake_start(&s, "", "", false) == 0);
    prober_from(&s, "", "", &p);
    CHECK_INT(ws_prober_connect(&p, "www.cloudflare.com", 443, 0, NULL, err, sizeof err), WS_OK);
    fake_target(&s, target, sizeof target);
    CHECK_STR(target, "www.cloudflare.com:443");
    fake_stop(&s);
    ws_prober_free(&p);
}

TEST(connect_ipv6) {
    fake_socks_t s;
    ws_prober_t p;
    char err[WS_ERR_MAX] = "";
    char target[512];

    REQUIRE(fake_start(&s, "", "", false) == 0);
    prober_from(&s, "", "", &p);
    CHECK_INT(ws_prober_connect(&p, "2606:4700:4700::1111", 443, 0, NULL, err, sizeof err), WS_OK);
    fake_target(&s, target, sizeof target);
    CHECK_STR(target, "[2606:4700:4700::1111]:443");
    fake_stop(&s);
    ws_prober_free(&p);
}

TEST(connect_auth) {
    fake_socks_t s;
    ws_prober_t p;
    char err[WS_ERR_MAX] = "";

    REQUIRE(fake_start(&s, "user", "pa:ss", false) == 0);
    prober_from(&s, "user", "pa:ss", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_OK);

    memset(err, 0, sizeof err);
    prober_from(&s, "user", "wrong", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_ERR);
    CHECK(strstr(err, "authentication failed") != NULL);

    memset(err, 0, sizeof err);
    prober_from(&s, "", "", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_ERR);
    CHECK(err[0] != '\0');
    fake_stop(&s);
    ws_prober_free(&p);
}

TEST(encode_addr) {
    static const uint8_t v4[] = {WS_SOCKS5_ATYP_IPV4, 1, 2, 3, 4};
    static const uint8_t domain[] = {WS_SOCKS5_ATYP_DOMAIN, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
    static const uint8_t v6_prefix[] = {WS_SOCKS5_ATYP_IPV6};
    uint8_t out[WS_SOCKS5_ADDR_MAX];
    size_t len = 0;
    char long_host[257];

    REQUIRE(ws_socks5_encode_addr("1.2.3.4", out, sizeof out, &len) == WS_OK);
    CHECK_INT(len, sizeof v4);
    CHECK(memcmp(out, v4, sizeof v4) == 0);

    REQUIRE(ws_socks5_encode_addr("::ffff:1.2.3.4", out, sizeof out, &len) == WS_OK);
    CHECK_INT(len, sizeof v4);
    CHECK(memcmp(out, v4, sizeof v4) == 0);

    REQUIRE(ws_socks5_encode_addr("example.com", out, sizeof out, &len) == WS_OK);
    CHECK_INT(len, sizeof domain);
    CHECK(memcmp(out, domain, sizeof domain) == 0);

    REQUIRE(ws_socks5_encode_addr("2606:4700:4700::11", out, sizeof out, &len) == WS_OK);
    CHECK_INT(len, 17);
    CHECK(memcmp(out, v6_prefix, sizeof v6_prefix) == 0);

    memset(long_host, 'a', 256);
    long_host[256] = '\0';
    CHECK_INT(ws_socks5_encode_addr(long_host, out, sizeof out, &len), WS_ERR);
    CHECK_INT(ws_socks5_encode_addr("", out, sizeof out, &len), WS_ERR);
}

TEST(udp_header_roundtrip_property) {
    uint64_t state = 0x9e3779b97f4a7c15ull;
    size_t round;

    for (round = 0; round < 300; round++) {
        uint8_t raw[16];
        uint8_t pkt[WS_SOCKS5_UDP_HEADER_MAX + 128];
        uint8_t payload[128];
        const uint8_t *got = NULL;
        size_t got_len = 0;
        size_t hlen = 0;
        size_t plen;
        size_t i;
        ws_endpoint_t dst;
        char err[64];

        for (i = 0; i < sizeof raw; i++) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            raw[i] = (uint8_t)(state >> 32);
        }
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        plen = (size_t)((state >> 32) % sizeof payload);
        for (i = 0; i < plen; i++) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            payload[i] = (uint8_t)(state >> 32);
        }
        memset(&dst, 0, sizeof dst);
        if ((round & 1u) == 0) {
            dst.ip = ws_ip_from_v4(raw);
            dst.port = (uint16_t)(state >> 48);
        } else {
            dst.ip = ws_ip_from_v6(raw);
            dst.port = (uint16_t)(state >> 40);
        }
        REQUIRE(ws_socks5_udp_header(&dst, pkt, sizeof pkt, &hlen) == WS_OK);
        memcpy(pkt + hlen, payload, plen);
        REQUIRE(ws_socks5_strip_udp_header(pkt, hlen + plen, &got, &got_len, err, sizeof err) == WS_OK);
        CHECK_INT(got_len, plen);
        CHECK(memcmp(got, payload, plen) == 0);
    }
}

TEST(strip_udp_header_truncated) {
    static const uint8_t c0[] = {0, 0, 0};
    static const uint8_t c1[] = {0, 0, 0, 1, 1, 2};
    static const uint8_t c2[] = {0, 0, 0, 3};
    static const uint8_t c3[] = {0, 0, 0, 3, 5, 'a'};
    static const uint8_t c4[] = {0, 0, 0, 9, 0, 0};
    static const uint8_t c5[] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    char err[64];
    size_t i;
    const struct {
        const uint8_t *data;
        size_t len;
    } cases[] = {
        {NULL, 0}, {c0, sizeof c0}, {c1, sizeof c1}, {c2, sizeof c2},
        {c3, sizeof c3}, {c4, sizeof c4}, {c5, sizeof c5},
    };

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK_INT(ws_socks5_strip_udp_header(cases[i].data, cases[i].len, &payload, &payload_len, err,
                                             sizeof err),
                  WS_ERR);
    }
    CHECK_INT(ws_socks5_strip_udp_header(c4, sizeof c4, &payload, &payload_len, err, sizeof err), WS_ERR);
    CHECK_STR(err, "bad udp address type");
    {
        static const uint8_t good[] = {0, 0, 0, 1, 1, 2, 3, 4, 0, 53};

        REQUIRE(ws_socks5_strip_udp_header(good, sizeof good, &payload, &payload_len, err, sizeof err) == WS_OK);
        CHECK_INT(payload_len, 0);
        CHECK(payload == good + sizeof good);
    }
}

TEST(dns_query_and_answer) {
    uint8_t q[WS_DNS_QUERY_MAX];
    size_t len = 0;
    const uint8_t id[] = {0xab, 0xcd};
    static const uint8_t want[] = {0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 'c', 'l', 'o', 'u', 'd',
                                   'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    static const uint8_t answer[] = {0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0};

    REQUIRE(ws_dns_build_query(id, "cloudflare.com", q, sizeof q, &len) == WS_OK);
    CHECK_INT(len, sizeof want);
    CHECK(memcmp(q, want, sizeof want) == 0);
    CHECK(ws_dns_is_answer(answer, sizeof answer, id));
    CHECK(!ws_dns_is_answer(q, len, id));
    CHECK(!ws_dns_is_answer(answer, 11, id));
    CHECK(!ws_dns_is_answer(answer, sizeof answer, (const uint8_t[]){0xab, 0xce}));
}

TEST(parse_trace) {
    ws_trace_t t;
    static const char body[] =
        "fl=1\r\nip=104.28.195.192\nwarp=on\ngateway=off\nbroken\nwarp=plus\ncolo=SJC\nloc=US\n";
    ws_trace_t off;

    ws_trace_parse(body, sizeof body - 1, &t);
    CHECK_STR(t.ip, "104.28.195.192");
    CHECK_STR(t.warp, "plus");
    CHECK_STR(t.gateway, "off");
    CHECK_STR(t.colo, "SJC");
    CHECK_STR(t.loc, "US");
    CHECK(ws_trace_ok(&t));

    memset(&off, 0, sizeof off);
    (void)ws_str_copy(off.warp, sizeof off.warp, "off");
    (void)ws_str_copy(off.gateway, sizeof off.gateway, "off");
    CHECK(!ws_trace_ok(&off));
    (void)ws_str_copy(off.gateway, sizeof off.gateway, "on");
    CHECK(ws_trace_ok(&off));
    (void)ws_str_copy(off.warp, sizeof off.warp, "plus");
    CHECK(ws_trace_ok(&off));
    CHECK(!ws_trace_ok(NULL));

    {
        static const char long_warp[] = "warp=abcdefghijklmnopqrstuvwxyz\n";

        ws_trace_parse(long_warp, sizeof long_warp - 1, &t);
    }
    CHECK_INT(strlen(t.warp), sizeof t.warp - 1);
}

TEST(udp_dns_through_fake_relay) {
    fake_socks_t s;
    ws_prober_t p;
    ws_endpoint_t dns;
    char err[WS_ERR_MAX] = "";
    int requests;

    REQUIRE(fake_start(&s, "", "", true) == 0);
    prober_from(&s, "", "", &p);
    memset(&dns, 0, sizeof dns);
    REQUIRE(ws_ip_parse("1.1.1.1", &dns.ip) == 0);
    dns.port = 53;
    CHECK_INT(ws_prober_udp_dns(&p, &dns, 0, NULL, err, sizeof err), WS_OK);
    (void)pthread_mutex_lock(&s.mu);
    requests = s.udp_requests;
    (void)pthread_mutex_unlock(&s.mu);
    CHECK_INT(requests, 1);
    fake_stop(&s);
    ws_prober_free(&p);
}

/* Starts a fake server with the given misbehaviour and returns the dial result. */
static int dial_mode(fake_mode_t mode, const char *user, const char *pass, char *err, size_t err_cap) {
    fake_socks_t s;
    ws_prober_t p;
    int rc;

    if (fake_start_mode(&s, user, pass, false, mode) != 0) {
        return -100;
    }
    prober_from(&s, user, pass, &p);
    rc = ws_prober_connect(&p, "1.1.1.1", 443, ws_deadline_after_ms(3000), NULL, err, err_cap);
    fake_stop(&s);
    ws_prober_free(&p);
    return rc;
}

/*
 * Regression: the CONNECT request was one byte too long (an uninitialized
 * byte after DST.PORT), which the proxy would forward as the first byte of
 * the tunnelled stream. The application payload must follow the request
 * immediately.
 */
TEST(connect_payload_follows_request_exactly) {
    static const char *const hosts[] = {"1.1.1.1", "2606:4700:4700::1111", "www.cloudflare.com"};
    size_t i;

    for (i = 0; i < sizeof hosts / sizeof hosts[0]; i++) {
        fake_socks_t s;
        ws_prober_t p;
        char err[WS_ERR_MAX] = "";
        int64_t deadline = ws_deadline_after_ms(3000);
        uint8_t got[sizeof s.after];
        size_t got_len;
        char sink[16];
        int fd = -1;

        REQUIRE(fake_start(&s, "", "", false) == 0);
        prober_from(&s, "", "", &p);
        if (ws_socks5_dial(&p, hosts[i], 443, deadline, NULL, &fd, err, sizeof err) != WS_OK) {
            ws_test_failf(__FILE__, __LINE__, "dial %s: %s", hosts[i], err);
            fake_stop(&s);
            continue;
        }
        CHECK_INT(ws_fd_write_full(fd, "HELLO", 5, deadline, NULL, err, sizeof err), WS_OK);
        CHECK_INT(shutdown(fd, SHUT_WR), 0);
        /* The server closes after recording; EOF here means it is done. */
        while (ws_fd_read(fd, sink, sizeof sink, deadline, NULL, err, sizeof err) > 0) {
        }
        (void)close(fd);
        (void)pthread_mutex_lock(&s.mu);
        got_len = s.after_len;
        memcpy(got, s.after, got_len);
        (void)pthread_mutex_unlock(&s.mu);
        if (got_len != 5 || memcmp(got, "HELLO", 5) != 0) {
            ws_test_failf(__FILE__, __LINE__, "%s: server saw %zu bytes after the request, want exactly \"HELLO\"",
                          hosts[i], got_len);
        }
        fake_stop(&s);
        ws_prober_free(&p);
    }
}

TEST(handshake_offers_exactly_one_method) {
    fake_socks_t s;
    ws_prober_t p;
    char err[WS_ERR_MAX] = "";

    REQUIRE(fake_start(&s, "user", "pass", false) == 0);
    prober_from(&s, "user", "pass", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_OK);
    (void)pthread_mutex_lock(&s.mu);
    CHECK_INT(s.method_count, 1);
    CHECK_INT(s.methods[0], 2);
    (void)pthread_mutex_unlock(&s.mu);
    fake_stop(&s);

    REQUIRE(fake_start(&s, "", "", false) == 0);
    prober_from(&s, "", "", &p);
    CHECK_INT(ws_prober_connect(&p, "1.1.1.1", 443, 0, NULL, err, sizeof err), WS_OK);
    (void)pthread_mutex_lock(&s.mu);
    CHECK_INT(s.method_count, 1);
    CHECK_INT(s.methods[0], 0);
    (void)pthread_mutex_unlock(&s.mu);
    fake_stop(&s);
    ws_prober_free(&p);
}

TEST(handshake_rejects_auth_downgrade) {
    char err[WS_ERR_MAX] = "";

    CHECK_INT(dial_mode(FAKE_FORCE_NOAUTH, "user", "pass", err, sizeof err), WS_ERR);
    CHECK(strstr(err, "no acceptable auth method (0x00)") != NULL);
}

TEST(handshake_checks_auth_reply_version) {
    char err[WS_ERR_MAX] = "";

    CHECK_INT(dial_mode(FAKE_BAD_AUTH_VERSION, "user", "pass", err, sizeof err), WS_ERR);
    CHECK(strstr(err, "bad authentication reply version 5") != NULL);
}

TEST(request_checks_reply_version_and_reserved) {
    char err[WS_ERR_MAX] = "";

    CHECK_INT(dial_mode(FAKE_BAD_REPLY_VERSION, "", "", err, sizeof err), WS_ERR);
    CHECK(strstr(err, "bad reply version 4") != NULL);
    memset(err, 0, sizeof err);
    CHECK_INT(dial_mode(FAKE_BAD_REPLY_RSV, "", "", err, sizeof err), WS_ERR);
    CHECK(strstr(err, "bad reply reserved byte 0x01") != NULL);
}

TEST(strip_udp_header_rejects_fragments) {
    static const uint8_t frag[] = {0, 0, 1, 1, 1, 2, 3, 4, 0, 53, 'x'};
    static const uint8_t whole[] = {0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 'x'};
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    char err[64] = "";

    CHECK_INT(ws_socks5_strip_udp_header(frag, sizeof frag, &payload, &payload_len, err, sizeof err), WS_ERR);
    CHECK_STR(err, "unsupported udp fragment");
    REQUIRE(ws_socks5_strip_udp_header(whole, sizeof whole, &payload, &payload_len, err, sizeof err) == WS_OK);
    CHECK_INT(payload_len, 1);
    CHECK(payload == whole + 10);
}
