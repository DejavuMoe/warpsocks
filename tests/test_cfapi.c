#include "ws_cfapi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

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


#define PUB "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
#define CONSUMER \
    "{\"id\":\"dev-1\",\"token\":\"tok\",\"key\":\"pub\"," \
    "\"account\":{\"id\":\"acc\",\"account_type\":\"free\",\"warp_plus\":false}," \
    "\"config\":{\"client_id\":\"XRIH\",\"interface\":{\"addresses\":{" \
    "\"v4\":\"172.16.0.2\",\"v6\":\"2606:4700:110:8a36::1\"}}," \
    "\"peers\":[{\"public_key\":\"" PUB "\",\"endpoint\":{\"v4\":\"162.159.192.1:0\"," \
    "\"v6\":\"[2606:4700:d0::a29f:c001]:0\",\"host\":\"engage.cloudflareclient.com:2408\"}}]}}"
#define ZT_DEVICE \
    "{\"id\":\"%s\",\"token\":\"%s\",\"account\":{\"id\":\"acct0123\",\"account_type\":\"team\"," \
    "\"organization\":\"team\"},\"config\":{\"client_id\":\"AAEC\",\"interface\":{\"addresses\":" \
    "{\"v4\":\"100.96.0.%u\",\"v6\":\"2606:4700:cf1:1000::%u\"}},\"peers\":[{\"public_key\":\"" PUB \
    "\",\"endpoint\":{\"v4\":\"162.159.193.5:0\",\"v6\":\"[2606:4700:100::a29f:c105]:0\"," \
    "\"ports\":[2408,500]}}]},\"policy\":{\"tunnel_protocol\":\"masque\"}}"
#define DENIED "{\"result\":null,\"success\":false,\"errors\":[{\"code\":2016,\"message\":\"unauthorized\"}]}"
#define JWT "eyJhbGciOiJub25lIn0.eyJhY2NvdW50X2lkIjoiYWNjdDAxMjMifQ.sig"
#define ACCESS_CLIENT "0123456789abcdef.access"

static uint32_t next_sample(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state >> 24;
}

TEST(decode_consumer)
{
    ws_cf_device_t d;
    char err[WS_ERR_MAX];
    REQUIRE(ws_cf_decode_device(CONSUMER, strlen(CONSUMER), &d, NULL, err, sizeof(err)) == 0);
    CHECK(ws_cf_config_validate(&d.config, err, sizeof(err)) == 0);
    uint8_t reserved[3];
    CHECK(ws_cf_config_reserved(&d.config, reserved, err, sizeof(err)) == 0);
    CHECK(!memcmp(reserved, (uint8_t[]){93, 18, 7}, sizeof(reserved)));
    const ws_cf_endpoint_t *ep = &d.config.peers[0].endpoint;
    ws_ip_t ip;
    char addr[WS_IP_STR_MAX];
    REQUIRE(ws_cf_endpoint_addr(ep, 4, &ip, err, sizeof(err)) == 0);
    CHECK(ws_ip_format(&ip, addr, sizeof(addr)) == 0);
    CHECK_STR(addr, "162.159.192.1");
    REQUIRE(ws_cf_endpoint_addr(ep, 6, &ip, err, sizeof(err)) == 0);
    CHECK(ws_ip_format(&ip, addr, sizeof(addr)) == 0);
    CHECK_STR(addr, "2606:4700:d0::a29f:c001");
    int ports[WS_CF_MAX_PORTS];
    CHECK_INT(ws_cf_endpoint_port_list(ep, ports), 4);
    CHECK_INT(ports[0], 2408);
    ws_cf_device_free(&d);
}

TEST(decode_zero_trust)
{
    char json[2048];
    int n = snprintf(json, sizeof(json), "{\"success\":true,\"result\":" ZT_DEVICE "}", "t.01", "tk", 17u, 17u);
    REQUIRE(n > 0 && (size_t)n < sizeof(json));
    ws_cf_device_t d;
    REQUIRE(ws_cf_decode_device(json, (size_t)n, &d, NULL, NULL, 0) == 0);
    CHECK_STR(d.account.account_type, "team");
    CHECK_STR(d.token, "tk");
    CHECK(d.has_policy);
    CHECK_STR(d.policy.tunnel_protocol, "masque");
    uint8_t bytes[3];
    CHECK(ws_cf_config_reserved(&d.config, bytes, NULL, 0) == 0);
    CHECK(!memcmp(bytes, (uint8_t[]){0, 1, 2}, sizeof(bytes)));
    int ports[WS_CF_MAX_PORTS];
    CHECK_INT(ws_cf_endpoint_port_list(&d.config.peers[0].endpoint, ports), 2);
    ws_cf_device_free(&d);
}

TEST(api_error)
{
    ws_cf_api_err_t ae;
    char msg[WS_ERR_MAX];
    ws_cf_api_err_parse(401, DENIED, strlen(DENIED), &ae);
    CHECK(ws_cf_is_unauthorized(&ae));
    CHECK(!ws_cf_is_rate_limited(&ae));
    ws_cf_api_err_format(&ae, msg, sizeof(msg));
    CHECK_STR(msg, "cloudflare api: HTTP 401: code 2016: unauthorized");
    ws_cf_api_err_parse(429, "Too Many Requests", strlen("Too Many Requests"), &ae);
    CHECK(ws_cf_is_rate_limited(&ae));
    CHECK(!ws_cf_is_unauthorized(&ae));
    ws_cf_api_err_format(&ae, msg, sizeof(msg));
    CHECK_STR(msg, "cloudflare api: HTTP 429: Too Many Requests");
}

TEST(token_from_warp_url)
{
    ws_buf_t out;
    ws_buf_init_secret(&out, 128);
    CHECK(ws_cfapi_token_from_warp_url("com.cloudflare.warp://team/auth?token=aaa.bbb.ccc", &out, NULL, 0) == 0);
    CHECK_STR(ws_buf_cstr(&out), "aaa.bbb.ccc");
    CHECK(ws_cfapi_token_from_warp_url("https://example.com/", &out, NULL, 0) < 0);
    CHECK(ws_cfapi_token_from_warp_url("/auth?%74oken=a%2Bb%2Ec#frag", &out, NULL, 0) == 0);
    CHECK_STR(ws_buf_cstr(&out), "a+b.c");
    ws_buf_free_zero(&out);
}

TEST(jwt_account_id)
{
    char id[WS_CF_ID_MAX];
    CHECK(ws_cfapi_jwt_account_id("eyJhbGciOiJub25lIn0.eyJhY2NvdW50X2lkIjoiYWJjMTIzIn0.c2ln",
                                   id, sizeof(id), NULL, 0) == 0);
    CHECK_STR(id, "abc123");
    CHECK(ws_cfapi_jwt_account_id("a.e30.c", id, sizeof(id), NULL, 0) < 0);
    CHECK(ws_cfapi_jwt_account_id("a.e30.c.d", id, sizeof(id), NULL, 0) < 0);
    CHECK(ws_cfapi_jwt_account_id("a.===.c", id, sizeof(id), NULL, 0) < 0);
}

TEST(reserved_bad_length)
{
    ws_cf_config_t c = {.client_id = "AAAAAA=="};
    uint8_t bytes[3];
    char err[WS_ERR_MAX];
    CHECK(ws_cf_config_reserved(&c, bytes, err, sizeof(err)) < 0);
    CHECK_STR(err, "client_id decodes to 4 bytes, want 3");
    CHECK(ws_str_copy(c.client_id, sizeof(c.client_id), "AAEC=") == 0);
    CHECK(ws_cf_config_reserved(&c, bytes, err, sizeof(err)) == 0);
}

TEST(reserved_round_trip)
{
    uint32_t seed = 1;
    for (int i = 0; i < 100; ++i) {
        uint8_t in[3], out[3];
        for (size_t j = 0; j < sizeof(in); ++j) in[j] = (uint8_t)next_sample(&seed);
        ws_cf_config_t c = {0};
        REQUIRE(ws_b64_encode(in, sizeof(in), WS_B64_STD, c.client_id, sizeof(c.client_id)) == 0);
        REQUIRE(ws_cf_config_reserved(&c, out, NULL, 0) == 0);
        CHECK(!memcmp(in, out, sizeof(in)));
    }
}

TEST(endpoint_addr_round_trip)
{
    uint32_t seed = 2;
    for (int i = 0; i < 100; ++i) {
        uint8_t v4[4], v6[16];
        for (size_t j = 0; j < sizeof(v4); ++j) v4[j] = (uint8_t)next_sample(&seed);
        for (size_t j = 0; j < sizeof(v6); ++j) v6[j] = (uint8_t)next_sample(&seed);
        ws_endpoint_t a = {.ip = ws_ip_from_v4(v4)}, b = {.ip = ws_ip_from_v6(v6)};
        ws_cf_endpoint_t e = {0};
        REQUIRE(ws_endpoint_format(&a, e.v4, sizeof(e.v4)) == 0);
        REQUIRE(ws_endpoint_format(&b, e.v6, sizeof(e.v6)) == 0);
        ws_ip_t ip;
        REQUIRE(ws_cf_endpoint_addr(&e, 4, &ip, NULL, 0) == 0);
        CHECK(ws_ip_equal(&ip, &a.ip));
        REQUIRE(ws_cf_endpoint_addr(&e, 6, &ip, NULL, 0) == 0);
        CHECK(ws_ip_equal(&ip, &b.ip));
    }
    ws_cf_endpoint_t e = {.v6 = "[::ffff:192.0.2.1]:0"};
    ws_ip_t ip;
    CHECK(ws_cf_endpoint_addr(&e, 6, &ip, NULL, 0) == 0);
    CHECK(ws_ip_is_v4(&ip));
}

TEST(decode_envelope_equivalence)
{
    const char wrapped[] = "{\"result\":" CONSUMER ",\"success\":true,\"errors\":[],\"messages\":[]}";
    ws_cf_device_t a, b;
    REQUIRE(ws_cf_decode_device(CONSUMER, strlen(CONSUMER), &a, NULL, NULL, 0) == 0);
    REQUIRE(ws_cf_decode_device(wrapped, strlen(wrapped), &b, NULL, NULL, 0) == 0);
    CHECK_STR(a.id, b.id);
    CHECK_STR(a.token, b.token);
    CHECK_STR(a.key, b.key);
    CHECK_STR(a.account.id, b.account.id);
    CHECK(ws_cf_config_equal(&a.config, &b.config));
    ws_cf_api_err_t ae;
    CHECK(ws_cf_decode_device(DENIED, strlen(DENIED), &a, &ae, NULL, 0) < 0);
    CHECK(ae.is_api_err && ae.http_status == 200 && ae.code == 2016);
    CHECK(ws_cf_decode_device("{\"account\":{}}", strlen("{\"account\":{}}"), &a, NULL, NULL, 0) < 0);
    ws_cf_device_free(&a);
    ws_cf_device_free(&b);
}

TEST(token_from_warp_url_property)
{
    const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
    const char prefix[] = "com.cloudflare.warp://team.cloudflareaccess.com/auth?token=";
    ws_buf_t out;
    ws_buf_init_secret(&out, 128);
    uint32_t seed = 3;
    for (size_t i = 1; i <= 100; ++i) {
        char url[sizeof(prefix) + 100];
        memcpy(url, prefix, sizeof(prefix));
        char *token = url + strlen(prefix);
        for (size_t j = 0; j < i; ++j) token[j] = alphabet[next_sample(&seed) % (sizeof(alphabet) - 1)];
        token[i] = '\0';
        CHECK(ws_cfapi_token_from_warp_url(url, &out, NULL, 0) == 0);
        CHECK_STR(ws_buf_cstr(&out), token);
    }
    ws_buf_free_zero(&out);
}

TEST(port_list_drops_invalid_ports)
{
    ws_cf_endpoint_t e = {.ports = {0, -1, 70000, 2408, 65536, 500}, .port_count = 6};
    int ports[WS_CF_MAX_PORTS];
    CHECK_INT(ws_cf_endpoint_port_list(&e, ports), 2);
    CHECK_INT(ports[0], 2408);
    CHECK_INT(ports[1], 500);
    e.port_count = 2;
    CHECK_INT(ws_cf_endpoint_port_list(&e, ports), WS_CF_DEFAULT_PORT_COUNT);
    CHECK(!memcmp(ports, ws_cf_default_ports, sizeof(ws_cf_default_ports)));
    ws_buf_t b;
    ws_buf_init(&b, 8192);
    CHECK(ws_buf_append_str(&b, "{\"peers\":[{\"endpoint\":{\"ports\":[0,65536,-1,null,\"500\","
                            "2408.5,18446744073709551616") == 0);
    for (int i = 1000; i < 2000; ++i) CHECK(ws_buf_appendf(&b, ",%d", i) == 0);
    CHECK(ws_buf_append_str(&b, "]}}]}") == 0);
    ws_json_t *obj = NULL;
    ws_cf_config_t cfg;
    if (ws_json_parse(ws_buf_cstr(&b), b.len, &obj, NULL, 0) == 0) {
        CHECK(ws_cf_config_from_json(obj, &cfg, NULL, 0) == 0);
        CHECK_INT(ws_cf_endpoint_port_list(&cfg.peers[0].endpoint, ports), WS_CF_MAX_PORTS);
        CHECK_INT(ports[0], 1000);
        CHECK_INT(ports[WS_CF_MAX_PORTS - 1], 1015);
    } else {
        CHECK(false);
    }
    ws_json_free(obj);
    ws_buf_free(&b);
}

TEST(api_error_is_bounded)
{
    char long_text[5001], body[5200], err[WS_ERR_MAX];
    memset(long_text, 'x', sizeof(long_text) - 1);
    long_text[sizeof(long_text) - 1] = '\0';
    int n = snprintf(body, sizeof(body), "{\"success\":false,\"errors\":[{\"code\":1,\"message\":\"%s\"}]}", long_text);
    REQUIRE(n > 0 && (size_t)n < sizeof(body));
    for (size_t i = 0; i < 2; ++i) {
        const char *text = i ? body : long_text;
        ws_cf_api_err_t ae;
        ws_cf_api_err_parse(500, text, strlen(text), &ae);
        ws_cf_api_err_format(&ae, err, sizeof(err));
        CHECK(strlen(err) <= 300);
        CHECK(ws_str_has_suffix(err, "..."));
    }
}

TEST(token_from_warp_url_does_not_echo_token)
{
    ws_buf_t out;
    ws_buf_init_secret(&out, 128);
    char err[WS_ERR_MAX];
    CHECK(ws_cfapi_token_from_warp_url("com.cloudflare.warp://team/auth%zz?token=s3cr3t",
                                       &out, err, sizeof(err)) < 0);
    CHECK_STR(err, "malformed URL");
    CHECK(ws_cfapi_token_from_warp_url("com.cloudflare.warp://[team/auth?token=s3cr3t",
                                       &out, err, sizeof(err)) < 0);
    CHECK_STR(err, "malformed URL");
    ws_buf_free_zero(&out);
}

/* Loopback server shared with the identity manager tests. */
typedef struct test_cf_server {
    SSL_CTX *ctx;
    int fd;
    pthread_t thread;
    unsigned registrations;
    bool devices[16];
} test_cf_server_t;

test_cf_server_t *ws_test_cf_server_start(ws_cfapi_client_t *client);
unsigned ws_test_cf_server_stop(test_cf_server_t *server);

static int make_test_certificate(SSL_CTX *ctx, const char *path)
{
    int rc = -1;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509 *cert = X509_new();
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
    if (key && cert && san && X509_set_version(cert, 2) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) &&
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600) && X509_set_pubkey(cert, key) == 1) {
        X509_NAME *name = X509_get_subject_name(cert);
        if (name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                 (const unsigned char *)"warp-test", -1, -1, 0) == 1 &&
            X509_set_issuer_name(cert, name) == 1 && X509_add_ext(cert, san, -1) == 1 &&
            X509_sign(cert, key, EVP_sha256()) > 0 &&
            SSL_CTX_use_certificate(ctx, cert) == 1 && SSL_CTX_use_PrivateKey(ctx, key) == 1) {
            FILE *out = fopen(path, "w");
            if (out) {
                if (PEM_write_X509(out, cert) == 1) rc = 0;
                if (fclose(out) != 0) rc = -1;
            }
        }
    }
    X509_EXTENSION_free(san);
    X509_free(cert);
    EVP_PKEY_free(key);
    return rc;
}

static void tls_send(SSL *ssl, const char *text)
{
    size_t written;
    (void)SSL_write_ex(ssl, text, strlen(text), &written);
}

static void response(SSL *ssl, int status, const char *body)
{
    char headers[256];
    (void)snprintf(headers, sizeof(headers), "HTTP/1.1 %d Test\r\nConnection: close\r\n"
                   "Content-Length: %zu\r\n\r\n", status, strlen(body));
    tls_send(ssl, headers);
    if (*body) tls_send(ssl, body);
}

static void zt_device(SSL *ssl, unsigned n, bool enrollment)
{
    char body[2048], id[32], token_value[32], size[32];
    (void)snprintf(id, sizeof(id), "t.%u", n);
    (void)snprintf(token_value, sizeof(token_value), "tok%u", n);
    int len = snprintf(body, sizeof(body), "{\"success\":true,\"result\":" ZT_DEVICE "}",
                       id, enrollment ? token_value : "", n, n);
    if (len < 0 || (size_t)len >= sizeof(body)) return;
    if (enrollment) {
        tls_send(ssl, "HTTP/1.1 103 Early Hints\r\nLocation: /ignore\r\n\r\n");
        tls_send(ssl, "HTTP/1.1 200 OK\r\ntransfer-encoding: ChUnKeD\r\n\r\n");
        (void)snprintf(size, sizeof(size), "%x;ext=yes\r\n", (unsigned int)len);
        tls_send(ssl, size);
        tls_send(ssl, body);
        tls_send(ssl, "\r\n0\r\nX-Trailer: ok\r\n\r\n");
    } else {
        response(ssl, 200, body);
    }
}

static bool header(const char *req, const char *line)
{
    const char *found = strstr(req, line);
    const char *end = strstr(req, "\r\n\r\n");
    return found && end && found < end;
}

static void handle(test_cf_server_t *server, SSL *ssl, const char *req, const char *body)
{
    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    bool dns = header(req, "\r\nHost: localhost");
    if (header(req, "\r\nAccept-Encoding:") || (dns ? !sni || strcmp(sni, "localhost") : sni != NULL)) {
        response(ssl, 400, "invalid request headers or IP SNI");
    } else if (!strncmp(req, "GET /warp HTTP/1.1\r\n", strlen("GET /warp HTTP/1.1\r\n"))) {
        if (header(req, "\r\nCF-Access-Client-Id: " ACCESS_CLIENT "\r\n") &&
            header(req, "\r\nCF-Access-Client-Secret: secret\r\n")) {
            tls_send(ssl, "HTTP/1.1 302 Found\r\nlocation: com.cloudflare.warp://team/auth?token=" JWT
                     "\r\nContent-Length: 0\r\n\r\n");
        } else {
            response(ssl, 403, "Forbidden");
        }
    } else if (!strncmp(req, "POST /v0/reg ", strlen("POST /v0/reg "))) {
        if (!header(req, "\r\nCf-Access-Jwt-Assertion: " JWT "\r\n")) {
            response(ssl, 403, "missing JWT");
        } else if (!strstr(body, "\"key\":") || !strstr(body, "\"type\":\"linux\"") ||
                   !header(req, "\r\nContent-Type: application/json; charset=UTF-8\r\n") ||
                   strstr(body, "\"key_type\"") || strstr(body, "\"tunnel_type\"") ||
                   strstr(body, "\"os_version\":\"\"") || strstr(body, "\"tos\":\"\"")) {
            response(ssl, 400, "{\"errors\":[{\"code\":2004,\"message\":\"bad device request\"}]}");
        } else if (server->registrations + 1 < sizeof(server->devices) / sizeof(server->devices[0])) {
            unsigned n = ++server->registrations;
            server->devices[n] = true;
            zt_device(ssl, n, true);
        }
    } else if (!strncmp(req, "POST /prefix/v0a5641/reg ", strlen("POST /prefix/v0a5641/reg "))) {
        if (SSL_version(ssl) == TLS1_2_VERSION &&
            header(req, "\r\nUser-Agent: " WS_CF_CONSUMER_UA "\r\n") &&
            header(req, "\r\nCF-Client-Version: " WS_CF_CONSUMER_CV "\r\n") &&
            header(req, "\r\nConnection: Keep-Alive\r\n") &&
            strstr(body, "\"key\":\"pub\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":") &&
            strstr(body, "\",\"model\":\"warpsocks\",\"serial_number\":\"\",\"os_version\":\"16.0.0\","
                   "\"key_type\":\"curve25519\",\"tunnel_type\":\"wireguard\",\"locale\":\"en_US\"}"))
            response(ssl, 200, CONSUMER);
        else response(ssl, 400, "invalid consumer registration");
    } else if (!strncmp(req, "PUT /prefix/v0a5641/reg/a%2Fb%3F%25/account ",
                          strlen("PUT /prefix/v0a5641/reg/a%2Fb%3F%25/account "))) {
        if (header(req, "\r\nAuthorization: Bearer tok\r\n") && !strcmp(body, "{\"license\":\"lic\"}"))
            response(ssl, 200, "{\"id\":\"acc\",\"account_type\":\"plus\",\"warp_plus\":true}");
        else response(ssl, 400, "invalid license binding");
    } else if (!strncmp(req, "GET /http/chunked ", strlen("GET /http/chunked "))) {
        tls_send(ssl, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabcdefgh\r\n"
                 "3\r\nijk\r\n0\r\n\r\n");
    } else if (!strncmp(req, "GET /http/invalid ", strlen("GET /http/invalid "))) {
        tls_send(ssl, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100000000000000000000\r\n");
    } else if (!strncmp(req, "GET /http/eof ", strlen("GET /http/eof "))) {
        tls_send(ssl, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcdefghijkl");
    } else if (!strncmp(req, "GET /http/short ", strlen("GET /http/short "))) {
        tls_send(ssl, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc");
    } else {
        unsigned n;
        char method[8], auth[64];
        if (sscanf(req, "%7s /v1/accounts/acct0123/reg/t.%u HTTP/1.1", method, &n) == 2 &&
            n < sizeof(server->devices) / sizeof(server->devices[0])) {
            (void)snprintf(auth, sizeof(auth), "\r\nAuthorization: Bearer tok%u\r\n", n);
            if (!server->devices[n] || !header(req, auth)) response(ssl, 401, DENIED);
            else if (!strcmp(method, "GET")) zt_device(ssl, n, false);
            else if (!strcmp(method, "DELETE")) {
                server->devices[n] = false;
                response(ssl, 204, "");
            } else response(ssl, 405, "");
        } else response(ssl, 404, "");
    }
}

static void read_request(test_cf_server_t *server, SSL *ssl)
{
    char data[16384] = {0};
    size_t used = 0, n;
    while (used < sizeof(data) - 1 && SSL_read_ex(ssl, data + used, sizeof(data) - used - 1, &n) == 1) {
        used += n;
        data[used] = '\0';
        const char *end = strstr(data, "\r\n\r\n");
        if (end) {
            const char *len = strstr(data, "\r\nContent-Length: ");
            size_t expected = len && len < end ? strtoul(len + strlen("\r\nContent-Length: "), NULL, 10) : 0;
            const char *body = end + 4;
            if (used - (size_t)(body - data) >= expected) {
                handle(server, ssl, data, body);
                return;
            }
        }
    }
}

static void *serve(void *arg)
{
    test_cf_server_t *server = arg;
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    (void)pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    for (;;) {
        int fd = accept(server->fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        const struct timeval timeout = {.tv_sec = 3};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        SSL *ssl = SSL_new(server->ctx);
        if (ssl && SSL_set_fd(ssl, fd) == 1 && SSL_accept(ssl) == 1) {
            read_request(server, ssl);
            (void)SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        (void)close(fd);
    }
    return NULL;
}

test_cf_server_t *ws_test_cf_server_start(ws_cfapi_client_t *client)
{
    test_cf_server_t *server = calloc(1, sizeof(*server));
    if (!server) return NULL;
    ws_cfapi_client_init(client);
    client->timeout_ms = 3000;
    int n = snprintf(client->ca_file, sizeof(client->ca_file), "%s/ca.pem", ws_test_tmpdir());
    server->ctx = SSL_CTX_new(TLS_server_method());
    server->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(addr);
    if (n > 0 && (size_t)n < sizeof(client->ca_file) && server->ctx && server->fd >= 0 &&
        make_test_certificate(server->ctx, client->ca_file) == 0 &&
        bind(server->fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 &&
        getsockname(server->fd, (struct sockaddr *)&addr, &size) == 0 && listen(server->fd, 8) == 0) {
        unsigned port = ntohs(addr.sin_port);
        (void)snprintf(client->zt_base_url, sizeof(client->zt_base_url), "https://127.0.0.1:%u", port);
        (void)snprintf(client->consumer_base_url, sizeof(client->consumer_base_url),
                       "https://127.0.0.1:%u/prefix/", port);
        (void)snprintf(client->access_url, sizeof(client->access_url), "https://127.0.0.1:%u/warp", port);
        if (pthread_create(&server->thread, NULL, serve, server) == 0) return server;
    }
    if (server->fd >= 0) (void)close(server->fd);
    SSL_CTX_free(server->ctx);
    free(server);
    return NULL;
}

unsigned ws_test_cf_server_stop(test_cf_server_t *server)
{
    (void)shutdown(server->fd, SHUT_RDWR);
    (void)pthread_join(server->thread, NULL);
    (void)close(server->fd);
    unsigned registrations = server->registrations;
    SSL_CTX_free(server->ctx);
    free(server);
    return registrations;
}

TEST(fetch_access_jwt)
{
    ws_cfapi_client_t c;
    test_cf_server_t *server = ws_test_cf_server_start(&c);
    REQUIRE(server);
    ws_buf_t jwt;
    ws_buf_init_secret(&jwt, 1024);
    char err[WS_ERR_MAX], id[WS_CF_ID_MAX];
    int rc = ws_cfapi_fetch_access_jwt(&c, "team", ACCESS_CLIENT, "secret", &jwt, err, sizeof(err));
    if (rc < 0) ws_test_failf(__FILE__, __LINE__, "%s", err);
    CHECK_STR(ws_buf_cstr(&jwt), JWT);
    CHECK(ws_cfapi_jwt_account_id(ws_buf_cstr(&jwt), id, sizeof(id), err, sizeof(err)) == 0);
    CHECK_STR(id, "acct0123");
    CHECK(ws_cfapi_fetch_access_jwt(&c, "team", ACCESS_CLIENT, "wrong", &jwt, err, sizeof(err)) < 0);
    CHECK(strstr(err, "Service Auth") != NULL);
    CHECK_INT(jwt.len, 0);
    ws_buf_free_zero(&jwt);
    ws_test_cf_server_stop(server);
}

TEST(zero_trust_registration_lifecycle)
{
    ws_cfapi_client_t c;
    test_cf_server_t *server = ws_test_cf_server_start(&c);
    REQUIRE(server);
    const ws_cf_zt_reg_req_t req = {.type = "linux", .key = "pub"};
    ws_cf_device_t d, fetched;
    ws_cf_api_err_t ae;
    char err[WS_ERR_MAX];
    int rc = ws_cfapi_register_zt(&c, JWT, &req, &d, &ae, err, sizeof(err));
    if (rc < 0) {
        ws_test_failf(__FILE__, __LINE__, "%s", err);
    } else {
        CHECK(d.token[0]);
        CHECK_STR(d.account.account_type, "team");
        CHECK(ws_cf_config_validate(&d.config, NULL, 0) == 0);
        CHECK(ws_cfapi_get_zt(&c, "acct0123", d.id, d.token, &fetched, &ae, err, sizeof(err)) == 0);
        CHECK(ws_cf_config_equal(&d.config, &fetched.config));
        CHECK(ws_cfapi_delete_zt(&c, "acct0123", d.id, d.token, &ae, err, sizeof(err)) == 0);
        CHECK(ws_cfapi_get_zt(&c, "acct0123", d.id, d.token, &fetched, &ae, err, sizeof(err)) < 0);
        CHECK(ws_cf_is_unauthorized(&ae));
        ws_cf_device_free(&d);
        ws_cf_device_free(&fetched);
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1);
}

TEST(zero_trust_register_request_has_no_tunnel_key_data)
{
    ws_cfapi_client_t c;
    test_cf_server_t *server = ws_test_cf_server_start(&c);
    REQUIRE(server);
    const ws_cf_zt_reg_req_t req = {.type = "linux", .key = "pub", .name = "n", .model = "m"};
    ws_cf_device_t d;
    CHECK(ws_cfapi_register_zt(&c, JWT, &req, &d, NULL, NULL, 0) == 0);
    ws_cf_device_free(&d);
    CHECK_INT(ws_test_cf_server_stop(server), 1);
}

TEST(consumer_android_registration_and_license)
{
    ws_cfapi_client_t c;
    test_cf_server_t *server = ws_test_cf_server_start(&c);
    REQUIRE(server);
    ws_cf_device_t d;
    ws_cf_account_t account = {0};
    char err[WS_ERR_MAX];
    int rc = ws_cfapi_register_consumer(&c, "pub", &d, NULL, err, sizeof(err));
    if (rc < 0) ws_test_failf(__FILE__, __LINE__, "%s", err);
    else CHECK_STR(d.id, "dev-1");
    CHECK(ws_cfapi_set_license(&c, "a/b?%", "tok", "lic", &account, NULL, err, sizeof(err)) == 0);
    CHECK_STR(account.account_type, "plus");
    CHECK(account.warp_plus);
    ws_cf_device_free(&d);
    ws_test_cf_server_stop(server);
}

TEST(http_body_framing_and_tls_verification)
{
    ws_cfapi_client_t c;
    test_cf_server_t *server = ws_test_cf_server_start(&c);
    REQUIRE(server);
    uint16_t port;
    const char *port_text = strrchr(c.zt_base_url, ':') + 1;
    if (ws_parse_u16(port_text, strlen(port_text), &port) < 0) {
        CHECK(false);
        ws_test_cf_server_stop(server);
        return;
    }
    const struct { const char *path, *body; int rc; } cases[] = {
        {"/http/chunked", "abcde", 0}, {"/http/eof", "abcde", 0},
        {"/http/invalid", "", WS_ERR}, {"/http/short", "abc", WS_ERR}
    };
    char err[WS_ERR_MAX];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int fd;
        int64_t deadline = ws_deadline_after_ms(c.timeout_ms);
        if (ws_tcp_dial("127.0.0.1", port, deadline, NULL, &fd, err, sizeof(err)) < 0) {
            ws_test_failf(__FILE__, __LINE__, "%s", err);
            break;
        }
        ws_tls_conn_t *conn;
        ws_tls_opts_t opts = {.server_name = "127.0.0.1", .ca_file = c.ca_file};
        if (ws_tls_connect_fd(fd, &opts, deadline, NULL, &conn, err, sizeof(err)) < 0) {
            ws_test_failf(__FILE__, __LINE__, "%s", err);
            (void)close(fd);
            break;
        }
        ws_http_req_t req = {.method = "GET", .host = "127.0.0.1", .path = cases[i].path, .max_body = 5};
        ws_http_resp_t resp;
        CHECK_INT(ws_http_roundtrip(conn, &req, deadline, NULL, &resp, err, sizeof(err)), cases[i].rc);
        CHECK_STR(ws_buf_cstr(&resp.body), cases[i].body);
        ws_http_resp_free(&resp);
        ws_tls_close(conn);
    }

    int fd;
    int64_t deadline = ws_deadline_after_ms(c.timeout_ms);
    if (ws_tcp_dial("127.0.0.1", port, deadline, NULL, &fd, err, sizeof(err)) == 0) {
        ws_tls_conn_t *conn;
        ws_tls_opts_t bad = {.server_name = "warp-test", .ca_file = c.ca_file};
        CHECK(ws_tls_connect_fd(fd, &bad, deadline, NULL, &conn, err, sizeof(err)) < 0);
        if (conn) ws_tls_close(conn);
        else (void)close(fd);
    } else CHECK(false);
    ws_buf_t jwt;
    ws_buf_init_secret(&jwt, 1024);
    (void)snprintf(c.access_url, sizeof(c.access_url), "https://localhost:%u/warp", (unsigned int)port);
    CHECK(ws_cfapi_fetch_access_jwt(&c, "team", ACCESS_CLIENT, "secret", &jwt, err, sizeof(err)) == 0);
    CHECK_STR(ws_buf_cstr(&jwt), JWT);
    ws_buf_free_zero(&jwt);
    ws_test_cf_server_stop(server);
}

TEST(tls_handshake_timeout_and_cancellation_leave_fd_owned_by_caller)
{
    int sockets[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
    ws_tls_opts_t opts = {.server_name = "127.0.0.1", .insecure_skip_verify = true};
    ws_tls_conn_t *conn;
    CHECK_INT(ws_tls_connect_fd(sockets[0], &opts, ws_deadline_after_ms(50), NULL, &conn, NULL, 0),
              WS_ERR_TIMEOUT);
    if (conn) ws_tls_close(conn);
    else CHECK(close(sockets[0]) == 0);
    ws_stop_t stop;
    if (ws_stop_init(&stop) == 0) {
        ws_stop_trigger(&stop);
        CHECK_INT(ws_tls_connect_fd(sockets[1], &opts, 0, &stop, &conn, NULL, 0), WS_ERR_STOPPED);
        if (conn) ws_tls_close(conn);
        else CHECK(close(sockets[1]) == 0);
        ws_stop_close(&stop);
    } else {
        CHECK(false);
        (void)close(sockets[1]);
    }
}
