#include "ws_cfapi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTP_HEAD_LIMIT ((size_t)64 << 10)

struct ws_tls_conn {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO_METHOD *socket_method;
    int fd;
};

static int socket_read(BIO *bio, char *buf, int cap)
{
    const ws_tls_conn_t *c = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    ssize_t n;
    do {
        n = recv(c->fd, buf, (size_t)cap, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) BIO_set_retry_read(bio);
    return (int)n;
}

static int socket_write(BIO *bio, const char *buf, int len)
{
    const ws_tls_conn_t *c = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    ssize_t n;
    do {
        n = send(c->fd, buf, (size_t)len, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) BIO_set_retry_write(bio);
    return (int)n;
}

static long socket_ctrl(BIO *bio, int command, long num, void *ptr)
{
    (void)bio;
    (void)num;
    (void)ptr;
    return command == BIO_CTRL_FLUSH;
}

static void free_tls(ws_tls_conn_t *c)
{
    SSL_free(c->ssl);
    SSL_CTX_free(c->ctx);
    BIO_meth_free(c->socket_method);
    free(c);
}

static int tls_error(const char *op, char *err, size_t cap)
{
    unsigned long code = ERR_peek_last_error();
    char reason[256];
    if (code) ERR_error_string_n(code, reason, sizeof(reason));
    return ws_err_set(err, cap, "%s: %s", op, code ? reason : "TLS connection failed");
}

static int ready(int64_t deadline, const ws_stop_t *stop, const char *op, char *err, size_t cap)
{
    if (ws_stop_is_set(stop)) {
        ws_err_set(err, cap, "%s: canceled", op);
        return WS_ERR_STOPPED;
    }
    if (deadline && ws_time_now_ns() >= deadline) {
        ws_err_set(err, cap, "%s: timed out", op);
        return WS_ERR_TIMEOUT;
    }
    return 0;
}

static int tls_retry(ws_tls_conn_t *c, int ssl_err, int64_t deadline, const ws_stop_t *stop,
                     const char *op, char *err, size_t cap)
{
    short events;
    if (ssl_err == SSL_ERROR_WANT_READ) events = POLLIN;
    else if (ssl_err == SSL_ERROR_WANT_WRITE) events = POLLOUT;
    else return tls_error(op, err, cap);
    int rc = ws_io_wait(c->fd, events, deadline, stop);
    if (rc < 0) {
        char reason[128];
        ws_err_set(err, cap, "%s: %s", op, rc == WS_ERR_TIMEOUT ? "timed out" :
                   rc == WS_ERR_STOPPED ? "canceled" : ws_strerror(errno, reason, sizeof(reason)));
    }
    return rc < 0 ? rc : 0;
}

static int configure_tls(ws_tls_conn_t *c, const ws_tls_opts_t *opts)
{
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx || SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) != 1)
        return -1;
    SSL_CTX_set_verify(c->ctx, opts->insecure_skip_verify ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);
    /*
     * SSL_OP_IGNORE_UNEXPECTED_EOF is deliberately not set: a body that ends
     * with the connection must end with close_notify, otherwise a truncation
     * attack (or a dropped connection) would pass for a complete response.
     * Framed bodies are never read up to the end of the stream.
     */
#ifdef SSL_OP_CLEANSE_PLAINTEXT
    /* Wipe decrypted records (tokens, keys) from OpenSSL's buffers once they are consumed. */
    SSL_CTX_set_options(c->ctx, SSL_OP_CLEANSE_PLAINTEXT);
#endif
    if (!opts->insecure_skip_verify) {
        if (opts->ca_file && *opts->ca_file) {
            if (SSL_CTX_load_verify_locations(c->ctx, opts->ca_file, NULL) != 1) return -1;
        } else {
            const char *bundle = "/etc/ssl/certs/ca-certificates.crt";
            int has_defaults = SSL_CTX_set_default_verify_paths(c->ctx);
            if (access(bundle, R_OK) == 0) {
                if (SSL_CTX_load_verify_locations(c->ctx, bundle, NULL) != 1) return -1;
            } else if (has_defaults != 1) {
                return -1;
            }
        }
    }
    if (opts->android_hello) {
        if (SSL_CTX_set_max_proto_version(c->ctx, TLS1_2_VERSION) != 1 ||
            SSL_CTX_set_cipher_list(c->ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384") != 1 ||
            SSL_CTX_set1_groups_list(c->ctx, "X25519:P-256:P-384") != 1 ||
            SSL_CTX_set1_sigalgs_list(c->ctx,
                "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:"
                "rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1") != 1)
            return -1;
        SSL_CTX_set_options(c->ctx, SSL_OP_TLSEXT_PADDING);
        SSL_CTX_clear_options(c->ctx, SSL_OP_NO_TICKET | SSL_OP_NO_EXTENDED_MASTER_SECRET);
    }
    c->ssl = SSL_new(c->ctx);
    if (!c->ssl) return -1;
    ws_ip_t ip;
    X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (ws_ip_parse(opts->server_name, &ip) == 0) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, opts->server_name) != 1) return -1;
    } else if (SSL_set_tlsext_host_name(c->ssl, opts->server_name) != 1 ||
               X509_VERIFY_PARAM_set1_host(param, opts->server_name, 0) != 1) {
        return -1;
    }
    const unsigned char alpn[] = "\x08http/1.1";
    if (SSL_set_alpn_protos(c->ssl, alpn, (unsigned int)sizeof(alpn) - 1) != 0) return -1;
    if (opts->android_hello && SSL_set_tlsext_status_type(c->ssl, TLSEXT_STATUSTYPE_ocsp) != 1)
        return -1;

    // OpenSSL's socket BIO does not suppress SIGPIPE when a peer disconnects.
    c->socket_method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "warpsocks socket");
    if (!c->socket_method || BIO_meth_set_read(c->socket_method, socket_read) != 1 ||
        BIO_meth_set_write(c->socket_method, socket_write) != 1 ||
        BIO_meth_set_ctrl(c->socket_method, socket_ctrl) != 1)
        return -1;
    BIO *bio = BIO_new(c->socket_method);
    if (!bio) return -1;
    BIO_set_data(bio, c);
    BIO_set_init(bio, 1);
    SSL_set_bio(c->ssl, bio, bio);
    return 0;
}

/*
 * insecure_skip_verify exists for tests against a loopback server: refuse
 * it unless the connected peer really is local - 127.0.0.0/8, ::1, an
 * IPv4-mapped 127.0.0.0/8, or a Unix-domain socket.
 */
static bool peer_is_local(int fd)
{
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getpeername(fd, (struct sockaddr *)&ss, &len) < 0) return false;
    if (ss.ss_family == AF_UNIX) return true;
    if (ss.ss_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)&ss;
        return (ntohl(in->sin_addr.s_addr) >> 24) == 127;
    }
    if (ss.ss_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;
        const uint8_t *a = in6->sin6_addr.s6_addr;
        if (IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr)) return true;
        return IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr) && a[12] == 127;
    }
    return false;
}

int ws_tls_connect_fd(int fd, const ws_tls_opts_t *opts, int64_t deadline, const ws_stop_t *stop,
                      ws_tls_conn_t **out, char *err, size_t cap)
{
    *out = NULL;
    int rc = ready(deadline, stop, "tls handshake", err, cap);
    if (rc < 0) return rc;
    if (!opts || !opts->server_name || !*opts->server_name)
        return ws_err_set(err, cap, "tls handshake: missing server name");
    if (opts->insecure_skip_verify && !peer_is_local(fd))
        return ws_err_set(err, cap, "tls handshake: certificate verification may only be skipped for a loopback peer");
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (!(flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0))
        return ws_err_set(err, cap, "tls handshake: cannot configure socket");
    ws_tls_conn_t *c = calloc(1, sizeof(*c));
    if (!c) return ws_err_set(err, cap, "tls handshake: out of memory");
    c->fd = fd;
    ERR_clear_error();
    if (configure_tls(c, opts) < 0) {
        rc = tls_error("configure TLS", err, cap);
    } else {
        while ((rc = ready(deadline, stop, "tls handshake", err, cap)) == 0) {
            ERR_clear_error();
            int result = SSL_connect(c->ssl);
            if (result == 1) {
                *out = c;
                return 0;
            }
            rc = tls_retry(c, SSL_get_error(c->ssl, result), deadline, stop, "tls handshake", err, cap);
            if (rc < 0) break;
        }
    }
    free_tls(c);
    return rc;
}

ssize_t ws_tls_read(ws_tls_conn_t *c, void *buf, size_t size, int64_t deadline, const ws_stop_t *stop,
                    char *err, size_t cap)
{
    if (!size) return 0;
    for (;;) {
        int rc = ready(deadline, stop, "tls read", err, cap);
        if (rc < 0) return rc;
        ERR_clear_error();
        size_t n;
        int result = SSL_read_ex(c->ssl, buf, size, &n);
        if (result == 1) return (ssize_t)n;
        int ssl_err = SSL_get_error(c->ssl, result);
        if (ssl_err == SSL_ERROR_ZERO_RETURN) return 0;
        rc = tls_retry(c, ssl_err, deadline, stop, "tls read", err, cap);
        if (rc < 0) return rc;
    }
}

int ws_tls_write(ws_tls_conn_t *c, const void *buf, size_t len, int64_t deadline, const ws_stop_t *stop,
                 char *err, size_t cap)
{
    const unsigned char *p = buf;
    while (len) {
        int rc = ready(deadline, stop, "tls write", err, cap);
        if (rc < 0) return rc;
        ERR_clear_error();
        size_t n;
        int result = SSL_write_ex(c->ssl, p, len, &n);
        if (result == 1) {
            p += n;
            len -= n;
        } else {
            rc = tls_retry(c, SSL_get_error(c->ssl, result), deadline, stop, "tls write", err, cap);
            if (rc < 0) return rc;
        }
    }
    return 0;
}

void ws_tls_close(ws_tls_conn_t *c)
{
    if (!c) return;
    (void)SSL_shutdown(c->ssl);
    (void)close(c->fd);
    free_tls(c);
}

void ws_http_resp_init(ws_http_resp_t *r)
{
    *r = (ws_http_resp_t){0};
    ws_buf_init_secret(&r->body, WS_CF_MAX_RESPONSE);
}

static void clear_location(ws_http_resp_t *r)
{
    if (r->location) {
        ws_zeroize(r->location, strlen(r->location) + 1);
        free(r->location);
        r->location = NULL;
    }
}

void ws_http_resp_free(ws_http_resp_t *r)
{
    clear_location(r);
    ws_buf_free_zero(&r->body);
    r->status = 0;
}

typedef struct http_reader {
    ws_tls_conn_t *conn;
    int64_t deadline;
    const ws_stop_t *stop;
    char *err;
    size_t err_cap;
    size_t start, end;
    char data[8192];
} http_reader_t;

static int refill(http_reader_t *r)
{
    if (r->start < r->end) return 1;
    ssize_t n = ws_tls_read(r->conn, r->data, sizeof(r->data), r->deadline, r->stop, r->err, r->err_cap);
    if (n <= 0) return (int)n;
    r->start = 0;
    r->end = (size_t)n;
    return 1;
}

static int bad_response(http_reader_t *r, const char *reason)
{
    return ws_err_set(r->err, r->err_cap, "http response: %s", reason);
}

static int read_line(http_reader_t *r, ws_buf_t *line, size_t *budget)
{
    ws_buf_reset(line);
    for (;;) {
        int rc = refill(r);
        if (rc < 0) return rc;
        if (!rc) return bad_response(r, "unexpected end of stream");
        const char *data = r->data + r->start;
        const char *lf = memchr(data, '\n', r->end - r->start);
        size_t n = lf ? (size_t)(lf - data) + 1 : r->end - r->start;
        if (n > *budget || memchr(data, '\0', n) || ws_buf_append(line, data, n) < 0)
            return bad_response(r, "invalid or oversized line");
        *budget -= n;
        r->start += n;
        if (lf) break;
    }
    if (line->len < 2 || line->data[line->len - 2] != '\r' || memchr(line->data, '\r', line->len - 2))
        return bad_response(r, "invalid line ending");
    line->len -= 2;
    line->data[line->len] = '\0';
    return 0;
}

static bool parse_size(const char *s, size_t len, unsigned base, size_t *out)
{
    size_t n = 0;
    if (!len) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A') + 10;
        else return false;
        if (d >= base || n > (SIZE_MAX - d) / base) return false;
        n = n * base + d;
    }
    *out = n;
    return true;
}

static bool token(const char *s)
{
    if (!s || !*s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || strchr("!#$%&'*+-.^_`|~", *p)))
            return false;
    }
    return true;
}

static bool clean_field(const char *s, bool allow_space)
{
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
        if (*p == 127 || (*p <= 32 && !(allow_space && (*p == ' ' || *p == '\t')))) return false;
    return true;
}

/*
 * How the response body is delimited (RFC 7230 section 3.3.3). Exactly one
 * mode applies to a response: a head carrying both Content-Length and
 * Transfer-Encoding is rejected by read_head(), because a proxy and this
 * client could disagree on where the body ends (request smuggling).
 */
typedef enum ws_http_body_mode {
    WS_HTTP_BODY_EOF = 0, /* neither header: the body runs to close_notify */
    WS_HTTP_BODY_LENGTH,  /* Content-Length: exactly length bytes */
    WS_HTTP_BODY_CHUNKED, /* Transfer-Encoding: chunked */
} ws_http_body_mode_t;

typedef struct http_framing {
    ws_http_body_mode_t mode;
    size_t length; /* meaningful only in WS_HTTP_BODY_LENGTH */
} http_framing_t;

static int read_head(http_reader_t *r, ws_buf_t *line, size_t *budget, ws_http_resp_t *resp,
                     http_framing_t *frame)
{
    int rc = read_line(r, line, budget);
    if (rc < 0) return rc;
    const char *s = ws_buf_cstr(line);
    size_t status;
    if (line->len < 12 || (strncmp(s, "HTTP/1.1 ", 9) && strncmp(s, "HTTP/1.0 ", 9)) ||
        (s[12] && s[12] != ' ') || !parse_size(s + 9, 3, 10, &status) || status < 100 || status > 599)
        return bad_response(r, "invalid status line");
    resp->status = (int)status;
    *frame = (http_framing_t){.mode = WS_HTTP_BODY_EOF};
    clear_location(resp);

    bool has_length = false, chunked = false;
    size_t length = 0;
    while ((rc = read_line(r, line, budget)) == 0 && line->len) {
        char *value = strchr(line->data, ':');
        if (!value) return bad_response(r, "invalid header");
        *value++ = '\0';
        if (!token(line->data) || !clean_field(value, true))
            return bad_response(r, "invalid header");
        value += strspn(value, " \t");
        char *end = line->data + line->len;
        while (end > value && (end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
        if (!strcasecmp(line->data, "Location") && !resp->location) {
            resp->location = strdup(value);
            if (!resp->location) return bad_response(r, "out of memory");
        } else if (!strcasecmp(line->data, "Content-Length")) {
            size_t n;
            if (!parse_size(value, (size_t)(end - value), 10, &n) || (has_length && length != n))
                return bad_response(r, "invalid Content-Length");
            has_length = true;
            length = n;
        } else if (!strcasecmp(line->data, "Transfer-Encoding")) {
            if (chunked || strcasecmp(value, "chunked"))
                return bad_response(r, "unsupported Transfer-Encoding");
            chunked = true;
        }
    }
    if (rc < 0) return rc;
    if (has_length && chunked)
        return bad_response(r, "both Content-Length and Transfer-Encoding");
    if (chunked) *frame = (http_framing_t){.mode = WS_HTTP_BODY_CHUNKED};
    else if (has_length) *frame = (http_framing_t){.mode = WS_HTTP_BODY_LENGTH, .length = length};
    return 0;
}

/*
 * A body larger than the caller's limit is an error, never a truncated
 * success: a prefix that happens to be complete JSON would otherwise pass
 * for the whole response. The partial body is wiped.
 */
static int body_too_large(http_reader_t *r, ws_buf_t *body, size_t limit)
{
    if (body->data) ws_zeroize(body->data, body->len);
    ws_buf_reset(body);
    return ws_err_set(r->err, r->err_cap, "http response: body exceeds %zu bytes", limit);
}

/*
 * Reads size bytes (or, with to_eof, everything up to the end of the
 * stream) into body. More than limit bytes in total is an error: a
 * declared size over the limit is refused before anything is read, and a
 * body that runs to the end of the stream must end within the limit.
 */
static int read_body(http_reader_t *r, ws_buf_t *body, size_t limit, bool to_eof, size_t size)
{
    if (!to_eof && (body->len > limit || size > limit - body->len)) return body_too_large(r, body, limit);
    while (to_eof || size) {
        int rc = refill(r);
        if (rc < 0) return rc;
        if (!rc) return to_eof ? 0 : bad_response(r, "truncated body");
        size_t n = r->end - r->start;
        if (!to_eof && n > size) n = size;
        if (body->len > limit || n > limit - body->len) return body_too_large(r, body, limit);
        if (ws_buf_append(body, r->data + r->start, n) < 0)
            return bad_response(r, "out of memory");
        r->start += n;
        if (!to_eof) size -= n;
    }
    return 0;
}

/*
 * One line of chunk framing (a size line, a terminator or a trailer). Each
 * line keeps its own limit, and all of them together draw on *framing, so
 * many small chunks with long extensions cannot make the client read and
 * scan unbounded framing for a small body.
 */
static int read_framing_line(http_reader_t *r, ws_buf_t *line, size_t line_limit, size_t *framing)
{
    size_t budget = line_limit;
    int rc = read_line(r, line, &budget);
    if (rc < 0) return rc;
    if (line_limit - budget > *framing) return bad_response(r, "chunk framing exceeds its limit");
    *framing -= line_limit - budget;
    return 0;
}

static int read_chunked(http_reader_t *r, ws_buf_t *line, ws_buf_t *body, size_t limit)
{
    /* Framing may cost as much as the body itself, plus one head's worth for extensions and trailers. */
    size_t framing = limit > SIZE_MAX - HTTP_HEAD_LIMIT ? SIZE_MAX : HTTP_HEAD_LIMIT + limit;
    for (;;) {
        int rc = read_framing_line(r, line, HTTP_HEAD_LIMIT, &framing);
        if (rc < 0) return rc;
        const char *extension = strchr(ws_buf_cstr(line), ';');
        size_t n;
        if (!parse_size(line->data, extension ? (size_t)(extension - line->data) : line->len, 16, &n))
            return bad_response(r, "invalid chunk size");
        if (!n) {
            while ((rc = read_framing_line(r, line, HTTP_HEAD_LIMIT, &framing)) == 0 && line->len) {
                if (!strchr(line->data, ':')) return bad_response(r, "invalid trailer");
            }
            return rc;
        }
        rc = read_body(r, body, limit, false, n);
        if (rc < 0) return rc;
        rc = read_framing_line(r, line, 2, &framing);
        if (rc < 0) return rc;
        if (line->len) return bad_response(r, "invalid chunk terminator");
    }
}

static int build_request(const ws_http_req_t *req, ws_buf_t *head)
{
    if (!token(req->method) || !clean_field(req->host, false) || !*req->host ||
        !clean_field(req->path, false) || req->path[0] != '/' ||
        (!req->body && req->body_len))
        return -1;
    int rc = ws_buf_appendf(head, "%s %s HTTP/1.1\r\nHost: %s\r\n", req->method, req->path, req->host);
    bool has_connection = false;
    for (size_t i = 0; i < req->header_count; ++i) {
        const ws_http_header_t *h = &req->headers[i];
        if (!token(h->name) || !clean_field(h->value, true) || !strcasecmp(h->name, "Host") ||
            !strcasecmp(h->name, "Content-Length") || !strcasecmp(h->name, "Transfer-Encoding"))
            return -1;
        if (!strcasecmp(h->name, "Connection")) has_connection = true;
        rc |= ws_buf_appendf(head, "%s: %s\r\n", h->name, h->value);
    }
    if (!has_connection) rc |= ws_buf_append_str(head, "Connection: close\r\n");
    if (req->body) rc |= ws_buf_appendf(head, "Content-Length: %zu\r\n", req->body_len);
    return rc | ws_buf_append_str(head, "\r\n");
}

int ws_http_roundtrip(ws_tls_conn_t *conn, const ws_http_req_t *req, int64_t deadline, const ws_stop_t *stop,
                      ws_http_resp_t *resp, char *err, size_t cap)
{
    size_t limit = req->max_body ? req->max_body : WS_CF_MAX_RESPONSE;
    ws_http_resp_init(resp);
    ws_buf_init_secret(&resp->body, limit);

    ws_buf_t line;
    ws_buf_init_secret(&line, HTTP_HEAD_LIMIT);
    int rc = build_request(req, &line);
    if (rc < 0) {
        rc = ws_err_set(err, cap, "http request: invalid or oversized headers");
    } else {
        rc = ws_tls_write(conn, line.data, line.len, deadline, stop, err, cap);
        if (!rc && req->body_len) rc = ws_tls_write(conn, req->body, req->body_len, deadline, stop, err, cap);
    }
    if (!rc) {
        http_reader_t reader = {.conn = conn, .deadline = deadline, .stop = stop, .err = err, .err_cap = cap};
        http_framing_t frame = {.mode = WS_HTTP_BODY_EOF};
        size_t budget = HTTP_HEAD_LIMIT;
        do {
            rc = read_head(&reader, &line, &budget, resp, &frame);
        } while (!rc && resp->status < 200 && resp->status != 101);
        /*
         * A redirect with a Location (the Access /warp answer carries the
         * token there) is complete once the head is read: its body is not
         * needed and must not hold the call up.
         */
        bool redirect = resp->status >= 300 && resp->status < 400 && resp->location;
        if (!rc && !redirect && resp->status >= 200 && resp->status != 204 && resp->status != 304 &&
            strcmp(req->method, "HEAD")) {
            switch (frame.mode) {
            case WS_HTTP_BODY_CHUNKED:
                rc = read_chunked(&reader, &line, &resp->body, limit);
                break;
            case WS_HTTP_BODY_LENGTH:
                rc = read_body(&reader, &resp->body, limit, false, frame.length);
                break;
            case WS_HTTP_BODY_EOF:
                rc = read_body(&reader, &resp->body, limit, true, 0);
                break;
            } /* no default: -Wswitch flags a mode added without a reader */
        }
        ws_zeroize(reader.data, sizeof(reader.data));
    }
    ws_buf_free_zero(&line);
    return rc;
}
