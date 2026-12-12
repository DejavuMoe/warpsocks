/*
 * ws_util.h - foundation utilities shared by every warpsocks module.
 *
 * Conventions that hold for the whole code base
 * ---------------------------------------------
 * Errors
 *   Functions return int: WS_OK (0) on success and a negative value on
 *   failure. WS_ERR (-1) is the generic failure; functions that wait on the
 *   network may also return WS_ERR_TIMEOUT or WS_ERR_STOPPED. Callers that
 *   do not care about the reason test `!= 0`. A human readable reason is
 *   written to `char *err, size_t err_cap` (both may be NULL/0) with
 *   ws_err_set(). Error text never contains secrets.
 *
 * Memory
 *   No strcpy/strcat/sprintf/vsprintf/gets/atoi/strtok anywhere. Fixed-size
 *   fields are filled with ws_str_copy(), which reports truncation. Dynamic
 *   data lives in ws_buf_t, which has a hard cap and checked arithmetic.
 *   Every struct that owns heap memory or secrets has a ws_<type>_free()
 *   that wipes the secrets with ws_zeroize().
 *
 * Deadlines and cancellation (the C counterpart of Go's context)
 *   `int64_t deadline_ns` is an absolute CLOCK_MONOTONIC time as returned by
 *   ws_time_now_ns(); 0 means "no deadline". `const ws_stop_t *stop` is the
 *   cancellation token; NULL means "not cancellable".
 *
 * File descriptors
 *   Every descriptor is opened with O_CLOEXEC / SOCK_CLOEXEC: the hev child
 *   must inherit nothing but stdin/stdout/stderr.
 *
 * Formats shared with v0.1.x
 *   warpsocks v0.1.x was written in Go. Where a format must stay what it
 *   was - identity.json, the log line layout, the quoting in configuration
 *   errors, durations - the comments name the Go function that defines it
 *   ("like Go's %q"). Those are specifications, not references to code in
 *   this repository.
 *
 * The foundation (src/util*.c) does not depend on OpenSSL.
 */
#ifndef WS_UTIL_H
#define WS_UTIL_H

#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#if defined(__GNUC__) || defined(__clang__)
#define WS_PRINTF(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#define WS_WARN_UNUSED __attribute__((warn_unused_result))
#else
#define WS_PRINTF(fmt_idx, arg_idx)
#define WS_WARN_UNUSED
#endif

/* ------------------------------------------------------------ result codes */

#define WS_OK 0
#define WS_ERR (-1)
#define WS_ERR_TIMEOUT (-2) /* the deadline passed */
#define WS_ERR_STOPPED (-3) /* the ws_stop_t was triggered */

/* Recommended size for `err` buffers. */
#define WS_ERR_MAX 512

/* Longest path stored in a fixed field, including the NUL. */
#define WS_PATH_MAX 4096

/* Time unit conversions for the int64_t nanosecond clocks below. */
#define WS_NS_PER_SEC INT64_C(1000000000)
#define WS_NS_PER_MS INT64_C(1000000)

/* ------------------------------------------------------------------ memory */

/* Overwrites len bytes with zeros in a way the compiler cannot remove. */
void ws_zeroize(void *ptr, size_t len);

/*
 * Copies the NUL-terminated src into dst[cap]. Returns 0, or -1 when src did
 * not fit (dst then holds the truncated, still NUL-terminated prefix) or
 * cap is 0.
 */
int ws_str_copy(char *dst, size_t cap, const char *src);

/*
 * Copies len bytes of src into dst[cap] and terminates it. Returns -1 and
 * stores "" when len >= cap or src contains a NUL byte within len.
 */
int ws_str_copyn(char *dst, size_t cap, const char *src, size_t len);

/* Lowercases A-Z in place. */
void ws_str_ascii_lower(char *s);

bool ws_str_has_suffix(const char *s, const char *suffix);

static inline const char *ws_bool_str(bool b) { return b ? "true" : "false"; }

/* ------------------------------------------------------------------ errors */

/*
 * Formats an error message into err[err_cap] (truncating). err may be NULL.
 * Always returns WS_ERR, so `return ws_err_set(err, err_cap, "...")` works.
 */
int ws_err_set(char *err, size_t err_cap, const char *fmt, ...) WS_PRINTF(3, 4);

/*
 * Prepends a formatted prefix to the message already in err, giving
 * "<prefix>: <old message>". Returns
 * WS_ERR.
 */
int ws_err_prefix(char *err, size_t err_cap, const char *fmt, ...) WS_PRINTF(3, 4);

/* Thread-safe strerror. Returns buf. */
const char *ws_strerror(int errnum, char *buf, size_t cap);

/* ------------------------------------------------------------------ buffer */

#define WS_BUF_DEFAULT_MAX ((size_t)1 << 20) /* used when max_cap is 0 */
#define WS_BUF_HARD_MAX ((size_t)64 << 20)   /* upper bound for any max_cap */

/*
 * Growable byte buffer. `data` is NULL until the first append and
 * NUL-terminated afterwards (data[len] == 0), so it can be used as a C
 * string when the content has no embedded NUL.
 *
 * `len` never exceeds `max_cap`. An append that would exceed it, or whose
 * allocation fails, changes nothing, sets `oom` and returns -1. `oom` is
 * sticky: later appends fail too, so a sequence of appends needs only one
 * check at the end.
 */
typedef struct ws_buf {
    char *data;
    size_t len;
    size_t cap;     /* allocated bytes, including the terminating NUL */
    size_t max_cap; /* upper bound for len; 0 = WS_BUF_DEFAULT_MAX */
    bool oom;
    bool secret; /* wipe storage whenever it is released or moved */
} ws_buf_t;

void ws_buf_init(ws_buf_t *b, size_t max_cap);
/* Like ws_buf_init, for content that must not linger in freed memory. */
void ws_buf_init_secret(ws_buf_t *b, size_t max_cap);
/* Releases the storage; the buffer is empty and reusable afterwards. */
void ws_buf_free(ws_buf_t *b);
/* ws_buf_free that always wipes the storage first. */
void ws_buf_free_zero(ws_buf_t *b);
/* Empties the buffer but keeps the storage and clears oom. */
void ws_buf_reset(ws_buf_t *b);
/* Makes room for `extra` more bytes. */
int ws_buf_reserve(ws_buf_t *b, size_t extra);
int ws_buf_append(ws_buf_t *b, const void *data, size_t len);
int ws_buf_append_str(ws_buf_t *b, const char *s);
int ws_buf_append_char(ws_buf_t *b, char c);
int ws_buf_appendf(ws_buf_t *b, const char *fmt, ...) WS_PRINTF(2, 3);
int ws_buf_vappendf(ws_buf_t *b, const char *fmt, va_list ap) WS_PRINTF(2, 0);
/*
 * Appends s[0..len) as a double-quoted string the way Go's %q does: `"` and
 * `\` are escaped, control characters become \n, \t, ... or \xNN, bytes
 * that are not valid UTF-8 become \xNN, and invisible non-ASCII code points
 * (C1 controls, Unicode spaces, format and private-use characters) become
 * \uXXXX or \UXXXXXXXX.
 */
int ws_buf_append_quoted(ws_buf_t *b, const char *s, size_t len);
/* The content as a C string; "" for an empty buffer. Never NULL. */
const char *ws_buf_cstr(const ws_buf_t *b);
/*
 * Hands the storage to the caller (free() it) and leaves the buffer empty.
 * Returns NULL when the buffer is in the oom state or allocation fails.
 */
char *ws_buf_steal(ws_buf_t *b, size_t *len_out);

/* ----------------------------------------------------------------- logging */

/* Same numeric values as Go's slog levels. */
typedef enum ws_log_level {
    WS_LOG_DEBUG = -4,
    WS_LOG_INFO = 0,
    WS_LOG_WARN = 4,
    WS_LOG_ERROR = 8
} ws_log_level_t;

void ws_log_set_level(ws_log_level_t level);
ws_log_level_t ws_log_get_level(void);
bool ws_log_enabled(ws_log_level_t level);
/* Redirects log output (default: 2, stderr). Returns the previous fd. */
int ws_log_set_fd(int fd);

/*
 * Writes one line in the format of Go's slog.NewTextHandler to stderr:
 *
 *   time=2026-12-05T10:11:12.345Z level=INFO msg="tunnel configured" mtu=1280
 *
 * kvfmt describes the attributes: space-separated `key=<value format>`
 * tokens, or NULL for none. The value format is literal text mixed with
 * conversions; the formatted value is quoted automatically when it is empty
 * or contains spaces, '=', '"' or control characters, so arguments never
 * need escaping:
 *
 *   ws_log(WS_LOG_INFO, "SOCKS5 ready", "tcp=%d udp=%d-%d auth=%s",
 *          port, first, last, ws_bool_str(auth));
 *   ws_log(WS_LOG_ERROR, "registration failed, retrying", "err=%s in=%s", err, "30s");
 *
 * Supported conversions: %s %.*s %c %d %i %u %x (with l, ll, z or j length
 * modifiers for the integer ones), %f %g and %%. Flags and field widths are
 * not supported; an unsupported conversion ends the line with "!BADFMT".
 * The compiler checks the arguments against kvfmt.
 *
 * The line is written with a single write(2), so lines from different
 * threads do not interleave. Lines longer than 8 KiB are cut.
 */
void ws_log(ws_log_level_t level, const char *msg, const char *kvfmt, ...) WS_PRINTF(3, 4);
void ws_vlog(ws_log_level_t level, const char *msg, const char *kvfmt, va_list ap) WS_PRINTF(3, 0);

#define ws_debug(msg, ...) ws_log(WS_LOG_DEBUG, (msg), __VA_ARGS__)
#define ws_info(msg, ...) ws_log(WS_LOG_INFO, (msg), __VA_ARGS__)
#define ws_warn(msg, ...) ws_log(WS_LOG_WARN, (msg), __VA_ARGS__)
#define ws_error(msg, ...) ws_log(WS_LOG_ERROR, (msg), __VA_ARGS__)

/* ------------------------------------------------------------ IP addresses */

#define WS_IP_STR_MAX 46       /* longest text form of a ws_ip_t, with NUL */
#define WS_ENDPOINT_STR_MAX 56 /* "[" ip "]:65535", with NUL */

/* An IPv4 or IPv6 address without zone. */
typedef struct ws_ip {
    uint8_t family; /* 0 = invalid, AF_INET or AF_INET6 */
    union {
        uint8_t v4[4];
        uint8_t v6[16];
    } addr;
} ws_ip_t;

/* An address and port. */
typedef struct ws_endpoint {
    ws_ip_t ip;
    uint16_t port;
} ws_endpoint_t;

/*
 * Parses a plain IPv4 ("a.b.c.d", no leading zeros) or IPv6 address with
 * the grammar of Go's netip.ParseAddr. A zone ("fe80::1%eth0") is rejected.
 * An IPv4-mapped IPv6 address ("::ffff:a.b.c.d") is returned unmapped, as
 * AF_INET, so a ws_ip_t from this function is always in canonical form.
 * Returns 0, or -1 and *out invalid (family 0).
 */
int ws_ip_parse(const char *s, ws_ip_t *out);
/* ws_ip_parse for s[0..len); a NUL inside the range is an error. */
int ws_ip_parsen(const char *s, size_t len, ws_ip_t *out);

ws_ip_t ws_ip_from_v4(const uint8_t b[4]);
/* Builds an address from 16 bytes; IPv4-mapped input is unmapped. */
ws_ip_t ws_ip_from_v6(const uint8_t b[16]);
/* Turns ::ffff:a.b.c.d into a.b.c.d; other addresses are left alone. */
void ws_ip_unmap(ws_ip_t *ip);

bool ws_ip_is_valid(const ws_ip_t *ip);
bool ws_ip_is_v4(const ws_ip_t *ip);
bool ws_ip_is_v6(const ws_ip_t *ip);
bool ws_ip_is_unspecified(const ws_ip_t *ip); /* 0.0.0.0 or :: */
bool ws_ip_is_loopback(const ws_ip_t *ip);    /* 127.0.0.0/8 or ::1 */
bool ws_ip_is_link_local(const ws_ip_t *ip);  /* 169.254.0.0/16 or fe80::/10 */
bool ws_ip_is_multicast(const ws_ip_t *ip);   /* 224.0.0.0/4 or ff00::/8 */
bool ws_ip_equal(const ws_ip_t *a, const ws_ip_t *b);
/* Address length in bits: 32, 128, or 0 for an invalid address. */
int ws_ip_bit_len(const ws_ip_t *ip);

/*
 * Writes the canonical text form (RFC 5952 for IPv6, identical to Go's
 * netip.Addr.String) into buf. cap >= WS_IP_STR_MAX always suffices.
 * Returns 0; -1 when the address is invalid (buf gets "invalid IP") or buf
 * is too small.
 */
int ws_ip_format(const ws_ip_t *ip, char *buf, size_t cap);

/*
 * Parses "a.b.c.d:port" or "[v6]:port" with the grammar of Go's
 * netip.ParseAddrPort: decimal port 0..65535, brackets required for and
 * only allowed with IPv6, nothing before or after. Zones are rejected and
 * an IPv4-mapped address is unmapped.
 */
int ws_endpoint_parse(const char *s, ws_endpoint_t *out);
int ws_endpoint_parsen(const char *s, size_t len, ws_endpoint_t *out);
/* "1.2.3.4:80" or "[2606:4700::1]:80". cap >= WS_ENDPOINT_STR_MAX suffices. */
int ws_endpoint_format(const ws_endpoint_t *ep, char *buf, size_t cap);
bool ws_endpoint_equal(const ws_endpoint_t *a, const ws_endpoint_t *b);

/* Conversions for the socket API. An IPv4-mapped sockaddr is unmapped. */
int ws_endpoint_to_sockaddr(const ws_endpoint_t *ep, struct sockaddr_storage *ss, socklen_t *len);
int ws_endpoint_from_sockaddr(const struct sockaddr *sa, socklen_t len, ws_endpoint_t *out);

/* ------------------------------------------------------------------ base64 */

typedef enum ws_b64_variant {
    WS_B64_STD = 0,     /* "+/" alphabet, '=' padding required */
    WS_B64_STD_RAW = 1, /* "+/" alphabet, no padding */
    WS_B64_URL_RAW = 2  /* "-_" alphabet, no padding */
} ws_b64_variant_t;

/* Length of the encoding of n bytes, without the NUL. */
size_t ws_b64_encoded_len(size_t n, ws_b64_variant_t variant);
/* Upper bound for the decoded size of n characters. */
size_t ws_b64_decoded_max(size_t n);

/* Encodes into out[out_cap] and terminates it. -1 when out is too small. */
int ws_b64_encode(const uint8_t *in, size_t in_len, ws_b64_variant_t variant, char *out, size_t out_cap);

/*
 * Strict decoder: any character outside the alphabet (whitespace included),
 * wrong or missing padding and non-zero trailing bits are errors. On
 * failure out is wiped and *out_len is 0.
 */
int ws_b64_decode(const char *in, size_t in_len, ws_b64_variant_t variant, uint8_t *out, size_t out_cap,
                  size_t *out_len);
/* ws_b64_decode with WS_B64_URL_RAW. */
int ws_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

/* ------------------------------------------------------------------- UTF-8 */

/*
 * Decodes one code point from s[0..len). Returns the number of bytes used
 * (1..4), or 0 when the input is empty or not valid UTF-8: overlong forms,
 * surrogates U+D800..U+DFFF, values above U+10FFFF and broken continuation
 * bytes are all invalid.
 */
size_t ws_utf8_decode(const char *s, size_t len, uint32_t *cp_out);
/* Encodes cp into out; returns the length, or 0 for an invalid code point. */
size_t ws_utf8_encode(uint32_t cp, char out[4]);
bool ws_utf8_valid(const char *s, size_t len);

/* -------------------------------------------------------- text and numbers */

/*
 * Returns the part of s[0..len) without leading and trailing white space,
 * as Go's strings.TrimSpace defines it (ASCII white space plus the Unicode
 * White_Space code points such as U+00A0 and U+3000).
 */
const char *ws_trim_span(const char *s, size_t len, size_t *out_len);
/* Trims s in place (the text is moved to the start of s). Returns s. */
char *ws_trim_whitespace(char *s);

/*
 * Parses a decimal integer like Go's strconv.Atoi: optional '+' or '-',
 * digits only, no white space, must fit in int64.
 */
int ws_parse_i64(const char *s, size_t len, int64_t *out);
/* Decimal digits only, value 0..65535. */
int ws_parse_u16(const char *s, size_t len, uint16_t *out);

/* "512 B", "1.5 KiB", "2.0 GiB" - same output as v0.1.x. */
int ws_human_bytes(int64_t n, char *buf, size_t cap);
/* Whole seconds like Go's time.Duration.String: "0s", "45s", "10m0s", "1h0m5s". */
int ws_duration_format_sec(int64_t seconds, char *buf, size_t cap);

/* -------------------------------------------------------------------- time */

#define WS_RFC3339_MAX 36 /* fits every string the formatters below produce */

/* Epoch seconds of Go's zero time.Time, "0001-01-01T00:00:00Z". */
#define WS_TIME_GO_ZERO_SEC (-62135596800LL)

/* CLOCK_MONOTONIC in nanoseconds; the time base of every deadline_ns. */
int64_t ws_time_now_ns(void);
/* CLOCK_REALTIME as UTC epoch seconds / nanoseconds. */
int64_t ws_wall_now_sec(void);
int64_t ws_wall_now_ns(void);
/* now + ms on the monotonic clock. */
int64_t ws_deadline_after_ms(int64_t ms);
/* The earlier of two deadlines, where 0 means "none". */
int64_t ws_deadline_min(int64_t a, int64_t b);

/*
 * "2026-11-29T12:00:00Z" (RFC 3339 in UTC). Years 0000..9999;
 * anything else returns -1.
 */
int ws_time_format_rfc3339(int64_t epoch_sec, char *buf, size_t cap);
/*
 * Go's time.RFC3339Nano in UTC: the fraction is printed without trailing
 * zeros and omitted when nsec is 0.
 */
int ws_time_format_rfc3339_ns(int64_t epoch_sec, int32_t nsec, char *buf, size_t cap);
/* The current time with ws_time_format_rfc3339_ns (the "tos" field). */
int ws_time_format_rfc3339_now(char *buf, size_t cap);
/* "20261129T120000Z", used in identity backup file names. */
int ws_time_format_compact_utc(int64_t epoch_sec, char *buf, size_t cap);

/*
 * Parses "YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)" with the
 * strictness of Go's time.Time.UnmarshalJSON and returns UTC epoch seconds.
 * The fraction is dropped by ws_time_parse_rfc3339 and returned (cut to
 * nanoseconds) by the _ns variant.
 */
int ws_time_parse_rfc3339(const char *s, int64_t *epoch_sec_out);
int ws_time_parse_rfc3339_ns(const char *s, int64_t *epoch_sec_out, int32_t *nsec_out);

/* ------------------------------------------------------------ cancellation */

/*
 * Cancellation token: a flag plus a pipe whose read end becomes readable
 * when the token is triggered, so blocking waits can poll() on it. One
 * token is created in main() and triggered from the SIGINT/SIGTERM handler;
 * components pass it down as `const ws_stop_t *`.
 */
typedef struct ws_stop {
    int rfd;
    int wfd;
    atomic_int flag;
} ws_stop_t;

/* Initializer for a token that ws_stop_init has not set up yet. */
#define WS_STOP_UNSET {-1, -1, 0}

int ws_stop_init(ws_stop_t *s);
void ws_stop_close(ws_stop_t *s);
/* Async-signal-safe and idempotent; preserves errno. */
void ws_stop_trigger(ws_stop_t *s);
bool ws_stop_is_set(const ws_stop_t *s); /* false for NULL */
int ws_stop_fd(const ws_stop_t *s);      /* -1 for NULL */
/*
 * Sleeps for timeout_ms. Returns 0 when the time has passed and
 * WS_ERR_STOPPED as soon as the token is triggered. s may be NULL.
 */
int ws_stop_wait(const ws_stop_t *s, int64_t timeout_ms);

/* --------------------------------------------------------- deadline-bound I/O */

/*
 * Waits until fd is ready for `events` (POLLIN / POLLOUT). Returns 0 when
 * it is (also on POLLERR/POLLHUP, so that the following read or write
 * reports the error), WS_ERR_TIMEOUT, WS_ERR_STOPPED, or WS_ERR with errno.
 */
int ws_io_wait(int fd, short events, int64_t deadline_ns, const ws_stop_t *stop);

/*
 * Opens a TCP connection. host is an IP literal or a DNS name; names are
 * resolved with getaddrinfo (blocking, not cancellable) and the addresses
 * tried in order. On success *fd_out is a connected socket with O_NONBLOCK,
 * SOCK_CLOEXEC and TCP_NODELAY set, to be used with the ws_fd_* functions.
 */
int ws_tcp_dial(const char *host, uint16_t port, int64_t deadline_ns, const ws_stop_t *stop, int *fd_out, char *err,
                size_t err_cap);

/*
 * Reads up to cap bytes from a non-blocking fd. Returns the count (>0), 0
 * at end of stream, or a negative WS_ERR* code.
 */
ssize_t ws_fd_read(int fd, void *buf, size_t cap, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                   size_t err_cap);
/* Reads exactly len bytes; early end of stream is WS_ERR. */
int ws_fd_read_full(int fd, void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                    size_t err_cap);
/* Writes all len bytes to a non-blocking fd. Never raises SIGPIPE on sockets. */
int ws_fd_write_full(int fd, const void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                     size_t err_cap);

/* ---------------------------------------------------------- files and OS */

/* Fills buf from getrandom(2). */
WS_WARN_UNUSED int ws_random_bytes(uint8_t *buf, size_t len);

/*
 * Appends the content of a file to *out, which the caller has initialized
 * (use ws_buf_init_secret for secrets). A file longer than max_bytes is an
 * error (errno EFBIG) and leaves *out as it was. On failure errno keeps the
 * cause - ENOENT for a missing file - and err reads "open <path>: <reason>".
 * Only regular files are read: the file is opened with O_NONBLOCK and
 * O_NOCTTY (a FIFO cannot block the open) and checked with fstat() on the
 * opened descriptor; anything else fails with EISDIR or EINVAL.
 */
int ws_read_file(const char *path, size_t max_bytes, ws_buf_t *out, char *err, size_t err_cap);

/* Writes all len bytes to a blocking fd, retrying on EINTR and short writes. */
int ws_write_all(int fd, const void *buf, size_t len);

/* Creates a directory and its parents. errno on failure. */
int ws_mkdir_p(const char *path, mode_t mode);

#endif /* WS_UTIL_H */
