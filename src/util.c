/* util.c - foundation utilities. See include/ws_util.h for the contracts. */
#include "ws_util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ================================================================== memory */

void ws_zeroize(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        explicit_bzero(ptr, len);
    }
}

int ws_str_copy(char *dst, size_t cap, const char *src) {
    size_t len;

    if (dst == NULL || cap == 0) {
        return -1;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return -1;
    }
    len = strlen(src);
    if (len >= cap) {
        memcpy(dst, src, cap - 1);
        dst[cap - 1] = '\0';
        return -1;
    }
    memcpy(dst, src, len + 1);
    return 0;
}

int ws_str_copyn(char *dst, size_t cap, const char *src, size_t len) {
    if (dst == NULL || cap == 0) {
        return -1;
    }
    dst[0] = '\0';
    if (src == NULL || len >= cap || memchr(src, '\0', len) != NULL) {
        return -1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return 0;
}

void ws_str_ascii_lower(char *s) {
    if (s == NULL) {
        return;
    }
    for (; *s != '\0'; s++) {
        if (*s >= 'A' && *s <= 'Z') {
            *s = (char)(*s - 'A' + 'a');
        }
    }
}

bool ws_str_has_suffix(const char *s, const char *suffix) {
    size_t ls, lx;

    if (s == NULL || suffix == NULL) {
        return false;
    }
    ls = strlen(s);
    lx = strlen(suffix);
    return lx <= ls && memcmp(s + ls - lx, suffix, lx) == 0;
}

/* ================================================================== errors */

int ws_err_set(char *err, size_t err_cap, const char *fmt, ...) {
    va_list ap;

    if (err == NULL || err_cap == 0) {
        return WS_ERR;
    }
    va_start(ap, fmt);
    if (vsnprintf(err, err_cap, fmt, ap) < 0) {
        err[0] = '\0';
    }
    va_end(ap);
    return WS_ERR;
}

int ws_err_prefix(char *err, size_t err_cap, const char *fmt, ...) {
    char old[WS_ERR_MAX * 2];
    va_list ap;
    int n;

    if (err == NULL || err_cap == 0) {
        return WS_ERR;
    }
    (void)ws_str_copy(old, sizeof old, err);
    va_start(ap, fmt);
    n = vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    if (n < 0) {
        err[0] = '\0';
        n = 0;
    }
    if (old[0] != '\0' && (size_t)n < err_cap) {
        size_t used = (size_t)n;
        const char *sep = used > 0 ? ": " : "";
        size_t seplen = strlen(sep);

        if (used + seplen < err_cap) {
            memcpy(err + used, sep, seplen + 1);
            (void)ws_str_copy(err + used + seplen, err_cap - used - seplen, old);
        }
    }
    return WS_ERR;
}

const char *ws_strerror(int errnum, char *buf, size_t cap) {
    if (buf == NULL || cap == 0) {
        return "";
    }
#if defined(__GLIBC__) && defined(_GNU_SOURCE)
    {
        const char *s = strerror_r(errnum, buf, cap);

        if (s != buf) {
            (void)ws_str_copy(buf, cap, s);
        }
    }
#else
    if (strerror_r(errnum, buf, cap) != 0) {
        (void)snprintf(buf, cap, "errno %d", errnum);
    }
#endif
    return buf;
}

/* ================================================================== buffer */

static size_t buf_limit(const ws_buf_t *b) {
    if (b->max_cap == 0) {
        return WS_BUF_DEFAULT_MAX;
    }
    return b->max_cap > WS_BUF_HARD_MAX ? WS_BUF_HARD_MAX : b->max_cap;
}

void ws_buf_init(ws_buf_t *b, size_t max_cap) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->max_cap = max_cap;
    b->oom = false;
    b->secret = false;
    b->max_cap = buf_limit(b);
}

void ws_buf_init_secret(ws_buf_t *b, size_t max_cap) {
    ws_buf_init(b, max_cap);
    b->secret = true;
}

static void buf_release(ws_buf_t *b, bool wipe) {
    if (b->data != NULL) {
        if (wipe) {
            ws_zeroize(b->data, b->cap);
        }
        free(b->data);
    }
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

void ws_buf_free(ws_buf_t *b) {
    if (b != NULL) {
        buf_release(b, b->secret);
    }
}

void ws_buf_free_zero(ws_buf_t *b) {
    if (b != NULL) {
        buf_release(b, true);
    }
}

void ws_buf_reset(ws_buf_t *b) {
    if (b->data != NULL) {
        if (b->secret) {
            ws_zeroize(b->data, b->cap);
        }
        b->data[0] = '\0';
    }
    b->len = 0;
    b->oom = false;
}

int ws_buf_reserve(ws_buf_t *b, size_t extra) {
    size_t limit = buf_limit(b);
    size_t need, ncap;
    char *p;

    if (b->oom) {
        return -1;
    }
    if (b->len > limit || extra > limit - b->len) {
        b->oom = true;
        return -1;
    }
    need = b->len + extra + 1; /* <= WS_BUF_HARD_MAX + 1: cannot overflow */
    if (b->data != NULL && need <= b->cap) {
        return 0;
    }
    ncap = b->cap < 64 ? 64 : b->cap;
    while (ncap < need) {
        ncap *= 2; /* stays below 2 * (WS_BUF_HARD_MAX + 1) */
    }
    if (ncap > limit + 1) {
        ncap = limit + 1;
    }
    if (b->secret) {
        /* realloc may move the block and leave the old copy behind. */
        p = malloc(ncap);
        if (p == NULL) {
            b->oom = true;
            return -1;
        }
        if (b->data != NULL) {
            memcpy(p, b->data, b->len);
            ws_zeroize(b->data, b->cap);
            free(b->data);
        }
    } else {
        p = realloc(b->data, ncap);
        if (p == NULL) {
            b->oom = true;
            return -1;
        }
    }
    p[b->len] = '\0';
    b->data = p;
    b->cap = ncap;
    return 0;
}

int ws_buf_append(ws_buf_t *b, const void *data, size_t len) {
    if (ws_buf_reserve(b, len) != 0) {
        return -1;
    }
    if (len > 0) {
        if (data == NULL) {
            b->oom = true;
            return -1;
        }
        memcpy(b->data + b->len, data, len);
        b->len += len;
        b->data[b->len] = '\0';
    }
    return 0;
}

int ws_buf_append_str(ws_buf_t *b, const char *s) {
    return ws_buf_append(b, s, s == NULL ? 0 : strlen(s));
}

int ws_buf_append_char(ws_buf_t *b, char c) {
    return ws_buf_append(b, &c, 1);
}

int ws_buf_vappendf(ws_buf_t *b, const char *fmt, va_list ap) {
    va_list ap2;
    int n;

    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0, fmt, ap2);
    va_end(ap2);
    if (n < 0) {
        b->oom = true;
        return -1;
    }
    if (ws_buf_reserve(b, (size_t)n) != 0) {
        return -1;
    }
    if (vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap) != n) {
        b->data[b->len] = '\0';
        b->oom = true;
        return -1;
    }
    b->len += (size_t)n;
    return 0;
}

int ws_buf_appendf(ws_buf_t *b, const char *fmt, ...) {
    va_list ap;
    int rc;

    va_start(ap, fmt);
    rc = ws_buf_vappendf(b, fmt, ap);
    va_end(ap);
    return rc;
}

/*
 * Whether Go's %q escapes this non-ASCII code point (strconv.IsPrint is
 * false). The full answer needs the Unicode tables; this covers the control,
 * space, format, private-use and non-character ranges, which is everything
 * that is invisible or changes the layout of a terminal line.
 */
static bool quote_must_escape(uint32_t cp) {
    return (cp >= 0x80 && cp <= 0xa0) || cp == 0xad || cp == 0x061c || cp == 0x1680 || cp == 0x180e ||
           (cp >= 0x2000 && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x202f) || (cp >= 0x205f && cp <= 0x206f) ||
           cp == 0x3000 || (cp >= 0xe000 && cp <= 0xf8ff) || cp == 0xfeff || (cp >= 0xfff9 && cp <= 0xfffb) ||
           (cp & 0xfffe) == 0xfffe || (cp >= 0xfdd0 && cp <= 0xfdef) || (cp >= 0xe0000 && cp <= 0xe0fff) ||
           cp >= 0xf0000;
}

int ws_buf_append_quoted(ws_buf_t *b, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0;

    (void)ws_buf_append_char(b, '"');
    while (i < len && !b->oom) {
        unsigned char c = (unsigned char)s[i];
        size_t n = 1;
        const char *named = NULL;

        if (c >= 0x80) {
            uint32_t cp = 0;

            n = ws_utf8_decode(s + i, len - i, &cp);
            if (n == 0) {
                char esc[4] = {'\\', 'x', hex[c >> 4], hex[c & 0x0f]};

                (void)ws_buf_append(b, esc, sizeof esc);
                i++;
                continue;
            }
            if (quote_must_escape(cp)) {
                (void)ws_buf_appendf(b, cp < 0x10000 ? "\\u%04x" : "\\U%08x", (unsigned)cp);
            } else {
                (void)ws_buf_append(b, s + i, n);
            }
            i += n;
            continue;
        }
        switch (c) {
        case '"':
            named = "\\\"";
            break;
        case '\\':
            named = "\\\\";
            break;
        case '\a':
            named = "\\a";
            break;
        case '\b':
            named = "\\b";
            break;
        case '\f':
            named = "\\f";
            break;
        case '\n':
            named = "\\n";
            break;
        case '\r':
            named = "\\r";
            break;
        case '\t':
            named = "\\t";
            break;
        case '\v':
            named = "\\v";
            break;
        default:
            break;
        }
        if (named != NULL) {
            (void)ws_buf_append_str(b, named);
        } else if (c < 0x20 || c == 0x7f) {
            char esc[4] = {'\\', 'x', hex[c >> 4], hex[c & 0x0f]};

            (void)ws_buf_append(b, esc, sizeof esc);
        } else {
            (void)ws_buf_append_char(b, (char)c);
        }
        i += n;
    }
    (void)ws_buf_append_char(b, '"');
    return b->oom ? -1 : 0;
}

const char *ws_buf_cstr(const ws_buf_t *b) {
    return (b == NULL || b->data == NULL) ? "" : b->data;
}

char *ws_buf_steal(ws_buf_t *b, size_t *len_out) {
    char *p;

    if (len_out != NULL) {
        *len_out = 0;
    }
    if (b->oom || ws_buf_reserve(b, 0) != 0) {
        return NULL;
    }
    p = b->data;
    if (len_out != NULL) {
        *len_out = b->len;
    }
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return p;
}

/* =================================================================== UTF-8 */

size_t ws_utf8_decode(const char *s, size_t len, uint32_t *cp_out) {
    const unsigned char *u = (const unsigned char *)s;
    uint32_t cp;
    size_t n, i;

    if (s == NULL || len == 0) {
        return 0;
    }
    if (u[0] < 0x80) {
        cp = u[0];
        n = 1;
    } else if (u[0] >= 0xc2 && u[0] <= 0xdf) {
        cp = u[0] & 0x1fu;
        n = 2;
    } else if (u[0] >= 0xe0 && u[0] <= 0xef) {
        cp = u[0] & 0x0fu;
        n = 3;
    } else if (u[0] >= 0xf0 && u[0] <= 0xf4) {
        cp = u[0] & 0x07u;
        n = 4;
    } else {
        return 0; /* continuation byte, overlong 0xc0/0xc1, or > U+10FFFF */
    }
    if (n > len) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        if ((u[i] & 0xc0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (u[i] & 0x3fu);
    }
    if (n == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) {
        return 0;
    }
    if (n == 4 && (cp < 0x10000 || cp > 0x10ffff)) {
        return 0;
    }
    if (cp_out != NULL) {
        *cp_out = cp;
    }
    return n;
}

size_t ws_utf8_encode(uint32_t cp, char out[4]) {
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xc0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        if (cp >= 0xd800 && cp <= 0xdfff) {
            return 0;
        }
        out[0] = (char)(0xe0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    if (cp <= 0x10ffff) {
        out[0] = (char)(0xf0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[3] = (char)(0x80 | (cp & 0x3f));
        return 4;
    }
    return 0;
}

bool ws_utf8_valid(const char *s, size_t len) {
    size_t i = 0;

    while (i < len) {
        size_t n = ws_utf8_decode(s + i, len - i, NULL);

        if (n == 0) {
            return false;
        }
        i += n;
    }
    return true;
}

/* ======================================================== text and numbers */

/* Go's unicode.IsSpace. */
static bool is_unicode_space(uint32_t cp) {
    switch (cp) {
    case '\t':
    case '\n':
    case '\v':
    case '\f':
    case '\r':
    case ' ':
    case 0x85:
    case 0xa0:
    case 0x1680:
    case 0x2028:
    case 0x2029:
    case 0x202f:
    case 0x205f:
    case 0x3000:
        return true;
    default:
        return cp >= 0x2000 && cp <= 0x200a;
    }
}

const char *ws_trim_span(const char *s, size_t len, size_t *out_len) {
    size_t start = 0, end = len;

    if (s == NULL) {
        *out_len = 0;
        return "";
    }
    while (start < end) {
        unsigned char c = (unsigned char)s[start];
        uint32_t cp;
        size_t n;

        if (c < 0x80) { /* ASCII: no UTF-8 decoding needed */
            if (!is_unicode_space(c)) {
                break;
            }
            start++;
            continue;
        }
        n = ws_utf8_decode(s + start, end - start, &cp);
        if (n == 0 || !is_unicode_space(cp)) {
            break;
        }
        start += n;
    }
    while (end > start) {
        /* Find the start of the last character: at most 3 continuation bytes back. */
        unsigned char c = (unsigned char)s[end - 1];
        size_t back = 1;
        uint32_t cp;
        size_t n;

        if (c < 0x80) {
            if (!is_unicode_space(c)) {
                break;
            }
            end--;
            continue;
        }
        while (back < 4 && back < end - start && (((unsigned char)s[end - back]) & 0xc0) == 0x80) {
            back++;
        }
        n = ws_utf8_decode(s + end - back, back, &cp);
        if (n != back || !is_unicode_space(cp)) {
            break;
        }
        end -= back;
    }
    *out_len = end - start;
    return s + start;
}

char *ws_trim_whitespace(char *s) {
    size_t len;
    const char *start;

    if (s == NULL) {
        return NULL;
    }
    start = ws_trim_span(s, strlen(s), &len);
    if (start != s) {
        memmove(s, start, len);
    }
    s[len] = '\0';
    return s;
}

int ws_parse_i64(const char *s, size_t len, int64_t *out) {
    size_t i = 0;
    bool neg = false;
    uint64_t acc = 0;
    const uint64_t limit_pos = (uint64_t)INT64_MAX;
    const uint64_t limit_neg = (uint64_t)INT64_MAX + 1u;

    if (s == NULL || len == 0) {
        return -1;
    }
    if (s[0] == '+' || s[0] == '-') {
        neg = s[0] == '-';
        i = 1;
    }
    if (i == len) {
        return -1;
    }
    for (; i < len; i++) {
        uint64_t d;

        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        d = (uint64_t)(s[i] - '0');
        if (acc > (limit_neg - d) / 10) {
            return -1;
        }
        acc = acc * 10 + d;
    }
    if (neg) {
        if (acc > limit_neg) {
            return -1;
        }
        *out = acc == limit_neg ? INT64_MIN : -(int64_t)acc;
    } else {
        if (acc > limit_pos) {
            return -1;
        }
        *out = (int64_t)acc;
    }
    return 0;
}

int ws_parse_u16(const char *s, size_t len, uint16_t *out) {
    uint32_t acc = 0;
    size_t i;

    if (s == NULL || len == 0) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        acc = acc * 10 + (uint32_t)(s[i] - '0');
        if (acc > 65535) {
            return -1;
        }
    }
    *out = (uint16_t)acc;
    return 0;
}

static int fmt_result(int n, size_t cap) {
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

int ws_human_bytes(int64_t n, char *buf, size_t cap) {
    const int64_t unit = 1024;
    int64_t div = unit, m;
    int exp = 0;

    if (buf == NULL || cap == 0) {
        return -1;
    }
    if (n < unit) {
        return fmt_result(snprintf(buf, cap, "%lld B", (long long)n), cap);
    }
    for (m = n / unit; m >= unit; m /= unit) {
        div *= unit;
        exp++;
    }
    return fmt_result(snprintf(buf, cap, "%.1f %ciB", (double)n / (double)div, "KMGTPE"[exp]), cap);
}

int ws_duration_format_sec(int64_t seconds, char *buf, size_t cap) {
    const char *sign = "";
    uint64_t s, h, m;

    if (buf == NULL || cap == 0) {
        return -1;
    }
    if (seconds < 0) {
        sign = "-";
        s = (uint64_t)(-(seconds + 1)) + 1u;
    } else {
        s = (uint64_t)seconds;
    }
    h = s / 3600;
    m = (s % 3600) / 60;
    s %= 60;
    if (h > 0) {
        return fmt_result(snprintf(buf, cap, "%s%lluh%llum%llus", sign, (unsigned long long)h, (unsigned long long)m,
                                   (unsigned long long)s),
                          cap);
    }
    if (m > 0) {
        return fmt_result(snprintf(buf, cap, "%s%llum%llus", sign, (unsigned long long)m, (unsigned long long)s), cap);
    }
    return fmt_result(snprintf(buf, cap, "%s%llus", sign, (unsigned long long)s), cap);
}

/* ============================================================ IP addresses */

static const uint8_t v4_mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Go: netip.parseIPv4Fields. */
static int parse_ipv4_fields(const char *s, size_t len, uint8_t out[4]) {
    unsigned val = 0;
    size_t digits = 0, i;
    int field = 0;

    for (i = 0; i < len; i++) {
        char c = s[i];

        if (c >= '0' && c <= '9') {
            if (digits == 1 && val == 0) {
                return -1; /* leading zero */
            }
            val = val * 10 + (unsigned)(c - '0');
            digits++;
            if (val > 255) {
                return -1;
            }
        } else if (c == '.') {
            if (digits == 0 || field == 3) {
                return -1;
            }
            out[field++] = (uint8_t)val;
            val = 0;
            digits = 0;
        } else {
            return -1;
        }
    }
    if (digits == 0 || field != 3) {
        return -1;
    }
    out[3] = (uint8_t)val;
    return 0;
}

/* Go: netip.parseIPv6, without zone support. */
static int parse_ipv6(const char *s, size_t len, uint8_t out[16]) {
    uint8_t ip[16] = {0};
    int ellipsis = -1;
    int i = 0; /* bytes of ip filled */
    size_t p = 0;

    if (len >= 2 && s[0] == ':' && s[1] == ':') {
        ellipsis = 0;
        p = 2;
        if (p == len) {
            memset(out, 0, 16);
            return 0;
        }
    }
    while (i < 16) {
        size_t off = 0;
        uint32_t acc = 0;

        for (; p + off < len; off++) {
            int d = hex_val(s[p + off]);

            if (d < 0) {
                break;
            }
            if (off > 3) {
                return -1; /* more than 4 digits in a group */
            }
            acc = (acc << 4) | (uint32_t)d;
        }
        if (off == 0) {
            return -1;
        }
        if (p + off < len && s[p + off] == '.') {
            /* Embedded IPv4 replaces the final two groups. */
            if ((ellipsis < 0 && i != 12) || i + 4 > 16) {
                return -1;
            }
            if (parse_ipv4_fields(s + p, len - p, ip + i) != 0) {
                return -1;
            }
            p = len;
            i += 4;
            break;
        }
        ip[i] = (uint8_t)(acc >> 8);
        ip[i + 1] = (uint8_t)(acc & 0xff);
        i += 2;
        p += off;
        if (p == len) {
            break;
        }
        if (s[p] != ':' || p + 1 == len) {
            return -1;
        }
        p++;
        if (s[p] == ':') {
            if (ellipsis >= 0) {
                return -1; /* second "::" */
            }
            ellipsis = i;
            p++;
            if (p == len) {
                break;
            }
        }
    }
    if (p != len) {
        return -1; /* trailing garbage */
    }
    if (i < 16) {
        int n = 16 - i, j;

        if (ellipsis < 0) {
            return -1; /* too short */
        }
        for (j = i - 1; j >= ellipsis; j--) {
            ip[j + n] = ip[j];
        }
        memset(ip + ellipsis, 0, (size_t)n);
    } else if (ellipsis >= 0) {
        return -1; /* "::" must stand for at least one group */
    }
    memcpy(out, ip, 16);
    return 0;
}

/* Parses without unmapping, so callers can still tell "[::ffff:1.2.3.4]" from "1.2.3.4". */
static int ip_parse_raw(const char *s, size_t len, ws_ip_t *out) {
    size_t i;

    memset(out, 0, sizeof *out);
    if (s == NULL) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (s[i] == '.') {
            if (parse_ipv4_fields(s, len, out->addr.v4) != 0) {
                break;
            }
            out->family = AF_INET;
            return 0;
        }
        if (s[i] == ':') {
            if (parse_ipv6(s, len, out->addr.v6) != 0) {
                break;
            }
            out->family = AF_INET6;
            return 0;
        }
        if (s[i] == '%') {
            break; /* zones are not supported */
        }
    }
    memset(out, 0, sizeof *out);
    return -1;
}

void ws_ip_unmap(ws_ip_t *ip) {
    if (ip != NULL && ip->family == AF_INET6 && memcmp(ip->addr.v6, v4_mapped_prefix, 12) == 0) {
        uint8_t v4[4];

        memcpy(v4, ip->addr.v6 + 12, 4);
        memset(ip, 0, sizeof *ip);
        ip->family = AF_INET;
        memcpy(ip->addr.v4, v4, 4);
    }
}

int ws_ip_parsen(const char *s, size_t len, ws_ip_t *out) {
    if (ip_parse_raw(s, len, out) != 0) {
        return -1;
    }
    ws_ip_unmap(out);
    return 0;
}

int ws_ip_parse(const char *s, ws_ip_t *out) {
    return ws_ip_parsen(s, s == NULL ? 0 : strlen(s), out);
}

ws_ip_t ws_ip_from_v4(const uint8_t b[4]) {
    ws_ip_t ip;

    memset(&ip, 0, sizeof ip);
    ip.family = AF_INET;
    memcpy(ip.addr.v4, b, 4);
    return ip;
}

ws_ip_t ws_ip_from_v6(const uint8_t b[16]) {
    ws_ip_t ip;

    memset(&ip, 0, sizeof ip);
    ip.family = AF_INET6;
    memcpy(ip.addr.v6, b, 16);
    ws_ip_unmap(&ip);
    return ip;
}

bool ws_ip_is_valid(const ws_ip_t *ip) {
    return ip != NULL && (ip->family == AF_INET || ip->family == AF_INET6);
}

bool ws_ip_is_v4(const ws_ip_t *ip) {
    return ip != NULL && ip->family == AF_INET;
}

bool ws_ip_is_v6(const ws_ip_t *ip) {
    return ip != NULL && ip->family == AF_INET6;
}

/* A copy in canonical form, so the predicates treat ::ffff:a.b.c.d as IPv4. */
static ws_ip_t ip_canonical(const ws_ip_t *ip) {
    ws_ip_t c;

    memset(&c, 0, sizeof c);
    if (ip != NULL) {
        c = *ip;
        ws_ip_unmap(&c);
    }
    return c;
}

bool ws_ip_is_unspecified(const ws_ip_t *ip) {
    static const uint8_t zero[16] = {0};
    ws_ip_t c = ip_canonical(ip);

    if (c.family == AF_INET) {
        return memcmp(c.addr.v4, zero, 4) == 0;
    }
    return c.family == AF_INET6 && memcmp(c.addr.v6, zero, 16) == 0;
}

bool ws_ip_is_loopback(const ws_ip_t *ip) {
    static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    ws_ip_t c = ip_canonical(ip);

    if (c.family == AF_INET) {
        return c.addr.v4[0] == 127;
    }
    return c.family == AF_INET6 && memcmp(c.addr.v6, lo6, 16) == 0;
}

bool ws_ip_is_link_local(const ws_ip_t *ip) {
    ws_ip_t c = ip_canonical(ip);

    if (c.family == AF_INET) {
        return c.addr.v4[0] == 169 && c.addr.v4[1] == 254;
    }
    return c.family == AF_INET6 && c.addr.v6[0] == 0xfe && (c.addr.v6[1] & 0xc0) == 0x80;
}

bool ws_ip_is_multicast(const ws_ip_t *ip) {
    ws_ip_t c = ip_canonical(ip);

    if (c.family == AF_INET) {
        return (c.addr.v4[0] & 0xf0) == 0xe0;
    }
    return c.family == AF_INET6 && c.addr.v6[0] == 0xff;
}

bool ws_ip_equal(const ws_ip_t *a, const ws_ip_t *b) {
    if (a == NULL || b == NULL || a->family != b->family) {
        return false;
    }
    if (a->family == AF_INET) {
        return memcmp(a->addr.v4, b->addr.v4, 4) == 0;
    }
    if (a->family == AF_INET6) {
        return memcmp(a->addr.v6, b->addr.v6, 16) == 0;
    }
    return true; /* both invalid */
}

int ws_ip_bit_len(const ws_ip_t *ip) {
    if (ip == NULL) {
        return 0;
    }
    return ip->family == AF_INET ? 32 : ip->family == AF_INET6 ? 128 : 0;
}

/*
 * Manual decimal / hex writers for the formatters below. Each writes into a
 * buffer the caller has sized for the worst case and returns the number of
 * bytes written; none adds a NUL. They replace snprintf on these paths.
 */
static size_t put_dec_u8(char *p, unsigned v) {
    if (v >= 100) {
        p[0] = (char)('0' + v / 100);
        p[1] = (char)('0' + v / 10 % 10);
        p[2] = (char)('0' + v % 10);
        return 3;
    }
    if (v >= 10) {
        p[0] = (char)('0' + v / 10);
        p[1] = (char)('0' + v % 10);
        return 2;
    }
    p[0] = (char)('0' + v);
    return 1;
}

static size_t put_dec_u32(char *p, uint32_t v) {
    char t[10];
    size_t n = 0, i;

    do {
        t[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    for (i = 0; i < n; i++) {
        p[i] = t[n - 1 - i];
    }
    return n;
}

/* Exactly `width` decimal digits, zero-padded (v < 10^width). */
static void put_dec_fixed(char *p, uint32_t v, size_t width) {
    while (width > 0) {
        p[--width] = (char)('0' + v % 10);
        v /= 10;
    }
}

/* Lowercase hex without leading zeros, like "%x" of a 16-bit value. */
static size_t put_hex16(char *p, unsigned v) {
    static const char hex[] = "0123456789abcdef";
    size_t n = v >= 0x1000 ? 4 : v >= 0x100 ? 3 : v >= 0x10 ? 2 : 1, i;

    for (i = n; i > 0; i--) {
        p[i - 1] = hex[v & 0x0f];
        v >>= 4;
    }
    return n;
}

static size_t put_dotted_quad(char *p, const uint8_t *a) {
    size_t n = put_dec_u8(p, a[0]);

    p[n++] = '.';
    n += put_dec_u8(p + n, a[1]);
    p[n++] = '.';
    n += put_dec_u8(p + n, a[2]);
    p[n++] = '.';
    n += put_dec_u8(p + n, a[3]);
    return n;
}

/*
 * Copies src[0..n) into buf with ws_str_copy semantics: on truncation the
 * longest prefix that fits is kept and -1 is returned.
 */
static int copy_out(char *buf, size_t cap, const char *src, size_t n) {
    if (n >= cap) {
        memcpy(buf, src, cap - 1);
        buf[cap - 1] = '\0';
        return -1;
    }
    memcpy(buf, src, n);
    buf[n] = '\0';
    return 0;
}

/* Text form of a valid ip into p (room for WS_IP_STR_MAX). Returns its length; no NUL. */
static size_t ip_format_raw(const ws_ip_t *ip, char *p) {
    unsigned groups[8];
    int best_start = -1, best_len = 0, i;
    size_t n = 0;

    if (ip->family == AF_INET) {
        return put_dotted_quad(p, ip->addr.v4);
    }
    if (memcmp(ip->addr.v6, v4_mapped_prefix, 12) == 0) {
        memcpy(p, "::ffff:", 7);
        return 7 + put_dotted_quad(p + 7, ip->addr.v6 + 12);
    }
    for (i = 0; i < 8; i++) {
        groups[i] = ((unsigned)ip->addr.v6[2 * i] << 8) | ip->addr.v6[2 * i + 1];
    }
    /* Longest run of zero groups, at least two long, first one wins. */
    i = 0;
    while (i < 8) {
        int j = i;

        while (j < 8 && groups[j] == 0) {
            j++;
        }
        if (j - i >= 2 && j - i > best_len) {
            best_start = i;
            best_len = j - i;
        }
        i = j > i ? j : i + 1;
    }
    i = 0;
    while (i < 8) {
        if (i == best_start) {
            p[n++] = ':';
            p[n++] = ':';
            i += best_len;
            continue;
        }
        if (i > 0 && i != best_start + best_len) {
            p[n++] = ':';
        }
        n += put_hex16(p + n, groups[i]);
        i++;
    }
    return n;
}

int ws_ip_format(const ws_ip_t *ip, char *buf, size_t cap) {
    char tmp[WS_IP_STR_MAX];

    if (buf == NULL || cap == 0) {
        return -1;
    }
    if (!ws_ip_is_valid(ip)) {
        (void)ws_str_copy(buf, cap, "invalid IP");
        return -1;
    }
    if (cap >= WS_IP_STR_MAX) {
        buf[ip_format_raw(ip, buf)] = '\0';
        return 0;
    }
    return copy_out(buf, cap, tmp, ip_format_raw(ip, tmp));
}

int ws_endpoint_parsen(const char *s, size_t len, ws_endpoint_t *out) {
    size_t colon, ip_off = 0, ip_len;
    bool bracketed;
    ws_ip_t ip;
    uint16_t port;

    memset(out, 0, sizeof *out);
    if (s == NULL || len == 0) {
        return -1;
    }
    colon = len;
    while (colon > 0 && s[colon - 1] != ':') {
        colon--;
    }
    if (colon == 0) {
        return -1; /* not an ip:port */
    }
    colon--; /* index of the last ':' */
    ip_len = colon;
    if (ip_len == 0 || colon + 1 == len) {
        return -1; /* no IP or no port */
    }
    bracketed = s[0] == '[';
    if (bracketed) {
        if (ip_len < 2 || s[ip_len - 1] != ']') {
            return -1;
        }
        ip_off = 1;
        ip_len -= 2;
    }
    if (ws_parse_u16(s + colon + 1, len - colon - 1, &port) != 0) {
        return -1;
    }
    if (ip_parse_raw(s + ip_off, ip_len, &ip) != 0) {
        return -1;
    }
    /* Brackets are required for IPv6 and not allowed for IPv4. */
    if (bracketed != (ip.family == AF_INET6)) {
        return -1;
    }
    ws_ip_unmap(&ip);
    out->ip = ip;
    out->port = port;
    return 0;
}

int ws_endpoint_parse(const char *s, ws_endpoint_t *out) {
    return ws_endpoint_parsen(s, s == NULL ? 0 : strlen(s), out);
}

int ws_endpoint_format(const ws_endpoint_t *ep, char *buf, size_t cap) {
    char tmp[WS_ENDPOINT_STR_MAX];
    char *p;
    size_t n = 0;

    if (buf == NULL || cap == 0) {
        return -1;
    }
    if (ep == NULL || !ws_ip_is_valid(&ep->ip)) {
        (void)ws_str_copy(buf, cap, "invalid AddrPort");
        return -1;
    }
    p = cap >= WS_ENDPOINT_STR_MAX ? buf : tmp;
    if (ep->ip.family == AF_INET6) {
        p[n++] = '[';
        n += ip_format_raw(&ep->ip, p + n);
        p[n++] = ']';
    } else {
        n = ip_format_raw(&ep->ip, p);
    }
    p[n++] = ':';
    n += put_dec_u32(p + n, ep->port);
    if (p == buf) {
        buf[n] = '\0';
        return 0;
    }
    return copy_out(buf, cap, tmp, n);
}

bool ws_endpoint_equal(const ws_endpoint_t *a, const ws_endpoint_t *b) {
    return a != NULL && b != NULL && a->port == b->port && ws_ip_equal(&a->ip, &b->ip);
}

int ws_endpoint_to_sockaddr(const ws_endpoint_t *ep, struct sockaddr_storage *ss, socklen_t *len) {
    if (ep == NULL || ss == NULL || len == NULL) {
        return -1;
    }
    memset(ss, 0, sizeof *ss);
    if (ep->ip.family == AF_INET) {
        struct sockaddr_in sin;

        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(ep->port);
        memcpy(&sin.sin_addr, ep->ip.addr.v4, 4);
        memcpy(ss, &sin, sizeof sin);
        *len = (socklen_t)sizeof sin;
        return 0;
    }
    if (ep->ip.family == AF_INET6) {
        struct sockaddr_in6 sin6;

        memset(&sin6, 0, sizeof sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(ep->port);
        memcpy(&sin6.sin6_addr, ep->ip.addr.v6, 16);
        memcpy(ss, &sin6, sizeof sin6);
        *len = (socklen_t)sizeof sin6;
        return 0;
    }
    *len = 0;
    return -1;
}

int ws_endpoint_from_sockaddr(const struct sockaddr *sa, socklen_t len, ws_endpoint_t *out) {
    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    /* sa_family must lie inside the len bytes the kernel filled in before it is read. */
    if (sa == NULL || len < (socklen_t)(offsetof(struct sockaddr, sa_family) + sizeof(sa_family_t))) {
        return -1;
    }
    if (sa->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin;

        memcpy(&sin, sa, sizeof sin);
        out->ip.family = AF_INET;
        memcpy(out->ip.addr.v4, &sin.sin_addr, 4);
        out->port = ntohs(sin.sin_port);
        return 0;
    }
    if (sa->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;

        memcpy(&sin6, sa, sizeof sin6);
        out->ip.family = AF_INET6;
        memcpy(out->ip.addr.v6, &sin6.sin6_addr, 16);
        ws_ip_unmap(&out->ip);
        out->port = ntohs(sin6.sin6_port);
        return 0;
    }
    return -1;
}

/* ================================================================== base64 */

static const char b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char b64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t ws_b64_encoded_len(size_t n, ws_b64_variant_t variant) {
    if (n > (SIZE_MAX - 4) / 4 * 3) {
        return SIZE_MAX; /* cannot be represented; no buffer is that large */
    }
    if (variant == WS_B64_STD) {
        return (n + 2) / 3 * 4;
    }
    return n / 3 * 4 + (n % 3 == 0 ? 0 : n % 3 + 1);
}

size_t ws_b64_decoded_max(size_t n) {
    return n / 4 * 3 + 3;
}

int ws_b64_encode(const uint8_t *in, size_t in_len, ws_b64_variant_t variant, char *out, size_t out_cap) {
    const char *alphabet = variant == WS_B64_URL_RAW ? b64_url : b64_std;
    size_t need = ws_b64_encoded_len(in_len, variant);
    size_t i = 0, o = 0;

    if (out == NULL || out_cap == 0) {
        return -1;
    }
    out[0] = '\0';
    if (need >= out_cap || (in == NULL && in_len > 0)) {
        return -1;
    }
    while (in_len - i >= 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];

        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        out[o++] = alphabet[(v >> 6) & 63];
        out[o++] = alphabet[v & 63];
        i += 3;
    }
    if (in_len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;

        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        if (variant == WS_B64_STD) {
            out[o++] = '=';
            out[o++] = '=';
        }
    } else if (in_len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);

        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        out[o++] = alphabet[(v >> 6) & 63];
        if (variant == WS_B64_STD) {
            out[o++] = '=';
        }
    }
    out[o] = '\0';
    return 0;
}

/*
 * Decoding tables: the 6-bit value of an alphabet byte, -1 (bit 7 set) for
 * every other byte. One lookup per character and one bit-7 test per quartet.
 */
static const int8_t b64_dec_std[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1
};

static const int8_t b64_dec_url[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63,
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1
};

int ws_b64_decode(const char *in, size_t in_len, ws_b64_variant_t variant, uint8_t *out, size_t out_cap,
                  size_t *out_len) {
    const int8_t *lut = variant == WS_B64_URL_RAW ? b64_dec_url : b64_dec_std;
    const unsigned char *u = (const unsigned char *)in;
    size_t n = in_len, need, i, o = 0, rem;

    if (out_len != NULL) {
        *out_len = 0;
    }
    if ((in == NULL && in_len > 0) || (out == NULL && out_cap > 0)) {
        return -1;
    }
    if (variant == WS_B64_STD) {
        if (n % 4 != 0) {
            goto fail;
        }
        if (n > 0 && in[n - 1] == '=') {
            n--;
            if (in[n - 1] == '=') {
                n--;
            }
        }
    }
    rem = n % 4;
    if (rem == 1) {
        goto fail;
    }
    need = n / 4 * 3 + (rem == 0 ? 0 : rem - 1);
    if (need > out_cap) {
        goto fail;
    }
    for (i = 0; i + 4 <= n; i += 4) {
        uint32_t a = (uint8_t)lut[u[i]], b = (uint8_t)lut[u[i + 1]];
        uint32_t c = (uint8_t)lut[u[i + 2]], d = (uint8_t)lut[u[i + 3]];
        uint32_t v;

        if (((a | b | c | d) & 0x80) != 0) {
            goto fail;
        }
        v = (a << 18) | (b << 12) | (c << 6) | d;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)((v >> 8) & 0xff);
        out[o++] = (uint8_t)(v & 0xff);
    }
    if (rem == 2) {
        uint32_t a = (uint8_t)lut[u[i]], b = (uint8_t)lut[u[i + 1]];

        if (((a | b) & 0x80) != 0 || (b & 0x0f) != 0) {
            goto fail;
        }
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
    } else if (rem == 3) {
        uint32_t a = (uint8_t)lut[u[i]], b = (uint8_t)lut[u[i + 1]], c = (uint8_t)lut[u[i + 2]];

        if (((a | b | c) & 0x80) != 0 || (c & 0x03) != 0) {
            goto fail;
        }
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)(((b & 0x0f) << 4) | (c >> 2));
    }
    if (out_len != NULL) {
        *out_len = o;
    }
    return 0;

fail:
    ws_zeroize(out, out_cap);
    return -1;
}

int ws_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    return ws_b64_decode(in, in_len, WS_B64_URL_RAW, out, out_cap, out_len);
}

/* ==================================================================== time */

#define NSEC_PER_SEC 1000000000LL
#define SEC_PER_DAY 86400LL
#define RFC3339_MIN_SEC (-62167219200LL) /* 0000-01-01T00:00:00Z */
#define RFC3339_MAX_SEC 253402300799LL   /* 9999-12-31T23:59:59Z */

int64_t ws_time_now_ns(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * NSEC_PER_SEC + (int64_t)ts.tv_nsec;
}

int64_t ws_wall_now_sec(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec;
}

int64_t ws_wall_now_ns(void) {
    struct timespec ts;
    int64_t ns;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    /* A clock outside the int64 nanosecond range saturates instead of overflowing. */
    if (__builtin_mul_overflow((int64_t)ts.tv_sec, NSEC_PER_SEC, &ns) ||
        __builtin_add_overflow(ns, (int64_t)ts.tv_nsec, &ns)) {
        return ts.tv_sec < 0 ? INT64_MIN : INT64_MAX;
    }
    return ns;
}

int64_t ws_deadline_after_ms(int64_t ms) {
    int64_t now = ws_time_now_ns();

    if (ms < 0) {
        ms = 0;
    }
    if (ms > (INT64_MAX - now) / 1000000) {
        return INT64_MAX;
    }
    return now + ms * 1000000;
}

int64_t ws_deadline_min(int64_t a, int64_t b) {
    if (a == 0) {
        return b;
    }
    if (b == 0) {
        return a;
    }
    return a < b ? a : b;
}

/* Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm). */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    int64_t era;
    unsigned yoe, doy, doe;

    y -= m <= 2 ? 1 : 0;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int64_t *y, unsigned *m, unsigned *d) {
    int64_t era;
    unsigned doe, yoe, doy, mp;

    z += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (unsigned)(z - era * 146097);
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int64_t)yoe + era * 400 + (*m <= 2 ? 1 : 0);
}

typedef struct civil_time {
    int year;
    unsigned month, day, hour, min, sec;
} civil_time_t;

static int civil_from_epoch(int64_t epoch_sec, civil_time_t *c) {
    int64_t days, rem, y;

    if (epoch_sec < RFC3339_MIN_SEC || epoch_sec > RFC3339_MAX_SEC) {
        return -1;
    }
    days = epoch_sec / SEC_PER_DAY;
    rem = epoch_sec % SEC_PER_DAY;
    if (rem < 0) {
        rem += SEC_PER_DAY;
        days--;
    }
    civil_from_days(days, &y, &c->month, &c->day);
    c->year = (int)y;
    c->hour = (unsigned)(rem / 3600);
    c->min = (unsigned)(rem % 3600 / 60);
    c->sec = (unsigned)(rem % 60);
    return 0;
}

int ws_time_format_rfc3339_ns(int64_t epoch_sec, int32_t nsec, char *buf, size_t cap) {
    char tmp[WS_RFC3339_MAX];
    civil_time_t c;
    size_t n = 19;

    if (buf == NULL || cap == 0) {
        return -1;
    }
    buf[0] = '\0';
    if (nsec < 0 || nsec > 999999999 || civil_from_epoch(epoch_sec, &c) != 0) {
        return -1;
    }
    /* "YYYY-MM-DDTHH:MM:SS"; civil_from_epoch bounds the year to 0000..9999. */
    put_dec_fixed(tmp, (uint32_t)c.year, 4);
    tmp[4] = '-';
    put_dec_fixed(tmp + 5, c.month, 2);
    tmp[7] = '-';
    put_dec_fixed(tmp + 8, c.day, 2);
    tmp[10] = 'T';
    put_dec_fixed(tmp + 11, c.hour, 2);
    tmp[13] = ':';
    put_dec_fixed(tmp + 14, c.min, 2);
    tmp[16] = ':';
    put_dec_fixed(tmp + 17, c.sec, 2);
    if (nsec != 0) {
        size_t flen = 9;

        tmp[n++] = '.';
        put_dec_fixed(tmp + n, (uint32_t)nsec, 9);
        while (tmp[n + flen - 1] == '0') {
            flen--; /* nsec != 0: at least one digit stays */
        }
        n += flen;
    }
    tmp[n++] = 'Z';
    return copy_out(buf, cap, tmp, n);
}

int ws_time_format_rfc3339(int64_t epoch_sec, char *buf, size_t cap) {
    return ws_time_format_rfc3339_ns(epoch_sec, 0, buf, cap);
}

int ws_time_format_rfc3339_now(char *buf, size_t cap) {
    struct timespec ts;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        if (buf != NULL && cap > 0) {
            buf[0] = '\0';
        }
        return -1;
    }
    return ws_time_format_rfc3339_ns((int64_t)ts.tv_sec, (int32_t)ts.tv_nsec, buf, cap);
}

int ws_time_format_compact_utc(int64_t epoch_sec, char *buf, size_t cap) {
    char tmp[WS_RFC3339_MAX];
    civil_time_t c;
    int n;

    if (buf == NULL || cap == 0) {
        return -1;
    }
    buf[0] = '\0';
    if (civil_from_epoch(epoch_sec, &c) != 0) {
        return -1;
    }
    n = snprintf(tmp, sizeof tmp, "%04d%02u%02uT%02u%02u%02uZ", c.year, c.month, c.day, c.hour, c.min, c.sec);
    if (n < 0 || (size_t)n >= sizeof tmp) {
        return -1;
    }
    return ws_str_copy(buf, cap, tmp);
}

/* Reads exactly `count` decimal digits. */
static int read_digits(const char **p, int count, unsigned *out) {
    unsigned v = 0;
    int i;

    for (i = 0; i < count; i++) {
        char c = (*p)[i];

        if (c < '0' || c > '9') {
            return -1;
        }
        v = v * 10 + (unsigned)(c - '0');
    }
    *p += count;
    *out = v;
    return 0;
}

static unsigned days_in_month(unsigned year, unsigned month) {
    static const unsigned dim[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};

    if (month == 2 && (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0))) {
        return 29;
    }
    return dim[month - 1];
}

int ws_time_parse_rfc3339_ns(const char *s, int64_t *epoch_sec_out, int32_t *nsec_out) {
    const char *p = s;
    unsigned year, month, day, hour, min, sec, off_h = 0, off_m = 0;
    int64_t nsec = 0, offset = 0, epoch;

    if (s == NULL || epoch_sec_out == NULL) {
        return -1;
    }
    /* Every read below stops at the terminating NUL, which is never a valid character. */
    if (read_digits(&p, 4, &year) != 0 || *p++ != '-' || read_digits(&p, 2, &month) != 0 || *p++ != '-' ||
        read_digits(&p, 2, &day) != 0 || *p++ != 'T' || read_digits(&p, 2, &hour) != 0 || *p++ != ':' ||
        read_digits(&p, 2, &min) != 0 || *p++ != ':' || read_digits(&p, 2, &sec) != 0) {
        return -1;
    }
    if (month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) || hour > 23 || min > 59 || sec > 59) {
        return -1;
    }
    if (*p == '.') {
        int digits = 0;

        p++;
        while (*p >= '0' && *p <= '9') {
            if (digits < 9) {
                nsec = nsec * 10 + (*p - '0');
            }
            digits++;
            p++;
        }
        if (digits == 0) {
            return -1;
        }
        for (; digits < 9; digits++) {
            nsec *= 10;
        }
    }
    if (*p == 'Z') {
        p++;
    } else if (*p == '+' || *p == '-') {
        bool neg = *p == '-';

        p++;
        if (read_digits(&p, 2, &off_h) != 0 || *p++ != ':' || read_digits(&p, 2, &off_m) != 0) {
            return -1;
        }
        if (off_h > 23 || off_m > 59) {
            return -1;
        }
        offset = (int64_t)off_h * 3600 + (int64_t)off_m * 60;
        if (neg) {
            offset = -offset;
        }
    } else {
        return -1;
    }
    if (*p != '\0') {
        return -1;
    }
    epoch = days_from_civil((int64_t)year, month, day) * SEC_PER_DAY + (int64_t)hour * 3600 + (int64_t)min * 60 +
            (int64_t)sec - offset;
    *epoch_sec_out = epoch;
    if (nsec_out != NULL) {
        *nsec_out = (int32_t)nsec;
    }
    return 0;
}

int ws_time_parse_rfc3339(const char *s, int64_t *epoch_sec_out) {
    return ws_time_parse_rfc3339_ns(s, epoch_sec_out, NULL);
}

/* ================================================================= logging */

#define WS_LOG_LINE_MAX 8192

static atomic_int g_log_level = WS_LOG_INFO;
static atomic_int g_log_fd = STDERR_FILENO;
static atomic_flag g_log_tz_ready = ATOMIC_FLAG_INIT;

void ws_log_set_level(ws_log_level_t level) {
    atomic_store(&g_log_level, (int)level);
}

ws_log_level_t ws_log_get_level(void) {
    return (ws_log_level_t)atomic_load(&g_log_level);
}

bool ws_log_enabled(ws_log_level_t level) {
    return (int)level >= atomic_load(&g_log_level);
}

int ws_log_set_fd(int fd) {
    return atomic_exchange(&g_log_fd, fd);
}

static const char *log_level_name(ws_log_level_t level) {
    if (level < WS_LOG_INFO) {
        return "DEBUG";
    }
    if (level < WS_LOG_WARN) {
        return "INFO";
    }
    if (level < WS_LOG_ERROR) {
        return "WARN";
    }
    return "ERROR";
}

/* slog's time format: RFC 3339 with milliseconds, in the local time zone. */
static void log_timestamp(ws_buf_t *line) {
    struct timespec ts;
    struct tm tm;
    time_t t;
    long off;

    if (!atomic_flag_test_and_set(&g_log_tz_ready)) {
        tzset();
    }
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        memset(&ts, 0, sizeof ts);
    }
    t = ts.tv_sec;
    memset(&tm, 0, sizeof tm);
    if (localtime_r(&t, &tm) == NULL) {
        (void)ws_buf_append_str(line, "time=unknown");
        return;
    }
    (void)ws_buf_appendf(line, "time=%04d-%02d-%02dT%02d:%02d:%02d.%03ld", tm.tm_year + 1900, tm.tm_mon + 1,
                         tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, (long)(ts.tv_nsec / 1000000));
    off = (long)tm.tm_gmtoff;
    if (off == 0) {
        (void)ws_buf_append_char(line, 'Z');
    } else {
        long a = off < 0 ? -off : off;

        (void)ws_buf_appendf(line, "%c%02ld:%02ld", off < 0 ? '-' : '+', a / 3600, a % 3600 / 60);
    }
}

/* slog quotes a value that is empty or contains a space, '=', '"' or anything unprintable. */
static bool log_needs_quote(const char *s, size_t len) {
    size_t i = 0;

    if (len == 0) {
        return true;
    }
    while (i < len) {
        unsigned char c = (unsigned char)s[i];

        if (c < 0x80) {
            if (c <= 0x20 || c == '"' || c == '=' || c == 0x7f) {
                return true;
            }
            i++;
        } else {
            uint32_t cp = 0;
            size_t n = ws_utf8_decode(s + i, len - i, &cp);

            if (n == 0 || quote_must_escape(cp)) {
                return true;
            }
            i += n;
        }
    }
    return false;
}

/* Quotes the value that occupies line[mark..len) if it needs it. */
static void log_requote(ws_buf_t *line, size_t mark) {
    size_t vlen;
    char *tmp;

    if (line->oom || line->data == NULL || mark > line->len) {
        return;
    }
    vlen = line->len - mark;
    if (!log_needs_quote(line->data + mark, vlen)) {
        return;
    }
    tmp = malloc(vlen + 1);
    if (tmp == NULL) {
        line->oom = true;
        return;
    }
    memcpy(tmp, line->data + mark, vlen);
    line->len = mark;
    line->data[mark] = '\0';
    (void)ws_buf_append_quoted(line, tmp, vlen);
    free(tmp);
}

typedef enum log_len_mod { LM_NONE, LM_L, LM_LL, LM_Z, LM_J } log_len_mod_t;

/* Interprets kvfmt (see ws_log). Returns false when it hit an unsupported conversion. */
static bool log_format_attrs(ws_buf_t *line, const char *kvfmt, va_list ap) {
    const char *p = kvfmt;

    while (*p != '\0') {
        const char *key;
        size_t mark;

        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        key = p;
        while (*p != '\0' && *p != '=' && *p != ' ') {
            p++;
        }
        (void)ws_buf_append_char(line, ' ');
        if (*p != '=') {
            (void)ws_buf_append_str(line, "!BADKEY");
            return false;
        }
        (void)ws_buf_append(line, key, (size_t)(p - key));
        (void)ws_buf_append_char(line, '=');
        p++;
        mark = line->len;
        while (*p != '\0' && *p != ' ') {
            log_len_mod_t lm = LM_NONE;

            if (*p != '%') {
                (void)ws_buf_append_char(line, *p++);
                continue;
            }
            p++;
            if (*p == '%') {
                (void)ws_buf_append_char(line, '%');
                p++;
                continue;
            }
            if (p[0] == '.' && p[1] == '*' && p[2] == 's') {
                int prec = va_arg(ap, int);
                const char *s = va_arg(ap, const char *);

                if (s != NULL && prec > 0) {
                    (void)ws_buf_append(line, s, strnlen(s, (size_t)prec));
                }
                p += 3;
                continue;
            }
            if (*p == 'l') {
                lm = LM_L;
                p++;
                if (*p == 'l') {
                    lm = LM_LL;
                    p++;
                }
            } else if (*p == 'z') {
                lm = LM_Z;
                p++;
            } else if (*p == 'j') {
                lm = LM_J;
                p++;
            }
            if (*p == 's' && lm == LM_NONE) {
                const char *s = va_arg(ap, const char *);

                (void)ws_buf_append_str(line, s == NULL ? "<nil>" : s);
            } else if (*p == 'c' && lm == LM_NONE) {
                (void)ws_buf_append_char(line, (char)va_arg(ap, int));
            } else if (*p == 'd' || *p == 'i') {
                long long v;

                switch (lm) {
                case LM_L:
                    v = va_arg(ap, long);
                    break;
                case LM_LL:
                    v = va_arg(ap, long long);
                    break;
                case LM_Z:
                    v = (long long)va_arg(ap, ssize_t);
                    break;
                case LM_J:
                    v = (long long)va_arg(ap, intmax_t);
                    break;
                default:
                    v = va_arg(ap, int);
                    break;
                }
                (void)ws_buf_appendf(line, "%lld", v);
            } else if (*p == 'u' || *p == 'x') {
                unsigned long long v;

                switch (lm) {
                case LM_L:
                    v = va_arg(ap, unsigned long);
                    break;
                case LM_LL:
                    v = va_arg(ap, unsigned long long);
                    break;
                case LM_Z:
                    v = (unsigned long long)va_arg(ap, size_t);
                    break;
                case LM_J:
                    v = (unsigned long long)va_arg(ap, uintmax_t);
                    break;
                default:
                    v = va_arg(ap, unsigned);
                    break;
                }
                if (*p == 'u') {
                    (void)ws_buf_appendf(line, "%llu", v);
                } else {
                    (void)ws_buf_appendf(line, "%llx", v);
                }
            } else if ((*p == 'f' || *p == 'g') && lm == LM_NONE) {
                double v = va_arg(ap, double);

                if (*p == 'f') {
                    (void)ws_buf_appendf(line, "%f", v);
                } else {
                    (void)ws_buf_appendf(line, "%g", v);
                }
            } else {
                /* The remaining arguments cannot be read safely. */
                (void)ws_buf_append_str(line, "!BADFMT");
                return false;
            }
            p++;
        }
        log_requote(line, mark);
    }
    return true;
}

void ws_vlog(ws_log_level_t level, const char *msg, const char *kvfmt, va_list ap) {
    ws_buf_t line;
    size_t mark;
    int fd;

    if (!ws_log_enabled(level)) {
        return;
    }
    ws_buf_init(&line, WS_LOG_LINE_MAX);
    log_timestamp(&line);
    (void)ws_buf_appendf(&line, " level=%s msg=", log_level_name(level));
    mark = line.len;
    (void)ws_buf_append_str(&line, msg == NULL ? "" : msg);
    log_requote(&line, mark);
    if (kvfmt != NULL) {
        (void)log_format_attrs(&line, kvfmt, ap);
    }
    if (line.oom) {
        /* Too long (or out of memory): keep what fits and say so. */
        line.oom = false;
        line.max_cap = WS_LOG_LINE_MAX + 32;
        (void)ws_buf_append_str(&line, " !TRUNCATED");
    }
    (void)ws_buf_append_char(&line, '\n');
    fd = atomic_load(&g_log_fd);
    if (line.data != NULL && fd >= 0) {
        (void)ws_write_all(fd, line.data, line.len);
    }
    ws_buf_free(&line);
}

void ws_log(ws_log_level_t level, const char *msg, const char *kvfmt, ...) {
    va_list ap;

    va_start(ap, kvfmt);
    ws_vlog(level, msg, kvfmt, ap);
    va_end(ap);
}

/* ============================================================ cancellation */

/*
 * ws_stop_trigger runs in signal handlers: the flag must be a lock-free
 * atomic, otherwise atomic_exchange could take a lock the interrupted code
 * already holds.
 */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "ws_stop_t.flag (atomic_int) must be always lock-free");

int ws_stop_init(ws_stop_t *s) {
    int fds[2];

    s->rfd = -1;
    s->wfd = -1;
    atomic_store(&s->flag, 0);
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -1;
    }
    s->rfd = fds[0];
    s->wfd = fds[1];
    return 0;
}

void ws_stop_close(ws_stop_t *s) {
    if (s == NULL) {
        return;
    }
    if (s->rfd >= 0) {
        (void)close(s->rfd);
    }
    if (s->wfd >= 0) {
        (void)close(s->wfd);
    }
    s->rfd = -1;
    s->wfd = -1;
}

void ws_stop_trigger(ws_stop_t *s) {
    int saved = errno;

    if (s != NULL && atomic_exchange(&s->flag, 1) == 0 && s->wfd >= 0) {
        ssize_t r = write(s->wfd, "x", 1);

        (void)r;
    }
    errno = saved;
}

bool ws_stop_is_set(const ws_stop_t *s) {
    return s != NULL && atomic_load(&s->flag) != 0;
}

int ws_stop_fd(const ws_stop_t *s) {
    return s == NULL ? -1 : s->rfd;
}

/* Milliseconds until deadline_ns, rounded up and clamped to what poll() takes; 0 when it has passed. */
static int poll_timeout_ms(int64_t deadline_ns) {
    int64_t now = ws_time_now_ns();
    int64_t rem;
    int64_t ms;

    /* Compare before subtracting: a negative deadline must not overflow. now is >= 0. */
    if (deadline_ns <= now) {
        return 0;
    }
    rem = deadline_ns - now;
    ms = rem / 1000000 + (rem % 1000000 != 0 ? 1 : 0);
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

int ws_io_wait(int fd, short events, int64_t deadline_ns, const ws_stop_t *stop) {
    for (;;) {
        struct pollfd pfd[2];
        nfds_t n = 1;
        int timeout = -1, r;

        if (ws_stop_is_set(stop)) {
            return WS_ERR_STOPPED;
        }
        memset(pfd, 0, sizeof pfd);
        pfd[0].fd = fd;
        pfd[0].events = events;
        if (stop != NULL && stop->rfd >= 0) {
            pfd[1].fd = stop->rfd;
            pfd[1].events = POLLIN;
            n = 2;
        }
        if (deadline_ns != 0) {
            timeout = poll_timeout_ms(deadline_ns);
            if (timeout == 0) {
                return WS_ERR_TIMEOUT;
            }
        }
        if (stop != NULL && stop->rfd < 0 && (timeout < 0 || timeout > 100)) {
            timeout = 100; /* no pipe to wake us: re-check the flag regularly */
        }
        r = poll(pfd, n, timeout);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return WS_ERR;
        }
        if (r == 0) {
            continue; /* the deadline is evaluated at the top of the loop */
        }
        if (n == 2 && pfd[1].revents != 0) {
            return WS_ERR_STOPPED;
        }
        if ((pfd[0].revents & POLLNVAL) != 0) {
            errno = EBADF;
            return WS_ERR;
        }
        if (pfd[0].revents != 0) {
            return WS_OK;
        }
    }
}

int ws_stop_wait(const ws_stop_t *s, int64_t timeout_ms) {
    int64_t deadline = ws_deadline_after_ms(timeout_ms);

    for (;;) {
        struct pollfd pfd;
        int timeout, r;

        if (ws_stop_is_set(s)) {
            return WS_ERR_STOPPED;
        }
        timeout = poll_timeout_ms(deadline);
        if (timeout == 0) {
            return WS_OK;
        }
        memset(&pfd, 0, sizeof pfd);
        pfd.fd = s == NULL ? -1 : s->rfd; /* poll ignores negative descriptors */
        pfd.events = POLLIN;
        if (s != NULL && s->rfd < 0 && timeout > 100) {
            timeout = 100;
        }
        r = poll(&pfd, 1, timeout);
        if (r < 0 && errno != EINTR) {
            return WS_ERR;
        }
    }
}

/* ====================================================== deadline-bound I/O */

static int io_fail(int rc, int errnum, const char *what, char *err, size_t err_cap) {
    char ebuf[128];

    if (rc == WS_ERR_TIMEOUT) {
        (void)ws_err_set(err, err_cap, "%s: i/o timeout", what);
    } else if (rc == WS_ERR_STOPPED) {
        (void)ws_err_set(err, err_cap, "%s: operation canceled", what);
    } else {
        (void)ws_err_set(err, err_cap, "%s: %s", what, ws_strerror(errnum, ebuf, sizeof ebuf));
        rc = WS_ERR;
    }
    return rc;
}

/* Connects one address. On failure *errnum holds the cause for WS_ERR. */
static int dial_one(const struct sockaddr *sa, socklen_t slen, int64_t deadline_ns, const ws_stop_t *stop,
                    int *fd_out, int *errnum) {
    int one = 1;
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);

    *errnum = 0;
    if (fd < 0) {
        *errnum = errno;
        return WS_ERR;
    }
    if (connect(fd, sa, slen) != 0) {
        int rc, soerr = 0;
        socklen_t l = sizeof soerr;

        if (errno != EINPROGRESS && errno != EINTR) {
            *errnum = errno;
            (void)close(fd);
            return WS_ERR;
        }
        rc = ws_io_wait(fd, POLLOUT, deadline_ns, stop);
        if (rc != 0) {
            *errnum = errno;
            (void)close(fd);
            return rc;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &l) != 0) {
            soerr = errno;
        }
        if (soerr != 0) {
            *errnum = soerr;
            (void)close(fd);
            return WS_ERR;
        }
    }
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    *fd_out = fd;
    return WS_OK;
}

int ws_tcp_dial(const char *host, uint16_t port, int64_t deadline_ns, const ws_stop_t *stop, int *fd_out, char *err,
                size_t err_cap) {
    char what[320];
    ws_endpoint_t ep;
    int rc = WS_ERR, errnum = 0;

    if (fd_out == NULL) {
        return ws_err_set(err, err_cap, "dial tcp: invalid argument");
    }
    *fd_out = -1;
    if (host == NULL || host[0] == '\0') {
        return ws_err_set(err, err_cap, "dial tcp: missing address");
    }
    memset(&ep, 0, sizeof ep);
    if (ws_ip_parse(host, &ep.ip) == 0) {
        struct sockaddr_storage ss;
        socklen_t slen = 0;
        char text[WS_ENDPOINT_STR_MAX];

        ep.port = port;
        (void)ws_endpoint_format(&ep, text, sizeof text);
        (void)snprintf(what, sizeof what, "dial tcp %s", text);
        if (ws_endpoint_to_sockaddr(&ep, &ss, &slen) != 0) {
            return ws_err_set(err, err_cap, "%s: invalid address", what);
        }
        rc = dial_one((const struct sockaddr *)&ss, slen, deadline_ns, stop, fd_out, &errnum);
    } else {
        struct addrinfo hints, *res = NULL, *ai;
        char portstr[8];
        int gai;

        (void)snprintf(what, sizeof what, "dial tcp %.255s:%u", host, (unsigned)port);
        (void)snprintf(portstr, sizeof portstr, "%u", (unsigned)port);
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        gai = getaddrinfo(host, portstr, &hints, &res);
        if (gai != 0 || res == NULL) {
            if (res != NULL) {
                freeaddrinfo(res);
            }
            return ws_err_set(err, err_cap, "%s: lookup failed: %s", what, gai_strerror(gai));
        }
        for (ai = res; ai != NULL; ai = ai->ai_next) {
            rc = dial_one(ai->ai_addr, ai->ai_addrlen, deadline_ns, stop, fd_out, &errnum);
            if (rc == WS_OK || rc == WS_ERR_TIMEOUT || rc == WS_ERR_STOPPED) {
                break;
            }
        }
        freeaddrinfo(res);
    }
    if (rc != WS_OK) {
        return io_fail(rc, errnum, what, err, err_cap);
    }
    return WS_OK;
}

/* WS_OK, or WS_ERR_STOPPED / WS_ERR_TIMEOUT once the token fired or the deadline passed. */
static int io_check(int64_t deadline_ns, const ws_stop_t *stop) {
    if (ws_stop_is_set(stop)) {
        return WS_ERR_STOPPED;
    }
    if (deadline_ns != 0 && ws_time_now_ns() >= deadline_ns) {
        return WS_ERR_TIMEOUT;
    }
    return WS_OK;
}

ssize_t ws_fd_read(int fd, void *buf, size_t cap, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                   size_t err_cap) {
    for (;;) {
        ssize_t n = read(fd, buf, cap);
        int rc;

        if (n >= 0) {
            return n;
        }
        if (errno == EINTR) {
            /* A signal storm must not keep us past the deadline or a stop request. */
            rc = io_check(deadline_ns, stop);
            if (rc != WS_OK) {
                return io_fail(rc, 0, "read", err, err_cap);
            }
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return io_fail(WS_ERR, errno, "read", err, err_cap);
        }
        rc = ws_io_wait(fd, POLLIN, deadline_ns, stop);
        if (rc != 0) {
            return io_fail(rc, errno, "read", err, err_cap);
        }
    }
}

int ws_fd_read_full(int fd, void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                    size_t err_cap) {
    size_t got = 0;

    while (got < len) {
        ssize_t n;

        if (got > 0) {
            int rc = io_check(deadline_ns, stop);

            if (rc != WS_OK) {
                return io_fail(rc, 0, "read", err, err_cap);
            }
        }
        n = ws_fd_read(fd, (char *)buf + got, len - got, deadline_ns, stop, err, err_cap);

        if (n < 0) {
            return (int)n;
        }
        if (n == 0) {
            return ws_err_set(err, err_cap, "read: unexpected EOF");
        }
        got += (size_t)n;
    }
    return WS_OK;
}

int ws_fd_write_full(int fd, const void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                     size_t err_cap) {
    size_t done = 0;
    bool is_socket = true;
    bool retry = false;

    while (done < len) {
        const char *p = (const char *)buf + done;
        ssize_t n;
        int rc;

        if (retry) {
            /* Every retry (after EINTR, a short write or a wait) honours the deadline and the token. */
            rc = io_check(deadline_ns, stop);
            if (rc != WS_OK) {
                return io_fail(rc, 0, "write", err, err_cap);
            }
        }
        retry = true;
        n = is_socket ? send(fd, p, len - done, MSG_NOSIGNAL) : write(fd, p, len - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n == 0) {
            /* No progress and no error: retrying would spin forever. */
            return io_fail(WS_ERR, EIO, "write", err, err_cap);
        }
        if (errno == ENOTSOCK && is_socket) {
            is_socket = false;
            retry = done > 0; /* switching to write(2) is not a retry */
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return io_fail(WS_ERR, errno, "write", err, err_cap);
        }
        rc = ws_io_wait(fd, POLLOUT, deadline_ns, stop);
        if (rc != 0) {
            return io_fail(rc, errno, "write", err, err_cap);
        }
    }
    return WS_OK;
}

/* ============================================================ files and OS */

int ws_random_bytes(uint8_t *buf, size_t len) {
    size_t got = 0;

    if (buf == NULL && len > 0) {
        return -1;
    }
    while (got < len) {
        ssize_t n = getrandom(buf + got, len - got, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

int ws_read_file(const char *path, size_t max_bytes, ws_buf_t *out, char *err, size_t err_cap) {
    char chunk[4096];
    char ebuf[128];
    size_t start;
    bool was_oom;
    int fd, saved = 0;

    if (path == NULL || out == NULL) {
        errno = EINVAL;
        return ws_err_set(err, err_cap, "read file: invalid argument");
    }
    start = out->len;
    was_oom = out->oom;
    /*
     * O_NONBLOCK: a FIFO without a writer would block open() forever (a
     * *_FILE secret is read before any signal handler is installed).
     * O_NOCTTY: a terminal never becomes the controlling one. Only regular
     * files are read; for those O_NONBLOCK changes nothing.
     */
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        saved = errno;
        (void)ws_err_set(err, err_cap, "open %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
        errno = saved;
        return WS_ERR;
    }
    {
        struct stat st;

        if (fstat(fd, &st) != 0) {
            saved = errno;
            (void)ws_err_set(err, err_cap, "stat %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
        } else if (!S_ISREG(st.st_mode)) {
            saved = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
            (void)ws_err_set(err, err_cap, "read %s: not a regular file", path);
        }
        if (saved != 0) {
            (void)close(fd);
            errno = saved;
            return WS_ERR;
        }
    }
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            saved = errno;
            (void)ws_err_set(err, err_cap, "read %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
            break;
        }
        if (n == 0) {
            break;
        }
        if ((size_t)n > max_bytes - (out->len - start)) {
            saved = EFBIG;
            (void)ws_err_set(err, err_cap, "read %s: file is larger than %zu bytes", path, max_bytes);
            break;
        }
        if (ws_buf_append(out, chunk, (size_t)n) != 0) {
            saved = out->len + (size_t)n > buf_limit(out) ? EFBIG : ENOMEM;
            (void)ws_err_set(err, err_cap, "read %s: %s", path,
                             saved == EFBIG ? "file is too large" : "out of memory");
            break;
        }
    }
    ws_zeroize(chunk, sizeof chunk);
    (void)close(fd);
    if (saved != 0) {
        if (out->data != NULL && out->len >= start) {
            ws_zeroize(out->data + start, out->len - start);
            out->len = start;
            out->data[start] = '\0';
        }
        out->oom = was_oom;
        errno = saved;
        return WS_ERR;
    }
    return WS_OK;
}

int ws_write_all(int fd, const void *buf, size_t len) {
    size_t done = 0;

    while (done < len) {
        ssize_t n = write(fd, (const char *)buf + done, len - done);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO; /* no progress: do not spin */
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

int ws_mkdir_p(const char *path, mode_t mode) {
    char tmp[WS_PATH_MAX];
    struct stat st;
    size_t len, i;

    if (path == NULL || path[0] == '\0') {
        errno = ENOENT;
        return -1;
    }
    len = strlen(path);
    if (len >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(tmp, path, len + 1);
    for (i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];

            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -1;
            }
            tmp[i] = saved;
        }
    }
    if (stat(path, &st) != 0) {
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}
