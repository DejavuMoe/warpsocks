/*
 * util.c - foundation utilities: memory, errors, the bounded buffer,
 * UTF-8, text and numbers, base64. See include/ws_util.h for the
 * contracts; the other src/util_*.c files hold the rest of it.
 */
#include "ws_util.h"
#include "util_priv.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

size_t ws_buf_limit(const ws_buf_t *b) {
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
    b->max_cap = ws_buf_limit(b);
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
    size_t limit = ws_buf_limit(b);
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
bool ws_quote_must_escape(uint32_t cp) {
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
            if (ws_quote_must_escape(cp)) {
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

/* Exactly `width` decimal digits, zero-padded (v < 10^width). */
void ws_put_dec_fixed(char *p, uint32_t v, size_t width) {
    while (width > 0) {
        p[--width] = (char)('0' + v % 10);
        v /= 10;
    }
}

/*
 * Copies src[0..n) into buf with ws_str_copy semantics: on truncation the
 * longest prefix that fits is kept and -1 is returned.
 */
int ws_copy_out(char *buf, size_t cap, const char *src, size_t n) {
    if (n >= cap) {
        memcpy(buf, src, cap - 1);
        buf[cap - 1] = '\0';
        return -1;
    }
    memcpy(buf, src, n);
    buf[n] = '\0';
    return 0;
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
