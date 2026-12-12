/*
 * util_log.c - the logfmt logger (include/ws_util.h).
 */
#include "ws_util.h"
#include "util_priv.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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

            if (n == 0 || ws_quote_must_escape(cp)) {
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

/*
 * Consumes one '%' conversion specifier starting after '%' at *pp, reads its
 * argument(s) from *ap, and appends the formatted text to line. Advances *pp
 * past the specifier and returns true, or appends "!BADFMT" and returns false
 * on an unsupported conversion.
 */
static bool log_format_spec(ws_buf_t *line, const char **pp, va_list *ap) {
    const char *p = *pp;
    log_len_mod_t lm = LM_NONE;

    if (*p == '%') {
        (void)ws_buf_append_char(line, '%');
        *pp = p + 1;
        return true;
    }
    if (p[0] == '.' && p[1] == '*' && p[2] == 's') {
        int prec = va_arg(*ap, int);
        const char *s = va_arg(*ap, const char *);

        if (s != NULL && prec > 0) {
            (void)ws_buf_append(line, s, strnlen(s, (size_t)prec));
        }
        *pp = p + 3;
        return true;
    }

    /* Optional integer length modifier: l, ll, z, j. */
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
        const char *s = va_arg(*ap, const char *);

        (void)ws_buf_append_str(line, s == NULL ? "(null)" : s);
    } else if (*p == 'c' && lm == LM_NONE) {
        (void)ws_buf_append_char(line, (char)va_arg(*ap, int));
    } else if (*p == 'd' || *p == 'i') {
        long long v;

        switch (lm) {
        case LM_L:
            v = va_arg(*ap, long);
            break;
        case LM_LL:
            v = va_arg(*ap, long long);
            break;
        case LM_Z:
            v = (long long)va_arg(*ap, ssize_t);
            break;
        case LM_J:
            v = (long long)va_arg(*ap, intmax_t);
            break;
        default:
            v = va_arg(*ap, int);
            break;
        }
        (void)ws_buf_appendf(line, "%lld", v);
    } else if (*p == 'u' || *p == 'x') {
        unsigned long long v;

        switch (lm) {
        case LM_L:
            v = va_arg(*ap, unsigned long);
            break;
        case LM_LL:
            v = va_arg(*ap, unsigned long long);
            break;
        case LM_Z:
            v = (unsigned long long)va_arg(*ap, size_t);
            break;
        case LM_J:
            v = (unsigned long long)va_arg(*ap, uintmax_t);
            break;
        default:
            v = va_arg(*ap, unsigned);
            break;
        }
        (void)ws_buf_appendf(line, *p == 'u' ? "%llu" : "%llx", v);
    } else if ((*p == 'f' || *p == 'g') && lm == LM_NONE) {
        double v = va_arg(*ap, double);

        (void)ws_buf_appendf(line, *p == 'f' ? "%f" : "%g", v);
    } else {
        /* The remaining arguments cannot be read safely. */
        (void)ws_buf_append_str(line, "!BADFMT");
        return false;
    }
    *pp = p + 1;
    return true;
}

/*
 * Interprets space-separated key=value pairs in kvfmt (see ws_log). Each
 * value is formatted directly into line and then log_requote()d in place if
 * it contains characters that need quoting. Returns false on a malformed key
 * or unsupported conversion specifier.
 */
static bool log_format_attrs(ws_buf_t *line, const char *kvfmt, va_list ap) {
    const char *p = kvfmt;
    va_list args;
    bool ok = true;

    va_copy(args, ap);
    while (*p != '\0') {
        const char *key;
        size_t mark;

        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        /* Copy the key up to '='; a token without '=' stops attribute parsing. */
        key = p;
        while (*p != '\0' && *p != '=' && *p != ' ') {
            p++;
        }
        (void)ws_buf_append_char(line, ' ');
        if (*p != '=') {
            (void)ws_buf_append_str(line, "!BADKEY");
            ok = false;
            break;
        }
        (void)ws_buf_append(line, key, (size_t)(p - key));
        (void)ws_buf_append_char(line, '=');
        p++;

        /* Format the value token until the next space, then requote if needed. */
        mark = line->len;
        while (*p != '\0' && *p != ' ') {
            if (*p != '%') {
                (void)ws_buf_append_char(line, *p++);
                continue;
            }
            p++;
            if (!log_format_spec(line, &p, &args)) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            break;
        }
        log_requote(line, mark);
    }
    va_end(args);
    return ok;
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
