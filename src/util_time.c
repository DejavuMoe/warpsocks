/*
 * util_time.c - clocks, deadlines and RFC 3339 (include/ws_util.h).
 */
#include "ws_util.h"
#include "util_priv.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/* ==================================================================== time */

#define SEC_PER_DAY 86400LL
#define RFC3339_MIN_SEC (-62167219200LL) /* 0000-01-01T00:00:00Z */
#define RFC3339_MAX_SEC 253402300799LL   /* 9999-12-31T23:59:59Z */

int64_t ws_time_now_ns(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * WS_NS_PER_SEC + (int64_t)ts.tv_nsec;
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
    if (__builtin_mul_overflow((int64_t)ts.tv_sec, WS_NS_PER_SEC, &ns) ||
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
    ws_put_dec_fixed(tmp, (uint32_t)c.year, 4);
    tmp[4] = '-';
    ws_put_dec_fixed(tmp + 5, c.month, 2);
    tmp[7] = '-';
    ws_put_dec_fixed(tmp + 8, c.day, 2);
    tmp[10] = 'T';
    ws_put_dec_fixed(tmp + 11, c.hour, 2);
    tmp[13] = ':';
    ws_put_dec_fixed(tmp + 14, c.min, 2);
    tmp[16] = ':';
    ws_put_dec_fixed(tmp + 17, c.sec, 2);
    if (nsec != 0) {
        size_t flen = 9;

        tmp[n++] = '.';
        ws_put_dec_fixed(tmp + n, (uint32_t)nsec, 9);
        while (tmp[n + flen - 1] == '0') {
            flen--; /* nsec != 0: at least one digit stays */
        }
        n += flen;
    }
    tmp[n++] = 'Z';
    return ws_copy_out(buf, cap, tmp, n);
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
