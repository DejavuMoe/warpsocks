/*
 * util_ip.c - IP addresses and endpoints: parsing and the canonical
 * text forms (include/ws_util.h).
 */
#include "ws_util.h"
#include "util_priv.h"

#include <netinet/in.h>
#include <string.h>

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

/* The IPv6 text forms (RFC 4291 section 2.2), without zone support. */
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
    return ws_copy_out(buf, cap, tmp, ip_format_raw(ip, tmp));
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
    return ws_copy_out(buf, cap, tmp, n);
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
