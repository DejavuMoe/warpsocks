/*
 * config.c - settings from environment variables. The checks run in a
 * fixed order, so the joined error message always lists problems in the
 * same order.
 */
#include "ws_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEAM_SUFFIX ".cloudflareaccess.com"

/* A piece of text that is not NUL-terminated. p == NULL means "not set". */
typedef struct span {
    const char *p;
    size_t len;
} span_t;

/* ---------------------------------------------------------------- helpers */

/* The trimmed value, or "not set" when it is missing or blank. */
static span_t env_span(const char *key) {
    span_t s = {NULL, 0};
    const char *v = getenv(key);

    if (v != NULL) {
        s.p = ws_trim_span(v, strlen(v), &s.len);
        if (s.len == 0) {
            s.p = NULL;
        }
    }
    return s;
}

static span_t env_or(const char *key, const char *def) {
    span_t s = env_span(key);

    if (s.p == NULL) {
        s.p = def;
        s.len = strlen(def);
    }
    return s;
}

/*
 * Case-insensitive comparison with a lower-case literal of n bytes (these
 * values are matched in lower case). Use SPAN_IEQ, which passes the literal's
 * length from sizeof.
 */
static bool span_ieq_n(span_t s, const char *lit, size_t n) {
    size_t i;

    if (s.p == NULL || s.len != n) {
        return false;
    }
    for (i = 0; i < n; i++) {
        char c = s.p[i];

        if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != lit[i]) {
            return false;
        }
    }
    return true;
}

#define SPAN_IEQ(s, lit) span_ieq_n((s), (lit), sizeof(lit) - 1)

static void err_sep(ws_buf_t *errs) {
    if (errs->len > 0) {
        (void)ws_buf_append_char(errs, '\n');
    }
}

static void add_err(ws_buf_t *errs, const char *fmt, ...) WS_PRINTF(2, 3);

static void add_err(ws_buf_t *errs, const char *fmt, ...) {
    va_list ap;

    err_sep(errs);
    va_start(ap, fmt);
    (void)ws_buf_vappendf(errs, fmt, ap);
    va_end(ap);
}

/* Appends v quoted by ws_buf_append_quoted, optionally lowercased first. */
static void append_quoted(ws_buf_t *errs, span_t v, bool lower) {
    ws_buf_t tmp;

    ws_buf_init(&tmp, 0);
    if (ws_buf_append(&tmp, v.p, v.len) != 0) {
        (void)ws_buf_append_str(errs, "\"?\"");
    } else {
        if (lower) {
            ws_str_ascii_lower(tmp.data);
        }
        (void)ws_buf_append_quoted(errs, ws_buf_cstr(&tmp), tmp.len);
    }
    ws_buf_free(&tmp);
}

/* "<text><quoted value>" as one error. */
static void add_err_got(ws_buf_t *errs, const char *text, span_t v, bool lower) {
    err_sep(errs);
    (void)ws_buf_append_str(errs, text);
    append_quoted(errs, v, lower);
}

/* Stores a non-secret value in a fixed field, or reports that it does not fit. */
static void copy_field(ws_buf_t *errs, const char *name, char *dst, size_t cap, span_t v) {
    if (v.p == NULL) {
        dst[0] = '\0';
        return;
    }
    if (ws_str_copyn(dst, cap, v.p, v.len) != 0) {
        add_err(errs, "%s is too long (at most %zu bytes)", name, cap - 1);
    }
}

/*
 * A secret: either the value of KEY, which stays in the
 * environment (no copy, no allocation), or the trimmed content of the file
 * named by KEY_FILE (Docker secrets), held in a wiped-on-free buffer.
 */
typedef struct secret {
    span_t env;
    ws_buf_t file;
} secret_t;

static const char *secret_ptr(const secret_t *s) {
    return s->env.p != NULL ? s->env.p : ws_buf_cstr(&s->file);
}

static size_t secret_len(const secret_t *s) {
    return s->env.p != NULL ? s->env.len : s->file.len;
}

static void secret_free(secret_t *s) {
    s->env.p = NULL;
    s->env.len = 0;
    ws_buf_free(&s->file); /* a secret buffer: wiped first */
}

static void read_secret(ws_buf_t *errs, const char *key, secret_t *out) {
    char file_key[64];
    char path[WS_PATH_MAX];
    char ferr[WS_ERR_MAX];
    const char *trimmed;
    size_t tlen = 0, klen = strlen(key);
    span_t v = env_span(key);

    out->env.p = NULL;
    out->env.len = 0;
    ws_buf_init_secret(&out->file, WS_SECRET_FILE_MAX); /* allocates nothing yet */
    if (v.p != NULL) {
        if (v.len > WS_SECRET_FILE_MAX) {
            add_err(errs, "%s is too long", key);
            return;
        }
        out->env = v;
        return;
    }
    /* "<KEY>_FILE" without snprintf; every key is a short literal. */
    if (klen > sizeof file_key - sizeof "_FILE") {
        add_err(errs, "%s is too long", key);
        return;
    }
    memcpy(file_key, key, klen);
    memcpy(file_key + klen, "_FILE", sizeof "_FILE");
    v = env_span(file_key);
    if (v.p == NULL) {
        return;
    }
    if (ws_str_copyn(path, sizeof path, v.p, v.len) != 0) {
        add_err(errs, "%s: path is too long", file_key);
        return;
    }
    if (strstr(path, "..") != NULL) {
        add_err(errs, "%s: path must not contain '..'", file_key);
        return;
    }
    ferr[0] = '\0';
    if (ws_read_file(path, WS_SECRET_FILE_MAX, &out->file, ferr, sizeof ferr) != 0) {
        add_err(errs, "%s: %s", file_key, ferr);
        ws_buf_reset(&out->file);
        return;
    }
    if (out->file.data == NULL || out->file.len == 0) {
        return; /* empty file: not set */
    }
    if (memchr(out->file.data, '\0', out->file.len) != NULL) {
        add_err(errs, "%s: file contains a NUL byte", file_key);
        ws_buf_reset(&out->file);
        return;
    }
    trimmed = ws_trim_span(out->file.data, out->file.len, &tlen);
    if (trimmed != out->file.data) {
        memmove(out->file.data, trimmed, tlen);
    }
    ws_zeroize(out->file.data + tlen, out->file.len - tlen);
    out->file.len = tlen;
    out->file.data[tlen] = '\0';
}

/* Stores a secret in a fixed field. The value itself is never part of the message. */
static void copy_secret(ws_buf_t *errs, const char *name, char *dst, size_t cap, const secret_t *v) {
    if (ws_str_copyn(dst, cap, secret_ptr(v), secret_len(v)) != 0) {
        add_err(errs, "%s is too long (at most %zu bytes)", name, cap - 1);
    }
}

/* An integer variable: the default when unset; 0 after recording an error. */
static int int_env(ws_buf_t *errs, const char *key, int def, int lo, int hi) {
    span_t v = env_span(key);
    int64_t n = 0;

    if (v.p == NULL) {
        return def;
    }
    if (ws_parse_i64(v.p, v.len, &n) != 0 || n < lo || n > hi) {
        err_sep(errs);
        (void)ws_buf_appendf(errs, "%s must be an integer in [%d, %d], got ", key, lo, hi);
        append_quoted(errs, v, false);
        return 0;
    }
    return (int)n;
}

/* A plain IP address; zones get their own message. */
static int parse_addr(ws_buf_t *errs, const char *key, span_t v, ws_ip_t *out) {
    const char *pct;
    ws_ip_t prefix;

    if (ws_ip_parsen(v.p, v.len, out) == 0) {
        return 0;
    }
    err_sep(errs);
    pct = v.len > 0 ? memchr(v.p, '%', v.len) : NULL;
    if (pct != NULL && ws_ip_parsen(v.p, (size_t)(pct - v.p), &prefix) == 0) {
        (void)ws_buf_appendf(errs, "%s: ", key);
        append_quoted(errs, v, false);
        (void)ws_buf_append_str(errs, ": zones are not supported");
    } else {
        (void)ws_buf_appendf(errs, "%s: ", key);
        append_quoted(errs, v, false);
        (void)ws_buf_append_str(errs, " is not an IP address");
    }
    return -1;
}

static bool valid_team_span(span_t s) {
    size_t i;

    if (s.p == NULL || s.len == 0) {
        return false;
    }
    for (i = 0; i < s.len; i++) {
        char c = s.p[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.')) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------- public API */

void ws_config_init(ws_config_t *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->mode = WS_MODE_CONSUMER;
    cfg->egress = WS_EGRESS_AUTO;
    cfg->endpoint_mode = WS_ENDPOINT_AUTO;
    cfg->mtu = 1280;
    cfg->reserved = true;
    cfg->socks_port = 1080;
    cfg->udp_port_count = 32;
    cfg->workers = 0;
    (void)ws_str_copy(cfg->data_dir, sizeof cfg->data_dir, WS_DEFAULT_DATA_DIR);
    (void)ws_str_copy(cfg->hev_bin, sizeof cfg->hev_bin, WS_DEFAULT_HEV_BIN);
    cfg->log_level = WS_LOG_INFO;
}

void ws_config_free(ws_config_t *cfg) {
    if (cfg != NULL) {
        ws_zeroize(cfg, sizeof *cfg);
    }
}

int ws_config_load(ws_config_t *cfg, char *err, size_t err_cap) {
    ws_buf_t errs;
    secret_t zt_id, zt_secret, zt_jwt, user, pass;
    span_t mode, team, v;
    bool failed, count_set, last_set;

    if (cfg == NULL) {
        return ws_err_set(err, err_cap, "configuration: invalid argument");
    }
    ws_buf_init(&errs, (size_t)16 << 10);
    ws_config_init(cfg);

    mode = env_or("WARP_MODE", "consumer");
    team = env_span("ZT_TEAM");
    copy_field(&errs, "WARP_LICENSE", cfg->license, sizeof cfg->license, env_span("WARP_LICENSE"));
    copy_field(&errs, "DATA_DIR", cfg->data_dir, sizeof cfg->data_dir, env_or("DATA_DIR", WS_DEFAULT_DATA_DIR));
    copy_field(&errs, "HEV_BIN", cfg->hev_bin, sizeof cfg->hev_bin, env_or("HEV_BIN", WS_DEFAULT_HEV_BIN));

    read_secret(&errs, "ZT_CLIENT_ID", &zt_id);
    read_secret(&errs, "ZT_CLIENT_SECRET", &zt_secret);
    read_secret(&errs, "ZT_JWT", &zt_jwt);
    read_secret(&errs, "SOCKS_USER", &user);
    read_secret(&errs, "SOCKS_PASS", &pass);
    copy_secret(&errs, "ZT_CLIENT_ID", cfg->zt_client_id, sizeof cfg->zt_client_id, &zt_id);
    copy_secret(&errs, "ZT_CLIENT_SECRET", cfg->zt_client_secret, sizeof cfg->zt_client_secret, &zt_secret);
    copy_secret(&errs, "ZT_JWT", cfg->zt_jwt, sizeof cfg->zt_jwt, &zt_jwt);

    if (SPAN_IEQ(mode, "consumer")) {
        cfg->mode = WS_MODE_CONSUMER;
        if (team.p != NULL) {
            /* Unused in this mode; kept when it fits, as earlier versions did. */
            (void)ws_str_copyn(cfg->zt_team, sizeof cfg->zt_team, team.p, team.len);
        }
    } else if (SPAN_IEQ(mode, "zerotrust")) {
        size_t slen = sizeof TEAM_SUFFIX - 1;

        cfg->mode = WS_MODE_ZEROTRUST;
        if (team.p != NULL && team.len >= slen && memcmp(team.p + team.len - slen, TEAM_SUFFIX, slen) == 0) {
            team.len -= slen;
        }
        if (team.p == NULL || team.len == 0) {
            add_err(&errs, "ZT_TEAM is required when WARP_MODE=zerotrust");
        } else if (!valid_team_span(team)) {
            /* The service token is sent to https://<team>.cloudflareaccess.com. */
            add_err_got(&errs, "ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got ", team,
                        false);
        } else {
            copy_field(&errs, "ZT_TEAM", cfg->zt_team, sizeof cfg->zt_team, team);
        }
        if (secret_len(&zt_jwt) == 0 && (secret_len(&zt_id) == 0 || secret_len(&zt_secret) == 0)) {
            add_err(&errs, "zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)");
        }
    } else {
        add_err_got(&errs, "WARP_MODE must be \"consumer\" or \"zerotrust\", got ", mode, true);
    }

    v = env_or("WARP_EGRESS", "auto");
    if (SPAN_IEQ(v, "auto")) {
        cfg->egress = WS_EGRESS_AUTO;
    } else if (SPAN_IEQ(v, "ipv4")) {
        cfg->egress = WS_EGRESS_IPV4;
    } else if (SPAN_IEQ(v, "ipv6")) {
        cfg->egress = WS_EGRESS_IPV6;
    } else {
        add_err_got(&errs, "WARP_EGRESS must be auto, ipv4 or ipv6, got ", v, true);
    }

    v = env_or("WARP_ENDPOINT", "auto");
    if (SPAN_IEQ(v, "auto")) {
        cfg->endpoint_mode = WS_ENDPOINT_AUTO;
    } else if (SPAN_IEQ(v, "v4")) {
        cfg->endpoint_mode = WS_ENDPOINT_V4;
    } else if (SPAN_IEQ(v, "v6")) {
        cfg->endpoint_mode = WS_ENDPOINT_V6;
    } else if (ws_endpoint_parsen(v.p, v.len, &cfg->endpoint) == 0) {
        cfg->endpoint_mode = WS_ENDPOINT_FIXED;
    } else {
        add_err_got(&errs, "WARP_ENDPOINT must be auto, v4, v6 or IP:port: invalid ip:port ", v, true);
    }

    cfg->mtu = int_env(&errs, "WARP_MTU", 1280, 1280, 1500);
    cfg->socks_port = int_env(&errs, "SOCKS_PORT", 1080, 1, 65535);
    count_set = env_span("UDP_PORT_COUNT").p != NULL;
    cfg->udp_port_count = int_env(&errs, "UDP_PORT_COUNT", 32, 1, WS_CONFIG_MAX_UDP_PORTS);
    last_set = env_span("UDP_PORT_LAST").p != NULL;
    if (last_set) {
        /*
         * compose.yaml publishes SOCKS_PORT..UDP_PORT_LAST: the relay range
         * follows it, so the two can never silently disagree.
         */
        int last = int_env(&errs, "UDP_PORT_LAST", 0, 1, 65535);

        if (last > 0 && cfg->socks_port > 0 && cfg->udp_port_count > 0) {
            int want = cfg->socks_port + cfg->udp_port_count - 1;

            if (!count_set) {
                int hi = cfg->socks_port + WS_CONFIG_MAX_UDP_PORTS - 1;

                if (hi > 65535) {
                    hi = 65535;
                }
                if (last < cfg->socks_port || last > hi) {
                    add_err(&errs, "UDP_PORT_LAST must be in [%d, %d], got %d", cfg->socks_port, hi, last);
                } else {
                    cfg->udp_port_count = last - cfg->socks_port + 1;
                }
            } else if (last != want) {
                add_err(&errs,
                        "UDP_PORT_LAST (%d) must equal SOCKS_PORT + UDP_PORT_COUNT - 1 (%d); "
                        "leave UDP_PORT_COUNT unset to derive it from UDP_PORT_LAST",
                        last, want);
            }
        }
    }
    if ((!last_set || count_set) && cfg->socks_port + cfg->udp_port_count - 1 > 65535) {
        add_err(&errs, "SOCKS_PORT + UDP_PORT_COUNT exceeds 65535");
    }
    cfg->workers = int_env(&errs, "SOCKS_WORKERS", 0, 0, 64);

    v = env_or("WARP_RESERVED", "on");
    if (SPAN_IEQ(v, "on") || SPAN_IEQ(v, "true") || SPAN_IEQ(v, "1") || SPAN_IEQ(v, "yes")) {
        cfg->reserved = true;
    } else if (SPAN_IEQ(v, "off") || SPAN_IEQ(v, "false") || SPAN_IEQ(v, "0") || SPAN_IEQ(v, "no")) {
        cfg->reserved = false;
    } else {
        add_err_got(&errs, "WARP_RESERVED must be on or off, got ", v, true);
    }

    v = env_span("WARP_DNS");
    if (v.p != NULL) {
        size_t start = 0, i;
        bool too_many = false;

        for (i = 0; i <= v.len; i++) {
            span_t item;
            ws_ip_t ip;

            if (i < v.len && v.p[i] != ',') {
                continue;
            }
            item.p = ws_trim_span(v.p + start, i - start, &item.len);
            start = i + 1;
            if (parse_addr(&errs, "WARP_DNS", item, &ip) != 0) {
                continue;
            }
            if (cfg->dns_count == WS_CONFIG_MAX_DNS) {
                if (!too_many) {
                    add_err(&errs, "WARP_DNS: at most %d addresses are supported", WS_CONFIG_MAX_DNS);
                    too_many = true;
                }
                continue;
            }
            cfg->dns[cfg->dns_count++] = ip;
        }
    }

    v = env_span("SOCKS_UDP_ADDR");
    if (v.p != NULL) {
        ws_ip_t ip;

        if (parse_addr(&errs, "SOCKS_UDP_ADDR", v, &ip) == 0 && !ws_ip_is_unspecified(&ip)) {
            cfg->udp_addr = ip;
        }
    }

    if ((secret_len(&user) == 0) != (secret_len(&pass) == 0)) {
        add_err(&errs, "SOCKS_USER and SOCKS_PASS must be set together");
    }
    if (!ws_config_valid_credential(secret_ptr(&user), secret_len(&user)) ||
        !ws_config_valid_credential(secret_ptr(&pass), secret_len(&pass))) {
        add_err(&errs, "SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters");
    } else {
        /* Valid credentials are at most 255 bytes, so both copies fit. */
        (void)ws_str_copyn(cfg->socks_user, sizeof cfg->socks_user, secret_ptr(&user), secret_len(&user));
        (void)ws_str_copyn(cfg->socks_pass, sizeof cfg->socks_pass, secret_ptr(&pass), secret_len(&pass));
    }

    v = env_or("LOG_LEVEL", "info");
    if (SPAN_IEQ(v, "debug")) {
        cfg->log_level = WS_LOG_DEBUG;
    } else if (SPAN_IEQ(v, "info")) {
        cfg->log_level = WS_LOG_INFO;
    } else if (SPAN_IEQ(v, "warn") || SPAN_IEQ(v, "warning")) {
        cfg->log_level = WS_LOG_WARN;
    } else if (SPAN_IEQ(v, "error")) {
        cfg->log_level = WS_LOG_ERROR;
    } else {
        add_err_got(&errs, "LOG_LEVEL must be debug, info, warn or error, got ", v, true);
    }

    secret_free(&zt_id);
    secret_free(&zt_secret);
    secret_free(&zt_jwt);
    secret_free(&user);
    secret_free(&pass);

    failed = errs.len > 0 || errs.oom;
    if (failed) {
        (void)ws_err_set(err, err_cap, "%s", errs.len > 0 ? ws_buf_cstr(&errs) : "out of memory");
        ws_config_free(cfg);
    }
    ws_buf_free(&errs);
    return failed ? -1 : 0;
}

bool ws_config_auth_enabled(const ws_config_t *cfg) {
    return cfg != NULL && cfg->socks_user[0] != '\0';
}

int ws_config_source(const ws_config_t *cfg, char *buf, size_t cap) {
    char tmp[WS_CONFIG_SOURCE_MAX];
    int n;

    if (cfg == NULL || buf == NULL || cap == 0) {
        return -1;
    }
    if (cfg->mode != WS_MODE_ZEROTRUST) {
        return ws_str_copy(buf, cap, "consumer");
    }
    n = snprintf(tmp, sizeof tmp, "zerotrust:%s", cfg->zt_team);
    if (n < 0 || (size_t)n >= sizeof tmp) {
        buf[0] = '\0';
        return -1;
    }
    ws_str_ascii_lower(tmp);
    return ws_str_copy(buf, cap, tmp);
}

void ws_config_udp_port_range(const ws_config_t *cfg, int *first, int *last) {
    if (first != NULL) {
        *first = cfg->socks_port;
    }
    if (last != NULL) {
        *last = cfg->socks_port + cfg->udp_port_count - 1;
    }
}

bool ws_config_valid_team(const char *s) {
    span_t v;

    if (s == NULL) {
        return false;
    }
    v.p = s;
    v.len = strlen(s);
    return valid_team_span(v);
}

bool ws_config_valid_credential(const char *s, size_t len) {
    size_t i = 0;

    if (len > 255 || (s == NULL && len > 0)) {
        return false;
    }
    while (i < len) {
        uint32_t cp = 0;
        size_t n = ws_utf8_decode(s + i, len - i, &cp);

        if (n == 0 || (cp < 0x20 && cp != '\t') || cp == 0x7f) {
            return false;
        }
        i += n;
    }
    return true;
}

const char *ws_mode_str(ws_mode_t mode) {
    return mode == WS_MODE_ZEROTRUST ? "zerotrust" : "consumer";
}

const char *ws_egress_str(ws_egress_t egress) {
    switch (egress) {
    case WS_EGRESS_IPV4:
        return "ipv4";
    case WS_EGRESS_IPV6:
        return "ipv6";
    case WS_EGRESS_AUTO:
    default:
        return "auto";
    }
}

const char *ws_endpoint_mode_str(ws_endpoint_mode_t mode) {
    switch (mode) {
    case WS_ENDPOINT_V4:
        return "v4";
    case WS_ENDPOINT_V6:
        return "v6";
    case WS_ENDPOINT_FIXED:
        return "fixed";
    case WS_ENDPOINT_AUTO:
    default:
        return "auto";
    }
}
