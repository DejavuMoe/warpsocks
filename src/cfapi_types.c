#include "ws_cfapi.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

const int ws_cf_default_ports[WS_CF_DEFAULT_PORT_COUNT] = {2408, 500, 1701, 4500};

void ws_cf_device_free(ws_cf_device_t *d)
{
    ws_zeroize(d, sizeof(*d));
}

#define API_ERR_TEXT_CUT 200 /* bytes of server text kept before "..." */
#define API_ERR_SECRET_RUN 20 /* a run of token characters this long is redacted */

static bool token_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' ||
           c == '=' || c == '_' || c == '-';
}

/*
 * Copies at most API_ERR_TEXT_CUT bytes of a server-supplied message into
 * out (WS_CF_ERR_TEXT_MAX bytes), made safe for logs and terminals: bytes
 * outside printable ASCII become '?', and every run of at least
 * API_ERR_SECRET_RUN base64/base64url characters - the shape of a bearer
 * token, a JWT segment, a service-token secret or a license key - becomes
 * "[redacted]". "..." marks a cut. The output never exceeds the input
 * budget: "[redacted]" (10 bytes) replaces at least 20.
 */
static void sanitize_text(char *out, const char *s, size_t len)
{
    /*
     * Redaction runs over the whole input and the cut applies to the
     * sanitized output, so a token straddling the cut is never partly kept.
     */
    size_t i = 0, o = 0;
    bool cut = false;
    while (i < len) {
        size_t run = i, add;
        char tmp[10];
        const char *src;
        while (run < len && token_char((unsigned char)s[run])) ++run;
        if (run - i >= API_ERR_SECRET_RUN) {
            src = "[redacted]";
            add = 10;
            i = run;
        } else if (run > i) {
            src = s + i;
            add = run - i;
            i = run;
        } else {
            tmp[0] = (unsigned char)s[i] >= 0x20 && (unsigned char)s[i] < 0x7f ? s[i] : '?';
            src = tmp;
            add = 1;
            ++i;
        }
        if (o + add > API_ERR_TEXT_CUT) {
            add = API_ERR_TEXT_CUT - o;
            memcpy(out + o, src, add);
            o += add;
            cut = true;
            break;
        }
        memcpy(out + o, src, add);
        o += add;
    }
    if (cut) {
        memcpy(out + o, "...", 3);
        o += 3;
    }
    out[o] = '\0';
}

void ws_cf_api_err_clear(ws_cf_api_err_t *err)
{
    if (!err) return;
    ws_zeroize(err, sizeof(*err)); /* all-zero is the cleared state: !is_api_err */
}

void ws_cf_api_err_parse(int status, const char *body, size_t len, ws_cf_api_err_t *out)
{
    /*
     * The raw body is never kept: an error answer may echo a token, a JWT
     * or a license key, and this error ends up in logs and on stderr. Only
     * the status, the numeric code and a sanitized message survive.
     */
    *out = (ws_cf_api_err_t){.is_api_err = true, .http_status = status};
    ws_json_t *root;
    if (ws_json_parse(body, len, &root, NULL, 0) == 0) {
        const ws_json_t *first = ws_json_array_get(ws_json_obj_get(root, "errors"), 0);
        int64_t code = ws_json_get_i64(first, "code", 0);
        if (code >= INT_MIN && code <= INT_MAX) out->code = (int)code;
        const char *msg;
        size_t n;
        if (ws_json_as_str(ws_json_obj_get(first, "message"), &msg, &n) == 0)
            sanitize_text(out->message, msg, n);
        ws_json_free(root);
    }
}

void ws_cf_api_err_format(const ws_cf_api_err_t *e, char *buf, size_t cap)
{
    if (e->message[0])
        ws_err_set(buf, cap, "cloudflare api: HTTP %d: code %d: %s", e->http_status, e->code, e->message);
    else if (e->code)
        ws_err_set(buf, cap, "cloudflare api: HTTP %d: code %d", e->http_status, e->code);
    else
        ws_err_set(buf, cap, "cloudflare api: HTTP %d", e->http_status);
}

bool ws_cf_is_unauthorized(const ws_cf_api_err_t *e)
{
    return e && e->is_api_err && (e->http_status == 401 || e->code == 2016);
}

bool ws_cf_is_rate_limited(const ws_cf_api_err_t *e)
{
    return e && e->is_api_err && e->http_status == 429;
}

#define FIELD(obj, dst, key, field) ws_json_field_str(obj, key, (dst)->field, sizeof((dst)->field))
#define STR(obj, src, key, field) ws_json_obj_set_str(obj, key, (src)->field)
#define OPT(obj, src, key, field) ((src)->field[0] ? STR(obj, src, key, field) : 0)

static bool object_or_null(const ws_json_t *v)
{
    return ws_json_is_null(v) || ws_json_type(v) == WS_JSON_OBJECT;
}

int ws_cf_account_from_json(const ws_json_t *obj, ws_cf_account_t *out, char *err, size_t cap)
{
    *out = (ws_cf_account_t){0};
    if (!object_or_null(obj) ||
        FIELD(obj, out, "id", id) < 0 ||
        FIELD(obj, out, "account_type", account_type) < 0 ||
        ws_json_field_bool(obj, "warp_plus", &out->warp_plus) < 0 ||
        FIELD(obj, out, "license", license) < 0 ||
        ws_json_field_i64(obj, "premium_data", &out->premium_data) < 0 ||
        ws_json_field_i64(obj, "quota", &out->quota) < 0 ||
        FIELD(obj, out, "organization", organization) < 0) {
        ws_zeroize(out, sizeof(*out));
        return ws_err_set(err, cap, "decode account: invalid field");
    }
    return 0;
}

ws_json_t *ws_cf_account_to_json(const ws_cf_account_t *a)
{
    ws_json_t *obj = ws_json_new_obj();
    int rc = STR(obj, a, "id", id);
    rc |= STR(obj, a, "account_type", account_type);
    rc |= ws_json_obj_set_bool(obj, "warp_plus", a->warp_plus);
    rc |= OPT(obj, a, "license", license);
    if (a->premium_data) rc |= ws_json_obj_set_i64(obj, "premium_data", a->premium_data);
    if (a->quota) rc |= ws_json_obj_set_i64(obj, "quota", a->quota);
    rc |= OPT(obj, a, "organization", organization);
    if (rc) {
        ws_json_free(obj);
        return NULL;
    }
    return obj;
}

static int decode_peer(const ws_json_t *obj, ws_cf_peer_t *peer)
{
    const ws_json_t *ep = NULL, *ports = NULL;
    ws_cf_endpoint_t *e = &peer->endpoint;
    if (!object_or_null(obj) || FIELD(obj, peer, "public_key", public_key) < 0 ||
        ws_json_field_obj(obj, "endpoint", &ep) < 0 ||
        FIELD(ep, e, "host", host) < 0 || FIELD(ep, e, "v4", v4) < 0 ||
        FIELD(ep, e, "v6", v6) < 0 || ws_json_field_arr(ep, "ports", &ports) < 0)
        return -1;

    for (size_t i = 0; i < ws_json_array_len(ports); ++i) {
        int64_t port;
        const ws_json_t *v = ws_json_array_get(ports, i);
        if (ws_json_as_i64(v, &port) == 0 && port > 0 && port <= 65535 &&
            e->port_count < WS_CF_MAX_PORTS)
            e->ports[e->port_count++] = (int)port;
    }
    return 0;
}

int ws_cf_config_from_json(const ws_json_t *obj, ws_cf_config_t *out, char *err, size_t cap)
{
    const ws_json_t *iface = NULL, *addrs = NULL, *peers = NULL;
    *out = (ws_cf_config_t){0};
    if (!object_or_null(obj) || FIELD(obj, out, "client_id", client_id) < 0 ||
        ws_json_field_obj(obj, "interface", &iface) < 0 ||
        ws_json_field_obj(iface, "addresses", &addrs) < 0 ||
        FIELD(addrs, out, "v4", addr_v4) < 0 || FIELD(addrs, out, "v6", addr_v6) < 0 ||
        ws_json_field_arr(obj, "peers", &peers) < 0)
        goto invalid;

    out->peer_count = ws_json_array_len(peers);
    if (out->peer_count > WS_CF_MAX_PEERS) goto invalid;
    for (size_t i = 0; i < out->peer_count; ++i)
        if (decode_peer(ws_json_array_get(peers, i), &out->peers[i]) < 0) goto invalid;
    return 0;

invalid:
    *out = (ws_cf_config_t){0};
    return ws_err_set(err, cap, "decode config: invalid field");
}

static ws_json_t *encode_peer(const ws_cf_peer_t *peer)
{
    ws_json_t *obj = ws_json_new_obj(), *ep = ws_json_new_obj();
    const ws_cf_endpoint_t *e = &peer->endpoint;
    int rc = STR(obj, peer, "public_key", public_key);
    rc |= OPT(ep, e, "host", host);
    rc |= STR(ep, e, "v4", v4);
    rc |= STR(ep, e, "v6", v6);
    if (e->port_count > WS_CF_MAX_PORTS) {
        rc = -1;
    } else if (e->port_count) {
        ws_json_t *ports = ws_json_new_arr();
        for (size_t j = 0; j < e->port_count; ++j)
            rc |= ws_json_arr_push(ports, ws_json_new_i64(e->ports[j]));
        rc |= ws_json_obj_set(ep, "ports", ports);
    }
    rc |= ws_json_obj_set(obj, "endpoint", ep);
    if (rc) {
        ws_json_free(obj);
        return NULL;
    }
    return obj;
}

ws_json_t *ws_cf_config_to_json(const ws_cf_config_t *c)
{
    if (c->peer_count > WS_CF_MAX_PEERS) return NULL;
    ws_json_t *obj = ws_json_new_obj(), *iface = ws_json_new_obj(), *addrs = ws_json_new_obj();
    int rc = STR(obj, c, "client_id", client_id);
    rc |= STR(addrs, c, "v4", addr_v4);
    rc |= STR(addrs, c, "v6", addr_v6);
    rc |= ws_json_obj_set(iface, "addresses", addrs);
    rc |= ws_json_obj_set(obj, "interface", iface);
    ws_json_t *peers = c->peer_count ? ws_json_new_arr() : ws_json_new_null();
    for (size_t i = 0; i < c->peer_count; ++i)
        rc |= ws_json_arr_push(peers, encode_peer(&c->peers[i]));
    rc |= ws_json_obj_set(obj, "peers", peers);
    if (rc) {
        ws_json_free(obj);
        return NULL;
    }
    return obj;
}

int ws_cf_decode_device(const char *body, size_t len, ws_cf_device_t *out,
                        ws_cf_api_err_t *api_err, char *err, size_t cap)
{
    ws_cf_api_err_clear(api_err);
    *out = (ws_cf_device_t){0};
    ws_json_t *root;
    if (ws_json_parse(body, len, &root, err, cap) < 0)
        return ws_err_prefix(err, cap, "decode device");
    const ws_json_t *obj = root, *policy = NULL;
    bool success;
    if (ws_json_field_bool(root, "success", &success) == 1) {
        if (!success) {
            ws_cf_api_err_t ae;
            ws_cf_api_err_parse(200, body, len, &ae);
            if (api_err) *api_err = ae;
            ws_cf_api_err_format(&ae, err, cap);
            ws_zeroize(&ae, sizeof(ae));
            ws_json_free(root);
            return WS_ERR;
        }
        obj = ws_json_obj_get(root, "result");
    }

    int rc = 0;
    if (!object_or_null(obj) || FIELD(obj, out, "id", id) < 0 ||
        FIELD(obj, out, "token", token) < 0 || FIELD(obj, out, "key", key) < 0 ||
        FIELD(obj, out, "name", name) < 0 || ws_json_field_obj(obj, "policy", &policy) < 0 ||
        FIELD(policy, &out->policy, "tunnel_protocol", tunnel_protocol) < 0) {
        rc = ws_err_set(err, cap, "decode device: invalid field");
    } else if (ws_cf_account_from_json(ws_json_obj_get(obj, "account"), &out->account, err, cap) < 0 ||
               ws_cf_config_from_json(ws_json_obj_get(obj, "config"), &out->config, err, cap) < 0) {
        rc = ws_err_prefix(err, cap, "decode device");
    } else if (!out->id[0]) {
        rc = ws_err_set(err, cap, "decode device: missing id");
    }
    out->has_policy = policy != NULL;
    ws_json_free(root);
    if (rc < 0) ws_cf_device_free(out);
    return rc;
}

static int interface_addr(const char *s, bool v4, ws_ip_t *out)
{
    size_t n;
    s = ws_trim_span(s, strlen(s), &n);
    const char *slash = memchr(s, '/', n);
    if (slash) n = (size_t)(slash - s);
    ws_ip_t addr;
    if (ws_ip_parsen(s, n, &addr) < 0 || (v4 ? !ws_ip_is_v4(&addr) : !ws_ip_is_v6(&addr)))
        return -1;
    *out = addr;
    return 0;
}

int ws_cf_config_addr_v4(const ws_cf_config_t *c, ws_ip_t *out)
{
    return interface_addr(c->addr_v4, true, out);
}

int ws_cf_config_addr_v6(const ws_cf_config_t *c, ws_ip_t *out)
{
    return interface_addr(c->addr_v6, false, out);
}

int ws_cf_config_reserved(const ws_cf_config_t *c, uint8_t out[3], char *err, size_t cap)
{
    memset(out, 0, 3);
    size_t n = strlen(c->client_id), decoded;
    uint8_t bytes[WS_CF_CLIENT_ID_MAX];
    if (!n) return ws_err_set(err, cap, "registration has no client_id");
    if (ws_b64_decode(c->client_id, n, WS_B64_STD, bytes, sizeof(bytes), &decoded) < 0) {
        while (n && c->client_id[n - 1] == '=') --n;
        if (ws_b64_decode(c->client_id, n, WS_B64_STD_RAW, bytes, sizeof(bytes), &decoded) < 0)
            return ws_err_set(err, cap, "decode client_id: invalid base64");
    }
    if (decoded != 3) return ws_err_set(err, cap, "client_id decodes to %zu bytes, want 3", decoded);
    memcpy(out, bytes, 3);
    return 0;
}

int ws_cf_endpoint_addr(const ws_cf_endpoint_t *e, int family, ws_ip_t *out, char *err, size_t cap)
{
    const char *s = family == 6 ? e->v6 : e->v4;
    if (!*s) return ws_err_set(err, cap, "no IPv%d endpoint", family);
    ws_endpoint_t ep;
    if (ws_endpoint_parse(s, &ep) == 0) {
        *out = ep.ip;
        return 0;
    }
    size_t n = strlen(s);
    while (n && (*s == '[' || *s == ']')) { ++s; --n; }
    while (n && (s[n - 1] == '[' || s[n - 1] == ']')) --n;
    if (ws_ip_parsen(s, n, out) < 0)
        return ws_err_set(err, cap, "invalid IPv%d endpoint address", family);
    return 0;
}

int ws_cf_config_validate(const ws_cf_config_t *c, char *err, size_t cap)
{
    ws_ip_t ip;
    if (!c->peer_count || !c->peers[0].public_key[0])
        return ws_err_set(err, cap, "registration has no peer");
    if (ws_cf_config_addr_v4(c, &ip) < 0 && ws_cf_config_addr_v6(c, &ip) < 0)
        return ws_err_set(err, cap, "registration has no interface address");
    const ws_cf_endpoint_t *e = &c->peers[0].endpoint;
    if (ws_cf_endpoint_addr(e, 4, &ip, NULL, 0) < 0 && ws_cf_endpoint_addr(e, 6, &ip, NULL, 0) < 0)
        return ws_err_set(err, cap, "registration has no endpoint address");
    return 0;
}

size_t ws_cf_endpoint_port_list(const ws_cf_endpoint_t *e, int out[WS_CF_MAX_PORTS])
{
    size_t n = 0;
    for (size_t i = 0; i < e->port_count && i < WS_CF_MAX_PORTS; ++i)
        if (e->ports[i] > 0 && e->ports[i] <= 65535) out[n++] = e->ports[i];
    if (n) return n;
    memcpy(out, ws_cf_default_ports, sizeof(ws_cf_default_ports));
    return WS_CF_DEFAULT_PORT_COUNT;
}

bool ws_cf_config_equal(const ws_cf_config_t *a, const ws_cf_config_t *b)
{
    if (strcmp(a->client_id, b->client_id) || strcmp(a->addr_v4, b->addr_v4) ||
        strcmp(a->addr_v6, b->addr_v6) || a->peer_count != b->peer_count ||
        a->peer_count > WS_CF_MAX_PEERS)
        return false;
    for (size_t i = 0; i < a->peer_count; ++i) {
        const ws_cf_endpoint_t *x = &a->peers[i].endpoint, *y = &b->peers[i].endpoint;
        if (strcmp(a->peers[i].public_key, b->peers[i].public_key) ||
            strcmp(x->host, y->host) || strcmp(x->v4, y->v4) || strcmp(x->v6, y->v6) ||
            x->port_count != y->port_count || x->port_count > WS_CF_MAX_PORTS ||
            memcmp(x->ports, y->ports, x->port_count * sizeof(x->ports[0])))
            return false;
    }
    return true;
}

int ws_cfapi_jwt_account_id(const char *jwt, char *out, size_t out_cap, char *err, size_t cap)
{
    if (out_cap) out[0] = '\0';
    const char *start = strchr(jwt, '.');
    const char *end = start ? strchr(++start, '.') : NULL;
    if (!end || strchr(end + 1, '.')) return ws_err_set(err, cap, "malformed JWT");
    size_t n = (size_t)(end - start), capacity = ws_b64_decoded_max(n), len;
    uint8_t *payload = malloc(capacity ? capacity : 1);
    if (!payload) return ws_err_set(err, cap, "decode JWT payload: out of memory");
    int rc;
    ws_json_t *claims = NULL;
    if (ws_b64_decode(start, n, WS_B64_URL_RAW, payload, capacity, &len) < 0)
        rc = ws_err_set(err, cap, "decode JWT payload: invalid base64url");
    else if (ws_json_parse((const char *)payload, len, &claims, NULL, 0) < 0 ||
             !object_or_null(claims) || ws_json_field_str(claims, "account_id", out, out_cap) < 0)
        rc = ws_err_set(err, cap, "decode JWT claims: invalid account_id or JSON");
    else if (!out_cap || !out[0])
        rc = ws_err_set(err, cap, "JWT has no account_id claim");
    else
        rc = 0;
    ws_json_free(claims);
    ws_zeroize(payload, capacity);
    free(payload);
    return rc;
}

static int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool percent_valid(const char *s, const char *end)
{
    while (s < end) {
        if (*s++ == '%') {
            if (end - s < 2 || hex_digit((unsigned char)s[0]) < 0 ||
                hex_digit((unsigned char)s[1]) < 0)
                return false;
            s += 2;
        }
    }
    return true;
}

static bool redirect_target_valid(const char *s, const char *end)
{
    if (!percent_valid(s, end)) return false;
    const char *p = s;
    while (p < end && *p != '/' && *p != ':') ++p;
    if (p < end && *p == ':') {
        if (p == s) return false;
        for (const char *q = s; q < p; ++q) {
            bool letter = (*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z');
            if (!letter && (q == s || !((*q >= '0' && *q <= '9') || strchr("+.-", *q))))
                return false;
        }
        s = p + 1;
    }
    if (end - s >= 2 && s[0] == '/' && s[1] == '/') {
        s += 2;
        p = memchr(s, '/', (size_t)(end - s));
        if (!p) p = end;
        const char *left = memchr(s, '[', (size_t)(p - s));
        const char *right = memchr(s, ']', (size_t)(p - s));
        if (memchr(s, ' ', (size_t)(p - s)) || (!!left != !!right) ||
            (left && right && (left >= right || (right + 1 < p && right[1] != ':'))))
            return false;
    }
    return true;
}

static char query_byte(const char **p)
{
    unsigned char c = (unsigned char)*(*p)++;
    if (c == '%') {
        c = (unsigned char)(16 * hex_digit((unsigned char)(*p)[0]) + hex_digit((unsigned char)(*p)[1]));
        *p += 2;
    } else if (c == '+') {
        c = ' ';
    }
    return (char)c;
}

int ws_cfapi_token_from_warp_url(const char *loc, ws_buf_t *out, char *err, size_t cap)
{
    ws_buf_reset(out);
    if (!loc) return ws_err_set(err, cap, "no token in redirect");
    for (const unsigned char *p = (const unsigned char *)loc; *p; ++p)
        if (*p < 32 || *p == 127) return ws_err_set(err, cap, "malformed URL");
    const char *fragment = strchr(loc, '#');
    const char *end = fragment ? fragment : loc + strlen(loc);
    const char *query = memchr(loc, '?', (size_t)(end - loc));
    if (!redirect_target_valid(loc, query ? query : end) ||
        (fragment && !percent_valid(fragment + 1, fragment + strlen(fragment))))
        return ws_err_set(err, cap, "malformed URL");

    for (const char *p = query ? query + 1 : end; p < end;) {
        const char *next = memchr(p, '&', (size_t)(end - p));
        if (!next) next = end;
        const char *eq = memchr(p, '=', (size_t)(next - p));
        if (eq && !memchr(p, ';', (size_t)(next - p)) && percent_valid(p, next)) {
            const char *key = p, *want = "token";
            while (key < eq && *want && query_byte(&key) == *want) ++want;
            if (key == eq && !*want) {
                for (p = eq + 1; p < next;) {
                    char c = query_byte(&p);
                    if (!c || ws_buf_append_char(out, c) < 0) {
                        ws_buf_reset(out);
                        return ws_err_set(err, cap, "malformed URL");
                    }
                }
                break;
            }
        }
        p = next < end ? next + 1 : end;
    }
    return out->len ? 0 : ws_err_set(err, cap, "no token in redirect");
}
