#include "ws_cfapi.h"
#include "ws_config.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define API_PATH_LIMIT (WS_CF_URL_MAX + 6 * WS_CF_ID_MAX + 64)

typedef struct https_target {
    char host[WS_CF_HOST_MAX];
    char authority[WS_CF_HOST_MAX];
    uint16_t port;
    const char *path;
} https_target_t;

static bool alnum_ascii(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int parse_https(const char *url, https_target_t *target)
{
    if (strncmp(url, "https://", 8)) return -1;
    const char *host = url + 8;
    size_t authority_len = strcspn(host, "/?#");
    const char *end = host + authority_len, *port;
    if (!authority_len || ws_str_copyn(target->authority, sizeof(target->authority), host, authority_len) < 0)
        return -1;
    if (*host == '[') {
        ++host;
        const char *bracket = memchr(host, ']', (size_t)(end - host));
        if (!bracket || (bracket + 1 < end && bracket[1] != ':') ||
            !memchr(host, ':', (size_t)(bracket - host)))
            return -1;
        ws_ip_t ip;
        if (ws_str_copyn(target->host, sizeof(target->host), host, (size_t)(bracket - host)) < 0 ||
            ws_ip_parse(target->host, &ip) < 0)
            return -1;
        port = bracket + 1;
    } else {
        port = memchr(host, ':', authority_len);
        if (!port) port = end;
        if (port == host || ws_str_copyn(target->host, sizeof(target->host), host, (size_t)(port - host)) < 0)
            return -1;
        for (const unsigned char *p = (const unsigned char *)target->host; *p; ++p)
            if (!alnum_ascii(*p) && !strchr("._-", *p)) return -1;
    }
    target->port = 443;
    if (port < end) {
        ++port;
        if (ws_parse_u16(port, (size_t)(end - port), &target->port) < 0 || !target->port) return -1;
    }
    target->path = end;
    if (strchr(end, '#')) return -1;
    for (const unsigned char *p = (const unsigned char *)end; *p; ++p)
        if (*p <= 32 || *p == 127) return -1;
    return 0;
}

static int escape_segment(ws_buf_t *out, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        int rc = alnum_ascii(*p) || strchr("-._~", *p) ?
            ws_buf_append_char(out, (char)*p) : ws_buf_appendf(out, "%%%02X", (unsigned int)*p);
        if (rc < 0) return rc;
    }
    return 0;
}

void ws_cfapi_client_init(ws_cfapi_client_t *c)
{
    *c = (ws_cfapi_client_t){
        .consumer_base_url = WS_CF_CONSUMER_BASE, .zt_base_url = WS_CF_ZT_BASE,
        .consumer_android_hello = true, .timeout_ms = WS_CF_REQUEST_TIMEOUT_MS
    };
}

static int request(const ws_cfapi_client_t *c, const char *url, const char *suffix, bool android,
                   const char *method, const ws_http_header_t *headers, size_t header_count,
                   const ws_buf_t *body, size_t max_body, ws_http_resp_t *resp, char *err, size_t cap)
{
    ws_http_resp_init(resp);
    https_target_t target;
    if (parse_https(url, &target) < 0)
        return ws_err_set(err, cap, "invalid HTTPS API URL");
    ws_buf_t path;
    ws_buf_init(&path, API_PATH_LIMIT);
    size_t prefix = strlen(target.path);
    if (*suffix && strchr(target.path, '?'))
        return ws_err_set(err, cap, "invalid HTTPS API base URL");
    while (*suffix && prefix && target.path[prefix - 1] == '/') --prefix;
    int rc = 0;
    if (!*suffix && target.path[0] != '/') rc = ws_buf_append_char(&path, '/');
    rc |= ws_buf_append(&path, target.path, prefix);
    rc |= ws_buf_append_str(&path, suffix);
    if (rc < 0) {
        ws_buf_free(&path);
        return ws_err_set(err, cap, "API request path is too long");
    }

    int64_t deadline = ws_deadline_after_ms(c->timeout_ms > 0 ? c->timeout_ms : WS_CF_REQUEST_TIMEOUT_MS);
    int fd;
    rc = ws_tcp_dial(target.host, target.port, deadline, c->stop, &fd, err, cap);
    if (!rc) {
        ws_tls_opts_t opts = {.server_name = target.host, .android_hello = android,
                             .ca_file = c->ca_file, .insecure_skip_verify = c->insecure_skip_verify};
        ws_tls_conn_t *conn;
        rc = ws_tls_connect_fd(fd, &opts, deadline, c->stop, &conn, err, cap);
        if (!rc) {
            ws_http_req_t req = {.method = method, .host = target.authority, .path = ws_buf_cstr(&path),
                                 .headers = headers, .header_count = header_count,
                                 .body = body ? ws_buf_cstr(body) : NULL,
                                 .body_len = body ? body->len : 0, .max_body = max_body};
            rc = ws_http_roundtrip(conn, &req, deadline, c->stop, resp, err, cap);
            ws_tls_close(conn);
        } else {
            (void)close(fd);
        }
    }
    ws_buf_free(&path);
    return rc;
}

static int api_call(const ws_cfapi_client_t *c, bool consumer, const char *method, const char *suffix,
                    const char *token, const char *jwt, ws_json_t *json, ws_cf_device_t *device,
                    ws_cf_account_t *account, ws_cf_api_err_t *api_err, char *err, size_t cap)
{
    ws_cf_api_err_clear(api_err);
    ws_http_header_t h[5];
    size_t count = 0;
    if (consumer) {
        h[count++] = (ws_http_header_t){"User-Agent", WS_CF_CONSUMER_UA};
        h[count++] = (ws_http_header_t){"CF-Client-Version", WS_CF_CONSUMER_CV};
        h[count++] = (ws_http_header_t){"Connection", "Keep-Alive"};
    } else {
        h[count++] = (ws_http_header_t){"User-Agent", "Go-http-client/1.1"};
    }
    if (jwt) h[count++] = (ws_http_header_t){"Cf-Access-Jwt-Assertion", jwt};
    ws_buf_t auth, body;
    ws_buf_init_secret(&auth, WS_CF_TOKEN_MAX + 7);
    ws_buf_init_secret(&body, WS_CF_MAX_RESPONSE);
    int rc = 0;
    if (token && (!consumer || *token)) {
        rc |= ws_buf_appendf(&auth, "Bearer %s", token);
        h[count++] = (ws_http_header_t){"Authorization", ws_buf_cstr(&auth)};
    }
    if (json) {
        rc |= ws_json_stringify(json, false, &body);
        h[count++] = (ws_http_header_t){"Content-Type", "application/json; charset=UTF-8"};
    }
    if (rc < 0) {
        rc = ws_err_set(err, cap, "encode API request: out of memory or request too large");
    } else {
        ws_http_resp_t resp;
        rc = request(c, consumer ? c->consumer_base_url : c->zt_base_url, suffix,
                     consumer && c->consumer_android_hello, method, h, count,
                     json ? &body : NULL, 0, &resp, err, cap);
        const char *data = ws_buf_cstr(&resp.body);
        if (!rc && (resp.status < 200 || resp.status >= 300)) {
            ws_cf_api_err_t ae;
            ws_cf_api_err_parse(resp.status, data, resp.body.len, &ae);
            if (api_err) *api_err = ae;
            ws_cf_api_err_format(&ae, err, cap);
            ws_zeroize(&ae, sizeof(ae));
            rc = WS_ERR;
        } else if (!rc && device) {
            rc = ws_cf_decode_device(data, resp.body.len, device, api_err, err, cap);
        } else if (!rc && account) {
            ws_json_t *obj;
            if (ws_json_parse(data, resp.body.len, &obj, err, cap) < 0) {
                rc = ws_err_prefix(err, cap, "decode account");
            } else {
                rc = ws_cf_account_from_json(obj, account, err, cap);
                ws_json_free(obj);
            }
        }
        ws_http_resp_free(&resp);
    }
    ws_buf_free_zero(&body);
    ws_buf_free_zero(&auth);
    return rc;
}

static int registration(const ws_cfapi_client_t *c, bool consumer, const char *jwt, ws_json_t *body,
                        int encode, ws_cf_device_t *out, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    int rc = encode < 0 ? ws_err_set(err, cap, "encode registration request: out of memory") :
        api_call(c, consumer, "POST", consumer ? "/" WS_CF_CONSUMER_VERSION "/reg" : "/v0/reg",
                 NULL, jwt, body, out, NULL, ae, err, cap);
    ws_json_free(body);
    return rc;
}

int ws_cfapi_register_consumer(const ws_cfapi_client_t *c, const char *key, ws_cf_device_t *out,
                               ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    char tos[WS_RFC3339_MAX];
    if (ws_time_format_rfc3339_now(tos, sizeof(tos)) < 0)
        return ws_err_set(err, cap, "format registration time");
    ws_json_t *obj = ws_json_new_obj();
    int rc = ws_json_obj_set_str(obj, "key", key);
    rc |= ws_json_obj_set_str(obj, "install_id", "");
    rc |= ws_json_obj_set_str(obj, "fcm_token", "");
    rc |= ws_json_obj_set_str(obj, "tos", tos);
    rc |= ws_json_obj_set_str(obj, "model", "warpsocks");
    rc |= ws_json_obj_set_str(obj, "serial_number", "");
    rc |= ws_json_obj_set_str(obj, "os_version", "16.0.0");
    rc |= ws_json_obj_set_str(obj, "key_type", "curve25519");
    rc |= ws_json_obj_set_str(obj, "tunnel_type", "wireguard");
    rc |= ws_json_obj_set_str(obj, "locale", "en_US");
    return registration(c, true, NULL, obj, rc, out, ae, err, cap);
}

int ws_cfapi_register_zt(const ws_cfapi_client_t *c, const char *jwt, const ws_cf_zt_reg_req_t *req,
                         ws_cf_device_t *out, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    ws_json_t *obj = ws_json_new_obj();
    int rc = ws_json_obj_set_str(obj, "type", req->type);
    rc |= ws_json_obj_set_str(obj, "key", req->key);
    if (req->name[0]) rc |= ws_json_obj_set_str(obj, "name", req->name);
    if (req->model[0]) rc |= ws_json_obj_set_str(obj, "model", req->model);
    if (req->os_version[0]) rc |= ws_json_obj_set_str(obj, "os_version", req->os_version);
    if (req->tos[0]) rc |= ws_json_obj_set_str(obj, "tos", req->tos);
    return registration(c, false, jwt, obj, rc, out, ae, err, cap);
}

static int existing(const ws_cfapi_client_t *c, bool consumer, const char *method, const char *account_id,
                    const char *id, const char *token, const char *license, ws_cf_device_t *device,
                    ws_cf_account_t *account, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    ws_buf_t path;
    ws_buf_init(&path, API_PATH_LIMIT);
    int rc;
    if (consumer) {
        rc = ws_buf_append_str(&path, "/" WS_CF_CONSUMER_VERSION "/reg/");
    } else {
        rc = ws_buf_append_str(&path, "/v1/accounts/");
        rc |= escape_segment(&path, account_id);
        rc |= ws_buf_append_str(&path, "/reg/");
    }
    rc |= escape_segment(&path, id);
    ws_json_t *body = NULL;
    if (license) {
        rc |= ws_buf_append_str(&path, "/account");
        body = ws_json_new_obj();
        rc |= ws_json_obj_set_str(body, "license", license);
    }
    if (rc < 0) {
        rc = ws_err_set(err, cap, "encode API request: out of memory or request too large");
    } else {
        rc = api_call(c, consumer, method, ws_buf_cstr(&path), token, NULL, body, device, account, ae, err, cap);
    }
    ws_json_free(body);
    ws_buf_free(&path);
    return rc;
}

int ws_cfapi_get_consumer(const ws_cfapi_client_t *c, const char *id, const char *token, ws_cf_device_t *out,
                          ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    return existing(c, true, "GET", NULL, id, token, NULL, out, NULL, ae, err, cap);
}

int ws_cfapi_set_license(const ws_cfapi_client_t *c, const char *id, const char *token, const char *license,
                         ws_cf_account_t *out, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    return existing(c, true, "PUT", NULL, id, token, license, NULL, out, ae, err, cap);
}

int ws_cfapi_delete_consumer(const ws_cfapi_client_t *c, const char *id, const char *token,
                             ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    return existing(c, true, "DELETE", NULL, id, token, NULL, NULL, NULL, ae, err, cap);
}

int ws_cfapi_get_zt(const ws_cfapi_client_t *c, const char *account_id, const char *id, const char *token,
                    ws_cf_device_t *out, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    return existing(c, false, "GET", account_id, id, token, NULL, out, NULL, ae, err, cap);
}

int ws_cfapi_delete_zt(const ws_cfapi_client_t *c, const char *account_id, const char *id, const char *token,
                       ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    return existing(c, false, "DELETE", account_id, id, token, NULL, NULL, NULL, ae, err, cap);
}

int ws_cfapi_fetch_access_jwt(const ws_cfapi_client_t *c, const char *team, const char *client_id,
                              const char *client_secret, ws_buf_t *jwt_out, char *err, size_t cap)
{
    ws_buf_reset(jwt_out);
    char url[WS_CF_URL_MAX];
    const char *target = c->access_url;
    if (!*target) {
        if (!ws_config_valid_team(team)) return ws_err_set(err, cap, "invalid Zero Trust team name");
        int n = snprintf(url, sizeof(url), "https://%s.cloudflareaccess.com/warp", team);
        if (n < 0 || (size_t)n >= sizeof(url)) return ws_err_set(err, cap, "Access URL is too long");
        target = url;
    }
    const ws_http_header_t h[] = {{"User-Agent", "Go-http-client/1.1"}, {"CF-Access-Client-Id", client_id},
                                  {"CF-Access-Client-Secret", client_secret}};
    ws_http_resp_t resp;
    int rc = request(c, target, "", false, "GET", h, sizeof(h) / sizeof(h[0]), NULL,
                     WS_CF_MAX_ACCESS_BODY, &resp, err, cap);
    if (!rc) {
        if (resp.status == 403) {
            rc = ws_err_set(err, cap, "access rejected the service token (HTTP 403): check ZT_CLIENT_ID/SECRET "
                            "and that a device enrollment rule with the Service Auth action includes it");
        } else if (resp.status < 300 || resp.status >= 400) {
            const char *body = ws_buf_cstr(&resp.body);
            rc = ws_err_set(err, cap, "access /warp: unexpected HTTP %d: %.200s%s", resp.status,
                            body, resp.body.len > 200 ? "..." : "");
        } else {
            rc = ws_cfapi_token_from_warp_url(resp.location, jwt_out, err, cap);
            if (rc < 0) rc = ws_err_prefix(err, cap, "access /warp redirect");
        }
    }
    ws_http_resp_free(&resp);
    return rc;
}
