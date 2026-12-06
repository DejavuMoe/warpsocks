/*
 * ws_cfapi.h - Cloudflare WARP device registration API (consumer and Zero
 * Trust), plus the TLS and HTTP/1.1 transport it runs on.
 *
 * Port of the Go version's internal/cfapi. Source layout (see Makefile):
 *
 *   src/cfapi_types.c  everything in the "data model" and "pure helpers"
 *                      sections: no I/O, no OpenSSL. watchdog.c links
 *                      against this file alone.
 *   src/cfapi_tls.c    ws_tls_* and ws_http_*: the only file besides
 *                      identity.c that includes OpenSSL headers.
 *   src/cfapi.c        ws_cfapi_* API calls, built on ws_http_*.
 *
 * Strings are fixed-size fields. A value from the API or from identity.json
 * that does not fit is a decode error ("field <name> is too long"), never a
 * silent truncation.
 *
 * Network functions return WS_OK, WS_ERR, WS_ERR_TIMEOUT or WS_ERR_STOPPED.
 * Tokens, JWTs and license keys never appear in error text.
 */
#ifndef WS_CFAPI_H
#define WS_CFAPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ws_json.h"
#include "ws_util.h"

/* ------------------------------------------------------------- constants */

#define WS_CF_CONSUMER_BASE "https://api.cloudflareclient.com"
#define WS_CF_CONSUMER_VERSION "v0a5641"
#define WS_CF_CONSUMER_UA "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
#define WS_CF_CONSUMER_CV "a-6.38.9-5641"
#define WS_CF_ZT_BASE "https://api.devices.cloudflare.com"

#define WS_CF_REQUEST_TIMEOUT_MS 45000      /* one API request, connect to last byte */
#define WS_CF_MAX_RESPONSE ((size_t)1 << 20) /* API response bodies are read up to 1 MiB */
#define WS_CF_MAX_ACCESS_BODY ((size_t)64 << 10)

/* Field sizes, including the terminating NUL. */
#define WS_CF_ID_MAX 128
#define WS_CF_TOKEN_MAX 1024
#define WS_CF_KEY_MAX 64 /* a base64 WireGuard key is 44 characters */
#define WS_CF_NAME_MAX 256
#define WS_CF_TYPE_MAX 64
#define WS_CF_LICENSE_MAX 128
#define WS_CF_CLIENT_ID_MAX 32
#define WS_CF_ADDR_MAX 96
#define WS_CF_HOST_MAX 272
#define WS_CF_URL_MAX 512
#define WS_CF_ERR_TEXT_MAX 256

#define WS_CF_MAX_PEERS 4
#define WS_CF_MAX_PORTS 16 /* bounds the port list taken from the API (it sends four) */

/* Used when the API returns no usable port: 2408, 500, 1701, 4500. */
#define WS_CF_DEFAULT_PORT_COUNT 4
extern const int ws_cf_default_ports[WS_CF_DEFAULT_PORT_COUNT];

/* ------------------------------------------------------------ data model */

/* JSON: {"id","account_type","warp_plus","license"?,"premium_data"?,"quota"?,"organization"?} */
typedef struct ws_cf_account {
    char id[WS_CF_ID_MAX];
    char account_type[WS_CF_TYPE_MAX];
    bool warp_plus;
    char license[WS_CF_LICENSE_MAX];   /* omitted when empty; secret */
    int64_t premium_data;              /* omitted when 0 */
    int64_t quota;                     /* omitted when 0 */
    char organization[WS_CF_NAME_MAX]; /* omitted when empty */
} ws_cf_account_t;

/* JSON: {"tunnel_protocol"?} */
typedef struct ws_cf_policy {
    char tunnel_protocol[WS_CF_TYPE_MAX];
} ws_cf_policy_t;

/* JSON: {"host"?,"v4","v6","ports"?} */
typedef struct ws_cf_endpoint {
    char host[WS_CF_HOST_MAX]; /* omitted when empty */
    char v4[WS_CF_ADDR_MAX];   /* "162.159.192.1:0" */
    char v6[WS_CF_ADDR_MAX];   /* "[2606:4700:d0::a29f:c001]:0" */
    /*
     * The ports of the JSON list that are in 1..65535, in order, at most
     * WS_CF_MAX_PORTS of them; other entries are dropped while decoding
     * (the Go version dropped them in PortList). Written back as "ports"
     * and omitted when port_count is 0.
     */
    int ports[WS_CF_MAX_PORTS];
    size_t port_count;
} ws_cf_endpoint_t;

/* JSON: {"public_key","endpoint"} */
typedef struct ws_cf_peer {
    char public_key[WS_CF_KEY_MAX];
    ws_cf_endpoint_t endpoint;
} ws_cf_peer_t;

/*
 * JSON: {"client_id","interface":{"addresses":{"v4","v6"}},"peers":[...]}
 * Only the first WS_CF_MAX_PEERS peers are kept (the tunnel uses peers[0]).
 * peer_count == 0 is written as "peers": null, as Go writes a nil slice.
 */
typedef struct ws_cf_config {
    char client_id[WS_CF_CLIENT_ID_MAX];
    char addr_v4[WS_CF_ADDR_MAX]; /* interface.addresses.v4 */
    char addr_v6[WS_CF_ADDR_MAX]; /* interface.addresses.v6 */
    ws_cf_peer_t peers[WS_CF_MAX_PEERS];
    size_t peer_count;
} ws_cf_config_t;

/* A registration as returned by /reg. */
typedef struct ws_cf_device {
    char id[WS_CF_ID_MAX];
    char token[WS_CF_TOKEN_MAX]; /* secret */
    char key[WS_CF_KEY_MAX];
    char name[WS_CF_NAME_MAX];
    ws_cf_account_t account;
    ws_cf_config_t config;
    bool has_policy;
    ws_cf_policy_t policy;
} ws_cf_device_t;

/* Wipes the structure (it holds the device token). */
void ws_cf_device_free(ws_cf_device_t *d);

/*
 * Body of the Zero Trust POST /v0/reg:
 * {"type","key","name"?,"model"?,"os_version"?,"tos"?} - empty optional
 * fields are omitted. It must not contain key_type/tunnel_type, or the API
 * answers 2004.
 */
typedef struct ws_cf_zt_reg_req {
    char type[32];
    char key[WS_CF_KEY_MAX];
    char name[128];
    char model[64];
    char os_version[32];
    char tos[WS_RFC3339_MAX];
} ws_cf_zt_reg_req_t;

/*
 * A non-2xx answer from the API (Go: *APIError). API functions take an
 * optional `ws_cf_api_err_t *api_err`: it is cleared on entry and filled
 * when the failure was such an answer, so callers can tell "the server said
 * no" (is_api_err) from transport failures.
 */
typedef struct ws_cf_api_err {
    bool is_api_err;
    int http_status;
    int code;                         /* errors[0].code, 0 if absent */
    /*
     * errors[0].message, cut to 200 bytes + "...", with non-printable bytes
     * as '?' and token-shaped runs (20+ base64/base64url characters) as
     * "[redacted]": it is meant for logs and stderr.
     */
    char message[WS_CF_ERR_TEXT_MAX];
    char body[WS_CF_ERR_TEXT_MAX]; /* always "": the raw response body is never kept */
} ws_cf_api_err_t;

/* ---------------------------------------------------------- pure helpers */

/*
 * Resets *err to "no API error" (wiping any copied response text). NULL-safe.
 * Every API entry point calls it first, so a failure that never reached the
 * server cannot be mistaken for the previous call's answer.
 */
void ws_cf_api_err_clear(ws_cf_api_err_t *err);
/* Go: newAPIError. Builds *out from a status code and response body. */
void ws_cf_api_err_parse(int http_status, const char *body, size_t body_len, ws_cf_api_err_t *out);
/*
 * Go: APIError.Error(). "cloudflare api: HTTP 401: code 2016: unauthorized";
 * without a message "cloudflare api: HTTP 400: code 1001", or just
 * "cloudflare api: HTTP 429". The response body is never quoted.
 */
void ws_cf_api_err_format(const ws_cf_api_err_t *e, char *buf, size_t cap);
/* The registration is gone: HTTP 401 or code 2016. False for NULL or !is_api_err. */
bool ws_cf_is_unauthorized(const ws_cf_api_err_t *e);
/* HTTP 429. */
bool ws_cf_is_rate_limited(const ws_cf_api_err_t *e);

/*
 * Go: decodeDevice. Accepts the bare consumer object and the
 * {"result":...,"success":...} envelope of the Zero Trust API. An envelope
 * with "success": false fills *api_err (status 200) and fails. A device
 * without "id" is an error.
 */
int ws_cf_decode_device(const char *body, size_t len, ws_cf_device_t *out, ws_cf_api_err_t *api_err, char *err,
                        size_t err_cap);

/*
 * JSON codecs, shared with identity.json. from_json follows Go's
 * json.Unmarshal: missing and null members leave the zero value, a member
 * of the wrong type is an error. to_json returns NULL when out of memory
 * and produces Go's field order and omitempty behaviour.
 */
int ws_cf_account_from_json(const ws_json_t *obj, ws_cf_account_t *out, char *err, size_t err_cap);
ws_json_t *ws_cf_account_to_json(const ws_cf_account_t *a);
int ws_cf_config_from_json(const ws_json_t *obj, ws_cf_config_t *out, char *err, size_t err_cap);
ws_json_t *ws_cf_config_to_json(const ws_cf_config_t *c);

/*
 * Go: Config.Validate. Errors: "registration has no peer",
 * "registration has no interface address",
 * "registration has no endpoint address".
 */
int ws_cf_config_validate(const ws_cf_config_t *c, char *err, size_t err_cap);

/*
 * The tunnel addresses. The text may carry a "/prefix" suffix, which is
 * ignored. Fails when the field is empty, unparsable or of the other
 * family.
 */
int ws_cf_config_addr_v4(const ws_cf_config_t *c, ws_ip_t *out);
int ws_cf_config_addr_v6(const ws_cf_config_t *c, ws_ip_t *out);

/*
 * Decodes client_id into the 3 WireGuard reserved bytes: standard base64,
 * with or without padding, of exactly 3 bytes. Errors:
 * "registration has no client_id", "decode client_id: ...",
 * "client_id decodes to N bytes, want 3".
 */
int ws_cf_config_reserved(const ws_cf_config_t *c, uint8_t out[3], char *err, size_t err_cap);

/*
 * The endpoint address of a family (4 or 6). The API reports "IP:0" or
 * "[IP]:0"; the port is meaningless and dropped. A bare or bracketed IP
 * without port is accepted too. Error for an empty field:
 * "no IPv4 endpoint" / "no IPv6 endpoint".
 */
int ws_cf_endpoint_addr(const ws_cf_endpoint_t *e, int family, ws_ip_t *out, char *err, size_t err_cap);

/*
 * Copies the endpoint ports into out and returns how many (1..16). Falls
 * back to ws_cf_default_ports when the endpoint has none.
 */
size_t ws_cf_endpoint_port_list(const ws_cf_endpoint_t *e, int out[WS_CF_MAX_PORTS]);

/* Whether two configs would produce the same tunnel (Go: configEqual). */
bool ws_cf_config_equal(const ws_cf_config_t *a, const ws_cf_config_t *b);

/*
 * Extracts the account_id claim from an Access JWT without verifying it.
 * Errors: "malformed JWT", "decode JWT payload: ...",
 * "decode JWT claims: ...", "JWT has no account_id claim".
 */
int ws_cfapi_jwt_account_id(const char *jwt, char *out, size_t out_cap, char *err, size_t err_cap);

/*
 * Extracts the percent-decoded `token` query parameter from the
 * com.cloudflare.warp:// redirect target. *token_out must be an
 * initialized (secret) buffer. Errors: "malformed URL",
 * "no token in redirect" - the URL itself is never echoed.
 */
int ws_cfapi_token_from_warp_url(const char *location, ws_buf_t *token_out, char *err, size_t err_cap);

/* --------------------------------------------------------------- TLS/HTTP */

/* An established TLS connection. Defined in cfapi_tls.c. */
typedef struct ws_tls_conn ws_tls_conn_t;

typedef struct ws_tls_opts {
    /*
     * The server identity. A DNS name is sent as SNI and checked against
     * the certificate; an IP literal (no brackets) is checked against the
     * certificate's IP SANs and no SNI is sent - `status` fetches
     * https://1.1.1.1/cdn-cgi/trace this way.
     */
    const char *server_name;
    /*
     * Shape the ClientHello like the Android app (Conscrypt): TLS 1.2 only,
     * ECDHE-ECDSA-AES256-GCM-SHA384 and ECDHE-RSA-AES256-GCM-SHA384, curves
     * X25519/P-256/P-384, ALPN http/1.1, session tickets, OCSP status
     * request and the signature algorithm list of the Go version's
     * androidHelloSpec(). The consumer API answers 429 to other
     * fingerprints. When false: ordinary TLS 1.2+ with ALPN http/1.1.
     */
    bool android_hello;
    /*
     * PEM bundle to trust instead of the system store; NULL or "" = system
     * store: SSL_CERT_FILE / SSL_CERT_DIR when set, OpenSSL's defaults, and
     * /etc/ssl/certs/ca-certificates.crt (the only location in the
     * distroless runtime image).
     */
    const char *ca_file;
    /*
     * Tests against a loopback server only: ws_tls_connect_fd refuses it
     * unless the peer is 127.0.0.0/8, ::1 (also IPv4-mapped) or a Unix socket.
     */
    bool insecure_skip_verify;
} ws_tls_opts_t;

/*
 * Runs the TLS handshake on a connected, non-blocking TCP socket (from
 * ws_tcp_dial or ws_socks5_dial). On success the connection owns fd and
 * ws_tls_close() closes it; on failure fd is still the caller's.
 */
int ws_tls_connect_fd(int fd, const ws_tls_opts_t *opts, int64_t deadline_ns, const ws_stop_t *stop,
                      ws_tls_conn_t **out, char *err, size_t err_cap);
/* Returns the number of bytes read (>0), 0 at end of stream, or a negative WS_ERR* code. */
ssize_t ws_tls_read(ws_tls_conn_t *c, void *buf, size_t cap, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                    size_t err_cap);
/* Writes all len bytes. */
int ws_tls_write(ws_tls_conn_t *c, const void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                 size_t err_cap);
/* Sends close_notify (best effort, without waiting), closes the socket and frees c. NULL is allowed. */
void ws_tls_close(ws_tls_conn_t *c);

typedef struct ws_http_header {
    const char *name;
    const char *value;
} ws_http_header_t;

typedef struct ws_http_req {
    const char *method; /* "GET", "POST", "PUT", "DELETE" */
    const char *host;   /* Host header: "example.com", "example.com:8443", "[2606:4700::1]" */
    const char *path;   /* origin form with query: "/v0a5641/reg" */
    const ws_http_header_t *headers; /* sent as given, in order, after Host */
    size_t header_count;
    const void *body; /* NULL = no body; otherwise Content-Length is added */
    size_t body_len;
    /*
     * The largest response body accepted, 0 = WS_CF_MAX_RESPONSE. A larger
     * body is an error ("body exceeds N bytes"), never a truncated success:
     * a Content-Length over the limit is refused before the body is read,
     * and a chunked or close-delimited body must end within it. The chunk
     * framing (size lines, extensions, trailers) may add at most the limit
     * plus 64 KiB on top.
     */
    size_t max_body;
} ws_http_req_t;

typedef struct ws_http_resp {
    int status;
    char *location; /* Location header (heap) or NULL; may hold a token */
    ws_buf_t body;  /* secret buffer */
} ws_http_resp_t;

void ws_http_resp_init(ws_http_resp_t *r);
/* Wipes and releases location and body. */
void ws_http_resp_free(ws_http_resp_t *r);

/*
 * Sends one HTTP/1.1 request over an established TLS connection and reads
 * the response. Redirects are not followed. The body is delimited by
 * Content-Length, chunked transfer coding, or the end of the stream;
 * 1xx interim responses are skipped. The connection is not reused: close
 * it afterwards. *resp is initialized by this function; release it with
 * ws_http_resp_free() in every case.
 */
int ws_http_roundtrip(ws_tls_conn_t *conn, const ws_http_req_t *req, int64_t deadline_ns, const ws_stop_t *stop,
                      ws_http_resp_t *resp, char *err, size_t err_cap);

/* ------------------------------------------------------------- API client */

/*
 * Endpoints and trust settings. ws_cfapi_client_init() gives the
 * production values; tests point the URLs at a loopback HTTPS server and
 * set ca_file or insecure_skip_verify. The struct owns no resources.
 */
typedef struct ws_cfapi_client {
    char consumer_base_url[WS_CF_URL_MAX]; /* WS_CF_CONSUMER_BASE */
    char zt_base_url[WS_CF_URL_MAX];       /* WS_CF_ZT_BASE */
    /* "" = "https://<team>.cloudflareaccess.com/warp"; otherwise used as is. */
    char access_url[WS_CF_URL_MAX];
    char ca_file[WS_PATH_MAX];  /* "" = system trust store */
    bool insecure_skip_verify;  /* loopback tests only */
    bool consumer_android_hello; /* default true; tests turn it off */
    int timeout_ms;             /* per request; default WS_CF_REQUEST_TIMEOUT_MS */
    const ws_stop_t *stop;      /* optional cancellation */
} ws_cfapi_client_t;

void ws_cfapi_client_init(ws_cfapi_client_t *c);

/*
 * Consumer API. Requests go to <consumer_base_url>/v0a5641<path> with the
 * headers User-Agent, CF-Client-Version, Connection: Keep-Alive and, when a
 * token is given, Authorization: Bearer <token>; a JSON body is sent with
 * Content-Type: application/json; charset=UTF-8. IDs are path-escaped.
 */

/* POST /reg. Body fields: key, install_id "", fcm_token "", tos (now, RFC 3339 with nanoseconds),
 * model "warpsocks", serial_number "", os_version "16.0.0", key_type "curve25519",
 * tunnel_type "wireguard", locale "en_US". */
int ws_cfapi_register_consumer(const ws_cfapi_client_t *c, const char *public_key, ws_cf_device_t *out,
                               ws_cf_api_err_t *api_err, char *err, size_t err_cap);
/* GET /reg/<id> */
int ws_cfapi_get_consumer(const ws_cfapi_client_t *c, const char *id, const char *token, ws_cf_device_t *out,
                          ws_cf_api_err_t *api_err, char *err, size_t err_cap);
/* PUT /reg/<id>/account with {"license": ...}; the answer is the account. */
int ws_cfapi_set_license(const ws_cfapi_client_t *c, const char *id, const char *token, const char *license,
                         ws_cf_account_t *out, ws_cf_api_err_t *api_err, char *err, size_t err_cap);
/* DELETE /reg/<id> */
int ws_cfapi_delete_consumer(const ws_cfapi_client_t *c, const char *id, const char *token, ws_cf_api_err_t *api_err,
                             char *err, size_t err_cap);

/*
 * Zero Trust. ws_cfapi_fetch_access_jwt exchanges a service token for a
 * short-lived Access JWT: GET <access url> with CF-Access-Client-Id and
 * CF-Access-Client-Secret; the 3xx answer's Location carries the token.
 * *jwt_out must be an initialized (secret) buffer. HTTP 403 gives the
 * message "access rejected the service token (HTTP 403): check
 * ZT_CLIENT_ID/SECRET and that a device enrollment rule with the Service
 * Auth action includes it".
 */
int ws_cfapi_fetch_access_jwt(const ws_cfapi_client_t *c, const char *team, const char *client_id,
                              const char *client_secret, ws_buf_t *jwt_out, char *err, size_t err_cap);
/* POST <zt_base_url>/v0/reg with the header Cf-Access-Jwt-Assertion. */
int ws_cfapi_register_zt(const ws_cfapi_client_t *c, const char *jwt, const ws_cf_zt_reg_req_t *req,
                         ws_cf_device_t *out, ws_cf_api_err_t *api_err, char *err, size_t err_cap);
/* GET <zt_base_url>/v1/accounts/<account_id>/reg/<id> */
int ws_cfapi_get_zt(const ws_cfapi_client_t *c, const char *account_id, const char *id, const char *token,
                    ws_cf_device_t *out, ws_cf_api_err_t *api_err, char *err, size_t err_cap);
/* DELETE <zt_base_url>/v1/accounts/<account_id>/reg/<id> */
int ws_cfapi_delete_zt(const ws_cfapi_client_t *c, const char *account_id, const char *id, const char *token,
                       ws_cf_api_err_t *api_err, char *err, size_t err_cap);

#endif /* WS_CFAPI_H */
