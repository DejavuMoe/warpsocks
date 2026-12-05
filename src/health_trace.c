/*
 * health_trace.c - the TLS trace probe. This file needs the ws_cfapi.h
 * transport implementation, but includes no OpenSSL headers itself.
 */
#include "ws_health.h"
#include "ws_cfapi.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int ws_prober_trace(const ws_prober_t *p, const char *host, int64_t deadline_ns, const ws_stop_t *stop,
                    ws_trace_t *out, char *err, size_t err_cap) {
    char host_header[WS_CF_HOST_MAX + 2];
    ws_http_req_t req;
    ws_http_resp_t resp;
    ws_tls_opts_t opts;
    ws_tls_conn_t *tls = NULL;
    int fd = -1;
    int64_t deadline;
    int rc;
    int n;

    if (p == NULL || host == NULL || out == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    deadline = ws_deadline_min(deadline_ns, ws_deadline_after_ms(WS_TRACE_TIMEOUT_MS));
    rc = ws_socks5_dial(p, host, 443, deadline, stop, &fd, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    opts.server_name = host;
    opts.android_hello = false;
    opts.ca_file = NULL;
    opts.insecure_skip_verify = false;
    rc = ws_tls_connect_fd(fd, &opts, deadline, stop, &tls, err, err_cap);
    if (rc != WS_OK) {
        (void)close(fd);
        return rc;
    }
    if (strchr(host, ':') != NULL) {
        n = snprintf(host_header, sizeof host_header, "[%s]", host);
    } else {
        n = snprintf(host_header, sizeof host_header, "%s", host);
    }
    if (n < 0 || (size_t)n >= sizeof host_header) {
        ws_tls_close(tls);
        return ws_err_set(err, err_cap, "trace: host header is too long");
    }
    memset(&req, 0, sizeof req);
    req.method = "GET";
    req.host = host_header;
    req.path = "/cdn-cgi/trace";
    req.max_body = WS_TRACE_MAX_BODY;
    ws_http_resp_init(&resp);
    rc = ws_http_roundtrip(tls, &req, deadline, stop, &resp, err, err_cap);
    ws_tls_close(tls);
    if (rc != WS_OK) {
        ws_http_resp_free(&resp);
        return rc;
    }
    if (resp.status != 200) {
        int status = resp.status;

        ws_http_resp_free(&resp);
        return ws_err_set(err, err_cap, "trace: HTTP %d", status);
    }
    ws_trace_parse(resp.body.data, resp.body.len, out);
    ws_http_resp_free(&resp);
    return WS_OK;
}
