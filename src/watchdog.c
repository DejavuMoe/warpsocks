/*
 * watchdog.c - the watchdog's decision logic and the pure planning helpers
 * of the run loop (Go: internal/app/watchdog.go and params.go).
 *
 * Free of I/O: the probe is injected, and the only module besides the
 * foundation this file needs is src/cfapi_types.c.
 */
#include "ws_watchdog.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

#define NS_PER_SEC INT64_C(1000000000)

/* a - b, saturated to the int64_t range (Go's Time.Sub saturates the same way). */
static int64_t sub_sat(int64_t a, int64_t b) {
    int64_t r;

    if (__builtin_sub_overflow(a, b, &r)) {
        return b < 0 ? INT64_MAX : INT64_MIN;
    }
    return r;
}

static void set_reason(char *reason, size_t cap, const char *prefix, const char *text) {
    if (reason == NULL || cap == 0) {
        return;
    }
    (void)ws_err_set(reason, cap, "%s%s", prefix, text);
}

const char *ws_repair_step_str(ws_repair_step_t s) {
    switch (s) {
    case WS_STEP_CHECK_REGISTRATION:
        return "check registration";
    case WS_STEP_ROTATE_ENDPOINT:
        return "rotate endpoint";
    case WS_STEP_REBUILD:
        return "rebuild";
    case WS_STEP_EXIT:
        return "exit";
    }
    return "unknown";
}

/* Go: monitor.fail. */
static ws_verdict_t monitor_fail(ws_monitor_t *m, const char *prefix, const char *text, char *reason, size_t cap) {
    if (m->healthy) {
        m->stage = 0;
    }
    m->healthy = false;
    m->tolerated = false;
    set_reason(reason, cap, prefix, text);
    return WS_VERDICT_UNHEALTHY;
}

ws_verdict_t ws_monitor_check(ws_monitor_t *m, int64_t now_ns, int64_t applied_at_ns, int64_t last_handshake_ns,
                              ws_probe_fn probe, void *probe_ctx, char *reason, size_t reason_cap) {
    char perr[WS_ERR_MAX];

    if (reason != NULL && reason_cap > 0) {
        reason[0] = '\0';
    }
    if (sub_sat(now_ns, applied_at_ns) < (int64_t)WS_HANDSHAKE_GRACE_SEC * NS_PER_SEC) {
        return WS_VERDICT_WAIT;
    }
    if (last_handshake_ns == 0 || sub_sat(now_ns, last_handshake_ns) >= (int64_t)WS_HANDSHAKE_MAX_AGE_SEC * NS_PER_SEC) {
        return monitor_fail(m, "", "no recent handshake", reason, reason_cap);
    }
    if (!m->healthy && last_handshake_ns < applied_at_ns) {
        /* A handshake from before the last reconfiguration says nothing about the new endpoint. */
        return monitor_fail(m, "", "no handshake since reconfiguration", reason, reason_cap);
    }
    if (m->healthy && sub_sat(now_ns, m->last_probe_ns) < (int64_t)WS_PROBE_INTERVAL_SEC * NS_PER_SEC) {
        return WS_VERDICT_HEALTHY;
    }
    perr[0] = '\0';
    if (probe == NULL || probe(probe_ctx, perr, sizeof perr) != 0) {
        if (probe == NULL) {
            (void)ws_str_copy(perr, sizeof perr, "no probe");
        }
        m->last_probe_ns = 0; /* probe again on the next tick */
        if (m->healthy && !m->tolerated) {
            m->tolerated = true;
            set_reason(reason, reason_cap, "", perr);
            return WS_VERDICT_TOLERATE;
        }
        return monitor_fail(m, "probe failed: ", perr, reason, reason_cap);
    }
    m->last_probe_ns = now_ns;
    m->healthy = true;
    m->tolerated = false;
    m->stage = 0;
    return WS_VERDICT_HEALTHY;
}

ws_repair_step_t ws_plan_step(int stage, size_t n) {
    if (stage <= 0) {
        return WS_STEP_CHECK_REGISTRATION;
    }
    if ((size_t)stage < n) {
        return WS_STEP_ROTATE_ENDPOINT;
    }
    if ((size_t)stage == n) {
        return WS_STEP_REBUILD;
    }
    return WS_STEP_EXIT;
}

ws_repair_step_t ws_monitor_next_step(ws_monitor_t *m, size_t endpoints) {
    ws_repair_step_t s = ws_plan_step(m->stage, endpoints);

    if (m->stage < INT_MAX) {
        m->stage++;
    }
    return s;
}

/* --------------------------------------------------------- params planning */

int ws_endpoint_candidates(const ws_cf_endpoint_t *ep, ws_endpoint_mode_t mode, const ws_endpoint_t *fixed,
                           bool host_v4, bool host_v6, ws_endpoint_t out[WS_MAX_ENDPOINTS], size_t *out_count,
                           char *err, size_t err_cap) {
    int families[2];
    size_t nfam = 0, nports, i, j, n = 0;
    int ports[WS_CF_MAX_PORTS];

    *out_count = 0;
    if (mode == WS_ENDPOINT_FIXED) {
        if (fixed == NULL || !ws_ip_is_valid(&fixed->ip)) {
            return ws_err_set(err, err_cap, "no usable endpoint for WARP_ENDPOINT=%s", ws_endpoint_mode_str(mode));
        }
        out[0] = *fixed;
        *out_count = 1;
        return WS_OK;
    }
    switch (mode) {
    case WS_ENDPOINT_V4:
        families[nfam++] = 4;
        break;
    case WS_ENDPOINT_V6:
        families[nfam++] = 6;
        break;
    default:
        if (host_v4) {
            families[nfam++] = 4;
        }
        if (host_v6) {
            families[nfam++] = 6;
        }
        if (nfam == 0) {
            families[nfam++] = 4;
        }
        break;
    }
    nports = ws_cf_endpoint_port_list(ep, ports);
    if (nports > WS_CF_MAX_PORTS) {
        nports = WS_CF_MAX_PORTS;
    }
    for (i = 0; i < nports; i++) {
        for (j = 0; j < nfam; j++) {
            ws_ip_t addr;

            if (ports[i] < 1 || ports[i] > 65535 || n >= WS_MAX_ENDPOINTS) {
                continue;
            }
            if (ws_cf_endpoint_addr(ep, families[j], &addr, NULL, 0) == 0 && ws_ip_is_valid(&addr)) {
                out[n].ip = addr;
                out[n].port = (uint16_t)ports[i];
                n++;
            }
        }
    }
    if (n == 0) {
        return ws_err_set(err, err_cap, "no usable endpoint for WARP_ENDPOINT=%s", ws_endpoint_mode_str(mode));
    }
    *out_count = n;
    return WS_OK;
}

size_t ws_default_dns(bool v4, bool v6, ws_ip_t out[4]) {
    static const char *const v4s[] = {"1.1.1.1", "1.0.0.1"};
    static const char *const v6s[] = {"2606:4700:4700::1111", "2606:4700:4700::1001"};
    size_t n = 0, i;

    if (v4) {
        for (i = 0; i < 2; i++) {
            if (ws_ip_parse(v4s[i], &out[n]) == 0) {
                n++;
            }
        }
    }
    if (v6) {
        for (i = 0; i < 2; i++) {
            if (ws_ip_parse(v6s[i], &out[n]) == 0) {
                n++;
            }
        }
    }
    return n;
}

ws_ip_t ws_pick_udp_listen(const ws_ip_t *local, size_t n) {
    ws_ip_t none;
    size_t i;

    for (i = 0; i < n; i++) {
        if (ws_ip_is_v4(&local[i])) {
            return local[i];
        }
    }
    if (n > 0) {
        return local[0];
    }
    memset(&none, 0, sizeof none);
    return none;
}

const char *ws_domain_type(const ws_net_params_t *p) {
    if (p->egress_v4 && p->egress_v6) {
        return "unspec";
    }
    if (p->egress_v6) {
        return "ipv6";
    }
    return "ipv4";
}
