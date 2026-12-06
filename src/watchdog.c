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

/* ------------------------------------------------------------ phase machine */

const char *ws_monitor_phase_name(ws_monitor_phase_t phase) {
    switch (phase) {
    case WS_MON_WARMUP:
        return "warmup";
    case WS_MON_HEALTHY:
        return "healthy";
    case WS_MON_TOLERATING:
        return "tolerating";
    case WS_MON_REPAIRING:
        return "repairing";
    case WS_MON_EXHAUSTED:
        return "exhausted";
    }
    return "unknown";
}

/* Whether the legacy flags are exactly what phase implies. */
static bool flags_match(const ws_monitor_t *m) {
    switch (m->phase) {
    case WS_MON_WARMUP:
        return !m->healthy && !m->tolerated && m->stage == 0;
    case WS_MON_HEALTHY:
        return m->healthy && !m->tolerated && m->stage == 0;
    case WS_MON_TOLERATING:
        return m->healthy && m->tolerated && m->stage == 0;
    case WS_MON_REPAIRING:
        return !m->healthy && !m->tolerated && m->stage >= 0;
    case WS_MON_EXHAUSTED:
        return !m->healthy && !m->tolerated && m->stage > 0;
    }
    return false; /* unknown phase */
}

/*
 * The effective phase: the stored one while the flags agree with it,
 * otherwise derived from the flags (they were written directly). A healthy
 * flag wins over a stray stage, and "tolerated" means nothing while
 * unhealthy - the two impossible combinations collapse to valid phases.
 */
static ws_monitor_phase_t effective_phase(const ws_monitor_t *m) {
    if (flags_match(m)) {
        return m->phase;
    }
    if (m->healthy) {
        return m->tolerated ? WS_MON_TOLERATING : WS_MON_HEALTHY;
    }
    return m->stage > 0 ? WS_MON_REPAIRING : WS_MON_WARMUP;
}

/*
 * The single transition function: writes the phase and every flag that
 * mirrors it. stage is used only by REPAIRING/EXHAUSTED; the healthy
 * phases always carry stage 0.
 */
static void monitor_enter(ws_monitor_t *m, ws_monitor_phase_t phase, int stage) {
    if (stage < 0) {
        stage = 0;
    }
    switch (phase) {
    case WS_MON_WARMUP:
        m->healthy = false;
        m->tolerated = false;
        m->stage = 0;
        break;
    case WS_MON_HEALTHY:
        m->healthy = true;
        m->tolerated = false;
        m->stage = 0;
        break;
    case WS_MON_TOLERATING:
        m->healthy = true;
        m->tolerated = true;
        m->stage = 0;
        break;
    case WS_MON_EXHAUSTED:
        if (stage == 0) {
            phase = WS_MON_REPAIRING; /* EXHAUSTED always has a step behind it */
        }
        /* fall through */
    case WS_MON_REPAIRING:
        m->healthy = false;
        m->tolerated = false;
        m->stage = stage;
        break;
    default:
        /* Unknown target: fail towards repairing, never towards healthy. */
        phase = WS_MON_REPAIRING;
        m->healthy = false;
        m->tolerated = false;
        m->stage = stage;
        break;
    }
    m->phase = phase;
}

/* Re-derives the phase when the flags were written directly, normalizing them. */
static void monitor_sync(ws_monitor_t *m) {
    if (!flags_match(m)) {
        ws_monitor_phase_t phase = effective_phase(m);

        monitor_enter(m, phase, phase == WS_MON_REPAIRING ? m->stage : 0);
    }
}

ws_monitor_phase_t ws_monitor_phase(const ws_monitor_t *m) {
    return m != NULL ? effective_phase(m) : WS_MON_WARMUP;
}

int64_t ws_monitor_applied_wall(int64_t now_wall_ns, int64_t applied_mono_ns, int64_t now_mono_ns) {
    int64_t elapsed = sub_sat(now_mono_ns, applied_mono_ns);

    if (elapsed < 0) {
        elapsed = 0; /* the monotonic clock does not go back: defensive */
    }
    return sub_sat(now_wall_ns, elapsed);
}

/* Go: monitor.fail. Turning unhealthy from a healthy phase restarts the repair cycle. */
static ws_verdict_t monitor_fail(ws_monitor_t *m, const char *prefix, const char *text, char *reason, size_t cap) {
    switch (m->phase) {
    case WS_MON_HEALTHY:
    case WS_MON_TOLERATING:
        monitor_enter(m, WS_MON_REPAIRING, 0);
        break;
    case WS_MON_EXHAUSTED:
        monitor_enter(m, WS_MON_EXHAUSTED, m->stage);
        break;
    case WS_MON_WARMUP:
    case WS_MON_REPAIRING:
    default:
        monitor_enter(m, WS_MON_REPAIRING, m->stage);
        break;
    }
    set_reason(reason, cap, prefix, text);
    return WS_VERDICT_UNHEALTHY;
}

ws_verdict_t ws_monitor_check(ws_monitor_t *m, int64_t now_ns, int64_t applied_at_ns, int64_t last_handshake_ns,
                              ws_probe_fn probe, void *probe_ctx, char *reason, size_t reason_cap) {
    char perr[WS_ERR_MAX];
    bool healthy;

    if (reason != NULL && reason_cap > 0) {
        reason[0] = '\0';
    }
    monitor_sync(m);
    if (now_ns < applied_at_ns) {
        /* Raw wall times that went back past the reconfiguration: no verdict, see ws_monitor_applied_wall(). */
        return WS_VERDICT_WAIT;
    }
    if (sub_sat(now_ns, applied_at_ns) < (int64_t)WS_HANDSHAKE_GRACE_SEC * NS_PER_SEC) {
        return WS_VERDICT_WAIT;
    }
    if (last_handshake_ns == 0 || sub_sat(now_ns, last_handshake_ns) >= (int64_t)WS_HANDSHAKE_MAX_AGE_SEC * NS_PER_SEC) {
        return monitor_fail(m, "", "no recent handshake", reason, reason_cap);
    }
    if (last_handshake_ns > now_ns) {
        /* Dated after now (the clock went back since): not evidence that the tunnel is alive. */
        return monitor_fail(m, "", "handshake timestamp is in the future", reason, reason_cap);
    }
    healthy = m->phase == WS_MON_HEALTHY || m->phase == WS_MON_TOLERATING;
    if (!healthy && last_handshake_ns < applied_at_ns) {
        /* A handshake from before the last reconfiguration says nothing about the new endpoint. */
        return monitor_fail(m, "", "no handshake since reconfiguration", reason, reason_cap);
    }
    if (m->last_probe_ns > now_ns) {
        m->last_probe_ns = 0; /* the clock went back: a probe "from the future" proves nothing */
    }
    if (healthy && sub_sat(now_ns, m->last_probe_ns) < (int64_t)WS_PROBE_INTERVAL_SEC * NS_PER_SEC) {
        return WS_VERDICT_HEALTHY;
    }
    perr[0] = '\0';
    if (probe == NULL || probe(probe_ctx, perr, sizeof perr) != 0) {
        if (probe == NULL) {
            (void)ws_str_copy(perr, sizeof perr, "no probe");
        }
        m->last_probe_ns = 0; /* probe again on the next tick */
        if (m->phase == WS_MON_HEALTHY) {
            monitor_enter(m, WS_MON_TOLERATING, 0);
            set_reason(reason, reason_cap, "", perr);
            return WS_VERDICT_TOLERATE;
        }
        return monitor_fail(m, "probe failed: ", perr, reason, reason_cap);
    }
    m->last_probe_ns = now_ns;
    monitor_enter(m, WS_MON_HEALTHY, 0);
    return WS_VERDICT_HEALTHY;
}

/* The stage that rebuilds: after the rotations, and also with no candidate at all (nothing to rotate to). */
static size_t rebuild_stage(size_t n) { return n == 0 ? 1 : n; }

ws_repair_step_t ws_plan_step(int stage, size_t n) {
    if (stage <= 0) {
        return WS_STEP_CHECK_REGISTRATION;
    }
    if ((size_t)stage < n) {
        return WS_STEP_ROTATE_ENDPOINT;
    }
    if ((size_t)stage == rebuild_stage(n)) {
        return WS_STEP_REBUILD;
    }
    return WS_STEP_EXIT;
}

ws_repair_step_t ws_monitor_next_step(ws_monitor_t *m, size_t endpoints) {
    ws_repair_step_t s;
    int stage;

    monitor_sync(m);
    if (m->phase == WS_MON_HEALTHY || m->phase == WS_MON_TOLERATING) {
        monitor_enter(m, WS_MON_REPAIRING, 0);
    }
    stage = m->stage;
    if (m->endpoints != 0 && endpoints < m->endpoints && stage > 0 && (size_t)stage > rebuild_stage(endpoints) &&
        rebuild_stage(endpoints) <= (size_t)INT_MAX) {
        /* The candidates shrank (to zero too) under a running repair: still try the rebuild before giving up. */
        stage = (int)rebuild_stage(endpoints);
    }
    m->endpoints = endpoints;
    s = ws_plan_step(stage, endpoints);
    if (stage < INT_MAX) {
        stage++;
    }
    monitor_enter(m, s == WS_STEP_EXIT ? WS_MON_EXHAUSTED : WS_MON_REPAIRING, stage);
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
