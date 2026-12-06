/*
 * app.c - the running service: identity, tunnel, SOCKS server and the
 * watchdog loop (Go: internal/app/run.go).
 *
 * Threads
 *   ws_app_run() sets everything up on the calling thread, then starts two
 *   workers - the hev supervisor and the watchdog loop - that both watch a
 *   private stop token (inner). The calling thread waits for the external
 *   token or for the first worker to finish, triggers inner, joins both and
 *   tears the tunnel down. Each worker owns its result slot; the order in
 *   which they finish is recorded under a mutex. No busy waiting anywhere.
 *
 *   run_workers() walks an explicit run_state_t:
 *
 *     RUN_IDLE -> RUN_STARTING -> RUN_RUNNING -> RUN_STOPPING -> RUN_JOINED
 *                      \------ a thread fails to start ----/
 *
 *   and the wait ends in one of three ws_wait_result_t outcomes: an
 *   external stop (exit 0), a worker that ended (its result), or a failed
 *   wait (an error - never mistaken for a clean stop).
 *
 *   The order of that shutdown is a security property: ws_net_teardown()
 *   removes the fail-closed routing rule that keeps the SOCKS server's uid
 *   out of the main table, so it runs only after the hev supervisor thread
 *   has been joined - the supervisor returns only once hev-socks5-server
 *   has been terminated and reaped. If it cannot confirm that
 *   (ws_hev_supervisor_t.child_unreaped), the guard is kept
 *   (ws_net_teardown_keep_guard) and the run fails. A rebuild
 *   (ws_net_apply while hev runs) never removes that rule.
 *
 *   The large structures live on the heap: musl gives new threads only a
 *   128 KiB stack, so the workers get an explicit stack size too.
 */
#include "ws_app.h"
#include "ws_app_util.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ws_cfapi.h"
#include "ws_health.h"
#include "ws_hev.h"
#include "ws_identity.h"
#include "ws_netsetup.h"
#include "ws_watchdog.h"

#define NS_PER_SEC INT64_C(1000000000)
#define NS_PER_MS INT64_C(1000000)

#define BACKOFF_INITIAL_SEC 30
#define BACKOFF_RATE_LIMIT_SEC (10 * 60)
#define BACKOFF_MAX_SEC (30 * 60)

#define HEV_THREAD_STACK ((size_t)512 << 10)
#define WATCH_THREAD_STACK ((size_t)1 << 20) /* the refresh runs TLS and JSON on it */

/* ---------------------------------------------------------------- app state */

typedef struct app {
    const ws_config_t *cfg;
    ws_id_manager_t mgr;
    ws_net_t *net;
    ws_identity_t id;
    ws_endpoint_t endpoints[WS_MAX_ENDPOINTS];
    size_t ep_count;
    size_t ep_index;
    int64_t applied_at_ns;   /* wall clock when the configuration was written (for diagnostics) */
    int64_t applied_mono_ns; /* ws_time_now_ns() at the same moment: the grace period runs on it */
    bool clock_back_logged;  /* the "wall clock moved backwards" warning was given for this apply */
    const ws_stop_t *stop; /* inner token while the workers run */
} app_t;

static void fmt_ip(const ws_ip_t *ip, char buf[WS_IP_STR_MAX]) {
    (void)ws_ip_format(ip, buf, WS_IP_STR_MAX); /* "invalid IP" for none, like netip.Addr{} */
}

static void fmt_endpoint(const ws_endpoint_t *ep, char buf[WS_ENDPOINT_STR_MAX]) {
    if (ws_endpoint_format(ep, buf, WS_ENDPOINT_STR_MAX) != 0) {
        (void)ws_str_copy(buf, WS_ENDPOINT_STR_MAX, "invalid AddrPort");
    }
}

/* Go: ensureIdentity - retries registration with backoff (rate limits, network). */
static int ensure_identity(app_t *a, const ws_stop_t *stop, char *err, size_t err_cap) {
    int64_t backoff = BACKOFF_INITIAL_SEC;

    for (;;) {
        ws_cf_api_err_t api_err;
        char e[WS_ERR_MAX], in[32];
        int rc;

        ws_cf_api_err_clear(&api_err);
        e[0] = '\0';
        rc = ws_id_manager_ensure(&a->mgr, &a->id, &api_err, e, sizeof e);
        if (rc == WS_OK) {
            return WS_OK;
        }
        if (ws_stop_is_set(stop)) {
            return WS_ERR_STOPPED;
        }
        if (ws_cf_is_rate_limited(&api_err) && backoff < BACKOFF_RATE_LIMIT_SEC) {
            backoff = BACKOFF_RATE_LIMIT_SEC;
        }
        (void)ws_duration_format_sec(backoff, in, sizeof in);
        ws_error("registration failed, retrying", "err=%s in=%s", e, in);
        rc = ws_stop_wait(stop, backoff * 1000);
        if (rc == WS_ERR_STOPPED) {
            (void)ws_err_set(err, err_cap, "context canceled");
            return WS_ERR_STOPPED;
        }
        if (rc != WS_OK) {
            return ws_err_set(err, err_cap, "wait for registration retry: failed"); /* not a clean stop */
        }
        backoff = backoff * 2 > BACKOFF_MAX_SEC ? BACKOFF_MAX_SEC : backoff * 2;
    }
}

/* Go: params - derives the network parameters from config and identity. */
static int app_params(app_t *a, ws_net_params_t *p, char *err, size_t err_cap) {
    const ws_config_t *cfg = a->cfg;
    const ws_cf_peer_t *peer;
    bool v6ok;

    memset(p, 0, sizeof *p);
    if (ws_identity_parse_key(&a->id, p->private_key) != 0) {
        return ws_err_set(err, err_cap, "private key: invalid WireGuard key");
    }
    if (a->id.config.peer_count == 0) {
        return ws_err_set(err, err_cap, "registration has no peer");
    }
    peer = &a->id.config.peers[0];
    if (ws_wg_parse_key(peer->public_key, p->peer_key) != 0) {
        return ws_err_set(err, err_cap, "peer key: invalid WireGuard key");
    }
    if (ws_cf_config_addr_v4(&a->id.config, &p->addr_v4) != 0) {
        memset(&p->addr_v4, 0, sizeof p->addr_v4);
    }
    if (ws_cf_config_addr_v6(&a->id.config, &p->addr_v6) != 0) {
        memset(&p->addr_v6, 0, sizeof p->addr_v6);
    }
    p->mtu = cfg->mtu;

    v6ok = ws_net_ipv6_available() && ws_ip_is_valid(&p->addr_v6);
    switch (cfg->egress) {
    case WS_EGRESS_IPV4:
        p->egress_v4 = true;
        break;
    case WS_EGRESS_IPV6:
        if (!v6ok) {
            return ws_err_set(err, err_cap,
                              "WARP_EGRESS=ipv6 but IPv6 is disabled in the container "
                              "(sysctl net.ipv6.conf.all.disable_ipv6=0)");
        }
        p->egress_v6 = true;
        break;
    default:
        p->egress_v4 = ws_ip_is_valid(&p->addr_v4);
        p->egress_v6 = v6ok;
        if (!v6ok) {
            ws_warn("IPv6 egress unavailable, using IPv4 only (enable IPv6 sysctls in compose)", NULL);
        }
        break;
    }

    if (cfg->reserved) {
        char e[WS_ERR_MAX];

        e[0] = '\0';
        if (ws_cf_config_reserved(&a->id.config, p->reserved, e, sizeof e) == 0) {
            p->has_reserved = true;
        } else if (cfg->mode == WS_MODE_ZEROTRUST) {
            return ws_err_set(err, err_cap, "zero trust registration lacks reserved bytes: %s", e);
        } else {
            ws_warn("reserved bytes unavailable, sending zeros", "err=%s", e);
        }
    }

    if (ws_net_local_addrs(p->local_addrs, WS_NET_MAX_LOCAL_ADDRS, &p->local_count, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "list local addresses");
    }
    if (cfg->dns_count > 0) {
        size_t n = cfg->dns_count < WS_NET_MAX_DNS ? cfg->dns_count : WS_NET_MAX_DNS;

        memcpy(p->dns, cfg->dns, n * sizeof p->dns[0]);
        p->dns_count = n;
    } else {
        p->dns_count = ws_default_dns(p->egress_v4, p->egress_v6, p->dns);
    }

    if (ws_endpoint_candidates(&peer->endpoint, cfg->endpoint_mode, &cfg->endpoint, ws_net_has_default_route(4),
                               ws_net_has_default_route(6), a->endpoints, &a->ep_count, err, err_cap) != 0) {
        return WS_ERR;
    }
    if (a->ep_index >= a->ep_count) {
        a->ep_index = 0;
    }
    p->endpoint = a->endpoints[a->ep_index];
    return WS_OK;
}

static int app_apply(app_t *a, const ws_net_params_t *p, char *err, size_t err_cap) {
    char ep[WS_ENDPOINT_STR_MAX], v4[WS_IP_STR_MAX], v6[WS_IP_STR_MAX];
    /* Record the time before configuring: the handshake can complete before apply returns. */
    int64_t start = ws_wall_now_ns();
    int64_t start_mono = ws_time_now_ns();

    if (ws_net_apply(a->net, p, err, err_cap) != 0) {
        return WS_ERR;
    }
    a->applied_at_ns = start;
    a->applied_mono_ns = start_mono;
    a->clock_back_logged = false;
    fmt_endpoint(&p->endpoint, ep);
    fmt_ip(&p->addr_v4, v4);
    fmt_ip(&p->addr_v6, v6);
    ws_info("tunnel configured", "endpoint=%s addr_v4=%s addr_v6=%s reserved=%s mtu=%d", ep, v4, v6,
            ws_bool_str(p->has_reserved), p->mtu);
    return WS_OK;
}

static int app_reapply(app_t *a, char *err, size_t err_cap) {
    ws_net_params_t *p = calloc(1, sizeof *p);
    int rc;

    if (p == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    rc = app_params(a, p, err, err_cap);
    if (rc == WS_OK) {
        rc = app_apply(a, p, err, err_cap);
    }
    ws_net_params_free(p);
    free(p);
    return rc;
}

/*
 * Go: refresh - fetches the registration (re-registering if it was
 * deleted) and rebuilds the tunnel when the config changed or rebuild is set.
 */
static int app_refresh(app_t *a, bool rebuild, bool *applied, char *err, size_t err_cap) {
    ws_timeout_t *t;
    ws_timeout_outcome_t outcome;
    ws_cf_api_err_t api_err;
    const ws_stop_t *saved = a->mgr.api.stop;
    bool changed = false, reapply;
    int rc;

    *applied = false;
    t = calloc(1, sizeof *t);
    if (t == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    if (ws_timeout_start(t, a->stop, (int64_t)WS_REFRESH_TIMEOUT_SEC * 1000, err, err_cap) != 0) {
        free(t);
        return WS_ERR;
    }
    ws_cf_api_err_clear(&api_err);
    a->mgr.api.stop = &t->stop;
    rc = ws_id_manager_refresh(&a->mgr, &a->id, &changed, &api_err, err, err_cap);
    a->mgr.api.stop = saved;
    outcome = ws_timeout_end(t);
    free(t);
    ws_cf_api_err_clear(&api_err);
    rc = ws_timeout_result(rc, outcome, err, err_cap);
    if (rc != WS_OK) {
        reapply = rebuild;
    } else {
        if (changed) {
            ws_info("registration config changed, reconfiguring tunnel", NULL);
            a->ep_index = 0;
        }
        reapply = changed || rebuild;
    }
    if (!reapply) {
        return rc;
    }
    rc = app_reapply(a, err, err_cap);
    *applied = rc == WS_OK;
    return rc;
}

/*
 * What one repair step did to the tunnel. This replaces comparing
 * applied_at_ns before and after the step, which could not tell "nothing
 * was applied" from "applied within the same clock tick".
 */
typedef enum repair_outcome {
    REPAIR_NOOP = 0, /* the tunnel configuration was left as it was */
    REPAIR_APPLIED,  /* a new configuration (endpoint or full rebuild) is in place */
    REPAIR_FAILED,   /* fatal: the watchdog ends with the error in err */
} repair_outcome_t;

/*
 * After a refresh that did not apply: is the net manager still READY? When it
 * is not, an apply failed after it had touched the tunnel (the tunnel is torn
 * down, only the guard remains): there is no tunnel left to rotate or
 * re-check, so the failure is fatal and keeps its text. A refresh that failed
 * or planned nothing before the tunnel was touched leaves it READY: a no-op.
 */
static repair_outcome_t refresh_outcome(const app_t *a, bool applied, const char *e, char *err, size_t err_cap) {
    if (applied) {
        return REPAIR_APPLIED;
    }
    if (ws_net_phase(a->net) != WS_NET_READY) {
        (void)ws_err_set(err, err_cap, "tunnel reconfiguration failed: %s", e[0] != '\0' ? e : "unknown error");
        return REPAIR_FAILED;
    }
    return REPAIR_NOOP;
}

/* Go: repair - runs one recovery step. REPAIR_FAILED is fatal. */
static repair_outcome_t app_repair(app_t *a, ws_repair_step_t s, char *err, size_t err_cap) {
    char e[WS_ERR_MAX];
    bool applied = false;

    e[0] = '\0';
    switch (s) {
    case WS_STEP_CHECK_REGISTRATION:
        ws_info("checking registration", NULL);
        if (app_refresh(a, false, &applied, e, sizeof e) != 0) {
            ws_error("registration check failed", "err=%s", e);
        }
        return refresh_outcome(a, applied, e, err, err_cap);
    case WS_STEP_ROTATE_ENDPOINT: {
        char ep[WS_ENDPOINT_STR_MAX];
        ws_endpoint_t next;
        int64_t start, start_mono;

        if (a->ep_count == 0) {
            (void)ws_err_set(err, err_cap, "no endpoint candidates");
            return REPAIR_FAILED;
        }
        a->ep_index = (a->ep_index + 1) % a->ep_count;
        next = a->endpoints[a->ep_index];
        fmt_endpoint(&next, ep);
        ws_warn("switching endpoint", "endpoint=%s", ep);
        start = ws_wall_now_ns();
        start_mono = ws_time_now_ns();
        if (ws_net_set_endpoint(a->net, &next, err, err_cap) != 0) {
            return REPAIR_FAILED;
        }
        a->applied_at_ns = start;
        a->applied_mono_ns = start_mono;
        a->clock_back_logged = false;
        return REPAIR_APPLIED;
    }
    case WS_STEP_REBUILD:
        ws_warn("all endpoints failed, rebuilding tunnel", NULL);
        a->ep_index = 0;
        if (app_refresh(a, true, &applied, e, sizeof e) != 0) {
            ws_error("rebuild failed", "err=%s", e);
        }
        return refresh_outcome(a, applied, e, err, err_cap);
    case WS_STEP_EXIT:
    default:
        (void)ws_err_set(err, err_cap, "tunnel cannot be repaired; exiting so the container restarts");
        return REPAIR_FAILED;
    }
}

/* ------------------------------------------------------------------ probes */

/* Go: localProber - reaches hev on the container address, where the UDP relay listens too. */
static int local_prober(const ws_config_t *cfg, ws_prober_t *p, char *err, size_t err_cap) {
    ws_ip_t addrs[WS_NET_MAX_LOCAL_ADDRS], host;
    size_t n = 0;

    memset(p, 0, sizeof *p);
    if (ws_net_local_addrs(addrs, WS_NET_MAX_LOCAL_ADDRS, &n, err, err_cap) != 0) {
        return WS_ERR;
    }
    host = ws_pick_udp_listen(addrs, n);
    if (!ws_ip_is_valid(&host)) {
        (void)ws_ip_parse("127.0.0.1", &host);
    }
    if (ws_ip_format(&host, p->host, sizeof p->host) != 0) {
        return ws_err_set(err, err_cap, "format prober address");
    }
    p->port = (uint16_t)cfg->socks_port;
    if (ws_str_copy(p->user, sizeof p->user, cfg->socks_user) != 0 ||
        ws_str_copy(p->pass, sizeof p->pass, cfg->socks_pass) != 0) {
        ws_prober_free(p);
        return ws_err_set(err, err_cap, "SOCKS credentials too long");
    }
    return WS_OK;
}

typedef struct probe_ctx {
    const ws_prober_t *prober;
    const char *target;
    const ws_stop_t *stop;
} probe_ctx_t;

static int probe_connect(void *ctx, char *err, size_t err_cap) {
    const probe_ctx_t *pc = ctx;
    int64_t deadline = ws_deadline_after_ms((int64_t)WS_PROBE_TIMEOUT_SEC * 1000);

    return ws_prober_connect(pc->prober, pc->target, WS_PROBE_TARGET_PORT, deadline, pc->stop, err, err_cap);
}

/* ------------------------------------------------------------------- watch */

/* The next tick of a ticker started at some point with period d, after now (Go: time.Ticker drops missed ticks). */
static int64_t ticker_advance(int64_t next, int64_t period, int64_t now) {
    if (next <= now) {
        int64_t missed = (now - next) / period;

        next += (missed + 1) * period;
    }
    return next;
}

static int64_t wall_ns_of(const ws_wg_peer_stats_t *st) {
    int64_t ns;

    if (st->last_handshake_sec == 0 && st->last_handshake_nsec == 0) {
        return 0;
    }
    if (__builtin_mul_overflow(st->last_handshake_sec, NS_PER_SEC, &ns) ||
        __builtin_add_overflow(ns, st->last_handshake_nsec, &ns)) {
        return st->last_handshake_sec < 0 ? INT64_MIN + 1 : INT64_MAX;
    }
    return ns == 0 ? 1 : ns; /* the epoch itself still counts as a handshake */
}

/*
 * Go: watch - monitors the tunnel and repairs it. Health means a recent
 * handshake AND a working TCP connect through the SOCKS server: a deleted
 * registration can keep handshaking for minutes while carrying no data.
 * A non-zero return is fatal; WS_OK means the stop token fired.
 */
static int app_watch(app_t *a, char *err, size_t err_cap) {
    const int64_t check_period = (int64_t)WS_CHECK_INTERVAL_SEC * NS_PER_SEC;
    const int64_t refresh_period = (int64_t)WS_REFRESH_INTERVAL_SEC * NS_PER_SEC;
    ws_prober_t prober;
    probe_ctx_t pc;
    ws_monitor_t m;
    int64_t start, next_check, next_refresh;
    bool refreshed;
    int rc = WS_OK, wrc;

    if (local_prober(a->cfg, &prober, err, err_cap) != 0) {
        return WS_ERR;
    }
    pc.prober = &prober;
    pc.target = a->cfg->egress == WS_EGRESS_IPV6 ? WS_PROBE_TARGET_V6 : WS_PROBE_TARGET_V4;
    pc.stop = a->stop;
    memset(&m, 0, sizeof m);

    start = ws_time_now_ns();
    next_check = start + check_period;
    next_refresh = start + refresh_period;
    for (;;) {
        char reason[WS_ERR_MAX], ep[WS_ENDPOINT_STR_MAX], e[WS_ERR_MAX];
        ws_wg_peer_stats_t st;
        int64_t now = ws_time_now_ns(), wake = next_check < next_refresh ? next_check : next_refresh, wall,
                applied_eff;
        ws_monitor_phase_t was;
        repair_outcome_t outcome;
        ws_repair_step_t s;
        ws_verdict_t v;
        bool was_healthy;

        if (wake > now) {
            int64_t ms = (wake - now + NS_PER_MS - 1) / NS_PER_MS;

            wrc = ws_stop_wait(a->stop, ms);
            if (wrc != WS_OK) {
                if (wrc != WS_ERR_STOPPED) {
                    /* Only the stop token is a clean end: a failed wait must not look like one. */
                    rc = ws_err_set(err, err_cap, "watchdog wait failed");
                }
                break;
            }
            now = ws_time_now_ns();
        }
        if (ws_stop_is_set(a->stop)) {
            break;
        }
        if (next_refresh <= now) {
            next_refresh = ticker_advance(next_refresh, refresh_period, now);
            e[0] = '\0';
            if (app_refresh(a, false, &refreshed, e, sizeof e) != 0 && !ws_stop_is_set(a->stop)) {
                ws_error("periodic refresh failed", "err=%s", e);
                if (ws_net_phase(a->net) != WS_NET_READY) {
                    /* Keep the refresh/apply error: reading wg0 state next would only mask it. */
                    rc = ws_err_set(err, err_cap, "%s", e);
                    break;
                }
            }
            continue;
        }
        if (next_check > now) {
            continue;
        }
        next_check = ticker_advance(next_check, check_period, now);

        memset(&st, 0, sizeof st);
        if (ws_net_stats(a->net, &st, err, err_cap) != 0) {
            rc = ws_err_prefix(err, err_cap, "read wg0 state");
            break;
        }
        wall = ws_wall_now_ns();
        if (wall < a->applied_at_ns && !a->clock_back_logged) {
            ws_warn("wall clock moved backwards since the tunnel was configured, grace runs on the monotonic clock",
                    NULL);
            a->clock_back_logged = true;
        }
        /* The apply moment on the clock as it reads now: monotonic elapsed time, whatever the wall clock did. */
        applied_eff = ws_monitor_applied_wall(wall, a->applied_mono_ns, ws_time_now_ns());
        was = ws_monitor_phase(&m);
        was_healthy = was == WS_MON_HEALTHY || was == WS_MON_TOLERATING;
        v = ws_monitor_check(&m, wall, applied_eff, wall_ns_of(&st), probe_connect, &pc, reason, sizeof reason);
        if (ws_monitor_phase(&m) != was) {
            ws_debug("watchdog phase", "from=%s to=%s", ws_monitor_phase_name(was),
                     ws_monitor_phase_name(ws_monitor_phase(&m)));
        }
        if (ws_stop_is_set(a->stop)) {
            break; /* a probe cut short by shutdown says nothing about the tunnel */
        }
        if (st.has_endpoint) {
            fmt_endpoint(&st.endpoint, ep);
        } else {
            (void)ws_str_copy(ep, sizeof ep, "<nil>");
        }
        switch (v) {
        case WS_VERDICT_WAIT:
            continue;
        case WS_VERDICT_TOLERATE:
            ws_debug("probe failed once, retrying", "err=%s", reason);
            continue;
        case WS_VERDICT_HEALTHY:
            if (!was_healthy) {
                ws_info("tunnel healthy", "endpoint=%s", ep);
            }
            continue;
        case WS_VERDICT_UNHEALTHY:
        default:
            break;
        }
        if (was_healthy) {
            ws_warn("tunnel unhealthy", "reason=%s endpoint=%s", reason, ep);
        } else {
            ws_info("tunnel not healthy yet", "reason=%s endpoint=%s", reason, ep);
        }
        s = ws_monitor_next_step(&m, a->ep_count);
        outcome = app_repair(a, s, err, err_cap);
        if (outcome == REPAIR_FAILED) {
            rc = WS_ERR;
            break;
        }
        if (s == WS_STEP_CHECK_REGISTRATION && outcome == REPAIR_NOOP && !ws_stop_is_set(a->stop)) {
            /* The registration is fine and nothing was rebuilt: move on to the next step now. */
            if (app_repair(a, ws_monitor_next_step(&m, a->ep_count), err, err_cap) == REPAIR_FAILED) {
                rc = WS_ERR;
                break;
            }
        }
    }
    ws_prober_free(&prober);
    return rc;
}

/* ----------------------------------------------------------------- workers */

#define WORKER_COUNT 2
#define WORKER_HEV 0
#define WORKER_WATCH 1

/* Where run_workers() is; it only ever moves forward. */
typedef enum run_state {
    RUN_IDLE = 0, /* nothing started */
    RUN_STARTING, /* creating the worker threads */
    RUN_RUNNING,  /* both workers run; waiting for stop or the first to finish */
    RUN_STOPPING, /* inner is triggered; the started workers are winding down */
    RUN_JOINED,   /* every started worker has been joined: results may be read */
} run_state_t;

typedef struct run_shared {
    pthread_mutex_t mu;
    bool has_first;   /* a worker has finished; under mu */
    size_t first_idx; /* which one finished first, valid when has_first; under mu */
    ws_stop_t done;   /* triggered by the first worker to finish */
} run_shared_t;

typedef struct worker {
    run_shared_t *shared;
    size_t index;
    app_t *app;                 /* watch worker */
    ws_hev_supervisor_t *sup;   /* hev worker */
    int rc;                     /* owned by the worker until joined */
    char err[WS_ERR_MAX];
} worker_t;

static void worker_finish(worker_t *w) {
    run_shared_t *sh = w->shared;

    (void)pthread_mutex_lock(&sh->mu);
    if (!sh->has_first) {
        sh->has_first = true;
        sh->first_idx = w->index;
    }
    (void)pthread_mutex_unlock(&sh->mu);
    ws_stop_trigger(&sh->done);
}

static void *hev_worker(void *arg) {
    worker_t *w = arg;

    w->rc = ws_hev_supervisor_run(w->sup, w->err, sizeof w->err);
    worker_finish(w);
    return NULL;
}

static void *watch_worker(void *arg) {
    worker_t *w = arg;

    w->rc = app_watch(w->app, w->err, sizeof w->err);
    worker_finish(w);
    return NULL;
}

static int start_thread(pthread_t *t, size_t stack, void *(*fn)(void *), void *arg) {
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);

    if (rc != 0) {
        return rc;
    }
    rc = pthread_attr_setstacksize(&attr, stack);
    if (rc == 0) {
        rc = pthread_create(t, &attr, fn, arg);
    }
    (void)pthread_attr_destroy(&attr);
    return rc;
}

static void run_enter(run_state_t *state, run_state_t next) {
    /* Forward only: a state machine that could step back could join twice or read results early. */
    if (next > *state) {
        *state = next;
    }
}

/*
 * Runs the hev supervisor and the watchdog until one ends or stop fires.
 * *hev_unreaped is set when hev-socks5-server could not be confirmed
 * terminated: the result is then an error, and the caller must keep the
 * fail-closed guard.
 */
static int run_workers(app_t *a, const ws_stop_t *stop, bool *hev_unreaped, char *err, size_t err_cap) {
    ws_stop_t *inner = NULL;
    run_shared_t *sh = NULL;
    ws_hev_supervisor_t *sup = NULL;
    worker_t *w = NULL;
    pthread_t threads[WORKER_COUNT];
    run_state_t state = RUN_IDLE;
    ws_wait_result_t waited = WS_WAIT_ERROR;
    size_t n_started = 0, i;
    bool mu_init = false;
    char ebuf[128];
    int rc = WS_OK, trc, wait_errno = 0;

    *hev_unreaped = false;
    memset(threads, 0, sizeof threads);
    inner = calloc(1, sizeof *inner);
    sh = calloc(1, sizeof *sh);
    /*
     * A zeroed token names fd 0 (stdin): mark every token that was allocated
     * as unset BEFORE any branch can reach the cleanup, which closes it.
     */
    if (inner != NULL) {
        *inner = (ws_stop_t)WS_STOP_UNSET;
    }
    if (sh != NULL) {
        sh->done = (ws_stop_t)WS_STOP_UNSET;
    }
    if (inner == NULL || sh == NULL) {
        rc = ws_err_set(err, err_cap, "out of memory");
        goto out;
    }
    sh->has_first = false;
    if (pthread_mutex_init(&sh->mu, NULL) != 0) {
        rc = ws_err_set(err, err_cap, "init mutex");
        goto out;
    }
    mu_init = true;
    if (ws_stop_init(inner) != 0 || ws_stop_init(&sh->done) != 0) {
        trc = errno;
        rc = ws_err_set(err, err_cap, "create stop token: %s", ws_strerror(trc, ebuf, sizeof ebuf));
        goto out;
    }
    sup = calloc(1, sizeof *sup);
    w = calloc(WORKER_COUNT, sizeof *w);
    if (sup == NULL || w == NULL) {
        rc = ws_err_set(err, err_cap, "out of memory");
        goto out;
    }
    if (ws_hev_supervisor_init(sup, a->cfg->hev_bin, WS_HEV_CONFIG_PATH, WS_HEV_UID, WS_HEV_UID, inner) != 0) {
        rc = ws_err_set(err, err_cap, "hev supervisor: invalid binary or config path");
        goto out;
    }
    a->stop = inner;
    a->mgr.api.stop = inner;
    for (i = 0; i < WORKER_COUNT; i++) {
        w[i].shared = sh;
        w[i].index = i;
        w[i].app = a;
        w[i].sup = sup;
    }

    run_enter(&state, RUN_STARTING);
    trc = start_thread(&threads[WORKER_HEV], HEV_THREAD_STACK, hev_worker, &w[WORKER_HEV]);
    if (trc == 0) {
        n_started++;
        trc = start_thread(&threads[WORKER_WATCH], WATCH_THREAD_STACK, watch_worker, &w[WORKER_WATCH]);
        if (trc == 0) {
            n_started++;
        }
    }
    if (trc != 0) {
        rc = ws_err_set(err, err_cap, "start thread: %s", ws_strerror(trc, ebuf, sizeof ebuf));
    } else {
        run_enter(&state, RUN_RUNNING);
        waited = ws_wait_stop_or_done(stop, &sh->done);
        switch (waited) {
        case WS_WAIT_EXTERNAL_STOP:
            ws_info("shutting down", NULL);
            break;
        case WS_WAIT_WORKER_DONE:
            break;
        case WS_WAIT_ERROR:
            wait_errno = errno;
            ws_error("cannot wait for the workers, shutting down", "err=%s",
                     ws_strerror(wait_errno, ebuf, sizeof ebuf));
            break;
        }
    }
    run_enter(&state, RUN_STOPPING);
    ws_stop_trigger(inner);

    /* Threads start in index order, so the started ones are exactly [0, n_started). */
    for (i = 0; i < n_started; i++) {
        (void)pthread_join(threads[i], NULL);
    }
    run_enter(&state, RUN_JOINED);

    if (n_started > 0 && sup->child_unreaped) {
        /* Whatever else ended the run - also a requested stop - hev may still be running. */
        *hev_unreaped = true;
        (void)ws_str_copy(err, err_cap, w[WORKER_HEV].err[0] != '\0' ? w[WORKER_HEV].err
                                                                     : "cannot confirm hev-socks5-server terminated");
        rc = WS_ERR;
    } else if (state == RUN_JOINED && n_started == WORKER_COUNT) {
        /* Go: the first error from errc. has_first/first_idx are stable now that every worker is joined. */
        size_t first = sh->has_first ? sh->first_idx : WORKER_HEV;

        switch (waited) {
        case WS_WAIT_EXTERNAL_STOP:
            rc = WS_OK; /* a requested shutdown: the workers' results are their reaction to it */
            break;
        case WS_WAIT_WORKER_DONE:
            if (w[first].rc != WS_OK) {
                (void)ws_str_copy(err, err_cap, w[first].err);
                rc = WS_ERR;
            }
            break;
        case WS_WAIT_ERROR:
            /* Never a clean exit: report the worker's failure if one ended first, else the wait's. */
            if (sh->has_first && w[first].rc != WS_OK) {
                (void)ws_str_copy(err, err_cap, w[first].err);
            } else {
                (void)ws_err_set(err, err_cap, "wait for workers: %s", ws_strerror(wait_errno, ebuf, sizeof ebuf));
            }
            rc = WS_ERR;
            break;
        }
    }

out:
    a->stop = stop;
    a->mgr.api.stop = stop;
    free(w);
    free(sup);
    if (sh != NULL) {
        ws_stop_close(&sh->done);
        if (mu_init) {
            (void)pthread_mutex_destroy(&sh->mu);
        }
        free(sh);
    }
    if (inner != NULL) {
        ws_stop_close(inner);
        free(inner);
    }
    return rc;
}

/* -------------------------------------------------------------------- run */

int ws_app_run(const ws_config_t *cfg, const ws_stop_t *stop, char *err, size_t err_cap) {
    ws_hev_options_t opts;
    ws_net_params_t *p = NULL;
    ws_buf_t conf;
    app_t *a;
    bool hev_unreaped = false;
    int first, last, rc;
    char e[WS_ERR_MAX];

    if (err != NULL && err_cap > 0) {
        err[0] = '\0';
    }
    a = calloc(1, sizeof *a);
    if (a == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    a->cfg = cfg;
    a->stop = stop;
    ws_buf_init_secret(&conf, 0);
    if (ws_id_manager_init(&a->mgr, cfg, stop) != 0) {
        rc = ws_err_set(err, err_cap, "identity store: data directory path too long");
        goto out_free;
    }

    if (!ws_config_auth_enabled(cfg)) {
        ws_warn("SOCKS5 authentication is disabled: anyone who can reach the published port can use this proxy; "
                "keep the port mapped to 127.0.0.1 or a trusted address, or set SOCKS_USER/SOCKS_PASS",
                NULL);
    }

    e[0] = '\0';
    rc = ensure_identity(a, stop, e, sizeof e);
    if (rc != WS_OK) {
        /* A shutdown ends the retry loop cleanly; a failed wait does not. */
        if (rc == WS_ERR_STOPPED) {
            rc = WS_OK;
        } else {
            rc = ws_err_set(err, err_cap, "%s", e);
        }
        goto out_free;
    }

    if (ws_net_init(&a->net, err, err_cap) != 0) {
        rc = WS_ERR;
        goto out_free;
    }

    p = calloc(1, sizeof *p);
    if (p == NULL) {
        rc = ws_err_set(err, err_cap, "out of memory");
        goto out_net;
    }
    if (app_params(a, p, err, err_cap) != 0 || app_apply(a, p, err, err_cap) != 0) {
        rc = WS_ERR;
        goto out_net;
    }

    memset(&opts, 0, sizeof opts);
    opts.listen_v6 = ws_net_ipv6_available();
    opts.udp_listen = ws_pick_udp_listen(p->local_addrs, p->local_count);
    opts.domain_type = ws_domain_type(p);
    opts.uid = WS_HEV_UID;
    opts.gid = WS_HEV_UID;
    if (ws_hev_render(cfg, &opts, &conf) != 0) {
        rc = ws_err_set(err, err_cap, "write hev config: render failed");
        goto out_net;
    }
    if (ws_hev_write_config(WS_HEV_CONFIG_PATH, ws_buf_cstr(&conf), opts.uid, opts.gid, err, err_cap) != 0) {
        rc = ws_err_prefix(err, err_cap, "write hev config");
        goto out_net;
    }
    ws_buf_free_zero(&conf);
    ws_config_udp_port_range(cfg, &first, &last);
    ws_info("SOCKS5 ready", "tcp=%d udp=%d-%d auth=%s egress_v4=%s egress_v6=%s", cfg->socks_port, first, last,
            ws_bool_str(ws_config_auth_enabled(cfg)), ws_bool_str(p->egress_v4), ws_bool_str(p->egress_v6));
    ws_net_params_free(p);
    free(p);
    p = NULL;

    rc = run_workers(a, stop, &hev_unreaped, err, err_cap);

out_net:
    if (p != NULL) {
        ws_net_params_free(p);
        free(p);
    }
    ws_buf_free_zero(&conf);
    /*
     * Every path here has either never started hev-socks5-server or has
     * joined its supervisor in run_workers(), which reaps it first. Only
     * now may the fail-closed rule go with the rest of the tunnel: nothing
     * that runs as the SOCKS uid is left to use the main table. When that
     * could not be confirmed, hev may still run: the tunnel goes, the guard
     * stays, and the error is returned.
     */
    if (hev_unreaped) {
        ws_net_teardown_keep_guard(a->net);
    } else {
        ws_net_teardown(a->net);
    }
    ws_net_close(a->net);
    a->net = NULL;
out_free:
    ws_buf_free_zero(&conf);
    ws_identity_free(&a->id);
    ws_zeroize(a, sizeof *a);
    free(a);
    return rc;
}
