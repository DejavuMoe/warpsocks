/*
 * ws_watchdog.h - the watchdog's decision logic and the pure planning
 * helpers of the run loop.
 *
 * Port of the Go version's internal/app/watchdog.go and params.go.
 * Implemented in src/watchdog.c, which is free of I/O (the probe is
 * injected) and links only against the foundation and src/cfapi_types.c,
 * so all of it is unit-tested without a network.
 */
#ifndef WS_WATCHDOG_H
#define WS_WATCHDOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_cfapi.h"
#include "ws_config.h"
#include "ws_netsetup.h"
#include "ws_util.h"

#define WS_CHECK_INTERVAL_SEC 10    /* one watchdog tick */
#define WS_HANDSHAKE_GRACE_SEC 20   /* no verdict this soon after (re)configuration */
#define WS_HANDSHAKE_MAX_AGE_SEC 180
#define WS_PROBE_INTERVAL_SEC 30    /* SOCKS probe while healthy */
#define WS_PROBE_TIMEOUT_SEC 8

/* Outcome of one watchdog check. */
typedef enum ws_verdict {
    WS_VERDICT_WAIT = 0,  /* too early after (re)configuration */
    WS_VERDICT_HEALTHY,   /* handshake fresh and probe ok (or not due) */
    WS_VERDICT_TOLERATE,  /* first probe failure while healthy */
    WS_VERDICT_UNHEALTHY  /* act: run the current repair step */
} ws_verdict_t;

/* One repair action. */
typedef enum ws_repair_step {
    WS_STEP_CHECK_REGISTRATION = 0, /* re-register at once if it was deleted */
    WS_STEP_ROTATE_ENDPOINT,        /* try the next endpoint candidate */
    WS_STEP_REBUILD,                /* fetch config and rebuild the tunnel */
    WS_STEP_EXIT                    /* give up; Docker restarts the container */
} ws_repair_step_t;

/* "check registration", "rotate endpoint", "rebuild", "exit". */
const char *ws_repair_step_str(ws_repair_step_t s);

/*
 * Lifecycle of the watchdog. The phase is the source of truth; the legacy
 * flags of ws_monitor_t mirror it and are written only by the transition
 * function in src/watchdog.c, so these combinations cannot occur:
 *
 *   phase          healthy  tolerated  stage
 *   WARMUP         false    false      0      not healthy yet, no verdict acted on
 *   HEALTHY        true     false      0
 *   TOLERATING     true     true       0      one probe failure forgiven
 *   REPAIRING      false    false      >= 0   unhealthy: repair steps running
 *   EXHAUSTED      false    false      > 0    the last step handed out was WS_STEP_EXIT
 *
 *   WARMUP --unhealthy--> REPAIRING --next_step(EXIT)--> EXHAUSTED
 *      \--probe ok--> HEALTHY <--probe ok-- (any)
 *   HEALTHY --probe fails--> TOLERATING --probe fails--> REPAIRING (stage 0)
 *   HEALTHY --stale handshake--> REPAIRING (stage 0)
 *
 * Code that writes the legacy flags directly (older callers, tests) still
 * works: every entry point first re-derives the phase from them when they
 * no longer match it, normalizing impossible combinations on the way.
 */
typedef enum ws_monitor_phase {
    WS_MON_WARMUP = 0,
    WS_MON_HEALTHY,
    WS_MON_TOLERATING,
    WS_MON_REPAIRING,
    WS_MON_EXHAUSTED,
} ws_monitor_phase_t;

/* Watchdog state. Zero-initialize it: the tunnel starts out in WS_MON_WARMUP (unhealthy). */
typedef struct ws_monitor {
    bool healthy;            /* mirrors phase: HEALTHY or TOLERATING */
    bool tolerated;          /* mirrors phase: TOLERATING */
    int stage;               /* next repair step while unhealthy; 0 while healthy */
    int64_t last_probe_ns;   /* wall clock of the last successful probe; 0 = probe at the next check */
    ws_monitor_phase_t phase;
    size_t endpoints;        /* candidate count seen by the last ws_monitor_next_step; 0 = none yet */
} ws_monitor_t;

/* The phase, re-derived from the legacy flags if they were written directly. WS_MON_WARMUP for NULL. */
ws_monitor_phase_t ws_monitor_phase(const ws_monitor_t *m);
/* "warmup", "healthy", "tolerating", "repairing", "exhausted"; "unknown" otherwise. */
const char *ws_monitor_phase_name(ws_monitor_phase_t phase);

/*
 * The moment the current configuration was applied, expressed on the wall
 * clock as it reads NOW: now_wall_ns minus the monotonic time elapsed since
 * the apply (applied_mono_ns, ws_time_now_ns() recorded together with the
 * wall time before writing the configuration). Pass the result as
 * applied_at_ns to ws_monitor_check().
 *
 * The wall clock can be stepped (NTP, a host resume, a manual change). With
 * the raw wall timestamp of the apply, a step back would keep the monitor
 * waiting for as long as the jump; re-anchoring it at the time the step was
 * noticed would instead make a valid handshake of the new tunnel look older
 * than the apply. Deriving it from the monotonic clock gives the grace
 * period its true length and keeps a handshake made after the apply
 * "since reconfiguration" whatever the wall clock did in between.
 */
int64_t ws_monitor_applied_wall(int64_t now_wall_ns, int64_t applied_mono_ns, int64_t now_mono_ns);

/* Returns 0 when the probe succeeded; otherwise non-zero with the reason in err. */
typedef int (*ws_probe_fn)(void *ctx, char *err, size_t err_cap);

/*
 * Evaluates one tick. All times are CLOCK_REALTIME nanoseconds since the
 * epoch (ws_wall_now_ns): the kernel reports the handshake time on that
 * clock.
 *
 *   applied_at_ns      when the current tunnel configuration was written,
 *                      recorded BEFORE writing it (the handshake can
 *                      complete before apply returns); from the app,
 *                      ws_monitor_applied_wall() so that the grace period is
 *                      measured on the monotonic clock
 *   last_handshake_ns  0 = never
 *
 * Rules, in order:
 *   1. now - applied_at < WS_HANDSHAKE_GRACE_SEC            -> WAIT
 *   2. no handshake, or now - last_handshake >= MAX_AGE     -> UNHEALTHY "no recent handshake"
 *   2b. last_handshake > now (dated in the future)          -> UNHEALTHY "handshake timestamp is in the future"
 *   3. not healthy and last_handshake < applied_at          -> UNHEALTHY "no handshake since reconfiguration"
 *   4. healthy and now - last_probe < WS_PROBE_INTERVAL_SEC -> HEALTHY (probe not due)
 *   5. probe fails: last_probe = 0; if healthy and not yet tolerated
 *        -> TOLERATE with the probe's error as reason;
 *        otherwise -> UNHEALTHY "probe failed: <error>"
 *   6. probe ok: last_probe = now, healthy, tolerance and stage reset -> HEALTHY
 *
 * Turning UNHEALTHY resets the stage to 0 if the tunnel was healthy, and
 * clears healthy and tolerated. The probe is called only in steps 5/6.
 * reason receives the text for TOLERATE/UNHEALTHY and "" otherwise.
 *
 * Clock guards: now < applied_at is a WAIT (ws_monitor_applied_wall() never
 * produces it); a handshake dated after now is never evidence of
 * freshness (2b); a last successful
 * probe "in the future" (the clock went back) makes the probe due at once
 * instead of trusting it for the length of the jump.
 */
ws_verdict_t ws_monitor_check(ws_monitor_t *m, int64_t now_ns, int64_t applied_at_ns, int64_t last_handshake_ns,
                              ws_probe_fn probe, void *probe_ctx, char *reason, size_t reason_cap);

/*
 * The repair step to run now, ws_plan_step(m->stage, endpoints); advances
 * the stage and enters REPAIRING, or EXHAUSTED once the step is
 * WS_STEP_EXIT. Called while HEALTHY/TOLERATING it first turns unhealthy
 * with the stage reset (a healthy monitor never carries a stage).
 *
 * When the candidate count shrank since the previous call (a refresh
 * changed the registration mid-repair) and the stage would now skip past
 * the rebuild, the stage is clamped to the rebuild step: fewer endpoints
 * must not turn into an exit without the rebuild ever being tried.
 *
 * Zero candidates, whether from the first call or after shrinking to zero,
 * follow the sequence check registration -> rebuild -> exit: there is
 * nothing to rotate to, but the rebuild (which fetches the configuration
 * again) is always tried once before giving up.
 */
ws_repair_step_t ws_monitor_next_step(ws_monitor_t *m, size_t endpoints);

/*
 * Maps a repair stage to an action, given n endpoint candidates:
 *
 *   0        check registration
 *   1..n-1   rotate endpoint
 *   n        rebuild (n == 0: stage 1)
 *   n+1..    exit    (n == 0: stage 2..)
 */
ws_repair_step_t ws_plan_step(int stage, size_t n);

/* --------------------------------------------------------- params planning */

#define WS_MAX_ENDPOINTS (WS_CF_MAX_PORTS * 2)

/*
 * Lists the endpoints to try, in order: every port of the registration
 * (ws_cf_endpoint_port_list), each with the usable address families, IPv4
 * first.
 *
 *   WS_ENDPOINT_FIXED  exactly *fixed
 *   WS_ENDPOINT_V4/V6  that family only
 *   WS_ENDPOINT_AUTO   the families the host has a default route for
 *                      (host_v4, host_v6); IPv4 when neither is known
 *
 * A family whose endpoint address is missing or unparsable is skipped.
 * Error when nothing is left: "no usable endpoint for WARP_ENDPOINT=<mode>".
 */
int ws_endpoint_candidates(const ws_cf_endpoint_t *ep, ws_endpoint_mode_t mode, const ws_endpoint_t *fixed,
                           bool host_v4, bool host_v6, ws_endpoint_t out[WS_MAX_ENDPOINTS], size_t *out_count,
                           char *err, size_t err_cap);

/*
 * Cloudflare resolvers for the enabled egress families: 1.1.1.1, 1.0.0.1
 * for IPv4, then 2606:4700:4700::1111, 2606:4700:4700::1001 for IPv6.
 * Returns the count (0, 2 or 4).
 */
size_t ws_default_dns(bool v4, bool v6, ws_ip_t out[4]);

/*
 * The container address the UDP relay binds to: the first IPv4 address
 * (Docker publishes ports to the container's IPv4), else the first
 * address, else an invalid address.
 */
ws_ip_t ws_pick_udp_listen(const ws_ip_t *local, size_t n);

/* hev's domain-address-type: "unspec" for both egress families, "ipv6" for IPv6 only, otherwise "ipv4". */
const char *ws_domain_type(const ws_net_params_t *p);

#endif /* WS_WATCHDOG_H */
