/*
 * ws_app_util.h - helpers private to src/app*.c, implemented in
 * src/app_util.c so the test-app suite can exercise them without the
 * network, the tunnel or hev:
 *
 *   ws_timeout_t          a stop token derived from a parent that also fires
 *                         after a timeout, shared by the run loop
 *                         (src/app.c) and the one-shot commands
 *                         (src/app_cli.c)
 *   ws_wait_stop_or_done  the run loop's wait for "external stop or first
 *                         worker done", with poll() failures reported
 *                         instead of passing for a clean stop
 *   ws_local_prober       the SOCKS client the watchdog and the CLI probe with
 *   ws_handshake_*        WireGuard handshake time arithmetic
 *   ws_read_license_key   reads the first trimmed line for `license -`
 *   ws_status_t           what `status` found, and its text and JSON forms
 *
 * Not part of the CLI/config surface; nothing outside src/app*.c, src/main.c
 * and tests/test_app.c includes this header.
 */
#ifndef WS_APP_UTIL_H
#define WS_APP_UTIL_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#include <stddef.h>
#include <stdint.h>

#include "ws_cfapi.h"
#include "ws_config.h"
#include "ws_health.h"
#include "ws_netsetup.h"
#include "ws_util.h"

int ws_refresh_health(const char *marker, bool *previous_failed, bool success);

/* ------------------------------------------------------------ timeout token */

/*
 * How a timeout token ended, as reported by ws_timeout_end():
 *
 *   WS_TIMEOUT_NONE      ended by its owner before anything fired (or never started)
 *                        - the first terminal event wins: once the owner has
 *                        ended it, a late timer cannot report FIRED
 *   WS_TIMEOUT_FIRED     the deadline passed: the derived token fired on its own
 *   WS_TIMEOUT_CANCELED  the parent fired (or the timer could not wait), which
 *                        triggered the derived token too
 */
typedef enum ws_timeout_outcome {
    WS_TIMEOUT_NONE = 0,
    WS_TIMEOUT_FIRED,
    WS_TIMEOUT_CANCELED,
} ws_timeout_outcome_t;

/* "none", "fired", "canceled"; "unknown" otherwise. */
const char *ws_timeout_outcome_name(ws_timeout_outcome_t o);

/*
 * The token. Treat the fields as private; pass &t->stop to the code that
 * should give up at the deadline. A small thread waits for the parent, the
 * deadline or ws_timeout_end(), whichever comes first.
 */
typedef struct ws_timeout {
    ws_stop_t stop; /* the derived token */
    ws_stop_t done; /* ends the timer thread early */
    const ws_stop_t *parent;
    int64_t deadline_ns;
    atomic_int outcome; /* claimed once by compare-exchange: the timer (FIRED/CANCELED) or ws_timeout_end() */
    pthread_t thread;
    bool started;
} ws_timeout_t;

/* Starts the timer (parent may be NULL). On error nothing is left to clean up. */
int ws_timeout_start(ws_timeout_t *t, const ws_stop_t *parent, int64_t timeout_ms, char *err, size_t err_cap);

/* Stops and joins the timer, closes both tokens. Idempotent: WS_TIMEOUT_NONE when not running. */
ws_timeout_outcome_t ws_timeout_end(ws_timeout_t *t);

/*
 * Turns a failure caused by the deadline into WS_ERR_TIMEOUT with
 * "<err>: timed out" ("timed out" when err is empty).
 * WS_OK, WS_TIMEOUT_NONE and WS_TIMEOUT_CANCELED leave rc and err alone.
 */
int ws_timeout_result(int rc, ws_timeout_outcome_t outcome, char *err, size_t err_cap);

/* ------------------------------------------------------------- worker wait */

/* Why ws_wait_stop_or_done() returned. */
typedef enum ws_wait_result {
    WS_WAIT_EXTERNAL_STOP = 0, /* stop fired: a requested, clean shutdown */
    WS_WAIT_WORKER_DONE,       /* done fired: a worker ended on its own */
    WS_WAIT_ERROR,             /* waiting failed (errno is set): neither may be assumed */
} ws_wait_result_t;

/* "external-stop", "worker-done", "error"; "unknown" otherwise. */
const char *ws_wait_result_name(ws_wait_result_t r);

/*
 * Blocks until stop (may be NULL: never) or done fires; stop wins when both
 * have. WS_WAIT_ERROR when done has no descriptor, when poll() fails with
 * anything but EINTR, or when a descriptor is reported invalid, in error or
 * hung up without its token being set (POLLNVAL/POLLERR/POLLHUP) - waiting
 * again would spin or block forever.
 */
ws_wait_result_t ws_wait_stop_or_done(const ws_stop_t *stop, const ws_stop_t *done);

/* ------------------------------------------------------------ local prober */

/*
 * The prober the watchdog, `healthcheck` and `status` use: the container
 * address the UDP relay listens on (127.0.0.1 when there is none), the
 * SOCKS port and credentials. Release it with ws_prober_free().
 */
int ws_local_prober(const ws_config_t *cfg, ws_prober_t *p, char *err, size_t err_cap);

/* ------------------------------------------------------- handshake times */

/* Whether the peer never completed a handshake (both fields 0). */
bool ws_handshake_never(const ws_wg_peer_stats_t *st);

/*
 * The last handshake as CLOCK_REALTIME nanoseconds: 0 for "never", 1 for
 * a handshake at the epoch itself (so that 0 keeps meaning never), and
 * saturated on overflow.
 */
int64_t ws_handshake_wall_ns(const ws_wg_peer_stats_t *st);

/* now_ns - handshake in whole seconds, rounded half away from zero. */
int64_t ws_handshake_age_sec(const ws_wg_peer_stats_t *st, int64_t now_ns);

/* ----------------------------------------------------------- license stdin */

/*
 * Reads the first line from fd and trims surrounding Unicode whitespace into
 * key[cap], wiping key on failure. Waits with ws_io_wait() so stop (SIGINT /
 * SIGTERM) interrupts a blocked read without a race. Returns WS_OK,
 * WS_ERR_STOPPED or WS_ERR.
 */
int ws_read_license_key(int fd, const ws_stop_t *stop, char *key, size_t cap, char *err, size_t err_cap);

/* ------------------------------------------------------------------ status */

#define WS_STATUS_ERR_MAX 160

/* One egress family as seen through the SOCKS server. */
typedef struct ws_status_egress {
    const char *name; /* "ipv4" or "ipv6" */
    bool ok;
    char error[WS_STATUS_ERR_MAX]; /* when !ok: ws_short_err() of the probe */
    ws_trace_t trace;              /* when ok */
} ws_status_egress_t;

/* Everything `status` reports. Holds no secret. */
typedef struct ws_status {
    bool registered;
    char identity_error[WS_ERR_MAX];
    char source[WS_CONFIG_SOURCE_MAX];
    char device[WS_CF_ID_MAX];
    char account_type[WS_CF_TYPE_MAX];
    bool license_bound;
    char organization[WS_CF_NAME_MAX];
    char addr_v4[WS_CF_ADDR_MAX];
    char addr_v6[WS_CF_ADDR_MAX];
    int64_t registered_at; /* epoch seconds */
    int64_t refreshed_at;

    bool tunnel_ok;                /* wg0 could be read */
    char tunnel_error[WS_ERR_MAX]; /* when !tunnel_ok */
    ws_wg_peer_stats_t wg;         /* when tunnel_ok */
    int64_t handshake_age_sec;     /* when tunnel_ok and a handshake happened */

    ws_status_egress_t egress[2]; /* ipv4, ipv6 */
} ws_status_t;

/*
 * Healthy means: a registration, a readable wg0 that has completed a
 * handshake, and at least one egress family that answers through WARP
 * (warp=on or warp=plus). Otherwise writes the first problem found to
 * why[why_cap] (may be NULL).
 */
bool ws_status_healthy(const ws_status_t *s, char *why, size_t why_cap);

/*
 * The human form `status` prints:
 *
 *   registration: <source>            (or "registration: none")
 *     device:       <id>
 *     account type: <type>
 *     license:      bound             (only when bound)
 *     organization: <name>            (only when set)
 *     tunnel addrs: <v4> <v6>
 *     registered:   <RFC 3339>
 *     refreshed:    <RFC 3339>
 *   tunnel:                           (or "tunnel: <error>")
 *     endpoint:  <ip:port | none>
 *     handshake: <duration> ago | never
 *     rx/tx:     <bytes> / <bytes>
 *   egress:
 *     ipv4: <ip> warp=<v> gateway=<v> colo=<v> loc=<v>   (or "unavailable (<reason>)")
 *     ipv6: ...
 *   health: ok                        (or "health: degraded (<reason>)")
 */
int ws_status_render_text(const ws_status_t *s, ws_buf_t *out);

/*
 * The same as indented JSON (and a newline), for `status --json`:
 *
 *   {"healthy": bool, "problem": string|null,
 *    "registration": null | {"source", "device", "account_type",
 *        "license_bound", "organization" (string|null), "addr_v4", "addr_v6",
 *        "registered", "refreshed"},
 *    "tunnel": {"ok": true, "endpoint": string|null, "last_handshake":
 *        string|null, "handshake_age_sec": int|null, "rx_bytes", "tx_bytes"}
 *        | {"ok": false, "error": string},
 *    "egress": {"ipv4": {"ok": true, "ip", "warp", "gateway", "colo", "loc"}
 *        | {"ok": false, "error": string}, "ipv6": ...}}
 *
 * Times are RFC 3339 in UTC. Returns -1 when out of memory.
 */
int ws_status_render_json(const ws_status_t *s, ws_buf_t *out);

#endif /* WS_APP_UTIL_H */
