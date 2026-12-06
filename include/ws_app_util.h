/*
 * ws_app_util.h - helpers private to src/app*.c, implemented in
 * src/app_util.c so the test-app suite can exercise them without the
 * network, the tunnel or hev:
 *
 *   ws_timeout_t          a stop token derived from a parent that also fires
 *                         after a timeout (Go: context.WithTimeout), shared
 *                         by the run loop (src/app.c) and the one-shot
 *                         commands (src/app_cli.c)
 *   ws_wait_stop_or_done  the run loop's wait for "external stop or first
 *                         worker done", with poll() failures reported
 *                         instead of passing for a clean stop
 *
 * Not part of the CLI/config surface; nothing outside src/app*.c and
 * tests/test_app.c includes this header.
 */
#ifndef WS_APP_UTIL_H
#define WS_APP_UTIL_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_util.h"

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
 * "<err>: context deadline exceeded" (Go: context.DeadlineExceeded).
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

#endif /* WS_APP_UTIL_H */
