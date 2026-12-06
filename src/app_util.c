/*
 * app_util.c - helpers of the service and the CLI that need neither the
 * network nor the tunnel, so the test-app suite covers them:
 *
 *   ws_mask_passwords, ws_short_err  (Go: maskPasswords and shortErr in
 *                                     internal/app/cli.go)
 *   ws_timeout_*                      the timeout token shared by src/app.c
 *                                     and src/app_cli.c (ws_app_util.h)
 *   ws_wait_stop_or_done              the run loop's worker wait (ws_app_util.h)
 */
#include "ws_app.h"
#include "ws_app_util.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

#define SHORT_ERR_MAX 120
#define TIMER_THREAD_STACK ((size_t)256 << 10)

/* The first occurrence of needle[0..nlen) in hay[0..hlen), or NULL (memmem without _GNU_SOURCE reliance). */
static const char *find_bytes(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    size_t i;

    if (nlen == 0 || hlen < nlen) {
        return NULL;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

int ws_mask_passwords(const char *conf, size_t len, ws_buf_t *out) {
    static const char key[] = "password:";
    static const char masked[] = "password: '***'\n";
    size_t pos = 0;

    if (conf == NULL && len > 0) {
        return -1;
    }
    /* Go: for line := range bytes.Lines(conf) - every line keeps its '\n', the last one may lack it. */
    while (pos < len) {
        const char *line = conf + pos;
        const char *nl = memchr(line, '\n', len - pos);
        size_t line_len = nl != NULL ? (size_t)(nl - line) + 1 : len - pos;
        const char *hit = find_bytes(line, line_len, key, sizeof key - 1);

        if (hit != NULL) {
            size_t indent_len = (size_t)(hit - line), trimmed_len;

            (void)ws_trim_span(line, indent_len, &trimmed_len);
            if (trimmed_len == 0) {
                (void)ws_buf_append(out, line, indent_len);
                (void)ws_buf_append(out, masked, sizeof masked - 1);
                pos += line_len;
                continue;
            }
        }
        (void)ws_buf_append(out, line, line_len);
        pos += line_len;
    }
    return out->oom ? -1 : 0;
}

void ws_short_err(int rc, const char *err, char *out, size_t out_cap) {
    size_t n;

    if (out == NULL || out_cap == 0) {
        return;
    }
    if (rc == WS_ERR_TIMEOUT) {
        (void)ws_str_copy(out, out_cap, "timeout");
        return;
    }
    if (err == NULL) {
        err = "";
    }
    n = strlen(err);
    if (n > SHORT_ERR_MAX) {
        (void)snprintf(out, out_cap, "%.*s...", SHORT_ERR_MAX, err);
        return;
    }
    (void)ws_str_copy(out, out_cap, err);
}

/* ------------------------------------------------------------ timeout token */

const char *ws_timeout_outcome_name(ws_timeout_outcome_t o) {
    switch (o) {
    case WS_TIMEOUT_NONE:
        return "none";
    case WS_TIMEOUT_FIRED:
        return "fired";
    case WS_TIMEOUT_CANCELED:
        return "canceled";
    }
    return "unknown";
}

/*
 * The outcome is claimed once, by whoever gets there first (compare-exchange
 * from WS_TIMEOUT_NONE): the timer thread for FIRED / CANCELED, the owner in
 * ws_timeout_end() for ENDED. A later event cannot overwrite it, so an owner
 * that stopped the token before the deadline is never relabelled as a
 * timeout just because the timer thread ran late.
 */
#define TIMEOUT_ENDED ((int)WS_TIMEOUT_CANCELED + 1) /* private: the owner claimed it; reported as NONE */

static bool timeout_claim(ws_timeout_t *t, int outcome) {
    int expected = (int)WS_TIMEOUT_NONE;

    return atomic_compare_exchange_strong(&t->outcome, &expected, outcome);
}

static void *timeout_main(void *arg) {
    ws_timeout_t *t = arg;
    int rc = ws_io_wait(t->done.rfd, POLLIN, t->deadline_ns, t->parent);

    if (rc == WS_ERR_TIMEOUT) {
        if (timeout_claim(t, (int)WS_TIMEOUT_FIRED)) {
            ws_stop_trigger(&t->stop);
        }
    } else if (rc != WS_OK || ws_stop_is_set(t->parent)) {
        /* The parent fired, or the timer cannot wait: fail safe by stopping the derived token. */
        if (timeout_claim(t, (int)WS_TIMEOUT_CANCELED)) {
            ws_stop_trigger(&t->stop);
        }
    }
    return NULL;
}

int ws_timeout_start(ws_timeout_t *t, const ws_stop_t *parent, int64_t timeout_ms, char *err, size_t err_cap) {
    pthread_attr_t attr;
    char ebuf[128];
    int rc;

    memset(t, 0, sizeof *t);
    t->stop.rfd = t->stop.wfd = t->done.rfd = t->done.wfd = -1;
    t->parent = parent;
    t->deadline_ns = ws_deadline_after_ms(timeout_ms);
    atomic_store(&t->outcome, (int)WS_TIMEOUT_NONE);
    if (ws_stop_init(&t->stop) != 0 || ws_stop_init(&t->done) != 0) {
        rc = errno;
        ws_stop_close(&t->stop);
        ws_stop_close(&t->done);
        return ws_err_set(err, err_cap, "create stop token: %s", ws_strerror(rc, ebuf, sizeof ebuf));
    }
    rc = pthread_attr_init(&attr);
    if (rc == 0) {
        (void)pthread_attr_setstacksize(&attr, TIMER_THREAD_STACK);
        rc = pthread_create(&t->thread, &attr, timeout_main, t);
        (void)pthread_attr_destroy(&attr);
    }
    if (rc != 0) {
        ws_stop_close(&t->stop);
        ws_stop_close(&t->done);
        return ws_err_set(err, err_cap, "start timer thread: %s", ws_strerror(rc, ebuf, sizeof ebuf));
    }
    t->started = true;
    return WS_OK;
}

ws_timeout_outcome_t ws_timeout_end(ws_timeout_t *t) {
    ws_timeout_outcome_t outcome;

    if (t == NULL || !t->started) {
        return WS_TIMEOUT_NONE;
    }
    (void)timeout_claim(t, TIMEOUT_ENDED); /* fails when the timer already claimed FIRED or CANCELED */
    ws_stop_trigger(&t->done);
    (void)pthread_join(t->thread, NULL);
    outcome = (ws_timeout_outcome_t)atomic_load(&t->outcome);
    if ((int)outcome == TIMEOUT_ENDED) {
        outcome = WS_TIMEOUT_NONE;
    }
    ws_stop_close(&t->stop);
    ws_stop_close(&t->done);
    t->started = false;
    return outcome;
}

int ws_timeout_result(int rc, ws_timeout_outcome_t outcome, char *err, size_t err_cap) {
    switch (outcome) {
    case WS_TIMEOUT_NONE:
    case WS_TIMEOUT_CANCELED:
        return rc;
    case WS_TIMEOUT_FIRED:
        break;
    }
    if (rc == WS_OK || outcome != WS_TIMEOUT_FIRED) {
        return rc;
    }
    if (err != NULL && err_cap > 0 && err[0] != '\0') {
        char old[WS_ERR_MAX];

        (void)ws_str_copy(old, sizeof old, err);
        (void)ws_err_set(err, err_cap, "%s: context deadline exceeded", old);
    } else {
        (void)ws_err_set(err, err_cap, "context deadline exceeded");
    }
    return WS_ERR_TIMEOUT;
}

/* ------------------------------------------------------------- worker wait */

const char *ws_wait_result_name(ws_wait_result_t r) {
    switch (r) {
    case WS_WAIT_EXTERNAL_STOP:
        return "external-stop";
    case WS_WAIT_WORKER_DONE:
        return "worker-done";
    case WS_WAIT_ERROR:
        return "error";
    }
    return "unknown";
}

ws_wait_result_t ws_wait_stop_or_done(const ws_stop_t *stop, const ws_stop_t *done) {
    if (done == NULL || done->rfd < 0) {
        if (ws_stop_is_set(stop)) {
            return WS_WAIT_EXTERNAL_STOP;
        }
        errno = EBADF;
        return WS_WAIT_ERROR; /* nothing to wait on: poll() would block forever */
    }
    for (;;) {
        struct pollfd pfd[2];
        nfds_t n = 0, i;
        int rc;

        if (ws_stop_is_set(stop)) {
            return WS_WAIT_EXTERNAL_STOP;
        }
        if (ws_stop_is_set(done)) {
            return WS_WAIT_WORKER_DONE;
        }
        pfd[n].fd = done->rfd;
        pfd[n].events = POLLIN;
        pfd[n].revents = 0;
        n++;
        if (ws_stop_fd(stop) >= 0) {
            pfd[n].fd = ws_stop_fd(stop);
            pfd[n].events = POLLIN;
            pfd[n].revents = 0;
            n++;
        }
        rc = poll(pfd, n, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return WS_WAIT_ERROR;
        }
        if (ws_stop_is_set(stop)) {
            return WS_WAIT_EXTERNAL_STOP;
        }
        if (ws_stop_is_set(done)) {
            return WS_WAIT_WORKER_DONE;
        }
        for (i = 0; i < n; i++) {
            if (pfd[i].revents & (POLLNVAL | POLLERR | POLLHUP)) {
                errno = (pfd[i].revents & POLLNVAL) ? EBADF : EIO;
                return WS_WAIT_ERROR; /* would be reported again at once: never spin on it */
            }
        }
    }
}
