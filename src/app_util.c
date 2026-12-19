/*
 * app_util.c - helpers of the service and the CLI that need neither the
 * network nor the tunnel, so the test-app suite covers them:
 *
 *   ws_mask_passwords, ws_short_err   diag and status output (ws_app.h)
 *   ws_timeout_*                      the timeout token shared by src/app.c
 *                                     and src/app_cli.c (ws_app_util.h)
 *   ws_wait_stop_or_done              the run loop's worker wait (ws_app_util.h)
 *   ws_local_prober, ws_handshake_*   shared by the watchdog and the CLI
 *   ws_read_license_key               stdin reader for `license -`
 *   ws_status_*                       `status`: health verdict, text and JSON
 */
#include "ws_app.h"
#include "ws_app_util.h"

#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ws_json.h"
#include "ws_watchdog.h"

/* A directory marker shares the watchdog verdict with the separate healthcheck process. */
int ws_refresh_health(const char *marker, bool *previous_failed, bool success) {
    bool repeated = *previous_failed && !success;
    *previous_failed = !success;
    if (repeated) return mkdir(marker, 0700) == 0 || errno == EEXIST ? 0 : -1;
    return rmdir(marker) == 0 || errno == ENOENT ? 0 : -1;
}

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
    /* Every line keeps its '\n'; the last one may lack it. */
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
        (void)ws_err_set(err, err_cap, "%s: timed out", old);
    } else {
        (void)ws_err_set(err, err_cap, "timed out");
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

/* ------------------------------------------------------------ local prober */

int ws_local_prober(const ws_config_t *cfg, ws_prober_t *p, char *err, size_t err_cap) {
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

/* ------------------------------------------------------- handshake times */

bool ws_handshake_never(const ws_wg_peer_stats_t *st) {
    return st->last_handshake_sec == 0 && st->last_handshake_nsec == 0;
}

int64_t ws_handshake_wall_ns(const ws_wg_peer_stats_t *st) {
    int64_t ns;

    if (ws_handshake_never(st)) {
        return 0;
    }
    if (__builtin_mul_overflow(st->last_handshake_sec, WS_NS_PER_SEC, &ns) ||
        __builtin_add_overflow(ns, st->last_handshake_nsec, &ns)) {
        return st->last_handshake_sec < 0 ? INT64_MIN + 1 : INT64_MAX;
    }
    return ns == 0 ? 1 : ns; /* the epoch itself still counts as a handshake */
}

int64_t ws_handshake_age_sec(const ws_wg_peer_stats_t *st, int64_t now_ns) {
    int64_t d, s;
    uint64_t ad, q;

    if (__builtin_sub_overflow(now_ns, ws_handshake_wall_ns(st), &d)) {
        d = now_ns < 0 ? INT64_MIN : INT64_MAX;
    }
    ad = d < 0 ? (uint64_t)(-(d + 1)) + 1u : (uint64_t)d;
    q = ad / (uint64_t)WS_NS_PER_SEC + (ad % (uint64_t)WS_NS_PER_SEC >= (uint64_t)WS_NS_PER_SEC / 2 ? 1u : 0u);
    s = (int64_t)q;
    return d < 0 ? -s : s;
}

/* ----------------------------------------------------------- license stdin */

int ws_read_license_key(int fd, const ws_stop_t *stop, char *key, size_t cap, char *err, size_t err_cap) {
    char eb[128];
    const char *trimmed;
    size_t len = 0, tlen = 0;

    if (key == NULL || cap < 2) {
        return ws_err_set(err, err_cap, "license key buffer too small");
    }
    for (;;) {
        char c;
        int wrc = ws_io_wait(fd, POLLIN, 0, stop);
        ssize_t n;

        if (wrc == WS_ERR_STOPPED) {
            ws_zeroize(key, cap);
            (void)ws_err_set(err, err_cap, "stopped");
            return WS_ERR_STOPPED;
        }
        if (wrc != WS_OK) {
            ws_zeroize(key, cap);
            return ws_err_set(err, err_cap, "read the license key from standard input: %s",
                              ws_strerror(errno, eb, sizeof eb));
        }
        n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (ws_stop_is_set(stop)) {
                    ws_zeroize(key, cap);
                    (void)ws_err_set(err, err_cap, "stopped");
                    return WS_ERR_STOPPED;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            ws_zeroize(key, cap);
            return ws_err_set(err, err_cap, "read the license key from standard input: %s",
                              ws_strerror(errno, eb, sizeof eb));
        }
        if (n == 0 || c == '\n') {
            break;
        }
        if (c == '\0' || len + 1 >= cap) {
            bool binary = c == '\0';

            ws_zeroize(&c, sizeof c);
            ws_zeroize(key, cap);
            return ws_err_set(err, err_cap, "license key on standard input is %s", binary ? "not text" : "too long");
        }
        key[len++] = c;
        ws_zeroize(&c, sizeof c);
    }
    trimmed = ws_trim_span(key, len, &tlen);
    if (tlen == 0) {
        ws_zeroize(key, cap);
        return ws_err_set(err, err_cap, "no license key on standard input (pipe it in with docker exec -i)");
    }
    memmove(key, trimmed, tlen);
    ws_zeroize(key + tlen, cap - tlen);
    return WS_OK;
}

/* ------------------------------------------------------------------ status */

static void status_time(int64_t epoch_sec, char *buf, size_t cap) {
    if (ws_time_format_rfc3339(epoch_sec, buf, cap) != 0) {
        (void)snprintf(buf, cap, "%" PRId64, epoch_sec);
    }
}

static bool status_endpoint(const ws_status_t *s, char *buf, size_t cap) {
    if (s->wg.has_endpoint && ws_endpoint_format(&s->wg.endpoint, buf, cap) == 0) {
        return true;
    }
    (void)ws_str_copy(buf, cap, "none");
    return false;
}

bool ws_status_healthy(const ws_status_t *s, char *why, size_t why_cap) {
    size_t i;

    if (s->identity_error[0]) {
        (void)ws_err_set(why, why_cap, "%s", s->identity_error);
        return false;
    }
    if (!s->registered) {
        (void)ws_err_set(why, why_cap, "no registration");
        return false;
    }
    if (!s->tunnel_ok) {
        (void)ws_err_set(why, why_cap, "tunnel: %s", s->tunnel_error);
        return false;
    }
    if (ws_handshake_never(&s->wg)) {
        (void)ws_err_set(why, why_cap, "no handshake with the WARP endpoint yet");
        return false;
    }
    for (i = 0; i < sizeof s->egress / sizeof s->egress[0]; i++) {
        if (s->egress[i].ok && ws_trace_ok(&s->egress[i].trace)) {
            if (why != NULL && why_cap > 0) {
                why[0] = '\0';
            }
            return true;
        }
    }
    (void)ws_err_set(why, why_cap, "no egress through WARP");
    return false;
}

int ws_status_render_text(const ws_status_t *s, ws_buf_t *out) {
    char why[WS_ERR_MAX + 16];
    size_t i;

    if (!s->registered) {
        (void)ws_buf_append_str(out, "registration: none\n");
    } else {
        char created[WS_RFC3339_MAX + 24], refreshed[WS_RFC3339_MAX + 24];

        (void)ws_buf_appendf(out, "registration: %s\n  device:       %s\n  account type: %s\n", s->source, s->device,
                             s->account_type);
        if (s->license_bound) {
            (void)ws_buf_append_str(out, "  license:      bound\n");
        }
        if (s->organization[0] != '\0') {
            (void)ws_buf_appendf(out, "  organization: %s\n", s->organization);
        }
        status_time(s->registered_at, created, sizeof created);
        status_time(s->refreshed_at, refreshed, sizeof refreshed);
        (void)ws_buf_appendf(out, "  tunnel addrs: %s %s\n  registered:   %s\n  refreshed:    %s\n", s->addr_v4,
                             s->addr_v6, created, refreshed);
    }

    if (s->tunnel_ok) {
        char ep[WS_ENDPOINT_STR_MAX], ago[96], rx[32], tx[32];

        (void)status_endpoint(s, ep, sizeof ep);
        if (ws_handshake_never(&s->wg)) {
            (void)ws_str_copy(ago, sizeof ago, "never");
        } else {
            char dur[64];

            if (ws_duration_format_sec(s->handshake_age_sec, dur, sizeof dur) != 0) {
                (void)ws_str_copy(dur, sizeof dur, "?");
            }
            (void)snprintf(ago, sizeof ago, "%s ago", dur);
        }
        (void)ws_human_bytes(s->wg.rx_bytes, rx, sizeof rx);
        (void)ws_human_bytes(s->wg.tx_bytes, tx, sizeof tx);
        (void)ws_buf_appendf(out, "tunnel:\n  endpoint:  %s\n  handshake: %s\n  rx/tx:     %s / %s\n", ep, ago, rx, tx);
    } else {
        (void)ws_buf_appendf(out, "tunnel: %s\n", s->tunnel_error);
    }

    (void)ws_buf_append_str(out, "egress:\n");
    for (i = 0; i < sizeof s->egress / sizeof s->egress[0]; i++) {
        const ws_status_egress_t *e = &s->egress[i];
        const char *name = e->name != NULL ? e->name : "?";

        if (!e->ok) {
            (void)ws_buf_appendf(out, "  %s: unavailable (%s)\n", name, e->error);
            continue;
        }
        (void)ws_buf_appendf(out, "  %s: %s warp=%s gateway=%s colo=%s loc=%s\n", name, e->trace.ip, e->trace.warp,
                             e->trace.gateway, e->trace.colo, e->trace.loc);
    }

    if (ws_status_healthy(s, why, sizeof why)) {
        (void)ws_buf_append_str(out, "health: ok\n");
    } else {
        (void)ws_buf_appendf(out, "health: degraded (%s)\n", why);
    }
    return out->oom ? -1 : 0;
}

static int json_set_time(ws_json_t *obj, const char *key, int64_t epoch_sec) {
    char t[WS_RFC3339_MAX + 24];

    status_time(epoch_sec, t, sizeof t);
    return ws_json_obj_set_str(obj, key, t);
}

static ws_json_t *status_json(const ws_status_t *s) {
    ws_json_t *root = ws_json_new_obj(), *v;
    char why[WS_ERR_MAX + 16];
    bool healthy = ws_status_healthy(s, why, sizeof why);
    size_t i;
    int rc = 0;

    if (root == NULL) {
        return NULL;
    }
    rc |= ws_json_obj_set_bool(root, "healthy", healthy);
    rc |= healthy ? ws_json_obj_set_null(root, "problem") : ws_json_obj_set_str(root, "problem", why);

    if (!s->registered) {
        rc |= ws_json_obj_set_null(root, "registration");
    } else if ((v = ws_json_new_obj()) == NULL) {
        rc = -1;
    } else {
        rc |= ws_json_obj_set_str(v, "source", s->source);
        rc |= ws_json_obj_set_str(v, "device", s->device);
        rc |= ws_json_obj_set_str(v, "account_type", s->account_type);
        rc |= ws_json_obj_set_bool(v, "license_bound", s->license_bound);
        rc |= s->organization[0] != '\0' ? ws_json_obj_set_str(v, "organization", s->organization)
                                         : ws_json_obj_set_null(v, "organization");
        rc |= ws_json_obj_set_str(v, "addr_v4", s->addr_v4);
        rc |= ws_json_obj_set_str(v, "addr_v6", s->addr_v6);
        rc |= json_set_time(v, "registered", s->registered_at);
        rc |= json_set_time(v, "refreshed", s->refreshed_at);
        rc |= ws_json_obj_set(root, "registration", v);
    }

    if ((v = ws_json_new_obj()) == NULL) {
        rc = -1;
    } else {
        rc |= ws_json_obj_set_bool(v, "ok", s->tunnel_ok);
        if (!s->tunnel_ok) {
            rc |= ws_json_obj_set_str(v, "error", s->tunnel_error);
        } else {
            char ep[WS_ENDPOINT_STR_MAX];

            rc |= status_endpoint(s, ep, sizeof ep) ? ws_json_obj_set_str(v, "endpoint", ep)
                                                    : ws_json_obj_set_null(v, "endpoint");
            if (ws_handshake_never(&s->wg)) {
                rc |= ws_json_obj_set_null(v, "last_handshake");
                rc |= ws_json_obj_set_null(v, "handshake_age_sec");
            } else {
                rc |= json_set_time(v, "last_handshake", s->wg.last_handshake_sec);
                rc |= ws_json_obj_set_i64(v, "handshake_age_sec", s->handshake_age_sec);
            }
            rc |= ws_json_obj_set_i64(v, "rx_bytes", s->wg.rx_bytes);
            rc |= ws_json_obj_set_i64(v, "tx_bytes", s->wg.tx_bytes);
        }
        rc |= ws_json_obj_set(root, "tunnel", v);
    }

    if ((v = ws_json_new_obj()) == NULL) {
        rc = -1;
    } else {
        for (i = 0; i < sizeof s->egress / sizeof s->egress[0]; i++) {
            const ws_status_egress_t *e = &s->egress[i];
            ws_json_t *fam = ws_json_new_obj();

            if (fam == NULL) {
                rc = -1;
                continue;
            }
            rc |= ws_json_obj_set_bool(fam, "ok", e->ok);
            if (!e->ok) {
                rc |= ws_json_obj_set_str(fam, "error", e->error);
            } else {
                rc |= ws_json_obj_set_str(fam, "ip", e->trace.ip);
                rc |= ws_json_obj_set_str(fam, "warp", e->trace.warp);
                rc |= ws_json_obj_set_str(fam, "gateway", e->trace.gateway);
                rc |= ws_json_obj_set_str(fam, "colo", e->trace.colo);
                rc |= ws_json_obj_set_str(fam, "loc", e->trace.loc);
            }
            rc |= ws_json_obj_set(v, e->name != NULL ? e->name : "?", fam);
        }
        rc |= ws_json_obj_set(root, "egress", v);
    }

    if (rc != 0) {
        ws_json_free(root);
        return NULL;
    }
    return root;
}

int ws_status_render_json(const ws_status_t *s, ws_buf_t *out) {
    ws_json_t *root = status_json(s);
    int rc;

    if (root == NULL) {
        return -1;
    }
    rc = ws_json_stringify(root, true, out);
    ws_json_free(root);
    if (rc == 0) {
        rc = ws_buf_append_char(out, '\n');
    }
    return rc != 0 || out->oom ? -1 : 0;
}
