/*
 * app_cli.c - the one-shot commands: healthcheck, status, register,
 * license, unregister and diag (Go: internal/app/cli.go and the command
 * functions of cmd/warpsocks/main.go).
 */
#include "ws_app.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ws_cfapi.h"
#include "ws_health.h"
#include "ws_identity.h"
#include "ws_netsetup.h"
#include "ws_watchdog.h"

#define NS_PER_SEC INT64_C(1000000000)
#define TIMER_THREAD_STACK ((size_t)256 << 10)
#define RESOLV_CONF_MAX ((size_t)1 << 20)
#define HEV_CONF_MAX ((size_t)1 << 20)

/* ------------------------------------------------------------ timeout token */

/* A stop token that fires when the parent fires or after a timeout (Go: context.WithTimeout). */
typedef struct timeout_ctx {
    ws_stop_t stop;
    ws_stop_t done;
    const ws_stop_t *parent;
    int64_t deadline_ns;
    atomic_int timed_out;
    pthread_t thread;
    bool started;
} timeout_ctx_t;

static void *timeout_main(void *arg) {
    timeout_ctx_t *t = arg;
    int rc = ws_io_wait(t->done.rfd, POLLIN, t->deadline_ns, t->parent);

    if (rc == WS_ERR_TIMEOUT) {
        atomic_store(&t->timed_out, 1);
        ws_stop_trigger(&t->stop);
    } else if (rc != WS_OK || ws_stop_is_set(t->parent)) {
        ws_stop_trigger(&t->stop);
    }
    return NULL;
}

static int timeout_start(timeout_ctx_t *t, const ws_stop_t *parent, int64_t timeout_ms, char *err, size_t err_cap) {
    pthread_attr_t attr;
    char ebuf[128];
    int rc;

    memset(t, 0, sizeof *t);
    t->stop.rfd = t->stop.wfd = t->done.rfd = t->done.wfd = -1;
    t->parent = parent;
    t->deadline_ns = ws_deadline_after_ms(timeout_ms);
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

static bool timeout_end(timeout_ctx_t *t) {
    bool timed_out;

    if (!t->started) {
        return false;
    }
    ws_stop_trigger(&t->done);
    (void)pthread_join(t->thread, NULL);
    timed_out = atomic_load(&t->timed_out) != 0;
    ws_stop_close(&t->stop);
    ws_stop_close(&t->done);
    t->started = false;
    return timed_out;
}

static int timeout_result(int rc, bool timed_out, char *err, size_t err_cap) {
    if (rc == WS_OK || !timed_out) {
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

/* ----------------------------------------------------------------- helpers */

/* Go: localProber. */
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

static int64_t handshake_ns(const ws_wg_peer_stats_t *st) {
    int64_t ns;

    if (__builtin_mul_overflow(st->last_handshake_sec, NS_PER_SEC, &ns) ||
        __builtin_add_overflow(ns, st->last_handshake_nsec, &ns)) {
        return st->last_handshake_sec < 0 ? INT64_MIN : INT64_MAX;
    }
    return ns;
}

static bool handshake_never(const ws_wg_peer_stats_t *st) {
    return st->last_handshake_sec == 0 && st->last_handshake_nsec == 0;
}

/* a - b saturated (Go: Time.Sub). */
static int64_t sub_sat(int64_t a, int64_t b) {
    int64_t r;

    if (__builtin_sub_overflow(a, b, &r)) {
        return b < 0 ? INT64_MAX : INT64_MIN;
    }
    return r;
}

/* Go's time.Time %v in UTC: "2026-11-29 12:00:00.5 +0000 UTC"; the zero time for "never". */
static void go_time_string(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    char rfc[WS_RFC3339_MAX];
    int64_t sec = st->last_handshake_sec;
    int32_t nsec = (int32_t)st->last_handshake_nsec;
    size_t n;

    if (handshake_never(st)) {
        sec = WS_TIME_GO_ZERO_SEC;
        nsec = 0;
    }
    if (nsec < 0 || nsec >= 1000000000 || ws_time_format_rfc3339_ns(sec, nsec, rfc, sizeof rfc) != 0) {
        (void)snprintf(buf, cap, "%" PRId64 ".%09" PRId32 " +0000 UTC", sec, nsec);
        return;
    }
    n = strlen(rfc);
    if (n > 11 && rfc[10] == 'T' && rfc[n - 1] == 'Z') {
        rfc[10] = ' ';
        rfc[n - 1] = '\0';
    }
    (void)snprintf(buf, cap, "%s +0000 UTC", rfc);
}

/* Go's Time.Format(time.RFC3339) of the handshake time (the zero time for "never"). */
static void rfc3339_of(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    int64_t sec = handshake_never(st) ? WS_TIME_GO_ZERO_SEC : st->last_handshake_sec;

    if (ws_time_format_rfc3339(sec, buf, cap) != 0) {
        (void)snprintf(buf, cap, "%" PRId64, sec);
    }
}

static void endpoint_str(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    if (!st->has_endpoint || ws_endpoint_format(&st->endpoint, buf, cap) != 0) {
        (void)ws_str_copy(buf, cap, "<nil>");
    }
}

static void time_str(int64_t epoch_sec, char *buf, size_t cap) {
    if (ws_time_format_rfc3339(epoch_sec, buf, cap) != 0) {
        (void)snprintf(buf, cap, "%" PRId64, epoch_sec);
    }
}

/* ------------------------------------------------------------- healthcheck */

int ws_app_healthcheck(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap) {
    int64_t deadline = ws_deadline_after_ms((int64_t)WS_HEALTHCHECK_TIMEOUT_SEC * 1000);
    ws_wg_peer_stats_t st;
    ws_prober_t p;
    ws_trace_t t;
    ws_endpoint_t dns;
    int rc;

    memset(&st, 0, sizeof st);
    if (ws_net_wg_stats(&st, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "wg0");
    }
    if (handshake_never(&st) ||
        sub_sat(ws_wall_now_ns(), handshake_ns(&st)) > (int64_t)WS_HANDSHAKE_MAX_AGE_SEC * NS_PER_SEC) {
        char last[64];

        go_time_string(&st, last, sizeof last);
        return ws_err_set(err, err_cap, "wg0: no recent handshake (last %s)", last);
    }

    if (local_prober(cfg, &p, err, err_cap) != 0) {
        return WS_ERR;
    }
    rc = ws_prober_trace(&p, WS_HEALTHCHECK_TRACE_HOST, deadline, stop, &t, err, err_cap);
    if (rc != WS_OK) {
        ws_prober_free(&p);
        (void)ws_err_prefix(err, err_cap, "tcp via socks");
        return rc;
    }
    if (!ws_trace_ok(&t)) {
        ws_prober_free(&p);
        return ws_err_set(err, err_cap, "tcp via socks: traffic is not using WARP (warp=%s gateway=%s)", t.warp,
                          t.gateway);
    }

    memset(&dns, 0, sizeof dns);
    (void)ws_ip_parse(cfg->egress == WS_EGRESS_IPV6 ? "2606:4700:4700::1111" : "1.1.1.1", &dns.ip);
    dns.port = 53;
    rc = ws_prober_udp_dns(&p, &dns, deadline, stop, err, err_cap);
    ws_prober_free(&p);
    if (rc != WS_OK) {
        (void)ws_err_prefix(err, err_cap, "udp via socks");
        return rc;
    }
    fprintf(out, "ok warp=%s gateway=%s colo=%s\n", t.warp, t.gateway, t.colo);
    return WS_OK;
}

/* ------------------------------------------------------------------ status */

static void print_registration(FILE *out, const ws_identity_t *id) {
    char created[WS_RFC3339_MAX + 24], refreshed[WS_RFC3339_MAX + 24];

    fprintf(out, "registration: %s\n  device:       %s\n  account type: %s\n", id->source, id->device_id,
            id->account.account_type);
    if (id->license[0] != '\0') {
        fputs("  license:      bound\n", out);
    }
    if (id->account.organization[0] != '\0') {
        fprintf(out, "  organization: %s\n", id->account.organization);
    }
    time_str(id->created_at, created, sizeof created);
    time_str(id->refreshed_at, refreshed, sizeof refreshed);
    fprintf(out, "  tunnel addrs: %s %s\n  registered:   %s\n  refreshed:    %s\n", id->config.addr_v4,
            id->config.addr_v6, created, refreshed);
}

/* time.Since(t).Round(time.Second).String() + " ago". */
static void handshake_ago(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    int64_t d = sub_sat(ws_wall_now_ns(), handshake_ns(st)), secs;
    uint64_t ad = d < 0 ? (uint64_t)(-(d + 1)) + 1u : (uint64_t)d, s;
    char dur[64];

    /* Round half away from zero, like Duration.Round. */
    s = ad / (uint64_t)NS_PER_SEC + (ad % (uint64_t)NS_PER_SEC >= (uint64_t)NS_PER_SEC / 2 ? 1u : 0u);
    secs = d < 0 ? -(int64_t)s : (int64_t)s;
    if (ws_duration_format_sec(secs, dur, sizeof dur) != 0) {
        (void)ws_str_copy(dur, sizeof dur, "?");
    }
    (void)snprintf(buf, cap, "%s ago", dur);
}

int ws_app_status(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap) {
    static const struct {
        const char *name;
        const char *host;
    } targets[] = {{"ipv4", WS_PROBE_TARGET_V4}, {"ipv6", WS_PROBE_TARGET_V6}};
    ws_identity_t *id;
    ws_id_store_t store;
    ws_wg_peer_stats_t st;
    ws_prober_t p;
    char e[WS_ERR_MAX];
    int64_t deadline;
    size_t i;
    int rc;

    if (ws_id_store_init(&store, cfg->data_dir) != 0) {
        return ws_err_set(err, err_cap, "identity store: data directory path too long");
    }
    id = calloc(1, sizeof *id);
    if (id == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    rc = ws_id_store_load(&store, id, err, err_cap);
    if (rc < 0) {
        ws_identity_free(id);
        free(id);
        return WS_ERR;
    }
    if (rc == 0) {
        fputs("registration: none\n", out);
    } else {
        print_registration(out, id);
    }
    ws_identity_free(id);
    free(id);

    memset(&st, 0, sizeof st);
    e[0] = '\0';
    if (ws_net_wg_stats(&st, e, sizeof e) == 0) {
        char ep[WS_ENDPOINT_STR_MAX], ago[96], rx[32], tx[32];

        endpoint_str(&st, ep, sizeof ep);
        if (handshake_never(&st)) {
            (void)ws_str_copy(ago, sizeof ago, "never");
        } else {
            handshake_ago(&st, ago, sizeof ago);
        }
        (void)ws_human_bytes(st.rx_bytes, rx, sizeof rx);
        (void)ws_human_bytes(st.tx_bytes, tx, sizeof tx);
        fprintf(out, "tunnel:\n  endpoint:  %s\n  handshake: %s\n  rx/tx:     %s / %s\n", ep, ago, rx, tx);
    } else {
        fprintf(out, "tunnel: %s\n", e);
    }

    if (local_prober(cfg, &p, err, err_cap) != 0) {
        return WS_ERR;
    }
    deadline = ws_deadline_after_ms((int64_t)WS_STATUS_TIMEOUT_SEC * 1000);
    fputs("egress:\n", out);
    for (i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        ws_trace_t t;

        e[0] = '\0';
        rc = ws_prober_trace(&p, targets[i].host, deadline, stop, &t, e, sizeof e);
        if (rc != WS_OK) {
            char short_err[160];

            ws_short_err(rc, e, short_err, sizeof short_err);
            fprintf(out, "  %s: unavailable (%s)\n", targets[i].name, short_err);
            continue;
        }
        fprintf(out, "  %s: %s warp=%s gateway=%s colo=%s loc=%s\n", targets[i].name, t.ip, t.warp, t.gateway,
                t.colo, t.loc);
    }
    ws_prober_free(&p);
    return WS_OK;
}

/* --------------------------------------------- register, license, unregister */

typedef struct cli_mgr {
    ws_id_manager_t mgr;
    ws_identity_t id;
    timeout_ctx_t timer;
} cli_mgr_t;

/* NewManager under a timeout derived from stop. */
static cli_mgr_t *cli_mgr_open(const ws_config_t *cfg, const ws_stop_t *stop, int timeout_sec, char *err,
                               size_t err_cap) {
    cli_mgr_t *c = calloc(1, sizeof *c);

    if (c == NULL) {
        (void)ws_err_set(err, err_cap, "out of memory");
        return NULL;
    }
    if (timeout_start(&c->timer, stop, (int64_t)timeout_sec * 1000, err, err_cap) != 0) {
        free(c);
        return NULL;
    }
    if (ws_id_manager_init(&c->mgr, cfg, &c->timer.stop) != 0) {
        (void)timeout_end(&c->timer);
        free(c);
        (void)ws_err_set(err, err_cap, "identity store: data directory path too long");
        return NULL;
    }
    return c;
}

/* Ends the timer, maps a timeout and wipes everything. */
static int cli_mgr_close(cli_mgr_t *c, int rc, char *err, size_t err_cap) {
    bool timed_out = timeout_end(&c->timer);

    rc = timeout_result(rc, timed_out, err, err_cap);
    ws_identity_free(&c->id);
    ws_zeroize(c, sizeof *c);
    free(c);
    return rc;
}

int ws_app_register(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap) {
    cli_mgr_t *c = cli_mgr_open(cfg, stop, WS_REGISTER_TIMEOUT_SEC, err, err_cap);
    int rc;

    if (c == NULL) {
        return WS_ERR;
    }
    rc = ws_id_manager_ensure(&c->mgr, &c->id, NULL, err, err_cap);
    if (rc == WS_OK) {
        fprintf(out, "device %s (%s, %s)\n", c->id.device_id, c->id.source, c->id.account.account_type);
    }
    return cli_mgr_close(c, rc, err, err_cap);
}

int ws_app_set_license(const ws_config_t *cfg, const ws_stop_t *stop, const char *key, FILE *out, char *err,
                       size_t err_cap) {
    cli_mgr_t *c = cli_mgr_open(cfg, stop, WS_LICENSE_TIMEOUT_SEC, err, err_cap);
    int rc;

    if (c == NULL) {
        return WS_ERR;
    }
    rc = ws_id_store_load(&c->mgr.store, &c->id, err, err_cap);
    if (rc < 0) {
        return cli_mgr_close(c, WS_ERR, err, err_cap);
    }
    if (rc == 0) {
        (void)ws_err_set(err, err_cap, "no registration yet; start the service first");
        return cli_mgr_close(c, WS_ERR, err, err_cap);
    }
    rc = ws_id_manager_set_license(&c->mgr, &c->id, key, NULL, err, err_cap);
    if (rc == WS_OK) {
        fprintf(out, "license bound: account type %s\n", c->id.account.account_type);
        fputs("set WARP_LICENSE to the same key so it is kept after re-registration\n", out);
    }
    return cli_mgr_close(c, rc, err, err_cap);
}

int ws_app_unregister(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap) {
    cli_mgr_t *c = cli_mgr_open(cfg, stop, WS_UNREGISTER_TIMEOUT_SEC, err, err_cap);
    int rc;

    if (c == NULL) {
        return WS_ERR;
    }
    rc = ws_id_store_load(&c->mgr.store, &c->id, err, err_cap);
    if (rc < 0) {
        return cli_mgr_close(c, WS_ERR, err, err_cap);
    }
    if (rc == 0) {
        fputs("no registration\n", out);
        return cli_mgr_close(c, WS_OK, err, err_cap);
    }
    rc = ws_id_manager_delete_reg(&c->mgr, &c->id, NULL, err, err_cap);
    if (rc == WS_OK) {
        fprintf(out, "device %s deleted; restart the container to register a new one\n", c->id.device_id);
    }
    return cli_mgr_close(c, rc, err, err_cap);
}

/* -------------------------------------------------------------------- diag */

/*
 * Reads a file that diag prints, appending at most max_bytes to out.
 *
 * diag runs as root and copies what it reads to its output, so the path
 * must lead to a regular file and nothing else:
 *
 *   - O_NONBLOCK: opening a FIFO without a writer returns at once instead
 *     of blocking forever, and a device is not waited on either;
 *   - the type is checked with fstat() on the descriptor that is then
 *     read, so nothing can be swapped in between the check and the read;
 *   - with nofollow, a symbolic link in the last path component is refused
 *     (O_NOFOLLOW): the hev configuration is a file warpsocks writes
 *     itself, so a link in its place is not ours and could point diag at
 *     any file root can read. The check is left out only for
 *     /etc/resolv.conf, which is a link on some systems.
 *
 * O_NONBLOCK has no effect on reading a regular file.
 */
static int diag_read_file(const char *path, bool nofollow, size_t max_bytes, ws_buf_t *out, char *err,
                          size_t err_cap) {
    char chunk[4096], eb[128];
    struct stat st;
    size_t total = 0;
    int fd, rc = WS_OK;

    do {
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY | (nofollow ? O_NOFOLLOW : 0));
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (nofollow && errno == ELOOP) {
            return ws_err_set(err, err_cap, "open %s: refusing to follow a symbolic link", path);
        }
        return ws_err_set(err, err_cap, "open %s: %s", path, ws_strerror(errno, eb, sizeof eb));
    }
    if (fstat(fd, &st) != 0) {
        rc = ws_err_set(err, err_cap, "stat %s: %s", path, ws_strerror(errno, eb, sizeof eb));
    } else if (!S_ISREG(st.st_mode)) {
        rc = ws_err_set(err, err_cap, "read %s: not a regular file", path);
    }
    while (rc == WS_OK) {
        ssize_t n = read(fd, chunk, sizeof chunk);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = ws_err_set(err, err_cap, "read %s: %s", path, ws_strerror(errno, eb, sizeof eb));
        } else if (n == 0) {
            break;
        } else if ((size_t)n > max_bytes - total) {
            rc = ws_err_set(err, err_cap, "read %s: file is larger than %zu bytes", path, max_bytes);
        } else if (ws_buf_append(out, chunk, (size_t)n) != 0) {
            rc = ws_err_set(err, err_cap, "read %s: out of memory", path);
        } else {
            total += (size_t)n;
        }
    }
    ws_zeroize(chunk, sizeof chunk); /* the hev configuration holds the SOCKS password */
    (void)close(fd);
    return rc;
}

int ws_app_diag(FILE *out, char *err, size_t err_cap) {
    ws_nft_chain_count_t chains[16];
    ws_wg_peer_stats_t st;
    ws_buf_t file, masked;
    char e[WS_ERR_MAX];
    size_t n = 0, i;

    (void)err;
    (void)err_cap;
    (void)ws_net_diag_dump(out);

    fputs("== nftables (inet " WS_NFT_TABLE ")\n", out);
    e[0] = '\0';
    if (ws_net_nft_rule_counts(chains, sizeof chains / sizeof chains[0], &n, e, sizeof e) != 0) {
        fprintf(out, "error: %s\n", e);
    } else {
        for (i = 0; i < n; i++) {
            fprintf(out, "chain %s: %d rules\n", chains[i].chain, chains[i].rules);
        }
    }

    fputs("== wireguard\n", out);
    memset(&st, 0, sizeof st);
    e[0] = '\0';
    if (ws_net_wg_stats(&st, e, sizeof e) == 0) {
        char ep[WS_ENDPOINT_STR_MAX], hs[WS_RFC3339_MAX + 24];

        endpoint_str(&st, ep, sizeof ep);
        rfc3339_of(&st, hs, sizeof hs);
        fprintf(out, "endpoint=%s handshake=%s rx=%" PRId64 " tx=%" PRId64 "\n", ep, hs, st.rx_bytes, st.tx_bytes);
    } else {
        fprintf(out, "error: %s\n", e);
    }

    fputs("== " WS_RESOLV_CONF_PATH "\n", out);
    ws_buf_init(&file, RESOLV_CONF_MAX);
    /* May be a symbolic link (systemd-resolved, some images); it must still end at a regular file. */
    if (diag_read_file(WS_RESOLV_CONF_PATH, false, RESOLV_CONF_MAX, &file, NULL, 0) == 0 && file.len > 0) {
        (void)fwrite(file.data, 1, file.len, out);
    }
    ws_buf_free(&file);

    fputs("== " WS_HEV_CONFIG_PATH "\n", out);
    ws_buf_init_secret(&file, HEV_CONF_MAX);
    ws_buf_init_secret(&masked, 2 * HEV_CONF_MAX); /* a masked line can be longer than the original */
    e[0] = '\0';
    if (diag_read_file(WS_HEV_CONFIG_PATH, true, HEV_CONF_MAX, &file, e, sizeof e) == 0) {
        if (ws_mask_passwords(ws_buf_cstr(&file), file.len, &masked) == 0) {
            if (masked.len > 0) {
                (void)fwrite(masked.data, 1, masked.len, out);
            }
        } else {
            fputs("error: out of memory\n", out);
        }
    } else {
        fprintf(out, "error: %s\n", e);
    }
    ws_buf_free_zero(&masked);
    ws_buf_free_zero(&file);
    (void)fflush(out);
    return WS_OK;
}
