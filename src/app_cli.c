/*
 * app_cli.c - the one-shot commands: healthcheck, status, register,
 * license, unregister and diag.
 */
#include "ws_app.h"
#include "ws_app_util.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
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


#define RESOLV_CONF_MAX ((size_t)1 << 20)
#define HEV_CONF_MAX ((size_t)1 << 20)

/* ----------------------------------------------------------------- helpers */

/* RFC 3339 in UTC, the number of seconds when it cannot be formatted. */
static void time_str(int64_t epoch_sec, char *buf, size_t cap) {
    if (ws_time_format_rfc3339(epoch_sec, buf, cap) != 0) {
        (void)snprintf(buf, cap, "%" PRId64, epoch_sec);
    }
}

/* The last handshake for messages: RFC 3339, or "never". */
static void handshake_str(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    if (ws_handshake_never(st)) {
        (void)ws_str_copy(buf, cap, "never");
        return;
    }
    time_str(st->last_handshake_sec, buf, cap);
}

static void endpoint_str(const ws_wg_peer_stats_t *st, char *buf, size_t cap) {
    if (!st->has_endpoint || ws_endpoint_format(&st->endpoint, buf, cap) != 0) {
        (void)ws_str_copy(buf, cap, "none");
    }
}

/* ------------------------------------------------------------- healthcheck */

static int identity_health(const ws_id_store_t *store, char *err, size_t err_cap) {
    if (ws_id_store_probe(store, err, err_cap) != WS_OK) return WS_ERR;
    struct stat marker;
    if (lstat(WS_REFRESH_FAILED_PATH, &marker) == 0)
        return ws_err_set(err, err_cap, "identity refresh failed at least twice in a row");
    if (errno != ENOENT) return ws_err_set(err, err_cap, "cannot check identity refresh state");
    return WS_OK;
}

int ws_app_healthcheck(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap) {
    int64_t deadline = ws_deadline_after_ms((int64_t)WS_HEALTHCHECK_TIMEOUT_SEC * 1000);
    ws_wg_peer_stats_t st;
    ws_prober_t p;
    ws_trace_t t;
    ws_endpoint_t dns;
    int rc;

    ws_id_store_t store;
    if (ws_id_store_init(&store, cfg->data_dir) != 0)
        return ws_err_set(err, err_cap, "identity store: data directory path too long");
    if (identity_health(&store, err, err_cap) != WS_OK) return WS_ERR;

    memset(&st, 0, sizeof st);
    if (ws_net_wg_stats(&st, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "wg0");
    }
    if (ws_handshake_never(&st) || ws_handshake_age_sec(&st, ws_wall_now_ns()) > WS_HANDSHAKE_MAX_AGE_SEC) {
        char last[WS_RFC3339_MAX + 24];

        handshake_str(&st, last, sizeof last);
        return ws_err_set(err, err_cap, "wg0: no recent handshake (last %s)", last);
    }

    if (ws_local_prober(cfg, &p, err, err_cap) != 0) {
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

/* Copies the display fields of a registration; nothing secret. */
static void status_registration(ws_status_t *s, const ws_identity_t *id) {
    s->registered = true;
    (void)ws_str_copy(s->source, sizeof s->source, id->source);
    (void)ws_str_copy(s->device, sizeof s->device, id->device_id);
    (void)ws_str_copy(s->account_type, sizeof s->account_type, id->account.account_type);
    s->license_bound = id->license[0] != '\0';
    (void)ws_str_copy(s->organization, sizeof s->organization, id->account.organization);
    (void)ws_str_copy(s->addr_v4, sizeof s->addr_v4, id->config.addr_v4);
    (void)ws_str_copy(s->addr_v6, sizeof s->addr_v6, id->config.addr_v6);
    s->registered_at = id->created_at;
    s->refreshed_at = id->refreshed_at;
}

/* Fills *s: registration, tunnel and a trace per egress family. */
static int status_collect(const ws_config_t *cfg, const ws_stop_t *stop, ws_status_t *s, char *err, size_t err_cap) {
    static const struct {
        const char *name;
        const char *host;
    } targets[] = {{"ipv4", WS_PROBE_TARGET_V4}, {"ipv6", WS_PROBE_TARGET_V6}};
    ws_identity_t *id;
    ws_id_store_t store;
    ws_prober_t p;
    char e[WS_ERR_MAX];
    int64_t deadline;
    size_t i;
    int rc;

    _Static_assert(sizeof targets / sizeof targets[0] == sizeof s->egress / sizeof s->egress[0],
                   "one egress slot per probe target");
    for (i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        s->egress[i].name = targets[i].name;
    }

    if (ws_id_store_init(&store, cfg->data_dir) != 0) {
        return ws_err_set(err, err_cap, "identity store: data directory path too long");
    }
    id = calloc(1, sizeof *id);
    if (id == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    rc = ws_id_store_load(&store, id, err, err_cap);
    if (rc > 0) {
        status_registration(s, id);
        (void)identity_health(&store, s->identity_error, sizeof s->identity_error);
    }
    ws_identity_free(id);
    free(id);
    if (rc < 0) {
        return WS_ERR;
    }

    /*
     * Probe egress before reading wg0 stats so a freshly started tunnel
     * whose first handshake is triggered by the trace does not report
     * egress warp=on alongside "handshake: never" and "health: degraded".
     */
    e[0] = '\0';
    if (ws_local_prober(cfg, &p, e, sizeof e) != 0) {
        for (i = 0; i < sizeof targets / sizeof targets[0]; i++) {
            ws_short_err(WS_ERR, e, s->egress[i].error, sizeof s->egress[i].error);
        }
    } else {
        deadline = ws_deadline_after_ms((int64_t)WS_STATUS_TIMEOUT_SEC * 1000);
        for (i = 0; i < sizeof targets / sizeof targets[0]; i++) {
            e[0] = '\0';
            rc = ws_prober_trace(&p, targets[i].host, deadline, stop, &s->egress[i].trace, e, sizeof e);
            if (rc != WS_OK) {
                ws_short_err(rc, e, s->egress[i].error, sizeof s->egress[i].error);
                continue;
            }
            s->egress[i].ok = true;
        }
        ws_prober_free(&p);
    }

    if (ws_net_wg_stats(&s->wg, s->tunnel_error, sizeof s->tunnel_error) == 0) {
        s->tunnel_ok = true;
        if (!ws_handshake_never(&s->wg)) {
            s->handshake_age_sec = ws_handshake_age_sec(&s->wg, ws_wall_now_ns());
        }
    }
    return WS_OK;
}

int ws_app_status(const ws_config_t *cfg, const ws_stop_t *stop, bool json, FILE *out, bool *healthy, char *err,
                  size_t err_cap) {
    ws_status_t *s;
    ws_buf_t text;
    int rc;

    if (healthy != NULL) {
        *healthy = false;
    }
    s = calloc(1, sizeof *s);
    if (s == NULL) {
        return ws_err_set(err, err_cap, "out of memory");
    }
    rc = status_collect(cfg, stop, s, err, err_cap);
    if (rc == WS_OK) {
        ws_buf_init(&text, 0);
        if ((json ? ws_status_render_json(s, &text) : ws_status_render_text(s, &text)) != 0) {
            rc = ws_err_set(err, err_cap, "out of memory");
        } else {
            (void)fwrite(text.data, 1, text.len, out);
            if (healthy != NULL) {
                *healthy = ws_status_healthy(s, NULL, 0);
            }
        }
        ws_buf_free(&text);
    }
    free(s);
    return rc;
}

/* --------------------------------------------- register, license, unregister */

typedef struct cli_mgr {
    ws_id_manager_t mgr;
    ws_identity_t id;
    ws_timeout_t timer;
} cli_mgr_t;

/* Opens the identity manager under a timeout derived from stop. */
static cli_mgr_t *cli_mgr_open(const ws_config_t *cfg, const ws_stop_t *stop, int timeout_sec, char *err,
                               size_t err_cap) {
    cli_mgr_t *c = calloc(1, sizeof *c);

    if (c == NULL) {
        (void)ws_err_set(err, err_cap, "out of memory");
        return NULL;
    }
    if (ws_timeout_start(&c->timer, stop, (int64_t)timeout_sec * 1000, err, err_cap) != 0) {
        free(c);
        return NULL;
    }
    if (ws_id_manager_init(&c->mgr, cfg, &c->timer.stop) != 0) {
        (void)ws_timeout_end(&c->timer);
        free(c);
        (void)ws_err_set(err, err_cap, "identity store: data directory path too long");
        return NULL;
    }
    return c;
}

/* Ends the timer, maps a timeout and wipes everything. */
static int cli_mgr_close(cli_mgr_t *c, int rc, char *err, size_t err_cap) {
    ws_timeout_outcome_t outcome = ws_timeout_end(&c->timer);

    rc = ws_timeout_result(rc, outcome, err, err_cap);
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
        ws_wg_peer_stats_t st;
        char e[WS_ERR_MAX];

        /*
         * wg0 only exists while the service runs in this namespace. Its
         * watchdog will find the device gone and register a new one, which
         * is fine for a fresh identity but not when the goal is to stop
         * using WARP: say so instead of promising it takes a restart.
         */
        memset(&st, 0, sizeof st);
        if (ws_net_wg_stats(&st, e, sizeof e) == 0) {
            fprintf(out,
                    "device %s deleted\n"
                    "warpsocks is still running and registers a new device on its next health check;\n"
                    "stop the container (docker compose down) to keep it unregistered\n",
                    c->id.device_id);
        } else {
            fprintf(out, "device %s deleted; the next start registers a new one\n", c->id.device_id);
        }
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
        handshake_str(&st, hs, sizeof hs);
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
