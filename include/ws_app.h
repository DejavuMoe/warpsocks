/*
 * ws_app.h - wires configuration, registration, networking, the SOCKS
 * server and the watchdog together, and implements the CLI commands.
 *
 *   src/app_util.c  pure helpers (ws_app_util.h): unit-tested without the
 *                   network, the tunnel or hev.
 *   src/app.c       ws_app_run and the watchdog loop.
 *   src/app_cli.c   healthcheck, status, register, license, unregister, diag.
 *   src/main.c      ws_app_main(argc, argv) only.
 *
 * The command line, the result lines scripts read ("ok warp=...", the
 * `status --json` document) and the exit status are part of the Docker
 * image interface: change them only on purpose.
 */
#ifndef WS_APP_H
#define WS_APP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include "ws_config.h"
#include "ws_util.h"

#ifndef WARPSOCKS_VERSION
#define WARPSOCKS_VERSION "dev" /* the Makefile passes -DWARPSOCKS_VERSION="$(VERSION)" */
#endif

#define WS_REFRESH_FAILED_PATH "/run/warpsocks/refresh-failed"
#define WS_HEV_CONFIG_PATH "/run/warpsocks/hev.yml"
#define WS_REFRESH_INTERVAL_SEC (6 * 3600)

/* Exit status. */
#define WS_EXIT_OK 0
#define WS_EXIT_ERROR 1  /* a command failed; `status`: degraded */
#define WS_EXIT_CONFIG 2 /* invalid configuration, unknown command or argument */

/* Overall time limits of the one-shot commands. */
#define WS_REGISTER_TIMEOUT_SEC 120
#define WS_LICENSE_TIMEOUT_SEC 60
#define WS_UNREGISTER_TIMEOUT_SEC 60
#define WS_HEALTHCHECK_TIMEOUT_SEC 25
#define WS_STATUS_TIMEOUT_SEC 20
#define WS_REFRESH_TIMEOUT_SEC 120

/* Watchdog probe targets (TCP connect through SOCKS) and healthcheck resolvers. */
#define WS_PROBE_TARGET_V4 "1.1.1.1"
#define WS_PROBE_TARGET_V6 "2606:4700:4700::1111"
#define WS_PROBE_TARGET_PORT 443
#define WS_HEALTHCHECK_TRACE_HOST "www.cloudflare.com"

/* Printed by `warpsocks help` and after "unknown command". */
#define WS_USAGE_TEXT \
    "warpsocks - Cloudflare WARP as a SOCKS5 proxy\n" \
    "\n" \
    "Usage: warpsocks <command>\n" \
    "\n" \
    "Commands:\n" \
    "  run            start the service (default)\n" \
    "  healthcheck    identity storage, refresh, handshake, TCP and UDP through SOCKS5\n" \
    "  status         registration, tunnel and egress (IPv4/IPv6); exit 1 when degraded\n" \
    "  status --json  the same as JSON\n" \
    "  register       register a device now if there is no identity (wg0 is not touched)\n" \
    "  license <key>  bind a WARP+ license (consumer)\n" \
    "  license -      the same, reading the key from standard input (docker exec -i)\n" \
    "  unregister     delete the registration at Cloudflare and locally\n" \
    "  diag           dump links, rules, routes, nftables, wg and hev config\n" \
    "  version        print the version\n" \
    "\n" \
    "Configuration is read from environment variables.\n" \
    "See https://github.com/DejavuMoe/warpsocks\n"

/*
 * The whole program; main() returns its result.
 *
 *   (none), run     load config, run the service
 *   -h --help help  print WS_USAGE_TEXT to stdout, exit 0
 *   version --version  print WARPSOCKS_VERSION and a newline, exit 0
 *   diag            ws_app_diag(stdout) - works without a valid configuration
 *   healthcheck status register license unregister
 *   anything else   "unknown command \"<cmd>\"\n\n" + usage on stderr, exit 2,
 *                   before the configuration is read
 *
 * The operands of a known command are checked first, before the
 * configuration is loaded or anything runs: "-h" or "--help" anywhere after
 * the command prints WS_USAGE_TEXT to stdout (exit 0). license takes a key
 * or "-", status takes "--json", the others take nothing; anything else
 * prints "unknown option for <cmd>" (a leading '-') or "unexpected
 * argument for <cmd>", or "unexpected extra argument(s) for <cmd>" when
 * there are too many, followed by the usage on stderr, exit 2. Operands are
 * never echoed (they may be a license key). So "unregister --help" never
 * deregisters.
 *
 * Except for help, version and diag, the configuration is loaded first; on
 * failure "configuration error:\n<errors>\n" goes to stderr and the exit
 * status is 2. The log level is then set, SIGINT and SIGTERM are routed to
 * a ws_stop_t and SIGPIPE is ignored.
 *
 *   run          logs "starting warpsocks" version=... mode=...; a fatal
 *                error is logged as "fatal" err=... and exits 1; a
 *                shutdown by signal exits 0
 *   healthcheck  failure prints "unhealthy: <error>" to stderr, exit 1
 *   status       exit 1 when ws_status_healthy() says degraded
 *   license -    reads the key from the first line of standard input
 *   others       failure prints "error: <error>" to stderr, exit 1
 *   license      without a key: "error: usage: ...", exit 1
 */
int ws_app_main(int argc, char **argv);

/*
 * Starts the service and blocks until the stop token is triggered or a
 * fatal error occurs. Returns WS_OK after a requested
 * shutdown and WS_ERR with the reason otherwise.
 *
 * Sequence: warn when SOCKS5 authentication is disabled; obtain the
 * identity, retrying forever with backoff (30 s doubling up to 30 min, at
 * least 10 min after a rate limit); open ws_net and derive the parameters
 * (keys, addresses, egress families, reserved bytes, local addresses, DNS,
 * endpoint candidates); apply; render and write the hev config to
 * WS_HEV_CONFIG_PATH; log "SOCKS5 ready"; then run the hev supervisor and
 * the watchdog loop concurrently until one of them ends or stop is
 * triggered. The tunnel is torn down on the way out.
 *
 * Watchdog loop: every WS_CHECK_INTERVAL_SEC read the wg0 statistics and
 * call ws_monitor_check with a probe that connects to WS_PROBE_TARGET_V4
 * (WS_PROBE_TARGET_V6 for WARP_EGRESS=ipv6) port 443 through the SOCKS
 * server within WS_PROBE_TIMEOUT_SEC. On UNHEALTHY run the next repair
 * step; when the registration check changed nothing, run the following
 * step at once. Every WS_REFRESH_INTERVAL_SEC refresh the registration and
 * rebuild the tunnel if its config changed. WS_STEP_EXIT ends the loop
 * with "tunnel cannot be repaired; exiting so the container restarts".
 */
int ws_app_run(const ws_config_t *cfg, const ws_stop_t *stop, char *err, size_t err_cap);

/*
 * `healthcheck`: writable identity directory, no repeated refresh failure,
 * handshake no older than WS_HANDSHAKE_MAX_AGE_SEC ("wg0:
 * no recent handshake (last <time>)"), a trace of
 * WS_HEALTHCHECK_TRACE_HOST through SOCKS that shows WARP ("tcp via
 * socks: ..."), and a DNS query to 1.1.1.1:53 ([2606:4700:4700::1111]:53
 * for WARP_EGRESS=ipv6) through the UDP relay ("udp via socks: ..."). On
 * success prints "ok warp=<v> gateway=<v> colo=<v>\n" to out.
 */
int ws_app_healthcheck(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap);

/*
 * `status`: collects a ws_status_t - the registration, the wg0 statistics
 * and the egress per family from a trace of 1.1.1.1 and
 * 2606:4700:4700::1111 - and prints ws_status_render_text(), or
 * ws_status_render_json() when json is set. *healthy is
 * ws_status_healthy(). Fails only when the identity store cannot be read
 * (or out of memory); everything else is part of the report.
 */
int ws_app_status(const ws_config_t *cfg, const ws_stop_t *stop, bool json, FILE *out, bool *healthy, char *err,
                  size_t err_cap);

/* `register`: ws_id_manager_ensure, then "device <id> (<source>, <account type>)\n". */
int ws_app_register(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap);

/*
 * `license <key>` / `license -`: fails with "no registration yet; start the
 * service first" when there is no identity; otherwise binds the key and prints
 * "license bound: account type <type>\n" and
 * "set WARP_LICENSE to the same key so it is kept after re-registration\n".
 */
int ws_app_set_license(const ws_config_t *cfg, const ws_stop_t *stop, const char *key, FILE *out, char *err,
                       size_t err_cap);

/*
 * `unregister`: prints "no registration\n" when there is no identity;
 * otherwise deletes it and prints "device <id> deleted" with what happens
 * next: while the service runs here (wg0 exists) its watchdog registers a
 * new device, so the message says to stop the container; otherwise the next
 * start registers one.
 */
int ws_app_unregister(const ws_config_t *cfg, const ws_stop_t *stop, FILE *out, char *err, size_t err_cap);

/*
 * `diag`: dumps the namespace state for troubleshooting (there is no shell
 * in the image): ws_net_diag_dump(), then
 *
 *   == nftables (inet warpsocks)
 *   chain <name>: <n> rules              (or "error: <reason>")
 *   == wireguard
 *   endpoint=<ep|none> handshake=<RFC 3339|never> rx=<bytes> tx=<bytes>   (or "error: ...")
 *   == /etc/resolv.conf
 *   <file content>
 *   == /run/warpsocks/hev.yml
 *   <file content through ws_mask_passwords>                   (or "error: ...")
 *
 * Always returns WS_OK.
 */
int ws_app_diag(FILE *out, char *err, size_t err_cap);

/*
 * Appends conf[0..len) to *out with the value of every "password:" line
 * hidden: a line whose text before "password:" is only white space becomes
 * "<indent>password: '***'\n". Other lines, and the number of lines, are
 * unchanged.
 */
int ws_mask_passwords(const char *conf, size_t len, ws_buf_t *out);

/*
 * The short form of a probe error for `status`: "timeout" for
 * WS_ERR_TIMEOUT, otherwise err cut to 120 bytes plus "...".
 */
void ws_short_err(int rc, const char *err, char *out, size_t out_cap);

#endif /* WS_APP_H */
