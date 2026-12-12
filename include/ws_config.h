/*
 * ws_config.h - runtime settings parsed from environment variables.
 *
 * The variables, defaults, ranges, *_FILE secret handling and validation
 * order are those of v0.1.x, so an existing .env / compose.yaml keeps
 * working unchanged.
 *
 *   WARP_MODE        consumer (default) | zerotrust
 *   WARP_LICENSE     WARP+ license key (consumer)
 *   ZT_TEAM          team name, with or without ".cloudflareaccess.com"
 *   ZT_CLIENT_ID     } service token; each may also come from <NAME>_FILE
 *   ZT_CLIENT_SECRET }
 *   ZT_JWT           one-off Access JWT (or ZT_JWT_FILE)
 *   WARP_EGRESS      auto (default) | ipv4 | ipv6
 *   WARP_ENDPOINT    auto (default) | v4 | v6 | IP:port
 *   WARP_MTU         1280..1500, default 1280
 *   WARP_RESERVED    on|true|1|yes (default) / off|false|0|no
 *   WARP_DNS         comma-separated IP addresses
 *   SOCKS_PORT       1..65535, default 1080
 *   UDP_PORT_COUNT   1..1024, default 32
 *   UDP_PORT_LAST    last UDP relay port; when set without UDP_PORT_COUNT the
 *                    count is derived (SOCKS_PORT..UDP_PORT_LAST), when set
 *                    with it both must describe the same range
 *   SOCKS_UDP_ADDR   address announced in UDP ASSOCIATE replies
 *   SOCKS_USER       } set together, at most 255 bytes of UTF-8 without
 *   SOCKS_PASS       } control characters; or SOCKS_USER_FILE / SOCKS_PASS_FILE
 *   SOCKS_WORKERS    0..64, 0 (default) = min(CPUs, 4)
 *   DATA_DIR         default /data
 *   HEV_BIN          default /usr/local/bin/hev-socks5-server
 *   LOG_LEVEL        debug | info (default) | warn | warning | error
 *
 * A variable that is unset or only white space counts as not set; values
 * are trimmed. Strings are stored in fixed-size fields: a value that does
 * not fit is reported as a configuration error instead of being cut.
 *
 * ws_config_t is about 17 KiB: keep it in static storage, on the heap or
 * on the main thread's stack, and pass it by pointer.
 *
 * This module does not depend on OpenSSL.
 */
#ifndef WS_CONFIG_H
#define WS_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

#include "ws_util.h"

typedef enum ws_mode { WS_MODE_CONSUMER = 0, WS_MODE_ZEROTRUST = 1 } ws_mode_t;

typedef enum ws_egress { WS_EGRESS_AUTO = 0, WS_EGRESS_IPV4 = 1, WS_EGRESS_IPV6 = 2 } ws_egress_t;

/* WARP_ENDPOINT. */
typedef enum ws_endpoint_mode {
    WS_ENDPOINT_AUTO = 0,
    WS_ENDPOINT_V4 = 1,
    WS_ENDPOINT_V6 = 2,
    WS_ENDPOINT_FIXED = 3 /* a literal IP:port, stored in ws_config_t.endpoint */
} ws_endpoint_mode_t;

/* Field sizes, including the terminating NUL. */
#define WS_LICENSE_MAX 128
#define WS_ZT_TEAM_MAX 256
#define WS_ZT_CLIENT_ID_MAX 256
#define WS_ZT_CLIENT_SECRET_MAX 512
#define WS_ZT_JWT_MAX 8192
#define WS_SOCKS_CRED_MAX 256 /* RFC 1929: at most 255 bytes */
#define WS_CONFIG_MAX_DNS 16
#define WS_CONFIG_MAX_UDP_PORTS 1024 /* UDP_PORT_COUNT's upper bound */
#define WS_CONFIG_SOURCE_MAX (WS_ZT_TEAM_MAX + 16)

/* Recommended size of the err buffer for ws_config_load (several lines). */
#define WS_CONFIG_ERR_MAX 4096

/* Largest file accepted for a *_FILE secret. */
#define WS_SECRET_FILE_MAX ((size_t)64 << 10)

#define WS_DEFAULT_DATA_DIR "/data"
#define WS_DEFAULT_HEV_BIN "/usr/local/bin/hev-socks5-server"

/* Every runtime setting. */
typedef struct ws_config {
    ws_mode_t mode;
    char license[WS_LICENSE_MAX]; /* secret */

    char zt_team[WS_ZT_TEAM_MAX]; /* zerotrust: without ".cloudflareaccess.com", validated */
    char zt_client_id[WS_ZT_CLIENT_ID_MAX];
    char zt_client_secret[WS_ZT_CLIENT_SECRET_MAX]; /* secret */
    char zt_jwt[WS_ZT_JWT_MAX];                     /* secret */

    ws_egress_t egress;
    ws_endpoint_mode_t endpoint_mode;
    ws_endpoint_t endpoint; /* valid only for WS_ENDPOINT_FIXED */
    int mtu;
    bool reserved;
    ws_ip_t dns[WS_CONFIG_MAX_DNS];
    size_t dns_count; /* 0 = use the defaults for the egress families */

    int socks_port;
    int udp_port_count;
    ws_ip_t udp_addr; /* UDP ASSOCIATE BND.ADDR; invalid (family 0) = unspecified */
    char socks_user[WS_SOCKS_CRED_MAX];
    char socks_pass[WS_SOCKS_CRED_MAX]; /* secret */
    int workers;                        /* 0 = automatic */

    char data_dir[WS_PATH_MAX];
    char hev_bin[WS_PATH_MAX];
    ws_log_level_t log_level;
} ws_config_t;

/*
 * Sets every field to its default (consumer, auto, MTU 1280, port 1080,
 * 32 UDP ports, reserved on, /data, info). Tests start from this and
 * change what they need.
 */
void ws_config_init(ws_config_t *cfg);

/*
 * Reads the configuration from the environment. Returns 0, or -1 with
 * every problem found written to err, one per line -
 * main() prints it after "configuration error:" and exits with status 2.
 * On failure *cfg is wiped. The messages never contain SOCKS_USER,
 * SOCKS_PASS or the content of any secret.
 */
int ws_config_load(ws_config_t *cfg, char *err, size_t err_cap);

/* Wipes the whole structure (license, service token, JWT, SOCKS password). */
void ws_config_free(ws_config_t *cfg);

/* Whether SOCKS5 username/password authentication is configured. */
bool ws_config_auth_enabled(const ws_config_t *cfg);

/*
 * Writes the registration source that an identity belongs to: "consumer",
 * or "zerotrust:<team in lower case>". buf should hold
 * WS_CONFIG_SOURCE_MAX bytes. Returns -1 when it does not fit.
 */
int ws_config_source(const ws_config_t *cfg, char *buf, size_t cap);

/* First and last UDP relay port: socks_port .. socks_port + udp_port_count - 1. */
void ws_config_udp_port_range(const ws_config_t *cfg, int *first, int *last);

/*
 * Whether s can only name a host below cloudflareaccess.com when used as
 * its subdomain: non-empty, letters, digits, '-', '_' and '.' only.
 */
bool ws_config_valid_team(const char *s);

/*
 * Whether s[0..len) works as a SOCKS5 user name or password: at most 255
 * bytes of valid UTF-8 without control characters other than tab.
 */
bool ws_config_valid_credential(const char *s, size_t len);

const char *ws_mode_str(ws_mode_t mode);                  /* "consumer" | "zerotrust" */
const char *ws_egress_str(ws_egress_t egress);            /* "auto" | "ipv4" | "ipv6" */
const char *ws_endpoint_mode_str(ws_endpoint_mode_t mode); /* "auto" | "v4" | "v6" | "fixed" */

#endif /* WS_CONFIG_H */
