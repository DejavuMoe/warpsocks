/*
 * ws_netsetup.h - the container network namespace: the kernel WireGuard
 * interface, uid-based policy routing for the SOCKS server, the nftables
 * rules that write WARP's reserved bytes, and resolv.conf.
 *
 * Port of the Go version's internal/netsetup. Implemented in
 * src/netsetup*.c directly on rtnetlink, generic netlink (WireGuard) and
 * nfnetlink (nf_tables) sockets: no external tools, no OpenSSL.
 *
 * Routing model:
 *
 *   prio 90   from <container address>  lookup main   (replies to SOCKS clients)
 *   prio 100  uidrange 65532-65532      lookup 51820  (everything hev originates)
 *   table 51820: default dev wg0 (per enabled family), unreachable otherwise
 *
 * warpsocks itself (root) keeps using the main table, so API calls never
 * depend on the tunnel.
 *
 * The "plan" functions are pure: they describe what will be installed and
 * are unit-tested without CAP_NET_ADMIN.
 */
#ifndef WS_NETSETUP_H
#define WS_NETSETUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ws_config.h"
#include "ws_util.h"

#define WS_WG_IFNAME "wg0"
#define WS_ROUTE_TABLE 51820
#define WS_ROUTE_TABLE_MAIN 254 /* RT_TABLE_MAIN */
#define WS_HEV_UID 65532
#define WS_PRIO_FROM 90
#define WS_PRIO_UID 100
#define WS_WG_KEEPALIVE 25 /* seconds */
#define WS_NFT_TABLE "warpsocks"
#define WS_NFT_CHAIN_OUT "wg_out"
#define WS_NFT_CHAIN_IN "wg_in"

#define WS_RESOLV_CONF_PATH "/etc/resolv.conf"

#define WS_NET_MAX_LOCAL_ADDRS 32
#define WS_NET_MAX_DNS WS_CONFIG_MAX_DNS

/* The desired tunnel (Go: netsetup.Params). */
typedef struct ws_net_params {
    uint8_t private_key[32]; /* secret */
    uint8_t peer_key[32];
    ws_endpoint_t endpoint;
    ws_ip_t addr_v4; /* invalid (family 0) = none */
    ws_ip_t addr_v6; /* invalid = none */
    bool egress_v4;
    bool egress_v6;
    int mtu;
    bool has_reserved; /* false = do not rewrite */
    uint8_t reserved[3];
    ws_ip_t local_addrs[WS_NET_MAX_LOCAL_ADDRS];
    size_t local_count;
    ws_ip_t dns[WS_NET_MAX_DNS];
    size_t dns_count;
} ws_net_params_t;

/* Wipes the structure (private key). */
void ws_net_params_free(ws_net_params_t *p);

/* Last handshake and byte counters of the peer (Go: netsetup.PeerStats). */
typedef struct ws_wg_peer_stats {
    ws_endpoint_t endpoint;
    bool has_endpoint;
    /* CLOCK_REALTIME time of the last handshake; both 0 = never. */
    int64_t last_handshake_sec;
    int64_t last_handshake_nsec;
    int64_t rx_bytes;
    int64_t tx_bytes;
} ws_wg_peer_stats_t;

/* -------------------------------------------------------------- pure plans */

/* One default route in the WARP table. */
typedef struct ws_route_spec {
    ws_ip_t dst;        /* 0.0.0.0 or :: */
    uint8_t prefix_len; /* always 0 */
    bool unreachable;   /* family disabled: block instead of falling through to main */
} ws_route_spec_t;

/*
 * Exactly one default route per family for table WS_ROUTE_TABLE: out[0] is
 * 0.0.0.0/0, out[1] is ::/0. A family without egress or without a tunnel
 * address gets an unreachable route; without it lookups would fall through
 * to the main table and leak out of eth0.
 */
void ws_net_route_plan(const ws_net_params_t *p, ws_route_spec_t out[2]);

/* One policy routing rule. */
typedef struct ws_rule_spec {
    int priority;
    int family; /* 4 or 6 */
    bool has_src;
    ws_ip_t src; /* matched as a /32 or /128 when has_src */
    uint8_t src_prefix_len;
    bool uid; /* match uid WS_HEV_UID..WS_HEV_UID */
    int table;
} ws_rule_spec_t;

/*
 * The policy rules: one "from <address> lookup main" rule at WS_PRIO_FROM
 * per local address, in order, followed by the uid rules at WS_PRIO_UID
 * for IPv4 and IPv6. The "from" rules must sort before the uid rule so
 * that replies to SOCKS clients leave through eth0 instead of being
 * captured by the tunnel. *out is a malloc()ed array of *out_count
 * elements (n_local + 2); the caller free()s it.
 */
int ws_net_rule_plan(const ws_ip_t *local, size_t n_local, ws_rule_spec_t **out, size_t *out_count);

/*
 * One nftables expression of a rewrite rule. Numeric fields use the kernel
 * UAPI values from <linux/netfilter/nf_tables.h>.
 */
typedef enum ws_nft_expr_kind {
    WS_NFT_EXPR_META = 0,      /* meta load: key -> reg */
    WS_NFT_EXPR_CMP,           /* cmp: reg <op> data */
    WS_NFT_EXPR_PAYLOAD_LOAD,  /* payload load: base+offset,len -> reg */
    WS_NFT_EXPR_IMMEDIATE,     /* immediate: data -> reg */
    WS_NFT_EXPR_PAYLOAD_WRITE  /* payload write: reg -> base+offset,len, with checksum fixup */
} ws_nft_expr_kind_t;

typedef struct ws_nft_expr_desc {
    ws_nft_expr_kind_t kind;
    uint32_t reg;         /* NFT_REG_1 (1): dreg of loads, sreg of cmp and write */
    uint32_t meta_key;    /* META: NFT_META_NFPROTO (15) or NFT_META_L4PROTO (16) */
    uint32_t cmp_op;      /* CMP: NFT_CMP_EQ (0) */
    uint32_t base;        /* PAYLOAD_*: NFT_PAYLOAD_NETWORK_HEADER (1) / NFT_PAYLOAD_TRANSPORT_HEADER (2) */
    uint32_t offset;      /* PAYLOAD_* */
    uint32_t len;         /* PAYLOAD_* */
    uint32_t csum_type;   /* PAYLOAD_WRITE: NFT_PAYLOAD_CSUM_INET (1) */
    uint32_t csum_offset; /* PAYLOAD_WRITE: 6, the UDP checksum */
    uint8_t data[16];     /* CMP, IMMEDIATE */
    uint32_t data_len;
} ws_nft_expr_desc_t;

#define WS_NFT_REWRITE_EXPRS 10

/*
 * The expressions of one reserved-byte rule (Go: rewriteExprs), in order:
 *
 *   0 META nfproto -> r1          1 CMP r1 == NFPROTO_IPV4 (2) / NFPROTO_IPV6 (10)
 *   2 META l4proto -> r1          3 CMP r1 == IPPROTO_UDP (17)
 *   4 PAYLOAD_LOAD network header, endpoint address -> r1
 *       IPv4: offset 16 (daddr, outbound) or 12 (saddr, inbound), len 4
 *       IPv6: offset 24 (daddr, outbound) or  8 (saddr, inbound), len 16
 *   5 CMP r1 == endpoint address
 *   6 PAYLOAD_LOAD transport header, offset 2 (dport, outbound) or 0 (sport, inbound), len 2 -> r1
 *   7 CMP r1 == port in network byte order
 *   8 IMMEDIATE value -> r1
 *   9 PAYLOAD_WRITE r1 -> transport header offset 9 (8-byte UDP header + WireGuard
 *       message type byte), len 3, csum inet at offset 6
 *
 * WARP routes WireGuard packets by the 3 reserved header bytes (client_id);
 * Zero Trust drops packets where they are zero. Kernel WireGuard always
 * sends zeros and rejects non-zero values on receive, so in table
 * "inet warpsocks" the outbound rule (chain wg_out: type filter, hook
 * output, priority mangle = -150) writes client_id and the inbound rule
 * (chain wg_in: type filter, hook input, priority mangle) writes zeros.
 * WireGuard computes its MACs over zero reserved bytes, so the rewrite is
 * transparent; the UDP checksum is updated incrementally.
 * Returns -1 for an invalid endpoint address.
 */
int ws_nft_build_rewrite_plan(const ws_ip_t *ep, uint16_t port, bool outbound, const uint8_t value[3],
                              ws_nft_expr_desc_t out[WS_NFT_REWRITE_EXPRS]);

/*
 * Renders resolv.conf: a comment line, one "nameserver <ip>" line per
 * address and "options timeout:2 attempts:2":
 *
 *   # written by warpsocks: queries from the SOCKS server go through WARP
 *   nameserver 1.1.1.1
 *   options timeout:2 attempts:2
 */
int ws_net_render_resolv_conf(const ws_ip_t *dns, size_t n, ws_buf_t *out);

/* ----------------------------------------------------------------- runtime */

/* Namespace state manager (Go: netsetup.Net). Defined in netsetup.c. */
typedef struct ws_net ws_net_t;

/* Opens the netlink sockets. Release with ws_net_close(). */
int ws_net_init(ws_net_t **out, char *err, size_t err_cap);
/* Closes the sockets and frees n (wiping the stored keys). Does not tear the tunnel down. */
void ws_net_close(ws_net_t *n);

/*
 * (Re)creates the whole configuration from scratch, keeping a fail-closed
 * priority-110 prohibit rule for WS_HEV_UID (IPv4 and IPv6) installed
 * before tearing down old state and across live rebuilds so hev traffic
 * cannot leak through the main table if a rebuild runs or fails:
 * ensure prio-110 prohibit guard and prio-90 reply rules; clear old
 * nftables, prio-100 rules, table-51820 routes and wg0; create wg0 with
 * the MTU ("create wg0: kernel WireGuard unavailable (load the wireguard
 * module on the host): ..." for EOPNOTSUPP/ENODEV); set the private key
 * and the peer (public key, endpoint, keepalive 25 s, allowed IPs
 * 0.0.0.0/0 and ::/0, replacing peers); add the IPv4 address as /32
 * (addresses are added with IFA_F_NODAD); when there is an IPv6 address
 * and IPv6 egress is on, write "0" to
 * /proc/sys/net/ipv6/conf/wg0/disable_ipv6 and add the address as /128 -
 * if that fails, warn and continue with IPv6 egress off; link up; routes
 * (ws_net_route_plan); rules (ws_net_rule_plan; a failing IPv6 rule is
 * ignored only when the kernel error proves it cannot route IPv6 at all -
 * EAFNOSUPPORT, EOPNOTSUPP, ENOPROTOOPT or EPROTONOSUPPORT; the
 * disable_ipv6 sysctl alone is no proof, and a failed IPv6 guard otherwise
 * fails the apply); nftables; resolv.conf (a failure there fails the
 * apply: DNS must not bypass the tunnel).
 *
 * The parameters and the rule plan are validated before the manager is
 * touched: such a failure keeps the previous phase (a READY tunnel stays
 * READY, with its parameters current). A failure after the old tunnel was
 * touched removes what was built of the new one (uid rules, table-51820
 * routes, wg0, nftables) and ends in WS_NET_FAILED_CLOSED: the guard and
 * the "from" rules stay, nothing else.
 */
int ws_net_apply(ws_net_t *n, const ws_net_params_t *p, char *err, size_t err_cap);

/*
 * Moves the peer to another endpoint and updates the nftables rules. The
 * peer is replaced rather than updated: kernel WireGuard would keep using
 * the current session keys with the new endpoint, which the server behind
 * it does not know, so traffic would stall until the next rekey (~2 min).
 * Replacing the peer forces an immediate handshake.
 */
int ws_net_set_endpoint(ws_net_t *n, const ws_endpoint_t *ep, char *err, size_t err_cap);

/* Reads the peer state of wg0. Error when wg0 has no peer: "wg0 has no peer". */
int ws_net_stats(ws_net_t *n, ws_wg_peer_stats_t *out, char *err, size_t err_cap);

/*
 * Removes everything ws_net_apply created: the nftables table, the policy
 * rules (table 51820, prio-90 "from" rules to main, and the prio-110
 * prohibit guard), the routes of table 51820 and wg0, and clears the
 * current snapshot. Errors are ignored.
 */
void ws_net_teardown(ws_net_t *n);

/*
 * Like ws_net_teardown() but keeps the fail-closed guard (WS_PRIO_GUARD) and
 * the "from" reply rules: for when the SOCKS server may still be running
 * (its termination could not be confirmed), so that its uid still cannot
 * reach the main table. The phase becomes WS_NET_FAILED_CLOSED (WS_NET_EMPTY
 * when no guard was ever installed).
 */
void ws_net_teardown_keep_guard(ws_net_t *n);

/*
 * The parameters in effect after the last successful apply/set_endpoint
 * (egress_v6 may have been turned off by ws_net_apply), or NULL before
 * apply, after an apply that failed once it touched the tunnel, or after
 * teardown. The pointer is borrowed from n and its content is NOT protected
 * by a lock: it stays valid only until the next ws_net_apply,
 * ws_net_set_endpoint, ws_net_teardown* or ws_net_close, so the caller must
 * serialize every use of it (including its reads) with those calls, or take
 * a copy while they cannot run. Only ws_net_phase() is safe to call
 * concurrently with them.
 */
const ws_net_params_t *ws_net_current(const ws_net_t *n);

/*
 * Lifecycle of a manager. The phase is the single source of truth for
 * "are parameters in effect" (ws_net_current() is non-NULL exactly in
 * WS_NET_READY) and for "is the fail-closed guard known to be installed".
 *
 *   WS_NET_EMPTY          nothing installed: after ws_net_init(), after
 *                         ws_net_teardown(), or after an apply from EMPTY
 *                         that failed before the guard came up
 *   WS_NET_GUARDED        an apply is running: the prio-110 guard is in
 *                         place, the tunnel is being (re)built
 *   WS_NET_READY          the last apply (or set_endpoint) succeeded
 *   WS_NET_FAILED_CLOSED  an apply failed after it touched the tunnel and
 *                         the partial tunnel was removed again: only the
 *                         guard (and the "from" reply rules) remain, so hev
 *                         traffic is blocked until the next apply or
 *                         teardown, and no parameters are current. A
 *                         failure before the tunnel was touched does not
 *                         end here: the previous phase is kept.
 *
 *   EMPTY --apply--> [GUARDED] --ok--> READY --set_endpoint ok--> READY
 *                        |                  \--apply--> GUARDED ...
 *                        |                  \--apply refused up front--> READY
 *                        \--fail--> FAILED_CLOSED --apply--> GUARDED ...
 *   any --teardown--> EMPTY
 */
typedef enum ws_net_phase {
    WS_NET_EMPTY = 0,
    WS_NET_GUARDED,
    WS_NET_READY,
    WS_NET_FAILED_CLOSED,
} ws_net_phase_t;

/* What drives a transition (see ws_net_phase_next). */
typedef enum ws_net_event {
    WS_NET_EV_APPLY_BEGIN = 0, /* an apply took the lock; the old parameters stop being current */
    WS_NET_EV_GUARD_UP,        /* the fail-closed guard rules are installed (or still are) */
    WS_NET_EV_CONFIGURED,      /* apply / set_endpoint finished successfully */
    WS_NET_EV_FAILED,          /* apply failed */
    WS_NET_EV_TEARDOWN,        /* everything was removed */
} ws_net_event_t;

/*
 * The pure transition table. Combinations that cannot happen in a correct
 * run (WS_NET_EV_CONFIGURED without the guard, an unknown phase or event)
 * yield WS_NET_FAILED_CLOSED, never WS_NET_READY.
 */
ws_net_phase_t ws_net_phase_next(ws_net_phase_t from, ws_net_event_t ev);
/*
 * The current phase; WS_NET_EMPTY for NULL. Thread-safe: an atomic read that
 * needs no lock, so a status reader never races with a transition (and
 * never waits for a netlink exchange).
 */
ws_net_phase_t ws_net_phase(const ws_net_t *n);
/* "empty", "guarded", "ready", "failed-closed"; "unknown" otherwise. */
const char *ws_net_phase_name(ws_net_phase_t phase);

/* --------------------------------------------- stand-alone queries (CLI) */

/* ws_net_stats without a manager: opens and closes its own socket. */
int ws_net_wg_stats(ws_wg_peer_stats_t *out, char *err, size_t err_cap);

/*
 * The container's own global addresses (eth0 etc.): every address of every
 * link except "lo" and wg0 that is not loopback, link-local or multicast.
 * Stores up to out_cap of them and sets *out_count to the number stored.
 * A failed link or address dump is an error (never an empty list).
 */
int ws_net_local_addrs(ws_ip_t *out, size_t out_cap, size_t *out_count, char *err, size_t err_cap);

/*
 * Whether the main table has a default route for the family (4 or 6),
 * i.e. whether the outer tunnel can use it. False on error.
 */
bool ws_net_has_default_route(int family);

/*
 * Whether IPv6 is enabled in the namespace:
 * /proc/sys/net/ipv6/conf/all/disable_ipv6 is readable and is not "1".
 */
bool ws_net_ipv6_available(void);

/*
 * Writes ws_net_render_resolv_conf() to /etc/resolv.conf, truncating in
 * place (the file is a bind mount: write-and-rename would fail). Does
 * nothing when n is 0. The file must be a regular file; it is checked on
 * the opened descriptor before anything is truncated. When it is readable,
 * its previous contents are saved and written back if the truncation or
 * the write fails, and the error says whether that restore worked.
 */
int ws_net_write_resolv_conf(const ws_ip_t *dns, size_t n, char *err, size_t err_cap);

typedef struct ws_nft_chain_count {
    char chain[32];
    int rules;
} ws_nft_chain_count_t;

/* The number of rules in each chain of table inet warpsocks (diagnostics). */
int ws_net_nft_rule_counts(ws_nft_chain_count_t *out, size_t out_cap, size_t *out_count, char *err, size_t err_cap);

/*
 * Prints the netlink part of `warpsocks diag`, in the Go version's format:
 *
 *   == links
 *   <name> type=<kind> mtu=<n> state=<operstate>
 *       <address>/<prefix>
 *   == rules v4
 *   <prio>:[ from <src>/<len>][ uidrange <a>-<b>] lookup <table>
 *   == routes v4 (main + 51820)
 *   table=<n>[ unreachable] dst=<prefix|<nil>> dev=<ifindex> gw=<ip|<nil>>
 *   == rules v6
 *   == routes v6 (main + 51820)
 *
 * Routes to link-local destinations are skipped. The nftables, wireguard,
 * resolv.conf and hev sections are printed by ws_app_diag().
 */
int ws_net_diag_dump(FILE *out);

#endif /* WS_NETSETUP_H */
