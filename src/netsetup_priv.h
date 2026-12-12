/*
 * netsetup_priv.h - internals shared by src/netsetup*.c and their tests.
 *
 *   netsetup_nl.c   netlink message builder, parser, sockets, transactions
 *   netsetup_wg.c   kernel WireGuard over generic netlink
 *   netsetup_nft.c  nf_tables over nfnetlink (atomic batches)
 *   netsetup.c      rtnetlink, the ws_net_t manager, the CLI queries
 *
 * Nothing here is part of the public interface; include/ws_netsetup.h is.
 *
 * Every netlink structure is read and written with memcpy(): the buffers
 * are byte arrays, so no pointer to a kernel struct is ever formed from
 * them and neither alignment nor aliasing can go wrong.
 */
#ifndef WS_NETSETUP_PRIV_H
#define WS_NETSETUP_PRIV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The libc network headers come before every <linux/...> header: both
 * define struct in_addr, struct in6_addr and friends, and the UAPI headers
 * only leave theirs out when the libc ones have already been seen.
 */
#include <sys/socket.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>

#include <linux/netlink.h>

#include "ws_netsetup.h"

/* ------------------------------------------------------- message builder */

#define WS_NL_MAX_NEST 8
#define WS_NL_NO_MSG ((size_t)-1)

/*
 * Builds one or more netlink messages in a caller-provided buffer.
 *
 * Every function checks the remaining space before it writes, zeroes the
 * bytes it claims (so padding never leaks stack content to the kernel) and
 * checks the 16-bit attribute and 32-bit message length fields for
 * overflow. A failure is sticky: after the first one every later call
 * fails too and writes nothing, so a sequence of puts needs a single check
 * of ws_nl_msg_end() or ws_nl_msg_ok().
 */
typedef struct ws_nl_msg {
    uint8_t *data;
    size_t cap;
    size_t len;                  /* bytes used; always a multiple of 4 */
    size_t hdr;                  /* offset of the open message, WS_NL_NO_MSG when none */
    size_t nest[WS_NL_MAX_NEST]; /* offsets of the open nested attributes */
    size_t depth;
    uint32_t pid; /* nlmsg_pid of the messages: 0 for requests (tests fake replies) */
    bool failed;
} ws_nl_msg_t;

/*
 * NLMSG_ALIGN / NLA_ALIGN for size_t. The macros compute (n + 3) & ~3,
 * which wraps to 0 for the last three values of size_t; a parser that
 * advances by that would never move. Those values saturate to SIZE_MAX
 * instead: no buffer is that large, so every "does it fit" check that
 * follows fails. Callers that add to the result check it first.
 */
static inline size_t ws_nl_align(size_t n) {
    return n > SIZE_MAX - 3U ? SIZE_MAX : (n + 3U) & ~(size_t)3U;
}

void ws_nl_msg_init(ws_nl_msg_t *m, uint8_t *buf, size_t cap);
/* Starts a message: writes the nlmsghdr. No message may be open. */
int ws_nl_msg_begin(ws_nl_msg_t *m, uint16_t type, uint16_t flags, uint32_t seq);
/* Appends the family header (ifinfomsg, rtmsg, genlmsghdr, nfgenmsg), padded to 4 bytes. */
int ws_nl_msg_put_raw(ws_nl_msg_t *m, const void *data, size_t len);
/* Closes the open message: every nest must be closed. Fills in nlmsg_len. */
int ws_nl_msg_end(ws_nl_msg_t *m);
/* True when nothing failed, no message is open and at least one was written. */
bool ws_nl_msg_ok(const ws_nl_msg_t *m);

/* Appends one attribute; len is at most 65531. */
int ws_nl_put(ws_nl_msg_t *m, uint16_t type, const void *data, size_t len);
int ws_nl_put_u8(ws_nl_msg_t *m, uint16_t type, uint8_t v);
int ws_nl_put_u16(ws_nl_msg_t *m, uint16_t type, uint16_t v); /* host byte order */
int ws_nl_put_u32(ws_nl_msg_t *m, uint16_t type, uint32_t v); /* host byte order */
int ws_nl_put_be32(ws_nl_msg_t *m, uint16_t type, uint32_t v); /* network byte order (nf_tables) */
int ws_nl_put_str(ws_nl_msg_t *m, uint16_t type, const char *s);  /* without the NUL */
int ws_nl_put_strz(ws_nl_msg_t *m, uint16_t type, const char *s); /* with the NUL */
/* ws_nl_put_strz for s of known length len (s[len] must be the NUL). */
int ws_nl_put_strz_len(ws_nl_msg_t *m, uint16_t type, const char *s, size_t len);
/* ws_nl_put_strz for a string literal: its length is known at compile time. */
#define WS_NL_PUT_LIT(m, type, lit) ws_nl_put_strz_len((m), (type), (lit), sizeof(lit) - 1)
/* Opens a nested attribute; OR NLA_F_NESTED into type where the kernel wants it. */
int ws_nl_nest_begin(ws_nl_msg_t *m, uint16_t type);
/* Closes the innermost open nest; fails when it grew past 65535 bytes. */
int ws_nl_nest_end(ws_nl_msg_t *m);

/* ---------------------------------------------------------------- parser */

/* One message of a datagram. payload points into the datagram. */
typedef struct ws_nl_msg_view {
    uint16_t type;
    uint16_t flags;
    uint32_t seq;
    uint32_t pid;
    const uint8_t *payload; /* what follows the nlmsghdr */
    size_t payload_len;
} ws_nl_msg_view_t;

/*
 * Iterates the messages in buf[0..len), starting with *off = 0. Returns 1
 * and fills *out, 0 at the end, -1 when a header does not fit or its
 * nlmsg_len is smaller than the header or larger than what is left (the
 * checks of NLMSG_OK).
 */
int ws_nl_msg_next(const uint8_t *buf, size_t len, size_t *off, ws_nl_msg_view_t *out);

typedef struct ws_nl_attr {
    uint16_t type; /* without NLA_F_NESTED and NLA_F_NET_BYTEORDER */
    bool nested;   /* NLA_F_NESTED was set */
    const uint8_t *data;
    size_t len;
} ws_nl_attr_t;

/* Iterates attributes like ws_nl_msg_next iterates messages (the checks of NLA_OK / RTA_OK). */
int ws_nl_attr_next(const uint8_t *buf, size_t len, size_t *off, ws_nl_attr_t *out);

/* Each returns -1 when the attribute is shorter than the value. */
int ws_nl_attr_u8(const ws_nl_attr_t *a, uint8_t *out);
int ws_nl_attr_u16(const ws_nl_attr_t *a, uint16_t *out);
int ws_nl_attr_u32(const ws_nl_attr_t *a, uint32_t *out);
int ws_nl_attr_u64(const ws_nl_attr_t *a, uint64_t *out);
/* Copies a string attribute (with or without NUL); -1 and "" when it does not fit. */
int ws_nl_attr_str(const ws_nl_attr_t *a, char *dst, size_t cap);

/* ----------------------------------------------------------- transactions */

/* Called for every reply message that is not an ACK, error or end-of-dump. Non-zero aborts. */
typedef int (*ws_nl_cb_t)(const ws_nl_msg_view_t *msg, void *arg);

#define WS_NL_TXN_MAX 16
#define WS_NL_EXTACK_MAX 160

/*
 * The state of one request/reply exchange, separate from the socket so
 * that the reply handling is unit-tested with hand-made datagrams.
 *
 * A transaction waits for one terminating answer per expected sequence
 * number: an NLMSG_ERROR (the ACK when its code is 0) or an NLMSG_DONE.
 * Messages with another sequence number or port id are skipped; they are
 * leftovers of a request that timed out.
 */
typedef struct ws_nl_txn {
    uint32_t portid;
    uint32_t seqs[WS_NL_TXN_MAX];
    bool pending[WS_NL_TXN_MAX];
    size_t n_seqs;
    size_t remaining;
    bool has_fatal; /* nfnetlink batch: an error for fatal_seq ends the transaction */
    uint32_t fatal_seq;
    bool aborted;
    ws_nl_cb_t cb;
    void *arg;
    bool cb_failed;
    bool dump; /* the request is an NLM_F_DUMP: NLM_F_DUMP_INTR means something in its answers */
    /*
     * A part of the dump (or its NLMSG_DONE) carried NLM_F_DUMP_INTR: the
     * table changed while it was read, so the parts do not add up to one
     * state of it. The callback is not called again; the rest is still read
     * to its end, and ws_nl_dump() then starts over.
     */
    bool dump_intr;
    int kerr;                      /* errno of the first error, 0 = none */
    char extack[WS_NL_EXTACK_MAX]; /* the kernel's explanation of kerr, or "" */
} ws_nl_txn_t;

void ws_nl_txn_init(ws_nl_txn_t *t, uint32_t portid, ws_nl_cb_t cb, void *arg);
int ws_nl_txn_expect(ws_nl_txn_t *t, uint32_t seq);
void ws_nl_txn_set_fatal(ws_nl_txn_t *t, uint32_t seq);
/* Processes one datagram. -1 when it is malformed. */
int ws_nl_txn_feed(ws_nl_txn_t *t, const uint8_t *buf, size_t len);
bool ws_nl_txn_done(const ws_nl_txn_t *t);

/* ---------------------------------------------------------------- sockets */

#define WS_NL_RECV_BUF ((size_t)32768) /* the largest datagram the kernel builds for a dump */
#define WS_NL_TIMEOUT_SEC 5            /* SO_RCVTIMEO and SO_SNDTIMEO */
#define WS_NL_TXN_TIMEOUT_MS 15000     /* upper bound for one whole exchange, dump restarts included */
#define WS_NL_DUMP_ATTEMPTS 5          /* how often an interrupted dump is read before giving up */
#define WS_NL_DUMP_MAX_BYTES ((size_t)8 << 20) /* what ws_nl_dump() holds back until the dump is whole */

typedef struct ws_nl_sock {
    int fd;
    uint32_t portid;
    uint32_t seq;
    uint8_t *rbuf;
    size_t rcap;
} ws_nl_sock_t;

#define WS_NL_SOCK_UNSET {-1, 0, 0, NULL, 0}

/*
 * Opens a netlink socket (SOCK_CLOEXEC, bound, with send and receive
 * timeouts and extended ACKs). On failure errno keeps the cause.
 */
int ws_nl_open(ws_nl_sock_t *s, int protocol, char *err, size_t err_cap);
/* Wipes the receive buffer and closes the socket. Safe on an unset socket. */
void ws_nl_close(ws_nl_sock_t *s);
/* Wipes the receive buffer (it held a WireGuard device dump). */
void ws_nl_wipe(ws_nl_sock_t *s);
/* The next sequence number; never 0. */
uint32_t ws_nl_seq(ws_nl_sock_t *s);

/*
 * Sends the single message in m, which must have NLM_F_REQUEST | NLM_F_ACK,
 * and reads until its ACK. *kerr (may be NULL) receives the errno: the
 * kernel's for a rejected request, ETIMEDOUT, EBADMSG and so on for local
 * failures. err gets the text, including the kernel's extended ACK message.
 */
int ws_nl_request(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, void *arg, int *kerr, char *err,
                  size_t err_cap);
/* Called before an interrupted dump is requested again: forget what cb gathered so far. */
typedef void (*ws_nl_restart_t)(void *arg);

/*
 * Like ws_nl_request for an NLM_F_DUMP request: reads until NLMSG_DONE and
 * passes the parts to cb as they arrive.
 *
 * The kernel marks a dump whose table changed underneath it with
 * NLM_F_DUMP_INTR: objects may then be missing or listed twice. Such a
 * dump is read to its end and thrown away - restart(arg) tells the caller
 * to drop what it gathered - and the request is sent again with a fresh
 * sequence number (written into m's buffer), up to WS_NL_DUMP_ATTEMPTS
 * times within the one WS_NL_TXN_TIMEOUT_MS deadline. When every attempt
 * was interrupted the call fails with *kerr = EINTR; nothing gathered then
 * is to be used.
 */
int ws_nl_dump_stream(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, ws_nl_restart_t restart, void *arg,
                      int *kerr, char *err, size_t err_cap);
/*
 * ws_nl_dump_stream for callers without a restart function: the parts are
 * held back (at most WS_NL_DUMP_MAX_BYTES, wiped afterwards) and cb sees
 * them only once the dump has ended uninterrupted and without an error, so
 * it never has anything to forget. cb then gets every part in order.
 */
int ws_nl_dump(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, void *arg, int *kerr, char *err,
               size_t err_cap);
/*
 * Sends an nfnetlink batch with one sendto(): the first message is the
 * batch begin, the last the batch end, and every message in between must
 * have NLM_F_ACK. Succeeds when all of them are acknowledged; the kernel
 * then has committed the batch as one transaction.
 */
int ws_nl_batch(ws_nl_sock_t *s, const ws_nl_msg_t *m, int *kerr, char *err, size_t err_cap);

/* -------------------------------------------------------------- WireGuard */

/* Resolves the "wireguard" generic netlink family (this also loads the module). */
int ws_wg_resolve_family(ws_nl_sock_t *genl, uint16_t *family, char *err, size_t err_cap);

/*
 * WG_CMD_SET_DEVICE for wg0: private key, WGDEVICE_F_REPLACE_PEERS and one
 * peer (public key, WGPEER_F_REPLACE_ALLOWEDIPS, endpoint, keepalive,
 * allowed IPs 0.0.0.0/0 and ::/0). The buffer then holds the private key:
 * the caller wipes it.
 */
int ws_wg_build_set_device(ws_nl_msg_t *m, uint16_t family, uint32_t seq, const uint8_t private_key[32],
                           const uint8_t peer_key[32], const ws_endpoint_t *ep);
/* WG_CMD_SET_DEVICE that only removes every peer. */
int ws_wg_build_reset_peers(ws_nl_msg_t *m, uint16_t family, uint32_t seq);
/* WG_CMD_GET_DEVICE dump request. */
int ws_wg_build_get_device(ws_nl_msg_t *m, uint16_t family, uint32_t seq);
/*
 * Reads the first peer out of one WG_CMD_GET_DEVICE reply (payload starts
 * at the genlmsghdr). Does nothing once *have_peer is set.
 */
int ws_wg_parse_device(const uint8_t *payload, size_t len, ws_wg_peer_stats_t *stats, bool *have_peer);

int ws_wg_configure(ws_nl_sock_t *genl, uint16_t family, const ws_net_params_t *p, char *err, size_t err_cap);
int ws_wg_reset_peers(ws_nl_sock_t *genl, uint16_t family, char *err, size_t err_cap);
int ws_wg_device_stats(ws_nl_sock_t *genl, uint16_t family, ws_wg_peer_stats_t *out, char *err, size_t err_cap);

/* --------------------------------------------------------------- nftables */

#define WS_NFT_BATCH_CAP 4096

/*
 * The batch that installs the rewrite rules for ep, whatever is there now:
 *
 *   batch begin
 *   NEWTABLE inet warpsocks          no NLM_F_EXCL: a no-op when it exists
 *   NEWCHAIN wg_out, NEWCHAIN wg_in  the same
 *   DELRULE wg_out, DELRULE wg_in    no handle: removes every rule of the chain
 *   NEWRULE wg_out, NEWRULE wg_in
 *   batch end
 *
 * The kernel applies a batch as one transaction, so packets see either the
 * old rules or the new ones, never an empty chain. Each message takes the
 * next sequence number from *seq.
 */
int ws_nft_build_apply_batch(ws_nl_msg_t *m, uint32_t *seq, const ws_endpoint_t *ep, const uint8_t reserved[3]);
/* batch begin, DELTABLE inet warpsocks, batch end. */
int ws_nft_build_delete_batch(ws_nl_msg_t *m, uint32_t *seq);

/*
 * Without reserved bytes the table is removed; otherwise the
 * rules are replaced atomically.
 */
int ws_nft_apply(const ws_endpoint_t *ep, bool has_reserved, const uint8_t reserved[3], char *err,
                 size_t err_cap);
/* Removes table inet warpsocks. A table that does not exist is not an error. */
int ws_nft_delete(char *err, size_t err_cap);

/* ------------------------------------------------------------ netsetup.c */

/*
 * The fail-closed rule, one per family, behind the uid rule at WS_PRIO_UID:
 *
 *   prio 110  uidrange 65532-65532  prohibit
 *
 * While the tunnel is up it is never reached: table 51820 has a default
 * route for both families. It is what catches the SOCKS server's traffic
 * whenever the uid rule or that table is missing - during a rebuild, and
 * after one that failed - so it can never fall through to the main table
 * and leave through eth0. ws_net_apply() installs it before it removes
 * anything and keeps it across rebuilds; only ws_net_teardown() removes
 * it, and the application calls that after the SOCKS server has exited.
 */
#define WS_PRIO_GUARD 110

/*
 * Whether a kernel errno from installing an IPv6 rule proves that the kernel
 * cannot route IPv6 at all (EAFNOSUPPORT, EOPNOTSUPP, ENOPROTOOPT,
 * EPROTONOSUPPORT). Only then may a failed IPv6 guard be skipped: the
 * disable_ipv6 sysctl alone proves nothing (an interface can keep its
 * addresses and routes with conf/all/disable_ipv6 = 1).
 */
bool ws_net_errno_means_no_ipv6(int kerr);

/* Whether errno from socket(AF_INET6, ...) proves IPv6 is unavailable (EAFNOSUPPORT, EPROTONOSUPPORT). */
bool ws_net_socket_errno_means_no_ipv6(int serr);

/*
 * Whether a failed IPv6 rule install may be skipped: the errno qualifies
 * (ws_net_errno_means_no_ipv6) AND an independent socket(AF_INET6) probe
 * confirms the kernel has no IPv6. If AF_INET6 sockets work (IPv6 enabled,
 * e.g. CONFIG_IPV6_MULTIPLE_TABLES missing) this is false: fail closed.
 */
bool ws_net_ipv6_absent(int kerr);

/* ws_net_write_resolv_conf for any path (tests). */
int ws_net_write_resolv_conf_path(const char *path, const ws_ip_t *dns, size_t n, char *err, size_t err_cap);

/*
 * The text form of an address of n bytes (4 or 16) and a prefix length:
 * "10.0.0.0/8", "fe80::/64"; an IPv4-mapped network prints as IPv4, and
 * what has no such form (bad length, prefix too long) as "none".
 */
void ws_net_format_ipnet(const uint8_t *ip, size_t n, unsigned ones, char *buf, size_t cap);

#endif /* WS_NETSETUP_PRIV_H */
