/*
 * ws_health.h - end-to-end probes through the SOCKS5 server.
 *
 * Port of the Go version's internal/health: a minimal SOCKS5 client
 * (RFC 1928 / RFC 1929) with CONNECT and UDP ASSOCIATE.
 *
 *   src/health.c        everything except ws_prober_trace: no OpenSSL.
 *   src/health_trace.c  ws_prober_trace, built on ws_tls_* / ws_http_*
 *                       from ws_cfapi.h (links against cfapi_tls.c).
 *
 * Network functions return WS_OK, WS_ERR, WS_ERR_TIMEOUT or
 * WS_ERR_STOPPED; `status` prints "timeout" for WS_ERR_TIMEOUT.
 */
#ifndef WS_HEALTH_H
#define WS_HEALTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_util.h"

#define WS_SOCKS5_CMD_CONNECT 1
#define WS_SOCKS5_CMD_UDP_ASSOCIATE 3
#define WS_SOCKS5_ATYP_IPV4 1
#define WS_SOCKS5_ATYP_DOMAIN 3
#define WS_SOCKS5_ATYP_IPV6 4

#define WS_SOCKS5_ADDR_MAX 257       /* ATYP + length byte + 255 */
#define WS_SOCKS5_UDP_HEADER_MAX 262 /* RSV(2) FRAG(1) + address + port */
#define WS_DNS_QUERY_MAX 512

#define WS_SOCKS5_DIAL_TIMEOUT_MS 5000 /* TCP connect to the SOCKS server */
#define WS_TRACE_TIMEOUT_MS 10000      /* one trace request */
#define WS_UDP_DNS_TIMEOUT_MS 8000     /* the whole UDP probe */
#define WS_TRACE_MAX_BODY ((size_t)16 << 10)

/* Where and how to reach the SOCKS5 server. */
typedef struct ws_prober {
    char host[64];  /* IP literal, no brackets: "172.18.0.2", "127.0.0.1", "fd00::2" */
    uint16_t port;
    char user[256]; /* "" = no authentication offered */
    char pass[256]; /* secret */
} ws_prober_t;

/* Wipes the structure (SOCKS password). */
void ws_prober_free(ws_prober_t *p);

/* ------------------------------------------------- testable building blocks */

/*
 * Encodes ATYP + address for a request: IPv4 and IPv6 literals as such
 * (an IPv4-mapped address as IPv4), anything else as a domain name so that
 * the server resolves it (socks5h semantics). Fails for an empty host or
 * one longer than 255 bytes. out_cap >= WS_SOCKS5_ADDR_MAX always suffices.
 */
int ws_socks5_encode_addr(const char *host, uint8_t *out, size_t out_cap, size_t *out_len);

/* The SOCKS5 UDP request header for dst: 00 00 00 ATYP ADDR PORT. */
int ws_socks5_udp_header(const ws_endpoint_t *dst, uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Finds the payload of a SOCKS5 UDP datagram. Errors: "short udp
 * datagram", "bad udp address type". *payload points into pkt.
 */
int ws_socks5_strip_udp_header(const uint8_t *pkt, size_t len, const uint8_t **payload, size_t *payload_len,
                               char *err, size_t err_cap);

/* A recursive A query for name: id, flags 0x0100, QDCOUNT 1, the labels, type A, class IN. */
int ws_dns_build_query(const uint8_t id[2], const char *name, uint8_t *out, size_t out_cap, size_t *out_len);

/* At least a 12-byte header with the same id and the QR bit set. */
bool ws_dns_is_answer(const uint8_t *pkt, size_t len, const uint8_t id[2]);

/* The fields of https://<host>/cdn-cgi/trace that warpsocks uses. */
typedef struct ws_trace {
    char ip[64];
    char warp[16];
    char gateway[16];
    char colo[16];
    char loc[16];
} ws_trace_t;

/*
 * Parses "key=value" lines; lines without '=' are ignored, a later
 * duplicate wins, values that do not fit a field are cut. *out is zeroed
 * first.
 */
void ws_trace_parse(const char *body, size_t len, ws_trace_t *out);

/* Whether a trace shows traffic leaving through WARP: warp is "on" or "plus", or gateway is "on". */
bool ws_trace_ok(const ws_trace_t *t);

/* ---------------------------------------------------------------- protocol */

/*
 * Method negotiation on a connected socket: offers "no authentication",
 * plus username/password when user is not empty. Errors: "not a SOCKS5
 * server", "server requires authentication", "authentication failed",
 * "no acceptable auth method (0x..)".
 */
int ws_socks5_handshake(int fd, const char *user, const char *pass, int64_t deadline_ns, const ws_stop_t *stop,
                        char *err, size_t err_cap);

/*
 * Sends a request (cmd, host, port) and reads the reply. *bnd receives the
 * bound address and port (the address is invalid when the server answered
 * with a domain name; only the port matters then). bnd may be NULL.
 * Errors: "server replied 0x..", "bad address type N".
 */
int ws_socks5_request(int fd, uint8_t cmd, const char *host, uint16_t port, int64_t deadline_ns,
                      const ws_stop_t *stop, ws_endpoint_t *bnd, char *err, size_t err_cap);

/*
 * Opens a TCP connection to target_host:target_port through the proxy:
 * connects to the SOCKS server (at most WS_SOCKS5_DIAL_TIMEOUT_MS),
 * negotiates, sends CONNECT. target_host is an IP literal without brackets
 * or a host name. On success *fd_out is a non-blocking socket carrying the
 * tunnelled stream. Request failures read "connect <host>:<port>: ...".
 */
int ws_socks5_dial(const ws_prober_t *p, const char *target_host, uint16_t target_port, int64_t deadline_ns,
                   const ws_stop_t *stop, int *fd_out, char *err, size_t err_cap);

/* ------------------------------------------------------------------ probes */

/*
 * Opens and closes a TCP connection to the target through the proxy. A
 * successful SOCKS CONNECT proves the tunnel carries data end to end.
 */
int ws_prober_connect(const ws_prober_t *p, const char *target_host, uint16_t target_port, int64_t deadline_ns,
                      const ws_stop_t *stop, char *err, size_t err_cap);

/*
 * Fetches https://<host>/cdn-cgi/trace through the proxy (TLS 1.2+, the
 * certificate is verified against host; host names are resolved by the
 * proxy) within min(deadline, WS_TRACE_TIMEOUT_MS). host is a name or an
 * IP literal without brackets. A status other than 200 is the error
 * "trace: HTTP <status>".
 */
int ws_prober_trace(const ws_prober_t *p, const char *host, int64_t deadline_ns, const ws_stop_t *stop,
                    ws_trace_t *out, char *err, size_t err_cap);

/*
 * UDP ASSOCIATE, then an A query for cloudflare.com sent to `dns` through
 * the relay, within min(deadline, WS_UDP_DNS_TIMEOUT_MS). The relay is
 * reached at p->host and the BND.PORT of the reply: BND.ADDR is the
 * published address, which may not be reachable from here. The query is
 * sent up to 3 times, waiting 2 s for each answer. Errors: "udp
 * associate: ...", "udp relay read: ...", "no DNS answer through the UDP
 * relay".
 */
int ws_prober_udp_dns(const ws_prober_t *p, const ws_endpoint_t *dns, int64_t deadline_ns, const ws_stop_t *stop,
                      char *err, size_t err_cap);

#endif /* WS_HEALTH_H */
