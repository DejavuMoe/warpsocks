/*
 * health.c - SOCKS5 client, UDP relay DNS probe and trace parsing. No
 * OpenSSL.
 */
#include "ws_health.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void ws_prober_free(ws_prober_t *p) {
    if (p != NULL) {
        ws_zeroize(p, sizeof *p);
    }
}

int ws_socks5_encode_addr(const char *host, uint8_t *out, size_t out_cap, size_t *out_len) {
    ws_ip_t ip;
    size_t len;

    if (host == NULL || out == NULL || out_len == NULL || host[0] == '\0') {
        return WS_ERR;
    }
    if (ws_ip_parse(host, &ip) == 0) {
        if (ws_ip_is_v4(&ip)) {
            if (out_cap < 5) {
                return WS_ERR;
            }
            out[0] = WS_SOCKS5_ATYP_IPV4;
            memcpy(out + 1, ip.addr.v4, 4);
            *out_len = 5;
            return WS_OK;
        }
        if (out_cap < 17) {
            return WS_ERR;
        }
        out[0] = WS_SOCKS5_ATYP_IPV6;
        memcpy(out + 1, ip.addr.v6, 16);
        *out_len = 17;
        return WS_OK;
    }
    len = strlen(host);
    if (len == 0 || len > 255 || out_cap < len + 2) {
        return WS_ERR;
    }
    out[0] = WS_SOCKS5_ATYP_DOMAIN;
    out[1] = (uint8_t)len;
    memcpy(out + 2, host, len);
    *out_len = len + 2;
    return WS_OK;
}

int ws_socks5_udp_header(const ws_endpoint_t *dst, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t len;

    if (dst == NULL || !ws_ip_is_valid(&dst->ip) || out == NULL || out_len == NULL) {
        return WS_ERR;
    }
    len = ws_ip_is_v4(&dst->ip) ? 10 : 22;
    if (out_cap < len) {
        return WS_ERR;
    }
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    if (ws_ip_is_v4(&dst->ip)) {
        out[3] = WS_SOCKS5_ATYP_IPV4;
        memcpy(out + 4, dst->ip.addr.v4, 4);
        out[8] = (uint8_t)(dst->port >> 8);
        out[9] = (uint8_t)(dst->port & 0xff);
    } else {
        out[3] = WS_SOCKS5_ATYP_IPV6;
        memcpy(out + 4, dst->ip.addr.v6, 16);
        out[20] = (uint8_t)(dst->port >> 8);
        out[21] = (uint8_t)(dst->port & 0xff);
    }
    *out_len = len;
    return WS_OK;
}

int ws_socks5_strip_udp_header(const uint8_t *pkt, size_t len, const uint8_t **payload, size_t *payload_len,
                               char *err, size_t err_cap) {
    size_t off = 4;

    if (pkt == NULL || len < 4) {
        return ws_err_set(err, err_cap, "short udp datagram");
    }
    if (pkt[2] != 0) {
        /* RFC 1928 section 7: fragmentation is optional; fragments are dropped. */
        return ws_err_set(err, err_cap, "unsupported udp fragment");
    }
    switch (pkt[3]) {
    case WS_SOCKS5_ATYP_IPV4:
        off += 4;
        break;
    case WS_SOCKS5_ATYP_IPV6:
        off += 16;
        break;
    case WS_SOCKS5_ATYP_DOMAIN:
        if (len < 5) {
            return ws_err_set(err, err_cap, "short udp datagram");
        }
        off += 1 + (size_t)pkt[4];
        break;
    default:
        return ws_err_set(err, err_cap, "bad udp address type");
    }
    off += 2;
    if (len < off) {
        return ws_err_set(err, err_cap, "short udp datagram");
    }
    if (payload == NULL || payload_len == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    *payload = pkt + off;
    *payload_len = len - off;
    return WS_OK;
}

int ws_dns_build_query(const uint8_t id[2], const char *name, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t off = 12;
    const char *label;

    if (id == NULL || name == NULL || out == NULL || out_len == NULL || out_cap < 12) {
        return WS_ERR;
    }
    out[0] = id[0];
    out[1] = id[1];
    out[2] = 0x01;
    out[3] = 0x00;
    out[4] = 0;
    out[5] = 1;
    memset(out + 6, 0, 6);
    label = name;
    for (;;) {
        const char *dot = strchr(label, '.');
        size_t len = dot == NULL ? strlen(label) : (size_t)(dot - label);

        if (len > 255 || off + 1 + len > out_cap) {
            return WS_ERR;
        }
        out[off++] = (uint8_t)len;
        memcpy(out + off, label, len);
        off += len;
        if (dot == NULL) {
            break;
        }
        label = dot + 1;
    }
    if (off + 5 > out_cap) {
        return WS_ERR;
    }
    out[off++] = 0;
    out[off++] = 0;
    out[off++] = 1;
    out[off++] = 0;
    out[off++] = 1;
    *out_len = off;
    return WS_OK;
}

bool ws_dns_is_answer(const uint8_t *pkt, size_t len, const uint8_t id[2]) {
    return pkt != NULL && id != NULL && len >= 12 && pkt[0] == id[0] && pkt[1] == id[1] && (pkt[2] & 0x80) != 0;
}

static void copy_value(char *dst, size_t cap, const char *src, size_t len) {
    if (cap == 0) {
        return;
    }
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void ws_trace_parse(const char *body, size_t len, ws_trace_t *out) {
    size_t pos = 0;

    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof *out);
    if (body == NULL) {
        return;
    }
    while (pos < len) {
        const char *line = body + pos;
        const char *nl = memchr(line, '\n', len - pos);
        size_t end = nl != NULL ? (size_t)(nl - body) : len;
        size_t line_len = end - pos;
        const char *eq;

        if (line_len > 0 && line[line_len - 1] == '\r') {
            line_len--;
        }
        eq = memchr(line, '=', line_len);
        if (eq != NULL) {
            size_t key_len = (size_t)(eq - line);
            const char *value = eq + 1;
            size_t value_len = line_len - key_len - 1;
            char *dst = NULL;
            size_t cap = 0;

            /* Dispatch on the key's length first: one memcmp at most. */
            switch (key_len) {
            case 2:
                if (memcmp(line, "ip", 2) == 0) {
                    dst = out->ip;
                    cap = sizeof out->ip;
                }
                break;
            case 3:
                if (memcmp(line, "loc", 3) == 0) {
                    dst = out->loc;
                    cap = sizeof out->loc;
                }
                break;
            case 4:
                if (memcmp(line, "warp", 4) == 0) {
                    dst = out->warp;
                    cap = sizeof out->warp;
                } else if (memcmp(line, "colo", 4) == 0) {
                    dst = out->colo;
                    cap = sizeof out->colo;
                }
                break;
            case 7:
                if (memcmp(line, "gateway", 7) == 0) {
                    dst = out->gateway;
                    cap = sizeof out->gateway;
                }
                break;
            default:
                break;
            }
            if (dst != NULL) {
                copy_value(dst, cap, value, value_len);
            }
        }
        pos = end + (end < len ? 1 : 0);
    }
}

bool ws_trace_ok(const ws_trace_t *t) {
    if (t == NULL) {
        return false;
    }
    return strcmp(t->warp, "on") == 0 || strcmp(t->warp, "plus") == 0 || strcmp(t->gateway, "on") == 0;
}

int ws_socks5_handshake(int fd, const char *user, const char *pass, int64_t deadline_ns, const ws_stop_t *stop,
                        char *err, size_t err_cap) {
    uint8_t greeting[3];
    uint8_t reply[2];
    uint8_t auth[513];
    uint8_t auth_reply[2];
    size_t ulen = user == NULL ? 0 : strlen(user);
    size_t plen = pass == NULL ? 0 : strlen(pass);
    int rc;

    /*
     * Exactly one method is offered: username/password when credentials
     * are configured, otherwise "no authentication". Offering both would
     * let a misconfigured or downgraded server skip the credentials.
     */
    greeting[0] = 5;
    greeting[1] = 1;
    greeting[2] = 0;
    if (user != NULL && user[0] != '\0') {
        if (ulen > 255 || plen > 255) {
            return ws_err_set(err, err_cap, "SOCKS5 credentials are too long");
        }
        greeting[2] = 2;
    }
    rc = ws_fd_write_full(fd, greeting, sizeof greeting, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    rc = ws_fd_read_full(fd, reply, sizeof reply, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    if (reply[0] != 5) {
        return ws_err_set(err, err_cap, "not a SOCKS5 server");
    }
    if (reply[1] != greeting[2]) {
        if (reply[1] == 2) {
            return ws_err_set(err, err_cap, "server requires authentication");
        }
        return ws_err_set(err, err_cap, "no acceptable auth method (0x%02x)", reply[1]);
    }
    if (reply[1] == 0) {
        return WS_OK;
    }
    auth[0] = 1;
    auth[1] = (uint8_t)ulen;
    memcpy(auth + 2, user, ulen);
    auth[2 + ulen] = (uint8_t)plen;
    memcpy(auth + 3 + ulen, pass == NULL ? "" : pass, plen);
    rc = ws_fd_write_full(fd, auth, 3 + ulen + plen, deadline_ns, stop, err, err_cap);
    ws_zeroize(auth, sizeof auth);
    if (rc != WS_OK) {
        return rc;
    }
    rc = ws_fd_read_full(fd, auth_reply, sizeof auth_reply, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    if (auth_reply[0] != 1) {
        return ws_err_set(err, err_cap, "bad authentication reply version %d", auth_reply[0]);
    }
    if (auth_reply[1] != 0) {
        return ws_err_set(err, err_cap, "authentication failed");
    }
    return WS_OK;
}

int ws_socks5_request(int fd, uint8_t cmd, const char *host, uint16_t port, int64_t deadline_ns,
                      const ws_stop_t *stop, ws_endpoint_t *bnd, char *err, size_t err_cap) {
    uint8_t msg[WS_SOCKS5_ADDR_MAX + 6];
    uint8_t reply[4];
    uint8_t tail[258];
    size_t addr_len = 0;
    size_t msg_len;
    size_t n;
    int rc;

    if (ws_socks5_encode_addr(host, msg + 3, sizeof msg - 3, &addr_len) != WS_OK) {
        return ws_err_set(err, err_cap, "invalid target host");
    }
    msg[0] = 5;
    msg[1] = cmd;
    msg[2] = 0;
    msg[3 + addr_len] = (uint8_t)(port >> 8);
    msg[4 + addr_len] = (uint8_t)(port & 0xff);
    msg_len = 3 + addr_len + 2; /* VER CMD RSV | DST.ADDR | DST.PORT */
    rc = ws_fd_write_full(fd, msg, msg_len, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    rc = ws_fd_read_full(fd, reply, sizeof reply, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    if (reply[0] != 5) {
        return ws_err_set(err, err_cap, "bad reply version %d", reply[0]);
    }
    if (reply[1] != 0) {
        return ws_err_set(err, err_cap, "server replied 0x%02x", reply[1]);
    }
    if (reply[2] != 0) {
        return ws_err_set(err, err_cap, "bad reply reserved byte 0x%02x", reply[2]);
    }
    switch (reply[3]) {
    case WS_SOCKS5_ATYP_IPV4:
        n = 4;
        break;
    case WS_SOCKS5_ATYP_IPV6:
        n = 16;
        break;
    case WS_SOCKS5_ATYP_DOMAIN:
        rc = ws_fd_read_full(fd, tail, 1, deadline_ns, stop, err, err_cap);
        if (rc != WS_OK) {
            return rc;
        }
        n = tail[0];
        break;
    default:
        return ws_err_set(err, err_cap, "bad address type %d", reply[3]);
    }
    rc = ws_fd_read_full(fd, tail, n + 2, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    if (bnd != NULL) {
        memset(bnd, 0, sizeof *bnd);
        if (reply[3] == WS_SOCKS5_ATYP_IPV4) {
            bnd->ip = ws_ip_from_v4(tail);
        } else if (reply[3] == WS_SOCKS5_ATYP_IPV6) {
            bnd->ip = ws_ip_from_v6(tail);
        }
        bnd->port = (uint16_t)(((uint16_t)tail[n] << 8) | tail[n + 1]);
    }
    return WS_OK;
}

int ws_socks5_dial(const ws_prober_t *p, const char *target_host, uint16_t target_port, int64_t deadline_ns,
                   const ws_stop_t *stop, int *fd_out, char *err, size_t err_cap) {
    int fd = -1;
    int rc;
    int64_t dial_deadline;

    if (p == NULL || target_host == NULL || fd_out == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    *fd_out = -1;
    dial_deadline = ws_deadline_min(deadline_ns, ws_deadline_after_ms(WS_SOCKS5_DIAL_TIMEOUT_MS));
    rc = ws_tcp_dial(p->host, p->port, dial_deadline, stop, &fd, err, err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    rc = ws_socks5_handshake(fd, p->user, p->pass, deadline_ns, stop, err, err_cap);
    if (rc != WS_OK) {
        (void)close(fd);
        return rc;
    }
    rc = ws_socks5_request(fd, WS_SOCKS5_CMD_CONNECT, target_host, target_port, deadline_ns, stop, NULL, err,
                           err_cap);
    if (rc != WS_OK) {
        (void)close(fd);
        if (strchr(target_host, ':') != NULL) {
            (void)ws_err_prefix(err, err_cap, "connect [%s]:%u", target_host, (unsigned)target_port);
        } else {
            (void)ws_err_prefix(err, err_cap, "connect %s:%u", target_host, (unsigned)target_port);
        }
        return rc;
    }
    *fd_out = fd;
    return WS_OK;
}

int ws_prober_connect(const ws_prober_t *p, const char *target_host, uint16_t target_port, int64_t deadline_ns,
                      const ws_stop_t *stop, char *err, size_t err_cap) {
    int fd = -1;
    int rc = ws_socks5_dial(p, target_host, target_port, deadline_ns, stop, &fd, err, err_cap);

    if (rc == WS_OK) {
        (void)close(fd);
    }
    return rc;
}

static int udp_send_all(int fd, const uint8_t *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop,
                        char *err, size_t err_cap) {
    for (;;) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);

        if (n == (ssize_t)len) {
            return WS_OK;
        }
        if (n >= 0) {
            return ws_err_set(err, err_cap, "udp relay write: short datagram");
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            char ebuf[128];

            return ws_err_set(err, err_cap, "udp relay write: %s", ws_strerror(errno, ebuf, sizeof ebuf));
        }
        {
            int rc = ws_io_wait(fd, POLLOUT, deadline_ns, stop);

            if (rc == WS_ERR_STOPPED) {
                (void)ws_err_set(err, err_cap, "udp relay write: operation canceled");
                return WS_ERR_STOPPED;
            }
            if (rc == WS_ERR_TIMEOUT) {
                (void)ws_err_set(err, err_cap, "udp relay write: i/o timeout");
                return WS_ERR_TIMEOUT;
            }
            if (rc != WS_OK) {
                char ebuf[128];

                return ws_err_set(err, err_cap, "udp relay write: %s", ws_strerror(errno, ebuf, sizeof ebuf));
            }
        }
    }
}

int ws_prober_udp_dns(const ws_prober_t *p, const ws_endpoint_t *dns, int64_t deadline_ns, const ws_stop_t *stop,
                      char *err, size_t err_cap) {
    uint8_t id[2];
    uint8_t pkt[WS_SOCKS5_UDP_HEADER_MAX + WS_DNS_QUERY_MAX];
    uint8_t buf[2048];
    ws_ip_t relay_ip;
    ws_endpoint_t relay;
    ws_endpoint_t bnd;
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    size_t hlen = 0;
    size_t qlen = 0;
    size_t total;
    int tcpfd = -1;
    int udpfd = -1;
    int64_t overall;
    int rc;
    int attempt;

    if (p == NULL || dns == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    overall = ws_deadline_min(deadline_ns, ws_deadline_after_ms(WS_UDP_DNS_TIMEOUT_MS));
    rc = ws_tcp_dial(p->host, p->port,
                     ws_deadline_min(overall, ws_deadline_after_ms(WS_SOCKS5_DIAL_TIMEOUT_MS)), stop, &tcpfd, err,
                     err_cap);
    if (rc != WS_OK) {
        return rc;
    }
    rc = ws_socks5_handshake(tcpfd, p->user, p->pass, overall, stop, err, err_cap);
    if (rc != WS_OK) {
        (void)close(tcpfd);
        return rc;
    }
    rc = ws_socks5_request(tcpfd, WS_SOCKS5_CMD_UDP_ASSOCIATE, "0.0.0.0", 0, overall, stop, &bnd, err, err_cap);
    if (rc != WS_OK) {
        (void)close(tcpfd);
        (void)ws_err_prefix(err, err_cap, "udp associate");
        return rc;
    }
    if (ws_ip_parse(p->host, &relay_ip) != 0) {
        (void)close(tcpfd);
        return ws_err_set(err, err_cap, "invalid SOCKS server address");
    }
    memset(&relay, 0, sizeof relay);
    relay.ip = relay_ip;
    relay.port = bnd.port;
    if (ws_endpoint_to_sockaddr(&relay, &ss, &slen) != 0) {
        (void)close(tcpfd);
        return ws_err_set(err, err_cap, "invalid UDP relay address");
    }
    udpfd = socket(relay_ip.family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (udpfd < 0) {
        char ebuf[128];

        rc = ws_err_set(err, err_cap, "udp socket: %s", ws_strerror(errno, ebuf, sizeof ebuf));
        (void)close(tcpfd);
        return rc;
    }
    if (connect(udpfd, (const struct sockaddr *)&ss, slen) != 0) {
        char ebuf[128];

        rc = ws_err_set(err, err_cap, "udp connect: %s", ws_strerror(errno, ebuf, sizeof ebuf));
        goto out;
    }
    if (ws_random_bytes(id, sizeof id) != 0) {
        rc = ws_err_set(err, err_cap, "random: failed");
        goto out;
    }
    if (ws_socks5_udp_header(dns, pkt, sizeof pkt, &hlen) != WS_OK ||
        ws_dns_build_query(id, "cloudflare.com", pkt + hlen, sizeof pkt - hlen, &qlen) != WS_OK) {
        rc = ws_err_set(err, err_cap, "build DNS query");
        goto out;
    }
    total = hlen + qlen;
    for (attempt = 0; attempt < 3; attempt++) {
        int64_t read_deadline = ws_deadline_min(overall, ws_deadline_after_ms(2000));
        const uint8_t *payload = NULL;
        size_t payload_len = 0;
        ssize_t n;

        rc = udp_send_all(udpfd, pkt, total, overall, stop, err, err_cap);
        if (rc != WS_OK) {
            goto out;
        }
        rc = ws_io_wait(udpfd, POLLIN, read_deadline, stop);
        if (rc == WS_ERR_STOPPED) {
            rc = ws_err_set(err, err_cap, "udp relay read: operation canceled");
            rc = WS_ERR_STOPPED;
            goto out;
        }
        if (rc == WS_ERR_TIMEOUT) {
            if (ws_time_now_ns() >= overall) {
                break;
            }
            continue;
        }
        if (rc != WS_OK) {
            char ebuf[128];

            rc = ws_err_set(err, err_cap, "udp relay read: %s", ws_strerror(errno, ebuf, sizeof ebuf));
            goto out;
        }
        do {
            n = recv(udpfd, buf, sizeof buf, 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (n < 0) {
            char ebuf[128];

            rc = ws_err_set(err, err_cap, "udp relay read: %s", ws_strerror(errno, ebuf, sizeof ebuf));
            goto out;
        }
        rc = ws_socks5_strip_udp_header(buf, (size_t)n, &payload, &payload_len, err, err_cap);
        if (rc != WS_OK) {
            goto out;
        }
        if (ws_dns_is_answer(payload, payload_len, id)) {
            rc = WS_OK;
            goto out;
        }
    }
    rc = ws_err_set(err, err_cap, "no DNS answer through the UDP relay");

out:
    (void)close(udpfd);
    (void)close(tcpfd);
    return rc;
}
