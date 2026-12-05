/*
 * netsetup_wg.c - kernel WireGuard over generic netlink (what the Go
 * version did through wgctrl): resolve the "wireguard" family, configure
 * wg0 with WG_CMD_SET_DEVICE and read the peer with WG_CMD_GET_DEVICE.
 *
 * The kernel validates these messages strictly: every nested attribute
 * needs NLA_F_NESTED and every value its exact size.
 */
#include "netsetup_priv.h"

#include <errno.h>
#include <string.h>

#include <linux/genetlink.h>
#include <linux/wireguard.h>

#define WG_MSG_CAP 1024

_Static_assert(WG_KEY_LEN == 32, "WireGuard keys are 32 bytes");

/* ---------------------------------------------------------------- builders */

static void genl_begin(ws_nl_msg_t *m, uint16_t family, uint16_t flags, uint32_t seq, uint8_t cmd, uint8_t version) {
    struct genlmsghdr gh;

    memset(&gh, 0, sizeof gh);
    gh.cmd = cmd;
    gh.version = version;
    (void)ws_nl_msg_begin(m, family, flags, seq);
    (void)ws_nl_msg_put_raw(m, &gh, sizeof gh);
}

static void put_allowed_ip(ws_nl_msg_t *m, uint16_t index, uint16_t family, size_t addr_len) {
    static const uint8_t zero[16] = {0};

    (void)ws_nl_nest_begin(m, (uint16_t)(index | NLA_F_NESTED));
    (void)ws_nl_put_u16(m, WGALLOWEDIP_A_FAMILY, family);
    (void)ws_nl_put(m, WGALLOWEDIP_A_IPADDR, zero, addr_len);
    (void)ws_nl_put_u8(m, WGALLOWEDIP_A_CIDR_MASK, 0);
    (void)ws_nl_nest_end(m);
}

int ws_wg_build_set_device(ws_nl_msg_t *m, uint16_t family, uint32_t seq, const uint8_t private_key[32],
                           const uint8_t peer_key[32], const ws_endpoint_t *ep) {
    struct sockaddr_storage ss;
    ws_endpoint_t e;
    socklen_t slen = 0;

    if (m == NULL || private_key == NULL || peer_key == NULL || ep == NULL) {
        return WS_ERR;
    }
    e = *ep;
    ws_ip_unmap(&e.ip);
    /* The kernel takes exactly a struct sockaddr_in or a struct sockaddr_in6. */
    if (ws_endpoint_to_sockaddr(&e, &ss, &slen) != 0) {
        m->failed = true;
        return WS_ERR;
    }
    genl_begin(m, family, NLM_F_REQUEST | NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    (void)ws_nl_put_strz(m, WGDEVICE_A_IFNAME, WS_WG_IFNAME);
    (void)ws_nl_put(m, WGDEVICE_A_PRIVATE_KEY, private_key, WG_KEY_LEN);
    (void)ws_nl_put_u32(m, WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    (void)ws_nl_nest_begin(m, WGDEVICE_A_PEERS | NLA_F_NESTED);
    (void)ws_nl_nest_begin(m, 0 | NLA_F_NESTED); /* the array index of the peer */
    (void)ws_nl_put(m, WGPEER_A_PUBLIC_KEY, peer_key, WG_KEY_LEN);
    (void)ws_nl_put_u32(m, WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
    (void)ws_nl_put(m, WGPEER_A_ENDPOINT, &ss, (size_t)slen);
    (void)ws_nl_put_u16(m, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, WS_WG_KEEPALIVE);
    (void)ws_nl_nest_begin(m, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);
    put_allowed_ip(m, 0, AF_INET, 4);
    put_allowed_ip(m, 1, AF_INET6, 16);
    (void)ws_nl_nest_end(m);
    (void)ws_nl_nest_end(m);
    (void)ws_nl_nest_end(m);
    return ws_nl_msg_end(m);
}

int ws_wg_build_reset_peers(ws_nl_msg_t *m, uint16_t family, uint32_t seq) {
    if (m == NULL) {
        return WS_ERR;
    }
    genl_begin(m, family, NLM_F_REQUEST | NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    (void)ws_nl_put_strz(m, WGDEVICE_A_IFNAME, WS_WG_IFNAME);
    (void)ws_nl_put_u32(m, WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    return ws_nl_msg_end(m);
}

int ws_wg_build_get_device(ws_nl_msg_t *m, uint16_t family, uint32_t seq) {
    if (m == NULL) {
        return WS_ERR;
    }
    genl_begin(m, family, NLM_F_REQUEST | NLM_F_DUMP, seq, WG_CMD_GET_DEVICE, WG_GENL_VERSION);
    (void)ws_nl_put_strz(m, WGDEVICE_A_IFNAME, WS_WG_IFNAME);
    return ws_nl_msg_end(m);
}

/* ----------------------------------------------------------------- parser */

static int64_t clamp_i64(uint64_t v) { return v > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)v; }

static int parse_peer(const uint8_t *buf, size_t len, ws_wg_peer_stats_t *st) {
    ws_nl_attr_t a;
    size_t off = 0;
    uint64_t u64;
    int rc;

    memset(st, 0, sizeof *st);
    while ((rc = ws_nl_attr_next(buf, len, &off, &a)) == 1) {
        switch (a.type) {
        case WGPEER_A_ENDPOINT: {
            struct sockaddr_storage ss;

            if (a.len > sizeof ss) {
                return WS_ERR;
            }
            memset(&ss, 0, sizeof ss);
            if (a.len > 0) {
                memcpy(&ss, a.data, a.len);
            }
            if (a.len >= sizeof(sa_family_t) &&
                ws_endpoint_from_sockaddr((const struct sockaddr *)&ss, (socklen_t)a.len, &st->endpoint) == 0) {
                st->has_endpoint = true;
            }
            break;
        }
        case WGPEER_A_LAST_HANDSHAKE_TIME: {
            int64_t sec = 0, nsec = 0;

            if (a.len == 2 * sizeof(int64_t)) { /* struct __kernel_timespec */
                memcpy(&sec, a.data, sizeof sec);
                memcpy(&nsec, a.data + sizeof sec, sizeof nsec);
            } else if (a.len == 2 * sizeof(int32_t)) { /* a 32-bit struct timespec */
                int32_t s32, n32;

                memcpy(&s32, a.data, sizeof s32);
                memcpy(&n32, a.data + sizeof s32, sizeof n32);
                sec = s32;
                nsec = n32;
            } else {
                return WS_ERR;
            }
            /* Like wgctrl: anything that is not after the epoch means "never". */
            if (sec > 0 || nsec > 0) {
                st->last_handshake_sec = sec;
                st->last_handshake_nsec = nsec;
            }
            break;
        }
        case WGPEER_A_RX_BYTES:
            if (ws_nl_attr_u64(&a, &u64) != 0) {
                return WS_ERR;
            }
            st->rx_bytes = clamp_i64(u64);
            break;
        case WGPEER_A_TX_BYTES:
            if (ws_nl_attr_u64(&a, &u64) != 0) {
                return WS_ERR;
            }
            st->tx_bytes = clamp_i64(u64);
            break;
        default:
            break; /* keys and allowed IPs are not needed: never copied */
        }
    }
    return rc == 0 ? WS_OK : WS_ERR;
}

int ws_wg_parse_device(const uint8_t *payload, size_t len, ws_wg_peer_stats_t *stats, bool *have_peer) {
    ws_nl_attr_t a, peer;
    size_t off = 0, poff = 0;
    int rc;

    if (payload == NULL || stats == NULL || have_peer == NULL || len < GENL_HDRLEN) {
        return WS_ERR;
    }
    if (*have_peer) {
        return WS_OK;
    }
    payload += GENL_HDRLEN;
    len -= GENL_HDRLEN;
    while ((rc = ws_nl_attr_next(payload, len, &off, &a)) == 1) {
        if (a.type != WGDEVICE_A_PEERS) {
            continue;
        }
        rc = ws_nl_attr_next(a.data, a.len, &poff, &peer);
        if (rc < 0) {
            return WS_ERR;
        }
        if (rc == 1) {
            if (parse_peer(peer.data, peer.len, stats) != 0) {
                memset(stats, 0, sizeof *stats);
                return WS_ERR;
            }
            *have_peer = true;
        }
        return WS_OK;
    }
    return rc == 0 ? WS_OK : WS_ERR;
}

/* ---------------------------------------------------------------- runtime */

typedef struct family_ctx {
    uint16_t id;
    bool found;
} family_ctx_t;

static int family_cb(const ws_nl_msg_view_t *v, void *arg) {
    family_ctx_t *ctx = arg;
    ws_nl_attr_t a;
    size_t off = 0;
    int rc;

    if (v->type != GENL_ID_CTRL || v->payload_len < GENL_HDRLEN) {
        return 0;
    }
    while ((rc = ws_nl_attr_next(v->payload + GENL_HDRLEN, v->payload_len - GENL_HDRLEN, &off, &a)) == 1) {
        if (a.type == CTRL_ATTR_FAMILY_ID && ws_nl_attr_u16(&a, &ctx->id) == 0) {
            ctx->found = true;
        }
    }
    return rc == 0 ? 0 : -1;
}

int ws_wg_resolve_family(ws_nl_sock_t *genl, uint16_t *family, char *err, size_t err_cap) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    family_ctx_t ctx = {0, false};

    if (genl == NULL || family == NULL) {
        return ws_err_set(err, err_cap, "wireguard: invalid argument");
    }
    *family = 0;
    ws_nl_msg_init(&m, buf, sizeof buf);
    genl_begin(&m, GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, ws_nl_seq(genl), CTRL_CMD_GETFAMILY, 1);
    (void)ws_nl_put_strz(&m, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
    if (ws_nl_msg_end(&m) != 0) {
        return ws_err_set(err, err_cap, "wireguard: cannot build the family request");
    }
    if (ws_nl_request(genl, &m, family_cb, &ctx, NULL, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "wireguard generic netlink family");
    }
    if (!ctx.found || ctx.id < GENL_MIN_ID) {
        return ws_err_set(err, err_cap, "wireguard generic netlink family: no family id in the reply");
    }
    *family = ctx.id;
    return WS_OK;
}

int ws_wg_configure(ws_nl_sock_t *genl, uint16_t family, const ws_net_params_t *p, char *err, size_t err_cap) {
    uint8_t buf[WG_MSG_CAP];
    ws_nl_msg_t m;
    int rc;

    if (genl == NULL || p == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    ws_nl_msg_init(&m, buf, sizeof buf);
    if (ws_wg_build_set_device(&m, family, ws_nl_seq(genl), p->private_key, p->peer_key, &p->endpoint) != 0) {
        rc = ws_err_set(err, err_cap, "invalid endpoint");
    } else {
        rc = ws_nl_request(genl, &m, NULL, NULL, NULL, err, err_cap);
    }
    /* The request held the private key, and a rejected request may be echoed back. */
    ws_zeroize(buf, sizeof buf);
    ws_nl_wipe(genl);
    return rc;
}

int ws_wg_reset_peers(ws_nl_sock_t *genl, uint16_t family, char *err, size_t err_cap) {
    uint8_t buf[128];
    ws_nl_msg_t m;

    if (genl == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    ws_nl_msg_init(&m, buf, sizeof buf);
    if (ws_wg_build_reset_peers(&m, family, ws_nl_seq(genl)) != 0) {
        return ws_err_set(err, err_cap, "cannot build the request");
    }
    return ws_nl_request(genl, &m, NULL, NULL, NULL, err, err_cap);
}

typedef struct stats_ctx {
    uint16_t family;
    ws_wg_peer_stats_t stats;
    bool have_peer;
} stats_ctx_t;

static int stats_cb(const ws_nl_msg_view_t *v, void *arg) {
    stats_ctx_t *ctx = arg;

    if (v->type != ctx->family) {
        return 0;
    }
    return ws_wg_parse_device(v->payload, v->payload_len, &ctx->stats, &ctx->have_peer);
}

int ws_wg_device_stats(ws_nl_sock_t *genl, uint16_t family, ws_wg_peer_stats_t *out, char *err, size_t err_cap) {
    uint8_t buf[128];
    ws_nl_msg_t m;
    stats_ctx_t ctx;
    int rc;

    if (genl == NULL || out == NULL) {
        return ws_err_set(err, err_cap, "invalid argument");
    }
    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.family = family;
    ws_nl_msg_init(&m, buf, sizeof buf);
    if (ws_wg_build_get_device(&m, family, ws_nl_seq(genl)) != 0) {
        return ws_err_set(err, err_cap, "cannot build the request");
    }
    rc = ws_nl_dump(genl, &m, stats_cb, &ctx, NULL, err, err_cap);
    /* The dump of a device includes its private key. */
    ws_nl_wipe(genl);
    if (rc != 0) {
        return ws_err_prefix(err, err_cap, "%s", WS_WG_IFNAME);
    }
    if (!ctx.have_peer) {
        return ws_err_set(err, err_cap, "%s has no peer", WS_WG_IFNAME);
    }
    *out = ctx.stats;
    return WS_OK;
}
