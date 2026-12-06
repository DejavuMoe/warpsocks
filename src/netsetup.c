/*
 * netsetup.c - the container network namespace: wg0, the policy routing
 * that sends the SOCKS server's traffic into it, resolv.conf, and the
 * queries behind `warpsocks status` and `warpsocks diag`.
 *
 * A port of the Go version's internal/netsetup/netsetup.go on plain
 * rtnetlink (the Go version used vishvananda/netlink). The requests carry
 * the same fields that library sent, so the kernel ends up in the same
 * state. WireGuard is in netsetup_wg.c and nf_tables in netsetup_nft.c.
 *
 * One thing the Go version did not have: the fail-closed rule at
 * WS_PRIO_GUARD (netsetup_priv.h), which keeps the SOCKS server's traffic
 * out of the main table while the tunnel is being rebuilt.
 */
#include "netsetup_priv.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/stat.h>

#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#define RT_MSG_CAP 1024
#define DUMP_MAX_BYTES WS_NL_DUMP_MAX_BYTES
#define LINK_KIND_MAX 64

#define IPV6_DISABLE_ALL "/proc/sys/net/ipv6/conf/all/disable_ipv6"
#define IPV6_DISABLE_WG "/proc/sys/net/ipv6/conf/" WS_WG_IFNAME "/disable_ipv6"

struct ws_net {
    pthread_mutex_t mu; /* one netlink exchange at a time */
    ws_nl_sock_t rt;
    ws_nl_sock_t genl;
    uint16_t wg_family;      /* valid only when wg_family_resolved */
    bool wg_family_resolved; /* cleared whenever wg0 is recreated (the module may have been reloaded) */
    _Atomic ws_net_phase_t phase; /* written only by net_transition() under mu; readable without it */
    ws_net_params_t cur;     /* meaningful only in WS_NET_READY; wiped in every other phase */
};

/* ============================================================ pure plans */

void ws_net_params_free(ws_net_params_t *p) {
    if (p != NULL) {
        ws_zeroize(p, sizeof *p);
    }
}

void ws_net_route_plan(const ws_net_params_t *p, ws_route_spec_t out[2]) {
    memset(out, 0, 2 * sizeof out[0]);
    out[0].dst.family = AF_INET; /* 0.0.0.0/0 */
    out[0].unreachable = !p->egress_v4 || !ws_ip_is_valid(&p->addr_v4);
    out[1].dst.family = AF_INET6; /* ::/0 */
    out[1].unreachable = !p->egress_v6 || !ws_ip_is_valid(&p->addr_v6);
}

int ws_net_rule_plan(const ws_ip_t *local, size_t n_local, ws_rule_spec_t **out, size_t *out_count) {
    ws_rule_spec_t *rules;
    size_t i, n = 0;

    if (out == NULL || out_count == NULL) {
        return WS_ERR;
    }
    *out = NULL;
    *out_count = 0;
    if ((n_local > 0 && local == NULL) || n_local > SIZE_MAX / sizeof *rules - 2) {
        return WS_ERR;
    }
    for (i = 0; i < n_local; i++) {
        if (!ws_ip_is_valid(&local[i])) {
            return WS_ERR;
        }
    }
    rules = calloc(n_local + 2, sizeof *rules);
    if (rules == NULL) {
        return WS_ERR;
    }
    for (i = 0; i < n_local; i++) {
        ws_rule_spec_t *r = &rules[n++];

        r->priority = WS_PRIO_FROM;
        r->family = ws_ip_is_v6(&local[i]) ? 6 : 4;
        r->has_src = true;
        r->src = local[i];
        r->src_prefix_len = (uint8_t)ws_ip_bit_len(&local[i]);
        r->table = WS_ROUTE_TABLE_MAIN;
    }
    for (i = 0; i < 2; i++) {
        ws_rule_spec_t *r = &rules[n++];

        r->priority = WS_PRIO_UID;
        r->family = i == 0 ? 4 : 6;
        r->uid = true;
        r->table = WS_ROUTE_TABLE;
    }
    *out = rules;
    *out_count = n;
    return WS_OK;
}

/* Appends a string literal without strlen. */
#define BUF_APPEND_LIT(b, lit) ws_buf_append((b), (lit), sizeof(lit) - 1)

int ws_net_render_resolv_conf(const ws_ip_t *dns, size_t n, ws_buf_t *out) {
    /* "nameserver " + address + "\n", formatted in place. */
    char line[sizeof "nameserver " - 1 + WS_IP_STR_MAX + 1];
    size_t i;

    if (out == NULL || (n > 0 && dns == NULL)) {
        return WS_ERR;
    }
    for (i = 0; i < n; i++) {
        if (!ws_ip_is_valid(&dns[i])) {
            return WS_ERR;
        }
    }
    (void)BUF_APPEND_LIT(out, "# written by warpsocks: queries from the SOCKS server go through WARP\n");
    memcpy(line, "nameserver ", sizeof "nameserver " - 1);
    for (i = 0; i < n; i++) {
        char *ip = line + sizeof "nameserver " - 1;
        size_t len;

        if (ws_ip_format(&dns[i], ip, WS_IP_STR_MAX) != 0) {
            return WS_ERR;
        }
        len = strlen(ip);
        ip[len] = '\n';
        (void)ws_buf_append(out, line, (size_t)(ip - line) + len + 1);
    }
    (void)BUF_APPEND_LIT(out, "options timeout:2 attempts:2\n");
    return out->oom ? WS_ERR : WS_OK;
}

void ws_net_format_ipnet(const uint8_t *ip, size_t n, unsigned ones, char *buf, size_t cap) {
    char text[WS_IP_STR_MAX];
    ws_ip_t a;
    unsigned bits;

    if (buf == NULL || cap == 0) {
        return;
    }
    if (ip != NULL && n == 4) {
        a = ws_ip_from_v4(ip);
        bits = 32;
    } else if (ip != NULL && n == 16) {
        a = ws_ip_from_v6(ip);
        bits = 128;
        if (ws_ip_is_v4(&a)) {
            /* Go prints an IPv4-mapped network as IPv4, if the mask covers the mapping prefix. */
            if (ones < 96 || ones > 128) {
                (void)ws_str_copy(buf, cap, "<nil>");
                return;
            }
            ones -= 96;
            bits = 32;
        }
    } else {
        (void)ws_str_copy(buf, cap, "<nil>");
        return;
    }
    if (ones > bits || ws_ip_format(&a, text, sizeof text) != 0) {
        (void)ws_str_copy(buf, cap, "<nil>");
        return;
    }
    (void)snprintf(buf, cap, "%s/%u", text, ones);
}

/* Go's net.IP.String() for the 4 or 16 bytes of a netlink attribute. */
static void format_go_ip(const uint8_t *ip, size_t n, char *buf, size_t cap) {
    ws_ip_t a;

    if (n == 4) {
        a = ws_ip_from_v4(ip);
    } else if (n == 16) {
        a = ws_ip_from_v6(ip);
    } else {
        (void)ws_str_copy(buf, cap, "<nil>");
        return;
    }
    if (ws_ip_format(&a, buf, cap) != 0) {
        (void)ws_str_copy(buf, cap, "<nil>");
    }
}

/* ============================================================ resolv.conf */

#define RESOLV_SNAPSHOT_MAX ((size_t)64 << 10) /* larger files are replaced without a copy */

/* Reads the whole regular file fd (size bytes expected) from offset 0 into a new heap block. */
static char *resolv_snapshot(int fd, off_t size, size_t *len_out) {
    size_t cap, got = 0;
    char *old;

    *len_out = 0;
    if (size < 0 || (uint64_t)size > RESOLV_SNAPSHOT_MAX) {
        return NULL;
    }
    cap = (size_t)size + 1; /* one spare byte detects a file that grew meanwhile */
    old = malloc(cap);
    if (old == NULL) {
        return NULL;
    }
    while (got < cap) {
        ssize_t r = pread(fd, old + got, cap - got, (off_t)got);

        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0) {
            free(old);
            return NULL;
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
    }
    if (got == cap) {
        free(old); /* changed under us: no trustworthy copy */
        return NULL;
    }
    *len_out = got;
    return old;
}

/* Puts old[0..len) back as the whole content of fd. */
static int resolv_restore(int fd, const char *old, size_t len) {
    if (ftruncate(fd, 0) != 0 || lseek(fd, 0, SEEK_SET) != 0) {
        return -1;
    }
    return ws_write_all(fd, old, len);
}

/*
 * Replaces the content of the open file fd (path is for messages) with b.
 * fd must be a regular file; when it is readable its old content is saved
 * first and put back if the truncation or the write fails.
 */
static int resolv_replace(int fd, const char *path, const ws_buf_t *b, char *err, size_t err_cap) {
    struct stat st;
    char eb[128];
    char *old = NULL;
    size_t old_len = 0;
    int flags, saved, rc = WS_OK;

    if (fstat(fd, &st) != 0) {
        saved = errno;
        return ws_err_set(err, err_cap, "stat %s: %s", path, ws_strerror(saved, eb, sizeof eb));
    }
    if (!S_ISREG(st.st_mode)) {
        return ws_err_set(err, err_cap, "write %s: not a regular file", path);
    }
    flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        saved = errno;
        return ws_err_set(err, err_cap, "fcntl %s: %s", path, ws_strerror(saved, eb, sizeof eb));
    }
    if ((flags & O_ACCMODE) == O_RDWR) {
        /* No trustworthy snapshot, no truncation: the old content stays intact. */
        old = resolv_snapshot(fd, st.st_size, &old_len);
        if (old == NULL) {
            return ws_err_set(err, err_cap, "write %s: cannot save existing contents (unreadable or over %u bytes)",
                              path, (unsigned)RESOLV_SNAPSHOT_MAX);
        }
    }
    if (ftruncate(fd, 0) != 0 || ws_write_all(fd, b->data, b->len) != 0) {
        const char *what = "previous contents not saved";

        saved = errno;
        if (old != NULL) {
            what = resolv_restore(fd, old, old_len) == 0 ? "previous contents restored"
                                                          : "previous contents could not be restored";
        }
        rc = ws_err_set(err, err_cap, "write %s: %s (%s)", path, ws_strerror(saved, eb, sizeof eb), what);
    }
    free(old);
    return rc;
}

int ws_net_write_resolv_conf_path(const char *path, const ws_ip_t *dns, size_t n, char *err, size_t err_cap) {
    ws_buf_t b;
    char eb[128];
    int fd, saved, rc = WS_OK;

    if (n == 0) {
        return WS_OK;
    }
    if (path == NULL) {
        return ws_err_set(err, err_cap, "resolv.conf: invalid argument");
    }
    ws_buf_init(&b, 0);
    if (ws_net_render_resolv_conf(dns, n, &b) != 0) {
        ws_buf_free(&b);
        return ws_err_set(err, err_cap, "render %s: invalid DNS server address", path);
    }
    /*
     * /etc/resolv.conf is a bind mount: truncating in place works, whereas
     * write-and-rename would fail across the mount. So the file is opened
     * without O_TRUNC, checked to be a regular file, and its contents are
     * saved before it is truncated: a failed write then puts them back
     * instead of leaving an empty or partial resolver configuration.
     */
    do {
        fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOCTTY | O_NONBLOCK, 0644);
    } while (fd < 0 && errno == EINTR);
    saved = errno;
    if (fd < 0 && saved == EACCES) {
        /* Writable but not readable: no snapshot is possible. */
        do {
            fd = open(path, O_WRONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        } while (fd < 0 && errno == EINTR);
    }
    if (fd < 0) {
        ws_buf_free(&b);
        return ws_err_set(err, err_cap, "open %s: %s", path, ws_strerror(saved, eb, sizeof eb));
    }
    rc = resolv_replace(fd, path, &b, err, err_cap);
    if (close(fd) != 0 && rc == WS_OK) {
        saved = errno;
        rc = ws_err_set(err, err_cap, "close %s: %s", path, ws_strerror(saved, eb, sizeof eb));
    }
    ws_buf_free(&b);
    return rc;
}

int ws_net_write_resolv_conf(const ws_ip_t *dns, size_t n, char *err, size_t err_cap) {
    return ws_net_write_resolv_conf_path(WS_RESOLV_CONF_PATH, dns, n, err, err_cap);
}

/* ================================================================== IPv6 */

static bool ipv6_disabled(void) {
    ws_buf_t b;
    const char *t;
    size_t n = 0;
    bool disabled = true; /* unreadable: no IPv6 */

    ws_buf_init(&b, 0);
    if (ws_read_file(IPV6_DISABLE_ALL, 64, &b, NULL, 0) == 0) {
        t = ws_trim_span(ws_buf_cstr(&b), b.len, &n);
        disabled = (n == 1 && t[0] == '1');
    }
    ws_buf_free(&b);
    return disabled;
}

bool ws_net_ipv6_available(void) { return !ipv6_disabled(); }

/* New interfaces inherit conf/default; try to enable IPv6 on wg0. Failure shows when the address is added. */
static void enable_ipv6_on_wg(void) {
    int fd;

    do {
        fd = open(IPV6_DISABLE_WG, O_WRONLY | O_TRUNC | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        (void)ws_write_all(fd, "0", 1);
        (void)close(fd);
    }
}

/* ============================================================== rtnetlink */

static void rt_begin(ws_nl_msg_t *m, uint8_t *buf, size_t cap, ws_nl_sock_t *rt, uint16_t type, uint16_t flags,
                     const void *hdr, size_t hdr_len) {
    ws_nl_msg_init(m, buf, cap);
    (void)ws_nl_msg_begin(m, type, flags, ws_nl_seq(rt));
    (void)ws_nl_msg_put_raw(m, hdr, hdr_len);
}

static int rt_send(ws_nl_sock_t *rt, ws_nl_msg_t *m, ws_nl_cb_t cb, void *arg, int *kerr, char *err,
                   size_t err_cap) {
    if (ws_nl_msg_end(m) != 0) {
        if (kerr != NULL) {
            *kerr = EMSGSIZE;
        }
        return ws_err_set(err, err_cap, "netlink: the request does not fit");
    }
    return ws_nl_request(rt, m, cb, arg, kerr, err, err_cap);
}

/* The bytes of an address for an attribute. */
static const uint8_t *ip_bytes(const ws_ip_t *ip, size_t *n) {
    if (ip->family == AF_INET) {
        *n = 4;
        return ip->addr.v4;
    }
    if (ip->family == AF_INET6) {
        *n = 16;
        return ip->addr.v6;
    }
    *n = 0;
    return NULL;
}

/* ip link add wg0 mtu <mtu> type wireguard */
static int rt_link_add_wg(ws_nl_sock_t *rt, int mtu, int *kerr, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    rt_begin(&m, buf, sizeof buf, rt, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &ifi,
             sizeof ifi);
    (void)WS_NL_PUT_LIT(&m, IFLA_IFNAME, WS_WG_IFNAME);
    if (mtu > 0) {
        (void)ws_nl_put_u32(&m, IFLA_MTU, (uint32_t)mtu);
    }
    (void)ws_nl_nest_begin(&m, IFLA_LINKINFO);
    (void)ws_nl_put_str(&m, IFLA_INFO_KIND, "wireguard");
    (void)ws_nl_nest_end(&m);
    return rt_send(rt, &m, NULL, NULL, kerr, err, err_cap);
}

typedef struct link_index_ctx {
    int index;
    bool found;
} link_index_ctx_t;

static int link_index_cb(const ws_nl_msg_view_t *v, void *arg) {
    link_index_ctx_t *ctx = arg;
    struct ifinfomsg ifi;

    if (v->type == RTM_NEWLINK && v->payload_len >= sizeof ifi) {
        memcpy(&ifi, v->payload, sizeof ifi);
        ctx->index = ifi.ifi_index;
        ctx->found = true;
    }
    return 0;
}

/* The interface index of a link, by name. */
static int rt_link_index(ws_nl_sock_t *rt, const char *name, int *index, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;
    link_index_ctx_t ctx = {0, false};

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    rt_begin(&m, buf, sizeof buf, rt, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &ifi, sizeof ifi);
    (void)ws_nl_put_strz(&m, IFLA_IFNAME, name);
    if (rt_send(rt, &m, link_index_cb, &ctx, NULL, err, err_cap) != 0) {
        return WS_ERR;
    }
    if (!ctx.found || ctx.index <= 0) {
        return ws_err_set(err, err_cap, "Link not found");
    }
    *index = ctx.index;
    return WS_OK;
}

static int rt_link_set_up(ws_nl_sock_t *rt, int index, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    ifi.ifi_index = index;
    ifi.ifi_flags = IFF_UP;
    ifi.ifi_change = IFF_UP;
    rt_begin(&m, buf, sizeof buf, rt, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &ifi, sizeof ifi);
    return rt_send(rt, &m, NULL, NULL, NULL, err, err_cap);
}

static int rt_link_del(ws_nl_sock_t *rt, int index, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct ifinfomsg ifi;

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    ifi.ifi_index = index;
    rt_begin(&m, buf, sizeof buf, rt, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, &ifi, sizeof ifi);
    return rt_send(rt, &m, NULL, NULL, NULL, err, err_cap);
}

/* ip addr add <ip>/32|128 dev wg0 nodad */
static int rt_addr_add(ws_nl_sock_t *rt, int index, const ws_ip_t *ip, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct ifaddrmsg ifa;
    const uint8_t *bytes;
    size_t n;

    bytes = ip_bytes(ip, &n);
    if (bytes == NULL) {
        return ws_err_set(err, err_cap, "invalid address");
    }
    memset(&ifa, 0, sizeof ifa);
    ifa.ifa_family = ip->family;
    ifa.ifa_prefixlen = (uint8_t)(n * 8);
    ifa.ifa_flags = IFA_F_NODAD;
    ifa.ifa_scope = RT_SCOPE_UNIVERSE;
    ifa.ifa_index = (uint32_t)index;
    rt_begin(&m, buf, sizeof buf, rt, RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &ifa,
             sizeof ifa);
    (void)ws_nl_put(&m, IFA_LOCAL, bytes, n);
    (void)ws_nl_put(&m, IFA_ADDRESS, bytes, n);
    /* IFA_FLAGS is the 32-bit form of ifa_flags and wins when both are present. */
    (void)ws_nl_put_u32(&m, IFA_FLAGS, IFA_F_NODAD);
    return rt_send(rt, &m, NULL, NULL, NULL, err, err_cap);
}

/* ip route replace <default> table 51820 dev wg0 scope link | unreachable <default> table 51820 */
static int rt_route_replace(ws_nl_sock_t *rt, const ws_route_spec_t *rs, int oif, char *err, size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct rtmsg r;
    const uint8_t *bytes;
    size_t n;

    bytes = ip_bytes(&rs->dst, &n);
    if (bytes == NULL) {
        return ws_err_set(err, err_cap, "invalid destination");
    }
    memset(&r, 0, sizeof r);
    r.rtm_family = rs->dst.family;
    r.rtm_dst_len = rs->prefix_len;
    r.rtm_table = RT_TABLE_UNSPEC; /* 51820 does not fit: RTA_TABLE carries it */
    r.rtm_protocol = RTPROT_BOOT;
    if (rs->unreachable) {
        r.rtm_type = RTN_UNREACHABLE;
        r.rtm_scope = RT_SCOPE_UNIVERSE;
    } else {
        r.rtm_type = RTN_UNICAST;
        r.rtm_scope = RT_SCOPE_LINK;
    }
    rt_begin(&m, buf, sizeof buf, rt, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &r,
             sizeof r);
    (void)ws_nl_put(&m, RTA_DST, bytes, n);
    (void)ws_nl_put_u32(&m, RTA_TABLE, WS_ROUTE_TABLE);
    if (!rs->unreachable) {
        (void)ws_nl_put_u32(&m, RTA_OIF, (uint32_t)oif);
    }
    return rt_send(rt, &m, NULL, NULL, NULL, err, err_cap);
}

/*
 * ip rule add [from <src>] [uidrange 65532-65532] priority <n> lookup <table>
 * ip rule add [from <src>] [uidrange 65532-65532] priority <n> prohibit
 *
 * action is FR_ACT_TO_TBL or FR_ACT_PROHIBIT; the latter has no table.
 */
static int rt_rule_add(ws_nl_sock_t *rt, const ws_rule_spec_t *rs, uint8_t action, int *kerr, char *err,
                       size_t err_cap) {
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct fib_rule_hdr h;
    const uint8_t *bytes = NULL;
    size_t n = 0;
    bool to_table = action == FR_ACT_TO_TBL;

    if (kerr != NULL) {
        *kerr = 0;
    }
    if (rs->priority < 0 || rs->table < 0 || (rs->family != 4 && rs->family != 6) ||
        (!to_table && action != FR_ACT_PROHIBIT)) {
        if (kerr != NULL) {
            *kerr = EINVAL;
        }
        return ws_err_set(err, err_cap, "invalid rule");
    }
    memset(&h, 0, sizeof h);
    h.family = rs->family == 6 ? AF_INET6 : AF_INET;
    h.action = action;
    h.table = (to_table && rs->table < 256) ? (uint8_t)rs->table : RT_TABLE_UNSPEC;
    if (rs->has_src) {
        bytes = ip_bytes(&rs->src, &n);
        if (bytes == NULL || rs->src.family != h.family || rs->src_prefix_len > n * 8) {
            if (kerr != NULL) {
                *kerr = EINVAL;
            }
            return ws_err_set(err, err_cap, "invalid source prefix");
        }
        h.src_len = rs->src_prefix_len;
    }
    rt_begin(&m, buf, sizeof buf, rt, RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &h,
             sizeof h);
    if (rs->has_src) {
        (void)ws_nl_put(&m, FRA_SRC, bytes, n);
    }
    (void)ws_nl_put_u32(&m, FRA_PRIORITY, (uint32_t)rs->priority);
    if (to_table && rs->table >= 256) {
        (void)ws_nl_put_u32(&m, FRA_TABLE, (uint32_t)rs->table);
    }
    if (rs->uid) {
        struct fib_rule_uid_range range;

        range.start = WS_HEV_UID;
        range.end = WS_HEV_UID;
        (void)ws_nl_put(&m, FRA_UID_RANGE, &range, sizeof range);
    }
    return rt_send(rt, &m, NULL, NULL, kerr, err, err_cap);
}

/*
 * Adds a rule that may be there already. The request carries NLM_F_EXCL,
 * and the kernel then compares every field: EEXIST means this very rule is
 * installed, which is what was asked for. So a rebuild that kept a rule in
 * place never ends up with two of it. On failure *kerr_out (when given) is
 * the kernel's errno.
 */
static int rt_rule_ensure(ws_nl_sock_t *rt, const ws_rule_spec_t *rs, uint8_t action, int *kerr_out, char *err,
                          size_t err_cap) {
    int kerr = 0;

    if (rt_rule_add(rt, rs, action, &kerr, err, err_cap) == 0) {
        return WS_OK;
    }
    if (kerr == EEXIST) {
        if (err != NULL && err_cap > 0) {
            err[0] = '\0';
        }
        return WS_OK;
    }
    if (kerr_out != NULL) {
        *kerr_out = kerr;
    }
    return WS_ERR;
}

bool ws_net_errno_means_no_ipv6(int kerr) {
    return kerr == EAFNOSUPPORT || kerr == EOPNOTSUPP || kerr == ENOPROTOOPT || kerr == EPROTONOSUPPORT;
}

bool ws_net_socket_errno_means_no_ipv6(int serr) { return serr == EAFNOSUPPORT || serr == EPROTONOSUPPORT; }

bool ws_net_ipv6_absent(int kerr) {
    int fd, serr;

    if (!ws_net_errno_means_no_ipv6(kerr)) {
        return false;
    }
    /*
     * Independent probe: with IPv6 enabled but no IPV6_MULTIPLE_TABLES the
     * rule add fails the same way, yet AF_INET6 sockets work and the guard
     * is needed. Any probe outcome other than "no IPv6" fails closed.
     */
    fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        (void)close(fd);
        return false;
    }
    serr = errno;
    return ws_net_socket_errno_means_no_ipv6(serr);
}

/* ------------------------------------------------------------------ dumps */

/*
 * A dump is first copied into a ws_buf_t as [u32 length][payload] records
 * and parsed afterwards: the requests that act on it (deleting a rule)
 * need the socket, which is busy until the dump has ended.
 */
typedef struct dump_ctx {
    ws_buf_t *out;
    uint16_t type;
} dump_ctx_t;

static int dump_cb(const ws_nl_msg_view_t *v, void *arg) {
    dump_ctx_t *ctx = arg;
    uint32_t len;

    if (v->type != ctx->type) {
        return 0;
    }
    if (v->payload_len > UINT32_MAX) {
        return -1;
    }
    len = (uint32_t)v->payload_len;
    if (ws_buf_append(ctx->out, &len, sizeof len) != 0 || ws_buf_append(ctx->out, v->payload, len) != 0) {
        return -1;
    }
    return 0;
}

/* The dump was interrupted and is read again: the records of the abandoned attempt go. */
static void dump_restart(void *arg) {
    dump_ctx_t *ctx = arg;

    ws_buf_reset(ctx->out);
}

/*
 * On success out holds one consistent view of the table. On failure -
 * which includes a dump that was interrupted every time it was tried -
 * out is empty: the callers delete and report what they find in it, and a
 * partial view must not be mistaken for the whole.
 */
static int rt_dump(ws_nl_sock_t *rt, uint16_t req_type, uint16_t reply_type, const void *hdr, size_t hdr_len,
                   ws_buf_t *out, char *err, size_t err_cap) {
    uint8_t buf[64];
    ws_nl_msg_t m;
    dump_ctx_t ctx;
    int rc;

    ctx.out = out;
    ctx.type = reply_type;
    ws_buf_reset(out);
    rt_begin(&m, buf, sizeof buf, rt, req_type, NLM_F_REQUEST | NLM_F_DUMP, hdr, hdr_len);
    if (ws_nl_msg_end(&m) != 0) {
        return ws_err_set(err, err_cap, "netlink: the request does not fit");
    }
    rc = ws_nl_dump_stream(rt, &m, dump_cb, dump_restart, &ctx, NULL, err, err_cap);
    if (rc != 0) {
        ws_buf_reset(out);
    }
    return rc;
}

static bool rec_next(const ws_buf_t *b, size_t *off, const uint8_t **payload, size_t *len) {
    uint32_t n;

    if (b->data == NULL || *off > b->len || b->len - *off < sizeof n) {
        return false;
    }
    memcpy(&n, b->data + *off, sizeof n);
    if (n > b->len - *off - sizeof n) {
        return false;
    }
    *payload = (const uint8_t *)b->data + *off + sizeof n;
    *len = n;
    *off += sizeof n + n;
    return true;
}

static int dump_links(ws_nl_sock_t *rt, ws_buf_t *out, char *err, size_t err_cap) {
    struct ifinfomsg ifi;

    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    return rt_dump(rt, RTM_GETLINK, RTM_NEWLINK, &ifi, sizeof ifi, out, err, err_cap);
}

static int dump_addrs(ws_nl_sock_t *rt, ws_buf_t *out, char *err, size_t err_cap) {
    struct ifaddrmsg ifa;

    memset(&ifa, 0, sizeof ifa);
    ifa.ifa_family = AF_UNSPEC;
    return rt_dump(rt, RTM_GETADDR, RTM_NEWADDR, &ifa, sizeof ifa, out, err, err_cap);
}

static int dump_rules(ws_nl_sock_t *rt, uint8_t family, ws_buf_t *out, char *err, size_t err_cap) {
    struct fib_rule_hdr h;

    memset(&h, 0, sizeof h);
    h.family = family;
    return rt_dump(rt, RTM_GETRULE, RTM_NEWRULE, &h, sizeof h, out, err, err_cap);
}

static int dump_routes(ws_nl_sock_t *rt, uint8_t family, ws_buf_t *out, char *err, size_t err_cap) {
    struct rtmsg r;

    memset(&r, 0, sizeof r);
    r.rtm_family = family;
    return rt_dump(rt, RTM_GETROUTE, RTM_NEWROUTE, &r, sizeof r, out, err, err_cap);
}

/* ---------------------------------------------------------------- parsers */

typedef struct link_info {
    int index;
    char name[IFNAMSIZ];
    uint32_t mtu;
    uint8_t operstate;
    char kind[LINK_KIND_MAX]; /* IFLA_INFO_KIND; "" for a hardware device */
} link_info_t;

static bool parse_link(const uint8_t *p, size_t len, link_info_t *out) {
    struct ifinfomsg ifi;
    ws_nl_attr_t a, info;
    size_t off = 0, ioff;
    int rc;

    memset(out, 0, sizeof *out);
    if (len < sizeof ifi) {
        return false;
    }
    memcpy(&ifi, p, sizeof ifi);
    out->index = ifi.ifi_index;
    while ((rc = ws_nl_attr_next(p + sizeof ifi, len - sizeof ifi, &off, &a)) == 1) {
        switch (a.type) {
        case IFLA_IFNAME:
            (void)ws_nl_attr_str(&a, out->name, sizeof out->name);
            break;
        case IFLA_MTU:
            (void)ws_nl_attr_u32(&a, &out->mtu);
            break;
        case IFLA_OPERSTATE:
            (void)ws_nl_attr_u8(&a, &out->operstate);
            break;
        case IFLA_LINKINFO:
            ioff = 0;
            while (ws_nl_attr_next(a.data, a.len, &ioff, &info) == 1) {
                if (info.type == IFLA_INFO_KIND) {
                    (void)ws_nl_attr_str(&info, out->kind, sizeof out->kind);
                }
            }
            break;
        default:
            break;
        }
    }
    return rc == 0;
}

typedef struct addr_info {
    uint32_t index;
    uint8_t ip[16];
    size_t n; /* 4 or 16 */
    unsigned prefix_len;
} addr_info_t;

/*
 * Picks the address the way vishvananda/netlink does: IPv4 sends IFA_LOCAL
 * and IFA_ADDRESS, the latter being the peer when they differ; IPv6 sends
 * the address as IFA_ADDRESS and IFA_LOCAL only for point-to-point links.
 * With a peer, the prefix belongs to the peer and the local address is a
 * host address.
 */
static bool parse_addr(const uint8_t *p, size_t len, addr_info_t *out) {
    struct ifaddrmsg ifa;
    ws_nl_attr_t a;
    const uint8_t *local = NULL, *address = NULL;
    size_t off = 0, local_n = 0, address_n = 0;
    int rc;

    memset(out, 0, sizeof *out);
    if (len < sizeof ifa) {
        return false;
    }
    memcpy(&ifa, p, sizeof ifa);
    while ((rc = ws_nl_attr_next(p + sizeof ifa, len - sizeof ifa, &off, &a)) == 1) {
        if (a.type == IFA_ADDRESS) {
            address = a.data;
            address_n = a.len;
        } else if (a.type == IFA_LOCAL) {
            local = a.data;
            local_n = a.len;
        }
    }
    if (rc != 0) {
        return false;
    }
    out->index = ifa.ifa_index;
    if (local != NULL &&
        !(ifa.ifa_family == AF_INET && address != NULL && local_n == address_n &&
          memcmp(local, address, local_n) == 0)) {
        if (local_n != 4 && local_n != 16) {
            return false;
        }
        memcpy(out->ip, local, local_n);
        out->n = local_n;
        out->prefix_len = (unsigned)(local_n * 8);
        return true;
    }
    if (address == NULL || (address_n != 4 && address_n != 16)) {
        return false;
    }
    memcpy(out->ip, address, address_n);
    out->n = address_n;
    out->prefix_len = ifa.ifa_prefixlen;
    return true;
}

typedef struct rule_info {
    struct fib_rule_hdr hdr;
    const uint8_t *attrs;
    size_t attrs_len;
    uint32_t table;
    uint32_t priority; /* the kernel omits FRA_PRIORITY for priority 0 */
    bool has_src;
    uint8_t src[16];
    size_t src_n; /* 4 or 16; 0 for a length Go could not print */
    bool has_uid;
    uint32_t uid_start;
    uint32_t uid_end;
} rule_info_t;

static bool parse_rule(const uint8_t *p, size_t len, rule_info_t *out) {
    ws_nl_attr_t a;
    size_t off = 0;
    int rc;

    memset(out, 0, sizeof *out);
    if (len < sizeof out->hdr) {
        return false;
    }
    memcpy(&out->hdr, p, sizeof out->hdr);
    out->attrs = p + sizeof out->hdr;
    out->attrs_len = len - sizeof out->hdr;
    out->table = out->hdr.table;
    while ((rc = ws_nl_attr_next(out->attrs, out->attrs_len, &off, &a)) == 1) {
        switch (a.type) {
        case FRA_TABLE:
            (void)ws_nl_attr_u32(&a, &out->table);
            break;
        case FRA_PRIORITY:
            (void)ws_nl_attr_u32(&a, &out->priority);
            break;
        case FRA_SRC:
            out->has_src = true;
            if (a.len == 4 || a.len == 16) {
                memcpy(out->src, a.data, a.len);
                out->src_n = a.len;
            }
            break;
        case FRA_UID_RANGE:
            if (a.len >= sizeof(struct fib_rule_uid_range)) {
                struct fib_rule_uid_range range;

                memcpy(&range, a.data, sizeof range);
                out->has_uid = true;
                out->uid_start = range.start;
                out->uid_end = range.end;
            }
            break;
        default:
            break;
        }
    }
    return rc == 0;
}

typedef struct route_info {
    struct rtmsg hdr;
    const uint8_t *attrs;
    size_t attrs_len;
    uint32_t table;
    bool has_dst;
    uint8_t dst[16];
    size_t dst_n;
    uint32_t oif;
    uint8_t gw[16];
    size_t gw_n; /* 0 = no gateway */
} route_info_t;

static bool parse_route(const uint8_t *p, size_t len, route_info_t *out) {
    ws_nl_attr_t a;
    size_t off = 0;
    int rc;

    memset(out, 0, sizeof *out);
    if (len < sizeof out->hdr) {
        return false;
    }
    memcpy(&out->hdr, p, sizeof out->hdr);
    out->attrs = p + sizeof out->hdr;
    out->attrs_len = len - sizeof out->hdr;
    out->table = out->hdr.rtm_table;
    while ((rc = ws_nl_attr_next(out->attrs, out->attrs_len, &off, &a)) == 1) {
        switch (a.type) {
        case RTA_TABLE:
            (void)ws_nl_attr_u32(&a, &out->table);
            break;
        case RTA_DST:
            if (a.len == 4 || a.len == 16) {
                memcpy(out->dst, a.data, a.len);
                out->dst_n = a.len;
                out->has_dst = true;
            }
            break;
        case RTA_OIF:
            (void)ws_nl_attr_u32(&a, &out->oif);
            break;
        case RTA_GATEWAY:
            if (a.len == 4 || a.len == 16) {
                memcpy(out->gw, a.data, a.len);
                out->gw_n = a.len;
            }
            break;
        default:
            break;
        }
    }
    return rc == 0;
}

/* Whether a dumped route is one the Go version's RouteListFiltered returned for the table. */
static bool route_in_table(const route_info_t *r, uint8_t family, uint32_t table) {
    return r->hdr.rtm_family == family && (r->hdr.rtm_flags & RTM_F_CLONED) == 0 && r->table == table;
}

/* --------------------------------------------------------------- teardown */

static bool attr_kept(uint16_t type, const uint16_t *keep, size_t n) {
    size_t i;

    for (i = 0; i < n; i++) {
        if (keep[i] == type) {
            return true;
        }
    }
    return false;
}

/* Copies the attributes of a dumped object that identify it for the delete request. */
static void copy_attrs(ws_nl_msg_t *m, const uint8_t *attrs, size_t len, const uint16_t *keep, size_t n) {
    ws_nl_attr_t a;
    size_t off = 0;

    while (ws_nl_attr_next(attrs, len, &off, &a) == 1) {
        if (attr_kept(a.type, keep, n)) {
            (void)ws_nl_put(m, a.type, a.data, a.len);
        }
    }
}

static void rt_rule_del(ws_nl_sock_t *rt, const rule_info_t *r) {
    static const uint16_t keep[] = {FRA_DST,       FRA_SRC,     FRA_IIFNAME,     FRA_OIFNAME,
                                    FRA_PRIORITY,  FRA_FWMARK,  FRA_FWMASK,      FRA_TABLE,
                                    FRA_UID_RANGE, FRA_IP_PROTO, FRA_SPORT_RANGE, FRA_DPORT_RANGE};
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct fib_rule_hdr h;

    memset(&h, 0, sizeof h);
    h.family = r->hdr.family;
    h.dst_len = r->hdr.dst_len;
    h.src_len = r->hdr.src_len;
    h.tos = r->hdr.tos;
    h.table = r->hdr.table;
    h.action = r->hdr.action;
    h.flags = r->hdr.flags & FIB_RULE_INVERT;
    rt_begin(&m, buf, sizeof buf, rt, RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, &h, sizeof h);
    copy_attrs(&m, r->attrs, r->attrs_len, keep, sizeof keep / sizeof keep[0]);
    (void)rt_send(rt, &m, NULL, NULL, NULL, NULL, 0);
}

static void rt_route_del(ws_nl_sock_t *rt, const route_info_t *r) {
    static const uint16_t keep[] = {RTA_DST, RTA_OIF, RTA_GATEWAY, RTA_PRIORITY, RTA_TABLE};
    uint8_t buf[RT_MSG_CAP];
    ws_nl_msg_t m;
    struct rtmsg h;

    memset(&h, 0, sizeof h);
    h.rtm_family = r->hdr.rtm_family;
    h.rtm_dst_len = r->hdr.rtm_dst_len;
    h.rtm_tos = r->hdr.rtm_tos;
    h.rtm_table = r->hdr.rtm_table;
    h.rtm_protocol = r->hdr.rtm_protocol;
    h.rtm_scope = r->hdr.rtm_scope;
    h.rtm_type = r->hdr.rtm_type;
    rt_begin(&m, buf, sizeof buf, rt, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, &h, sizeof h);
    copy_attrs(&m, r->attrs, r->attrs_len, keep, sizeof keep / sizeof keep[0]);
    (void)rt_send(rt, &m, NULL, NULL, NULL, NULL, 0);
}

/* Which of our rules delete_rules() removes. */
#define RULES_TUNNEL 1U /* everything that looks up table 51820: the uid rules at WS_PRIO_UID */
#define RULES_FROM 2U   /* the "from <address> lookup main" rules at WS_PRIO_FROM */
#define RULES_GUARD 4U  /* the fail-closed rules at WS_PRIO_GUARD */

static bool rule_is_tunnel(const rule_info_t *r) { return r->table == WS_ROUTE_TABLE; }

static bool rule_is_from(const rule_info_t *r) {
    return r->priority == WS_PRIO_FROM && r->table == WS_ROUTE_TABLE_MAIN && r->has_src;
}

static bool rule_is_guard(const rule_info_t *r) {
    return r->priority == WS_PRIO_GUARD && r->hdr.action == FR_ACT_PROHIBIT && r->has_uid &&
           r->uid_start == (uint32_t)WS_HEV_UID && r->uid_end == (uint32_t)WS_HEV_UID;
}

/* Whether a dumped "from" rule is one of the planned ones. */
static bool rule_in_plan(const rule_info_t *r, const ws_rule_spec_t *plan, size_t count) {
    size_t i;

    for (i = 0; i < count; i++) {
        const ws_rule_spec_t *rs = &plan[i];
        const uint8_t *bytes;
        size_t n;

        if (!rs->has_src || rs->uid || r->hdr.family != (rs->family == 6 ? AF_INET6 : AF_INET) ||
            r->hdr.src_len != rs->src_prefix_len) {
            continue;
        }
        bytes = ip_bytes(&rs->src, &n);
        if (bytes != NULL && n == r->src_n && memcmp(bytes, r->src, n) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Removes the kinds of rules selected by what (RULES_*). The "from" rules
 * listed in keep stay: a rebuild leaves those of addresses that are still
 * local in place, so replies to SOCKS clients keep their route throughout.
 */
/* The address families whose rules and routes the tunnel owns. */
static const uint8_t rt_families[] = {AF_INET, AF_INET6};

static void delete_rules(ws_nl_sock_t *rt, unsigned what, const ws_rule_spec_t *keep, size_t n_keep) {
    size_t f;

    for (f = 0; f < sizeof rt_families; f++) {
        ws_buf_t recs;
        const uint8_t *p;
        size_t off = 0, len;

        ws_buf_init(&recs, DUMP_MAX_BYTES);
        if (dump_rules(rt, rt_families[f], &recs, NULL, 0) == 0) {
            while (rec_next(&recs, &off, &p, &len)) {
                rule_info_t r;

                if (!parse_rule(p, len, &r)) {
                    continue;
                }
                if (((what & RULES_TUNNEL) != 0 && rule_is_tunnel(&r)) ||
                    ((what & RULES_FROM) != 0 && rule_is_from(&r) && !rule_in_plan(&r, keep, n_keep)) ||
                    ((what & RULES_GUARD) != 0 && rule_is_guard(&r))) {
                    rt_rule_del(rt, &r);
                }
            }
        }
        ws_buf_free(&recs);
    }
}

static void delete_routes(ws_nl_sock_t *rt) {
    size_t f;

    for (f = 0; f < sizeof rt_families; f++) {
        ws_buf_t recs;
        const uint8_t *p;
        size_t off = 0, len;

        ws_buf_init(&recs, DUMP_MAX_BYTES);
        if (dump_routes(rt, rt_families[f], &recs, NULL, 0) == 0) {
            while (rec_next(&recs, &off, &p, &len)) {
                route_info_t r;

                if (parse_route(p, len, &r) && route_in_table(&r, rt_families[f], WS_ROUTE_TABLE)) {
                    rt_route_del(rt, &r);
                }
            }
        }
        ws_buf_free(&recs);
    }
}

/*
 * Removes the tunnel: the nftables table, the rules selected by rules
 * (the "from" rules in keep stay), the routes of table 51820 and wg0. The
 * fail-closed rules are not touched here.
 */
static void teardown_tunnel(ws_net_t *n, unsigned rules, const ws_rule_spec_t *keep, size_t n_keep) {
    int index = 0;

    (void)ws_nft_delete(NULL, 0);
    delete_rules(&n->rt, rules & ~RULES_GUARD, keep, n_keep);
    delete_routes(&n->rt);
    if (rt_link_index(&n->rt, WS_WG_IFNAME, &index, NULL, 0) == 0) {
        (void)rt_link_del(&n->rt, index, NULL, 0);
    }
}

/* Everything, the fail-closed rules last: until then the SOCKS server's uid has no way around the tunnel. */
static void teardown_locked(ws_net_t *n) {
    teardown_tunnel(n, RULES_TUNNEL | RULES_FROM, NULL, 0);
    delete_rules(&n->rt, RULES_GUARD, NULL, 0);
}

/* ================================================================ manager */

int ws_net_init(ws_net_t **out, char *err, size_t err_cap) {
    ws_net_t *n;

    if (out == NULL) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    *out = NULL;
    n = calloc(1, sizeof *n);
    if (n == NULL) {
        return ws_err_set(err, err_cap, "netsetup: out of memory");
    }
    n->rt.fd = -1;
    n->genl.fd = -1;
    if (pthread_mutex_init(&n->mu, NULL) != 0) {
        free(n);
        return ws_err_set(err, err_cap, "netsetup: cannot create the lock");
    }
    if (ws_nl_open(&n->rt, NETLINK_ROUTE, err, err_cap) != 0) {
        (void)ws_err_prefix(err, err_cap, "rtnetlink");
        goto fail;
    }
    if (ws_nl_open(&n->genl, NETLINK_GENERIC, err, err_cap) != 0) {
        (void)ws_err_prefix(err, err_cap, "wgctrl");
        goto fail;
    }
    /*
     * Asking for the family makes the kernel load the wireguard module
     * when it can. It is asked again once wg0 exists, so a failure here
     * says nothing yet.
     */
    n->wg_family_resolved = ws_wg_resolve_family(&n->genl, &n->wg_family, NULL, 0) == 0;
    atomic_store(&n->phase, WS_NET_EMPTY);
    *out = n;
    return WS_OK;

fail:
    ws_nl_close(&n->genl);
    ws_nl_close(&n->rt);
    (void)pthread_mutex_destroy(&n->mu);
    free(n);
    return WS_ERR;
}

void ws_net_close(ws_net_t *n) {
    if (n == NULL) {
        return;
    }
    ws_nl_close(&n->genl);
    ws_nl_close(&n->rt);
    (void)pthread_mutex_destroy(&n->mu);
    ws_zeroize(n, sizeof *n);
    free(n);
}

/* ======================================================== phase machine */

ws_net_phase_t ws_net_phase_next(ws_net_phase_t from, ws_net_event_t ev) {
    switch (from) {
    case WS_NET_EMPTY:
    case WS_NET_GUARDED:
    case WS_NET_READY:
    case WS_NET_FAILED_CLOSED:
        break;
    default:
        /* Unknown phase: only a teardown brings it back to a known state. */
        return ev == WS_NET_EV_TEARDOWN ? WS_NET_EMPTY : WS_NET_FAILED_CLOSED;
    }
    switch (ev) {
    case WS_NET_EV_APPLY_BEGIN:
        /* A guard installed by an earlier apply is still there: rules are only removed by teardown. */
        return from == WS_NET_EMPTY ? WS_NET_EMPTY : WS_NET_GUARDED;
    case WS_NET_EV_GUARD_UP:
        return WS_NET_GUARDED;
    case WS_NET_EV_CONFIGURED:
        /* Only a guarded rebuild (apply) or a ready tunnel (set_endpoint) can become ready. */
        return (from == WS_NET_GUARDED || from == WS_NET_READY) ? WS_NET_READY : WS_NET_FAILED_CLOSED;
    case WS_NET_EV_FAILED:
        /* Without a guard there is nothing that blocks: say so instead of claiming "closed". */
        return from == WS_NET_EMPTY ? WS_NET_EMPTY : WS_NET_FAILED_CLOSED;
    case WS_NET_EV_TEARDOWN:
        return WS_NET_EMPTY;
    }
    return WS_NET_FAILED_CLOSED; /* unknown event */
}

const char *ws_net_phase_name(ws_net_phase_t phase) {
    switch (phase) {
    case WS_NET_EMPTY:
        return "empty";
    case WS_NET_GUARDED:
        return "guarded";
    case WS_NET_READY:
        return "ready";
    case WS_NET_FAILED_CLOSED:
        return "failed-closed";
    }
    return "unknown";
}

/*
 * The only place that changes n->phase (called with n->mu held). cur is the
 * set of parameters now in effect when the new phase is WS_NET_READY; in
 * every other phase the stored copy is wiped, so ws_net_current() and
 * ws_net_set_endpoint() can never work from a tunnel that is gone.
 */
static void net_transition(ws_net_t *n, ws_net_event_t ev, const ws_net_params_t *cur) {
    ws_net_phase_t next = ws_net_phase_next(atomic_load(&n->phase), ev);

    if (next == WS_NET_READY && cur == NULL) {
        next = WS_NET_FAILED_CLOSED; /* "ready" without parameters cannot be served */
    }
    if (next == WS_NET_READY) {
        if (cur != &n->cur) {
            n->cur = *cur;
        }
    } else {
        ws_zeroize(&n->cur, sizeof n->cur);
    }
    atomic_store(&n->phase, next);
}

/* Resolves the WireGuard generic netlink family once per wg0 incarnation. */
static int ensure_wg_family(ws_net_t *n, char *err, size_t err_cap) {
    if (!n->wg_family_resolved) {
        if (ws_wg_resolve_family(&n->genl, &n->wg_family, err, err_cap) != 0) {
            return WS_ERR;
        }
        n->wg_family_resolved = true;
    }
    return WS_OK;
}

ws_net_phase_t ws_net_phase(const ws_net_t *n) {
    return n != NULL ? atomic_load(&n->phase) : WS_NET_EMPTY;
}

const ws_net_params_t *ws_net_current(const ws_net_t *n) {
    return (n != NULL && atomic_load(&n->phase) == WS_NET_READY) ? &n->cur : NULL;
}

static int setup_routes(ws_net_t *n, int index, const ws_net_params_t *p, char *err, size_t err_cap) {
    ws_route_spec_t plan[2];
    size_t i;

    ws_net_route_plan(p, plan);
    for (i = 0; i < 2; i++) {
        if (rt_route_replace(&n->rt, &plan[i], index, err, err_cap) != 0) {
            return ws_err_prefix(err, err_cap, "route %s/%u table %d", i == 0 ? "0.0.0.0" : "::",
                                 (unsigned)plan[i].prefix_len, WS_ROUTE_TABLE);
        }
    }
    return WS_OK;
}

/* "rule {Priority:90 Family:4 Src:172.17.0.2/32 UID:false Table:254}", Go's %+v of a ruleSpec. */
static int rule_error(const ws_rule_spec_t *rs, char *err, size_t err_cap) {
    char src[WS_IP_STR_MAX + 8];
    const uint8_t *bytes;
    size_t n;

    (void)ws_str_copy(src, sizeof src, "invalid Prefix");
    if (rs->has_src && (bytes = ip_bytes(&rs->src, &n)) != NULL) {
        ws_net_format_ipnet(bytes, n, rs->src_prefix_len, src, sizeof src);
    }
    return ws_err_prefix(err, err_cap, "rule {Priority:%d Family:%d Src:%s UID:%s Table:%d}", rs->priority,
                         rs->family, src, ws_bool_str(rs->uid), rs->table);
}

/*
 * The fail-closed rules (WS_PRIO_GUARD), for both families. They are
 * installed before anything is removed and stay until ws_net_teardown().
 */
static int setup_guard(ws_net_t *n, char *err, size_t err_cap) {
    int family;

    for (family = 4; family <= 6; family += 2) {
        ws_rule_spec_t rs;
        int kerr = 0;

        memset(&rs, 0, sizeof rs);
        rs.priority = WS_PRIO_GUARD;
        rs.family = family;
        rs.uid = true;
        if (rt_rule_ensure(&n->rt, &rs, FR_ACT_PROHIBIT, &kerr, err, err_cap) != 0) {
            /*
             * Fail closed: only an error that proves the kernel cannot route
             * IPv6 lets the guard go. The disable_ipv6 sysctl does not prove
             * it (it can read 1 on a namespace whose interfaces still have
             * IPv6 addresses), and neither does an unreadable sysctl.
             */
            if (family == 6 && ws_net_ipv6_absent(kerr)) {
                if (err != NULL && err_cap > 0) {
                    err[0] = '\0';
                }
                continue;
            }
            return ws_err_prefix(err, err_cap, "fail-closed rule {Priority:%d Family:%d UID:true prohibit}",
                                 WS_PRIO_GUARD, family);
        }
    }
    return WS_OK;
}

/* The planned rules of one kind: the uid rules (uid) or the "from" rules (!uid). */
static int setup_rules(ws_net_t *n, const ws_rule_spec_t *plan, size_t count, bool uid, char *err,
                       size_t err_cap) {
    size_t i;

    for (i = 0; i < count; i++) {
        int kerr = 0;

        if (plan[i].uid != uid) {
            continue;
        }
        if (rt_rule_ensure(&n->rt, &plan[i], FR_ACT_TO_TBL, &kerr, err, err_cap) != 0) {
            if (plan[i].family == 6 && ws_net_ipv6_absent(kerr)) {
                if (err != NULL && err_cap > 0) {
                    err[0] = '\0';
                }
                continue; /* the kernel has no IPv6: nothing to route or protect */
            }
            return rule_error(&plan[i], err, err_cap);
        }
    }
    return WS_OK;
}

static int configure_wg(ws_net_t *n, const ws_net_params_t *p, char *err, size_t err_cap) {
    if (ensure_wg_family(n, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "configure %s", WS_WG_IFNAME);
    }
    if (ws_wg_configure(&n->genl, n->wg_family, p, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "configure %s", WS_WG_IFNAME);
    }
    return WS_OK;
}

/*
 * Builds wg0, its routes, the uid rules and the nftables rules. The guard and
 * the "from" rules are in place already; the old tunnel is gone.
 */
static int build_tunnel(ws_net_t *n, ws_net_params_t *p, const ws_rule_spec_t *plan, size_t count, char *err,
                        size_t err_cap) {
    char text[WS_IP_STR_MAX], werr[WS_ERR_MAX];
    int index = 0, kerr = 0;

    if (rt_link_add_wg(&n->rt, p->mtu, &kerr, err, err_cap) != 0) {
        if (kerr == EOPNOTSUPP || kerr == ENODEV) {
            return ws_err_prefix(err, err_cap,
                                 "create %s: kernel WireGuard unavailable (load the wireguard module on the host)",
                                 WS_WG_IFNAME);
        }
        return ws_err_prefix(err, err_cap, "create %s", WS_WG_IFNAME);
    }
    if (rt_link_index(&n->rt, WS_WG_IFNAME, &index, err, err_cap) != 0) {
        return WS_ERR;
    }

    /* The module may have been loaded only now, or reloaded since the last apply. */
    n->wg_family_resolved = false;
    if (configure_wg(n, p, err, err_cap) != 0) {
        return WS_ERR;
    }

    if (ws_ip_is_valid(&p->addr_v4)) {
        if (rt_addr_add(&n->rt, index, &p->addr_v4, err, err_cap) != 0) {
            (void)ws_ip_format(&p->addr_v4, text, sizeof text);
            return ws_err_prefix(err, err_cap, "add %s", text);
        }
    }
    if (ws_ip_is_valid(&p->addr_v6) && p->egress_v6) {
        enable_ipv6_on_wg();
        werr[0] = '\0';
        if (rt_addr_add(&n->rt, index, &p->addr_v6, werr, sizeof werr) != 0) {
            ws_warn("cannot add IPv6 address to wg0, IPv6 egress disabled (set sysctl "
                    "net.ipv6.conf.default.disable_ipv6=0)",
                    "err=%s", werr);
            p->egress_v6 = false;
        }
    }
    if (rt_link_set_up(&n->rt, index, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "link up");
    }

    /* The routes first: the uid rule then never points at an empty table. */
    if (setup_routes(n, index, p, err, err_cap) != 0 || setup_rules(n, plan, count, true, err, err_cap) != 0) {
        return WS_ERR;
    }
    if (ws_nft_apply(&p->endpoint, p->has_reserved, p->reserved, err, err_cap) != 0) {
        return WS_ERR;
    }
    /*
     * Without its resolv.conf the SOCKS server's DNS goes to the previous
     * resolver, which may be a local forwarder outside the uid routing: a
     * failure here fails the apply instead of letting DNS bypass WARP.
     */
    if (ws_net_write_resolv_conf(p->dns, p->dns_count, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "resolv.conf");
    }
    return WS_OK;
}

/*
 * p is the caller's private copy: egress_v6 is cleared in it when IPv6 turns out to be unusable.
 *
 * The SOCKS server may be running (a rebuild), and whatever it sends must
 * leave through wg0 or not at all. So before the old tunnel goes:
 *
 *   1. the fail-closed rules are (still) in place. From here on its uid
 *      cannot reach the main table, whatever happens to the uid rule,
 *      table 51820 or wg0 - also when this function fails halfway;
 *   2. the "from <address> lookup main" rules of the new plan are in
 *      place, so replies to SOCKS clients keep their route while the rest
 *      is rebuilt. They sort before the fail-closed rule.
 *
 * Only then the tunnel is removed (with the "from" rules of addresses
 * that are no longer local) and built again. Nothing here removes the
 * fail-closed rules; ws_net_teardown() does.
 *
 * *mutated says whether the old tunnel was touched. A failure before that
 * leaves it exactly as it was (the guard and "from" rules are only added).
 * A failure after it removes whatever was built of the new tunnel - the uid
 * rules at WS_PRIO_UID, the routes of table 51820 and wg0 - so a half
 * configured tunnel (say, nftables failed after the uid rules went in)
 * cannot carry traffic: the guard then answers for the uid.
 */
static int rebuild_locked(ws_net_t *n, ws_net_params_t *p, const ws_rule_spec_t *plan, size_t count,
                          bool *mutated, char *err, size_t err_cap) {
    int rc;

    *mutated = false;
    if (setup_guard(n, err, err_cap) != 0) {
        return WS_ERR; /* nothing was removed yet */
    }
    if (atomic_load(&n->phase) != WS_NET_READY) {
        net_transition(n, WS_NET_EV_GUARD_UP, NULL); /* a READY tunnel stays READY until it is touched */
    }
    if (setup_rules(n, plan, count, false, err, err_cap) != 0) {
        return WS_ERR; /* nothing was removed yet */
    }
    *mutated = true;
    net_transition(n, WS_NET_EV_GUARD_UP, NULL); /* from here on the old tunnel and its parameters are gone */
    teardown_tunnel(n, RULES_TUNNEL | RULES_FROM, plan, count);

    rc = build_tunnel(n, p, plan, count, err, err_cap);
    if (rc != WS_OK) {
        /* Close the data path: no uid rule, no table-51820 route, no wg0. The guard and the replies stay. */
        teardown_tunnel(n, RULES_TUNNEL, plan, count);
    }
    return rc;
}

int ws_net_apply(ws_net_t *n, const ws_net_params_t *p, char *err, size_t err_cap) {
    ws_net_params_t cur;
    ws_rule_spec_t *plan = NULL;
    size_t count = 0;
    bool mutated = false;
    int rc;

    if (n == NULL || p == NULL) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    if (p->local_count > WS_NET_MAX_LOCAL_ADDRS || p->dns_count > WS_NET_MAX_DNS) {
        return ws_err_set(err, err_cap, "netsetup: too many addresses");
    }
    /*
     * Planned before the lock is taken and before anything is touched: an
     * invalid address fails here, with the old tunnel and the phase intact
     * (READY stays READY).
     */
    if (ws_net_rule_plan(p->local_addrs, p->local_count, &plan, &count) != 0) {
        return ws_err_set(err, err_cap, "rules: invalid local address");
    }
    cur = *p; /* p may be ws_net_current(n) itself */
    (void)pthread_mutex_lock(&n->mu);
    rc = rebuild_locked(n, &cur, plan, count, &mutated, err, err_cap);
    if (rc == WS_OK) {
        net_transition(n, WS_NET_EV_CONFIGURED, &cur);
    } else if (mutated || atomic_load(&n->phase) != WS_NET_READY) {
        net_transition(n, WS_NET_EV_FAILED, NULL);
    } /* else: refused before the old tunnel was touched - still READY, parameters still current */
    (void)pthread_mutex_unlock(&n->mu);
    free(plan);
    ws_zeroize(&cur, sizeof cur);
    return rc;
}

int ws_net_set_endpoint(ws_net_t *n, const ws_endpoint_t *ep, char *err, size_t err_cap) {
    ws_net_params_t p;
    int rc = WS_ERR;

    if (n == NULL || ep == NULL) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    (void)pthread_mutex_lock(&n->mu);
    if (atomic_load(&n->phase) != WS_NET_READY) {
        (void)pthread_mutex_unlock(&n->mu);
        return ws_err_set(err, err_cap, "set endpoint: the tunnel is not configured");
    }
    p = n->cur;
    p.endpoint = *ep;
    if (ws_nft_apply(&p.endpoint, p.has_reserved, p.reserved, err, err_cap) != 0) {
        goto out;
    }
    if (ensure_wg_family(n, err, err_cap) != 0) {
        (void)ws_err_prefix(err, err_cap, "reset peer");
        goto out;
    }
    if (ws_wg_reset_peers(&n->genl, n->wg_family, err, err_cap) != 0) {
        (void)ws_err_prefix(err, err_cap, "reset peer");
        goto out;
    }
    if (configure_wg(n, &p, err, err_cap) != 0) {
        goto out; /* stays READY with the old parameters, as before */
    }
    net_transition(n, WS_NET_EV_CONFIGURED, &p);
    rc = WS_OK;

out:
    (void)pthread_mutex_unlock(&n->mu);
    ws_zeroize(&p, sizeof p);
    return rc;
}

int ws_net_stats(ws_net_t *n, ws_wg_peer_stats_t *out, char *err, size_t err_cap) {
    int rc;

    if (n == NULL || out == NULL) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    (void)pthread_mutex_lock(&n->mu);
    if (ensure_wg_family(n, err, err_cap) != 0) {
        memset(out, 0, sizeof *out);
        rc = WS_ERR;
    } else {
        rc = ws_wg_device_stats(&n->genl, n->wg_family, out, err, err_cap);
    }
    (void)pthread_mutex_unlock(&n->mu);
    return rc;
}

void ws_net_teardown(ws_net_t *n) {
    if (n == NULL) {
        return;
    }
    (void)pthread_mutex_lock(&n->mu);
    /*
     * This also removes the fail-closed rules, so the caller stops the
     * SOCKS server first (src/app.c joins its supervisor before it gets
     * here): once they are gone its uid would use the main table.
     */
    teardown_locked(n);
    net_transition(n, WS_NET_EV_TEARDOWN, NULL);
    (void)pthread_mutex_unlock(&n->mu);
}

void ws_net_teardown_keep_guard(ws_net_t *n) {
    if (n == NULL) {
        return;
    }
    (void)pthread_mutex_lock(&n->mu);
    /* The tunnel (nftables, uid rules, table 51820, wg0) goes; the guard and the "from" rules stay. */
    teardown_tunnel(n, RULES_TUNNEL, NULL, 0);
    net_transition(n, WS_NET_EV_FAILED, NULL); /* EMPTY stays EMPTY (no guard known), else FAILED_CLOSED */
    (void)pthread_mutex_unlock(&n->mu);
}

/* ============================================== stand-alone queries (CLI) */

int ws_net_wg_stats(ws_wg_peer_stats_t *out, char *err, size_t err_cap) {
    ws_nl_sock_t genl = WS_NL_SOCK_UNSET;
    uint16_t family = 0;
    int rc;

    if (out == NULL) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    memset(out, 0, sizeof *out);
    if (ws_nl_open(&genl, NETLINK_GENERIC, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "wgctrl");
    }
    rc = ws_wg_resolve_family(&genl, &family, err, err_cap);
    if (rc == WS_OK) {
        rc = ws_wg_device_stats(&genl, family, out, err, err_cap);
    }
    ws_nl_close(&genl);
    return rc;
}

int ws_net_local_addrs(ws_ip_t *out, size_t out_cap, size_t *out_count, char *err, size_t err_cap) {
    ws_nl_sock_t rt = WS_NL_SOCK_UNSET;
    ws_buf_t links, addrs;
    const uint8_t *lp, *ap;
    size_t loff = 0, llen, alen, count = 0;

    if (out_count == NULL || (out == NULL && out_cap > 0)) {
        return ws_err_set(err, err_cap, "netsetup: invalid argument");
    }
    *out_count = 0;
    if (ws_nl_open(&rt, NETLINK_ROUTE, err, err_cap) != 0) {
        return WS_ERR;
    }
    ws_buf_init(&links, DUMP_MAX_BYTES);
    ws_buf_init(&addrs, DUMP_MAX_BYTES);
    if (dump_links(&rt, &links, err, err_cap) != 0) {
        ws_buf_free(&links);
        ws_buf_free(&addrs);
        ws_nl_close(&rt);
        return WS_ERR;
    }
    /*
     * A failed address dump is an error, not an empty list: a rebuild would
     * otherwise drop the "from" rules that replies to SOCKS clients still need.
     */
    if (dump_addrs(&rt, &addrs, err, err_cap) != 0) {
        ws_buf_free(&links);
        ws_buf_free(&addrs);
        ws_nl_close(&rt);
        return ws_err_prefix(err, err_cap, "list addresses");
    }
    ws_nl_close(&rt);

    while (rec_next(&links, &loff, &lp, &llen)) {
        link_info_t l;
        size_t aoff = 0;

        if (!parse_link(lp, llen, &l) || l.index <= 0 || strcmp(l.name, "lo") == 0 ||
            strcmp(l.name, WS_WG_IFNAME) == 0) {
            continue;
        }
        while (rec_next(&addrs, &aoff, &ap, &alen)) {
            addr_info_t a;
            ws_ip_t ip;

            if (!parse_addr(ap, alen, &a) || a.index != (uint32_t)l.index) {
                continue;
            }
            ip = a.n == 4 ? ws_ip_from_v4(a.ip) : ws_ip_from_v6(a.ip);
            if (ws_ip_is_loopback(&ip) || ws_ip_is_link_local(&ip) || ws_ip_is_multicast(&ip)) {
                continue;
            }
            if (count < out_cap) {
                out[count++] = ip;
            }
        }
    }
    ws_buf_free(&links);
    ws_buf_free(&addrs);
    *out_count = count;
    return WS_OK;
}

bool ws_net_has_default_route(int family) {
    ws_nl_sock_t rt = WS_NL_SOCK_UNSET;
    ws_buf_t recs;
    const uint8_t *p;
    size_t off = 0, len;
    uint8_t fam = family == 6 ? AF_INET6 : AF_INET;
    bool found = false;

    if (ws_nl_open(&rt, NETLINK_ROUTE, NULL, 0) != 0) {
        return false;
    }
    ws_buf_init(&recs, DUMP_MAX_BYTES);
    if (dump_routes(&rt, fam, &recs, NULL, 0) == 0) {
        while (!found && rec_next(&recs, &off, &p, &len)) {
            route_info_t r;

            found = parse_route(p, len, &r) && route_in_table(&r, fam, WS_ROUTE_TABLE_MAIN) &&
                    r.hdr.rtm_dst_len == 0;
        }
    }
    ws_buf_free(&recs);
    ws_nl_close(&rt);
    return found;
}

/* ================================================================== diag */

/* Go: netlink.Link.Type(). The kernel's kind, except for two names the Go library chose itself. */
static const char *link_type(const link_info_t *l) {
    if (l->kind[0] == '\0') {
        return "device";
    }
    if (strcmp(l->kind, "tun") == 0) {
        return "tuntap";
    }
    return l->kind;
}

/* Go: netlink.LinkOperState.String(). */
static const char *operstate_str(uint8_t state) {
    switch (state) {
    case 1: /* IF_OPER_NOTPRESENT */
        return "not-present";
    case 2: /* IF_OPER_DOWN */
        return "down";
    case 3: /* IF_OPER_LOWERLAYERDOWN */
        return "lower-layer-down";
    case 4: /* IF_OPER_TESTING */
        return "testing";
    case 5: /* IF_OPER_DORMANT */
        return "dormant";
    case 6: /* IF_OPER_UP */
        return "up";
    default:
        return "unknown";
    }
}

static void diag_links(ws_nl_sock_t *rt, FILE *out) {
    ws_buf_t links, addrs;
    const uint8_t *lp, *ap;
    size_t loff = 0, llen, alen;

    ws_buf_init(&links, DUMP_MAX_BYTES);
    ws_buf_init(&addrs, DUMP_MAX_BYTES);
    if (dump_links(rt, &links, NULL, 0) == 0) {
        if (dump_addrs(rt, &addrs, NULL, 0) != 0) {
            ws_buf_reset(&addrs);
        }
        while (rec_next(&links, &loff, &lp, &llen)) {
            link_info_t l;
            size_t aoff = 0;

            if (!parse_link(lp, llen, &l)) {
                continue;
            }
            (void)fprintf(out, "%s type=%s mtu=%" PRIu32 " state=%s\n", l.name, link_type(&l), l.mtu,
                          operstate_str(l.operstate));
            while (rec_next(&addrs, &aoff, &ap, &alen)) {
                addr_info_t a;
                char text[WS_IP_STR_MAX + 8];

                if (!parse_addr(ap, alen, &a) || l.index <= 0 || a.index != (uint32_t)l.index) {
                    continue;
                }
                ws_net_format_ipnet(a.ip, a.n, a.prefix_len, text, sizeof text);
                (void)fprintf(out, "    %s\n", text);
            }
        }
    }
    ws_buf_free(&links);
    ws_buf_free(&addrs);
}

static void diag_rules(ws_nl_sock_t *rt, uint8_t family, FILE *out) {
    ws_buf_t recs;
    const uint8_t *p;
    size_t off = 0, len;

    ws_buf_init(&recs, DUMP_MAX_BYTES);
    if (dump_rules(rt, family, &recs, NULL, 0) == 0) {
        while (rec_next(&recs, &off, &p, &len)) {
            rule_info_t r;
            char text[WS_IP_STR_MAX + 8];

            if (!parse_rule(p, len, &r)) {
                continue;
            }
            (void)fprintf(out, "%" PRIu32 ":", r.priority);
            if (r.has_src) {
                ws_net_format_ipnet(r.src, r.src_n, r.hdr.src_len, text, sizeof text);
                (void)fprintf(out, " from %s", text);
            }
            if (r.has_uid) {
                (void)fprintf(out, " uidrange %" PRIu32 "-%" PRIu32, r.uid_start, r.uid_end);
            }
            /* A rule that rejects has no table: name what it does, like `ip rule` (the fail-closed rule). */
            switch (r.hdr.action) {
            case FR_ACT_BLACKHOLE:
                (void)fputs(" blackhole\n", out);
                break;
            case FR_ACT_UNREACHABLE:
                (void)fputs(" unreachable\n", out);
                break;
            case FR_ACT_PROHIBIT:
                (void)fputs(" prohibit\n", out);
                break;
            default:
                (void)fprintf(out, " lookup %" PRIu32 "\n", r.table);
                break;
            }
        }
    }
    ws_buf_free(&recs);
}

static void diag_routes(ws_nl_sock_t *rt, uint8_t family, FILE *out) {
    static const uint32_t tables[] = {WS_ROUTE_TABLE_MAIN, WS_ROUTE_TABLE};
    static const uint8_t zero[16] = {0};
    ws_buf_t recs;
    size_t t;

    ws_buf_init(&recs, DUMP_MAX_BYTES);
    if (dump_routes(rt, family, &recs, NULL, 0) == 0) {
        for (t = 0; t < 2; t++) {
            const uint8_t *p;
            size_t off = 0, len;

            while (rec_next(&recs, &off, &p, &len)) {
                route_info_t r;
                char dst[WS_IP_STR_MAX + 8], gw[WS_IP_STR_MAX];
                const uint8_t *dst_ip;
                size_t dst_n;
                ws_ip_t dip;

                if (!parse_route(p, len, &r) || !route_in_table(&r, family, tables[t])) {
                    continue;
                }
                /* Without RTA_DST the destination is the family's zero address ("default"). */
                dst_ip = r.has_dst ? r.dst : zero;
                dst_n = r.has_dst ? r.dst_n : (family == AF_INET ? 4U : 16U);
                dip = dst_n == 4 ? ws_ip_from_v4(dst_ip) : ws_ip_from_v6(dst_ip);
                if (ws_ip_is_link_local(&dip)) {
                    continue;
                }
                ws_net_format_ipnet(dst_ip, dst_n, r.hdr.rtm_dst_len, dst, sizeof dst);
                format_go_ip(r.gw, r.gw_n, gw, sizeof gw);
                (void)fprintf(out, "table=%" PRIu32 "%s dst=%s dev=%" PRIu32 " gw=%s\n", r.table,
                              r.hdr.rtm_type == RTN_UNREACHABLE ? " unreachable" : "", dst, r.oif, gw);
            }
        }
    }
    ws_buf_free(&recs);
}

int ws_net_diag_dump(FILE *out) {
    static const struct {
        const char *name;
        uint8_t family;
    } families[] = {{"v4", AF_INET}, {"v6", AF_INET6}};
    ws_nl_sock_t rt = WS_NL_SOCK_UNSET;
    bool have;
    size_t i;

    if (out == NULL) {
        return WS_ERR;
    }
    /* Like the Go version, a section that cannot be read is printed empty. */
    have = ws_nl_open(&rt, NETLINK_ROUTE, NULL, 0) == 0;
    (void)fputs("== links\n", out);
    if (have) {
        diag_links(&rt, out);
    }
    for (i = 0; i < 2; i++) {
        (void)fprintf(out, "== rules %s\n", families[i].name);
        if (have) {
            diag_rules(&rt, families[i].family, out);
        }
        (void)fprintf(out, "== routes %s (main + %d)\n", families[i].name, WS_ROUTE_TABLE);
        if (have) {
            diag_routes(&rt, families[i].family, out);
        }
    }
    ws_nl_close(&rt);
    return ferror(out) ? WS_ERR : WS_OK;
}
