/*
 * netsetup_nl.c - raw netlink without a library: a bounds-checked message
 * builder, a validating parser, sockets with timeouts and the
 * request/reply exchange used by rtnetlink, generic netlink and nfnetlink.
 */
#include "netsetup_priv.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

_Static_assert(sizeof(struct nlmsghdr) == 16, "struct nlmsghdr is 16 bytes");
_Static_assert(sizeof(struct nlattr) == 4, "struct nlattr is 4 bytes");

#define HDR_LEN sizeof(struct nlmsghdr)
#define ATTR_HDR_LEN sizeof(struct nlattr)
#define ATTR_MAX_PAYLOAD ((size_t)UINT16_MAX - ATTR_HDR_LEN)
#define MAX_ERRNO 4095

/* ---------------------------------------------------------------- builder */

void ws_nl_msg_init(ws_nl_msg_t *m, uint8_t *buf, size_t cap) {
    memset(m, 0, sizeof *m);
    m->data = buf;
    m->cap = cap;
    m->hdr = WS_NL_NO_MSG;
    m->failed = (buf == NULL);
}

static int msg_fail(ws_nl_msg_t *m) {
    m->failed = true;
    return WS_ERR;
}

/*
 * Claims n bytes at the end, or fails without touching the buffer. The
 * caller writes the first `used` bytes; only the alignment padding after
 * them (n - used bytes) is zeroed here, so no byte is written twice.
 */
static uint8_t *msg_grow(ws_nl_msg_t *m, size_t used, size_t n) {
    uint8_t *p;

    if (m->failed || m->data == NULL || m->len > m->cap || n > m->cap - m->len || used > n) {
        m->failed = true;
        return NULL;
    }
    p = m->data + m->len;
    if (n > used) {
        memset(p + used, 0, n - used);
    }
    m->len += n;
    return p;
}

int ws_nl_msg_begin(ws_nl_msg_t *m, uint16_t type, uint16_t flags, uint32_t seq) {
    struct nlmsghdr h;
    size_t at;
    uint8_t *p;

    if (m->failed || m->hdr != WS_NL_NO_MSG) {
        return msg_fail(m);
    }
    at = m->len;
    p = msg_grow(m, HDR_LEN, HDR_LEN); /* the whole header is written below */
    if (p == NULL) {
        return WS_ERR;
    }
    memset(&h, 0, sizeof h);
    h.nlmsg_type = type;
    h.nlmsg_flags = flags;
    h.nlmsg_seq = seq;
    h.nlmsg_pid = m->pid;
    memcpy(p, &h, sizeof h); /* nlmsg_len is filled in by ws_nl_msg_end */
    m->hdr = at;
    m->depth = 0;
    return WS_OK;
}

int ws_nl_msg_put_raw(ws_nl_msg_t *m, const void *data, size_t len) {
    uint8_t *p;

    if (m->failed || m->hdr == WS_NL_NO_MSG || m->depth != 0 || len > SIZE_MAX - 3U ||
        (len > 0 && data == NULL)) {
        return msg_fail(m);
    }
    p = msg_grow(m, len, ws_nl_align(len));
    if (p == NULL) {
        return WS_ERR;
    }
    if (len > 0) {
        memcpy(p, data, len);
    }
    return WS_OK;
}

int ws_nl_msg_end(ws_nl_msg_t *m) {
    struct nlmsghdr h;
    size_t total;

    if (m->failed || m->hdr == WS_NL_NO_MSG || m->depth != 0) {
        return msg_fail(m);
    }
    total = m->len - m->hdr;
    if (total > UINT32_MAX) {
        return msg_fail(m);
    }
    memcpy(&h, m->data + m->hdr, sizeof h);
    h.nlmsg_len = (uint32_t)total;
    memcpy(m->data + m->hdr, &h, sizeof h);
    m->hdr = WS_NL_NO_MSG;
    return WS_OK;
}

bool ws_nl_msg_ok(const ws_nl_msg_t *m) {
    return !m->failed && m->hdr == WS_NL_NO_MSG && m->len > 0;
}

int ws_nl_put(ws_nl_msg_t *m, uint16_t type, const void *data, size_t len) {
    struct nlattr a;
    uint8_t *p;

    if (m->failed || m->hdr == WS_NL_NO_MSG || len > ATTR_MAX_PAYLOAD || (len > 0 && data == NULL)) {
        return msg_fail(m);
    }
    /* len is at most 65531 here, so neither the alignment nor the sum can wrap. */
    p = msg_grow(m, ATTR_HDR_LEN + len, ATTR_HDR_LEN + ws_nl_align(len));
    if (p == NULL) {
        return WS_ERR;
    }
    a.nla_len = (uint16_t)(ATTR_HDR_LEN + len);
    a.nla_type = type;
    memcpy(p, &a, sizeof a);
    if (len > 0) {
        memcpy(p + ATTR_HDR_LEN, data, len);
    }
    return WS_OK;
}

int ws_nl_put_u8(ws_nl_msg_t *m, uint16_t type, uint8_t v) { return ws_nl_put(m, type, &v, sizeof v); }

int ws_nl_put_u16(ws_nl_msg_t *m, uint16_t type, uint16_t v) { return ws_nl_put(m, type, &v, sizeof v); }

int ws_nl_put_u32(ws_nl_msg_t *m, uint16_t type, uint32_t v) { return ws_nl_put(m, type, &v, sizeof v); }

int ws_nl_put_be32(ws_nl_msg_t *m, uint16_t type, uint32_t v) {
    uint8_t b[4];

    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
    return ws_nl_put(m, type, b, sizeof b);
}

int ws_nl_put_str(ws_nl_msg_t *m, uint16_t type, const char *s) {
    if (s == NULL) {
        return msg_fail(m);
    }
    return ws_nl_put(m, type, s, strlen(s));
}

int ws_nl_put_strz(ws_nl_msg_t *m, uint16_t type, const char *s) {
    if (s == NULL) {
        return msg_fail(m);
    }
    return ws_nl_put_strz_len(m, type, s, strlen(s));
}

int ws_nl_put_strz_len(ws_nl_msg_t *m, uint16_t type, const char *s, size_t len) {
    if (s == NULL || len >= ATTR_MAX_PAYLOAD || s[len] != '\0') {
        return msg_fail(m);
    }
    return ws_nl_put(m, type, s, len + 1);
}

int ws_nl_nest_begin(ws_nl_msg_t *m, uint16_t type) {
    struct nlattr a;
    size_t at;
    uint8_t *p;

    if (m->failed || m->hdr == WS_NL_NO_MSG || m->depth >= WS_NL_MAX_NEST) {
        return msg_fail(m);
    }
    at = m->len;
    p = msg_grow(m, ATTR_HDR_LEN, ATTR_HDR_LEN);
    if (p == NULL) {
        return WS_ERR;
    }
    a.nla_len = 0; /* filled in by ws_nl_nest_end */
    a.nla_type = type;
    memcpy(p, &a, sizeof a);
    m->nest[m->depth++] = at;
    return WS_OK;
}

int ws_nl_nest_end(ws_nl_msg_t *m) {
    struct nlattr a;
    size_t at, total;

    if (m->failed || m->hdr == WS_NL_NO_MSG || m->depth == 0) {
        return msg_fail(m);
    }
    at = m->nest[m->depth - 1];
    total = m->len - at;
    if (total > UINT16_MAX) {
        return msg_fail(m);
    }
    memcpy(&a, m->data + at, sizeof a);
    a.nla_len = (uint16_t)total;
    memcpy(m->data + at, &a, sizeof a);
    m->depth--;
    return WS_OK;
}

/* ----------------------------------------------------------------- parser */

int ws_nl_msg_next(const uint8_t *buf, size_t len, size_t *off, ws_nl_msg_view_t *out) {
    struct nlmsghdr h;
    size_t rem, adv;

    if (off == NULL || out == NULL || *off > len) {
        return -1;
    }
    rem = len - *off;
    if (rem == 0) {
        return 0;
    }
    if (buf == NULL || rem < HDR_LEN) {
        return -1;
    }
    memcpy(&h, buf + *off, sizeof h);
    if (h.nlmsg_len < HDR_LEN || h.nlmsg_len > rem) {
        return -1;
    }
    out->type = h.nlmsg_type;
    out->flags = h.nlmsg_flags;
    out->seq = h.nlmsg_seq;
    out->pid = h.nlmsg_pid;
    out->payload = buf + *off + HDR_LEN;
    out->payload_len = (size_t)h.nlmsg_len - HDR_LEN;
    /*
     * ws_nl_align() saturates instead of wrapping, so adv is never less
     * than nlmsg_len (at least HDR_LEN): the iteration always moves on.
     */
    adv = ws_nl_align((size_t)h.nlmsg_len);
    if (adv > rem) {
        adv = rem; /* the last message may come without its padding */
    }
    *off += adv;
    return 1;
}

int ws_nl_attr_next(const uint8_t *buf, size_t len, size_t *off, ws_nl_attr_t *out) {
    struct nlattr a;
    size_t rem, adv;

    if (off == NULL || out == NULL || *off > len) {
        return -1;
    }
    rem = len - *off;
    if (rem == 0) {
        return 0;
    }
    if (buf == NULL || rem < ATTR_HDR_LEN) {
        return -1;
    }
    memcpy(&a, buf + *off, sizeof a);
    if (a.nla_len < ATTR_HDR_LEN || a.nla_len > rem) {
        return -1;
    }
    out->type = (uint16_t)(a.nla_type & NLA_TYPE_MASK);
    out->nested = (a.nla_type & NLA_F_NESTED) != 0;
    out->data = buf + *off + ATTR_HDR_LEN;
    out->len = (size_t)a.nla_len - ATTR_HDR_LEN;
    adv = ws_nl_align((size_t)a.nla_len); /* never less than nla_len: see ws_nl_msg_next */
    if (adv > rem) {
        adv = rem;
    }
    *off += adv;
    return 1;
}

int ws_nl_attr_u8(const ws_nl_attr_t *a, uint8_t *out) {
    if (a->len < sizeof *out) {
        return WS_ERR;
    }
    *out = a->data[0];
    return WS_OK;
}

int ws_nl_attr_u16(const ws_nl_attr_t *a, uint16_t *out) {
    if (a->len < sizeof *out) {
        return WS_ERR;
    }
    memcpy(out, a->data, sizeof *out);
    return WS_OK;
}

int ws_nl_attr_u32(const ws_nl_attr_t *a, uint32_t *out) {
    if (a->len < sizeof *out) {
        return WS_ERR;
    }
    memcpy(out, a->data, sizeof *out);
    return WS_OK;
}

int ws_nl_attr_u64(const ws_nl_attr_t *a, uint64_t *out) {
    if (a->len < sizeof *out) {
        return WS_ERR;
    }
    memcpy(out, a->data, sizeof *out);
    return WS_OK;
}

int ws_nl_attr_str(const ws_nl_attr_t *a, char *dst, size_t cap) {
    size_t n = 0;

    if (dst == NULL || cap == 0) {
        return WS_ERR;
    }
    while (n < a->len && a->data[n] != '\0') {
        n++;
    }
    if (n >= cap) {
        dst[0] = '\0';
        return WS_ERR;
    }
    if (n > 0) {
        memcpy(dst, a->data, n);
    }
    dst[n] = '\0';
    return WS_OK;
}

/* ------------------------------------------------------------ transaction */

void ws_nl_txn_init(ws_nl_txn_t *t, uint32_t portid, ws_nl_cb_t cb, void *arg) {
    memset(t, 0, sizeof *t);
    t->portid = portid;
    t->cb = cb;
    t->arg = arg;
}

int ws_nl_txn_expect(ws_nl_txn_t *t, uint32_t seq) {
    if (t->n_seqs >= WS_NL_TXN_MAX) {
        return WS_ERR;
    }
    t->seqs[t->n_seqs] = seq;
    t->pending[t->n_seqs] = true;
    t->n_seqs++;
    t->remaining++;
    return WS_OK;
}

void ws_nl_txn_set_fatal(ws_nl_txn_t *t, uint32_t seq) {
    t->has_fatal = true;
    t->fatal_seq = seq;
}

bool ws_nl_txn_done(const ws_nl_txn_t *t) { return t->aborted || t->remaining == 0; }

/*
 * The positive errno of an NLMSG_ERROR / NLMSG_DONE payload, 0 for "no
 * error". The kernel sends a negative errno; anything else is EPROTO.
 */
static int txn_error_code(const ws_nl_msg_view_t *v) {
    int32_t code;

    if (v->payload_len < sizeof code) {
        return EBADMSG;
    }
    memcpy(&code, v->payload, sizeof code);
    if (code == 0) {
        return 0;
    }
    if (code > 0 || code < -MAX_ERRNO) {
        return EPROTO;
    }
    return (int)-code;
}

/*
 * Copies the kernel's explanation out of an extended ACK:
 *
 *   int error | nlmsghdr of the request | [its payload] | attributes
 *
 * The payload is present unless NLM_F_CAPPED is set; the attributes only
 * with NLM_F_ACK_TLVS.
 */
static void txn_extack(const ws_nl_msg_view_t *v, char *dst, size_t cap) {
    struct nlmsghdr orig;
    ws_nl_attr_t a;
    size_t off, aligned, aoff = 0, i;

    dst[0] = '\0';
    if ((v->flags & NLM_F_ACK_TLVS) == 0 || v->payload_len < sizeof(int32_t) + HDR_LEN) {
        return;
    }
    off = sizeof(int32_t) + HDR_LEN;
    if ((v->flags & NLM_F_CAPPED) == 0) {
        memcpy(&orig, v->payload + sizeof(int32_t), sizeof orig);
        if (orig.nlmsg_len < HDR_LEN || orig.nlmsg_len > v->payload_len - sizeof(int32_t)) {
            return;
        }
        /* Compared before it is added to: the sum could wrap, the aligned length alone cannot. */
        aligned = ws_nl_align((size_t)orig.nlmsg_len);
        if (aligned > v->payload_len - sizeof(int32_t)) {
            return;
        }
        off = sizeof(int32_t) + aligned;
    }
    while (ws_nl_attr_next(v->payload + off, v->payload_len - off, &aoff, &a) == 1) {
        if (a.type != NLMSGERR_ATTR_MSG) {
            continue;
        }
        for (i = 0; i < a.len && i + 1 < cap && a.data[i] != '\0'; i++) {
            /* The text ends up in a log line: keep it printable ASCII. */
            dst[i] = (a.data[i] >= 0x20 && a.data[i] < 0x7f) ? (char)a.data[i] : '?';
        }
        dst[i] = '\0';
        return;
    }
}

static void txn_record(ws_nl_txn_t *t, int code, const ws_nl_msg_view_t *v) {
    if (t->kerr != 0) {
        return; /* the first error is the cause, later ones are consequences */
    }
    t->kerr = code;
    if (v != NULL) {
        txn_extack(v, t->extack, sizeof t->extack);
    }
}

static void txn_settle(ws_nl_txn_t *t, size_t idx) {
    if (t->pending[idx]) {
        t->pending[idx] = false;
        t->remaining--;
    }
}

int ws_nl_txn_feed(ws_nl_txn_t *t, const uint8_t *buf, size_t len) {
    ws_nl_msg_view_t v;
    size_t off = 0, idx;
    int rc, code;

    while ((rc = ws_nl_msg_next(buf, len, &off, &v)) == 1) {
        if (v.pid != t->portid) {
            continue;
        }
        if (t->has_fatal && v.seq == t->fatal_seq) {
            /*
             * nfnetlink reports "the batch as a whole failed" (no such
             * subsystem, commit error, out of memory) against the batch
             * begin message; the per-message ACKs may then never come.
             */
            if (v.type == NLMSG_ERROR &&
                (code = v.payload_len < sizeof(struct nlmsgerr) ? EBADMSG : txn_error_code(&v)) != 0) {
                txn_record(t, code, &v);
                t->aborted = true;
                return WS_OK;
            }
            continue;
        }
        for (idx = 0; idx < t->n_seqs; idx++) {
            if (t->seqs[idx] == v.seq) {
                break;
            }
        }
        if (idx == t->n_seqs || !t->pending[idx]) {
            continue;
        }
        switch (v.type) {
        case NLMSG_NOOP:
            break;
        case NLMSG_OVERRUN:
            txn_record(t, EOVERFLOW, NULL);
            txn_settle(t, idx);
            break;
        case NLMSG_ERROR:
            /* struct nlmsgerr: the error and the request's header, both required. */
            code = v.payload_len < sizeof(struct nlmsgerr) ? EBADMSG : txn_error_code(&v);
            if (code != 0) {
                txn_record(t, code, &v);
            }
            txn_settle(t, idx);
            break;
        case NLMSG_DONE:
            /* The kernel can notice the change as late as here. */
            if (t->dump && (v.flags & NLM_F_DUMP_INTR) != 0) {
                t->dump_intr = true;
            }
            /*
             * The end of a dump carries the dump's return value. An empty
             * payload is accepted (older kernels); a partial one is not.
             */
            if (v.payload_len > 0 && (code = txn_error_code(&v)) != 0) {
                txn_record(t, code, &v);
            }
            txn_settle(t, idx);
            break;
        default:
            /*
             * NLM_F_DUMP_INTR: the table changed while it was dumped, so
             * objects may be missing or listed twice. The kernel sets the
             * flag on one message only - the first it writes after the
             * change - so every message is looked at. Acting on such a view
             * (deleting "all" rules, listing "all" addresses) would be
             * acting on a state that never existed: the callback sees no
             * more of it and the dump is read again from the start.
             */
            if (t->dump && (v.flags & NLM_F_DUMP_INTR) != 0) {
                t->dump_intr = true;
            }
            if (t->cb != NULL && !t->cb_failed && !t->dump_intr && t->kerr == 0 && t->cb(&v, t->arg) != 0) {
                t->cb_failed = true;
            }
            break;
        }
    }
    return rc == 0 ? WS_OK : WS_ERR;
}

/* ---------------------------------------------------------------- sockets */

int ws_nl_open(ws_nl_sock_t *s, int protocol, char *err, size_t err_cap) {
    struct sockaddr_nl sa;
    struct timeval tv;
    socklen_t slen = (socklen_t)sizeof sa;
    char eb[128];
    int fd, one = 1, saved;

    s->fd = -1;
    s->portid = 0;
    s->seq = 0;
    s->rbuf = NULL;
    s->rcap = 0;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd < 0) {
        saved = errno;
        (void)ws_err_set(err, err_cap, "netlink socket: %s", ws_strerror(saved, eb, sizeof eb));
        errno = saved;
        return WS_ERR;
    }
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    tv.tv_sec = WS_NL_TIMEOUT_SEC;
    tv.tv_usec = 0;
    if (bind(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof sa) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &slen) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof tv) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof tv) != 0) {
        saved = errno;
        (void)close(fd);
        (void)ws_err_set(err, err_cap, "netlink socket setup: %s", ws_strerror(saved, eb, sizeof eb));
        errno = saved;
        return WS_ERR;
    }
    if (slen != (socklen_t)sizeof sa || sa.nl_family != AF_NETLINK) {
        (void)close(fd);
        errno = EPROTO;
        return ws_err_set(err, err_cap, "netlink socket setup: unexpected socket address");
    }
    /* Explanations for errors, and errors that do not echo the request (it may hold a key). */
    (void)setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, (socklen_t)sizeof one);
    (void)setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, (socklen_t)sizeof one);

    s->rbuf = malloc(WS_NL_RECV_BUF);
    if (s->rbuf == NULL) {
        (void)close(fd);
        errno = ENOMEM;
        return ws_err_set(err, err_cap, "netlink socket: out of memory");
    }
    s->rcap = WS_NL_RECV_BUF;
    s->fd = fd;
    s->portid = sa.nl_pid;
    /* Any start value works; a varying one keeps stale replies of an earlier socket apart. */
    s->seq = (uint32_t)ws_time_now_ns();
    return WS_OK;
}

void ws_nl_wipe(ws_nl_sock_t *s) {
    if (s != NULL && s->rbuf != NULL) {
        ws_zeroize(s->rbuf, s->rcap);
    }
}

void ws_nl_close(ws_nl_sock_t *s) {
    if (s == NULL) {
        return;
    }
    if (s->rbuf != NULL) {
        ws_zeroize(s->rbuf, s->rcap);
        free(s->rbuf);
    }
    if (s->fd >= 0) {
        (void)close(s->fd);
    }
    s->fd = -1;
    s->rbuf = NULL;
    s->rcap = 0;
}

uint32_t ws_nl_seq(ws_nl_sock_t *s) {
    s->seq++;
    if (s->seq == 0) {
        s->seq = 1;
    }
    return s->seq;
}

static int exchange_fail(int *kerr, int code, char *err, size_t err_cap, const char *what) {
    char eb[128];

    if (kerr != NULL) {
        *kerr = code;
    }
    return ws_err_set(err, err_cap, "%s: %s", what, ws_strerror(code, eb, sizeof eb));
}

/* Throws away what is queued, without blocking. */
static void nl_drain(ws_nl_sock_t *s) {
    int i;

    for (i = 0; i < 64; i++) {
        ssize_t n = recv(s->fd, s->rbuf, s->rcap, MSG_DONTWAIT);

        if (n < 0 && errno != EINTR) {
            break;
        }
    }
}

static int nl_exchange(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_txn_t *t, int64_t deadline, int *kerr,
                       char *err, size_t err_cap) {
    struct sockaddr_nl kernel;
    char eb[128];
    ssize_t n;

    memset(&kernel, 0, sizeof kernel);
    kernel.nl_family = AF_NETLINK; /* nl_pid 0: the kernel */
    do {
        n = sendto(s->fd, m->data, m->len, 0, (const struct sockaddr *)&kernel, (socklen_t)sizeof kernel);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return exchange_fail(kerr, errno == EAGAIN || errno == EWOULDBLOCK ? ETIMEDOUT : errno, err, err_cap,
                             "netlink send");
    }
    if ((size_t)n != m->len) {
        return exchange_fail(kerr, EIO, err, err_cap, "netlink send");
    }

    while (!ws_nl_txn_done(t)) {
        struct sockaddr_nl from;
        struct iovec iov;
        struct msghdr mh;

        if (ws_time_now_ns() > deadline) {
            return exchange_fail(kerr, ETIMEDOUT, err, err_cap, "netlink receive");
        }
        memset(&from, 0, sizeof from);
        memset(&mh, 0, sizeof mh);
        iov.iov_base = s->rbuf;
        iov.iov_len = s->rcap;
        mh.msg_name = &from;
        mh.msg_namelen = (socklen_t)sizeof from;
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        n = recvmsg(s->fd, &mh, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return exchange_fail(kerr, errno == EAGAIN || errno == EWOULDBLOCK ? ETIMEDOUT : errno, err, err_cap,
                                 "netlink receive");
        }
        if ((mh.msg_flags & MSG_TRUNC) != 0) {
            return exchange_fail(kerr, EMSGSIZE, err, err_cap, "netlink receive");
        }
        if (mh.msg_namelen != (socklen_t)sizeof from || from.nl_family != AF_NETLINK || from.nl_pid != 0) {
            continue; /* only the kernel is believed */
        }
        if (ws_nl_txn_feed(t, s->rbuf, (size_t)n) != 0) {
            return exchange_fail(kerr, EBADMSG, err, err_cap, "netlink receive");
        }
    }
    if (t->aborted) {
        nl_drain(s);
    }
    if (t->kerr != 0) {
        if (kerr != NULL) {
            *kerr = t->kerr;
        }
        if (t->extack[0] != '\0') {
            return ws_err_set(err, err_cap, "%s (%s)", ws_strerror(t->kerr, eb, sizeof eb), t->extack);
        }
        return ws_err_set(err, err_cap, "%s", ws_strerror(t->kerr, eb, sizeof eb));
    }
    if (t->dump_intr) {
        return WS_OK; /* read to its end, to be read again: what the callback made of the parts does not matter */
    }
    if (t->cb_failed) {
        if (kerr != NULL) {
            *kerr = EIO;
        }
        return ws_err_set(err, err_cap, "netlink: cannot process the reply");
    }
    return WS_OK;
}

static int exchange_invalid(int *kerr, char *err, size_t err_cap) {
    if (kerr != NULL) {
        *kerr = EINVAL;
    }
    return ws_err_set(err, err_cap, "netlink: invalid request");
}

/* Checks that m holds exactly one finished message with the flags in want, and returns its view. */
static bool nl_one_message(const ws_nl_sock_t *s, const ws_nl_msg_t *m, uint16_t want, ws_nl_msg_view_t *v) {
    ws_nl_msg_view_t extra;
    size_t off = 0;

    return s != NULL && s->fd >= 0 && s->rbuf != NULL && m != NULL && ws_nl_msg_ok(m) &&
           ws_nl_msg_next(m->data, m->len, &off, v) == 1 && ws_nl_msg_next(m->data, m->len, &off, &extra) == 0 &&
           (v->flags & want) == want;
}

int ws_nl_request(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, void *arg, int *kerr, char *err,
                  size_t err_cap) {
    ws_nl_msg_view_t v;
    ws_nl_txn_t t;

    if (kerr != NULL) {
        *kerr = 0;
    }
    if (!nl_one_message(s, m, (uint16_t)(NLM_F_REQUEST | NLM_F_ACK), &v)) {
        return exchange_invalid(kerr, err, err_cap);
    }
    ws_nl_txn_init(&t, s->portid, cb, arg);
    (void)ws_nl_txn_expect(&t, v.seq);
    return nl_exchange(s, m, &t, ws_deadline_after_ms(WS_NL_TXN_TIMEOUT_MS), kerr, err, err_cap);
}

int ws_nl_dump_stream(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, ws_nl_restart_t restart, void *arg,
                      int *kerr, char *err, size_t err_cap) {
    ws_nl_msg_view_t v;
    ws_nl_txn_t t;
    struct nlmsghdr h;
    int64_t deadline;
    int attempt;

    if (kerr != NULL) {
        *kerr = 0;
    }
    if (!nl_one_message(s, m, (uint16_t)(NLM_F_REQUEST | NLM_F_DUMP), &v)) {
        return exchange_invalid(kerr, err, err_cap);
    }
    deadline = ws_deadline_after_ms(WS_NL_TXN_TIMEOUT_MS); /* one deadline for every attempt together */
    for (attempt = 1;; attempt++) {
        ws_nl_txn_init(&t, s->portid, cb, arg);
        t.dump = true;
        (void)ws_nl_txn_expect(&t, v.seq);
        if (nl_exchange(s, m, &t, deadline, kerr, err, err_cap) != 0) {
            return WS_ERR;
        }
        if (!t.dump_intr) {
            return WS_OK;
        }
        /* The interrupted dump was read up to its NLMSG_DONE: nothing of it is left in the socket. */
        if (restart != NULL) {
            restart(arg);
        }
        if (attempt >= WS_NL_DUMP_ATTEMPTS) {
            if (kerr != NULL) {
                *kerr = EINTR;
            }
            return ws_err_set(err, err_cap, "netlink dump: interrupted %d times, the table keeps changing", attempt);
        }
        if (ws_time_now_ns() > deadline) {
            return exchange_fail(kerr, ETIMEDOUT, err, err_cap, "netlink dump");
        }
        /*
         * The request goes out again under a fresh sequence number, so no
         * part of the abandoned attempt can be taken for the new one. The
         * message was validated above: its header is the first HDR_LEN
         * bytes of the caller's buffer.
         */
        v.seq = ws_nl_seq(s);
        memcpy(&h, m->data, sizeof h);
        h.nlmsg_seq = v.seq;
        memcpy(m->data, &h, sizeof h);
    }
}

/*
 * What ws_nl_dump() holds back, one record per part:
 * [stash_rec_t][payload, padded to 4 bytes]. The buffer comes from
 * malloc() and a record is 16 bytes, so the payloads stay 4-byte aligned
 * like they were in the datagram.
 */
typedef struct stash_rec {
    uint16_t type;
    uint16_t flags;
    uint32_t seq;
    uint32_t pid;
    uint32_t len;
} stash_rec_t;

_Static_assert(sizeof(stash_rec_t) == 16, "a stash record header is 16 bytes");

static int stash_cb(const ws_nl_msg_view_t *v, void *arg) {
    static const uint8_t zero[4] = {0, 0, 0, 0};
    ws_buf_t *b = arg;
    stash_rec_t r;
    size_t padded;

    if (v->payload_len > UINT32_MAX || v->payload_len > SIZE_MAX - 3U) {
        return -1;
    }
    padded = ws_nl_align(v->payload_len);
    r.type = v->type;
    r.flags = v->flags;
    r.seq = v->seq;
    r.pid = v->pid;
    r.len = (uint32_t)v->payload_len;
    /* The buffer has a hard cap: a dump that does not fit fails, it is never cut short. */
    if (ws_buf_append(b, &r, sizeof r) != 0 ||
        (v->payload_len > 0 && ws_buf_append(b, v->payload, v->payload_len) != 0) ||
        (padded > v->payload_len && ws_buf_append(b, zero, padded - v->payload_len) != 0)) {
        return -1;
    }
    return 0;
}

static void stash_restart(void *arg) { ws_buf_reset(arg); }

int ws_nl_dump(ws_nl_sock_t *s, const ws_nl_msg_t *m, ws_nl_cb_t cb, void *arg, int *kerr, char *err,
               size_t err_cap) {
    ws_nl_msg_view_t v;
    stash_rec_t r;
    ws_buf_t b;
    size_t off = 0, padded;
    int rc;

    if (cb == NULL) {
        return ws_nl_dump_stream(s, m, NULL, NULL, NULL, kerr, err, err_cap);
    }
    /* A WireGuard device dump carries the private key: the copy is wiped when it is reset or freed. */
    ws_buf_init_secret(&b, WS_NL_DUMP_MAX_BYTES);
    rc = ws_nl_dump_stream(s, m, stash_cb, stash_restart, &b, kerr, err, err_cap);
    while (rc == WS_OK && b.data != NULL && off <= b.len && b.len - off >= sizeof r) {
        memcpy(&r, b.data + off, sizeof r);
        off += sizeof r;
        padded = ws_nl_align((size_t)r.len);
        if (padded > b.len - off) {
            break; /* cannot happen: stash_cb wrote the record whole */
        }
        v.type = r.type;
        v.flags = r.flags;
        v.seq = r.seq;
        v.pid = r.pid;
        v.payload = (const uint8_t *)b.data + off;
        v.payload_len = r.len;
        off += padded;
        if (cb(&v, arg) != 0) {
            if (kerr != NULL) {
                *kerr = EIO;
            }
            rc = ws_err_set(err, err_cap, "netlink: cannot process the reply");
        }
    }
    ws_buf_free_zero(&b);
    return rc;
}

int ws_nl_batch(ws_nl_sock_t *s, const ws_nl_msg_t *m, int *kerr, char *err, size_t err_cap) {
    ws_nl_msg_view_t v;
    ws_nl_txn_t t;
    size_t off = 0, count = 0, i;
    int rc;

    if (kerr != NULL) {
        *kerr = 0;
    }
    if (s == NULL || s->fd < 0 || s->rbuf == NULL || m == NULL || !ws_nl_msg_ok(m)) {
        return exchange_invalid(kerr, err, err_cap);
    }
    while ((rc = ws_nl_msg_next(m->data, m->len, &off, &v)) == 1) {
        count++;
    }
    if (rc != 0 || count < 3) {
        return exchange_invalid(kerr, err, err_cap);
    }
    ws_nl_txn_init(&t, s->portid, NULL, NULL);
    off = 0;
    for (i = 0; i < count; i++) {
        if (ws_nl_msg_next(m->data, m->len, &off, &v) != 1 || (v.flags & NLM_F_REQUEST) == 0) {
            return exchange_invalid(kerr, err, err_cap);
        }
        if (i == 0) {
            ws_nl_txn_set_fatal(&t, v.seq);
        } else if (i + 1 < count) {
            /*
             * Only the messages between begin and end ask for an ACK:
             * whether the kernel acknowledges begin and end themselves
             * depends on its version.
             */
            if ((v.flags & NLM_F_ACK) == 0 || ws_nl_txn_expect(&t, v.seq) != 0) {
                return exchange_invalid(kerr, err, err_cap);
            }
        }
    }
    return nl_exchange(s, m, &t, ws_deadline_after_ms(WS_NL_TXN_TIMEOUT_MS), kerr, err, err_cap);
}
