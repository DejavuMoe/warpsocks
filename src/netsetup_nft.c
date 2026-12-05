/*
 * netsetup_nft.c - the nf_tables rules that rewrite WARP's reserved bytes
 * (the Go version's nft.go), spoken directly over nfnetlink.
 *
 * Unlike the Go version, which deleted the table and then created it
 * again, an endpoint switch replaces the rules inside one batch. The
 * kernel commits a batch as a single transaction, so there is no moment in
 * which packets pass without the rewrite.
 *
 * Encoding (net/netfilter/nf_tables_api.c and the nft_*.c expressions):
 * every 32-bit attribute of nf_tables is in network byte order, strings
 * are NUL-terminated, nested attributes carry NLA_F_NESTED, and
 * NFTA_DATA_VALUE holds the raw bytes that are compared or written.
 */
#include "netsetup_priv.h"

#include <errno.h>
#include <string.h>

#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>

/* NF_IP_PRI_MANGLE: after connection tracking, where nft's "mangle" priority is. */
#define NFT_PRIO_MANGLE (-150)

#define NFT_TYPE(msg) ((uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | (msg)))

/* ------------------------------------------------------------- pure plan */

int ws_nft_build_rewrite_plan(const ws_ip_t *ep, uint16_t port, bool outbound, const uint8_t value[3],
                              ws_nft_expr_desc_t out[WS_NFT_REWRITE_EXPRS]) {
    ws_ip_t ip;
    ws_nft_expr_desc_t *e;
    uint8_t nfproto;
    uint32_t addr_off, addr_len;

    if (ep == NULL || value == NULL || out == NULL) {
        return WS_ERR;
    }
    ip = *ep;
    ws_ip_unmap(&ip);
    if (ws_ip_is_v4(&ip)) {
        nfproto = NFPROTO_IPV4;
        addr_len = 4;
        addr_off = outbound ? 16 : 12; /* ip daddr : ip saddr */
    } else if (ws_ip_is_v6(&ip)) {
        nfproto = NFPROTO_IPV6;
        addr_len = 16;
        addr_off = outbound ? 24 : 8; /* ip6 daddr : ip6 saddr */
    } else {
        return WS_ERR;
    }
    memset(out, 0, WS_NFT_REWRITE_EXPRS * sizeof out[0]);

    e = &out[0]; /* meta nfproto: the inet family sees IPv4 and IPv6 */
    e->kind = WS_NFT_EXPR_META;
    e->reg = NFT_REG_1;
    e->meta_key = NFT_META_NFPROTO;

    e = &out[1];
    e->kind = WS_NFT_EXPR_CMP;
    e->reg = NFT_REG_1;
    e->cmp_op = NFT_CMP_EQ;
    e->data[0] = nfproto;
    e->data_len = 1;

    e = &out[2];
    e->kind = WS_NFT_EXPR_META;
    e->reg = NFT_REG_1;
    e->meta_key = NFT_META_L4PROTO;

    e = &out[3];
    e->kind = WS_NFT_EXPR_CMP;
    e->reg = NFT_REG_1;
    e->cmp_op = NFT_CMP_EQ;
    e->data[0] = IPPROTO_UDP;
    e->data_len = 1;

    e = &out[4]; /* the endpoint address */
    e->kind = WS_NFT_EXPR_PAYLOAD_LOAD;
    e->reg = NFT_REG_1;
    e->base = NFT_PAYLOAD_NETWORK_HEADER;
    e->offset = addr_off;
    e->len = addr_len;

    e = &out[5];
    e->kind = WS_NFT_EXPR_CMP;
    e->reg = NFT_REG_1;
    e->cmp_op = NFT_CMP_EQ;
    memcpy(e->data, addr_len == 4 ? ip.addr.v4 : ip.addr.v6, addr_len);
    e->data_len = addr_len;

    e = &out[6]; /* udp dport : udp sport */
    e->kind = WS_NFT_EXPR_PAYLOAD_LOAD;
    e->reg = NFT_REG_1;
    e->base = NFT_PAYLOAD_TRANSPORT_HEADER;
    e->offset = outbound ? 2 : 0;
    e->len = 2;

    e = &out[7];
    e->kind = WS_NFT_EXPR_CMP;
    e->reg = NFT_REG_1;
    e->cmp_op = NFT_CMP_EQ;
    e->data[0] = (uint8_t)(port >> 8);
    e->data[1] = (uint8_t)(port & 0xff);
    e->data_len = 2;

    e = &out[8];
    e->kind = WS_NFT_EXPR_IMMEDIATE;
    e->reg = NFT_REG_1;
    memcpy(e->data, value, 3);
    e->data_len = 3;

    e = &out[9];
    e->kind = WS_NFT_EXPR_PAYLOAD_WRITE;
    e->reg = NFT_REG_1;
    e->base = NFT_PAYLOAD_TRANSPORT_HEADER;
    e->offset = 9; /* 8-byte UDP header + the WireGuard message type byte */
    e->len = 3;
    e->csum_type = NFT_PAYLOAD_CSUM_INET;
    e->csum_offset = 6; /* the UDP checksum */
    return WS_OK;
}

/* --------------------------------------------------------------- builders */

static void nft_begin(ws_nl_msg_t *m, uint16_t type, uint16_t flags, uint32_t *seq, uint8_t family,
                      uint16_t res_id) {
    struct nfgenmsg g;

    memset(&g, 0, sizeof g);
    g.nfgen_family = family;
    g.version = NFNETLINK_V0;
    g.res_id = htons(res_id);
    (void)ws_nl_msg_begin(m, type, flags, (*seq)++);
    (void)ws_nl_msg_put_raw(m, &g, sizeof g);
}

/* The batch markers name the subsystem in res_id and take no ACK flag (see ws_nl_batch). */
static void batch_mark(ws_nl_msg_t *m, uint16_t type, uint32_t *seq) {
    nft_begin(m, type, NLM_F_REQUEST, seq, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
    (void)ws_nl_msg_end(m);
}

static void put_data_value(ws_nl_msg_t *m, uint16_t type, const uint8_t *data, uint32_t len) {
    (void)ws_nl_nest_begin(m, (uint16_t)(type | NLA_F_NESTED));
    (void)ws_nl_put(m, NFTA_DATA_VALUE, data, len);
    (void)ws_nl_nest_end(m);
}

static void put_expr(ws_nl_msg_t *m, const ws_nft_expr_desc_t *e) {
    if (e->data_len > sizeof e->data) {
        m->failed = true;
        return;
    }
    (void)ws_nl_nest_begin(m, NFTA_LIST_ELEM | NLA_F_NESTED);
    switch (e->kind) {
    case WS_NFT_EXPR_META:
        (void)ws_nl_put_strz(m, NFTA_EXPR_NAME, "meta");
        (void)ws_nl_nest_begin(m, NFTA_EXPR_DATA | NLA_F_NESTED);
        (void)ws_nl_put_be32(m, NFTA_META_KEY, e->meta_key);
        (void)ws_nl_put_be32(m, NFTA_META_DREG, e->reg);
        break;
    case WS_NFT_EXPR_CMP:
        (void)ws_nl_put_strz(m, NFTA_EXPR_NAME, "cmp");
        (void)ws_nl_nest_begin(m, NFTA_EXPR_DATA | NLA_F_NESTED);
        (void)ws_nl_put_be32(m, NFTA_CMP_SREG, e->reg);
        (void)ws_nl_put_be32(m, NFTA_CMP_OP, e->cmp_op);
        put_data_value(m, NFTA_CMP_DATA, e->data, e->data_len);
        break;
    case WS_NFT_EXPR_PAYLOAD_LOAD:
        (void)ws_nl_put_strz(m, NFTA_EXPR_NAME, "payload");
        (void)ws_nl_nest_begin(m, NFTA_EXPR_DATA | NLA_F_NESTED);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_DREG, e->reg);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_BASE, e->base);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_OFFSET, e->offset);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_LEN, e->len);
        break;
    case WS_NFT_EXPR_IMMEDIATE:
        (void)ws_nl_put_strz(m, NFTA_EXPR_NAME, "immediate");
        (void)ws_nl_nest_begin(m, NFTA_EXPR_DATA | NLA_F_NESTED);
        (void)ws_nl_put_be32(m, NFTA_IMMEDIATE_DREG, e->reg);
        put_data_value(m, NFTA_IMMEDIATE_DATA, e->data, e->data_len);
        break;
    case WS_NFT_EXPR_PAYLOAD_WRITE:
        (void)ws_nl_put_strz(m, NFTA_EXPR_NAME, "payload");
        (void)ws_nl_nest_begin(m, NFTA_EXPR_DATA | NLA_F_NESTED);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_SREG, e->reg);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_BASE, e->base);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_OFFSET, e->offset);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_LEN, e->len);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_CSUM_TYPE, e->csum_type);
        (void)ws_nl_put_be32(m, NFTA_PAYLOAD_CSUM_OFFSET, e->csum_offset);
        break;
    default:
        m->failed = true;
        return;
    }
    (void)ws_nl_nest_end(m); /* NFTA_EXPR_DATA */
    (void)ws_nl_nest_end(m); /* NFTA_LIST_ELEM */
}

static void put_table(ws_nl_msg_t *m, uint32_t *seq) {
    nft_begin(m, NFT_TYPE(NFT_MSG_NEWTABLE), NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, seq, NFPROTO_INET, 0);
    (void)ws_nl_put_strz(m, NFTA_TABLE_NAME, WS_NFT_TABLE);
    (void)ws_nl_msg_end(m);
}

/*
 * A base chain of type filter. Without NFTA_CHAIN_POLICY the kernel uses
 * NF_ACCEPT, which is what a chain that only rewrites needs.
 */
static void put_chain(ws_nl_msg_t *m, uint32_t *seq, const char *name, uint32_t hooknum) {
    nft_begin(m, NFT_TYPE(NFT_MSG_NEWCHAIN), NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, seq, NFPROTO_INET, 0);
    (void)ws_nl_put_strz(m, NFTA_CHAIN_TABLE, WS_NFT_TABLE);
    (void)ws_nl_put_strz(m, NFTA_CHAIN_NAME, name);
    (void)ws_nl_nest_begin(m, NFTA_CHAIN_HOOK | NLA_F_NESTED);
    (void)ws_nl_put_be32(m, NFTA_HOOK_HOOKNUM, hooknum);
    (void)ws_nl_put_be32(m, NFTA_HOOK_PRIORITY, (uint32_t)NFT_PRIO_MANGLE);
    (void)ws_nl_nest_end(m);
    (void)ws_nl_put_strz(m, NFTA_CHAIN_TYPE, "filter");
    (void)ws_nl_msg_end(m);
}

/* NFT_MSG_DELRULE with a chain and no handle deletes every rule of the chain. */
static void put_flush(ws_nl_msg_t *m, uint32_t *seq, const char *chain) {
    nft_begin(m, NFT_TYPE(NFT_MSG_DELRULE), NLM_F_REQUEST | NLM_F_ACK, seq, NFPROTO_INET, 0);
    (void)ws_nl_put_strz(m, NFTA_RULE_TABLE, WS_NFT_TABLE);
    (void)ws_nl_put_strz(m, NFTA_RULE_CHAIN, chain);
    (void)ws_nl_msg_end(m);
}

static void put_rule(ws_nl_msg_t *m, uint32_t *seq, const char *chain, const ws_nft_expr_desc_t *exprs) {
    size_t i;

    nft_begin(m, NFT_TYPE(NFT_MSG_NEWRULE), NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND, seq,
              NFPROTO_INET, 0);
    (void)ws_nl_put_strz(m, NFTA_RULE_TABLE, WS_NFT_TABLE);
    (void)ws_nl_put_strz(m, NFTA_RULE_CHAIN, chain);
    (void)ws_nl_nest_begin(m, NFTA_RULE_EXPRESSIONS | NLA_F_NESTED);
    for (i = 0; i < WS_NFT_REWRITE_EXPRS; i++) {
        put_expr(m, &exprs[i]);
    }
    (void)ws_nl_nest_end(m);
    (void)ws_nl_msg_end(m);
}

int ws_nft_build_apply_batch(ws_nl_msg_t *m, uint32_t *seq, const ws_endpoint_t *ep, const uint8_t reserved[3]) {
    static const uint8_t zero[3] = {0, 0, 0};
    ws_nft_expr_desc_t out_exprs[WS_NFT_REWRITE_EXPRS], in_exprs[WS_NFT_REWRITE_EXPRS];

    if (m == NULL || seq == NULL || ep == NULL || reserved == NULL) {
        return WS_ERR;
    }
    /* Outbound packets get client_id; inbound ones get the zeros kernel WireGuard insists on. */
    if (ws_nft_build_rewrite_plan(&ep->ip, ep->port, true, reserved, out_exprs) != 0 ||
        ws_nft_build_rewrite_plan(&ep->ip, ep->port, false, zero, in_exprs) != 0) {
        m->failed = true;
        return WS_ERR;
    }
    batch_mark(m, NFNL_MSG_BATCH_BEGIN, seq);
    put_table(m, seq);
    put_chain(m, seq, WS_NFT_CHAIN_OUT, NF_INET_LOCAL_OUT);
    put_chain(m, seq, WS_NFT_CHAIN_IN, NF_INET_LOCAL_IN);
    put_flush(m, seq, WS_NFT_CHAIN_OUT);
    put_flush(m, seq, WS_NFT_CHAIN_IN);
    put_rule(m, seq, WS_NFT_CHAIN_OUT, out_exprs);
    put_rule(m, seq, WS_NFT_CHAIN_IN, in_exprs);
    batch_mark(m, NFNL_MSG_BATCH_END, seq);
    return ws_nl_msg_ok(m) ? WS_OK : WS_ERR;
}

int ws_nft_build_delete_batch(ws_nl_msg_t *m, uint32_t *seq) {
    if (m == NULL || seq == NULL) {
        return WS_ERR;
    }
    batch_mark(m, NFNL_MSG_BATCH_BEGIN, seq);
    /*
     * Family and name are always given: a DELTABLE without them would
     * delete every table of the namespace.
     */
    nft_begin(m, NFT_TYPE(NFT_MSG_DELTABLE), NLM_F_REQUEST | NLM_F_ACK, seq, NFPROTO_INET, 0);
    (void)ws_nl_put_strz(m, NFTA_TABLE_NAME, WS_NFT_TABLE);
    (void)ws_nl_msg_end(m);
    batch_mark(m, NFNL_MSG_BATCH_END, seq);
    return ws_nl_msg_ok(m) ? WS_OK : WS_ERR;
}

/* ---------------------------------------------------------------- runtime */

static int nft_send_delete(ws_nl_sock_t *s, int *kerr, char *err, size_t err_cap) {
    uint8_t buf[128];
    ws_nl_msg_t m;

    ws_nl_msg_init(&m, buf, sizeof buf);
    if (ws_nft_build_delete_batch(&m, &s->seq) != 0) {
        *kerr = EMSGSIZE;
        return ws_err_set(err, err_cap, "cannot build the nftables batch");
    }
    return ws_nl_batch(s, &m, kerr, err, err_cap);
}

static int nft_send_apply(ws_nl_sock_t *s, const ws_endpoint_t *ep, const uint8_t reserved[3], int *kerr,
                          char *err, size_t err_cap) {
    uint8_t buf[WS_NFT_BATCH_CAP];
    ws_nl_msg_t m;

    ws_nl_msg_init(&m, buf, sizeof buf);
    if (ws_nft_build_apply_batch(&m, &s->seq, ep, reserved) != 0) {
        *kerr = EINVAL;
        return ws_err_set(err, err_cap, "invalid endpoint");
    }
    return ws_nl_batch(s, &m, kerr, err, err_cap);
}

int ws_nft_delete(char *err, size_t err_cap) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    int kerr = 0, rc;

    if (ws_nl_open(&s, NETLINK_NETFILTER, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "nftables");
    }
    rc = nft_send_delete(&s, &kerr, err, err_cap);
    ws_nl_close(&s);
    if (rc != 0 && kerr == ENOENT) {
        return WS_OK;
    }
    return rc == 0 ? WS_OK : ws_err_prefix(err, err_cap, "delete nftables table");
}

int ws_nft_apply(const ws_endpoint_t *ep, bool has_reserved, const uint8_t reserved[3], char *err,
                 size_t err_cap) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    int kerr = 0, rc;

    if (!has_reserved) {
        (void)ws_nft_delete(NULL, 0); /* like the Go version: best effort */
        return WS_OK;
    }
    if (ep == NULL || reserved == NULL) {
        return ws_err_set(err, err_cap, "nftables: invalid argument");
    }
    if (ws_nl_open(&s, NETLINK_NETFILTER, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "nftables");
    }
    rc = nft_send_apply(&s, ep, reserved, &kerr, err, err_cap);
    if (rc != 0 && (kerr == EEXIST || kerr == EBUSY)) {
        /*
         * A table of that name with other chains (not ours) is in the way:
         * the kernel refuses to change the hook of an existing chain.
         * Start from nothing, as the Go version always did.
         */
        int del_err = 0;

        (void)nft_send_delete(&s, &del_err, NULL, 0);
        rc = nft_send_apply(&s, ep, reserved, &kerr, err, err_cap);
    }
    ws_nl_close(&s);
    if (rc != 0) {
        return ws_err_prefix(err, err_cap, "install nftables rules (host kernel needs nf_tables)");
    }
    return WS_OK;
}

/* ----------------------------------------------------------- diagnostics */

typedef struct count_ctx {
    ws_nft_chain_count_t *out;
    size_t cap;
    size_t count;
} count_ctx_t;

/* Reads the string attributes t_type and c_type of a message that starts with an nfgenmsg. */
static int nft_names(const ws_nl_msg_view_t *v, uint16_t t_type, uint16_t c_type, char *table, size_t table_cap,
                     char *chain, size_t chain_cap) {
    ws_nl_attr_t a;
    size_t off = 0, hdr = NLMSG_ALIGN(sizeof(struct nfgenmsg));
    int rc;

    table[0] = '\0';
    chain[0] = '\0';
    if (v->payload_len < hdr) {
        return WS_ERR;
    }
    while ((rc = ws_nl_attr_next(v->payload + hdr, v->payload_len - hdr, &off, &a)) == 1) {
        if (a.type == t_type) {
            (void)ws_nl_attr_str(&a, table, table_cap);
        } else if (a.type == c_type) {
            (void)ws_nl_attr_str(&a, chain, chain_cap);
        }
    }
    return rc == 0 ? WS_OK : WS_ERR;
}

static int chain_cb(const ws_nl_msg_view_t *v, void *arg) {
    count_ctx_t *ctx = arg;
    char table[NFT_TABLE_MAXNAMELEN], chain[NFT_CHAIN_MAXNAMELEN];

    if (v->type != NFT_TYPE(NFT_MSG_NEWCHAIN)) {
        return 0;
    }
    if (nft_names(v, NFTA_CHAIN_TABLE, NFTA_CHAIN_NAME, table, sizeof table, chain, sizeof chain) != 0) {
        return -1;
    }
    if (strcmp(table, WS_NFT_TABLE) != 0 || ctx->count >= ctx->cap) {
        return 0;
    }
    /* A name longer than the field is cut; ours are short. */
    (void)ws_str_copy(ctx->out[ctx->count].chain, sizeof ctx->out[ctx->count].chain, chain);
    ctx->out[ctx->count].rules = 0;
    ctx->count++;
    return 0;
}

static int rule_cb(const ws_nl_msg_view_t *v, void *arg) {
    count_ctx_t *ctx = arg;
    char table[NFT_TABLE_MAXNAMELEN], chain[NFT_CHAIN_MAXNAMELEN], cut[sizeof ctx->out[0].chain];
    size_t i;

    if (v->type != NFT_TYPE(NFT_MSG_NEWRULE)) {
        return 0;
    }
    if (nft_names(v, NFTA_RULE_TABLE, NFTA_RULE_CHAIN, table, sizeof table, chain, sizeof chain) != 0) {
        return -1;
    }
    if (strcmp(table, WS_NFT_TABLE) != 0) {
        return 0;
    }
    (void)ws_str_copy(cut, sizeof cut, chain);
    for (i = 0; i < ctx->count; i++) {
        if (strcmp(ctx->out[i].chain, cut) == 0) {
            ctx->out[i].rules++;
            break;
        }
    }
    return 0;
}

int ws_net_nft_rule_counts(ws_nft_chain_count_t *out, size_t out_cap, size_t *out_count, char *err,
                           size_t err_cap) {
    ws_nl_sock_t s = WS_NL_SOCK_UNSET;
    uint8_t buf[128];
    ws_nl_msg_t m;
    count_ctx_t ctx;
    int rc;

    if (out_count == NULL || (out == NULL && out_cap > 0)) {
        return ws_err_set(err, err_cap, "nftables: invalid argument");
    }
    *out_count = 0;
    ctx.out = out;
    ctx.cap = out_cap;
    ctx.count = 0;
    if (ws_nl_open(&s, NETLINK_NETFILTER, err, err_cap) != 0) {
        return ws_err_prefix(err, err_cap, "nftables");
    }

    ws_nl_msg_init(&m, buf, sizeof buf);
    nft_begin(&m, NFT_TYPE(NFT_MSG_GETCHAIN), NLM_F_REQUEST | NLM_F_DUMP, &s.seq, NFPROTO_INET, 0);
    (void)ws_nl_msg_end(&m);
    rc = ws_nl_dump(&s, &m, chain_cb, &ctx, NULL, err, err_cap);

    if (rc == 0 && ctx.count > 0) {
        ws_nl_msg_init(&m, buf, sizeof buf);
        nft_begin(&m, NFT_TYPE(NFT_MSG_GETRULE), NLM_F_REQUEST | NLM_F_DUMP, &s.seq, NFPROTO_INET, 0);
        (void)ws_nl_put_strz(&m, NFTA_RULE_TABLE, WS_NFT_TABLE);
        (void)ws_nl_msg_end(&m);
        rc = ws_nl_dump(&s, &m, rule_cb, &ctx, NULL, err, err_cap);
    }
    ws_nl_close(&s);
    if (rc != 0) {
        return ws_err_prefix(err, err_cap, "nftables");
    }
    *out_count = ctx.count;
    return WS_OK;
}
