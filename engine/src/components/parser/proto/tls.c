#include <string.h>

#include "decode.h"

static char text_char(uint8_t c)
{
    return c > 0x20 && c < 0x7F ? (char)c : '?';
}

static parse_rc_mt list16(rd_mt *rd, uint16_t *out, uint8_t *n, uint8_t max,
                          uint32_t len, ev_tls_mt *t)
{
    rd_mt l;
    uint16_t v;

    if (len % 2)
        return PRS_BAD;
    if (rd_sub(rd, len, &l))
        return PRS_SHORT;
    while (!rd_be16(&l, &v)) {
        if (*n == max) {
            t->trunc = 1;
            break;
        }
        out[(*n)++] = v;
    }
    return PRS_OK;
}

static parse_rc_mt vec16(rd_mt *rd, uint16_t *out, uint8_t *n, uint8_t max,
                         ev_tls_mt *t)
{
    uint16_t len;

    if (rd_be16(rd, &len))
        return PRS_SHORT;
    return list16(rd, out, n, max, len, t);
}

static void ext_sni(rd_mt *e, ev_tls_mt *t)
{
    uint16_t list, len;
    uint8_t type, c;
    uint32_t n = 0;

    if (rd_be16(e, &list) || rd_u8(e, &type) || rd_be16(e, &len) ||
        type != TLS_SNI_HOST)
        return;
    while (n < len && !rd_u8(e, &c)) {
        if (n == TLS_SNI_MAX - 1) {
            t->trunc = 1;
            break;
        }
        t->sni[n++] = text_char(c);
    }
    t->sni[n] = '\0';
}

static void ext_points(rd_mt *e, ev_tls_mt *t)
{
    uint8_t len, v;

    if (rd_u8(e, &len))
        return;
    for (uint8_t i = 0; i < len && !rd_u8(e, &v); i++) {
        if (t->n_points == TLS_POINTS_MAX) {
            t->trunc = 1;
            return;
        }
        t->points[t->n_points++] = v;
    }
}

static void ext_alpn(rd_mt *e, ev_tls_mt *t)
{
    uint16_t list;
    uint8_t len, c;

    if (rd_be16(e, &list))
        return;
    while (!rd_u8(e, &len)) {
        char *dst;
        uint8_t n = 0;

        if (t->n_alpn == TLS_ALPN_MAX) {
            t->trunc = 1;
            return;
        }
        dst = t->alpn[t->n_alpn++];
        for (uint8_t i = 0; i < len && !rd_u8(e, &c); i++)
            if (n < TLS_ALPN_LEN - 1)
                dst[n++] = text_char(c);
        dst[n] = '\0';
    }
}

static void ext_versions(rd_mt *e, ev_tls_mt *t)
{
    uint8_t len;

    if (!rd_u8(e, &len))
        list16(e, t->versions, &t->n_versions, TLS_VERSIONS_MAX, len, t);
}

static parse_rc_mt extensions(rd_mt *rd, ev_tls_mt *t)
{
    uint16_t total;
    rd_mt all;
    int cut = 0;

    if (rd_remaining(rd) == 0)
        return PRS_OK;
    if (rd_be16(rd, &total))
        return PRS_SHORT;
    if (rd_sub(rd, total, &all)) {
        all = *rd;
        rd->off = rd->len;
        cut = 1;
    }
    while (rd_remaining(&all) > 0) {
        uint16_t type, len;
        rd_mt e;

        if (rd_be16(&all, &type) || rd_be16(&all, &len) ||
            rd_sub(&all, len, &e))
            return PRS_SHORT;
        if (t->n_exts < TLS_EXTS_MAX)
            t->exts[t->n_exts++] = type;
        else
            t->trunc = 1;
        switch (type) {
        case TE_SNI:
            ext_sni(&e, t);
            break;
        case TE_GROUPS:
            vec16(&e, t->groups, &t->n_groups, TLS_GROUPS_MAX, t);
            break;
        case TE_POINTS:
            ext_points(&e, t);
            break;
        case TE_SIG_ALGS:
            vec16(&e, t->sig_algs, &t->n_sig_algs, TLS_SIGALGS_MAX, t);
            break;
        case TE_ALPN:
            ext_alpn(&e, t);
            break;
        case TE_VERSIONS:
            ext_versions(&e, t);
            break;
        default:
            break;
        }
    }
    return cut ? PRS_SHORT : PRS_OK;
}

static parse_rc_mt client_hello(rd_mt *rd, ev_tls_mt *t)
{
    uint8_t sid_len, comp_len;
    parse_rc_mt rc;

    if (rd_be16(rd, &t->hello_version) || rd_skip(rd, TLS_RANDOM_LEN) ||
        rd_u8(rd, &sid_len) || rd_skip(rd, sid_len))
        return PRS_SHORT;
    if ((rc = vec16(rd, t->ciphers, &t->n_ciphers, TLS_CIPHERS_MAX, t)) !=
        PRS_OK)
        return rc;
    if (rd_u8(rd, &comp_len) || rd_skip(rd, comp_len))
        return PRS_SHORT;
    return extensions(rd, t);
}

parse_rc_mt proto_tls(rd_mt *rd, const pkt_info_mt *info, event_mt *ev)
{
    ev_tls_mt *t = &ev->u.tls;
    uint8_t type, hs_type;
    uint16_t version, rec_len;
    uint32_t hs_len;
    int split;
    parse_rc_mt rc;

    if (rd_u8(rd, &type) || rd_be16(rd, &version) || rd_be16(rd, &rec_len) ||
        rd_u8(rd, &hs_type) || rd_be24(rd, &hs_len))
        return PRS_SHORT;
    if (type != TLS_HANDSHAKE || hs_type != TLS_CLIENT_HELLO ||
        hs_len + TLS_HS_HDR > rec_len)
        return PRS_BAD;

    split = hs_len > rd_remaining(rd);
    rd_limit(rd, hs_len);

    memset(t, 0, sizeof *t);
    t->record_version = version;
    rc = client_hello(rd, t);
    if (rc == PRS_SHORT && (split || info->caplen < info->wirelen)) {
        t->trunc = 1;
        ev->type = EV_TLS;
        return split ? PRS_OK : PRS_SHORT;
    }
    if (rc == PRS_OK)
        ev->type = EV_TLS;
    return rc;
}
