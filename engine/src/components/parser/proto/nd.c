#include <string.h>

#include "decode.h"

static parse_rc_mt nd_fixed(rd_mt *rd, ev_nd_mt *nd)
{
    uint8_t b0;

    switch (nd->type) {
    case ND_RS:
        return rd_skip(rd, 4) ? PRS_SHORT : PRS_OK;
    case ND_RA:
        if (rd_skip(rd, 1) || rd_u8(rd, &nd->flags) ||
            rd_skip(rd, ND_RA_FIXED - 2))
            return PRS_SHORT;
        return PRS_OK;
    case ND_NS:
        return rd_skip(rd, 4) || rd_bytes(rd, nd->target, 16) ? PRS_SHORT
                                                               : PRS_OK;
    default:
        if (rd_u8(rd, &b0) || rd_skip(rd, 3) || rd_bytes(rd, nd->target, 16))
            return PRS_SHORT;
        nd->flags = b0 & (ND_FLAG_R | ND_FLAG_S | ND_FLAG_O);
        return PRS_OK;
    }
}

static parse_rc_mt nd_options(rd_mt *rd, ev_nd_mt *nd)
{
    uint8_t want = nd->type == ND_NA ? ND_OPT_TLLA : ND_OPT_SLLA;

    while (rd_remaining(rd) > 0) {
        uint8_t type, len;
        rd_mt opt;

        if (rd_u8(rd, &type) || rd_u8(rd, &len))
            return PRS_SHORT;
        if (len == 0)
            return PRS_BAD;
        if (rd_sub(rd, (uint32_t)len * ND_OPT_UNIT - 2, &opt))
            return PRS_SHORT;
        if (type == want && !nd->has_lladdr && len == 1 &&
            !rd_bytes(&opt, nd->lladdr, 6))
            nd->has_lladdr = 1;
    }
    return PRS_OK;
}

parse_rc_mt proto_nd(rd_mt *rd, const pkt_info_mt *info, event_mt *ev)
{
    ev_nd_mt *nd = &ev->u.nd;
    parse_rc_mt rc;

    if (info->icmp_code != 0 || info->ttl != ND_HOP_LIMIT)
        return PRS_BAD;

    memset(nd, 0, sizeof *nd);
    nd->type = info->icmp_type;
    if ((rc = nd_fixed(rd, nd)) != PRS_OK)
        return rc;
    rc = nd_options(rd, nd);
    if (rc == PRS_OK || (rc == PRS_SHORT && info->caplen < info->wirelen))
        ev->type = EV_ND;
    return rc;
}
