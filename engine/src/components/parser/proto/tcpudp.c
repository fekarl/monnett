#include "decode.h"

static void set_payload(const rd_mt *rd, pkt_info_mt *info) {
    info->payload_off = (uint16_t)rd->off;
    info->payload_len = (uint16_t)rd_remaining(rd);
}

parse_rc_mt proto_tcp(rd_mt *rd, pkt_info_mt *info) {
    uint16_t sport, dport;
    uint8_t b12, flags;
    uint32_t hlen;

    if (rd_be16(rd, &sport) || rd_be16(rd, &dport) || rd_skip(rd, 8) ||
        rd_u8(rd, &b12) || rd_u8(rd, &flags) || rd_skip(rd, 6))
        return PRS_SHORT;

    hlen = (uint32_t)(b12 >> 4) * 4u;
    if (hlen < TCP_HDR_MIN)
        return PRS_BAD;

    info->layers |= L_TCP;
    info->src_port = sport;
    info->dst_port = dport;
    info->tcp_flags = flags;

    if (rd_skip(rd, hlen - TCP_HDR_MIN))
        return info->caplen < info->wirelen ? PRS_SHORT : PRS_BAD;
    set_payload(rd, info);
    return PRS_OK;
}

parse_rc_mt proto_udp(rd_mt *rd, pkt_info_mt *info) {
    uint16_t sport, dport, len;

    if (rd_be16(rd, &sport) || rd_be16(rd, &dport) || rd_be16(rd, &len) ||
        rd_skip(rd, 2))
        return PRS_SHORT;
    if (len < UDP_HDR_LEN)
        return PRS_BAD;

    info->layers |= L_UDP;
    info->src_port = sport;
    info->dst_port = dport;

    rd_limit(rd, (uint32_t)len - UDP_HDR_LEN);
    set_payload(rd, info);
    return PRS_OK;
}
