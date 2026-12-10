#include "decode.h"

parse_rc_mt proto_icmp(rd_mt *rd, pkt_info_mt *info)
{
    uint8_t type, code;

    if (rd_u8(rd, &type) || rd_u8(rd, &code) ||
        rd_skip(rd, ICMP_HDR_LEN - 2))
        return PRS_SHORT;

    info->layers |= info->ip_proto == IPP_ICMP6 ? L_ICMP6 : L_ICMP;
    info->icmp_type = type;
    info->icmp_code = code;
    set_payload(rd, info);
    return PRS_OK;
}
