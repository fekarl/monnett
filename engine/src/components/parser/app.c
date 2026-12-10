#include "decode.h"

static int has_port(const pkt_info_mt *info, uint16_t a, uint16_t b) {
    return info->src_port == a || info->dst_port == a || info->src_port == b ||
           info->dst_port == b;
}

static int is_client_hello(const rd_mt *rd) {
    uint8_t type, major, hs;

    if (rd_peek_u8(rd, 0, &type) || rd_peek_u8(rd, 1, &major) ||
        rd_peek_u8(rd, TLS_REC_HDR, &hs))
        return 0;
    return type == TLS_HANDSHAKE && major == TLS_MAJOR &&
           hs == TLS_CLIENT_HELLO;
}

app_mt app_for(const rd_mt *rd, const pkt_info_mt *info) {
    if (info->layers & L_ICMP6)
        return info->icmp_type >= ND_RS && info->icmp_type <= ND_NA ? APP_ND
                                                                    : APP_NONE;
    if (info->payload_len == 0)
        return APP_NONE;

    if (info->layers & L_UDP) {
        if (has_port(info, PORT_DNS, PORT_DNS))
            return APP_DNS;
        if (has_port(info, PORT_DHCP_S, PORT_DHCP_C))
            return APP_DHCP;
        if (has_port(info, PORT_DHCP6_C, PORT_DHCP6_S))
            return APP_DHCP6;
        return APP_NONE;
    }
    if (info->layers & L_TCP)
        return is_client_hello(rd) ? APP_TLS : APP_NONE;
    return APP_NONE;
}
