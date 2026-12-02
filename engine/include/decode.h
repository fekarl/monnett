#ifndef DECODE_H
#define DECODE_H

#include "bytes.h"
#include "proto.h"

#define ETYPE_IP4 0x0800
#define ETYPE_ARP 0x0806
#define ETYPE_VLAN 0x8100
#define ETYPE_IP6 0x86DD
#define ETYPE_QINQ 0x88A8
#define ETYPE_MIN 0x0600

#define IP4_HDR_MIN 20
#define IP4_MF 0x2000u
#define IP4_OFF_MASK 0x1FFFu

#define IP6_HDR_LEN 40
#define IP6_MAX_EXT 8
#define IP6_FRAG_LEN 8
#define IP6_FRAG_M 0x0001u

#define NH_HOPOPT 0
#define NH_ROUTING 43
#define NH_FRAGMENT 44
#define NH_ESP 50
#define NH_AH 51
#define NH_NONE 59
#define NH_DSTOPTS 60

#define IPP_ICMP 1
#define IPP_TCP 6
#define IPP_UDP 17
#define IPP_ICMP6 58

#define TCP_HDR_MIN 20
#define UDP_HDR_LEN 8
#define ICMP_HDR_LEN 4

#define PORT_DNS 53
#define PORT_DHCP_S 67
#define PORT_DHCP_C 68
#define PORT_DHCP6_C 546
#define PORT_DHCP6_S 547

#define TLS_REC_HDR 5
#define TLS_HANDSHAKE 0x16
#define TLS_MAJOR 3
#define TLS_CLIENT_HELLO 1

#define DNS_HDR_LEN 12
#define DNS_QR 0x8000u
#define DNS_OPCODE(f) (((f) >> 11) & 0x0Fu)
#define DNS_RCODE(f) ((f) & 0x0Fu)
#define DNS_PTR 0xC0u
#define DNS_PTR_HI 0x3Fu
#define DNS_TEXT_MAX 253
#define DNS_MAX_JUMPS 16
#define DNS_T_A 1
#define DNS_T_AAAA 28
#define DNS_C_IN 1

#define ND_HOP_LIMIT 255
#define ND_RA_FIXED 12
#define ND_RA_M 0x80
#define ND_RA_O 0x40
#define ND_OPT_SLLA 1
#define ND_OPT_TLLA 2
#define ND_OPT_UNIT 8

#define VLAN_MAX_TAGS 2
#define VLAN_ID_MASK 0x0FFFu

#define ARPHRD_ETH 1
#define ARP_LEN 28
#define ARP_REQUEST 1
#define ARP_REPLY 2
#define SLL2_ADDR_LEN 8

parse_rc_mt proto_eth(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_sll2(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_arp(rd_mt *rd, pkt_info_mt *info, event_mt *ev);
parse_rc_mt proto_ipv4(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_ipv6(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_tcp(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_udp(rd_mt *rd, pkt_info_mt *info);
parse_rc_mt proto_icmp(rd_mt *rd, pkt_info_mt *info);
app_mt app_for(const rd_mt *rd, const pkt_info_mt *info);
parse_rc_mt proto_dns(rd_mt *rd, const pkt_info_mt *info, event_mt *ev);
parse_rc_mt proto_nd(rd_mt *rd, const pkt_info_mt *info, event_mt *ev);

static inline void set_payload(const rd_mt *rd, pkt_info_mt *info) {
    info->payload_off = (uint16_t)rd->off;
    info->payload_len = (uint16_t)rd_remaining(rd);
}

#endif
