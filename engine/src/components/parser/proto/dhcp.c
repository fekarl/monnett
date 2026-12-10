#include <string.h>

#include "decode.h"

static char host_char(uint8_t c)
{
    return c > 0x20 && c < 0x7F ? (char)c : '?';
}

static void keep_bytes(uint8_t *dst, uint8_t *dst_len, rd_mt *src,
                       ev_dhcp_mt *d)
{
    uint32_t n = rd_remaining(src);

    if (n > DHCP_DUID_MAX) {
        n = DHCP_DUID_MAX;
        d->trunc = 1;
    }
    rd_bytes(src, dst, n);
    *dst_len = (uint8_t)n;
}

static void keep_host(ev_dhcp_mt *d, rd_mt *src)
{
    uint32_t n = 0;
    uint8_t c;

    while (!rd_u8(src, &c)) {
        if (n == DHCP_HOST_MAX - 1) {
            d->trunc = 1;
            break;
        }
        d->hostname[n++] = host_char(c);
    }
    d->hostname[n] = '\0';
}

static void keep_fqdn(ev_dhcp_mt *d, rd_mt *src)
{
    uint32_t n = 0;
    uint8_t len, c;

    if (rd_skip(src, 1))
        return;
    while (!rd_u8(src, &len) && len > 0) {
        if (n > 0 && n < DHCP_HOST_MAX - 1)
            d->hostname[n++] = '.';
        for (uint8_t i = 0; i < len && !rd_u8(src, &c); i++) {
            if (n == DHCP_HOST_MAX - 1) {
                d->trunc = 1;
                break;
            }
            d->hostname[n++] = c == '.' ? '?' : host_char(c);
        }
    }
    d->hostname[n] = '\0';
}

static parse_rc_mt dhcp4_options(rd_mt *rd, ev_dhcp_mt *d)
{
    for (;;) {
        uint8_t code, len;
        rd_mt opt;

        if (rd_u8(rd, &code))
            return rd_remaining(rd) == 0 && d->msg_type ? PRS_OK : PRS_SHORT;
        if (code == DO_END)
            return PRS_OK;
        if (code == DO_PAD)
            continue;
        if (rd_u8(rd, &len) || rd_sub(rd, len, &opt))
            return PRS_SHORT;
        switch (code) {
        case DO_MSG_TYPE:
            rd_u8(&opt, &d->msg_type);
            break;
        case DO_REQ_IP:
            rd_bytes(&opt, d->requested_ip, 4);
            break;
        case DO_SERVER_ID:
            keep_bytes(d->server_id, &d->server_id_len, &opt, d);
            break;
        case DO_CLIENT_ID:
            keep_bytes(d->client_duid, &d->client_duid_len, &opt, d);
            break;
        case DO_HOSTNAME:
            keep_host(d, &opt);
            break;
        default:
            break;
        }
    }
}

parse_rc_mt proto_dhcp(rd_mt *rd, const pkt_info_mt *info, event_mt *ev)
{
    ev_dhcp_mt *d = &ev->u.dhcp;
    uint8_t op, htype, hlen, chaddr[DHCP_CHADDR], yiaddr[4];
    uint32_t xid, magic;
    parse_rc_mt rc;

    if (rd_u8(rd, &op) || rd_u8(rd, &htype) || rd_u8(rd, &hlen) ||
        rd_skip(rd, 1) || rd_be32(rd, &xid) || rd_skip(rd, 8) ||
        rd_bytes(rd, yiaddr, 4) || rd_skip(rd, 8) ||
        rd_bytes(rd, chaddr, DHCP_CHADDR) ||
        rd_skip(rd, DHCP_FIXED - 28 - DHCP_CHADDR) || rd_be32(rd, &magic))
        return PRS_SHORT;
    if ((op != BOOTREQUEST && op != BOOTREPLY) || magic != DHCP_MAGIC)
        return PRS_BAD;

    memset(d, 0, sizeof *d);
    d->version = 4;
    d->xid = xid;
    memcpy(d->yiaddr, yiaddr, 4);
    if (htype == ARPHRD_ETH && hlen == 6)
        memcpy(d->client_mac, chaddr, 6);

    rc = dhcp4_options(rd, d);
    if (rc == PRS_OK || (rc == PRS_SHORT && info->caplen < info->wirelen)) {
        if (rc != PRS_OK)
            d->trunc = 1;
        ev->type = EV_DHCP;
    }
    return rc;
}

static void dhcp6_ia_na(rd_mt *ia, ev_dhcp_mt *d)
{
    uint8_t *dst = d->msg_type == DHCP6_ADVERTISE || d->msg_type == DHCP6_REPLY
                       ? d->yiaddr
                       : d->requested_ip;

    if (rd_skip(ia, D6_IA_NA_FIXED))
        return;
    for (;;) {
        uint16_t code, len;
        rd_mt opt;

        if (rd_be16(ia, &code) || rd_be16(ia, &len) || rd_sub(ia, len, &opt))
            return;
        if (code == D6O_IAADDR && !rd_bytes(&opt, dst, 16))
            return;
    }
}

parse_rc_mt proto_dhcp6(rd_mt *rd, const pkt_info_mt *info, event_mt *ev)
{
    ev_dhcp_mt *d = &ev->u.dhcp;
    uint8_t type;
    uint32_t xid;
    parse_rc_mt rc = PRS_OK;

    if (rd_u8(rd, &type))
        return PRS_SHORT;
    if (type == DHCP6_RELAY_FORW || type == DHCP6_RELAY_REPL)
        return PRS_OK;
    if (rd_be24(rd, &xid))
        return PRS_SHORT;

    memset(d, 0, sizeof *d);
    d->version = 6;
    d->msg_type = type;
    d->xid = xid;

    while (rd_remaining(rd) > 0) {
        uint16_t code, len;
        rd_mt opt;

        if (rd_be16(rd, &code) || rd_be16(rd, &len) || rd_sub(rd, len, &opt)) {
            rc = PRS_SHORT;
            break;
        }
        switch (code) {
        case D6O_CLIENTID:
            keep_bytes(d->client_duid, &d->client_duid_len, &opt, d);
            break;
        case D6O_SERVERID:
            keep_bytes(d->server_id, &d->server_id_len, &opt, d);
            break;
        case D6O_IA_NA:
            dhcp6_ia_na(&opt, d);
            break;
        case D6O_FQDN:
            keep_fqdn(d, &opt);
            break;
        default:
            break;
        }
    }
    if (rc == PRS_OK || info->caplen < info->wirelen) {
        if (rc != PRS_OK)
            d->trunc = 1;
        ev->type = EV_DHCP;
    }
    return rc;
}
