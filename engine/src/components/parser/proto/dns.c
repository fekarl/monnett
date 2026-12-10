#include <string.h>

#include "decode.h"

static char name_char(uint8_t c)
{
    if (c <= 0x20 || c >= 0x7F || c == '.')
        return '?';
    return (char)c;
}

static parse_rc_mt dns_name(rd_mt *rd, char *out)
{
    rd_mt cur = *rd;
    uint32_t n = 0, start = rd->off, jumps = 0;
    int jumped = 0;

    for (;;) {
        uint8_t len, lo;

        if (rd_u8(&cur, &len))
            return PRS_SHORT;
        if ((len & DNS_PTR) == DNS_PTR) {
            uint32_t ptr;

            if (rd_u8(&cur, &lo))
                return PRS_SHORT;
            ptr = (uint32_t)(len & DNS_PTR_HI) << 8 | lo;
            if (!jumped) {
                rd->off = cur.off;
                jumped = 1;
            }
            if (ptr >= start || ++jumps > DNS_MAX_JUMPS)
                return PRS_BAD;
            if (rd_seek(&cur, ptr))
                return PRS_SHORT;
            start = ptr;
            continue;
        }
        if (len & DNS_PTR)
            return PRS_BAD;
        if (len == 0)
            break;
        if (n + (n > 0 ? 1u : 0u) + len > DNS_TEXT_MAX)
            return PRS_BAD;
        if (n > 0)
            out[n++] = '.';
        for (uint8_t i = 0; i < len; i++) {
            uint8_t c;

            if (rd_u8(&cur, &c))
                return PRS_SHORT;
            out[n++] = name_char(c);
        }
    }
    if (!jumped)
        rd->off = cur.off;
    if (n == 0)
        out[n++] = '.';
    out[n] = '\0';
    return PRS_OK;
}

static parse_rc_mt dns_question(rd_mt *rd, ev_dns_mt *dns, int keep)
{
    char name[DNS_NAME_MAX];
    uint16_t qtype, qclass;
    parse_rc_mt rc;

    if ((rc = dns_name(rd, name)) != PRS_OK)
        return rc;
    if (rd_be16(rd, &qtype) || rd_be16(rd, &qclass))
        return PRS_SHORT;
    if (keep) {
        memcpy(dns->qname, name, sizeof name);
        dns->qtype = qtype;
        dns->qclass = qclass;
    }
    return PRS_OK;
}

static void dns_keep_addr(ev_dns_mt *dns, uint8_t family, const uint8_t *a,
                          uint32_t n, uint32_t ttl)
{
    dns_addr_mt *d;

    if (dns->naddrs == DNS_ADDRS_MAX) {
        dns->trunc = 1;
        return;
    }
    d = &dns->addrs[dns->naddrs++];
    d->family = family;
    memcpy(d->addr, a, n);
    d->ttl = ttl;
}

static parse_rc_mt dns_answer(rd_mt *rd, ev_dns_mt *dns)
{
    char name[DNS_NAME_MAX];
    uint16_t type, cls, rdlen;
    uint32_t ttl;
    rd_mt rdata;
    uint8_t addr[16];
    parse_rc_mt rc;

    if ((rc = dns_name(rd, name)) != PRS_OK)
        return rc;
    if (rd_be16(rd, &type) || rd_be16(rd, &cls) || rd_be32(rd, &ttl) ||
        rd_be16(rd, &rdlen) || rd_sub(rd, rdlen, &rdata))
        return PRS_SHORT;
    if (cls != DNS_C_IN)
        return PRS_OK;
    if (type == DNS_T_A && rdlen == 4 && !rd_bytes(&rdata, addr, 4))
        dns_keep_addr(dns, 4, addr, 4, ttl);
    else if (type == DNS_T_AAAA && rdlen == 16 && !rd_bytes(&rdata, addr, 16))
        dns_keep_addr(dns, 6, addr, 16, ttl);
    return PRS_OK;
}

static parse_rc_mt dns_body(rd_mt *rd, ev_dns_mt *dns, uint16_t qdcount)
{
    parse_rc_mt rc;

    for (uint16_t i = 0; i < qdcount; i++)
        if ((rc = dns_question(rd, dns, i == 0)) != PRS_OK)
            return rc;
    for (uint16_t i = 0; i < dns->ancount; i++)
        if ((rc = dns_answer(rd, dns)) != PRS_OK)
            return rc;
    return PRS_OK;
}

parse_rc_mt proto_dns(rd_mt *rd, const pkt_info_mt *info, event_mt *ev)
{
    ev_dns_mt *dns = &ev->u.dns;
    uint16_t id, flags, qdcount, ancount;
    rd_mt msg;
    parse_rc_mt rc;

    if (rd_sub(rd, rd_remaining(rd), &msg) || rd_be16(&msg, &id) ||
        rd_be16(&msg, &flags) || rd_be16(&msg, &qdcount) ||
        rd_be16(&msg, &ancount) || rd_skip(&msg, 4))
        return PRS_SHORT;

    memset(dns, 0, sizeof *dns);
    dns->id = id;
    dns->qr = (flags & DNS_QR) != 0;
    dns->opcode = (uint8_t)DNS_OPCODE(flags);
    dns->rcode = (uint8_t)DNS_RCODE(flags);
    dns->ancount = ancount;

    rc = dns_body(&msg, dns, qdcount);
    if (rc == PRS_OK || (rc == PRS_SHORT && info->caplen < info->wirelen &&
                         dns->qname[0] != '\0')) {
        if (rc != PRS_OK)
            dns->trunc = 1;
        ev->type = EV_DNS;
    }
    return rc;
}
