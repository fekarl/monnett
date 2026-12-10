#include <arpa/inet.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "decode.h"
#include "parser.h"

#define EV_INDENT 22

static const int col_w[] = {8, 7, 7, 27, 8, 27, 8, 12, 8};

static const char *const rc_names[] = {
    [PRS_OK] = "ok",
    [PRS_SHORT] = "short",
    [PRS_BAD] = "bad",
    [PRS_OTHER] = "other",
};

static const char *const app_names[] = {
    [APP_NONE] = "",       [APP_DNS] = "dns", [APP_DHCP] = "dhcp",
    [APP_DHCP6] = "dhcp6", [APP_TLS] = "tls", [APP_ND] = "nd",
};

static const proto_mt app_proto[] = {
    [APP_DNS] = PROTO_DNS, [APP_DHCP] = PROTO_DHCP, [APP_DHCP6] = PROTO_DHCP6,
    [APP_TLS] = PROTO_TLS, [APP_ND] = PROTO_ND,
};

static void on_flow(const flow_record_mt *r, void *ctx);

void parser_init(parser_mt *prs, int linktype, int dump, flow_table_mt *flows,
                 exp_queue_mt *exp, int live) {
    memset(prs, 0, sizeof *prs);
    prs->linktype = linktype;
    prs->dump = dump;
    prs->flows = flows;
    prs->exp = exp;
    prs->live = live;
    if (flows != NULL)
        flow_set_emit(flows, on_flow, prs);
}

static parse_rc_mt parse_l3(rd_mt *rd, pkt_info_mt *info, event_mt *ev) {
    switch (info->ethertype) {
    case ETYPE_ARP:
        return proto_arp(rd, info, ev);
    case ETYPE_IP4:
        return proto_ipv4(rd, info);
    case ETYPE_IP6:
        return proto_ipv6(rd, info);
    default:
        return PRS_OTHER;
    }
}

static parse_rc_mt parse_l4(rd_mt *rd, pkt_info_mt *info) {
    if (!(info->layers & (L_IP4 | L_IP6)) || info->is_frag == FRAG_LATER)
        return PRS_OK;
    switch (info->ip_proto) {
    case IPP_TCP:
        return proto_tcp(rd, info);
    case IPP_UDP:
        return proto_udp(rd, info);
    case IPP_ICMP:
    case IPP_ICMP6:
        return proto_icmp(rd, info);
    default:
        return PRS_OTHER;
    }
}

static parse_rc_mt parse_app(rd_mt *rd, pkt_info_mt *info, event_mt *ev) {
    switch (info->app) {
    case APP_DNS:
        return proto_dns(rd, info, ev);
    case APP_ND:
        return proto_nd(rd, info, ev);
    case APP_DHCP:
        return proto_dhcp(rd, info, ev);
    case APP_DHCP6:
        return proto_dhcp6(rd, info, ev);
    case APP_TLS:
        return proto_tls(rd, info, ev);
    default:
        return PRS_OK;
    }
}

parse_rc_mt parse_packet(parser_mt *prs, const pkt_slot_mt *slot) {
    pkt_info_mt *info = &prs->info;
    parse_rc_mt rc;
    rd_mt rd;

    memset(info, 0, sizeof *info);
    prs->ev.type = EV_NONE;
    prs->app_rc = PRS_OK;
    info->ts_ns = slot->ts_ns;
    info->seq = slot->seq;
    info->wirelen = slot->wirelen;
    info->caplen = slot->caplen;

    rd_init(&rd, slot->data, slot->caplen);
    rc = prs->linktype == LINK_SLL2 ? proto_sll2(&rd, info)
                                    : proto_eth(&rd, info);
    if (rc == PRS_OK)
        rc = parse_l3(&rd, info, &prs->ev);
    if (rc == PRS_OK)
        rc = parse_l4(&rd, info);
    if (rc == PRS_OK) {
        info->app = (uint8_t)app_for(&rd, info);
        if (info->app != APP_NONE)
            info->layers |= L_APP;
        prs->app_rc = parse_app(&rd, info, &prs->ev);
    }

    if (prs->ev.type != EV_NONE) {
        prs->ev.ts_ns = slot->ts_ns;
        prs->ev.seq = slot->seq;
    }

    if ((rc == PRS_SHORT || prs->app_rc == PRS_SHORT) &&
        slot->caplen < slot->wirelen)
        info->truncated = 1;
    return rc;
}

void parser_account(parser_mt *prs, parse_rc_mt rc) {
    prs_counters_mt *c = &prs->counters;

    atomic_fetch_add(&c->parsed, 1);
    if (rc == PRS_OTHER)
        atomic_fetch_add(&c->other, 1);
    else if ((rc == PRS_SHORT && !prs->info.truncated) || rc == PRS_BAD)
        atomic_fetch_add(&c->malformed, 1);
    if (prs->app_rc == PRS_BAD ||
        (prs->app_rc == PRS_SHORT && !prs->info.truncated))
        atomic_fetch_add(&c->app_bad, 1);
    if (prs->info.is_frag != FRAG_NONE)
        atomic_fetch_add(&c->frag, 1);
    if (prs->ev.type != EV_NONE)
        atomic_fetch_add(&c->events, 1);
    if (prs->info.layers & L_ARP)
        atomic_fetch_add(&c->per_proto[PROTO_ARP], 1);
    if (prs->info.layers & L_IP4)
        atomic_fetch_add(&c->per_proto[PROTO_IP4], 1);
    if (prs->info.layers & L_IP6)
        atomic_fetch_add(&c->per_proto[PROTO_IP6], 1);
    if (prs->info.layers & L_TCP)
        atomic_fetch_add(&c->per_proto[PROTO_TCP], 1);
    if (prs->info.layers & L_UDP)
        atomic_fetch_add(&c->per_proto[PROTO_UDP], 1);
    if (prs->info.layers & L_ICMP)
        atomic_fetch_add(&c->per_proto[PROTO_ICMP], 1);
    if (prs->info.layers & L_ICMP6)
        atomic_fetch_add(&c->per_proto[PROTO_ICMP6], 1);
    if (prs->info.layers & L_APP)
        atomic_fetch_add(&c->per_proto[app_proto[prs->info.app]], 1);
}

static int fmt_mac(char *buf, size_t n, const uint8_t *m) {
    return snprintf(buf, n, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2],
                    m[3], m[4], m[5]);
}

static int fmt_ip(char *buf, size_t n, uint8_t family, const uint8_t *a) {
    char tmp[INET6_ADDRSTRLEN];

    if (family == 6)
        return snprintf(buf, n, "%s",
                        inet_ntop(AF_INET6, a, tmp, sizeof tmp) ? tmp : "?");
    return snprintf(buf, n, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

static void fmt_addr(char *buf, size_t n, const pkt_info_mt *info, int src) {
    if (info->layers & (L_IP4 | L_IP6))
        fmt_ip(buf, n, info->family, src ? info->src_ip : info->dst_ip);
    else
        fmt_mac(buf, n, src ? info->src_mac : info->dst_mac);
}

static void fmt_port(char *buf, size_t n, const pkt_info_mt *info, int src) {
    if (info->layers & (L_TCP | L_UDP))
        snprintf(buf, n, "%u",
                 (unsigned)(src ? info->src_port : info->dst_port));
    else
        buf[0] = '\0';
}

static const char *proto_name(const pkt_info_mt *info) {
    if (info->layers & L_TCP)
        return "tcp";
    if (info->layers & L_UDP)
        return "udp";
    if (info->layers & L_ICMP)
        return "icmp";
    if (info->layers & L_ICMP6)
        return "icmp6";
    if (info->layers & L_ARP)
        return "arp";
    if (info->layers & L_IP4)
        return "ip4";
    if (info->layers & L_IP6)
        return "ip6";
    return "eth";
}

static void fmt_info(char *buf, size_t n, const pkt_info_mt *info) {
    static const char names[] = "FSRPAUEC";
    char flags[9];
    int k = 0;

    if (info->layers & L_TCP) {
        for (int i = 0; i < 8; i++)
            if (info->tcp_flags & (1u << i))
                flags[k++] = names[i];
        flags[k] = '\0';
        snprintf(buf, n, "%s %u", k ? flags : "-", (unsigned)info->payload_len);
    } else if (info->layers & L_UDP) {
        snprintf(buf, n, "%u", (unsigned)info->payload_len);
    } else if (info->layers & (L_ICMP | L_ICMP6)) {
        snprintf(buf, n, "%u/%u", (unsigned)info->icmp_type,
                 (unsigned)info->icmp_code);
    } else if (info->layers & (L_IP4 | L_IP6)) {
        snprintf(buf, n, "p%u", (unsigned)info->ip_proto);
    } else if (info->layers & L_ARP) {
        buf[0] = '\0';
    } else {
        snprintf(buf, n, "0x%04x", (unsigned)info->ethertype);
    }
}

static void col(int c, const char *v) {
    int n = printf("%-*s", col_w[c], v);

    if (n >= col_w[c])
        putchar(' ');
}

static void print_header(void) {
    static const char *const names[] = {"#",      "len",   "proto",
                                        "source", "sport", "destination",
                                        "dport",  "info",  "app"};

    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        col((int)i, names[i]);
    putchar('\n');
}

static void on_packet(parser_mt *prs, parse_rc_mt rc) {
    const pkt_info_mt *info = &prs->info;
    char seq[24], len[12], src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    char sp[8], dp[8], inf[32];

    if (!prs->dump)
        return;
    snprintf(seq, sizeof seq, "%llu", (unsigned long long)info->seq);
    snprintf(len, sizeof len, "%u", (unsigned)info->wirelen);
    fmt_addr(src, sizeof src, info, 1);
    fmt_addr(dst, sizeof dst, info, 0);
    fmt_port(sp, sizeof sp, info, 1);
    fmt_port(dp, sizeof dp, info, 0);
    fmt_info(inf, sizeof inf, info);
    col(0, seq);
    col(1, len);
    col(2, proto_name(info));
    col(3, src);
    col(4, sp);
    col(5, dst);
    col(6, dp);
    col(7, inf);
    col(8, app_names[info->app]);
    if (info->layers & L_VLAN)
        printf("v%u ", (unsigned)info->vlan);
    if (info->is_frag != FRAG_NONE)
        printf("frag ");
    if (info->truncated)
        printf("trunc");
    else if (rc != PRS_OK)
        printf("%s", rc_names[rc]);
    else if (prs->app_rc != PRS_OK)
        printf("%s-bad", app_names[info->app]);
    putchar('\n');
}

static void dump_arp(const ev_arp_mt *a) {
    char sip[INET6_ADDRSTRLEN], tip[INET6_ADDRSTRLEN], smac[18];

    fmt_ip(sip, sizeof sip, 4, a->sender_ip);
    fmt_ip(tip, sizeof tip, 4, a->target_ip);
    fmt_mac(smac, sizeof smac, a->sender_mac);
    if (a->opcode == ARP_REQUEST)
        printf("who-has %s tell %s", tip, sip);
    else
        printf("%s is-at %s", sip, smac);
    printf("%s%s\n", a->gratuitous ? " grat" : "", a->probe ? " probe" : "");
}
static const char *dns_type_name(uint16_t t, char *buf, size_t n) {
    switch (t) {
    case 1:
        return "A";
    case 2:
        return "NS";
    case 5:
        return "CNAME";
    case 6:
        return "SOA";
    case 12:
        return "PTR";
    case 15:
        return "MX";
    case 16:
        return "TXT";
    case 28:
        return "AAAA";
    case 33:
        return "SRV";
    case 65:
        return "HTTPS";
    case 255:
        return "ANY";
    default:
        snprintf(buf, n, "TYPE%u", (unsigned)t);
        return buf;
    }
}

static void dump_dns(const ev_dns_mt *d) {
    char tbuf[16], ip[INET6_ADDRSTRLEN];

    printf("%s 0x%04x %s %s", d->qr ? "resp" : "query", (unsigned)d->id,
           d->qname, dns_type_name(d->qtype, tbuf, sizeof tbuf));
    if (d->qr)
        printf(" rc=%u an=%u", (unsigned)d->rcode, (unsigned)d->ancount);
    for (uint8_t i = 0; i < d->naddrs; i++) {
        fmt_ip(ip, sizeof ip, d->addrs[i].family, d->addrs[i].addr);
        printf(" %s/%u", ip, (unsigned)d->addrs[i].ttl);
    }
    printf("%s\n", d->trunc ? " trunc" : "");
}

static void dump_nd(const ev_nd_mt *nd) {
    static const char *const names[] = {"rs", "ra", "ns", "na"};
    char ip[INET6_ADDRSTRLEN], mac[18];

    printf("%s", names[nd->type - ND_RS]);
    if (nd->type == ND_NS || nd->type == ND_NA) {
        fmt_ip(ip, sizeof ip, 6, nd->target);
        printf(" %s", ip);
    }
    if (nd->has_lladdr) {
        fmt_mac(mac, sizeof mac, nd->lladdr);
        printf(" %s %s", nd->type == ND_NA ? "is-at" : "from", mac);
    }
    if (nd->type == ND_NA && nd->flags)
        printf(" %s%s%s", nd->flags & ND_FLAG_R ? "R" : "",
               nd->flags & ND_FLAG_S ? "S" : "",
               nd->flags & ND_FLAG_O ? "O" : "");
    if (nd->type == ND_RA)
        printf(" %s%s", nd->flags & ND_RA_M ? "M" : "",
               nd->flags & ND_RA_O ? "O" : "");
    putchar('\n');
}

static const char *dhcp_type_name(const ev_dhcp_mt *d) {
    static const char *const v4[] = {"?",       "discover", "offer",
                                     "request", "decline",  "ack",
                                     "nak",     "release",  "inform"};
    static const char *const v6[] = {
        "?",      "solicit", "advertise", "request", "confirm",     "renew",
        "rebind", "reply",   "release",   "decline", "reconfigure", "info-req"};

    if (d->version == 4)
        return d->msg_type < sizeof v4 / sizeof v4[0] ? v4[d->msg_type] : "?";
    return d->msg_type < sizeof v6 / sizeof v6[0] ? v6[d->msg_type] : "?";
}

static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 0;
    return 1;
}

static void print_hex(const char *label, const uint8_t *p, uint8_t n) {
    printf(" %s ", label);
    for (uint8_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static void dump_dhcp(const ev_dhcp_mt *d) {
    size_t alen = d->version == 4 ? 4 : 16;
    char ip[INET6_ADDRSTRLEN], mac[18];

    printf("dhcp%u %s xid 0x%x", (unsigned)d->version, dhcp_type_name(d),
           (unsigned)d->xid);
    if (!all_zero(d->client_mac, 6)) {
        fmt_mac(mac, sizeof mac, d->client_mac);
        printf(" mac %s", mac);
    }
    if (d->client_duid_len && d->version == 6)
        print_hex("duid", d->client_duid, d->client_duid_len);
    if (d->hostname[0])
        printf(" host %s", d->hostname);
    if (!all_zero(d->requested_ip, alen)) {
        fmt_ip(ip, sizeof ip, d->version, d->requested_ip);
        printf(" req %s", ip);
    }
    if (!all_zero(d->yiaddr, alen)) {
        fmt_ip(ip, sizeof ip, d->version, d->yiaddr);
        printf(" addr %s", ip);
    }
    if (d->version == 4 && d->server_id_len == 4) {
        fmt_ip(ip, sizeof ip, 4, d->server_id);
        printf(" server %s", ip);
    } else if (d->server_id_len) {
        print_hex("server", d->server_id, d->server_id_len);
    }
    printf("%s\n", d->trunc ? " trunc" : "");
}

static int is_grease(uint16_t v) {
    return (v & 0x0F0F) == 0x0A0A && (v >> 8) == (v & 0xFF);
}

static const char *tls_version(const ev_tls_mt *t) {
    uint16_t best = t->hello_version;

    for (uint8_t i = 0; i < t->n_versions; i++)
        if (!is_grease(t->versions[i]) && t->versions[i] > best)
            best = t->versions[i];
    switch (best) {
    case 0x0304:
        return "1.3";
    case 0x0303:
        return "1.2";
    case 0x0302:
        return "1.1";
    case 0x0301:
        return "1.0";
    default:
        return "?";
    }
}

static void dump_tls(const ev_tls_mt *t) {
    printf("tls %s v%s", t->sni[0] ? t->sni : "-", tls_version(t));
    for (uint8_t i = 0; i < t->n_alpn; i++)
        printf("%s%s", i == 0 ? " alpn " : ",", t->alpn[i]);
    printf(" c=%u e=%u g=%u", (unsigned)t->n_ciphers, (unsigned)t->n_exts,
           (unsigned)t->n_groups);
    printf("%s\n", t->trunc ? " trunc" : "");
}

static void on_flow(const flow_record_mt *r, void *ctx) {
    static const char *const ends[] = {"idle", "active", "closed", "evict",
                                       "end"};
    static const char letters[] = "FSRPAUEC";
    const parser_mt *prs = ctx;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], sp[8], dp[8];
    char tmp[48], flags[2][9];
    uint64_t dur = r->last_ns - r->first_ns;
    const char *proto = r->proto == IPP_TCP     ? "tcp"
                        : r->proto == IPP_UDP   ? "udp"
                        : r->proto == IPP_ICMP  ? "icmp"
                        : r->proto == IPP_ICMP6 ? "icmp6"
                                                : "ip";

    if (prs->exp != NULL) {
        exp_msg_mt *m = expq_reserve(prs->exp);

        if (m != NULL) {
            m->kind = EXP_FLOW;
            m->u.flow = *r;
            expq_commit(prs->exp);
        }
    }
    if (!prs->dump)
        return;
    fmt_ip(src, sizeof src, r->family, r->src_ip);
    fmt_ip(dst, sizeof dst, r->family, r->dst_ip);
    snprintf(sp, sizeof sp, "%u", (unsigned)r->src_port);
    snprintf(dp, sizeof dp, "%u", (unsigned)r->dst_port);
    col(0, "flow");
    snprintf(tmp, sizeof tmp, "%llu",
             (unsigned long long)(r->bytes[0] + r->bytes[1]));
    col(1, tmp);
    col(2, proto);
    col(3, src);
    col(4, r->proto == IPP_TCP || r->proto == IPP_UDP ? sp : "");
    col(5, dst);
    col(6, r->proto == IPP_TCP || r->proto == IPP_UDP ? dp : "");
    snprintf(tmp, sizeof tmp, "%llu/%llu", (unsigned long long)r->pkts[0],
             (unsigned long long)r->pkts[1]);
    col(7, tmp);
    col(8, app_names[r->app]);
    for (int d = 0; d < 2; d++) {
        int k = 0;

        for (int i = 0; i < 8; i++)
            if (r->tcp_flags[d] & (1u << i))
                flags[d][k++] = letters[i];
        flags[d][k] = '\0';
    }
    if (r->proto == IPP_TCP)
        printf("%s/%s ", flags[0][0] ? flags[0] : "-",
               flags[1][0] ? flags[1] : "-");
    printf("%llu.%03llus %s\n", (unsigned long long)(dur / 1000000000ull),
           (unsigned long long)(dur / 1000000ull % 1000ull), ends[r->end]);
}

static void export_event(parser_mt *prs) {
    const pkt_info_mt *info = &prs->info;
    exp_msg_mt *m;
    exp_pkt_mt *p;

    if (prs->exp == NULL || (m = expq_reserve(prs->exp)) == NULL)
        return;
    m->kind = EXP_EVENT;
    m->u.event.ev = prs->ev;
    p = &m->u.event.pkt;
    memset(p, 0, sizeof *p);
    if (info->layers & (L_IP4 | L_IP6)) {
        p->family = info->family;
        p->ip_proto = info->ip_proto;
        memcpy(p->src_ip, info->src_ip, sizeof p->src_ip);
        memcpy(p->dst_ip, info->dst_ip, sizeof p->dst_ip);
    }
    if (info->layers & (L_TCP | L_UDP)) {
        p->has_ports = 1;
        p->src_port = info->src_port;
        p->dst_port = info->dst_port;
    }
    if (!all_zero(info->src_mac, sizeof info->src_mac)) {
        p->has_mac = 1;
        memcpy(p->src_mac, info->src_mac, sizeof p->src_mac);
    }
    p->vlan = info->vlan;
    expq_commit(prs->exp);
}

static void on_event(parser_mt *prs) {
    if (!prs->dump)
        return;
    printf("%*s", EV_INDENT, "");
    switch (prs->ev.type) {
    case EV_ARP:
        dump_arp(&prs->ev.u.arp);
        break;
    case EV_DNS:
        dump_dns(&prs->ev.u.dns);
        break;
    case EV_ND:
        dump_nd(&prs->ev.u.nd);
        break;
    case EV_DHCP:
        dump_dhcp(&prs->ev.u.dhcp);
        break;
    case EV_TLS:
        dump_tls(&prs->ev.u.tls);
        break;
    default:
        printf("event %d\n", (int)prs->ev.type);
        break;
    }
}

void parser_snapshot(parser_mt *prs, prs_stats_mt *s) {
    prs_counters_mt *c = &prs->counters;

    s->parsed = atomic_load(&c->parsed);
    s->malformed = atomic_load(&c->malformed);
    s->app_bad = atomic_load(&c->app_bad);
    s->other = atomic_load(&c->other);
    s->frag = atomic_load(&c->frag);
    s->events = atomic_load(&c->events);
    for (int i = 0; i < PROTO_COUNT; i++)
        s->per_proto[i] = atomic_load(&c->per_proto[i]);
}

static int flow_wants(const parser_mt *prs, parse_rc_mt rc) {
    const pkt_info_mt *info = &prs->info;

    if (!(info->layers & (L_IP4 | L_IP6)) || info->is_frag == FRAG_LATER)
        return 0;
    return rc == PRS_OK || rc == PRS_OTHER || info->truncated;
}

static uint64_t realtime_ns(void) {
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void idle_sweep(parser_mt *prs) {
    uint64_t now;

    if (prs->flows == NULL || !prs->live)
        return;
    now = realtime_ns();
    if (now >= prs->flows->last_sweep_ns + FLOW_SWEEP_NS)
        flow_sweep(prs->flows, now);
}

static void parser_loop(parser_thread_args_mt *args) {
    parser_mt *prs = args->prs;

    if (prs->dump)
        print_header();
    for (;;) {
        uint32_t n;

        for (n = 0; n < args->batch; n++) {
            pkt_slot_mt *slot = ring_pop(args->ready, 0);
            if (slot == NULL)
                break;
            parse_rc_mt rc = parse_packet(prs, slot);
            parser_account(prs, rc);
            on_packet(prs, rc);
            if (prs->ev.type != EV_NONE) {
                export_event(prs);
                on_event(prs);
            }
            if (prs->flows != NULL && flow_wants(prs, rc))
                flow_update(prs->flows, &prs->info);
            pool_put(args->pool, slot);
        }
        if (ring_is_done(args->ready))
            break;
        if (n == 0)
            idle_sweep(prs);
        sched_yield();
    }
    if (prs->flows != NULL)
        flow_flush(prs->flows);
}

void *parser_thread(void *arg) {
    parser_thread_args_mt *args = arg;

    if (scheduler_set_deadline(args->runtime_ns, args->deadline_ns,
                               args->period_ns, &args->einf) != ERR_OK ||
        scheduler_drop_caps(&args->einf) != ERR_OK) {
        scheduler_report(args->startup, &args->einf);
        atomic_store(&args->prs->done, 1);
        return NULL;
    }
    scheduler_report(args->startup, NULL);

    parser_loop(args);

    fflush(stdout);
    atomic_store(&args->prs->done, 1);
    return NULL;
}
