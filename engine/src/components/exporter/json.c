#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "exporter.h"

static const char *const end_names[] = {
    [FLOW_END_IDLE] = "idle",     [FLOW_END_ACTIVE] = "active",
    [FLOW_END_CLOSED] = "closed", [FLOW_END_EVICT] = "evict",
    [FLOW_END_SHUTDOWN] = "end",
};

static const char *const app_names[] = {
    [APP_NONE] = "",       [APP_DNS] = "dns", [APP_DHCP] = "dhcp",
    [APP_DHCP6] = "dhcp6", [APP_TLS] = "tls", [APP_ND] = "nd",
};

static const char *const ev_names[] = {
    [EV_NONE] = "none", [EV_ARP] = "arp",   [EV_ND] = "nd",
    [EV_DNS] = "dns",   [EV_DHCP] = "dhcp", [EV_TLS] = "tls",
};

void jw_init(jw_mt *w, char *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->first = 1;
    w->err = 0;
    if (cap > 0)
        buf[0] = '\0';
}

static void put(jw_mt *w, const char *s, size_t n) {
    if (w->err || n >= w->cap - w->len) {
        w->err = 1;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void putc_(jw_mt *w, char c) { put(w, &c, 1); }

__attribute__((format(printf, 2, 3))) static void putf(jw_mt *w,
                                                       const char *fmt, ...) {
    va_list ap;
    size_t room;
    int n;

    if (w->err)
        return;
    room = w->cap - w->len;
    va_start(ap, fmt);
    n = vsnprintf(w->buf + w->len, room, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= room) {
        w->err = 1;
        w->buf[w->len] = '\0';
        return;
    }
    w->len += (size_t)n;
}

static void obj_open(jw_mt *w) {
    putc_(w, '{');
    w->first = 1;
}

static void obj_close(jw_mt *w) {
    putc_(w, '}');
    w->first = 0;
}

static void key(jw_mt *w, const char *name) {
    if (!w->first)
        putc_(w, ',');
    w->first = 0;
    putf(w, "\"%s\":", name);
}

static void str_val(jw_mt *w, const char *s) {
    putc_(w, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            putc_(w, '\\');
            putc_(w, (char)*p);
        } else if (*p < 0x20 || *p >= 0x7F) {
            putf(w, "\\u%04x", (unsigned)*p);
        } else {
            putc_(w, (char)*p);
        }
    }
    putc_(w, '"');
}

static void k_str(jw_mt *w, const char *name, const char *s) {
    key(w, name);
    str_val(w, s);
}

static void k_uint(jw_mt *w, const char *name, uint64_t v) {
    key(w, name);
    putf(w, "%llu", (unsigned long long)v);
}

static void k_bool(jw_mt *w, const char *name, int v) {
    key(w, name);
    put(w, v ? "true" : "false", v ? 4 : 5);
}

static void k_secs(jw_mt *w, const char *name, uint64_t ns) {
    key(w, name);
    putf(w, "%llu.%06llu", (unsigned long long)(ns / 1000000000ull),
         (unsigned long long)(ns % 1000000000ull / 1000ull));
}

static void ip_val(jw_mt *w, uint8_t family, const uint8_t *a) {
    char tmp[INET6_ADDRSTRLEN];

    if (family == 6 && inet_ntop(AF_INET6, a, tmp, sizeof tmp) != NULL)
        putf(w, "\"%s\"", tmp);
    else
        putf(w, "\"%u.%u.%u.%u\"", a[0], a[1], a[2], a[3]);
}

static void k_ip(jw_mt *w, const char *name, uint8_t family, const uint8_t *a) {
    key(w, name);
    ip_val(w, family, a);
}

static void k_mac(jw_mt *w, const char *name, const uint8_t *m) {
    key(w, name);
    putf(w, "\"%02x:%02x:%02x:%02x:%02x:%02x\"", m[0], m[1], m[2], m[3], m[4],
         m[5]);
}

static void k_hex(jw_mt *w, const char *name, const uint8_t *p, size_t n) {
    key(w, name);
    putc_(w, '"');
    for (size_t i = 0; i < n; i++)
        putf(w, "%02x", p[i]);
    putc_(w, '"');
}

static void k_u16s(jw_mt *w, const char *name, const uint16_t *v, size_t n) {
    key(w, name);
    putc_(w, '[');
    for (size_t i = 0; i < n; i++)
        putf(w, i ? ",%u" : "%u", (unsigned)v[i]);
    putc_(w, ']');
}

static void k_u8s(jw_mt *w, const char *name, const uint8_t *v, size_t n) {
    key(w, name);
    putc_(w, '[');
    for (size_t i = 0; i < n; i++)
        putf(w, i ? ",%u" : "%u", (unsigned)v[i]);
    putc_(w, ']');
}

static void k_pair(jw_mt *w, const char *name, uint64_t a, uint64_t b) {
    key(w, name);
    putf(w, "[%llu,%llu]", (unsigned long long)a, (unsigned long long)b);
}

static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 0;
    return 1;
}

static size_t done(jw_mt *w) { return w->err ? 0 : w->len; }

size_t exp_format_flow(jw_mt *w, const flow_record_mt *r) {
    obj_open(w);
    k_str(w, "type", "flow");
    k_secs(w, "start", r->first_ns);
    k_secs(w, "end", r->last_ns);
    k_str(w, "reason",
          r->end < sizeof end_names / sizeof end_names[0] ? end_names[r->end]
                                                          : "?");
    k_uint(w, "proto", r->proto);
    if (r->app != APP_NONE && r->app < sizeof app_names / sizeof app_names[0])
        k_str(w, "app", app_names[r->app]);
    k_uint(w, "vlan", r->vlan);
    k_ip(w, "src", r->family, r->src_ip);
    k_uint(w, "sp", r->src_port);
    k_ip(w, "dst", r->family, r->dst_ip);
    k_uint(w, "dp", r->dst_port);
    k_pair(w, "pkts", r->pkts[0], r->pkts[1]);
    k_pair(w, "bytes", r->bytes[0], r->bytes[1]);
    k_pair(w, "flags", r->tcp_flags[0], r->tcp_flags[1]);
    k_secs(w, "iat_min", r->iat_min_ns);
    k_secs(w, "iat_mean", r->iat_mean_ns);
    k_secs(w, "iat_max", r->iat_max_ns);
    obj_close(w);
    return done(w);
}

static void ev_arp(jw_mt *w, const ev_arp_mt *a) {
    k_uint(w, "op", a->opcode);
    k_mac(w, "sender_mac", a->sender_mac);
    k_ip(w, "sender_ip", 4, a->sender_ip);
    k_mac(w, "target_mac", a->target_mac);
    k_ip(w, "target_ip", 4, a->target_ip);
    k_bool(w, "grat", a->gratuitous);
    k_bool(w, "probe", a->probe);
}

static void ev_nd(jw_mt *w, const ev_nd_mt *nd) {
    k_uint(w, "nd", nd->type);
    if (nd->type == ND_NS || nd->type == ND_NA)
        k_ip(w, "target", 6, nd->target);
    if (nd->has_lladdr)
        k_mac(w, "lladdr", nd->lladdr);
    k_uint(w, "flags", nd->flags);
}

static void ev_dns(jw_mt *w, const ev_dns_mt *d) {
    char qname[DNS_NAME_MAX];

    k_uint(w, "id", d->id);
    k_bool(w, "qr", d->qr);
    k_uint(w, "opcode", d->opcode);
    k_uint(w, "rcode", d->rcode);
    memcpy(qname, d->qname, sizeof qname);
    qname[sizeof qname - 1] = '\0';
    k_str(w, "qname", qname);
    k_uint(w, "qtype", d->qtype);
    k_uint(w, "qclass", d->qclass);
    k_uint(w, "ancount", d->ancount);
    key(w, "answers");
    putc_(w, '[');
    for (uint8_t i = 0; i < d->naddrs && i < DNS_ADDRS_MAX; i++) {
        if (i)
            putc_(w, ',');
        obj_open(w);
        k_ip(w, "ip", d->addrs[i].family, d->addrs[i].addr);
        k_uint(w, "ttl", d->addrs[i].ttl);
        obj_close(w);
    }
    putc_(w, ']');
    k_bool(w, "trunc", d->trunc);
}

static void ev_dhcp(jw_mt *w, const ev_dhcp_mt *d) {
    size_t alen = d->version == 4 ? 4 : 16;
    char host[DHCP_HOST_MAX];

    k_uint(w, "v", d->version);
    k_uint(w, "msg", d->msg_type);
    k_uint(w, "xid", d->xid);
    if (!all_zero(d->client_mac, 6))
        k_mac(w, "mac", d->client_mac);
    if (d->client_duid_len)
        k_hex(w, "duid", d->client_duid,
              d->client_duid_len < DHCP_DUID_MAX ? d->client_duid_len
                                                 : DHCP_DUID_MAX);
    memcpy(host, d->hostname, sizeof host);
    host[sizeof host - 1] = '\0';
    if (host[0])
        k_str(w, "host", host);
    if (!all_zero(d->requested_ip, alen))
        k_ip(w, "req", d->version, d->requested_ip);
    if (!all_zero(d->yiaddr, alen))
        k_ip(w, "addr", d->version, d->yiaddr);
    if (d->version == 4 && d->server_id_len == 4)
        k_ip(w, "server", 4, d->server_id);
    else if (d->server_id_len)
        k_hex(w, "server", d->server_id,
              d->server_id_len < DHCP_DUID_MAX ? d->server_id_len
                                               : DHCP_DUID_MAX);
    k_bool(w, "trunc", d->trunc);
}

#define CLAMP(n, max) ((n) < (max) ? (n) : (max))

static void ev_tls(jw_mt *w, const ev_tls_mt *t) {
    char sni[TLS_SNI_MAX];

    k_uint(w, "rec_ver", t->record_version);
    k_uint(w, "hello_ver", t->hello_version);
    memcpy(sni, t->sni, sizeof sni);
    sni[sizeof sni - 1] = '\0';
    if (sni[0])
        k_str(w, "sni", sni);
    k_u16s(w, "ciphers", t->ciphers, CLAMP(t->n_ciphers, TLS_CIPHERS_MAX));
    k_u16s(w, "exts", t->exts, CLAMP(t->n_exts, TLS_EXTS_MAX));
    k_u16s(w, "groups", t->groups, CLAMP(t->n_groups, TLS_GROUPS_MAX));
    k_u8s(w, "points", t->points, CLAMP(t->n_points, TLS_POINTS_MAX));
    k_u16s(w, "sig_algs", t->sig_algs, CLAMP(t->n_sig_algs, TLS_SIGALGS_MAX));
    k_u16s(w, "versions", t->versions, CLAMP(t->n_versions, TLS_VERSIONS_MAX));
    key(w, "alpn");
    putc_(w, '[');
    for (uint8_t i = 0; i < CLAMP(t->n_alpn, TLS_ALPN_MAX); i++) {
        char a[TLS_ALPN_LEN];

        memcpy(a, t->alpn[i], sizeof a);
        a[sizeof a - 1] = '\0';
        if (i)
            putc_(w, ',');
        str_val(w, a);
    }
    putc_(w, ']');
    k_bool(w, "trunc", t->trunc);
}

size_t exp_format_event(jw_mt *w, const event_mt *ev, const exp_pkt_mt *pkt) {
    if (ev->type <= EV_NONE || ev->type > EV_TLS)
        return 0;
    obj_open(w);
    k_str(w, "type", ev_names[ev->type]);
    k_secs(w, "t", ev->ts_ns);
    k_uint(w, "seq", ev->seq);
    if (pkt->family == 4 || pkt->family == 6) {
        k_ip(w, "src", pkt->family, pkt->src_ip);
        k_ip(w, "dst", pkt->family, pkt->dst_ip);
    }
    if (pkt->has_ports) {
        k_uint(w, "sp", pkt->src_port);
        k_uint(w, "dp", pkt->dst_port);
    }
    if (pkt->has_mac)
        k_mac(w, "eth_src", pkt->src_mac);
    if (pkt->vlan)
        k_uint(w, "vlan", pkt->vlan);

    switch (ev->type) {
    case EV_ARP:
        ev_arp(w, &ev->u.arp);
        break;
    case EV_ND:
        ev_nd(w, &ev->u.nd);
        break;
    case EV_DNS:
        ev_dns(w, &ev->u.dns);
        break;
    case EV_DHCP:
        ev_dhcp(w, &ev->u.dhcp);
        break;
    case EV_TLS:
        ev_tls(w, &ev->u.tls);
        break;
    default:
        break;
    }
    obj_close(w);
    return done(w);
}

size_t exp_format_stats(jw_mt *w, uint64_t now_ns, const exp_stats_mt *s) {
    obj_open(w);
    k_str(w, "type", "stats");
    k_secs(w, "t", now_ns);
    k_uint(w, "captured", s->captured);
    k_uint(w, "bytes", s->bytes);
    k_uint(w, "engine_drop", s->engine_drop);
    k_uint(w, "truncated", s->truncated);
    k_uint(w, "k_recv", s->k_recv);
    k_uint(w, "k_drop", s->k_drop);
    k_uint(w, "k_ifdrop", s->k_ifdrop);
    k_uint(w, "parsed", s->parsed);
    k_uint(w, "malformed", s->malformed);
    k_uint(w, "app_bad", s->app_bad);
    k_uint(w, "other", s->other);
    k_uint(w, "frag", s->frag);
    k_uint(w, "events", s->events);
    k_uint(w, "flows", s->flows);
    k_uint(w, "flows_out", s->flows_out);
    k_uint(w, "evicted", s->evicted);
    k_uint(w, "sent", s->sent);
    k_uint(w, "q_drop", s->q_drop);
    k_uint(w, "unsent", s->unsent);
    k_uint(w, "clients", s->clients);
    obj_close(w);
    return done(w);
}

size_t exp_format(jw_mt *w, const exp_msg_mt *m) {
    if (m->kind == EXP_FLOW)
        return exp_format_flow(w, &m->u.flow);
    if (m->kind == EXP_EVENT)
        return exp_format_event(w, &m->u.event.ev, &m->u.event.pkt);
    return 0;
}
