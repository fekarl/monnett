#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "flow.h"

#define FNV_PRIME 0x100000001b3ull

static uint64_t key_hash(const flow_table_mt *ft, const flow_key_mt *k) {
    const uint8_t *p = (const uint8_t *)k;
    uint64_t h = ft->seed;

    for (size_t i = 0; i < sizeof *k; i++) {
        h ^= p[i];
        h *= FNV_PRIME;
    }
    return h ^ (h >> 29);
}

static uint64_t make_seed(void) {
    uint64_t seed;
    struct timespec ts;

    if (getrandom(&seed, sizeof seed, GRND_NONBLOCK) == (ssize_t)sizeof seed)
        return seed;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 32);
}

static uint32_t pow2_at_least(uint32_t n) {
    uint32_t p = 1;

    while (p < n)
        p <<= 1;
    return p;
}

error_code_mt flow_init(flow_table_mt *ft, uint32_t capacity, uint64_t idle_ns,
                        uint64_t active_ns, error_info_mt *einf) {
    uint32_t nb;

    memset(ft, 0, sizeof *ft);
    if (capacity == 0 || capacity > (1u << 30))
        return error_fail(einf, ERR_NOMEM, "flow_init", "bad capacity");
    nb = pow2_at_least(capacity);
    ft->flows = calloc(capacity, sizeof *ft->flows);
    ft->buckets = malloc((size_t)nb * sizeof *ft->buckets);
    if (ft->flows == NULL || ft->buckets == NULL) {
        flow_destroy(ft);
        return error_fail(einf, ERR_NOMEM, "flow_init", "out of memory");
    }
    for (uint32_t i = 0; i < nb; i++)
        ft->buckets[i] = FLOW_NIL;
    for (uint32_t i = 0; i < capacity; i++)
        ft->flows[i].hnext = i + 1 < capacity ? i + 1 : FLOW_NIL;
    ft->capacity = capacity;
    ft->mask = nb - 1;
    ft->free_head = 0;
    ft->lru_head = ft->lru_tail = FLOW_NIL;
    ft->seed = make_seed();
    ft->idle_ns = idle_ns;
    ft->active_ns = active_ns;
    return ERR_OK;
}

void flow_destroy(flow_table_mt *ft) {
    free(ft->flows);
    free(ft->buckets);
    ft->flows = NULL;
    ft->buckets = NULL;
}

void flow_set_emit(flow_table_mt *ft, flow_emit_fn emit, void *ctx) {
    ft->emit = emit;
    ft->ctx = ctx;
}

static int side_cmp(const uint8_t *ip1, uint16_t p1, const uint8_t *ip2,
                    uint16_t p2) {
    int c = memcmp(ip1, ip2, 16);

    if (c != 0)
        return c;
    return (p1 > p2) - (p1 < p2);
}

static int make_key(const pkt_info_mt *info, flow_key_mt *k) {
    int src_is_a = side_cmp(info->src_ip, info->src_port, info->dst_ip,
                            info->dst_port) <= 0;

    memset(k, 0, sizeof *k);
    k->family = info->family;
    k->proto = info->ip_proto;
    k->vlan = info->vlan;
    if (src_is_a) {
        memcpy(k->ip_a, info->src_ip, 16);
        memcpy(k->ip_b, info->dst_ip, 16);
        k->port_a = info->src_port;
        k->port_b = info->dst_port;
    } else {
        memcpy(k->ip_a, info->dst_ip, 16);
        memcpy(k->ip_b, info->src_ip, 16);
        k->port_a = info->dst_port;
        k->port_b = info->src_port;
    }
    return src_is_a;
}

static void lru_unlink(flow_table_mt *ft, uint32_t i) {
    flow_mt *f = &ft->flows[i];

    if (f->prev != FLOW_NIL)
        ft->flows[f->prev].next = f->next;
    else
        ft->lru_head = f->next;
    if (f->next != FLOW_NIL)
        ft->flows[f->next].prev = f->prev;
    else
        ft->lru_tail = f->prev;
}

static void lru_append(flow_table_mt *ft, uint32_t i) {
    flow_mt *f = &ft->flows[i];

    f->prev = ft->lru_tail;
    f->next = FLOW_NIL;
    if (ft->lru_tail != FLOW_NIL)
        ft->flows[ft->lru_tail].next = i;
    else
        ft->lru_head = i;
    ft->lru_tail = i;
}

static void make_record(const flow_mt *f, flow_end_mt end, flow_record_mt *r) {
    const flow_key_mt *k = &f->key;
    uint64_t gaps = f->pkts[FLOW_FWD] + f->pkts[FLOW_REV];

    memset(r, 0, sizeof *r);
    r->family = k->family;
    r->proto = k->proto;
    r->app = f->app;
    r->end = (uint8_t)end;
    r->vlan = k->vlan;
    memcpy(r->src_ip, f->src_is_a ? k->ip_a : k->ip_b, 16);
    memcpy(r->dst_ip, f->src_is_a ? k->ip_b : k->ip_a, 16);
    r->src_port = f->src_is_a ? k->port_a : k->port_b;
    r->dst_port = f->src_is_a ? k->port_b : k->port_a;
    r->first_ns = f->first_ns;
    r->last_ns = f->last_ns;
    memcpy(r->pkts, f->pkts, sizeof r->pkts);
    memcpy(r->bytes, f->bytes, sizeof r->bytes);
    memcpy(r->tcp_flags, f->tcp_flags, sizeof r->tcp_flags);
    r->iat_min_ns = f->iat_min_ns;
    r->iat_max_ns = f->iat_max_ns;
    r->iat_mean_ns = gaps > 1 ? f->iat_sum_ns / (gaps - 1) : 0;
}

static void emit(flow_table_mt *ft, const flow_mt *f, flow_end_mt end) {
    flow_record_mt r;

    atomic_fetch_add(&ft->counters.exported, 1);
    if (ft->emit == NULL)
        return;
    make_record(f, end, &r);
    ft->emit(&r, ft->ctx);
}

static void remove_flow(flow_table_mt *ft, uint32_t i, flow_end_mt end) {
    flow_mt *f = &ft->flows[i];
    uint32_t *pp = &ft->buckets[key_hash(ft, &f->key) & ft->mask];

    emit(ft, f, end);
    while (*pp != i)
        pp = &ft->flows[*pp].hnext;
    *pp = f->hnext;
    lru_unlink(ft, i);
    f->hnext = ft->free_head;
    ft->free_head = i;
    atomic_fetch_sub(&ft->counters.active, 1);
}

static uint32_t find(flow_table_mt *ft, const flow_key_mt *k, uint32_t bucket) {
    uint32_t i = ft->buckets[bucket];

    while (i != FLOW_NIL && memcmp(&ft->flows[i].key, k, sizeof *k) != 0)
        i = ft->flows[i].hnext;
    return i;
}

static uint32_t create(flow_table_mt *ft, const flow_key_mt *k, int src_is_a,
                       const pkt_info_mt *info) {
    uint32_t i, bucket;
    flow_mt *f;

    if (ft->free_head == FLOW_NIL) {
        atomic_fetch_add(&ft->counters.evicted, 1);
        remove_flow(ft, ft->lru_head, FLOW_END_EVICT);
    }
    i = ft->free_head;
    f = &ft->flows[i];
    ft->free_head = f->hnext;

    memset(f, 0, sizeof *f);
    f->key = *k;
    f->src_is_a = (uint8_t)src_is_a;
    if ((info->layers & L_TCP) &&
        (info->tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK))
        f->src_is_a = (uint8_t)!src_is_a;
    f->first_ns = f->last_ns = info->ts_ns;

    bucket = (uint32_t)(key_hash(ft, k) & ft->mask);
    f->hnext = ft->buckets[bucket];
    ft->buckets[bucket] = i;
    lru_append(ft, i);
    atomic_fetch_add(&ft->counters.created, 1);
    atomic_fetch_add(&ft->counters.active, 1);
    return i;
}

static void reset_stats(flow_mt *f, uint64_t now) {
    memset(f->pkts, 0, sizeof f->pkts);
    memset(f->bytes, 0, sizeof f->bytes);
    memset(f->tcp_flags, 0, sizeof f->tcp_flags);
    f->iat_min_ns = f->iat_max_ns = f->iat_sum_ns = 0;
    f->first_ns = f->last_ns = now;
}

static void account(flow_mt *f, const pkt_info_mt *info, int dir) {
    uint64_t now = info->ts_ns;
    uint64_t gap = now > f->last_ns ? now - f->last_ns : 0;

    uint64_t seen = f->pkts[FLOW_FWD] + f->pkts[FLOW_REV];

    if (seen == 1) {
        f->iat_min_ns = f->iat_max_ns = gap;
    } else if (seen > 1) {
        if (gap < f->iat_min_ns)
            f->iat_min_ns = gap;
        if (gap > f->iat_max_ns)
            f->iat_max_ns = gap;
    }
    f->iat_sum_ns += gap;
    if (now > f->last_ns)
        f->last_ns = now;
    f->pkts[dir]++;
    f->bytes[dir] += info->ip_len;
    if (f->app == APP_NONE)
        f->app = info->app;
    if (info->layers & L_TCP) {
        f->tcp_flags[dir] |= info->tcp_flags;
        if (info->tcp_flags & TCP_FIN)
            f->fin |= (uint8_t)(1u << dir);
        if ((info->tcp_flags & TCP_RST) || f->fin == 3)
            f->closed = 1;
    }
}

static uint64_t timeout_of(const flow_table_mt *ft, const flow_mt *f) {
    return f->closed ? FLOW_CLOSE_NS : ft->idle_ns;
}

void flow_sweep(flow_table_mt *ft, uint64_t now_ns) {
    uint32_t i = ft->lru_head;
    uint64_t min_to = ft->idle_ns < FLOW_CLOSE_NS ? ft->idle_ns : FLOW_CLOSE_NS;

    ft->last_sweep_ns = now_ns;
    for (int n = 0; i != FLOW_NIL && n < FLOW_SWEEP_MAX; n++) {
        flow_mt *f = &ft->flows[i];
        uint32_t next = f->next;
        uint64_t age = now_ns > f->last_ns ? now_ns - f->last_ns : 0;

        if (age < min_to)
            break;
        if (age >= timeout_of(ft, f))
            remove_flow(ft, i, f->closed ? FLOW_END_CLOSED : FLOW_END_IDLE);
        i = next;
    }
}

void flow_update(flow_table_mt *ft, const pkt_info_mt *info) {
    flow_key_mt k;
    int src_is_a = make_key(info, &k);
    uint64_t now = info->ts_ns;
    uint32_t i;
    flow_mt *f;

    if (now >= ft->last_sweep_ns + FLOW_SWEEP_NS)
        flow_sweep(ft, now);
    i = find(ft, &k, (uint32_t)(key_hash(ft, &k) & ft->mask));

    if (i != FLOW_NIL) {
        f = &ft->flows[i];
        if (now > f->first_ns && now - f->first_ns >= ft->active_ns) {
            emit(ft, f, FLOW_END_ACTIVE);
            reset_stats(f, now);
        }
        lru_unlink(ft, i);
        lru_append(ft, i);
    } else {
        i = create(ft, &k, src_is_a, info);
        f = &ft->flows[i];
    }
    account(f, info, src_is_a == f->src_is_a ? FLOW_FWD : FLOW_REV);
}

void flow_flush(flow_table_mt *ft) {
    while (ft->lru_head != FLOW_NIL)
        remove_flow(ft, ft->lru_head, FLOW_END_SHUTDOWN);
}

void flow_snapshot(flow_table_mt *ft, flow_stats_mt *s) {
    s->created = atomic_load(&ft->counters.created);
    s->exported = atomic_load(&ft->counters.exported);
    s->evicted = atomic_load(&ft->counters.evicted);
    s->active = atomic_load(&ft->counters.active);
}
