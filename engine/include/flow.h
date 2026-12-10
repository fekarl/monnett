#ifndef FLOW_H
#define FLOW_H

#include <stdatomic.h>
#include <stdint.h>
#include "errors.h"
#include "proto.h"

#define FLOW_NIL        UINT32_MAX
#define FLOW_FWD        0
#define FLOW_REV        1
#define FLOW_CLOSE_NS   5000000000ull
#define FLOW_SWEEP_NS   1000000000ull
#define FLOW_SWEEP_MAX  4096

typedef enum flow_end {
    FLOW_END_IDLE     = 0,
    FLOW_END_ACTIVE   = 1,
    FLOW_END_CLOSED   = 2,
    FLOW_END_EVICT    = 3,
    FLOW_END_SHUTDOWN = 4,
} flow_end_mt;

typedef struct flow_key {
    uint8_t  family;
    uint8_t  proto;
    uint16_t vlan;
    uint16_t port_a, port_b;
    uint8_t  ip_a[16], ip_b[16];
} flow_key_mt;

typedef struct flow {
    flow_key_mt key;
    uint8_t  src_is_a;
    uint8_t  app;
    uint8_t  fin;
    uint8_t  closed;
    uint8_t  tcp_flags[2];
    uint64_t first_ns, last_ns;
    uint64_t pkts[2], bytes[2];
    uint64_t iat_min_ns, iat_max_ns, iat_sum_ns;
    uint32_t hnext, prev, next;
} flow_mt;

typedef struct flow_record {
    uint8_t  family, proto, app, end;
    uint16_t vlan;
    uint16_t src_port, dst_port;
    uint8_t  src_ip[16], dst_ip[16];
    uint64_t first_ns, last_ns;
    uint64_t pkts[2], bytes[2];
    uint8_t  tcp_flags[2];
    uint64_t iat_min_ns, iat_max_ns, iat_mean_ns;
} flow_record_mt;

typedef void (*flow_emit_fn)(const flow_record_mt *rec, void *ctx);

typedef struct flow_counters {
    _Atomic uint64_t created;
    _Atomic uint64_t exported;
    _Atomic uint64_t evicted;
    _Atomic uint32_t active;
} flow_counters_mt;

typedef struct flow_stats {
    uint64_t created, exported, evicted;
    uint32_t active;
} flow_stats_mt;

typedef struct flow_table {
    flow_mt     *flows;
    uint32_t    *buckets;
    uint32_t     capacity, mask;
    uint32_t     free_head, lru_head, lru_tail;
    uint64_t     seed;
    uint64_t     idle_ns, active_ns;
    uint64_t     last_sweep_ns;
    flow_emit_fn emit;
    void        *ctx;
    flow_counters_mt counters;
} flow_table_mt;

error_code_mt flow_init(flow_table_mt *ft, uint32_t capacity, uint64_t idle_ns,
                        uint64_t active_ns, error_info_mt *einf);
void flow_destroy(flow_table_mt *ft);
void flow_set_emit(flow_table_mt *ft, flow_emit_fn emit, void *ctx);
void flow_update(flow_table_mt *ft, const pkt_info_mt *info);
void flow_sweep(flow_table_mt *ft, uint64_t now_ns);
void flow_flush(flow_table_mt *ft);
void flow_snapshot(flow_table_mt *ft, flow_stats_mt *s);

#endif
