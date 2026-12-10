#ifndef EXPORTER_H
#define EXPORTER_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include "errors.h"
#include "flow.h"
#include "proto.h"
#include "scheduler.h"

#define EXP_LINE_MAX   8192
#define EXP_OUT_SIZE   (1u << 20)
#define EXP_STATS_NS   1000000000ull
#define EXP_IDLE_MS     1
#define EXP_FLUSH_MS   1000

typedef enum exp_kind {
    EXP_FLOW  = 1,
    EXP_EVENT = 2,
} exp_kind_mt;

typedef struct exp_pkt {
    uint8_t  family;
    uint8_t  ip_proto;
    uint8_t  has_ports;
    uint8_t  has_mac;
    uint16_t vlan;
    uint16_t src_port, dst_port;
    uint8_t  src_ip[16], dst_ip[16];
    uint8_t  src_mac[6];
} exp_pkt_mt;

typedef struct exp_msg {
    exp_kind_mt kind;
    union {
        flow_record_mt flow;
        struct {
            event_mt   ev;
            exp_pkt_mt pkt;
        } event;
    } u;
} exp_msg_mt;

typedef struct exp_queue {
    exp_msg_mt      *msgs;
    uint32_t         mask;
    _Atomic uint32_t head;
    _Atomic uint32_t tail;
    _Atomic uint64_t drops;
} exp_queue_mt;

error_code_mt expq_init(exp_queue_mt *q, uint32_t slots, error_info_mt *einf);
void expq_destroy(exp_queue_mt *q);
exp_msg_mt *expq_reserve(exp_queue_mt *q);
void expq_commit(exp_queue_mt *q);
exp_msg_mt *expq_peek(exp_queue_mt *q);
void expq_release(exp_queue_mt *q);
uint32_t expq_count(exp_queue_mt *q);

typedef struct exp_stats {
    uint64_t captured, bytes, engine_drop, truncated, k_recv, k_drop, k_ifdrop;
    uint64_t parsed, malformed, app_bad, other, frag, events;
    uint64_t flows, flows_out, evicted;
    uint64_t sent, q_drop, unsent, clients;
} exp_stats_mt;

typedef void (*exp_stats_fn)(void *ctx, exp_stats_mt *out);

typedef struct jw {
    char  *buf;
    size_t cap, len;
    int    first;
    int    err;
} jw_mt;

void jw_init(jw_mt *w, char *buf, size_t cap);
size_t exp_format_flow(jw_mt *w, const flow_record_mt *r);
size_t exp_format_event(jw_mt *w, const event_mt *ev, const exp_pkt_mt *pkt);
size_t exp_format_stats(jw_mt *w, uint64_t now_ns, const exp_stats_mt *s);
size_t exp_format(jw_mt *w, const exp_msg_mt *m);

typedef struct exp_counters {
    _Atomic uint64_t sent;
    _Atomic uint64_t unsent;
    _Atomic uint64_t clients;
} exp_counters_mt;

typedef struct exporter {
    int          listen_fd;
    int          client_fd;
    char         path[108];
    exp_queue_mt queue;
    char        *out;
    size_t       out_len, out_off;
    char         line[EXP_LINE_MAX];
    exp_counters_mt counters;
    atomic_int   done;
} exporter_mt;

error_code_mt exp_open(exporter_mt *exp, const char *path, uint32_t slots,
                       error_info_mt *einf);
int exp_wait_client(exporter_mt *exp, int timeout_ms);
void exp_close(exporter_mt *exp);
void exp_snapshot(exporter_mt *exp, uint64_t *sent, uint64_t *q_drop,
                  uint64_t *unsent, uint64_t *clients);

typedef struct exporter_thread_args {
    exporter_mt          *exp;
    scheduler_startup_mt *startup;
    atomic_int           *producer_done;
    exp_stats_fn          stats;
    void                 *stats_ctx;
    uint32_t batch;
    error_info_mt         einf;
} exporter_thread_args_mt;

void *exporter_thread(void *arg);

#endif
