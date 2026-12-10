#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "exporter.h"

static uint32_t pow2_at_least(uint32_t n)
{
    uint32_t p = 1;

    while (p < n)
        p <<= 1;
    return p;
}

error_code_mt expq_init(exp_queue_mt *q, uint32_t slots, error_info_mt *einf)
{
    uint32_t n;

    memset(q, 0, sizeof *q);
    if (slots == 0 || slots > (1u << 24))
        return error_fail(einf, ERR_NOMEM, "expq_init", "bad size");
    n = pow2_at_least(slots);
    q->msgs = calloc(n, sizeof *q->msgs);
    if (q->msgs == NULL)
        return error_fail(einf, ERR_NOMEM, "expq_init", strerror(errno));
    q->mask = n - 1;
    atomic_init(&q->head, 0);
    atomic_init(&q->tail, 0);
    atomic_init(&q->drops, 0);
    return ERR_OK;
}

void expq_destroy(exp_queue_mt *q)
{
    free(q->msgs);
    q->msgs = NULL;
}

exp_msg_mt *expq_reserve(exp_queue_mt *q)
{
    uint32_t t = atomic_load_explicit(&q->tail, memory_order_relaxed);
    uint32_t h = atomic_load_explicit(&q->head, memory_order_acquire);

    if (t - h > q->mask) {
        atomic_fetch_add_explicit(&q->drops, 1, memory_order_relaxed);
        return NULL;
    }
    return &q->msgs[t & q->mask];
}

void expq_commit(exp_queue_mt *q)
{
    uint32_t t = atomic_load_explicit(&q->tail, memory_order_relaxed);

    atomic_store_explicit(&q->tail, t + 1, memory_order_release);
}

exp_msg_mt *expq_peek(exp_queue_mt *q)
{
    uint32_t h = atomic_load_explicit(&q->head, memory_order_relaxed);
    uint32_t t = atomic_load_explicit(&q->tail, memory_order_acquire);

    if (h == t)
        return NULL;
    return &q->msgs[h & q->mask];
}

void expq_release(exp_queue_mt *q)
{
    uint32_t h = atomic_load_explicit(&q->head, memory_order_relaxed);

    atomic_store_explicit(&q->head, h + 1, memory_order_release);
}

uint32_t expq_count(exp_queue_mt *q)
{
    uint32_t t = atomic_load_explicit(&q->tail, memory_order_acquire);
    uint32_t h = atomic_load_explicit(&q->head, memory_order_acquire);

    return t - h;
}
