#ifndef PQC_QUEUE_H
#define PQC_QUEUE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <pthread.h>

typedef struct pqc_work_item {
    int client_fd;
    uint8_t *req_buf;
    size_t req_len;
    uint64_t t_recv_ns;
    void *user_data;
    struct pqc_work_item *next;
} pqc_work_item_t;

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    pqc_work_item_t *head;
    pqc_work_item_t *tail;
    size_t          count;
    bool            closed;
} pqc_queue_t;

int pqc_queue_init(pqc_queue_t *q);
int pqc_queue_push(pqc_queue_t *q, pqc_work_item_t *item);
pqc_work_item_t *pqc_queue_pop(pqc_queue_t *q);
void pqc_queue_close(pqc_queue_t *q);
void pqc_queue_destroy(pqc_queue_t *q);

#endif /* PQC_QUEUE_H */
