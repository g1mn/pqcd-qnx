#include "pqc_queue.h"
#include <stdlib.h>

int pqc_queue_init(pqc_queue_t *q) {
    if (!q) {
        return -1;
    }
    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->cond, NULL);
    q->head = NULL;
    q->tail = NULL;
    q->count = 0;
    q->closed = false;
    return 0;
}

int pqc_queue_push(pqc_queue_t *q, pqc_work_item_t *item) {
    if (!q || !item) {
        return -1;
    }
    item->next = NULL;

    pthread_mutex_lock(&q->lock);
    if (q->closed) {
        pthread_mutex_unlock(&q->lock);
        return -1;
    }
    if (q->tail) {
        q->tail->next = item;
        q->tail = item;
    } else {
        q->head = item;
        q->tail = item;
    }
    q->count++;
    pthread_cond_signal(&q->cond);
    pthread_mutex_unlock(&q->lock);
    return 0;
}

pqc_work_item_t *pqc_queue_pop(pqc_queue_t *q) {
    if (!q) {
        return NULL;
    }
    pthread_mutex_lock(&q->lock);
    while (!q->head && !q->closed) {
        pthread_cond_wait(&q->cond, &q->lock);
    }
    if (!q->head) {
        pthread_mutex_unlock(&q->lock);
        return NULL;
    }
    pqc_work_item_t *item = q->head;
    q->head = item->next;
    if (!q->head) {
        q->tail = NULL;
    }
    q->count--;
    item->next = NULL;
    pthread_mutex_unlock(&q->lock);
    return item;
}

void pqc_queue_close(pqc_queue_t *q) {
    if (!q) {
        return;
    }
    pthread_mutex_lock(&q->lock);
    q->closed = true;
    pthread_cond_broadcast(&q->cond);
    pthread_mutex_unlock(&q->lock);
}

void pqc_queue_destroy(pqc_queue_t *q) {
    if (!q) {
        return;
    }
    pthread_mutex_lock(&q->lock);
    q->closed = true;
    pthread_cond_broadcast(&q->cond);
    pqc_work_item_t *curr = q->head;
    while (curr) {
        pqc_work_item_t *next = curr->next;
        free(curr->req_buf);
        free(curr);
        curr = next;
    }
    q->head = NULL;
    q->tail = NULL;
    q->count = 0;
    pthread_mutex_unlock(&q->lock);

    pthread_mutex_destroy(&q->lock);
    pthread_cond_destroy(&q->cond);
}
