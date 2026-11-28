#include "pqc_stats.h"
#include "pqc_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <math.h>

/*
 * Per priority latency statistics (format in docs/PROTOCOL.md section 7).
 *
 * Real-time notes:
 * - The lock is held only for counter updates and one array store per request.
 *   Sorting for percentiles happens on a snapshot after the lock is released,
 *   so `cat /dev/pqc/stats` during a run does not stall service threads.
 * - Sample buffers are allocated the first time a priority level is seen,
 *   outside the lock. The first request at a new priority pays for that
 *   allocation; a measurement run should send warm-up requests first.
 * - The lock uses priority inheritance where the platform offers it.
 */

typedef struct {
    uint32_t count;
    uint32_t stored;
    uint32_t over_p2;
    uint32_t errors;
    uint32_t *tot_samples;
    uint32_t *svc_samples;
} prio_bucket_t;

static pthread_mutex_t g_stats_lock;
static pthread_once_t g_stats_once = PTHREAD_ONCE_INIT;
static prio_bucket_t g_buckets[PQC_MAX_PRIO];
static uint32_t g_p2_budget_ms = 50;

static void stats_lock_init(void) {
    pqc_mutex_init_pi(&g_stats_lock);
}

static void stats_lock(void) {
    pthread_once(&g_stats_once, stats_lock_init);
    pthread_mutex_lock(&g_stats_lock);
}

static void stats_unlock(void) {
    pthread_mutex_unlock(&g_stats_lock);
}

void pqc_stats_init(void) {
    pthread_once(&g_stats_once, stats_lock_init);
}

void pqc_stats_set_p2_budget(uint32_t budget_ms) {
    stats_lock();
    g_p2_budget_ms = budget_ms;
    stats_unlock();
}

uint32_t pqc_stats_get_p2_budget(void) {
    stats_lock();
    uint32_t b = g_p2_budget_ms;
    stats_unlock();
    return b;
}

void pqc_stats_record(uint8_t prio, uint32_t tot_lat_us, uint32_t svc_lat_us, bool is_error) {
    prio_bucket_t *b = &g_buckets[prio];

    /* Allocate sample buffers outside the lock on first use of this priority. */
    uint32_t *new_tot = NULL;
    uint32_t *new_svc = NULL;
    stats_lock();
    bool need_alloc = (b->tot_samples == NULL);
    stats_unlock();
    if (need_alloc) {
        new_tot = (uint32_t *)malloc(PQC_MAX_STORED_SAMPLES * sizeof(uint32_t));
        new_svc = (uint32_t *)malloc(PQC_MAX_STORED_SAMPLES * sizeof(uint32_t));
    }

    stats_lock();
    if (b->tot_samples == NULL && new_tot && new_svc) {
        b->tot_samples = new_tot;
        b->svc_samples = new_svc;
        new_tot = NULL;
        new_svc = NULL;
    }
    b->count++;
    if (is_error) {
        b->errors++;
    }
    if ((uint64_t)tot_lat_us > (uint64_t)g_p2_budget_ms * 1000ULL) {
        b->over_p2++;
    }
    if (b->stored < PQC_MAX_STORED_SAMPLES && b->tot_samples && b->svc_samples) {
        b->tot_samples[b->stored] = tot_lat_us;
        b->svc_samples[b->stored] = svc_lat_us;
        b->stored++;
    }
    stats_unlock();

    free(new_tot);
    free(new_svc);
}

void pqc_stats_reset(void) {
    stats_lock();
    for (size_t i = 0; i < PQC_MAX_PRIO; i++) {
        prio_bucket_t *b = &g_buckets[i];
        b->count = 0;
        b->stored = 0;
        b->over_p2 = 0;
        b->errors = 0;
        /* Keep allocated sample buffers for reuse. */
    }
    stats_unlock();
}

static int compare_u32(const void *a, const void *b) {
    uint32_t va = *(const uint32_t *)a;
    uint32_t vb = *(const uint32_t *)b;
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

/* Nearest-rank percentile on sorted samples: rank = ceil(pct/100 * n), 1-based. */
uint32_t pqc_calc_nearest_rank_percentile(const uint32_t *sorted_samples, size_t n, double pct) {
    if (!sorted_samples || n == 0) {
        return 0;
    }
    double rank_d = ceil((pct / 100.0) * (double)n);
    size_t rank = (size_t)rank_d;
    if (rank == 0) {
        rank = 1;
    }
    if (rank > n) {
        rank = n;
    }
    return sorted_samples[rank - 1];
}

/* Sorts samples in place. */
static void compute_percentiles(uint32_t *samples, size_t n,
                                uint32_t *p50, uint32_t *p99, uint32_t *pmax) {
    *p50 = 0;
    *p99 = 0;
    *pmax = 0;
    if (!samples || n == 0) {
        return;
    }
    qsort(samples, n, sizeof(uint32_t), compare_u32);
    *p50 = pqc_calc_nearest_rank_percentile(samples, n, 50.0);
    *p99 = pqc_calc_nearest_rank_percentile(samples, n, 99.0);
    *pmax = samples[n - 1];
}

typedef struct {
    uint32_t prio;
    uint32_t count;
    uint32_t stored;
    uint32_t over_p2;
    uint32_t errors;
    size_t   first; /* index into the snapshot arrays */
} bucket_snap_t;

int pqc_stats_format(char *buf, size_t buf_len, const char *backend, int threads, const char *prio_mode) {
    if (!buf || buf_len == 0) {
        return -1;
    }

    /* 1. Snapshot under the lock: counters and raw samples only. */
    bucket_snap_t snaps[PQC_MAX_PRIO];
    size_t nsnap = 0;
    size_t total_stored = 0;
    uint32_t budget = 0;

    /* Allocate outside the lock. If more samples arrived than the buffer can
     * hold by the time the lock is taken again, grow and retry; only after
     * several retries under very high load is the copy cut at the capacity. */
    size_t cap = 0;
    uint32_t *tot = NULL;
    uint32_t *svc = NULL;
    for (int attempt = 0; attempt < 4; attempt++) {
        stats_lock();
        total_stored = 0;
        for (size_t i = 0; i < PQC_MAX_PRIO; i++) {
            total_stored += g_buckets[i].stored;
        }
        if (tot && total_stored <= cap) {
            break; /* lock still held: copy below */
        }
        stats_unlock();
        free(tot);
        free(svc);
        cap = total_stored + 4096;
        tot = (uint32_t *)malloc(cap * sizeof(uint32_t));
        svc = (uint32_t *)malloc(cap * sizeof(uint32_t));
        if (!tot || !svc) {
            free(tot);
            free(svc);
            return -1;
        }
        if (attempt == 3) {
            stats_lock(); /* last try: copy what fits */
        }
    }

    size_t used = 0;
    budget = g_p2_budget_ms;
    for (size_t i = 0; i < PQC_MAX_PRIO; i++) {
        prio_bucket_t *b = &g_buckets[i];
        if (b->count == 0) {
            continue;
        }
        size_t take = (b->tot_samples && b->svc_samples) ? b->stored : 0;
        if (used + take > cap) {
            take = cap - used;
        }
        bucket_snap_t *s = &snaps[nsnap++];
        s->prio = (uint32_t)i;
        s->count = b->count;
        s->stored = (uint32_t)take;
        s->over_p2 = b->over_p2;
        s->errors = b->errors;
        s->first = used;
        if (take > 0 && b->tot_samples && b->svc_samples) {
            memcpy(tot + used, b->tot_samples, take * sizeof(uint32_t));
            memcpy(svc + used, b->svc_samples, take * sizeof(uint32_t));
        }
        used += take;
    }
    stats_unlock();

    /* 2. Format without the lock. */
    size_t off = 0;
    int written = snprintf(buf, buf_len,
                           "pqcd-stats v1\n"
                           "backend %s threads %d prio_mode %s\n"
                           "p2_budget_ms %u\n"
                           "prio count stored p50_us p99_us max_us over_p2 errors svc_p50_us svc_p99_us\n",
                           backend ? backend : "unknown",
                           threads,
                           prio_mode ? prio_mode : "unknown",
                           budget);
    if (written < 0 || (size_t)written >= buf_len) {
        free(tot);
        free(svc);
        return -1;
    }
    off = (size_t)written;

    uint32_t all_count = 0, all_stored = 0, all_over = 0, all_err = 0;
    for (size_t k = 0; k < nsnap; k++) {
        bucket_snap_t *s = &snaps[k];
        all_count += s->count;
        all_stored += s->stored;
        all_over += s->over_p2;
        all_err += s->errors;

        /* Percentiles on copies so the 'all' row can still use the raw order. */
        uint32_t t50 = 0, t99 = 0, tmax = 0, v50 = 0, v99 = 0, vmax = 0;
        uint32_t *tcopy = (uint32_t *)malloc((s->stored ? s->stored : 1) * sizeof(uint32_t));
        uint32_t *vcopy = (uint32_t *)malloc((s->stored ? s->stored : 1) * sizeof(uint32_t));
        if (tcopy && vcopy && s->stored > 0) {
            memcpy(tcopy, tot + s->first, s->stored * sizeof(uint32_t));
            memcpy(vcopy, svc + s->first, s->stored * sizeof(uint32_t));
            compute_percentiles(tcopy, s->stored, &t50, &t99, &tmax);
            compute_percentiles(vcopy, s->stored, &v50, &v99, &vmax);
        }
        free(tcopy);
        free(vcopy);

        written = snprintf(buf + off, buf_len - off,
                           "%u %u %u %u %u %u %u %u %u %u\n",
                           s->prio, s->count, s->stored,
                           t50, t99, tmax,
                           s->over_p2, s->errors,
                           v50, v99);
        if (written < 0 || (size_t)written >= buf_len - off) {
            free(tot);
            free(svc);
            return -1;
        }
        off += (size_t)written;
    }

    uint32_t a50 = 0, a99 = 0, amax = 0, s50 = 0, s99 = 0, smax = 0;
    compute_percentiles(tot, used, &a50, &a99, &amax);
    compute_percentiles(svc, used, &s50, &s99, &smax);
    free(tot);
    free(svc);

    written = snprintf(buf + off, buf_len - off,
                       "all %u %u %u %u %u %u %u %u %u\n",
                       all_count, all_stored,
                       a50, a99, amax,
                       all_over, all_err,
                       s50, s99);
    if (written < 0 || (size_t)written >= buf_len - off) {
        return -1;
    }
    off += (size_t)written;
    return (int)off;
}
