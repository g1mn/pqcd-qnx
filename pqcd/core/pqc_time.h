#ifndef PQC_TIME_H
#define PQC_TIME_H

/*
 * Clock, priority and thread helpers shared by every configuration.
 * Portable POSIX. On QNX the same calls are used; QNX specific behavior
 * (priority range 1..255, default thread stack size) is noted where it matters.
 */

#include <stdint.h>
#include <time.h>
#include <sched.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

/* ML-DSA-87 signing in the liboqs reference code keeps large arrays on the
 * stack. Threads that may run liboqs get an explicit stack size so the result
 * does not depend on the platform default. */
#define PQC_THREAD_STACK_CRYPTO (1024U * 1024U)
#define PQC_THREAD_STACK_IO     (256U * 1024U)

static inline uint64_t pqc_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* "priority not applied: <reason>" once per source file, so a run without
 * SCHED_FIFO privilege (Linux test host) is visible in the log but not noisy. */
static inline void pqc_warn_priority(int err) {
    static volatile int warned = 0;
    if (!warned) {
        warned = 1;
        fprintf(stderr, "priority not applied: %s\n", strerror(err));
    }
}

/* Priority of the calling thread as the scheduler sees it. */
static inline int pqc_get_thread_priority(void) {
    int policy = 0;
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    if (pthread_getschedparam(pthread_self(), &policy, &param) != 0) {
        return 0;
    }
    return param.sched_priority;
}

/* Set SCHED_FIFO priority on the calling thread. On failure (for example no
 * privilege on Linux) print one warning line and continue at the old priority. */
static inline int pqc_set_thread_priority(int prio) {
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = prio;
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
    if (rc != 0) {
        pqc_warn_priority(rc);
        return -rc;
    }
    return 0;
}

/*
 * Create a thread with an explicit SCHED_FIFO priority (prio > 0) and stack size.
 * If the explicit scheduling attributes are refused (EPERM without privilege on
 * Linux, or EINVAL on a platform that does not support them), the thread is
 * created again with inherited scheduling and the warning
 * "priority not applied: <strerror>" is printed. Returns 0 or a positive errno.
 */
static inline int pqc_thread_create(pthread_t *th, void *(*fn)(void *), void *arg,
                                    int prio, size_t stack_size, int detached) {
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) {
        return rc;
    }
    if (stack_size > 0) {
        pthread_attr_setstacksize(&attr, stack_size);
    }
    if (detached) {
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    }
    if (prio > 0) {
        struct sched_param sp;
        memset(&sp, 0, sizeof(sp));
        sp.sched_priority = prio;
        pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
        pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
        pthread_attr_setschedparam(&attr, &sp);
    }
    rc = pthread_create(th, &attr, fn, arg);
    if (rc != 0 && prio > 0 && (rc == EPERM || rc == EINVAL || rc == ENOTSUP)) {
        pqc_warn_priority(rc);
        pthread_attr_setinheritsched(&attr, PTHREAD_INHERIT_SCHED);
        rc = pthread_create(th, &attr, fn, arg);
    }
    pthread_attr_destroy(&attr);
    return rc;
}

/*
 * Initialize a mutex with priority inheritance where the platform offers it.
 * QNX mutexes inherit priority by default; on Linux the protocol must be asked for.
 * A low priority OTA request that holds a shared lock must not delay the
 * diagnostic thread at a higher priority for longer than the lock hold time.
 */
static inline int pqc_mutex_init_pi(pthread_mutex_t *m) {
    pthread_mutexattr_t ma;
    int rc = pthread_mutexattr_init(&ma);
    if (rc != 0) {
        return pthread_mutex_init(m, NULL);
    }
#if defined(_POSIX_THREAD_PRIO_INHERIT) && (_POSIX_THREAD_PRIO_INHERIT > 0)
    pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT);
#endif
    rc = pthread_mutex_init(m, &ma);
    pthread_mutexattr_destroy(&ma);
    if (rc != 0) {
        rc = pthread_mutex_init(m, NULL);
    }
    return rc;
}

#endif /* PQC_TIME_H */
