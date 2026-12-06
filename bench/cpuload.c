/*
 * cpuload: Synthetic CPU load generator for scheduling benchmarks.
 *
 * Runs N threads at SCHED_FIFO priority, alternating between spinning
 * for busy_ms and sleeping for idle_ms.
 */

#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif

#include "pqc_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>

static volatile sig_atomic_t g_running = 1;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

typedef struct {
    int thread_id;
    uint64_t busy_ns;
    uint64_t idle_ns;
} thread_arg_t;

static void *worker_func(void *arg) {
    thread_arg_t *targ = (thread_arg_t *)arg;
    uint64_t busy_ns = targ->busy_ns;
    uint64_t idle_ns = targ->idle_ns;

    while (g_running) {
        if (busy_ns > 0) {
            uint64_t t_start = pqc_now_ns();
            while (g_running && (pqc_now_ns() - t_start < busy_ns)) {
                /* Busy spin */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
                __asm__ volatile("pause");
#elif defined(__aarch64__) || defined(__arm__)
                __asm__ volatile("yield");
#endif
            }
        }

        if (!g_running) break;

        if (idle_ns > 0) {
            struct timespec req = {
                .tv_sec = (time_t)(idle_ns / 1000000000ULL),
                .tv_nsec = (long)(idle_ns % 1000000000ULL)
            };
            nanosleep(&req, NULL);
        }
    }

    return NULL;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s -p <prio> -b <busy_ms> -i <idle_ms> [-n <threads>] [-d <seconds>]\n",
        prog);
    exit(64);
}

int main(int argc, char **argv) {
    int prio = -1;
    long busy_ms = -1;
    long idle_ms = -1;
    int num_threads = 0;
    unsigned int duration_s = 0;

    int opt;
    while ((opt = getopt(argc, argv, "p:b:i:n:d:")) != -1) {
        switch (opt) {
            case 'p': prio = atoi(optarg); break;
            case 'b': busy_ms = atol(optarg); break;
            case 'i': idle_ms = atol(optarg); break;
            case 'n': num_threads = atoi(optarg); break;
            case 'd': duration_s = (unsigned int)strtoul(optarg, NULL, 10); break;
            default: print_usage(argv[0]);
        }
    }

    if (prio <= 0 || busy_ms < 0 || idle_ms < 0) {
        print_usage(argv[0]);
    }

    if (num_threads <= 0) {
        long onln = sysconf(_SC_NPROCESSORS_ONLN);
        num_threads = (onln > 0) ? (int)onln : 1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    printf("cpuload: threads=%d prio=%d busy_ms=%ld idle_ms=%ld duration_s=%u\n",
           num_threads, prio, busy_ms, idle_ms, duration_s);
    fflush(stdout);

    pthread_t *threads = (pthread_t *)calloc((size_t)num_threads, sizeof(pthread_t));
    thread_arg_t *args = (thread_arg_t *)calloc((size_t)num_threads, sizeof(thread_arg_t));
    if (!threads || !args) {
        fprintf(stderr, "Allocation failure\n");
        return 1;
    }

    bool *created = (bool *)calloc((size_t)num_threads, sizeof(bool));
    if (!created) {
        fprintf(stderr, "Allocation failure\n");
        return 1;
    }
    /* With -d the main thread is the timer that stops the load. At the shell's priority it is starved by its own
     * workers when idle is 0 (12-06 round 20261206-010109-svc never stopped and hung the target), so it runs
     * one step above them. It sleeps in 100 ms ticks, so it takes almost no CPU. */
    if (duration_s > 0) pqc_set_thread_priority(prio + 1);
    int n_created = 0;
    for (int i = 0; i < num_threads; i++) {
        args[i].thread_id = i;
        args[i].busy_ns = (uint64_t)busy_ms * 1000000ULL;
        args[i].idle_ns = (uint64_t)idle_ms * 1000000ULL;
        int rc = pqc_thread_create(&threads[i], worker_func, &args[i], prio, PQC_THREAD_STACK_IO, 0);
        if (rc != 0) {
            fprintf(stderr, "Failed to create thread %d: %s\n", i, strerror(rc));
        } else {
            created[i] = true;
            n_created++;
        }
    }
    if (n_created == 0) {
        fprintf(stderr, "cpuload: no thread started\n");
        return 1;
    }

    uint64_t start_ns = pqc_now_ns();
    uint64_t max_ns = (uint64_t)duration_s * 1000000000ULL;

    while (g_running) {
        if (duration_s > 0 && (pqc_now_ns() - start_ns >= max_ns)) {
            break;
        }
        struct timespec tick = {.tv_sec = 0, .tv_nsec = 100000000L};
        nanosleep(&tick, NULL);
    }

    g_running = 0;
    for (int i = 0; i < num_threads; i++) {
        if (created[i]) {
            pthread_join(threads[i], NULL);
        }
    }

    free(created);
    free(threads);
    free(args);
    return 0;
}
