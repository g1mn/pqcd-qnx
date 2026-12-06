/*
 * pqc-stress: concurrent clients against one service, and a long running client for the
 * priority check with pidin.
 *
 *   pqc-stress -b <backend spec> [-c clients] [-n requests | -t seconds] [-p prio[,prio...]]
 *              [-s slot] [-x every] [-D deadline_ms] [-w start_ms]
 *
 * Every client thread opens its own backend handle (a handle is used by one thread only),
 * runs at its own SCHED_FIFO priority (-p, one value per client, the last value repeats;
 * 0 keeps the inherited priority), reads the slot public key once, then repeats:
 * sign a message unique to (client, request), verify that signature (must be valid), and on
 * every x-th request verify a copy with one flipped bit (must be invalid). A reply that belongs
 * to another client's request would fail the verify, so the run also checks that the service
 * does not mix up concurrent requests.
 *
 * Output, one line per client and a total line:
 *   CLIENT <i> prio_req <p> prio_run <p> requests <n> ok <n> sign_err <n> verify_bad <n> tamper_accepted <n>
 *          p50_us <v> p99_us <v> max_us <v>
 *   STRESS backend=<kind> clients=<c> requests=<n> ok=<n> errors=<n> PASS|FAIL
 * Latency is the client side sign round trip (CLOCK_MONOTONIC), nearest rank.
 * -D ms also prints 'CLIENT <i> over_ms <ms> over <n>' per client and 'STRESS over_ms=<ms> over_deadline=<n>':
 * sign round trips longer than ms (bench/SPEC-B.md counts these against the 50 ms P2 budget).
 * -w ms: the main thread runs at FIFO 61 (above a FIFO 40 load started after it), each client opens its handle
 * and reads the public key at once, then waits until ms after start before the first sign; -t counts from there.
 * So a service that is starved under the load shows up as sign round trips over -D, not as zero requests.
 * Exit 0 when every request was ok, 1 otherwise, 64 usage.
 */
#include "pqc_backend.h"
#include "pqc_time.h"
#include "pqc_wire.h"
#include <errno.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_CLIENTS 64

typedef struct {
    int idx;
    int prio_req;
    int prio_run;
    const char *spec;
    uint32_t slot;
    long requests;      /* -n, or 0 with a deadline */
    uint64_t deadline;  /* -t, ns, or 0 */
    int tamper_every;
    long done, ok, sign_err, verify_bad, tamper_accepted, over;
    uint64_t over_ns;   /* -D, ns, or 0 */
    uint64_t start_at;  /* -w, absolute ns, or 0 */
    uint32_t *lat_us;
    long lat_cap;
} client_t;

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static uint32_t nearest_rank(uint32_t *v, long n, double q) {
    if (n <= 0) return 0;
    long r = (long)ceil(q / 100.0 * (double)n);
    if (r < 1) r = 1;
    if (r > n) r = n;
    return v[r - 1];
}

static void *client_main(void *arg) {
    client_t *c = (client_t *)arg;
    c->prio_run = pqc_get_thread_priority();
    pqc_backend_t *b = pqc_backend_open(c->spec);
    if (!b) {
        c->done = 1; /* an open failure counts as one failed request, so the run cannot pass */
        c->sign_err = 1;
        return NULL;
    }
    uint8_t pk[PQC_MAX_PK_LEN];
    size_t pk_len = sizeof(pk);
    uint32_t alg = 0;
    if (pqc_backend_get_pubkey(b, c->slot, pk, &pk_len, &alg) != 0) {
        c->done = 1;
        c->sign_err = 1;
        pqc_backend_close(b);
        return NULL;
    }
    uint8_t sig[PQC_MAX_SIG_LEN];
    char msg[96];
    while (c->start_at && pqc_now_ns() < c->start_at) {
        struct timespec tick = {.tv_sec = 0, .tv_nsec = 1000000L};
        nanosleep(&tick, NULL);
    }
    for (long i = 0;; i++) {
        if (c->requests > 0 && i >= c->requests) break;
        if (c->deadline && pqc_now_ns() >= c->deadline) break;
        int ml = snprintf(msg, sizeof(msg), "pqc-stress client %d request %ld", c->idx, i);
        size_t sl = sizeof(sig);
        uint64_t t0 = pqc_now_ns();
        int rc = pqc_backend_sign(b, c->slot, (const uint8_t *)msg, (size_t)ml, sig, &sl);
        uint64_t t1 = pqc_now_ns();
        c->done++;
        if (c->done <= c->lat_cap) c->lat_us[c->done - 1] = (uint32_t)((t1 - t0) / 1000ULL);
        if (c->over_ns && t1 - t0 > c->over_ns) c->over++;
        if (rc != 0) { c->sign_err++; continue; }
        if (pqc_backend_verify(b, alg, (const uint8_t *)msg, (size_t)ml, sig, sl, pk, pk_len) != 0) {
            c->verify_bad++;
            continue;
        }
        if (c->tamper_every > 0 && i % c->tamper_every == 0) {
            sig[sl / 2] ^= 0x01;
            if (pqc_backend_verify(b, alg, (const uint8_t *)msg, (size_t)ml, sig, sl, pk, pk_len) != 1) {
                c->tamper_accepted++;
                continue;
            }
        }
        c->ok++;
    }
    pqc_backend_close(b);
    return NULL;
}

static void usage(const char *a0) {
    fprintf(stderr, "usage: %s -b <backend> [-c clients] [-n requests | -t seconds] [-p prio[,prio...]] "
                    "[-s slot] [-x tamper_every] [-D deadline_ms] [-w start_ms]\n", a0);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *spec = NULL, *prios = "0";
    int clients = 1, tamper_every = 10, opt;
    long requests = 0;
    double seconds = 0, over_ms = 0, start_ms = 0;
    uint32_t slot = 0;
    while ((opt = getopt(argc, argv, "b:c:n:t:p:s:x:D:w:")) != -1) {
        switch (opt) {
        case 'b': spec = optarg; break;
        case 'c': clients = atoi(optarg); break;
        case 'n': requests = atol(optarg); break;
        case 't': seconds = atof(optarg); break;
        case 'p': prios = optarg; break;
        case 's': slot = (uint32_t)atoi(optarg); break;
        case 'x': tamper_every = atoi(optarg); break;
        case 'D': over_ms = atof(optarg); break;
        case 'w': start_ms = atof(optarg); break;
        default: usage(argv[0]); return 64;
        }
    }
    if (!spec || clients < 1 || clients > MAX_CLIENTS || (requests <= 0 && seconds <= 0) ||
        (requests > 0 && seconds > 0) || slot >= PQC_MAX_SLOTS || over_ms < 0 || start_ms < 0) {
        usage(argv[0]);
        return 64;
    }
    int plist[MAX_CLIENTS], np = 0;
    char pbuf[256];
    snprintf(pbuf, sizeof(pbuf), "%s", prios);
    for (char *tok = strtok(pbuf, ","); tok && np < MAX_CLIENTS; tok = strtok(NULL, ",")) plist[np++] = atoi(tok);
    if (np == 0) plist[np++] = 0;

    client_t cl[MAX_CLIENTS];
    pthread_t th[MAX_CLIENTS];
    if (start_ms > 0) pqc_set_thread_priority(61);
    uint64_t start_at = start_ms > 0 ? pqc_now_ns() + (uint64_t)(start_ms * 1e6) : 0;
    uint64_t deadline = seconds > 0 ? (start_at ? start_at : pqc_now_ns()) + (uint64_t)(seconds * 1e9) : 0;
    long cap = requests > 0 ? requests : 200000;
    for (int i = 0; i < clients; i++) {
        memset(&cl[i], 0, sizeof(cl[i]));
        cl[i].idx = i;
        cl[i].prio_req = plist[i < np ? i : np - 1];
        cl[i].spec = spec;
        cl[i].slot = slot;
        cl[i].requests = requests;
        cl[i].deadline = deadline;
        cl[i].tamper_every = tamper_every;
        cl[i].over_ns = (uint64_t)(over_ms * 1e6);
        cl[i].start_at = start_at;
        cl[i].lat_cap = cap;
        cl[i].lat_us = (uint32_t *)calloc((size_t)cap, sizeof(uint32_t));
        if (!cl[i].lat_us) { fprintf(stderr, "out of memory\n"); return 1; }
    }
    for (int i = 0; i < clients; i++) {
        int rc = pqc_thread_create(&th[i], client_main, &cl[i], cl[i].prio_req, PQC_THREAD_STACK_IO, 0);
        if (rc != 0) { fprintf(stderr, "thread %d: %s\n", i, strerror(rc)); return 1; }
    }
    long total = 0, ok = 0, over = 0;
    for (int i = 0; i < clients; i++) {
        pthread_join(th[i], NULL);
        client_t *c = &cl[i];
        long n = c->done < c->lat_cap ? c->done : c->lat_cap;
        qsort(c->lat_us, (size_t)n, sizeof(uint32_t), cmp_u32);
        printf("CLIENT %d prio_req %d prio_run %d requests %ld ok %ld sign_err %ld verify_bad %ld "
               "tamper_accepted %ld p50_us %u p99_us %u max_us %u\n",
               i, c->prio_req, c->prio_run, c->done, c->ok, c->sign_err, c->verify_bad, c->tamper_accepted,
               nearest_rank(c->lat_us, n, 50), nearest_rank(c->lat_us, n, 99), n > 0 ? c->lat_us[n - 1] : 0);
        if (over_ms > 0) printf("CLIENT %d over_ms %g over %ld\n", i, over_ms, c->over);
        over += c->over;
        total += c->done;
        ok += c->ok;
        free(c->lat_us);
    }
    const char *kind = strncmp(spec, "devpqc:", 7) == 0 ? "devpqc" : strncmp(spec, "sock:", 5) == 0 ? "sockd" : "direct";
    int pass = total > 0 && ok == total;
    printf("STRESS backend=%s clients=%d requests=%ld ok=%ld errors=%ld %s\n", kind, clients, total, ok,
           total - ok, pass ? "PASS" : "FAIL");
    if (over_ms > 0) printf("STRESS over_ms=%g over_deadline=%ld\n", over_ms, over);
    return pass ? 0 : 1;
}
