/*
 * Configuration 2 (baseline): multi-threaded Unix domain socket daemon.
 *
 *   pqcd-sockd -s <sock_path> -t <N threads> -P <fixed prio, default 10>
 *              -k <keyspec>... -g <slot:alg:pk_out>... [-b p2_ms]
 *
 * One reader thread per connection reads whole requests and appends them to
 * one shared FIFO queue. N worker threads take requests in arrival order and
 * run them. Every daemon thread runs at the same fixed SCHED_FIFO priority P.
 * The daemon never looks at the client's priority when ordering work; the
 * client_prio header field is used for statistics only. This is the usual
 * design that the /dev/pqc resource manager (configuration 3) is compared with.
 *
 * The private keys stay inside this process; clients send slot numbers.
 */

#include "pqc_core.h"
#include "pqc_wire.h"
#include "pqc_exec.h"
#include "pqc_stats.h"
#include "pqc_queue.h"
#include "pqc_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

#define DEFAULT_SOCK_PATH "/tmp/pqcd.sock"
#define DEFAULT_THREADS   4
#define DEFAULT_PRIO      10

static volatile sig_atomic_t g_running = 1;
static char g_sock_path[1024] = DEFAULT_SOCK_PATH;
static int g_listen_fd = -1;
static pqc_queue_t g_queue;
static int g_threads = DEFAULT_THREADS;
static int g_fixed_prio = DEFAULT_PRIO;
static char g_prio_mode[32];

/*
 * A connection is shared by its reader thread and by every queued request.
 * refs counts those holders; the socket is closed and the struct freed only
 * when the last holder lets go, so a worker never writes to a closed or
 * reused descriptor.
 */
typedef struct {
    int client_fd;
    pthread_mutex_t lock; /* guards refs and serializes reply writes */
    int refs;
} client_conn_t;

static void conn_ref(client_conn_t *c) {
    pthread_mutex_lock(&c->lock);
    c->refs++;
    pthread_mutex_unlock(&c->lock);
}

static void conn_unref(client_conn_t *c) {
    pthread_mutex_lock(&c->lock);
    int left = --c->refs;
    pthread_mutex_unlock(&c->lock);
    if (left == 0) {
        close(c->client_fd);
        pthread_mutex_destroy(&c->lock);
        free(c);
    }
}

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
    if (g_listen_fd >= 0) {
        /* Wakes the blocked accept() in the main thread. */
        shutdown(g_listen_fd, SHUT_RDWR);
    }
}

static ssize_t write_all(int fd, const void *buf, size_t count) {
    size_t total = 0;
    const uint8_t *p = (const uint8_t *)buf;
    while (total < count) {
        ssize_t n = write(fd, p + total, count - total);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            return -1;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

static ssize_t read_all(int fd, void *buf, size_t count) {
    size_t total = 0;
    uint8_t *p = (uint8_t *)buf;
    while (total < count) {
        ssize_t n = read(fd, p + total, count - total);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            return -1;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

static void *worker_thread_main(void *arg) {
    (void)arg;
    uint8_t *rsp_buf = (uint8_t *)malloc(PQC_MAX_RSP_SIZE);
    if (!rsp_buf) {
        fprintf(stderr, "pqcd-sockd: worker out of memory\n");
        return NULL;
    }

    for (;;) {
        pqc_work_item_t *item = pqc_queue_pop(&g_queue);
        if (!item) {
            break; /* queue closed and empty */
        }
        client_conn_t *conn = (client_conn_t *)item->user_data;

        pqc_req_header_t req;
        if (pqc_decode_req_header(item->req_buf, item->req_len, &req) == 0) {
            const uint8_t *payload = item->req_buf + PQC_REQ_HEADER_SIZE;
            size_t payload_len = item->req_len - PQC_REQ_HEADER_SIZE;
            size_t rsp_len = 0;

            pqc_core_execute(&req, payload, payload_len,
                             req.client_prio, item->t_recv_ns,
                             "sockd", g_threads, g_prio_mode,
                             rsp_buf, PQC_MAX_RSP_SIZE, &rsp_len);

            pthread_mutex_lock(&conn->lock);
            (void)write_all(conn->client_fd, rsp_buf, rsp_len); /* client may be gone */
            pthread_mutex_unlock(&conn->lock);
        }

        free(item->req_buf);
        free(item);
        conn_unref(conn);
    }
    free(rsp_buf);
    return NULL;
}

static void *client_reader_thread_main(void *arg) {
    client_conn_t *conn = (client_conn_t *)arg;
    uint8_t hdr_buf[PQC_REQ_HEADER_SIZE];

    while (g_running) {
        if (read_all(conn->client_fd, hdr_buf, sizeof(hdr_buf)) <= 0) {
            break; /* client closed the connection or error */
        }
        uint64_t t_recv_ns = pqc_now_ns();

        pqc_req_header_t req;
        if (pqc_decode_req_header(hdr_buf, sizeof(hdr_buf), &req) != 0) {
            break;
        }
        /* Length fields are checked before allocation; a request that is too
         * large closes the connection because the stream can not be resynced. */
        if (req.msg_len > PQC_MAX_MSG_LEN || req.sig_len > PQC_MAX_SIG_LEN || req.pk_len > PQC_MAX_PK_LEN ||
            req.ctx_len > PQC_MAX_CTX_LEN) {
            break;
        }
        size_t payload_len = (size_t)req.msg_len + (size_t)req.sig_len + (size_t)req.pk_len +
                             (size_t)req.ctx_len;
        size_t total_len = PQC_REQ_HEADER_SIZE + payload_len;
        uint8_t *full_buf = (uint8_t *)malloc(total_len);
        if (!full_buf) {
            break;
        }
        memcpy(full_buf, hdr_buf, sizeof(hdr_buf));
        if (payload_len > 0 &&
            read_all(conn->client_fd, full_buf + PQC_REQ_HEADER_SIZE, payload_len) <= 0) {
            free(full_buf);
            break;
        }

        pqc_work_item_t *item = (pqc_work_item_t *)calloc(1, sizeof(pqc_work_item_t));
        if (!item) {
            free(full_buf);
            break;
        }
        item->client_fd = conn->client_fd;
        item->req_buf = full_buf;
        item->req_len = total_len;
        item->t_recv_ns = t_recv_ns;
        item->user_data = conn;

        conn_ref(conn); /* held by the queued item until a worker is done */
        if (pqc_queue_push(&g_queue, item) != 0) {
            free(full_buf);
            free(item);
            conn_unref(conn);
            break;
        }
    }

    conn_unref(conn); /* the reader's own reference */
    return NULL;
}

static void usage(const char *argv0) {
    fprintf(stderr, "Usage: %s -s <sock_path> -t <threads> -P <prio> -k <slot:alg:sk[:pk]> -g <slot:alg:pk_out> [-b p2_ms]\n", argv0);
}

int main(int argc, char **argv) {
    int opt;
    char slots_desc[512] = {0};
    size_t slots_desc_len = 0;

    if (pqc_core_init() != 0) {
        fprintf(stderr, "pqcd-sockd: failed to initialize PQC core\n");
        return 1;
    }
    pqc_stats_init();

    while ((opt = getopt(argc, argv, "s:t:P:k:g:b:h")) != -1) {
        switch (opt) {
            case 's':
                if (strlen(optarg) >= sizeof(g_sock_path)) {
                    fprintf(stderr, "pqcd-sockd: socket path too long\n");
                    return 1;
                }
                memcpy(g_sock_path, optarg, strlen(optarg) + 1);
                break;
            case 't':
                g_threads = atoi(optarg);
                if (g_threads <= 0 || g_threads > 256) g_threads = DEFAULT_THREADS;
                break;
            case 'P':
                g_fixed_prio = atoi(optarg);
                break;
            case 'b': {
                int b = atoi(optarg);
                if (b > 0) pqc_stats_set_p2_budget((uint32_t)b);
                break;
            }
            case 'k': {
                uint32_t slot = 0, alg = 0;
                char sk_path[512] = {0}, pk_path[512] = {0};
                int rc = pqc_core_parse_keyspec(optarg, &slot, &alg, sk_path, sizeof(sk_path), pk_path, sizeof(pk_path));
                if (rc == 0) {
                    rc = pqc_core_load_key(slot, alg, sk_path, pk_path[0] ? pk_path : NULL);
                }
                if (rc != 0) {
                    fprintf(stderr, "pqcd-sockd: cannot load key '%s': %s\n", optarg, strerror(-rc));
                    return 1;
                }
                int w = snprintf(slots_desc + slots_desc_len, sizeof(slots_desc) - slots_desc_len,
                                 "%s%u:ML-DSA-%u", slots_desc_len ? "," : "", slot, alg);
                if (w > 0 && (size_t)w < sizeof(slots_desc) - slots_desc_len) slots_desc_len += (size_t)w;
                break;
            }
            case 'g': {
                uint32_t slot = 0, alg = 0;
                char pk_out[512] = {0};
                int rc = pqc_core_parse_genspec(optarg, &slot, &alg, pk_out, sizeof(pk_out));
                if (rc == 0) {
                    rc = pqc_core_gen_key(slot, alg, pk_out[0] ? pk_out : NULL);
                }
                if (rc != 0) {
                    fprintf(stderr, "pqcd-sockd: cannot generate key '%s': %s\n", optarg, strerror(-rc));
                    return 1;
                }
                int w = snprintf(slots_desc + slots_desc_len, sizeof(slots_desc) - slots_desc_len,
                                 "%s%u:ML-DSA-%u(gen)", slots_desc_len ? "," : "", slot, alg);
                if (w > 0 && (size_t)w < sizeof(slots_desc) - slots_desc_len) slots_desc_len += (size_t)w;
                break;
            }
            case 'h':
            default:
                usage(argv[0]);
                return 1;
        }
    }
    snprintf(g_prio_mode, sizeof(g_prio_mode), "fixed:%d", g_fixed_prio);

    pqc_queue_init(&g_queue);

    /* A reply to a client that already left must not kill the daemon. */
    signal(SIGPIPE, SIG_IGN);

    /* Block SIGINT and SIGTERM in every thread created below, so the main
     * thread (blocked in accept) is the one that receives them. */
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &block, &old);

    unlink(g_sock_path);
    g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_un saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sun_family = AF_UNIX;
    if (strlen(g_sock_path) >= sizeof(saddr.sun_path)) {
        fprintf(stderr, "pqcd-sockd: socket path too long for sun_path\n");
        return 1;
    }
    memcpy(saddr.sun_path, g_sock_path, strlen(g_sock_path) + 1);
    if (bind(g_listen_fd, (struct sockaddr *)&saddr, sizeof(saddr)) != 0) {
        perror("bind");
        close(g_listen_fd);
        return 1;
    }
    if (listen(g_listen_fd, 64) != 0) {
        perror("listen");
        close(g_listen_fd);
        unlink(g_sock_path);
        return 1;
    }
    chmod(g_sock_path, 0666); /* demo setting: any local user may connect */

    /* Worker threads: fixed SCHED_FIFO priority P, same count N as the
     * /dev/pqc thread pool for a fair comparison. */
    pthread_t *workers = (pthread_t *)calloc((size_t)g_threads, sizeof(pthread_t));
    if (!workers) {
        fprintf(stderr, "pqcd-sockd: out of memory\n");
        return 1;
    }
    int started = 0;
    for (int i = 0; i < g_threads; i++) {
        int rc = pqc_thread_create(&workers[i], worker_thread_main, NULL,
                                   g_fixed_prio, PQC_THREAD_STACK_CRYPTO, 0);
        if (rc != 0) {
            fprintf(stderr, "pqcd-sockd: worker %d not started: %s\n", i, strerror(rc));
            break;
        }
        started++;
    }
    if (started == 0) {
        return 1;
    }

    /* The main thread accepts at the same priority P. */
    pqc_set_thread_priority(g_fixed_prio);
    pthread_sigmask(SIG_SETMASK, &old, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    fprintf(stderr, "pqcd-sockd started: threads=%d prio=%d socket=%s slots=[%s]\n",
            started, g_fixed_prio, g_sock_path, slots_desc);

    while (g_running) {
        int client_fd = accept(g_listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        client_conn_t *conn = (client_conn_t *)calloc(1, sizeof(client_conn_t));
        if (!conn) {
            close(client_fd);
            continue;
        }
        conn->client_fd = client_fd;
        conn->refs = 1; /* the reader thread */
        pqc_mutex_init_pi(&conn->lock);

        /* Signals stay blocked in the reader thread. */
        pthread_sigmask(SIG_BLOCK, &block, &old);
        pthread_t th;
        int rc = pqc_thread_create(&th, client_reader_thread_main, conn,
                                   g_fixed_prio, PQC_THREAD_STACK_IO, 1);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        if (rc != 0) {
            fprintf(stderr, "pqcd-sockd: reader thread not started: %s\n", strerror(rc));
            conn_unref(conn);
        }
    }

    pqc_queue_close(&g_queue);
    for (int i = 0; i < started; i++) {
        pthread_join(workers[i], NULL);
    }
    free(workers);
    if (g_listen_fd >= 0) {
        close(g_listen_fd);
    }
    unlink(g_sock_path);
    pqc_core_shutdown(); /* wipes the secret keys */
    fprintf(stderr, "pqcd-sockd stopped\n");
    return 0;
}
