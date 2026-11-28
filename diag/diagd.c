/*
 * diagd: diagnostic app on the target. UDS style requests over TCP
 * (docs/PROTOCOL.md), service 0x29 certificate authentication through the
 * PQC service. Not DoIP, not a real ECU.
 *
 *   diagd -l <listen addr> -P <port> -b <backend spec> -s <ECU key slot>
 *         -C <CA cert DER> -E <ECU cert DER> -p <SCHED_FIFO prio, default 60>
 *         [-w pending_ms 45] [-W repeat_ms 4000] [-n] [-o <csv log>]
 *
 * Threads: the accept thread, and per connection one connection thread
 * (framing, 0x78 timing, replies) plus one processing thread (UDS handling and
 * PQC calls). All run at -p. With the devpqc backend the processing thread's
 * priority is what the QNX kernel passes to the /dev/pqc server thread
 * (priority inheritance through message passing, to be confirmed by
 * measurement on the target).
 *
 * The app holds slot numbers only. With the sock and devpqc backends no
 * private key enters this address space; with the direct backend it does
 * (configuration 1 baseline).
 */

#include "uds29.h"
#include "x509min.h"
#include "pqc_backend.h"
#include "pqc_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>

#define DEFAULT_PORT       18029
#define DEFAULT_LISTEN_IP  "0.0.0.0"
#define DEFAULT_PRIO       60
#define DEFAULT_PENDING_MS 45
#define DEFAULT_REPEAT_MS  4000
#define MAX_UDS_FRAME_LEN  32768

static volatile sig_atomic_t g_running = 1;
static int g_listen_fd = -1;
static pthread_mutex_t g_csv_lock;
static FILE *g_csv_file = NULL;
static uint64_t g_seq_counter = 0;

typedef struct {
    char listen_addr[64];
    int port;
    char backend_spec[512];
    char backend_kind[16]; /* "direct", "sock", "devpqc": logged instead of the spec */
    uint32_t ecu_slot;
    char ca_cert_path[512];
    char ecu_cert_path[512];
    int sched_prio;
    uint32_t pending_ms;
    uint32_t repeat_ms;
    bool skip_time_check;
    char csv_path[512];

    uint8_t *ca_der;
    size_t ca_len;
    x509_cert_t ca_cert;
    bool has_ca;

    uint8_t *ecu_der;
    size_t ecu_len;
} diagd_config_t;

static diagd_config_t g_cfg;

/* Hand-off between the connection thread and the processing thread. */
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t  cond; /* CLOCK_MONOTONIC where supported */
    bool req_ready;
    bool rsp_ready;
    bool stop;

    uint8_t req_buf[MAX_UDS_FRAME_LEN];
    size_t req_len;

    uint8_t rsp_buf[MAX_UDS_FRAME_LEN];
    size_t rsp_len;
    uint64_t t_final_ns;
} req_context_t;

typedef struct {
    int client_fd;
    uint64_t conn_id;
    pqc_backend_t *backend;
    uds_session_t sess;
    req_context_t rctx;
    pthread_t proc_thread;
    uint8_t io_buf[4 + MAX_UDS_FRAME_LEN]; /* framing buffer for one reply */
    uint8_t req_pdu[MAX_UDS_FRAME_LEN];
} conn_context_t;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
    if (g_listen_fd >= 0) {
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

/* One frame = 4 byte big-endian length + PDU, sent with a single write so
 * that header and body do not travel in separate TCP segments. */
static int send_frame(conn_context_t *ctx, const uint8_t *pdu, size_t len) {
    if (len < 1 || len > MAX_UDS_FRAME_LEN) {
        return -1;
    }
    uint8_t *b = ctx->io_buf;
    b[0] = (uint8_t)((len >> 24) & 0xFF);
    b[1] = (uint8_t)((len >> 16) & 0xFF);
    b[2] = (uint8_t)((len >> 8) & 0xFF);
    b[3] = (uint8_t)(len & 0xFF);
    memcpy(b + 4, pdu, len);
    return write_all(ctx->client_fd, b, 4 + len) < 0 ? -1 : 0;
}

static void log_csv(uint64_t seq, uint64_t conn, uint64_t t_recv, uint64_t t_final,
                    uint8_t sid, uint8_t subfn, const char *result, uint8_t nrc,
                    int pending_sent) {
    if (!g_csv_file) return;
    pthread_mutex_lock(&g_csv_lock);
    fprintf(g_csv_file, "%llu,%llu,%llu,%llu,0x%02X,0x%02X,%s,0x%02X,%d,%s\n",
            (unsigned long long)seq, (unsigned long long)conn,
            (unsigned long long)t_recv, (unsigned long long)t_final,
            sid, subfn, result, nrc, pending_sent, g_cfg.backend_kind);
    fflush(g_csv_file);
    pthread_mutex_unlock(&g_csv_lock);
}

/* Processing thread: runs UDS handling and every PQC call for one connection. */
static void *proc_thread_main(void *arg) {
    conn_context_t *ctx = (conn_context_t *)arg;

    uds_config_t ucfg;
    memset(&ucfg, 0, sizeof(ucfg));
    ucfg.backend = ctx->backend;
    ucfg.ecu_key_slot = g_cfg.ecu_slot;
    ucfg.ca_cert_der = g_cfg.ca_der;
    ucfg.ca_cert_len = g_cfg.ca_len;
    ucfg.ca_cert = g_cfg.ca_cert;
    ucfg.has_ca = g_cfg.has_ca;
    ucfg.ecu_cert_der = g_cfg.ecu_der;
    ucfg.ecu_cert_len = g_cfg.ecu_len;
    ucfg.skip_time_check = g_cfg.skip_time_check;

    uint8_t *local_req = (uint8_t *)malloc(MAX_UDS_FRAME_LEN);
    uint8_t *local_rsp = (uint8_t *)malloc(MAX_UDS_FRAME_LEN);
    if (!local_req || !local_rsp) {
        free(local_req);
        free(local_rsp);
        return NULL;
    }

    for (;;) {
        pthread_mutex_lock(&ctx->rctx.lock);
        while (!ctx->rctx.req_ready && !ctx->rctx.stop) {
            pthread_cond_wait(&ctx->rctx.cond, &ctx->rctx.lock);
        }
        if (ctx->rctx.stop) {
            pthread_mutex_unlock(&ctx->rctx.lock);
            break;
        }
        size_t local_req_len = ctx->rctx.req_len;
        memcpy(local_req, ctx->rctx.req_buf, local_req_len);
        ctx->rctx.req_ready = false;
        pthread_mutex_unlock(&ctx->rctx.lock);

        size_t local_rsp_len = 0;
        int rc = uds_process_request(&ctx->sess, &ucfg, local_req, local_req_len,
                                     local_rsp, MAX_UDS_FRAME_LEN, &local_rsp_len);
        if (rc != 0 || local_rsp_len == 0) {
            /* Never answer with an empty frame. */
            local_rsp_len = uds_build_negative_response(local_req[0], UDS_NRC_GENERAL_REJECT,
                                                        local_rsp, MAX_UDS_FRAME_LEN);
        }

        pthread_mutex_lock(&ctx->rctx.lock);
        memcpy(ctx->rctx.rsp_buf, local_rsp, local_rsp_len);
        ctx->rctx.rsp_len = local_rsp_len;
        ctx->rctx.t_final_ns = pqc_now_ns();
        ctx->rctx.rsp_ready = true;
        pthread_cond_broadcast(&ctx->rctx.cond);
        pthread_mutex_unlock(&ctx->rctx.lock);
    }
    free(local_req);
    free(local_rsp);
    return NULL;
}

/* Absolute deadline for pthread_cond_timedwait from a CLOCK_MONOTONIC time in ns. */
static void deadline_to_timespec(uint64_t deadline_mono_ns, struct timespec *ts) {
#if defined(__APPLE__)
    /* macOS has no pthread_condattr_setclock: convert to CLOCK_REALTIME. */
    struct timespec now_rt;
    clock_gettime(CLOCK_REALTIME, &now_rt);
    uint64_t now_mono = pqc_now_ns();
    uint64_t delta = deadline_mono_ns > now_mono ? deadline_mono_ns - now_mono : 0;
    uint64_t t = (uint64_t)now_rt.tv_sec * 1000000000ULL + (uint64_t)now_rt.tv_nsec + delta;
#else
    uint64_t t = deadline_mono_ns;
#endif
    ts->tv_sec = (time_t)(t / 1000000000ULL);
    ts->tv_nsec = (long)(t % 1000000000ULL);
}

static void *conn_thread_main(void *arg) {
    conn_context_t *ctx = (conn_context_t *)arg;

    /* One backend handle per connection, used only by the processing thread. */
    ctx->backend = pqc_backend_open(g_cfg.backend_spec);
    if (!ctx->backend) {
        fprintf(stderr, "conn %llu: failed to open backend '%s'\n",
                (unsigned long long)ctx->conn_id, g_cfg.backend_kind);
        close(ctx->client_fd);
        free(ctx);
        return NULL;
    }

    uds_session_init(&ctx->sess);
    pqc_mutex_init_pi(&ctx->rctx.lock);
    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
#if !defined(__APPLE__)
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
#endif
    pthread_cond_init(&ctx->rctx.cond, &cattr);
    pthread_condattr_destroy(&cattr);

    int rc = pqc_thread_create(&ctx->proc_thread, proc_thread_main, ctx,
                               g_cfg.sched_prio, PQC_THREAD_STACK_CRYPTO, 0);
    if (rc != 0) {
        fprintf(stderr, "conn %llu: processing thread not started: %s\n",
                (unsigned long long)ctx->conn_id, strerror(rc));
        pthread_mutex_destroy(&ctx->rctx.lock);
        pthread_cond_destroy(&ctx->rctx.cond);
        pqc_backend_close(ctx->backend);
        close(ctx->client_fd);
        free(ctx);
        return NULL;
    }

    while (g_running) {
        uint8_t len_bytes[4];
        if (read_all(ctx->client_fd, len_bytes, 4) <= 0) {
            break; /* tester disconnected */
        }
        uint32_t pdu_len = ((uint32_t)len_bytes[0] << 24) | ((uint32_t)len_bytes[1] << 16) |
                           ((uint32_t)len_bytes[2] << 8) | (uint32_t)len_bytes[3];
        if (pdu_len < 1 || pdu_len > MAX_UDS_FRAME_LEN) {
            break; /* protocol error: close the connection */
        }
        if (read_all(ctx->client_fd, ctx->req_pdu, pdu_len) <= 0) {
            break;
        }
        /* P2 starts when the whole request has been received. */
        uint64_t t_recv_ns = pqc_now_ns();
        uint8_t req_sid = ctx->req_pdu[0];
        uint8_t req_subfn = (pdu_len > 1) ? ctx->req_pdu[1] : 0x00;

        pthread_mutex_lock(&ctx->rctx.lock);
        memcpy(ctx->rctx.req_buf, ctx->req_pdu, pdu_len);
        ctx->rctx.req_len = pdu_len;
        ctx->rctx.req_ready = true;
        ctx->rctx.rsp_ready = false;
        pthread_cond_broadcast(&ctx->rctx.cond);

        /* Wait for the final response. If it is not ready pending_ms after
         * t_recv, send 7F <SID> 78, then repeat every repeat_ms. */
        int pending_sent = 0;
        bool io_error = false;
        uint64_t deadline = t_recv_ns + (uint64_t)g_cfg.pending_ms * 1000000ULL;
        while (!ctx->rctx.rsp_ready && g_running) {
            struct timespec ts;
            deadline_to_timespec(deadline, &ts);
            int wrc = pthread_cond_timedwait(&ctx->rctx.cond, &ctx->rctx.lock, &ts);
            if (wrc == ETIMEDOUT && !ctx->rctx.rsp_ready) {
                const uint8_t pend[3] = { UDS_SID_NEGATIVE_RESPONSE, req_sid, UDS_NRC_RESPONSE_PENDING };
                if (send_frame(ctx, pend, sizeof(pend)) != 0) {
                    io_error = true;
                    break;
                }
                pending_sent++;
                deadline = pqc_now_ns() + (uint64_t)g_cfg.repeat_ms * 1000000ULL;
            }
        }
        if (io_error || !ctx->rctx.rsp_ready) {
            pthread_mutex_unlock(&ctx->rctx.lock);
            break;
        }
        size_t final_len = ctx->rctx.rsp_len;
        uint64_t t_final_ns = ctx->rctx.t_final_ns;
        int send_rc = send_frame(ctx, ctx->rctx.rsp_buf, final_len);
        uint8_t first = ctx->rctx.rsp_buf[0];
        uint8_t nrc = (final_len >= 3 && first == UDS_SID_NEGATIVE_RESPONSE) ? ctx->rctx.rsp_buf[2] : 0x00;
        ctx->rctx.rsp_ready = false;
        pthread_mutex_unlock(&ctx->rctx.lock);
        if (send_rc != 0) {
            break;
        }

        uint64_t seq = __sync_add_and_fetch(&g_seq_counter, 1);
        log_csv(seq, ctx->conn_id, t_recv_ns, t_final_ns, req_sid, req_subfn,
                first == UDS_SID_NEGATIVE_RESPONSE ? "NEGATIVE" : "POSITIVE", nrc, pending_sent);
    }

    pthread_mutex_lock(&ctx->rctx.lock);
    ctx->rctx.stop = true;
    pthread_cond_broadcast(&ctx->rctx.cond);
    pthread_mutex_unlock(&ctx->rctx.lock);
    pthread_join(ctx->proc_thread, NULL);
    pthread_mutex_destroy(&ctx->rctx.lock);
    pthread_cond_destroy(&ctx->rctx.cond);

    pqc_backend_close(ctx->backend);
    close(ctx->client_fd);
    free(ctx);
    return NULL;
}

/* Read a whole small file (< max bytes) into a new buffer. */
static uint8_t *load_file(const char *path, size_t max, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    uint8_t *buf = (uint8_t *)malloc(max + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, max + 1, f);
    fclose(f);
    if (n == 0 || n > max) {
        free(buf);
        return NULL;
    }
    *len_out = n;
    return buf;
}

static void copy_opt(char *dst, size_t dst_len, const char *src, const char *name) {
    if (strlen(src) >= dst_len) {
        fprintf(stderr, "diagd: value for %s too long\n", name);
        exit(1);
    }
    memcpy(dst, src, strlen(src) + 1);
}

int main(int argc, char **argv) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    copy_opt(g_cfg.listen_addr, sizeof(g_cfg.listen_addr), DEFAULT_LISTEN_IP, "-l");
    g_cfg.port = DEFAULT_PORT;
    copy_opt(g_cfg.backend_spec, sizeof(g_cfg.backend_spec), "sock:/tmp/pqcd.sock", "-b");
    g_cfg.ecu_slot = 0;
    g_cfg.sched_prio = DEFAULT_PRIO;
    g_cfg.pending_ms = DEFAULT_PENDING_MS;
    g_cfg.repeat_ms = DEFAULT_REPEAT_MS;

    int opt;
    while ((opt = getopt(argc, argv, "l:P:b:s:C:E:p:w:W:no:h")) != -1) {
        switch (opt) {
            case 'l': copy_opt(g_cfg.listen_addr, sizeof(g_cfg.listen_addr), optarg, "-l"); break;
            case 'P': g_cfg.port = atoi(optarg); break;
            case 'b': copy_opt(g_cfg.backend_spec, sizeof(g_cfg.backend_spec), optarg, "-b"); break;
            case 's': g_cfg.ecu_slot = (uint32_t)atoi(optarg); break;
            case 'C': copy_opt(g_cfg.ca_cert_path, sizeof(g_cfg.ca_cert_path), optarg, "-C"); break;
            case 'E': copy_opt(g_cfg.ecu_cert_path, sizeof(g_cfg.ecu_cert_path), optarg, "-E"); break;
            case 'p': g_cfg.sched_prio = atoi(optarg); break;
            case 'w': g_cfg.pending_ms = (uint32_t)atoi(optarg); break;
            case 'W': g_cfg.repeat_ms = (uint32_t)atoi(optarg); break;
            case 'n': g_cfg.skip_time_check = true; break;
            case 'o': copy_opt(g_cfg.csv_path, sizeof(g_cfg.csv_path), optarg, "-o"); break;
            case 'h':
            default:
                fprintf(stderr, "Usage: %s -l <addr> -P <port> -b <direct:..|sock:..|devpqc:..> -s <ecu_slot> "
                                "-C <ca.der> -E <ecu.der> -p <prio> [-w pending_ms] [-W repeat_ms] [-n] [-o log.csv]\n",
                        argv[0]);
                return 1;
        }
    }
    if (g_cfg.repeat_ms == 0) g_cfg.repeat_ms = DEFAULT_REPEAT_MS;
    {
        const char *colon = strchr(g_cfg.backend_spec, ':');
        size_t k = colon ? (size_t)(colon - g_cfg.backend_spec) : strlen(g_cfg.backend_spec);
        if (k >= sizeof(g_cfg.backend_kind)) k = sizeof(g_cfg.backend_kind) - 1;
        memcpy(g_cfg.backend_kind, g_cfg.backend_spec, k);
        g_cfg.backend_kind[k] = '\0';
    }

    /* CA certificate: parsed and checked once at start. */
    if (g_cfg.ca_cert_path[0] != '\0') {
        g_cfg.ca_der = load_file(g_cfg.ca_cert_path, 65535, &g_cfg.ca_len);
        if (g_cfg.ca_der &&
            x509_parse_cert(g_cfg.ca_der, g_cfg.ca_len, &g_cfg.ca_cert) == 0 &&
            x509_check_algorithms(&g_cfg.ca_cert) == 0) {
            g_cfg.has_ca = true;
        } else {
            fprintf(stderr, "diagd: CA certificate not usable: %s (0x29 will answer NRC 0x22)\n", g_cfg.ca_cert_path);
        }
    }
    /* ECU certificate: sent back in the 0x29 0x02 response (2 byte length field). */
    if (g_cfg.ecu_cert_path[0] != '\0') {
        g_cfg.ecu_der = load_file(g_cfg.ecu_cert_path, 0xFFFF, &g_cfg.ecu_len);
        if (!g_cfg.ecu_der) {
            fprintf(stderr, "diagd: ECU certificate not usable: %s\n", g_cfg.ecu_cert_path);
        }
    }

    pqc_mutex_init_pi(&g_csv_lock);
    if (g_cfg.csv_path[0] != '\0') {
        g_csv_file = fopen(g_cfg.csv_path, "a");
        if (g_csv_file) {
            fseek(g_csv_file, 0, SEEK_END);
            if (ftell(g_csv_file) == 0) {
                fprintf(g_csv_file, "seq,conn,t_recv_ns,t_final_ns,sid,subfn,result,nrc,pending_sent,backend\n");
                fflush(g_csv_file);
            }
        }
    }

    /* A tester or service that disconnects must not kill the app. */
    signal(SIGPIPE, SIG_IGN);

    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons((uint16_t)g_cfg.port);
    if (inet_pton(AF_INET, g_cfg.listen_addr, &saddr.sin_addr) != 1) {
        fprintf(stderr, "diagd: bad listen address %s\n", g_cfg.listen_addr);
        return 1;
    }
    if (bind(g_listen_fd, (struct sockaddr *)&saddr, sizeof(saddr)) != 0) {
        perror("bind");
        return 1;
    }
    if (listen(g_listen_fd, 32) != 0) {
        perror("listen");
        return 1;
    }

    /* The accept thread runs at -p too. */
    pqc_set_thread_priority(g_cfg.sched_prio);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);

    fprintf(stderr, "diagd listening on %s:%d backend=%s prio=%d pending_ms=%u repeat_ms=%u\n",
            g_cfg.listen_addr, g_cfg.port, g_cfg.backend_kind, g_cfg.sched_prio,
            g_cfg.pending_ms, g_cfg.repeat_ms);

    uint64_t conn_seq = 0;
    while (g_running) {
        int client_fd = accept(g_listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        /* Small frames must leave at once; Nagle would hold the 0x78 or the
         * final response behind an unacknowledged segment. */
        setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        conn_context_t *ctx = (conn_context_t *)calloc(1, sizeof(conn_context_t));
        if (!ctx) {
            close(client_fd);
            continue;
        }
        ctx->client_fd = client_fd;
        ctx->conn_id = ++conn_seq;

        pthread_t th;
        pthread_sigmask(SIG_BLOCK, &block, &old); /* new threads start with signals blocked */
        int rc = pqc_thread_create(&th, conn_thread_main, ctx, g_cfg.sched_prio, PQC_THREAD_STACK_IO, 1);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        if (rc != 0) {
            fprintf(stderr, "diagd: connection thread not started: %s\n", strerror(rc));
            close(client_fd);
            free(ctx);
        }
    }

    close(g_listen_fd);
    if (g_csv_file) {
        fclose(g_csv_file);
    }
    free(g_cfg.ca_der);
    free(g_cfg.ecu_der);
    fprintf(stderr, "diagd stopped\n");
    return 0;
}
