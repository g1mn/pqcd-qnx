#include "pqc_backend.h"
#include "pqc_wire.h"
#include "pqc_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>

typedef struct {
    int fd;
    uint32_t next_req_id;
} sock_client_ctx_t;

static ssize_t write_all(int fd, const void *buf, size_t count) {
    size_t total = 0;
    const uint8_t *p = (const uint8_t *)buf;
    while (total < count) {
        ssize_t n = write(fd, p + total, count - total);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            if (n == 0 || errno == 0) {
                errno = EIO;
            }
            return -1;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

/* Returns count, or -1 with errno set (ECONNRESET on end of stream, so a
 * caller that returns -errno never returns 0 by accident). */
static ssize_t read_all(int fd, void *buf, size_t count) {
    size_t total = 0;
    uint8_t *p = (uint8_t *)buf;
    while (total < count) {
        ssize_t n = read(fd, p + total, count - total);
        if (n == 0) {
            errno = ECONNRESET;
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            if (errno == 0) {
                errno = EIO;
            }
            return -1;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

/* Read and drop n bytes so the stream stays in sync after an oversized reply. */
static int drain(int fd, size_t n) {
    uint8_t tmp[512];
    while (n > 0) {
        size_t chunk = n < sizeof(tmp) ? n : sizeof(tmp);
        if (read_all(fd, tmp, chunk) < 0) {
            return -errno;
        }
        n -= chunk;
    }
    return 0;
}

static int sock_roundtrip(sock_client_ctx_t *ctx,
                          const pqc_req_header_t *req,
                          const uint8_t *payload, size_t payload_len,
                          pqc_rsp_header_t *rsp,
                          uint8_t *out_buf, size_t out_max) {
    uint8_t req_hdr_buf[PQC_REQ_HEADER_SIZE];
    int rc = pqc_encode_req_header(req, req_hdr_buf, sizeof(req_hdr_buf));
    if (rc != 0) {
        return rc;
    }

    if (write_all(ctx->fd, req_hdr_buf, sizeof(req_hdr_buf)) < 0) {
        return -errno;
    }
    if (payload && payload_len > 0) {
        if (write_all(ctx->fd, payload, payload_len) < 0) {
            return -errno;
        }
    }

    uint8_t rsp_hdr_buf[PQC_RSP_HEADER_SIZE];
    if (read_all(ctx->fd, rsp_hdr_buf, sizeof(rsp_hdr_buf)) < 0) {
        return -errno;
    }
    rc = pqc_decode_rsp_header(rsp_hdr_buf, sizeof(rsp_hdr_buf), rsp);
    if (rc != 0) {
        return rc;
    }
    if (rsp->magic != PQC_MAGIC || rsp->req_id != req->req_id) {
        return -EPROTO;
    }

    if (rsp->out_len > 0) {
        if (!out_buf || rsp->out_len > out_max) {
            int drc = drain(ctx->fd, rsp->out_len);
            return drc != 0 ? drc : -ENOSPC;
        }
        if (read_all(ctx->fd, out_buf, rsp->out_len) < 0) {
            return -errno;
        }
    }
    return 0;
}

static int sock_sign(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                     uint8_t *sig, size_t *sig_len) {
    if (!b || !b->priv || !msg || !sig || !sig_len) {
        return -EINVAL;
    }
    sock_client_ctx_t *ctx = (sock_client_ctx_t *)b->priv;
    if (msg_len > PQC_MAX_MSG_LEN) return -EMSGSIZE;

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_SIGN;
    req.req_id = ++ctx->next_req_id;
    req.slot = slot;
    req.client_prio = pqc_get_thread_priority();
    req.msg_len = (uint32_t)msg_len;
    req.t_send_ns = pqc_now_ns();

    pqc_rsp_header_t rsp;
    int rc = sock_roundtrip(ctx, &req, msg, msg_len, &rsp, sig, *sig_len);
    if (rc != 0) {
        return rc;
    }
    if (rsp.status != 0) {
        return rsp.status;
    }
    *sig_len = rsp.out_len;
    return 0;
}

static int sock_verify(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                       const uint8_t *vctx, size_t ctx_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len) {
    if (!b || !b->priv || !msg || !sig || !pk) {
        return -EINVAL;
    }
    sock_client_ctx_t *ctx = (sock_client_ctx_t *)b->priv;
    if (msg_len > PQC_MAX_MSG_LEN || sig_len > PQC_MAX_SIG_LEN || pk_len > PQC_MAX_PK_LEN ||
        ctx_len > PQC_MAX_CTX_LEN) return -EMSGSIZE;
    if (!vctx && ctx_len > 0) return -EINVAL;

    size_t payload_len = msg_len + sig_len + pk_len + ctx_len;
    uint8_t *payload = (uint8_t *)malloc(payload_len);
    if (!payload) {
        return -ENOMEM;
    }
    memcpy(payload, msg, msg_len);
    memcpy(payload + msg_len, sig, sig_len);
    memcpy(payload + msg_len + sig_len, pk, pk_len);
    if (ctx_len > 0) {
        memcpy(payload + msg_len + sig_len + pk_len, vctx, ctx_len);
    }

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_VERIFY;
    req.req_id = ++ctx->next_req_id;
    req.alg = alg;
    req.client_prio = pqc_get_thread_priority();
    req.msg_len = (uint32_t)msg_len;
    req.sig_len = (uint32_t)sig_len;
    req.pk_len = (uint32_t)pk_len;
    req.ctx_len = (uint32_t)ctx_len;
    req.t_send_ns = pqc_now_ns();

    pqc_rsp_header_t rsp;
    int rc = sock_roundtrip(ctx, &req, payload, payload_len, &rsp, NULL, 0);
    free(payload);
    if (rc != 0) {
        return rc;
    }
    return rsp.status; /* 0 valid, 1 invalid, negative error */
}

static int sock_get_pubkey(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                           uint32_t *alg) {
    if (!b || !b->priv || !pk || !pk_len || !alg) {
        return -EINVAL;
    }
    sock_client_ctx_t *ctx = (sock_client_ctx_t *)b->priv;

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_GET_PUBKEY;
    req.req_id = ++ctx->next_req_id;
    req.slot = slot;
    req.client_prio = pqc_get_thread_priority();
    req.t_send_ns = pqc_now_ns();

    pqc_rsp_header_t rsp;
    int rc = sock_roundtrip(ctx, &req, NULL, 0, &rsp, pk, *pk_len);
    if (rc != 0) {
        return rc;
    }
    if (rsp.status != 0) {
        return rsp.status;
    }
    *pk_len = rsp.out_len;
    if (rsp.out_len == 1312) *alg = 44;
    else if (rsp.out_len == 1952) *alg = 65;
    else if (rsp.out_len == 2592) *alg = 87;
    else *alg = 0;
    return 0;
}

static int sock_stats(pqc_backend_t *b, char *buf, size_t buf_len) {
    if (!b || !b->priv || !buf || buf_len == 0) {
        return -EINVAL;
    }
    sock_client_ctx_t *ctx = (sock_client_ctx_t *)b->priv;

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_STATS;
    req.req_id = ++ctx->next_req_id;
    req.client_prio = pqc_get_thread_priority();
    req.t_send_ns = pqc_now_ns();

    pqc_rsp_header_t rsp;
    int rc = sock_roundtrip(ctx, &req, NULL, 0, &rsp, (uint8_t *)buf, buf_len - 1);
    if (rc != 0) {
        return rc;
    }
    if (rsp.status != 0) {
        return rsp.status;
    }
    buf[rsp.out_len] = '\0';
    return (int)rsp.out_len;
}

static void sock_close(pqc_backend_t *b) {
    if (b) {
        if (b->priv) {
            sock_client_ctx_t *ctx = (sock_client_ctx_t *)b->priv;
            if (ctx->fd >= 0) {
                close(ctx->fd);
            }
            free(ctx);
        }
        free(b);
    }
}

static const struct pqc_backend_ops g_sock_ops = {
    .sign = sock_sign,
    .verify = sock_verify,
    .get_pubkey = sock_get_pubkey,
    .stats = sock_stats,
    .close = sock_close,
};

pqc_backend_t *pqc_sock_backend_open(const char *path) {
    const char *sock_path = (path && path[0] != '\0') ? path : "/tmp/pqcd.sock";

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }

    sock_client_ctx_t *ctx = (sock_client_ctx_t *)calloc(1, sizeof(sock_client_ctx_t));
    if (!ctx) {
        close(fd);
        return NULL;
    }
    ctx->fd = fd;
    ctx->next_req_id = 0;

    pqc_backend_t *b = (pqc_backend_t *)calloc(1, sizeof(pqc_backend_t));
    if (!b) {
        close(fd);
        free(ctx);
        return NULL;
    }
    b->ops = &g_sock_ops;
    b->priv = ctx;
    return b;
}
