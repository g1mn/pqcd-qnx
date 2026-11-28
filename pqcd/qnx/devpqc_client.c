/*
 * pqc_backend implementation for /dev/pqc (configuration 3, client side).
 * Spec: "devpqc:<path>[?rw]". Default path /dev/pqc/ctl. "?rw" uses write()
 * then read() instead of devctl().
 *
 * Not compiled with qcc yet (needs QNX SDP 8.0). QNX names checked 2026-11-12
 * against the public QNX 8.0 docs (docs/qnx-api-doccheck-2026-11-12.json).
 * On other systems open fails with ENOSYS.
 *
 * One handle per client thread. The handle owns one buffer of
 * PQC_DEVCTL_MAX_SIZE bytes allocated at open, so a request does not allocate.
 */

#include "pqc_backend.h"
#include "pqc_wire.h"
#include "pqc_time.h"
#include "pqc_devctl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

#ifdef __QNX__
/* DOC: devctl() synopsis: <sys/types.h>, <unistd.h>, <devctl.h> */
#include <devctl.h>

typedef struct {
    int fd;
    bool use_rw;
    uint32_t next_req_id;
    uint8_t *buf; /* PQC_DEVCTL_MAX_SIZE */
} devpqc_ctx_t;

static void fill_header(devpqc_ctx_t *ctx, pqc_req_header_t *req, uint16_t op) {
    memset(req, 0, sizeof(*req));
    req->magic = PQC_MAGIC;
    req->version = PQC_VERSION;
    req->op = op;
    req->req_id = ++ctx->next_req_id;
    /* Declared priority, used only with a fixed priority channel (pqcd -F).
     * With the default channel pqcd records the priority the kernel reports. */
    req->client_prio = pqc_get_thread_priority();
}

/* The request payload (msg, sig, pk) has already been placed after the header in ctx->buf. */
static int devpqc_do_req(devpqc_ctx_t *ctx, pqc_req_header_t *req, size_t out_cap,
                         pqc_rsp_header_t *rsp, uint8_t *out_buf) {
    size_t req_len = PQC_REQ_HEADER_SIZE + (size_t)req->msg_len + req->sig_len + req->pk_len +
                     req->ctx_len;
    size_t io_len = req_len;
    if (PQC_RSP_HEADER_SIZE + out_cap > io_len) {
        io_len = PQC_RSP_HEADER_SIZE + out_cap; /* the reply comes back in the same buffer */
    }
    if (io_len > PQC_DEVCTL_MAX_SIZE) {
        return -EMSGSIZE;
    }
    req->t_send_ns = pqc_now_ns();
    int rc = pqc_encode_req_header(req, ctx->buf, PQC_REQ_HEADER_SIZE);
    if (rc != 0) {
        return rc;
    }

    size_t got = 0;
    if (ctx->use_rw) {
        ssize_t nw = write(ctx->fd, ctx->buf, req_len);
        if (nw != (ssize_t)req_len) {
            return nw < 0 ? -errno : -EIO;
        }
        ssize_t nr = read(ctx->fd, ctx->buf, PQC_RSP_HEADER_SIZE + out_cap);
        if (nr < (ssize_t)PQC_RSP_HEADER_SIZE) {
            return nr < 0 ? -errno : -EIO;
        }
        got = (size_t)nr;
    } else {
        int dev_info = 0;
        /* DOC: int devctl(int filedes, int dcmd, void *dev_data_ptr, size_t n_bytes, int *dev_info_ptr) returns
         * EOK or an error number (EAGAIN, EBADF, ...); n_bytes is "the size of the data to be sent to the driver,
         * or the maximum size of the data to be received from the driver". */
        rc = devctl(ctx->fd, DCMD_PQC_REQUEST, ctx->buf, io_len, &dev_info);
        if (rc != 0) { /* EOK */
            return -rc;
        }
        got = io_len;
    }

    rc = pqc_decode_rsp_header(ctx->buf, got, rsp);
    if (rc != 0) {
        return rc;
    }
    if (rsp->magic != PQC_MAGIC || rsp->req_id != req->req_id) {
        return -EPROTO;
    }
    if (rsp->out_len > 0) {
        if (!out_buf || rsp->out_len > out_cap || PQC_RSP_HEADER_SIZE + (size_t)rsp->out_len > got) {
            return -ENOSPC;
        }
        memcpy(out_buf, ctx->buf + PQC_RSP_HEADER_SIZE, rsp->out_len);
    }
    return 0;
}

static int devpqc_sign(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                       uint8_t *sig, size_t *sig_len) {
    if (!b || !b->priv || !msg || !sig || !sig_len) return -EINVAL;
    if (msg_len > PQC_MAX_MSG_LEN) return -EMSGSIZE;
    devpqc_ctx_t *ctx = (devpqc_ctx_t *)b->priv;
    pqc_req_header_t req;
    fill_header(ctx, &req, PQC_OP_SIGN);
    req.slot = slot;
    req.msg_len = (uint32_t)msg_len;
    memcpy(ctx->buf + PQC_REQ_HEADER_SIZE, msg, msg_len);

    pqc_rsp_header_t rsp;
    size_t cap = *sig_len < PQC_MAX_SIG_LEN ? *sig_len : PQC_MAX_SIG_LEN;
    int rc = devpqc_do_req(ctx, &req, cap, &rsp, sig);
    if (rc != 0) return rc;
    if (rsp.status != 0) return rsp.status;
    *sig_len = rsp.out_len;
    return 0;
}

static int devpqc_verify(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                         const uint8_t *vctx, size_t ctx_len,
                         const uint8_t *sig, size_t sig_len,
                         const uint8_t *pk, size_t pk_len) {
    if (!b || !b->priv || !msg || !sig || !pk || (!vctx && ctx_len > 0)) return -EINVAL;
    if (msg_len > PQC_MAX_MSG_LEN || sig_len > PQC_MAX_SIG_LEN || pk_len > PQC_MAX_PK_LEN ||
        ctx_len > PQC_MAX_CTX_LEN) return -EMSGSIZE;
    devpqc_ctx_t *ctx = (devpqc_ctx_t *)b->priv;
    pqc_req_header_t req;
    fill_header(ctx, &req, PQC_OP_VERIFY);
    req.alg = alg;
    req.msg_len = (uint32_t)msg_len;
    req.sig_len = (uint32_t)sig_len;
    req.pk_len = (uint32_t)pk_len;
    req.ctx_len = (uint32_t)ctx_len;
    uint8_t *p = ctx->buf + PQC_REQ_HEADER_SIZE;
    memcpy(p, msg, msg_len);
    memcpy(p + msg_len, sig, sig_len);
    memcpy(p + msg_len + sig_len, pk, pk_len);
    if (ctx_len > 0) {
        memcpy(p + msg_len + sig_len + pk_len, vctx, ctx_len);
    }

    pqc_rsp_header_t rsp;
    int rc = devpqc_do_req(ctx, &req, 0, &rsp, NULL);
    if (rc != 0) return rc;
    return rsp.status; /* 0 valid, 1 invalid, negative error */
}

static int devpqc_get_pubkey(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                             uint32_t *alg) {
    if (!b || !b->priv || !pk || !pk_len || !alg) return -EINVAL;
    devpqc_ctx_t *ctx = (devpqc_ctx_t *)b->priv;
    pqc_req_header_t req;
    fill_header(ctx, &req, PQC_OP_GET_PUBKEY);
    req.slot = slot;

    pqc_rsp_header_t rsp;
    size_t cap = *pk_len < PQC_MAX_PK_LEN ? *pk_len : PQC_MAX_PK_LEN;
    int rc = devpqc_do_req(ctx, &req, cap, &rsp, pk);
    if (rc != 0) return rc;
    if (rsp.status != 0) return rsp.status;
    *pk_len = rsp.out_len;
    *alg = rsp.out_len == 1312 ? 44 : rsp.out_len == 1952 ? 65 : rsp.out_len == 2592 ? 87 : 0;
    return 0;
}

static int devpqc_stats(pqc_backend_t *b, char *buf, size_t buf_len) {
    if (!b || !b->priv || !buf || buf_len < 2) return -EINVAL;
    devpqc_ctx_t *ctx = (devpqc_ctx_t *)b->priv;
    pqc_req_header_t req;
    fill_header(ctx, &req, PQC_OP_STATS);

    pqc_rsp_header_t rsp;
    size_t cap = buf_len - 1 < PQC_MAX_OUT_LEN ? buf_len - 1 : PQC_MAX_OUT_LEN;
    int rc = devpqc_do_req(ctx, &req, cap, &rsp, (uint8_t *)buf);
    if (rc != 0) return rc;
    if (rsp.status != 0) return rsp.status;
    buf[rsp.out_len] = '\0';
    return (int)rsp.out_len;
}

static void devpqc_close(pqc_backend_t *b) {
    if (b) {
        devpqc_ctx_t *ctx = (devpqc_ctx_t *)b->priv;
        if (ctx) {
            if (ctx->fd >= 0) close(ctx->fd);
            free(ctx->buf);
            free(ctx);
        }
        free(b);
    }
}

static const struct pqc_backend_ops g_devpqc_ops = {
    .sign = devpqc_sign,
    .verify = devpqc_verify,
    .get_pubkey = devpqc_get_pubkey,
    .stats = devpqc_stats,
    .close = devpqc_close,
};

pqc_backend_t *pqc_devpqc_backend_open(const char *path) {
    if (!path || path[0] == '\0') {
        path = "/dev/pqc/ctl";
    }
    char clean[256];
    if (strlen(path) >= sizeof(clean)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(clean, path, strlen(path) + 1);
    bool use_rw = false;
    char *q = strchr(clean, '?');
    if (q) {
        *q = '\0';
        if (strcmp(q + 1, "rw") != 0) {
            errno = EINVAL;
            return NULL;
        }
        use_rw = true;
    }

    int fd = open(clean, O_RDWR);
    if (fd < 0) {
        return NULL;
    }
    devpqc_ctx_t *ctx = (devpqc_ctx_t *)calloc(1, sizeof(devpqc_ctx_t));
    pqc_backend_t *b = (pqc_backend_t *)calloc(1, sizeof(pqc_backend_t));
    uint8_t *buf = (uint8_t *)malloc(PQC_DEVCTL_MAX_SIZE);
    if (!ctx || !b || !buf) {
        close(fd);
        free(ctx);
        free(b);
        free(buf);
        errno = ENOMEM;
        return NULL;
    }
    ctx->fd = fd;
    ctx->use_rw = use_rw;
    ctx->buf = buf;
    b->ops = &g_devpqc_ops;
    b->priv = ctx;
    return b;
}

#else /* !__QNX__ */

/* Stub for Linux and macOS: /dev/pqc exists only on QNX. */
pqc_backend_t *pqc_devpqc_backend_open(const char *path) {
    (void)path;
    errno = ENOSYS;
    return NULL;
}

#endif /* __QNX__ */
