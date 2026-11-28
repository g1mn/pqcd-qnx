/* Configuration 1 (baseline). The private key is loaded into the application's own address space. Fastest path, no isolation. */

#include "pqc_backend.h"
#include "pqc_core.h"
#include "pqc_exec.h"
#include "pqc_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int direct_sign(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                       uint8_t *sig, size_t *sig_len) {
    (void)b;
    if (!msg || !sig || !sig_len) {
        return -EINVAL;
    }
    if (msg_len > PQC_MAX_MSG_LEN) {
        return -EMSGSIZE;
    }

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_SIGN;
    req.slot = slot;
    req.msg_len = (uint32_t)msg_len;
    req.t_send_ns = pqc_now_ns();

    int prio = pqc_get_thread_priority();
    uint64_t t_recv = pqc_now_ns();

    uint8_t rsp_buf[PQC_RSP_HEADER_SIZE + PQC_MAX_SIG_LEN];
    size_t rsp_len = 0;

    int rc = pqc_core_execute(&req, msg, msg_len, prio, t_recv,
                              "direct", 1, "caller",
                              rsp_buf, sizeof(rsp_buf), &rsp_len);
    if (rc != 0) {
        return rc;
    }

    pqc_rsp_header_t rsp;
    rc = pqc_decode_rsp_header(rsp_buf, rsp_len, &rsp);
    if (rc != 0) {
        return rc;
    }
    if (rsp.status != 0) {
        return rsp.status;
    }
    if (*sig_len < rsp.out_len) {
        return -ENOSPC;
    }
    memcpy(sig, rsp_buf + PQC_RSP_HEADER_SIZE, rsp.out_len);
    *sig_len = rsp.out_len;
    return 0;
}

static int direct_verify(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                         const uint8_t *ctx, size_t ctx_len,
                         const uint8_t *sig, size_t sig_len,
                         const uint8_t *pk, size_t pk_len) {
    (void)b;
    if (!msg || !sig || !pk || (!ctx && ctx_len > 0)) {
        return -EINVAL;
    }
    if (msg_len > PQC_MAX_MSG_LEN || sig_len > PQC_MAX_SIG_LEN || pk_len > PQC_MAX_PK_LEN ||
        ctx_len > PQC_MAX_CTX_LEN) {
        return -EMSGSIZE;
    }

    size_t payload_len = msg_len + sig_len + pk_len + ctx_len;
    uint8_t *payload = (uint8_t *)malloc(payload_len);
    if (!payload) {
        return -ENOMEM;
    }
    memcpy(payload, msg, msg_len);
    memcpy(payload + msg_len, sig, sig_len);
    memcpy(payload + msg_len + sig_len, pk, pk_len);
    if (ctx_len > 0) {
        memcpy(payload + msg_len + sig_len + pk_len, ctx, ctx_len);
    }

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_VERIFY;
    req.alg = alg;
    req.msg_len = (uint32_t)msg_len;
    req.sig_len = (uint32_t)sig_len;
    req.pk_len = (uint32_t)pk_len;
    req.ctx_len = (uint32_t)ctx_len;
    req.t_send_ns = pqc_now_ns();

    int prio = pqc_get_thread_priority();
    uint64_t t_recv = pqc_now_ns();

    uint8_t rsp_buf[PQC_RSP_HEADER_SIZE + 64];
    size_t rsp_len = 0;

    int rc = pqc_core_execute(&req, payload, payload_len, prio, t_recv,
                              "direct", 1, "caller",
                              rsp_buf, sizeof(rsp_buf), &rsp_len);
    free(payload);
    if (rc != 0) {
        return rc;
    }

    pqc_rsp_header_t rsp;
    rc = pqc_decode_rsp_header(rsp_buf, rsp_len, &rsp);
    if (rc != 0) {
        return rc;
    }
    return rsp.status; /* 0 valid, 1 invalid, negative error */
}

static int direct_get_pubkey(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                             uint32_t *alg) {
    (void)b;
    if (!pk || !pk_len || !alg) {
        return -EINVAL;
    }

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_GET_PUBKEY;
    req.slot = slot;
    req.t_send_ns = pqc_now_ns();

    int prio = pqc_get_thread_priority();
    uint64_t t_recv = pqc_now_ns();

    uint8_t rsp_buf[PQC_RSP_HEADER_SIZE + PQC_MAX_PK_LEN];
    size_t rsp_len = 0;

    int rc = pqc_core_execute(&req, NULL, 0, prio, t_recv,
                              "direct", 1, "caller",
                              rsp_buf, sizeof(rsp_buf), &rsp_len);
    if (rc != 0) {
        return rc;
    }

    pqc_rsp_header_t rsp;
    rc = pqc_decode_rsp_header(rsp_buf, rsp_len, &rsp);
    if (rc != 0) {
        return rc;
    }
    if (rsp.status != 0) {
        return rsp.status;
    }
    if (*pk_len < rsp.out_len) {
        return -ENOSPC;
    }
    memcpy(pk, rsp_buf + PQC_RSP_HEADER_SIZE, rsp.out_len);
    *pk_len = rsp.out_len;
    /* Determine algorithm based on pk length */
    if (rsp.out_len == 1312) *alg = 44;
    else if (rsp.out_len == 1952) *alg = 65;
    else if (rsp.out_len == 2592) *alg = 87;
    else *alg = 0;
    return 0;
}

static int direct_stats(pqc_backend_t *b, char *buf, size_t buf_len) {
    (void)b;
    if (!buf || buf_len == 0) {
        return -EINVAL;
    }

    pqc_req_header_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PQC_MAGIC;
    req.version = PQC_VERSION;
    req.op = PQC_OP_STATS;
    req.t_send_ns = pqc_now_ns();

    int prio = pqc_get_thread_priority();
    uint64_t t_recv = pqc_now_ns();

    size_t rsp_len = 0;
    uint8_t *tmp_buf = (uint8_t *)malloc(PQC_RSP_HEADER_SIZE + buf_len);
    if (!tmp_buf) {
        return -ENOMEM;
    }

    int rc = pqc_core_execute(&req, NULL, 0, prio, t_recv,
                              "direct", 1, "caller",
                              tmp_buf, PQC_RSP_HEADER_SIZE + buf_len, &rsp_len);
    if (rc != 0) {
        free(tmp_buf);
        return rc;
    }

    pqc_rsp_header_t rsp;
    rc = pqc_decode_rsp_header(tmp_buf, rsp_len, &rsp);
    if (rc != 0) {
        free(tmp_buf);
        return rc;
    }
    if (rsp.status != 0) {
        free(tmp_buf);
        return rsp.status;
    }

    size_t to_copy = rsp.out_len;
    if (to_copy >= buf_len) {
        to_copy = buf_len - 1;
    }
    memcpy(buf, tmp_buf + PQC_RSP_HEADER_SIZE, to_copy);
    buf[to_copy] = '\0';
    free(tmp_buf);
    return (int)to_copy;
}

static void direct_close(pqc_backend_t *b) {
    if (b) {
        free(b->priv);
        free(b);
    }
}

static const struct pqc_backend_ops g_direct_ops = {
    .sign = direct_sign,
    .verify = direct_verify,
    .get_pubkey = direct_get_pubkey,
    .stats = direct_stats,
    .close = direct_close,
};

pqc_backend_t *pqc_direct_backend_open(const char *spec) {
    if (pqc_core_init() != 0) {
        return NULL;
    }

    /* Parse key specifications separated by ';'. Every handle loads the same
     * keys into the same process-wide slots, so opening one handle per
     * connection thread is allowed. A key that fails to load fails the open. */
    if (spec && spec[0] != '\0') {
        char spec_copy[2048];
        if (strlen(spec) >= sizeof(spec_copy)) {
            fprintf(stderr, "direct backend: key spec too long\n");
            return NULL;
        }
        memcpy(spec_copy, spec, strlen(spec) + 1);

        char *save = NULL;
        char *token = strtok_r(spec_copy, ";", &save);
        while (token) {
            uint32_t slot = 0, alg = 0;
            char sk_path[512] = {0};
            char pk_path[512] = {0};
            int rc = pqc_core_parse_keyspec(token, &slot, &alg, sk_path, sizeof(sk_path), pk_path, sizeof(pk_path));
            if (rc == 0) {
                rc = pqc_core_load_key(slot, alg, sk_path, pk_path[0] ? pk_path : NULL);
            }
            if (rc != 0) {
                fprintf(stderr, "direct backend: cannot load key spec '%s': %s\n", token, strerror(-rc));
                return NULL;
            }
            token = strtok_r(NULL, ";", &save);
        }
    }

    pqc_backend_t *b = (pqc_backend_t *)calloc(1, sizeof(pqc_backend_t));
    if (!b) {
        return NULL;
    }
    b->ops = &g_direct_ops;
    b->priv = NULL;
    return b;
}
