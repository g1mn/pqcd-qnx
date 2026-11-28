#include "pqc_exec.h"
#include "pqc_core.h"
#include "pqc_stats.h"
#include "pqc_time.h"
#include <string.h>
#include <errno.h>
#include <stdio.h>

int pqc_core_execute(const pqc_req_header_t *req,
                     const uint8_t *payload, size_t payload_len,
                     int client_prio, uint64_t t_recv_ns,
                     const char *backend_name, int threads, const char *prio_mode,
                     uint8_t *out_rsp_buf, size_t out_rsp_buf_max,
                     size_t *out_rsp_len) {
    if (!req || !out_rsp_buf || !out_rsp_len || out_rsp_buf_max < PQC_RSP_HEADER_SIZE) {
        return -EINVAL;
    }

    int rc = pqc_validate_req_header(req);
    if (rc != 0) {
        pqc_rsp_header_t err_rsp;
        memset(&err_rsp, 0, sizeof(err_rsp));
        err_rsp.magic = PQC_MAGIC;
        err_rsp.req_id = req->req_id;
        err_rsp.status = rc;
        err_rsp.out_len = 0;
        err_rsp.t_recv_ns = t_recv_ns;
        err_rsp.t_reply_ns = pqc_now_ns();
        pqc_encode_rsp_header(&err_rsp, out_rsp_buf, out_rsp_buf_max);
        *out_rsp_len = PQC_RSP_HEADER_SIZE;
        return 0;
    }

    /* Check payload bounds */
    size_t req_total = (size_t)req->msg_len + (size_t)req->sig_len + (size_t)req->pk_len +
                       (size_t)req->ctx_len;
    if (payload_len < req_total) {
        pqc_rsp_header_t err_rsp;
        memset(&err_rsp, 0, sizeof(err_rsp));
        err_rsp.magic = PQC_MAGIC;
        err_rsp.req_id = req->req_id;
        err_rsp.status = -EBADMSG;
        err_rsp.out_len = 0;
        err_rsp.t_recv_ns = t_recv_ns;
        err_rsp.t_reply_ns = pqc_now_ns();
        pqc_encode_rsp_header(&err_rsp, out_rsp_buf, out_rsp_buf_max);
        *out_rsp_len = PQC_RSP_HEADER_SIZE;
        return 0;
    }

    const uint8_t *msg = payload;
    const uint8_t *sig = payload + req->msg_len;
    const uint8_t *pk  = payload + req->msg_len + req->sig_len;
    const uint8_t *ctx = payload + req->msg_len + req->sig_len + req->pk_len;

    uint8_t *out_payload = out_rsp_buf + PQC_RSP_HEADER_SIZE;
    size_t out_payload_max = out_rsp_buf_max - PQC_RSP_HEADER_SIZE;
    uint32_t out_len = 0;
    int32_t status = 0;

    switch (req->op) {
        case PQC_OP_SIGN: {
            if (out_payload_max < PQC_MAX_SIG_LEN) {
                status = -ENOSPC;
                break;
            }
            size_t sig_len = out_payload_max;
            rc = pqc_core_sign(req->slot, msg, req->msg_len, out_payload, &sig_len);
            if (rc == 0) {
                out_len = (uint32_t)sig_len;
                status = 0;
            } else {
                status = rc;
                out_len = 0;
            }
            break;
        }
        case PQC_OP_VERIFY: {
            rc = pqc_core_verify_ctx(req->alg, msg, req->msg_len, ctx, req->ctx_len,
                                     sig, req->sig_len, pk, req->pk_len);
            status = rc; /* 0 valid, 1 invalid, negative error */
            out_len = 0;
            break;
        }
        case PQC_OP_GET_PUBKEY: {
            if (out_payload_max < PQC_MAX_PK_LEN) {
                status = -ENOSPC;
                break;
            }
            size_t pk_len = out_payload_max;
            uint32_t key_alg = 0;
            rc = pqc_core_get_pubkey(req->slot, out_payload, &pk_len, &key_alg);
            if (rc == 0) {
                out_len = (uint32_t)pk_len;
                status = 0;
            } else {
                status = rc;
                out_len = 0;
            }
            break;
        }
        case PQC_OP_STATS: {
            int n = pqc_stats_format((char *)out_payload, out_payload_max,
                                     backend_name, threads, prio_mode);
            if (n >= 0) {
                out_len = (uint32_t)n;
                status = 0;
            } else {
                status = -ENOSPC;
                out_len = 0;
            }
            break;
        }
        case PQC_OP_RESET_STATS: {
            pqc_stats_reset();
            status = 0;
            out_len = 0;
            break;
        }
        case PQC_OP_INFO: {
            int n = snprintf((char *)out_payload, out_payload_max,
                             "pqcd-service v1 algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87\n");
            if (n > 0 && (size_t)n < out_payload_max) {
                out_len = (uint32_t)n;
                status = 0;
            } else {
                status = -ENOSPC;
                out_len = 0;
            }
            break;
        }
        default:
            status = -ENOSYS;
            out_len = 0;
            break;
    }

    uint64_t t_reply_ns = pqc_now_ns();

    /* Record statistics */
    uint32_t tot_lat_us = 0;
    if (t_reply_ns > req->t_send_ns && req->t_send_ns > 0) {
        tot_lat_us = (uint32_t)((t_reply_ns - req->t_send_ns) / 1000ULL);
    }
    uint32_t svc_lat_us = 0;
    if (t_reply_ns > t_recv_ns && t_recv_ns > 0) {
        svc_lat_us = (uint32_t)((t_reply_ns - t_recv_ns) / 1000ULL);
    }

    uint8_t stat_prio = 0;
    if (client_prio >= 0 && client_prio <= 255) {
        stat_prio = (uint8_t)client_prio;
    }
    pqc_stats_record(stat_prio, tot_lat_us, svc_lat_us, (status != 0));

    pqc_rsp_header_t rsp_hdr;
    rsp_hdr.magic = PQC_MAGIC;
    rsp_hdr.req_id = req->req_id;
    rsp_hdr.status = status;
    rsp_hdr.out_len = out_len;
    rsp_hdr.t_recv_ns = t_recv_ns;
    rsp_hdr.t_reply_ns = t_reply_ns;

    pqc_encode_rsp_header(&rsp_hdr, out_rsp_buf, out_rsp_buf_max);
    *out_rsp_len = PQC_RSP_HEADER_SIZE + out_len;
    return 0;
}
