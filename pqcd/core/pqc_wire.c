#include "pqc_wire.h"
#include <errno.h>
#include <string.h>

static inline void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline uint16_t get_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void put_u64_le(uint8_t *p, uint64_t v) {
    for (size_t i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
    }
}

static inline uint64_t get_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

int pqc_encode_req_header(const pqc_req_header_t *hdr, uint8_t *buf, size_t buf_len) {
    if (!hdr || !buf || buf_len < PQC_REQ_HEADER_SIZE) {
        return -EINVAL;
    }
    put_u32_le(buf + 0,  hdr->magic);
    put_u16_le(buf + 4,  hdr->version);
    put_u16_le(buf + 6,  hdr->op);
    put_u32_le(buf + 8,  hdr->req_id);
    put_u32_le(buf + 12, hdr->slot);
    put_u32_le(buf + 16, hdr->alg);
    put_u32_le(buf + 20, (uint32_t)hdr->client_prio);
    put_u32_le(buf + 24, hdr->msg_len);
    put_u32_le(buf + 28, hdr->sig_len);
    put_u32_le(buf + 32, hdr->pk_len);
    put_u64_le(buf + 36, hdr->t_send_ns);
    put_u32_le(buf + 44, hdr->ctx_len);
    return 0;
}

int pqc_decode_req_header(const uint8_t *buf, size_t buf_len, pqc_req_header_t *hdr) {
    if (!buf || !hdr || buf_len < PQC_REQ_HEADER_SIZE) {
        return -EINVAL;
    }
    hdr->magic       = get_u32_le(buf + 0);
    hdr->version     = get_u16_le(buf + 4);
    hdr->op          = get_u16_le(buf + 6);
    hdr->req_id      = get_u32_le(buf + 8);
    hdr->slot        = get_u32_le(buf + 12);
    hdr->alg         = get_u32_le(buf + 16);
    hdr->client_prio = (int32_t)get_u32_le(buf + 20);
    hdr->msg_len     = get_u32_le(buf + 24);
    hdr->sig_len     = get_u32_le(buf + 28);
    hdr->pk_len      = get_u32_le(buf + 32);
    hdr->t_send_ns   = get_u64_le(buf + 36);
    hdr->ctx_len     = get_u32_le(buf + 44);
    return 0;
}

int pqc_encode_rsp_header(const pqc_rsp_header_t *hdr, uint8_t *buf, size_t buf_len) {
    if (!hdr || !buf || buf_len < PQC_RSP_HEADER_SIZE) {
        return -EINVAL;
    }
    put_u32_le(buf + 0,  hdr->magic);
    put_u32_le(buf + 4,  hdr->req_id);
    put_u32_le(buf + 8,  (uint32_t)hdr->status);
    put_u32_le(buf + 12, hdr->out_len);
    put_u64_le(buf + 16, hdr->t_recv_ns);
    put_u64_le(buf + 24, hdr->t_reply_ns);
    return 0;
}

int pqc_decode_rsp_header(const uint8_t *buf, size_t buf_len, pqc_rsp_header_t *hdr) {
    if (!buf || !hdr || buf_len < PQC_RSP_HEADER_SIZE) {
        return -EINVAL;
    }
    hdr->magic      = get_u32_le(buf + 0);
    hdr->req_id     = get_u32_le(buf + 4);
    hdr->status     = (int32_t)get_u32_le(buf + 8);
    hdr->out_len    = get_u32_le(buf + 12);
    hdr->t_recv_ns  = get_u64_le(buf + 16);
    hdr->t_reply_ns = get_u64_le(buf + 24);
    return 0;
}

int pqc_validate_req_header(const pqc_req_header_t *hdr) {
    if (!hdr) {
        return -EINVAL;
    }
    if (hdr->magic != PQC_MAGIC) {
        return -EPROTO;
    }
    if (hdr->version != PQC_VERSION) {
        return -EPROTO;
    }
    if (hdr->op < PQC_OP_SIGN || hdr->op > PQC_OP_INFO) {
        return -EINVAL;
    }
    if (hdr->ctx_len > PQC_MAX_CTX_LEN) {
        return -EMSGSIZE;
    }
    if (hdr->ctx_len != 0 && hdr->op != PQC_OP_VERIFY) {
        return -EINVAL;
    }
    if (hdr->msg_len > PQC_MAX_MSG_LEN) {
        return -EMSGSIZE;
    }
    if (hdr->sig_len > PQC_MAX_SIG_LEN) {
        return -EMSGSIZE;
    }
    if (hdr->pk_len > PQC_MAX_PK_LEN) {
        return -EMSGSIZE;
    }
    if ((hdr->op == PQC_OP_SIGN || hdr->op == PQC_OP_GET_PUBKEY) && hdr->slot >= PQC_MAX_SLOTS) {
        return -EINVAL;
    }
    if (hdr->op == PQC_OP_VERIFY) {
        if (hdr->alg != 44 && hdr->alg != 65 && hdr->alg != 87) {
            return -EINVAL;
        }
    }
    return 0;
}
