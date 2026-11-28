#include "pqc_backend.h"
#include "pqc_wire.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>

pqc_backend_t *pqc_backend_open(const char *spec) {
    if (!spec) {
        return NULL;
    }
    if (strncmp(spec, "direct:", 7) == 0) {
        return pqc_direct_backend_open(spec + 7);
    } else if (strncmp(spec, "sock:", 5) == 0) {
        return pqc_sock_backend_open(spec + 5);
    } else if (strncmp(spec, "devpqc:", 7) == 0) {
        return pqc_devpqc_backend_open(spec + 7);
    }
    return NULL;
}

int pqc_backend_sign(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                     uint8_t *sig, size_t *sig_len) {
    if (!b || !b->ops || !b->ops->sign) {
        return -EINVAL;
    }
    return b->ops->sign(b, slot, msg, msg_len, sig, sig_len);
}

int pqc_backend_verify(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len) {
    if (!b || !b->ops || !b->ops->verify) {
        return -EINVAL;
    }
    return b->ops->verify(b, alg, msg, msg_len, NULL, 0, sig, sig_len, pk, pk_len);
}

int pqc_backend_verify_ctx(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *sig, size_t sig_len,
                           const uint8_t *pk, size_t pk_len) {
    if (!b || !b->ops || !b->ops->verify) {
        return -EINVAL;
    }
    if ((!ctx && ctx_len > 0) || ctx_len > PQC_MAX_CTX_LEN) {
        return -EINVAL;
    }
    return b->ops->verify(b, alg, msg, msg_len, ctx, ctx_len, sig, sig_len, pk, pk_len);
}

int pqc_backend_get_pubkey(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                           uint32_t *alg) {
    if (!b || !b->ops || !b->ops->get_pubkey) {
        return -EINVAL;
    }
    return b->ops->get_pubkey(b, slot, pk, pk_len, alg);
}

int pqc_backend_stats(pqc_backend_t *b, char *buf, size_t buf_len) {
    if (!b || !b->ops || !b->ops->stats) {
        return -EINVAL;
    }
    return b->ops->stats(b, buf, buf_len);
}

void pqc_backend_close(pqc_backend_t *b) {
    if (b) {
        if (b->ops && b->ops->close) {
            b->ops->close(b);
        } else {
            free(b);
        }
    }
}
