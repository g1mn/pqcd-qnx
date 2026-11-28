#ifndef PQC_BACKEND_H
#define PQC_BACKEND_H

#include <stdint.h>
#include <stddef.h>

/**
 * Common PQC client backend API used by the diagnostic app and the OTA agent.
 * - Each handle (pqc_backend_t) is used by one thread only. Open one per thread.
 * - Return values: 0 success; for verify 1 means "signature invalid";
 *   negative values are -errno.
 * - sign: *sig_len is the buffer capacity on input, the signature length on output.
 * - The sock backend writes to a Unix socket: an app that uses it should ignore
 *   SIGPIPE so that a daemon restart does not end the app.
 * - Only pqcd/core calls liboqs. Apps never include <oqs/...>.
 */

typedef struct pqc_backend pqc_backend_t;

struct pqc_backend_ops {
    int (*sign)(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                uint8_t *sig, size_t *sig_len);
    /* ctx: FIPS 204 context string, ctx_len 0..255 (NULL with 0 for the empty context) */
    int (*verify)(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                  const uint8_t *ctx, size_t ctx_len,
                  const uint8_t *sig, size_t sig_len,
                  const uint8_t *pk, size_t pk_len);
    int (*get_pubkey)(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                      uint32_t *alg);
    int (*stats)(pqc_backend_t *b, char *buf, size_t buf_len);
    void (*close)(pqc_backend_t *b);
};

struct pqc_backend {
    const struct pqc_backend_ops *ops;
    void *priv;
};

/* Open backend by spec string:
 *   "direct:<keyspec>[;<keyspec>...]"
 *   "sock:<path>"
 *   "devpqc:<path>[?rw]"
 */
pqc_backend_t *pqc_backend_open(const char *spec);

int pqc_backend_sign(pqc_backend_t *b, uint32_t slot, const uint8_t *msg, size_t msg_len,
                     uint8_t *sig, size_t *sig_len);

int pqc_backend_verify(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len);

/* Verify with a FIPS 204 context string (0..255 bytes). */
int pqc_backend_verify_ctx(pqc_backend_t *b, uint32_t alg, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *sig, size_t sig_len,
                           const uint8_t *pk, size_t pk_len);

int pqc_backend_get_pubkey(pqc_backend_t *b, uint32_t slot, uint8_t *pk, size_t *pk_len,
                           uint32_t *alg);

int pqc_backend_stats(pqc_backend_t *b, char *buf, size_t buf_len);

void pqc_backend_close(pqc_backend_t *b);

/* Constructors implemented in respective backend translation units */
pqc_backend_t *pqc_direct_backend_open(const char *spec);
pqc_backend_t *pqc_sock_backend_open(const char *path);
pqc_backend_t *pqc_devpqc_backend_open(const char *path);

#endif /* PQC_BACKEND_H */
