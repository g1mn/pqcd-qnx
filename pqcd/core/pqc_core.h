#ifndef PQC_CORE_H
#define PQC_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pqc_wire.h"

int pqc_core_init(void);
void pqc_core_shutdown(void);

int pqc_core_load_key(uint32_t slot, uint32_t alg, const char *sk_path, const char *pk_path);
int pqc_core_gen_key(uint32_t slot, uint32_t alg, const char *pk_out_path);
int pqc_core_generate_keypair_files(uint32_t alg, const char *sk_path, const char *pk_path);

int pqc_core_sign(uint32_t slot, const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t *sig_len);

/* Returns 0: valid, 1: invalid signature, negative: error */
int pqc_core_verify(uint32_t alg, const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len,
                    const uint8_t *pk, size_t pk_len);

/* Same with a FIPS 204 context string (ctx_len 0..255; 0 is the same as pqc_core_verify). */
int pqc_core_verify_ctx(uint32_t alg, const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *pk, size_t pk_len);

int pqc_core_get_pubkey(uint32_t slot, uint8_t *pk, size_t *pk_len, uint32_t *alg);

/* Parse <slot>:<ML-DSA-44|65|87>:<path> (or <slot>:<alg>:<sk_path>:<pk_path>) */
int pqc_core_parse_keyspec(const char *spec, uint32_t *slot, uint32_t *alg,
                           char *sk_path, size_t sk_len,
                           char *pk_path, size_t pk_len);

/* Parse <slot>:<ML-DSA-44|65|87>:<pk_out> for key generation option */
int pqc_core_parse_genspec(const char *spec, uint32_t *slot, uint32_t *alg,
                           char *pk_out_path, size_t path_len);

/* Length helpers */
size_t pqc_core_pk_len(uint32_t alg);
size_t pqc_core_sk_len(uint32_t alg);
size_t pqc_core_sig_len(uint32_t alg);
uint32_t pqc_core_parse_alg(const char *str);

#endif /* PQC_CORE_H */
