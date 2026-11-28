/*
 * pqc-keygen: Utility to generate raw ML-DSA keypair files.
 * Note: Intended for testing and demonstration keys only.
 */

#include "pqc_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <ML-DSA-44|65|87> <sk_out> <pk_out>\n", argv[0]);
        fprintf(stderr, "Note: sk_out is created with mode 0600. For testing and demonstration only.\n");
        return 1;
    }

    const char *alg_str = argv[1];
    const char *sk_path = argv[2];
    const char *pk_path = argv[3];

    uint32_t alg = pqc_core_parse_alg(alg_str);
    if (alg == 0) {
        fprintf(stderr, "Error: Unknown algorithm '%s'. Must be ML-DSA-44, ML-DSA-65, or ML-DSA-87.\n", alg_str);
        return 1;
    }

    if (pqc_core_init() != 0) {
        fprintf(stderr, "Error: Failed to initialize PQC core library.\n");
        return 1;
    }

    int rc = pqc_core_generate_keypair_files(alg, sk_path, pk_path);
    if (rc != 0) {
        fprintf(stderr, "Error: Keypair generation failed (rc = %d).\n", rc);
        pqc_core_shutdown();
        return 1;
    }

    pqc_core_shutdown();
    return 0;
}
