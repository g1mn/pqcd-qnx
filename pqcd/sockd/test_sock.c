#include "pqc_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

int main(int argc, char **argv) {
    const char *sock_path = (argc > 1) ? argv[1] : "/tmp/pqcd.sock";
    char spec[1024];
    snprintf(spec, sizeof(spec), "sock:%s", sock_path);

    printf("Connecting to sockd via spec: %s\n", spec);
    pqc_backend_t *b = pqc_backend_open(spec);
    if (!b) {
        fprintf(stderr, "Failed to open socket backend (%s): %s\n", spec, strerror(errno));
        return 1;
    }

    /* Test get public key from slot 0 */
    uint8_t pk[2592];
    size_t pk_len = sizeof(pk);
    uint32_t alg = 0;
    int rc = pqc_backend_get_pubkey(b, 0, pk, &pk_len, &alg);
    if (rc != 0) {
        fprintf(stderr, "pqc_backend_get_pubkey failed: %d\n", rc);
        pqc_backend_close(b);
        return 1;
    }
    printf("Successfully retrieved public key for slot 0 (alg=%u, len=%zu)\n", alg, pk_len);

    /* Test sign */
    const char *msg = "Test sockd communication string";
    size_t msg_len = strlen(msg);
    uint8_t sig[4627];
    size_t sig_len = sizeof(sig);

    rc = pqc_backend_sign(b, 0, (const uint8_t *)msg, msg_len, sig, &sig_len);
    if (rc != 0) {
        fprintf(stderr, "pqc_backend_sign failed: %d\n", rc);
        pqc_backend_close(b);
        return 1;
    }
    printf("Successfully signed message via sockd (sig_len=%zu)\n", sig_len);

    /* Test verify */
    rc = pqc_backend_verify(b, alg, (const uint8_t *)msg, msg_len, sig, sig_len, pk, pk_len);
    if (rc != 0) {
        fprintf(stderr, "pqc_backend_verify failed (expected 0, got %d)\n", rc);
        pqc_backend_close(b);
        return 1;
    }
    printf("Successfully verified signature via sockd!\n");

    /* Test stats */
    char stats_buf[2048];
    rc = pqc_backend_stats(b, stats_buf, sizeof(stats_buf));
    if (rc < 0) {
        fprintf(stderr, "pqc_backend_stats failed: %d\n", rc);
        pqc_backend_close(b);
        return 1;
    }
    printf("Retrieved stats:\n%s\n", stats_buf);

    pqc_backend_close(b);
    printf("Socket backend test passed successfully.\n");
    return 0;
}
