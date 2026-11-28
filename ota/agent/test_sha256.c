#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void to_hex(const uint8_t *digest, char *out) {
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(out + (i * 2), "%02x", digest[i]);
    }
    out[64] = '\0';
}

static int check_vector(const char *name, const void *data, size_t len, const char *expected_hex) {
    sha256_ctx_t ctx;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    char hex[65];

    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
    to_hex(digest, hex);

    if (strcmp(hex, expected_hex) != 0) {
        fprintf(stderr, "FAIL [%s]: got %s, expected %s\n", name, hex, expected_hex);
        return 1;
    }
    printf("PASS [%s]: %s\n", name, hex);
    return 0;
}

int main(void) {
    int failed = 0;

    /* Vector 1: empty string */
    failed |= check_vector(
        "empty string",
        "", 0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    /* Vector 2: abc */
    failed |= check_vector(
        "abc",
        "abc", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    /* Vector 3: 56-byte string */
    failed |= check_vector(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    /* Vector 4: 1,000,000 'a' characters updated in multiple chunks */
    {
        sha256_ctx_t ctx;
        uint8_t digest[SHA256_DIGEST_LENGTH];
        char hex[65];
        char chunk[1000];
        memset(chunk, 'a', sizeof(chunk));

        sha256_init(&ctx);
        for (int i = 0; i < 1000; i++) {
            sha256_update(&ctx, chunk, sizeof(chunk));
        }
        sha256_final(&ctx, digest);
        to_hex(digest, hex);

        const char *expected_1m = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        if (strcmp(hex, expected_1m) != 0) {
            fprintf(stderr, "FAIL [one million 'a']: got %s, expected %s\n", hex, expected_1m);
            failed = 1;
        } else {
            printf("PASS [one million 'a']: %s\n", hex);
        }
    }

    if (failed) {
        return 1;
    }
    printf("All SHA-256 test vectors passed.\n");
    return 0;
}
