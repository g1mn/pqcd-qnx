#include "pqc_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <pthread.h>

#include <oqs/oqs.h>
#include <oqs/sig_ml_dsa.h>

#include "pqc_time.h"

/*
 * Key isolation: the secret keys live only in g_slots below, a static array
 * that no other translation unit can reach. Callers name a key by slot number.
 * In the sockd and devpqc configurations this file is linked into the service
 * process only; the diagnostic app and the OTA agent hold slot numbers, never
 * key bytes. In the direct configuration this file is linked into the app.
 */

typedef struct {
    bool in_use;
    uint32_t alg;
    uint8_t sk[4896];
    size_t sk_len;
    uint8_t pk[2592];
    size_t pk_len;
    bool has_pk;
} key_slot_t;

/* Key slots are static and cannot be accessed outside this translation unit */
static key_slot_t g_slots[PQC_MAX_SLOTS];
/* Held only for slot copies (a few microseconds), never during sign or verify.
 * Priority inheritance where available, see pqc_mutex_init_pi. */
static pthread_mutex_t g_core_lock;
static pthread_once_t g_core_lock_once = PTHREAD_ONCE_INIT;

static void core_lock_init(void) {
    pqc_mutex_init_pi(&g_core_lock);
}

static void core_lock(void) {
    pthread_once(&g_core_lock_once, core_lock_init);
    pthread_mutex_lock(&g_core_lock);
}

static void core_unlock(void) {
    pthread_mutex_unlock(&g_core_lock);
}

/* Read a whole file of exactly want bytes into buf (buf_len >= want + 1).
 * Returns 0, -errno, or -EBADF when the size differs. */
static int read_exact_file(const char *path, uint8_t *buf, size_t buf_len, size_t want) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return -errno;
    }
    size_t n = fread(buf, 1, buf_len, f);
    fclose(f);
    if (n != want) {
        return -EBADF;
    }
    return 0;
}

/* UNVERIFIED for liboqs 0.16: OQS_SIG_sign and OQS_SIG_verify are assumed to be stateless and thread-safe */
static OQS_SIG *g_sig_44 = NULL;
static OQS_SIG *g_sig_65 = NULL;
static OQS_SIG *g_sig_87 = NULL;

size_t pqc_core_pk_len(uint32_t alg) {
    switch (alg) {
        case 44: return 1312;
        case 65: return 1952;
        case 87: return 2592;
        default: return 0;
    }
}

size_t pqc_core_sk_len(uint32_t alg) {
    switch (alg) {
        case 44: return 2560;
        case 65: return 4032;
        case 87: return 4896;
        default: return 0;
    }
}

size_t pqc_core_sig_len(uint32_t alg) {
    switch (alg) {
        case 44: return 2420;
        case 65: return 3309;
        case 87: return 4627;
        default: return 0;
    }
}

static OQS_SIG *get_sig_obj(uint32_t alg) {
    switch (alg) {
        case 44: return g_sig_44;
        case 65: return g_sig_65;
        case 87: return g_sig_87;
        default: return NULL;
    }
}

uint32_t pqc_core_parse_alg(const char *str) {
    if (!str) return 0;
    if (strcmp(str, "ML-DSA-44") == 0 || strcmp(str, "44") == 0) return 44;
    if (strcmp(str, "ML-DSA-65") == 0 || strcmp(str, "65") == 0) return 65;
    if (strcmp(str, "ML-DSA-87") == 0 || strcmp(str, "87") == 0) return 87;
    return 0;
}

int pqc_core_init(void) {
    core_lock();
    if (!g_sig_44) {
        g_sig_44 = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    }
    if (!g_sig_65) {
        g_sig_65 = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    }
    if (!g_sig_87) {
        g_sig_87 = OQS_SIG_new(OQS_SIG_alg_ml_dsa_87);
    }
    core_unlock();

    if (!g_sig_44 || !g_sig_65 || !g_sig_87) {
        return -ENOMEM;
    }
    return 0;
}

void pqc_core_shutdown(void) {
    core_lock();
    for (size_t i = 0; i < PQC_MAX_SLOTS; i++) {
        if (g_slots[i].in_use) {
            OQS_MEM_cleanse(g_slots[i].sk, sizeof(g_slots[i].sk));
            OQS_MEM_cleanse(g_slots[i].pk, sizeof(g_slots[i].pk));
            g_slots[i].in_use = false;
            g_slots[i].has_pk = false;
        }
    }
    if (g_sig_44) {
        OQS_SIG_free(g_sig_44);
        g_sig_44 = NULL;
    }
    if (g_sig_65) {
        OQS_SIG_free(g_sig_65);
        g_sig_65 = NULL;
    }
    if (g_sig_87) {
        OQS_SIG_free(g_sig_87);
        g_sig_87 = NULL;
    }
    core_unlock();
}

int pqc_core_load_key(uint32_t slot, uint32_t alg, const char *sk_path, const char *pk_path) {
    if (slot >= PQC_MAX_SLOTS || !sk_path) {
        return -EINVAL;
    }
    size_t expected_sk = pqc_core_sk_len(alg);
    size_t expected_pk = pqc_core_pk_len(alg);
    if (expected_sk == 0 || expected_pk == 0) {
        return -EINVAL;
    }

    /* One extra byte so a longer file is detected instead of silently truncated. */
    uint8_t sk_buf[4896 + 1];
    int frc = read_exact_file(sk_path, sk_buf, sizeof(sk_buf), expected_sk);
    if (frc != 0) {
        OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
        return frc;
    }

    /* Public key: explicit path must match the size; the implicit "<sk>.pub"
     * is optional. GET_PUBKEY fails with -ENOENT when no public key is loaded. */
    uint8_t pk_buf[2592 + 1];
    bool has_pk = false;
    if (pk_path && pk_path[0] != '\0') {
        frc = read_exact_file(pk_path, pk_buf, sizeof(pk_buf), expected_pk);
        if (frc != 0) {
            OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
            return frc;
        }
        has_pk = true;
    } else {
        char auto_pk[1024];
        int n = snprintf(auto_pk, sizeof(auto_pk), "%s.pub", sk_path);
        if (n > 0 && (size_t)n < sizeof(auto_pk) &&
            read_exact_file(auto_pk, pk_buf, sizeof(pk_buf), expected_pk) == 0) {
            has_pk = true;
        }
    }

    core_lock();
    key_slot_t *s = &g_slots[slot];
    if (s->in_use) {
        OQS_MEM_cleanse(s->sk, sizeof(s->sk));
        OQS_MEM_cleanse(s->pk, sizeof(s->pk));
    }
    s->alg = alg;
    s->sk_len = expected_sk;
    memcpy(s->sk, sk_buf, expected_sk);
    OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));

    if (has_pk) {
        s->pk_len = expected_pk;
        memcpy(s->pk, pk_buf, expected_pk);
        s->has_pk = true;
    } else {
        s->pk_len = 0;
        s->has_pk = false;
    }
    s->in_use = true;
    core_unlock();
    return 0;
}

int pqc_core_gen_key(uint32_t slot, uint32_t alg, const char *pk_out_path) {
    if (slot >= PQC_MAX_SLOTS) {
        return -EINVAL;
    }
    OQS_SIG *sig_obj = get_sig_obj(alg);
    if (!sig_obj) {
        return -EINVAL;
    }

    uint8_t pk_buf[2592];
    uint8_t sk_buf[4896];
    if (OQS_SIG_keypair(sig_obj, pk_buf, sk_buf) != OQS_SUCCESS) {
        OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
        return -EIO;
    }

    if (pk_out_path && pk_out_path[0] != '\0') {
        FILE *f_pk = fopen(pk_out_path, "wb");
        if (!f_pk) {
            OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
            return -errno;
        }
        size_t written = fwrite(pk_buf, 1, sig_obj->length_public_key, f_pk);
        fclose(f_pk);
        if (written != sig_obj->length_public_key) {
            OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
            return -EIO;
        }
    }

    core_lock();
    key_slot_t *s = &g_slots[slot];
    if (s->in_use) {
        OQS_MEM_cleanse(s->sk, sizeof(s->sk));
        OQS_MEM_cleanse(s->pk, sizeof(s->pk));
    }
    s->alg = alg;
    s->sk_len = sig_obj->length_secret_key;
    memcpy(s->sk, sk_buf, s->sk_len);
    OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));

    s->pk_len = sig_obj->length_public_key;
    memcpy(s->pk, pk_buf, s->pk_len);
    s->has_pk = true;
    s->in_use = true;
    core_unlock();
    return 0;
}

int pqc_core_generate_keypair_files(uint32_t alg, const char *sk_path, const char *pk_path) {
    if (!sk_path || !pk_path) {
        return -EINVAL;
    }
    OQS_SIG *sig_obj = get_sig_obj(alg);
    if (!sig_obj) {
        return -EINVAL;
    }

    uint8_t pk_buf[2592];
    uint8_t sk_buf[4896];
    if (OQS_SIG_keypair(sig_obj, pk_buf, sk_buf) != OQS_SUCCESS) {
        OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
        return -EIO;
    }

    /* Open sk with 0600 permissions */
    int fd_sk = open(sk_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd_sk < 0) {
        OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));
        return -errno;
    }
    ssize_t w_sk = write(fd_sk, sk_buf, sig_obj->length_secret_key);
    close(fd_sk);
    OQS_MEM_cleanse(sk_buf, sizeof(sk_buf));

    if (w_sk != (ssize_t)sig_obj->length_secret_key) {
        unlink(sk_path);
        return -EIO;
    }

    int fd_pk = open(pk_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd_pk < 0) {
        unlink(sk_path);
        return -errno;
    }
    ssize_t w_pk = write(fd_pk, pk_buf, sig_obj->length_public_key);
    close(fd_pk);

    if (w_pk != (ssize_t)sig_obj->length_public_key) {
        unlink(sk_path);
        unlink(pk_path);
        return -EIO;
    }
    return 0;
}

int pqc_core_sign(uint32_t slot, const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t *sig_len) {
    /* *sig_len is the capacity of sig on input and the signature length on output. */
    if (slot >= PQC_MAX_SLOTS || (!msg && msg_len > 0) || !sig || !sig_len) {
        return -EINVAL;
    }

    /* The slot is copied under the lock and the lock is released before
     * signing, so a long ML-DSA-87 sign at low priority never blocks another
     * thread that only needs the lock for its own copy. */
    core_lock();
    key_slot_t *s = &g_slots[slot];
    if (!s->in_use) {
        core_unlock();
        return -ENOENT;
    }
    uint32_t alg = s->alg;
    uint8_t sk_copy[4896];
    size_t sk_len = s->sk_len;
    memcpy(sk_copy, s->sk, sk_len);
    core_unlock();

    OQS_SIG *sig_obj = get_sig_obj(alg);
    if (!sig_obj) {
        OQS_MEM_cleanse(sk_copy, sizeof(sk_copy));
        return -EINVAL;
    }
    if (*sig_len < sig_obj->length_signature) {
        OQS_MEM_cleanse(sk_copy, sizeof(sk_copy));
        return -ENOSPC;
    }

    static const uint8_t empty_msg[1] = {0};
    OQS_STATUS rc = OQS_SIG_sign(sig_obj, sig, sig_len, msg ? msg : empty_msg, msg_len, sk_copy);
    OQS_MEM_cleanse(sk_copy, sizeof(sk_copy));

    if (rc != OQS_SUCCESS) {
        return -EIO;
    }
    return 0;
}

int pqc_core_verify(uint32_t alg, const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len,
                    const uint8_t *pk, size_t pk_len) {
    return pqc_core_verify_ctx(alg, msg, msg_len, NULL, 0, sig, sig_len, pk, pk_len);
}

int pqc_core_verify_ctx(uint32_t alg, const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *pk, size_t pk_len) {
    if ((!msg && msg_len > 0) || (!ctx && ctx_len > 0) || !sig || !pk) {
        return -EINVAL;
    }
    if (ctx_len > PQC_MAX_CTX_LEN) {
        return -EMSGSIZE;
    }
    OQS_SIG *sig_obj = get_sig_obj(alg);
    if (!sig_obj) {
        return -EINVAL;
    }
    if (pk_len != sig_obj->length_public_key) {
        return -EINVAL;
    }
    /* A signature of the wrong length cannot be valid. Report it as invalid
     * (1), not as a caller error, so a tampered length reaches the same NRC
     * as a tampered byte. */
    if (sig_len != sig_obj->length_signature) {
        return 1;
    }

    static const uint8_t empty_msg[1] = {0};
    OQS_STATUS rc;
    if (ctx_len == 0) {
        rc = OQS_SIG_verify(sig_obj, msg ? msg : empty_msg, msg_len, sig, sig_len, pk);
    } else {
        /* liboqs 0.16 sig.h: OQS_SIG_verify_with_ctx_str, ML-DSA has sig_with_ctx_support */
        rc = OQS_SIG_verify_with_ctx_str(sig_obj, msg ? msg : empty_msg, msg_len, sig, sig_len,
                                         ctx, ctx_len, pk);
    }
    if (rc == OQS_SUCCESS) {
        return 0; /* Signature valid */
    } else {
        return 1; /* Signature invalid */
    }
}

int pqc_core_get_pubkey(uint32_t slot, uint8_t *pk, size_t *pk_len, uint32_t *alg) {
    if (slot >= PQC_MAX_SLOTS || !pk || !pk_len || !alg) {
        return -EINVAL;
    }
    core_lock();
    key_slot_t *s = &g_slots[slot];
    if (!s->in_use || !s->has_pk) {
        core_unlock();
        return -ENOENT;
    }
    if (*pk_len < s->pk_len) {
        core_unlock();
        return -ENOSPC;
    }
    memcpy(pk, s->pk, s->pk_len);
    *pk_len = s->pk_len;
    *alg = s->alg;
    core_unlock();
    return 0;
}

/* Decimal slot number 0..PQC_MAX_SLOTS-1, nothing else in the field. */
static int parse_slot(const char *str, long *out) {
    if (!str || str[0] < '0' || str[0] > '9') return -EINVAL;
    char *end = NULL;
    errno = 0;
    long s = strtol(str, &end, 10);
    if (errno != 0 || !end || *end != '\0' || s < 0 || s >= (long)PQC_MAX_SLOTS) return -EINVAL;
    *out = s;
    return 0;
}

int pqc_core_parse_keyspec(const char *spec, uint32_t *slot, uint32_t *alg,
                           char *sk_path, size_t sk_len,
                           char *pk_path, size_t pk_len) {
    if (!spec || !slot || !alg || !sk_path || sk_len == 0) {
        return -EINVAL;
    }
    /* Format: <slot>:<alg>:<sk_path>[:<pk_path>] (a ',' may also separate the two paths) */
    char buf[1024];
    if (strlen(spec) >= sizeof(buf)) return -ENAMETOOLONG;
    memcpy(buf, spec, strlen(spec) + 1);

    char *first_colon = strchr(buf, ':');
    if (!first_colon) return -EINVAL;
    *first_colon = '\0';

    char *second_colon = strchr(first_colon + 1, ':');
    if (!second_colon) return -EINVAL;
    *second_colon = '\0';

    char *slot_str = buf;
    char *alg_str = first_colon + 1;
    char *paths = second_colon + 1;

    char *third_colon = strchr(paths, ':');
    if (!third_colon) {
        third_colon = strchr(paths, ',');
    }

    char *p_sk = paths;
    char *p_pk = NULL;
    if (third_colon) {
        *third_colon = '\0';
        p_pk = third_colon + 1;
    }

    long s = 0;
    if (parse_slot(slot_str, &s) != 0) return -EINVAL;
    *slot = (uint32_t)s;

    uint32_t a = pqc_core_parse_alg(alg_str);
    if (a == 0) return -EINVAL;
    *alg = a;

    if (p_sk[0] == '\0' || strlen(p_sk) >= sk_len) return -ENAMETOOLONG;
    memcpy(sk_path, p_sk, strlen(p_sk) + 1);

    if (pk_path && pk_len > 0) {
        if (p_pk && p_pk[0] != '\0') {
            if (strlen(p_pk) >= pk_len) return -ENAMETOOLONG;
            memcpy(pk_path, p_pk, strlen(p_pk) + 1);
        } else {
            pk_path[0] = '\0';
        }
    }
    return 0;
}

int pqc_core_parse_genspec(const char *spec, uint32_t *slot, uint32_t *alg,
                           char *pk_out_path, size_t path_len) {
    if (!spec || !slot || !alg || !pk_out_path || path_len == 0) {
        return -EINVAL;
    }
    /* Format: <slot>:<alg>:<pk_out> */
    char buf[1024];
    if (strlen(spec) >= sizeof(buf)) return -ENAMETOOLONG;
    memcpy(buf, spec, strlen(spec) + 1);

    char *c1 = strchr(buf, ':');
    if (!c1) return -EINVAL;
    *c1 = '\0';

    char *c2 = strchr(c1 + 1, ':');
    if (!c2) return -EINVAL;
    *c2 = '\0';

    long s = 0;
    if (parse_slot(buf, &s) != 0) return -EINVAL;
    *slot = (uint32_t)s;

    uint32_t a = pqc_core_parse_alg(c1 + 1);
    if (a == 0) return -EINVAL;
    *alg = a;

    if (strlen(c2 + 1) >= path_len) return -ENAMETOOLONG;
    memcpy(pk_out_path, c2 + 1, strlen(c2 + 1) + 1);
    return 0;
}
