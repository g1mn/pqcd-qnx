/*
 * OTA Agent for QNX PQC Hackathon 2026.
 *
 * This agent processes OTA firmware bundles signed with ML-DSA-65.
 * It executes at a low scheduling priority (default SCHED_FIFO 10) because
 * signature verification and bulk payload ingestion share the PQC service
 * with latency-critical diagnostic authentication (SCHED_FIFO 60).
 *
 * Under the devpqc resource manager on QNX, the client thread priority is
 * passed to the server thread via kernel message passing (priority
 * inheritance, to be confirmed by measurement on target hardware).
 *
 * This agent does not extract tar archives; it verifies the integrity
 * and authenticity of the bundle, then places the validated compressed
 * archive into the installation directory.
 */

#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif

#include "sha256.h"
#include "pqc_backend.h"
#include "pqc_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#ifndef O_NOFOLLOW
/* Not provided by this libc: the lstat() and fstat() checks below still refuse symlinks and non-regular files. */
#define O_NOFOLLOW 0
#endif

#define MAX_MANIFEST_SIZE 4096
#define EXPECTED_SIG_SIZE 3309
#define EXPECTED_PK_SIZE  1952
#define CHUNK_SIZE        (64 * 1024)

static volatile sig_atomic_t g_running = 1;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

typedef struct {
    char name[256];
    uint64_t size;
    char sha256_hex[65];
    uint8_t sha256_bytes[32];
} parsed_manifest_t;

static int parse_hex_byte(char hi, char lo) {
    int h = -1, l = -1;
    if (hi >= '0' && hi <= '9') h = hi - '0';
    else if (hi >= 'a' && hi <= 'f') h = hi - 'a' + 10;
    if (lo >= '0' && lo <= '9') l = lo - '0';
    else if (lo >= 'a' && lo <= 'f') l = lo - 'a' + 10;
    if (h < 0 || l < 0) return -1;
    return (h << 4) | l;
}

/* Strict manifest parser */
static int parse_manifest(const char *buf, size_t len, parsed_manifest_t *out) {
    if (len == 0 || len > MAX_MANIFEST_SIZE) return -1;
    /* Canonical form: every line ends with LF, including the last one; no NUL bytes */
    if (buf[len - 1] != '\n') return -1;
    if (memchr(buf, '\0', len) != NULL) return -1;

    char copy[MAX_MANIFEST_SIZE + 1];
    memcpy(copy, buf, len);
    copy[len] = '\0';

    char *lines[6];
    int line_count = 0;
    char *p = copy;

    while (*p != '\0') {
        char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            if (*p == '\r') return -1; /* CR not permitted */
            p++;
        }
        if (*p == '\n') {
            *p = '\0';
            p++;
        }
        if (line_count < 6) {
            lines[line_count++] = line_start;
        } else {
            return -1;
        }
    }

    if (line_count != 5) return -1;

    /* Line 1: pqc-ota-bundle 1 */
    if (strcmp(lines[0], "pqc-ota-bundle 1") != 0) return -1;

    /* Line 2: name <filename> */
    if (strncmp(lines[1], "name ", 5) != 0) return -1;
    const char *name_val = lines[1] + 5;
    size_t nlen = strlen(name_val);
    if (nlen == 0 || nlen >= sizeof(out->name) || name_val[0] == '.') return -1;
    for (size_t i = 0; i < nlen; i++) {
        char c = name_val[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return -1;
        }
    }
    strncpy(out->name, name_val, sizeof(out->name) - 1);
    out->name[sizeof(out->name) - 1] = '\0';

    /* Line 3: size <decimal> */
    if (strncmp(lines[2], "size ", 5) != 0) return -1;
    const char *size_val = lines[2] + 5;
    if (*size_val == '\0') return -1;
    /* digits only: strtoull alone would accept leading spaces, '+' and '-' */
    for (const char *q = size_val; *q != '\0'; q++) {
        if (*q < '0' || *q > '9') return -1;
    }
    char *endptr = NULL;
    errno = 0;
    unsigned long long sz = strtoull(size_val, &endptr, 10);
    if (errno != 0 || *endptr != '\0') return -1;
    out->size = (uint64_t)sz;

    /* Line 4: sha256 <64 lowercase hex> */
    if (strncmp(lines[3], "sha256 ", 7) != 0) return -1;
    const char *sha_val = lines[3] + 7;
    if (strlen(sha_val) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        int b = parse_hex_byte(sha_val[i * 2], sha_val[i * 2 + 1]);
        if (b < 0) return -1;
        out->sha256_bytes[i] = (uint8_t)b;
    }
    strncpy(out->sha256_hex, sha_val, 64);
    out->sha256_hex[64] = '\0';

    /* Line 5: sig-alg ML-DSA-65 */
    if (strcmp(lines[4], "sig-alg ML-DSA-65") != 0) return -1;

    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s -b <backend> -k <pk_file> -i <install_dir> [-p <prio>] [-n] [-r <repeat>] [-I <interval_ms>] [-o <csv>] <bundle_dir>\n",
        prog);
    exit(64);
}

int main(int argc, char **argv) {
    const char *backend_spec = NULL;
    const char *pk_path = NULL;
    const char *install_dir = NULL;
    int sched_prio = 10;
    bool dry_run = false;
    uint32_t repeat_count = 1;
    uint32_t interval_ms = 0;
    const char *csv_path = NULL;
    const char *bundle_dir = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "b:k:i:p:nr:I:o:")) != -1) {
        switch (opt) {
            case 'b': backend_spec = optarg; break;
            case 'k': pk_path = optarg; break;
            case 'i': install_dir = optarg; break;
            case 'p': sched_prio = atoi(optarg); break;
            case 'n': dry_run = true; break;
            case 'r': repeat_count = (uint32_t)strtoul(optarg, NULL, 10); break;
            case 'I': interval_ms = (uint32_t)strtoul(optarg, NULL, 10); break;
            case 'o': csv_path = optarg; break;
            default: print_usage(argv[0]);
        }
    }

    if (optind >= argc) {
        print_usage(argv[0]);
    }
    bundle_dir = argv[optind];

    if (!backend_spec || !pk_path || !install_dir || !bundle_dir || optind + 1 != argc) {
        print_usage(argv[0]);
    }
    /* bundle and install paths must leave room for "/<name>" and the temporary file name */
    if (strlen(bundle_dir) > 200 || strlen(install_dir) > 200) {
        fprintf(stderr, "bundle or install path longer than 200 bytes\n");
        return 64;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    pqc_set_thread_priority(sched_prio);

    /* Read raw public key (must be exactly 1952 bytes) */
    uint8_t pk_bytes[EXPECTED_PK_SIZE];
    FILE *fpk = fopen(pk_path, "rb");
    if (!fpk) {
        fprintf(stderr, "Cannot open public key file %s: %s\n", pk_path, strerror(errno));
        return 3;
    }
    size_t pk_read = fread(pk_bytes, 1, sizeof(pk_bytes), fpk);
    uint8_t extra_byte;
    if (pk_read != EXPECTED_PK_SIZE || fread(&extra_byte, 1, 1, fpk) != 0) {
        fclose(fpk);
        fprintf(stderr, "Invalid public key size in %s (expected %d)\n", pk_path, EXPECTED_PK_SIZE);
        return 3;
    }
    fclose(fpk);

    /* Open PQC backend */
    pqc_backend_t *be = pqc_backend_open(backend_spec);
    if (!be) {
        fprintf(stderr, "Failed to open backend spec %s\n", backend_spec);
        return 3;
    }

    FILE *csv_fp = NULL;
    if (csv_path) {
        csv_fp = fopen(csv_path, "w");
        if (!csv_fp) {
            fprintf(stderr, "Cannot open CSV file %s: %s\n", csv_path, strerror(errno));
            pqc_backend_close(be);
            return 3;
        }
        fprintf(csv_fp, "seq,t_start_ns,t_verify_done_ns,t_end_ns,result,reason\n");
    }

    uint8_t chunk_buf[CHUNK_SIZE];
    int final_exit_code = 0;
    uint32_t seq = 0;

    while (g_running && (repeat_count == 0 || seq < repeat_count)) {
        uint64_t t_start_ns = pqc_now_ns();
        uint64_t t_verify_done_ns = 0;
        uint64_t t_end_ns = 0;
        uint64_t verify_us = 0;
        uint64_t total_us = 0;

        const char *result_str = "ERROR";
        const char *reason_str = "backend";
        char payload_name[256] = "-";

        /* Read manifest.txt */
        char manifest_path[512];
        snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.txt", bundle_dir);
        int mfd = open(manifest_path, O_RDONLY);
        if (mfd < 0) {
            result_str = "REJECTED";
            reason_str = "manifest";
            goto finish_iteration;
        }
        char manifest_buf[MAX_MANIFEST_SIZE + 1];
        ssize_t mlen = read(mfd, manifest_buf, MAX_MANIFEST_SIZE + 1);
        close(mfd);

        if (mlen <= 0 || mlen > MAX_MANIFEST_SIZE) {
            result_str = "REJECTED";
            reason_str = "manifest";
            goto finish_iteration;
        }

        /* Read manifest.sig */
        char sig_path[512];
        snprintf(sig_path, sizeof(sig_path), "%s/manifest.sig", bundle_dir);
        int sfd = open(sig_path, O_RDONLY);
        if (sfd < 0) {
            result_str = "REJECTED";
            reason_str = "manifest";
            goto finish_iteration;
        }
        uint8_t sig_buf[EXPECTED_SIG_SIZE + 1];
        ssize_t slen = read(sfd, sig_buf, EXPECTED_SIG_SIZE + 1);
        close(sfd);

        if (slen != EXPECTED_SIG_SIZE) {
            result_str = "REJECTED";
            reason_str = "signature";
            goto finish_iteration;
        }

        /* Verify signature before parsing manifest content */
        uint64_t t_vstart = pqc_now_ns();
        int vrc = pqc_backend_verify(be, 65, (const uint8_t *)manifest_buf, (size_t)mlen,
                                     sig_buf, EXPECTED_SIG_SIZE,
                                     pk_bytes, EXPECTED_PK_SIZE);
        t_verify_done_ns = pqc_now_ns();
        verify_us = (t_verify_done_ns - t_vstart) / 1000ULL;

        if (vrc == 1) {
            result_str = "REJECTED";
            reason_str = "signature";
            goto finish_iteration;
        } else if (vrc < 0) {
            result_str = "ERROR";
            reason_str = "backend";
            goto finish_iteration;
        }

        /* Signature is valid. Parse manifest strictly */
        parsed_manifest_t pm;
        if (parse_manifest(manifest_buf, (size_t)mlen, &pm) != 0) {
            result_str = "REJECTED";
            reason_str = "manifest";
            goto finish_iteration;
        }
        /* same size arrays, pm.name is NUL-terminated by parse_manifest */
        memcpy(payload_name, pm.name, sizeof(payload_name));

        /* Process payload file: a regular file, not a symlink */
        char payload_path[512];
        int pn = snprintf(payload_path, sizeof(payload_path), "%s/%s", bundle_dir, pm.name);
        if (pn < 0 || (size_t)pn >= sizeof(payload_path)) {
            result_str = "ERROR";
            reason_str = "io";
            goto finish_iteration;
        }
        struct stat lst;
        if (lstat(payload_path, &lst) != 0 || !S_ISREG(lst.st_mode)) {
            result_str = "REJECTED";
            reason_str = "io";
            goto finish_iteration;
        }
        int pfd = open(payload_path, O_RDONLY | O_NOFOLLOW);
        if (pfd < 0) {
            result_str = "REJECTED";
            reason_str = "io";
            goto finish_iteration;
        }
        struct stat fst;
        if (fstat(pfd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
            close(pfd);
            result_str = "REJECTED";
            reason_str = "io";
            goto finish_iteration;
        }

        int out_fd = -1;
        char part_path[512] = "";
        char dest_path[512] = "";

        if (!dry_run) {
            int n1 = snprintf(part_path, sizeof(part_path), "%s/.%s.part.%ld",
                              install_dir, pm.name, (long)getpid());
            int n2 = snprintf(dest_path, sizeof(dest_path), "%s/%s", install_dir, pm.name);
            if (n1 < 0 || (size_t)n1 >= sizeof(part_path) || n2 < 0 || (size_t)n2 >= sizeof(dest_path)) {
                close(pfd);
                result_str = "ERROR";
                reason_str = "io";
                goto finish_iteration;
            }
            out_fd = open(part_path, O_CREAT | O_EXCL | O_WRONLY, 0644);
            if (out_fd < 0) {
                close(pfd);
                result_str = "ERROR";
                reason_str = "io";
                goto finish_iteration;
            }
        }

        sha256_ctx_t sha_ctx;
        sha256_init(&sha_ctx);
        uint64_t bytes_read = 0;
        bool io_failed = false;

        while (1) {
            ssize_t n = read(pfd, chunk_buf, sizeof(chunk_buf));
            if (n < 0) {
                io_failed = true;
                break;
            }
            if (n == 0) break;

            sha256_update(&sha_ctx, chunk_buf, (size_t)n);
            bytes_read += (uint64_t)n;

            if (!dry_run && out_fd >= 0) {
                ssize_t written = 0;
                while (written < n) {
                    ssize_t nw = write(out_fd, chunk_buf + written, (size_t)(n - written));
                    if (nw <= 0) {
                        io_failed = true;
                        break;
                    }
                    written += nw;
                }
                if (io_failed) break;
            }
        }
        close(pfd);

        if (io_failed) {
            if (out_fd >= 0) {
                close(out_fd);
                unlink(part_path);
            }
            result_str = "ERROR";
            reason_str = "io";
            goto finish_iteration;
        }

        if (bytes_read != pm.size) {
            if (out_fd >= 0) {
                close(out_fd);
                unlink(part_path);
            }
            result_str = "REJECTED";
            reason_str = "size";
            goto finish_iteration;
        }

        uint8_t actual_digest[SHA256_DIGEST_LENGTH];
        sha256_final(&sha_ctx, actual_digest);
        if (memcmp(actual_digest, pm.sha256_bytes, 32) != 0) {
            if (out_fd >= 0) {
                close(out_fd);
                unlink(part_path);
            }
            result_str = "REJECTED";
            reason_str = "digest";
            goto finish_iteration;
        }

        if (!dry_run) {
            if (fsync(out_fd) != 0 || rename(part_path, dest_path) != 0) {
                close(out_fd);
                unlink(part_path);
                result_str = "ERROR";
                reason_str = "io";
                goto finish_iteration;
            }
            close(out_fd);
            result_str = "INSTALLED";
            reason_str = "ok";
        } else {
            result_str = "VERIFIED";
            reason_str = "ok";
        }

finish_iteration:
        t_end_ns = pqc_now_ns();
        total_us = (t_end_ns - t_start_ns) / 1000ULL;

        printf("OTA RESULT %s reason=%s name=%s verify_us=%" PRIu64 " total_us=%" PRIu64 "\n",
               result_str, reason_str, payload_name, verify_us, total_us);
        fflush(stdout);

        if (csv_fp) {
            fprintf(csv_fp, "%" PRIu32 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%s,%s\n",
                    seq, t_start_ns, t_verify_done_ns, t_end_ns, result_str, reason_str);
            fflush(csv_fp);
        }

        if (strcmp(result_str, "INSTALLED") == 0 || strcmp(result_str, "VERIFIED") == 0) {
            final_exit_code = 0;
        } else if (strcmp(result_str, "REJECTED") == 0) {
            final_exit_code = 2;
        } else {
            final_exit_code = 3;
        }

        seq++;
        if (interval_ms > 0 && g_running && (repeat_count == 0 || seq < repeat_count)) {
            struct timespec req = {
                .tv_sec = (time_t)(interval_ms / 1000),
                .tv_nsec = (long)((interval_ms % 1000) * 1000000L)
            };
            nanosleep(&req, NULL);
        }
    }

    if (csv_fp) {
        fclose(csv_fp);
    }
    pqc_backend_close(be);

    return final_exit_code;
}
