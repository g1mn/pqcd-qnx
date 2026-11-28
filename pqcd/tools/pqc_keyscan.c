/*
 * pqc-keyscan: look for private key bytes in the readable memory of other processes.
 * Used to show that the diagnostic app (diagd with sock: or devpqc:) does not hold the ECU
 * private key, while the service process (pqcd) and diagd with the direct backend do.
 *
 *   pqc-keyscan -k <raw sk file> [-u <uid>] <pid> [<pid> ...]
 *   pqc-keyscan -k <raw sk file> -d <ms> -- <command> [args...]   start the command as a child,
 *        wait <ms>, scan the child, then stop it (for Linux hosts where only a parent may read
 *        another process's memory)
 *
 * Windows searched (32 bytes each) at offsets 32 (key seed K), 128 (inside s1) and
 * len-32 (end of t0) of the liboqs raw secret key. Output per pid:
 *   KEYSCAN pid <pid> name <comm> regions <n> bytes <n> unreadable <n> hits K=<n> s1=<n> t0=<n> FOUND|ABSENT
 * Exit 0 when every pid could be scanned (FOUND or ABSENT is the result, not the exit code),
 * 1 when a pid could not be scanned, 2 unsupported platform, 64 usage.
 * -u <uid> (11-16): after reading the key file, switch to that group and user ID (needs root) and scan as that
 * user, the view of a compromised diagd that does not run as root. A pid whose memory that user may not open is
 * a result, not an error:
 *   KEYSCAN pid <pid> name <comm> as uid <uid> DENIED <strerror>
 * DOC (QNX 8.0): reading another process's as needs the same user ID or PROCMGR_AID_XPROCESS_MEM_READ.
 * Linux: /proc/<pid>/mem of another user's process needs ptrace access, so the same line appears there.
 *
 * Linux: /proc/<pid>/maps and /proc/<pid>/mem (needs ptrace read access to the pid).
 * QNX 8.0 (checked 2026-11-12 against the public docs, docs/qnx-api-doccheck-2026-11-12.json):
 *   devctl(DCMD_PROC_MAPINFO) on /proc/<pid>/ctl. DOC "Controlling processes via the /proc filesystem":
 *   ctl is "A file that you can use for devctl() commands"; "Manipulating a process or thread" starts from
 *   "a file descriptor to a particular process's /proc/pid/ctl file" and lists DCMD_PROC_MAPINFO.
 *   The first draft sent the devctl to the as file; it
 *   falls back to that only when ctl cannot be opened.
 *   Memory is read from /proc/<pid>/as with lseek() and read(), the form the docs show ("Reading and writing a
 *   process's address space"); pread() on as is not documented, so it is not used on QNX.
 *   DOC DCMD_PROC_MAPINFO: first call with NULL, 0 puts the number of entries in dev_info.
 *   procfs_mapinfo field names vaddr and size are not on the 8.0 doc pages; they are the names used by
 *   public QNX code (libunwind src/os-qnx.c, BlackBerry 2022-2023: maps[i].vaddr; V8 platform-qnx.cc:
 *   mapinfo->vaddr, mapinfo->size). UNVERIFIED for the 8.0 header until the qcc build.
 *   Reading another process's as needs the same user ID or PROCMGR_AID_XPROCESS_MEM_READ (DOC); the target
 *   run starts pqcd, diagd and this tool as root.
 * The tool itself holds the key file contents; it never scans its own pid.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __QNX__
#include <devctl.h>
#include <sys/procfs.h>
#endif

#define NWIN 3
#define WIN 32
#define CHUNK (1024 * 1024)

static uint8_t g_win[NWIN][WIN];
static long g_as_uid = -1; /* -u */
static const char *g_win_name[NWIN] = {"K", "s1", "t0"};

typedef struct {
    long regions, unreadable, hits[NWIN];
    unsigned long long bytes;
} scan_t;

#if defined(__linux__) || defined(__QNX__)
static void search(const uint8_t *buf, size_t n, scan_t *r) {
    if (n < WIN) return;
    for (size_t i = 0; i + WIN <= n; i++) {
        for (int w = 0; w < NWIN; w++) {
            if (buf[i] == g_win[w][0] && memcmp(buf + i, g_win[w], WIN) == 0) r->hits[w]++;
        }
    }
}

/* Read n bytes at address off of the memory file. QNX: lseek() then read() (DOC form for /proc/<pid>/as). */
static ssize_t read_at(int fd, void *dst, size_t n, unsigned long long off) {
#ifdef __QNX__
    if (lseek(fd, (off_t)off, SEEK_SET) == (off_t)-1) return -1;
    return read(fd, dst, n);
#else
    return pread(fd, dst, n, (off_t)off);
#endif
}

/* Read [start, end) of the memory file in chunks that overlap by WIN-1 bytes. */
static void scan_range(int fd, unsigned long long start, unsigned long long end, uint8_t *buf, scan_t *r) {
    r->regions++;
    unsigned long long off = start;
    size_t carry = 0;
    while (off < end) {
        size_t want = (size_t)((end - off) < (unsigned long long)(CHUNK) ? (end - off) : CHUNK);
        ssize_t got = read_at(fd, buf + carry, want, off);
        if (got <= 0) {
            r->unreadable++;
            return;
        }
        r->bytes += (unsigned long long)got;
        search(buf, carry + (size_t)got, r);
        size_t keep = carry + (size_t)got >= WIN - 1 ? WIN - 1 : carry + (size_t)got;
        memmove(buf, buf + carry + (size_t)got - keep, keep);
        carry = keep;
        off += (unsigned long long)got;
    }
}
#endif

static void comm_of(pid_t pid, char *out, size_t n) {
    snprintf(out, n, "?");
#if defined(__linux__) || defined(__QNX__)
    char p[64];
#ifdef __linux__
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
#else
    /* DOC "Controlling processes via the /proc filesystem": exefile is "The path of the executable file used to
     * run the process"; a different user ID may still "read exefile". */
    snprintf(p, sizeof(p), "/proc/%d/exefile", (int)pid);
#endif
    FILE *f = fopen(p, "r");
    if (f) {
        if (fgets(out, (int)n, f)) out[strcspn(out, "\n")] = '\0';
        fclose(f);
        const char *slash = strrchr(out, '/');
        if (slash && slash[1]) memmove(out, slash + 1, strlen(slash + 1) + 1);
    }
#else
    (void)pid;
#endif
}

static int scan_pid(pid_t pid, scan_t *r) {
    memset(r, 0, sizeof(*r));
    uint8_t *buf = (uint8_t *)malloc(CHUNK + WIN);
    if (!buf) return -ENOMEM;
#if defined(__linux__)
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/maps", (int)pid);
    FILE *maps = fopen(p, "r");
    snprintf(p, sizeof(p), "/proc/%d/mem", (int)pid);
    int fd = open(p, O_RDONLY);
    if (!maps || fd < 0) {
        int e = errno;
        if (maps) fclose(maps);
        if (fd >= 0) close(fd);
        free(buf);
        return -e;
    }
    char line[512];
    while (fgets(line, sizeof(line), maps)) {
        unsigned long long a, b;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &a, &b, perm) != 3) continue;
        if (perm[0] != 'r') continue;
        if (strstr(line, "[vvar]") || strstr(line, "[vsyscall]")) continue;
        scan_range(fd, a, b, buf, r);
    }
    fclose(maps);
    close(fd);
    free(buf);
    return r->regions > 0 ? 0 : -EIO;
#elif defined(__QNX__)
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/as", (int)pid);
    int fd = open(p, O_RDONLY);
    if (fd < 0) {
        int e = errno;
        free(buf);
        return -e;
    }
    /* devctl goes to /proc/<pid>/ctl (QNX 8.0 docs). Read only: DCMD_PROC_MAPINFO is in the "Examine" group,
     * and only one process may hold ctl or as open for writing. Older releases: devctl on as. */
    snprintf(p, sizeof(p), "/proc/%d/ctl", (int)pid);
    int cfd = open(p, O_RDONLY);
    int dfd = cfd >= 0 ? cfd : fd;
    fprintf(stderr, "keyscan: pid %d mapinfo via %s\n", (int)pid, cfd >= 0 ? "ctl" : "as (no ctl file)");
    /* DOC DCMD_PROC_MAPINFO: devctl(fd, DCMD_PROC_MAPINFO, NULL, 0, &n) gives the number of map entries. */
    int count = 0;
    int drc = devctl(dfd, DCMD_PROC_MAPINFO, NULL, 0, &count);
    if (drc != EOK || count <= 0) {
        fprintf(stderr, "keyscan: pid %d DCMD_PROC_MAPINFO count: %s, count %d\n", (int)pid, strerror(drc), count);
        if (cfd >= 0) close(cfd);
        close(fd);
        free(buf);
        return -EIO;
    }
    procfs_mapinfo *mi = (procfs_mapinfo *)calloc((size_t)count + 16, sizeof(*mi));
    if (!mi) {
        if (cfd >= 0) close(cfd);
        close(fd);
        free(buf);
        return -ENOMEM;
    }
    int got = 0;
    drc = devctl(dfd, DCMD_PROC_MAPINFO, mi, ((size_t)count + 16) * sizeof(*mi), &got);
    if (cfd >= 0) close(cfd);
    if (drc != EOK) {
        fprintf(stderr, "keyscan: pid %d DCMD_PROC_MAPINFO: %s\n", (int)pid, strerror(drc));
        free(mi);
        close(fd);
        free(buf);
        return -EIO;
    }
    if (got > count + 16) got = count + 16;
    for (int i = 0; i < got; i++) {
        /* procfs_mapinfo vaddr, size: names from public QNX code, UNVERIFIED for the 8.0 header (see top) */
        scan_range(fd, (unsigned long long)mi[i].vaddr, (unsigned long long)mi[i].vaddr + mi[i].size, buf, r);
    }
    free(mi);
    close(fd);
    free(buf);
    return r->regions > 0 ? 0 : -EIO;
#else
    (void)pid;
    free(buf);
    return -ENOSYS;
#endif
}

static int report(pid_t pid) {
    scan_t r;
    char name[64];
    comm_of(pid, name, sizeof(name));
    int rc = scan_pid(pid, &r);
    if (g_as_uid >= 0 && (rc == -EACCES || rc == -EPERM)) {
        printf("KEYSCAN pid %d name %s as uid %ld DENIED %s\n", (int)pid, name, g_as_uid, strerror(-rc));
        return 0;
    }
    if (rc != 0) {
        printf("KEYSCAN pid %d name %s ERROR %s\n", (int)pid, name, strerror(-rc));
        return rc == -ENOSYS ? 2 : 1;
    }
    long all = r.hits[0] + r.hits[1] + r.hits[2];
    printf("KEYSCAN pid %d name %s regions %ld bytes %llu unreadable %ld hits", (int)pid, name, r.regions,
           r.bytes, r.unreadable);
    for (int w = 0; w < NWIN; w++) printf(" %s=%ld", g_win_name[w], r.hits[w]);
    printf(" %s\n", all > 0 ? "FOUND" : "ABSENT");
    return 0;
}

static void usage(const char *a0) {
    fprintf(stderr, "usage: %s -k <sk file> [-u uid] <pid>...\n       %s -k <sk file> -d <ms> -- <command> [args...]\n",
            a0, a0);
}

int main(int argc, char **argv) {
    const char *skf = NULL;
    long delay_ms = -1;
    int opt;
    while ((opt = getopt(argc, argv, "+k:d:u:")) != -1) {
        switch (opt) {
        case 'k': skf = optarg; break;
        case 'u': g_as_uid = atol(optarg); if (g_as_uid < 0) { usage(argv[0]); return 64; } break;
        case 'd': delay_ms = atol(optarg); break;
        default: usage(argv[0]); return 64;
        }
    }
    if (!skf || optind >= argc) { usage(argv[0]); return 64; }
    FILE *f = fopen(skf, "rb");
    if (!f) { perror(skf); return 66; }
    uint8_t sk[8192];
    size_t n = fread(sk, 1, sizeof(sk), f);
    fclose(f);
    if (n < 160) { fprintf(stderr, "key file too short (%zu bytes)\n", n); return 65; }
    memcpy(g_win[0], sk + 32, WIN);
    memcpy(g_win[1], sk + 128, WIN);
    memcpy(g_win[2], sk + n - WIN, WIN);
    memset(sk, 0, sizeof(sk));
    printf("# key file %s, %zu bytes, windows K@32 s1@128 t0@%zu, %d bytes each\n", skf, n, n - WIN, WIN);
    if (g_as_uid >= 0) {
        /* group first: after setuid() a non-root process can no longer change its group */
        if (setgid((gid_t)g_as_uid) != 0 || setuid((uid_t)g_as_uid) != 0) {
            perror("pqc-keyscan -u: setgid/setuid");
            return 1;
        }
        printf("# scanning as uid %ld gid %ld (a diagd that does not run as root)\n", (long)getuid(), (long)getgid());
    }

    if (delay_ms >= 0) {
        pid_t child = fork();
        if (child < 0) { perror("fork"); return 1; }
        if (child == 0) {
            execvp(argv[optind], &argv[optind]);
            _exit(127);
        }
        struct timespec ts = {delay_ms / 1000, (delay_ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
        int st = 0;
        if (waitpid(child, &st, WNOHANG) == child) {
            printf("KEYSCAN child %s exited early (status %d)\n", argv[optind], st);
            return 1;
        }
        printf("# child %s pid %d\n", argv[optind], (int)child);
        int rc = report(child);
        kill(child, SIGTERM);
        waitpid(child, &st, 0);
        return rc;
    }
    int worst = 0;
    for (int i = optind; i < argc; i++) {
        pid_t pid = (pid_t)atoi(argv[i]);
        if (pid <= 0 || pid == getpid()) { printf("KEYSCAN pid %s ERROR not scanned\n", argv[i]); worst = 1; continue; }
        int rc = report(pid);
        if (rc > worst) worst = rc;
    }
    return worst;
}
