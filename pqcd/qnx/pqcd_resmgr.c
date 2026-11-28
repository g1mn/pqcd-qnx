/*
 * pqcd: QNX resource manager for /dev/pqc (configuration 3).
 *
 * Not compiled with qcc yet: needs QNX SDP 8.0. On 2026-11-12 every QNX call
 * below was checked against the public QNX SDP 8.0 online documentation
 * (qnx.com/developers/docs/8.0, pages listed in docs/qnx-api-doccheck-2026-11-12.json)
 * and compiled against stub headers copied from those synopses
 * (kept with the working notes). "DOC:" comments name the page a call was checked
 * against. "UNVERIFIED" is left only where the docs do not settle the point
 * and the target run has to.
 *
 *   pqcd [-t N] [-P prio] [-F] [-L] [-k slot:alg:sk[:pk]]... [-g slot:alg:pk_out]...
 *        [-m mode] [-b p2_ms]
 *
 * Paths:
 *   /dev/pqc/ctl    requests: devctl(DCMD_PQC_REQUEST) with the request in the
 *                   buffer and the response written back in place, or write()
 *                   of the request followed by read() of the response on the
 *                   same fd (for large data such as a 3,309 byte signature).
 *   /dev/pqc/stats  text statistics, `cat /dev/pqc/stats` (docs/PROTOCOL.md 7).
 *
 * Priority: by default the channel is a normal QNX channel, so a pool thread
 * that receives a message runs at the sending client's priority while it
 * handles it. DOC: System Architecture "Priority inheritance and messages":
 * "The threads that receive messages within the server inherit the priorities
 * of the sending threads and pulses." The same page: the priority "does not
 * revert to its previous setting when the thread replies to a client"; it is
 * lowered when a message from a lower-priority thread is received. So a pool
 * thread idles at the last client's priority, and pidin samples between
 * requests show that, not -P. ctp->info.priority ("The priority of the sending
 * thread", DOC: _msg_info) is recorded in the statistics as the client's
 * priority. -F creates the channel with _NTO_CHF_FIXED_PRIORITY ("Suppress
 * priority inheritance when receiving messages", DOC: ChannelCreate()) so every
 * request runs at the pool's fixed priority -P, for comparison. Default
 * unprivileged priority range ends at 63 (DOC: "Scheduling priority"), so the
 * client priorities used here (10, 40, 60) need no PROCMGR_AID_PRIORITY.
 * DOC: "Multithreaded Resource Managers": keep at least one RECEIVE-blocked
 * thread; with N=4 pool threads and at most 2 clients in the measurement this
 * holds (the 8 client stress run deliberately does not).
 *
 * Key isolation: the private keys are loaded into pqc_core (static slots) in
 * this process only. Clients send slot numbers. Limit: a privileged process
 * can still read this process's memory (for example through /proc/<pid>/as).
 *
 * -L (11-16, only in a build with -DPQCD_LOCKDOWN, off by default so the first
 * qcc build and the stage 1 rounds do not depend on it): once the keys are
 * loaded and both paths are attached, pqcd drops every ability it holds as
 * root and locks them, before the pool starts. DOC: procmgr_ability() example
 * "Drop all abilities while running as root and lock out any further changes":
 * procmgr_ability(0, PROCMGR_ADN_ROOT|PROCMGR_AOP_DENY|PROCMGR_AOP_LOCK|
 * PROCMGR_AID_EOL). The same page: "This function lets a process start running
 * as root, set the abilities it needs, and then change its group and user IDs",
 * and "Using a security policy is more secure and less error-prone than calling
 * procmgr_ability()" (no security policy here). UNVERIFIED until the target run:
 * that the pool threads (SCHED_FIFO at or below 63) and replies need no ability.
 * The other half is pqc-keyscan -u <uid>: a diagd-like process under another
 * user ID tries to read pqcd's memory.
 *
 * Thread pool: exactly N threads (-t N, lo_water = hi_water = maximum = N,
 * increment 1), each with an explicit 1 MiB stack because ML-DSA-87 signing
 * keeps large arrays on the stack. N must equal the sockd thread count for a
 * fair comparison. DOC: thread_pool_create(): maximum is "The maximum number
 * of threads that the pool can create", lo_water "The minimum number of
 * threads that the pool should keep in the blocked state". The pool threads
 * are named "pqcd-pool" (tid_name, passed to pthread_setname_np()) so
 * `pidin -p <pid> threads` tells them apart.
 */

#ifdef __QNX__

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>

struct pqc_ocb;
/* DOC: Writing a Resource Manager, "Extending the OCB and attribute structures" (IOFUNC_OCB_T defined
 * before <sys/iofunc.h>) and "Thread pool attributes" (THREAD_POOL_PARAM_T dispatch_context_t defined before
 * the includes; the struct member is THREAD_POOL_HANDLE_T *handle). */
#define IOFUNC_OCB_T struct pqc_ocb
#define THREAD_POOL_PARAM_T dispatch_context_t
#define THREAD_POOL_HANDLE_T dispatch_t
/* DOC: resmgr_attach(): <sys/iofunc.h> before <sys/resmgr.h>; thread_pool_create() synopsis includes. */
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>

#include "pqc_core.h"
#include "pqc_wire.h"
#include "pqc_exec.h"
#ifdef PQCD_LOCKDOWN
/* DOC: procmgr_ability() synopsis: header sys/procmgr.h, int procmgr_ability(pid_t pid, unsigned ability, ...) */
#include <sys/procmgr.h>
#endif
#include "pqc_stats.h"
#include "pqc_time.h"
#include "pqc_devctl.h"

#define STATS_BUF_SIZE 32768

typedef struct pqc_ocb {
    /* DOC: "Extending the OCB...": "You must always place the iofunc structure that you're overriding as the
     * first member of the new extended structure." */
    iofunc_ocb_t hdr;
    int busy;          /* one request at a time per open file */
    uint8_t *req;      /* PQC_MAX_REQ_SIZE, ctl only */
    uint8_t *reply;    /* PQC_MAX_RSP_SIZE, ctl only */
    size_t reply_len;
    size_t reply_off;
    char *stats;       /* STATS_BUF_SIZE, stats only */
    size_t stats_len;
} pqc_ocb_t;

static iofunc_attr_t g_ctl_attr;
static iofunc_attr_t g_stats_attr;
static resmgr_connect_funcs_t g_connect_funcs;
static resmgr_io_funcs_t g_io_funcs;
static iofunc_funcs_t g_ocb_funcs;
static iofunc_mount_t g_mount;

/*
 * Priority trace (QX12): for each client priority the kernel reports (ctp->info.priority), the lowest and
 * highest priority the handling pool thread actually had while it ran the request, read with
 * pthread_getschedparam() before the crypto call: sched_curpriority (the priority the thread runs at,
 * including a priority it received from the client) and sched_priority (the assigned one). Printed after
 * the statistics table in /dev/pqc/stats as
 *   prio_trace client_prio <p> requests <n> thread_prio_min <a> thread_prio_max <b> assigned_min <c> assigned_max <d>
 * With a normal channel thread_prio should equal client_prio (inheritance); with -F it stays at -P.
 */
typedef struct { unsigned long n; int lo, hi, alo, ahi; } prio_trace_t;
static prio_trace_t g_trace[256];
static pthread_mutex_t g_trace_lock = PTHREAD_MUTEX_INITIALIZER;

static void trace_prio(int client_prio) {
    if (client_prio < 0 || client_prio > 255) return;
    int policy = 0;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (pthread_getschedparam(pthread_self(), &policy, &sp) != 0) return;
    /* QNX 8.0 sched_param page (read 2026-11-11): sched_priority is the assigned priority and "doesn't reflect
     * any temporary adjustments; for example, due to priority inheritance"; sched_curpriority is "the priority
     * that the thread or process is currently running at". */
    int cur = sp.sched_curpriority, assigned = sp.sched_priority;
    pthread_mutex_lock(&g_trace_lock);
    prio_trace_t *t = &g_trace[client_prio];
    if (t->n == 0 || cur < t->lo) t->lo = cur;
    if (t->n == 0 || cur > t->hi) t->hi = cur;
    if (t->n == 0 || assigned < t->alo) t->alo = assigned;
    if (t->n == 0 || assigned > t->ahi) t->ahi = assigned;
    t->n++;
    pthread_mutex_unlock(&g_trace_lock);
}

#ifdef PQCD_PRIO_PROBE
/*
 * Root cause probe (11-19, only in a build with -DPQCD_PRIO_PROBE; the measured service build has none of it).
 * The service rounds showed a client 10 request served by a thread at 10 to 60 (assigned 10). trace_prio reads
 * the priority while the /dev/pqc/ctl attribute lock is held. The probe reads it again at three points of the
 * same request (A: right after trace_prio, lock held; B: right after the unlock, before the crypto call;
 * C: after the crypto call, before the relock) and keeps a waiter book for the ctl attribute lock: every call
 * that takes it (the default lock_ocb, the relock, the open handler) adds one at its own current priority before
 * the call and removes it after. At A a rise above the client's priority is counted with or without a waiter at
 * that priority or higher. Output after the prio_trace lines:
 *   prio_probe point <name> client_prio <p> requests <n> above <a> above_with_waiter <w> above_no_waiter <u>
 *     below <b> cur_min <lo> cur_max <hi>
 */
enum { PROBE_A = 0, PROBE_B = 1, PROBE_C = 2, PROBE_POINTS = 3 };
static const char *const g_probe_name[PROBE_POINTS] = {"A_locked", "B_unlocked", "C_after_crypto"};
typedef struct { unsigned long n, above, with_w, no_w, below; int lo, hi; } probe_t;
static probe_t g_probe[PROBE_POINTS][256];
static int g_waiting[256]; /* threads in a ctl attribute lock call, by their current priority (atomic) */

static int cur_prio(void) {
    int policy = 0;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (pthread_getschedparam(pthread_self(), &policy, &sp) != 0) return -1;
    return sp.sched_curpriority;
}

static void probe_point(int point, int client_prio) {
    if (client_prio < 0 || client_prio > 255) return;
    int cur = cur_prio();
    if (cur < 0 || cur > 255) return;
    int waiter = 0;
    if (cur > client_prio) {
        for (int q = cur; q < 256 && !waiter; q++) waiter = __atomic_load_n(&g_waiting[q], __ATOMIC_SEQ_CST) > 0;
    }
    pthread_mutex_lock(&g_trace_lock);
    probe_t *p = &g_probe[point][client_prio];
    if (p->n == 0 || cur < p->lo) p->lo = cur;
    if (p->n == 0 || cur > p->hi) p->hi = cur;
    p->n++;
    if (cur > client_prio) {
        p->above++;
        if (waiter) p->with_w++; else p->no_w++;
    }
    if (cur < client_prio) p->below++;
    pthread_mutex_unlock(&g_trace_lock);
}

static int waiter_in(void) {
    int me = cur_prio();
    if (me < 0 || me > 255) return -1;
    __atomic_add_fetch(&g_waiting[me], 1, __ATOMIC_SEQ_CST);
    return me;
}

static void waiter_out(int me) {
    if (me >= 0) __atomic_sub_fetch(&g_waiting[me], 1, __ATOMIC_SEQ_CST);
}

static __typeof__(((resmgr_io_funcs_t *)0)->lock_ocb) g_lock_ocb_saved;
static __typeof__(((resmgr_connect_funcs_t *)0)->open) g_open_saved;
#endif

static size_t format_trace(char *buf, size_t cap) {
    size_t off = 0;
    pthread_mutex_lock(&g_trace_lock);
    for (int p = 0; p < 256 && off < cap; p++) {
        if (g_trace[p].n == 0) continue;
        int w = snprintf(buf + off, cap - off,
                         "prio_trace client_prio %d requests %lu thread_prio_min %d thread_prio_max %d "
                         "assigned_min %d assigned_max %d\n",
                         p, g_trace[p].n, g_trace[p].lo, g_trace[p].hi, g_trace[p].alo, g_trace[p].ahi);
        if (w < 0 || (size_t)w >= cap - off) break;
        off += (size_t)w;
    }
#ifdef PQCD_PRIO_PROBE
    for (int k = 0; k < PROBE_POINTS; k++) {
        for (int p = 0; p < 256 && off < cap; p++) {
            probe_t *q = &g_probe[k][p];
            if (q->n == 0) continue;
            int w = snprintf(buf + off, cap - off,
                             "prio_probe point %s client_prio %d requests %lu above %lu above_with_waiter %lu "
                             "above_no_waiter %lu below %lu cur_min %d cur_max %d\n",
                             g_probe_name[k], p, q->n, q->above, q->with_w, q->no_w, q->below, q->lo, q->hi);
            if (w < 0 || (size_t)w >= cap - off) break;
            off += (size_t)w;
        }
    }
#endif
    pthread_mutex_unlock(&g_trace_lock);
    return off;
}

static int g_num_threads = 4;
static int g_pool_prio = 10;
static int g_fixed_channel = 0;
static char g_prio_mode[32] = "inherit";
#ifdef PQCD_LOCKDOWN
static int g_lockdown = 0; /* -L */
#endif

/* DOC: iofunc_mount_t, struct _iofunc_funcs: IOFUNC_OCB_T *(*ocb_calloc)(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) */
static IOFUNC_OCB_T *pqc_ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) {
    (void)ctp;
    pqc_ocb_t *o = (pqc_ocb_t *)calloc(1, sizeof(pqc_ocb_t));
    if (!o) {
        return NULL;
    }
    /* Buffers are allocated at open time so the request path does not allocate. */
    if (attr == &g_ctl_attr) {
        o->req = (uint8_t *)malloc(PQC_MAX_REQ_SIZE);
        o->reply = (uint8_t *)malloc(PQC_MAX_RSP_SIZE);
        if (!o->req || !o->reply) {
            free(o->req);
            free(o->reply);
            free(o);
            return NULL;
        }
    } else {
        o->stats = (char *)malloc(STATS_BUF_SIZE);
        if (!o->stats) {
            free(o);
            return NULL;
        }
    }
    return o;
}

/* DOC: iofunc_mount_t, struct _iofunc_funcs: void (*ocb_free)(IOFUNC_OCB_T *ocb); both or neither must be set */
static void pqc_ocb_free(IOFUNC_OCB_T *ocb) {
    pqc_ocb_t *o = (pqc_ocb_t *)ocb;
    if (o) {
        free(o->req);
        free(o->reply);
        free(o->stats);
        free(o);
    }
}

/*
 * Run one request that is already in o->req (len bytes). The attribute
 * structure lock that the resource manager layer holds while a handler runs
 * is released during the crypto work, so N pool threads can serve N clients
 * at the same time; otherwise every request to /dev/pqc/ctl would be
 * serialized on that one lock.
 * The lock comes from the default lock_ocb/unlock_ocb entries that
 * iofunc_func_init() puts in g_io_funcs. DOC: resmgr_io_funcs_t lists
 * iofunc_lock_ocb_default() as the default lock_ocb ("Lock the attributes for
 * a group of messages") and notes a single-threaded manager can set lock_ocb
 * and unlock_ocb to NULL to save the lock. DOC: iofunc_lock_ocb_default():
 * without mount attr_lock/attr_unlock, "iofunc_attr_lock() will be called".
 * So the layer does lock; the 11-10 cross review that said otherwise was
 * wrong. DOC: iofunc_attr_lock(): "this is a counting locking mechanism", so
 * one unlock here undoes the one lock_ocb lock and the relock before return
 * balances unlock_ocb. Whether requests really overlap is still measured on
 * the target (stress and bench).
 */
static int run_request(resmgr_context_t *ctp, pqc_ocb_t *o, size_t len, uint64_t t_recv) {
    pqc_req_header_t req;
    if (pqc_decode_req_header(o->req, len, &req) != 0) {
        return EINVAL;
    }
    /* DOC: resmgr_context_t member info is a struct _msg_info; _msg_info: int16_t priority, "The priority of
     * the sending thread." */
    int client_prio = ctp->info.priority;
    if (g_fixed_channel) {
        client_prio = req.client_prio; /* fixed channel: no inheritance, use the declared value like sockd */
    }

    trace_prio(ctp->info.priority);
#ifdef PQCD_PRIO_PROBE
    probe_point(PROBE_A, ctp->info.priority);
#endif

    IOFUNC_ATTR_T *attr = o->hdr.attr;
    /* DOC: iofunc_attr_unlock(iofunc_attr_t *attr), "You must unlock the structure as many times as you locked it." */
    iofunc_attr_unlock(attr);
#ifdef PQCD_PRIO_PROBE
    probe_point(PROBE_B, ctp->info.priority);
#endif
    size_t rsp_len = 0;
    pqc_core_execute(&req, o->req + PQC_REQ_HEADER_SIZE, len - PQC_REQ_HEADER_SIZE,
                     client_prio, t_recv, "devpqc", g_num_threads, g_prio_mode,
                     o->reply, PQC_MAX_RSP_SIZE, &rsp_len);
#ifdef PQCD_PRIO_PROBE
    probe_point(PROBE_C, ctp->info.priority);
    int wme = waiter_in();
#endif
    /* DOC: iofunc_attr_lock(iofunc_attr_t *attr) */
    iofunc_attr_lock(attr);
#ifdef PQCD_PRIO_PROBE
    waiter_out(wme);
#endif

    o->reply_len = rsp_len;
    o->reply_off = 0;
    return EOK;
}

/* DOC: resmgr_io_funcs_t devctl: int (*devctl)(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb).
 * DOC: iofunc_devctl_default() handles DCMD_ALL_* and returns _RESMGR_DEFAULT otherwise; "If you write your own
 * handler, perform the required message validation in the handler." */
static int pqc_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *vocb) {
    pqc_ocb_t *o = (pqc_ocb_t *)vocb;
    int status = iofunc_devctl_default(ctp, msg, &o->hdr);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }
    /* DOC: iofunc_devctl(): for a command nobody handles "the client library's devctl() returns ENOTTY". */
    if (msg->i.dcmd != DCMD_PQC_REQUEST) {
        return ENOTTY;
    }
    if (o->hdr.attr != &g_ctl_attr) {
        return ENOTTY;
    }
    /* SIGN uses a key: require an fd opened for writing, as for write().
     * DOC: iofunc_ocb_t: int32_t ioflag; O_WRONLY and O_RDWR opens carry _IO_FLAG_WR. */
    if ((o->hdr.ioflag & _IO_FLAG_WR) == 0) {
        return EBADF;
    }
    uint64_t t_recv = pqc_now_ns();
    size_t nbytes = msg->i.nbytes; /* client's buffer size, both directions */
    if (nbytes < PQC_REQ_HEADER_SIZE || nbytes > PQC_DEVCTL_MAX_SIZE) {
        return EMSGSIZE;
    }
    if (__sync_lock_test_and_set(&o->busy, 1)) {
        return EBUSY; /* the same fd used by two client threads at once */
    }
    /* Copy the whole request out of the client's address space; the part that
     * fits in the receive buffer is copied again, which keeps one code path.
     * DOC: iofunc_devctl(): "nbytes bytes of data immediately follow the _io_devctl structure";
     * resmgr_msgread(ctp, msg, size, offset) offset is "into the thread's send message" and it does not
     * "read past the end of the thread's message". */
    ssize_t got = resmgr_msgread(ctp, o->req, nbytes, sizeof(msg->i));
    if (got < (ssize_t)PQC_REQ_HEADER_SIZE) {
        __sync_lock_release(&o->busy);
        return EFAULT;
    }
    status = run_request(ctp, o, (size_t)got, t_recv);
    if (status != EOK) {
        __sync_lock_release(&o->busy);
        return status;
    }
    if (o->reply_len > nbytes) {
        __sync_lock_release(&o->busy);
        return EOVERFLOW; /* client buffer too small for the reply, see pqc_devctl.h */
    }
    /* DOC: iofunc_devctl(): struct _io_devctl_reply { zero; ret_val; nbytes; zero2; data[nbytes] };
     * ret_val reaches the client's dev_info_ptr. */
    memset(&msg->o, 0, sizeof(msg->o));
    msg->o.ret_val = 0;
    msg->o.nbytes = o->reply_len;
    /* DOC: resmgr_context_t: iov defaults to one entry, more with attr.nparts_max (2 here). */
    SETIOV(ctp->iov + 0, &msg->o, sizeof(msg->o));
    SETIOV(ctp->iov + 1, o->reply, o->reply_len);
    /* DOC: resmgr_context_t rcvid is 0 for all but the last message of a combine message; then the handler
     * must not reply itself, so let the library reply (_RESMGR_NPARTS). devctl() sends a single message. */
    if (ctp->rcvid == 0) {
        __sync_lock_release(&o->busy);
        return _RESMGR_NPARTS(2);
    }
    /* Reply here, then release the OCB: if the layer replied after return,
     * another thread on the same fd could overwrite o->reply first.
     * DOC: MsgReplyv(rcvid_t rcvid, long status, const iov_t *riov, size_t rparts); "Returning and replying":
     * "the rcvid to reply to is ctp->rcvid" and a handler that replied itself returns _RESMGR_NOREPLY. */
    MsgReplyv(ctp->rcvid, EOK, ctp->iov, 2);
    __sync_lock_release(&o->busy);
    return _RESMGR_NOREPLY;
}

/* DOC: "Sample code for handling _IO_WRITE messages" (Writing a Resource Manager): iofunc_write_verify(ctp, msg,
 * ocb, NULL), the xtype check, _IO_WRITE_GET_NBYTES(msg), the srcmsglen filter, data at offset sizeof(msg->i),
 * _IO_SET_WRITE_NBYTES(ctp, nbytes), return _RESMGR_NPARTS(0). This handler follows that sample. */
static int pqc_io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *vocb) {
    pqc_ocb_t *o = (pqc_ocb_t *)vocb;
    int status = iofunc_write_verify(ctp, msg, &o->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (o->hdr.attr != &g_ctl_attr) {
        return EBADF;
    }
    uint64_t t_recv = pqc_now_ns();
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    /* DOC sample: "Filter out malicious write requests that attempt to write more data than they provide". */
    if (nbytes > (size_t)ctp->info.srcmsglen - (size_t)ctp->offset - sizeof(io_write_t)) {
        return EBADMSG;
    }
    if (nbytes < PQC_REQ_HEADER_SIZE || nbytes > PQC_MAX_REQ_SIZE) {
        return EMSGSIZE;
    }
    if (__sync_lock_test_and_set(&o->busy, 1)) {
        return EBUSY;
    }
    ssize_t got = resmgr_msgread(ctp, o->req, nbytes, sizeof(msg->i));
    if (got != (ssize_t)nbytes) {
        __sync_lock_release(&o->busy);
        return EFAULT;
    }
    status = run_request(ctp, o, nbytes, t_recv);
    __sync_lock_release(&o->busy);
    if (status != EOK) {
        return status;
    }
    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return _RESMGR_NPARTS(0);
}

/* DOC: "Sample code for handling _IO_READ messages": iofunc_read_verify(ctp, msg, ocb, NULL), the xtype check,
 * _IO_READ_GET_NBYTES(msg), ocb->offset (iofunc_ocb_t offset), SETIOV(ctp->iov, ...), _IO_SET_READ_NBYTES(ctp, n),
 * return _RESMGR_NPARTS(nparts). */
static int pqc_io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *vocb) {
    pqc_ocb_t *o = (pqc_ocb_t *)vocb;
    int status = iofunc_read_verify(ctp, msg, &o->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t want = _IO_READ_GET_NBYTES(msg);

    const uint8_t *src = NULL;
    size_t n = 0;
    if (o->hdr.attr == &g_stats_attr) {
        /* A new snapshot each time a reader starts from offset 0 (one `cat`). */
        if (o->hdr.offset == 0) {
            int len = pqc_stats_format(o->stats, STATS_BUF_SIZE, "devpqc", g_num_threads, g_prio_mode);
            o->stats_len = len > 0 ? (size_t)len : 0;
            if (o->stats_len < STATS_BUF_SIZE) {
                o->stats_len += format_trace(o->stats + o->stats_len, STATS_BUF_SIZE - o->stats_len);
            }
        }
        size_t off = (size_t)o->hdr.offset;
        size_t left = o->stats_len > off ? o->stats_len - off : 0;
        n = want < left ? want : left;
        src = (const uint8_t *)o->stats + off;
        o->hdr.offset += (off_t)n;
    } else {
        /* /dev/pqc/ctl: the reply left by the preceding write() */
        size_t left = o->reply_len > o->reply_off ? o->reply_len - o->reply_off : 0;
        n = want < left ? want : left;
        src = o->reply ? o->reply + o->reply_off : NULL;
        o->reply_off += n;
    }

    _IO_SET_READ_NBYTES(ctp, n);
    if (n == 0) {
        return _RESMGR_NPARTS(0);
    }
    /* DOC: SETIOV(iov_t *, void *addr, size_t) takes a non-const pointer; SETIOV_CONST(iov_t *, const void *, size_t)
     * is the const form (src points into our own buffers, read only here). */
    SETIOV_CONST(ctp->iov, src, n);
    return _RESMGR_NPARTS(1);
}

#ifdef PQCD_PRIO_PROBE
/* Probe wrappers: the saved defaults from iofunc_func_init() do the work, the wrappers only keep the waiter book
 * for /dev/pqc/ctl (see the probe comment near trace_prio). */
static int probe_lock_ocb(resmgr_context_t *ctp, void *reserved, RESMGR_OCB_T *vocb) {
    pqc_ocb_t *o = (pqc_ocb_t *)vocb;
    int ctl = o && o->hdr.attr == &g_ctl_attr;
    int me = ctl ? waiter_in() : -1;
    int rc = g_lock_ocb_saved(ctp, reserved, vocb);
    waiter_out(me);
    return rc;
}

static int probe_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    int ctl = (void *)handle == (void *)&g_ctl_attr;
    int me = ctl ? waiter_in() : -1;
    int rc = g_open_saved(ctp, msg, handle, extra);
    waiter_out(me);
    return rc;
}
#endif

static void usage(void) {
    fprintf(stderr, "Usage: pqcd [-t threads] [-P pool_prio] [-F] [-L] [-k slot:alg:sk[:pk]] "
                    "[-g slot:alg:pk_out] [-m mode] [-b p2_ms]\n");
}

int main(int argc, char **argv) {
    int opt;
    mode_t dev_mode = 0666; /* demo setting: any local process may use /dev/pqc/ctl */

    if (pqc_core_init() != 0) {
        fprintf(stderr, "pqcd: failed to initialize PQC core\n");
        return 1;
    }
    pqc_stats_init();

    while ((opt = getopt(argc, argv, "t:P:FLk:g:m:b:h")) != -1) {
        switch (opt) {
            case 't':
                g_num_threads = atoi(optarg);
                if (g_num_threads <= 0 || g_num_threads > 256) g_num_threads = 4;
                break;
            case 'P':
                g_pool_prio = atoi(optarg);
                break;
            case 'F':
                g_fixed_channel = 1;
                break;
            case 'L':
#ifdef PQCD_LOCKDOWN
                g_lockdown = 1;
                break;
#else
                fprintf(stderr, "pqcd: -L needs a build with -DPQCD_LOCKDOWN\n");
                return 1;
#endif
            case 'b': {
                int b = atoi(optarg);
                if (b > 0) pqc_stats_set_p2_budget((uint32_t)b);
                break;
            }
            case 'm':
                dev_mode = (mode_t)strtol(optarg, NULL, 8) & 0777;
                break;
            case 'k': {
                uint32_t slot = 0, alg = 0;
                char sk[512] = {0}, pk[512] = {0};
                int rc = pqc_core_parse_keyspec(optarg, &slot, &alg, sk, sizeof(sk), pk, sizeof(pk));
                if (rc == 0) rc = pqc_core_load_key(slot, alg, sk, pk[0] ? pk : NULL);
                if (rc != 0) {
                    fprintf(stderr, "pqcd: cannot load key '%s': %s\n", optarg, strerror(-rc));
                    return 1;
                }
                break;
            }
            case 'g': {
                uint32_t slot = 0, alg = 0;
                char pk_out[512] = {0};
                int rc = pqc_core_parse_genspec(optarg, &slot, &alg, pk_out, sizeof(pk_out));
                if (rc == 0) rc = pqc_core_gen_key(slot, alg, pk_out[0] ? pk_out : NULL);
                if (rc != 0) {
                    fprintf(stderr, "pqcd: cannot generate key '%s': %s\n", optarg, strerror(-rc));
                    return 1;
                }
                break;
            }
            case 'h':
            default:
                usage();
                return 1;
        }
    }
    if (g_fixed_channel) {
        snprintf(g_prio_mode, sizeof(g_prio_mode), "fixed:%d", g_pool_prio);
    }

    dispatch_t *dpp = NULL;
    if (g_fixed_channel) {
        /* DOC: dispatch_create_channel(): for a channel used with resmgr_attach(), "at least the flags
         * _NTO_CHF_UNBLOCK and _NTO_CHF_DISCONNECT should be set for the supplied channel to ensure proper
         * resource manager behavior". The first draft passed only _NTO_CHF_FIXED_PRIORITY (fixed 11-12).
         * DOC: ChannelCreate(unsigned flags) lists all three flags. */
        int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY | _NTO_CHF_UNBLOCK | _NTO_CHF_DISCONNECT);
        if (chid == -1) {
            perror("ChannelCreate");
            return 1;
        }
        /* DOC: dispatch_t *dispatch_create_channel(int chid, unsigned flags) exists in 8.0 (the 11-10 cross
         * review that said it does not was wrong). */
        dpp = dispatch_create_channel(chid, 0);
    } else {
        /* DOC: dispatch_create() is "the equivalent of calling dispatch_create_channel( -1, 0 )". It makes a
         * public channel, which needs the PROCMGR_AID_PUBLIC_CHANNEL ability (pqcd runs as root on the target;
         * UNVERIFIED until the target run that root has it by default). */
        dpp = dispatch_create();
    }
    if (!dpp) {
        perror("dispatch_create");
        return 1;
    }

    /* DOC: resmgr_attach() resmgr_attr_t: nparts_max "The number of components to allocate for the IOV array",
     * msg_max_size "The minimum amount of room to reserve for receiving a message". */
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 2;             /* devctl reply: header + data */
    rattr.msg_max_size = 4096;        /* request bodies are read with resmgr_msgread */

    /* DOC: iofunc_func_init(unsigned nconnect, resmgr_connect_funcs_t *, unsigned nio, resmgr_io_funcs_t *);
     * the multithreaded example calls it with _RESMGR_CONNECT_NFUNCS and _RESMGR_IO_NFUNCS. */
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs, _RESMGR_IO_NFUNCS, &g_io_funcs);
    g_io_funcs.devctl = pqc_io_devctl;
    g_io_funcs.write = pqc_io_write;
    g_io_funcs.read = pqc_io_read;
    /* DOC: resmgr_io_funcs_t has read64/write64 (no default); the client library sends _IO_READ64 "only when
     * the length is greater than 4 GB". The read sample sets io_funcs.read64 = io_read; same here. */
    g_io_funcs.read64 = pqc_io_read;
    g_io_funcs.write64 = pqc_io_write;
#ifdef PQCD_PRIO_PROBE
    g_lock_ocb_saved = g_io_funcs.lock_ocb;
    g_open_saved = g_connect_funcs.open;
    if (g_lock_ocb_saved) g_io_funcs.lock_ocb = probe_lock_ocb;
    if (g_open_saved) g_connect_funcs.open = probe_open;
    fprintf(stderr, "pqcd: PQCD_PRIO_PROBE build (lock_ocb %s, open %s wrapped)\n",
            g_lock_ocb_saved ? "is" : "not", g_open_saved ? "is" : "not");
#endif

    /* Extended OCB through the mount structure. DOC: iofunc_mount_t: "If you need to modify any members of the
     * mount structure, use iofunc_mount_init() to initialize it" (the first draft used memset, fixed 11-12);
     * funcs->nfuncs "you should fill it with the manifest constant _IOFUNC_NFUNCS"; attr_lock/attr_unlock left
     * NULL so iofunc_attr_lock()/iofunc_attr_unlock() stay usable. */
    memset(&g_ocb_funcs, 0, sizeof(g_ocb_funcs));
    g_ocb_funcs.nfuncs = _IOFUNC_NFUNCS;
    g_ocb_funcs.ocb_calloc = pqc_ocb_calloc;
    g_ocb_funcs.ocb_free = pqc_ocb_free;
    iofunc_mount_init(&g_mount, sizeof(g_mount));
    g_mount.funcs = &g_ocb_funcs;

    /* DOC: iofunc_attr_init(attr, mode, dattr, info), dattr and info may be NULL. */
    iofunc_attr_init(&g_ctl_attr, S_IFCHR | dev_mode, NULL, NULL);
    iofunc_attr_init(&g_stats_attr, S_IFCHR | 0444, NULL, NULL);
    g_ctl_attr.mount = &g_mount;
    g_stats_attr.mount = &g_mount;

    /* DOC: resmgr_attach(dpp, attr, path, file_type, flags, connect_funcs, io_funcs, handle) returns a link ID
     * or -1; "The library stores the pointer, not a copy" of the function tables (they are static here). */
    if (resmgr_attach(dpp, &rattr, "/dev/pqc/ctl", _FTYPE_ANY, 0,
                      &g_connect_funcs, &g_io_funcs, &g_ctl_attr) == -1) {
        perror("resmgr_attach /dev/pqc/ctl");
        return 1;
    }
    if (resmgr_attach(dpp, &rattr, "/dev/pqc/stats", _FTYPE_ANY, 0,
                      &g_connect_funcs, &g_io_funcs, &g_stats_attr) == -1) {
        perror("resmgr_attach /dev/pqc/stats");
        return 1;
    }

#ifdef PQCD_LOCKDOWN
    if (g_lockdown) {
        /* Keys loaded, channel made, paths attached: nothing below needs root's abilities (UNVERIFIED, see top).
         * DOC: returns EOK on success, EPERM among others when "A process tried to change a locked ability". */
        int arc = procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
        if (arc != EOK) {
            fprintf(stderr, "pqcd: procmgr_ability lockdown failed: %s\n", strerror(arc));
            return 1;
        }
        fprintf(stderr, "pqcd: lockdown: every root ability denied and locked (procmgr_ability EOK)\n");
    }
#endif

    /* Pool threads: explicit stack size and base priority P.
     * DOC: thread_pool_create() "does a shallow copy of the thread_pool_attr_t structure"; the tid_name string
     * and the pthread_attr_t "must exist for the lifetime of the thread pool itself". The first draft kept the
     * pthread_attr_t on main()'s stack, and POOL_FLAG_EXIT_SELF ends main's thread (fixed 11-12: static). */
    static pthread_attr_t tattr;
    pthread_attr_init(&tattr);
    pthread_attr_setstacksize(&tattr, PQC_THREAD_STACK_CRYPTO);
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = g_pool_prio;
    pthread_attr_setinheritsched(&tattr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&tattr, SCHED_FIFO);
    pthread_attr_setschedparam(&tattr, &sp);

    /* DOC: thread_pool_create() thread_pool_attr_t members and the multithreaded example (dispatch_* functions
     * with THREAD_POOL_PARAM_T dispatch_context_t). */
    thread_pool_attr_t pool;
    memset(&pool, 0, sizeof(pool));
    pool.handle = dpp;
    pool.context_alloc = dispatch_context_alloc;
    pool.block_func = dispatch_block;
    pool.unblock_func = dispatch_unblock;
    pool.handler_func = dispatch_handler;
    pool.context_free = dispatch_context_free;
    pool.attr = &tattr;
    pool.lo_water = (unsigned short)g_num_threads;
    pool.increment = 1;
    pool.hi_water = (unsigned short)g_num_threads;
    pool.maximum = (unsigned short)g_num_threads;
    pool.tid_name = "pqcd-pool"; /* string literal: lives as long as the pool */

    thread_pool_t *tpp = thread_pool_create(&pool, POOL_FLAG_EXIT_SELF);
    if (!tpp) {
        perror("thread_pool_create");
        return 1;
    }

    fprintf(stderr, "pqcd started: threads=%d pool_prio=%d prio_mode=%s ctl=/dev/pqc/ctl stats=/dev/pqc/stats\n",
            g_num_threads, g_pool_prio, g_prio_mode);

    /* DOC: thread_pool_create() POOL_FLAG_EXIT_SELF: "when the pool is started, exit the thread that called
     * thread_pool_start()" (POOL_FLAG_USE_SELF would make it a pool member instead; the first draft comment
     * said that, fixed 11-12). So this call does not return, main's thread ends and the pool keeps exactly N
     * threads. Keys are wiped by the OS at process exit. */
    thread_pool_start(tpp);
    pqc_core_shutdown();
    return 0;
}

#else /* !__QNX__ */

#include <stdio.h>

int main(void) {
    fprintf(stderr, "pqcd (resource manager) builds only for QNX\n");
    return 2;
}

#endif /* __QNX__ */
