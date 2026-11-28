# pqcd: /dev/pqc resource manager (configuration 3)

Not compiled with `qcc` yet: needs QNX SDP 8.0. On 2026-11-12 every QNX call
was checked against the public QNX SDP 8.0 online documentation and compiled
against stub headers copied from those synopses (`-fsyntax-only`, the real
headers can still differ). Each call carries a `DOC:` comment naming the page.
`UNVERIFIED` is left only where the docs do not settle a point. The page list,
quotes and results are in `docs/qnx-api-doccheck-2026-11-12.json`.
`make -C pqcd qnx` builds it when `qcc` is in `PATH`.

## What it does

- `/dev/pqc/ctl`: requests in the `docs/PROTOCOL.md` section 6 format, by
  `devctl(DCMD_PQC_REQUEST)` (response written back into the same buffer) or by
  `write()` then `read()` on the same fd.
- `/dev/pqc/stats`: `cat /dev/pqc/stats` prints per priority counts, p50, p99,
  maximum and the number of requests over the P2 budget (section 7), then one
  `prio_trace` line per client priority: the lowest and highest priority the
  handling pool thread ran at (`sched_curpriority`) and its assigned priority
  (`sched_priority`), read before the crypto call. With the normal channel a
  client at 60 should be served at 60; with `-F` at the pool priority.
  `vm/svc.sh` (QX12) records this with `pidin` samples in `pidin-priority.txt`.
- Private keys are loaded into this process only. Clients name a key slot.
  Limit: a privileged process can still read this process's memory.

## Options

| Option | Meaning | Default |
|---|---|---|
| `-t N` | thread pool size (lo_water = hi_water = maximum = N); use the same N as `pqcd-sockd -t` | 4 |
| `-P prio` | base SCHED_FIFO priority of the pool threads | 10 |
| `-F` | fixed priority channel (`_NTO_CHF_FIXED_PRIORITY`, plus `_NTO_CHF_UNBLOCK` and `_NTO_CHF_DISCONNECT`): no priority inheritance, for comparison | off |
| `-k slot:alg:sk[:pk]` | load a key (raw liboqs key files from `pqc-keygen`) | |
| `-g slot:alg:pk_out` | generate a key in memory and write only the public key | |
| `-m mode` | permissions of `/dev/pqc/ctl` (0666 is a demo setting) | 0666 |
| `-b ms` | P2 budget used by the `over_p2` column | 50 |

## What the QNX 8.0 docs settled (2026-11-12)

| Point | Docs say | Effect on the code |
|---|---|---|
| Priority inheritance on a normal channel | receiving threads "inherit the priorities of the sending threads"; the priority "does not revert" on reply and drops when a lower priority message is received | expected `prio_trace`: client 60 at 60, client 10 at 10. Idle pool threads in `pidin` show the last client's priority |
| Attribute lock around handlers (README point 2 before) | default `lock_ocb` is `iofunc_lock_ocb_default()`, which calls `iofunc_attr_lock()`; the lock counts | the layer does lock, so the unlock/lock pair around the crypto call stays. The 11-10 cross review was wrong |
| `dispatch_create_channel(chid, flags)` (point 6 before) | exists; a channel for `resmgr_attach()` needs `_NTO_CHF_UNBLOCK` and `_NTO_CHF_DISCONNECT` | exists, the 11-10 cross review was wrong. `-F` now adds the two flags (first draft had only the fixed priority flag) |
| Pool size (point 3 before) | `maximum` is "The maximum number of threads that the pool can create" | lo = hi = max = N keeps N threads; pool threads are named `pqcd-pool` (`tid_name`) |
| `thread_pool_create()` copy | shallow copy; the `pthread_attr_t` and `tid_name` "must exist for the lifetime of the thread pool" | the `pthread_attr_t` is now static (it was on `main()`'s stack, and `POOL_FLAG_EXIT_SELF` ends that thread) |
| `POOL_FLAG_EXIT_SELF` | exits the thread that called `thread_pool_start()` | comment fixed (it said main joins the pool) |
| Mount structure | "use iofunc_mount_init() to initialize it" | `iofunc_mount_init()` replaces `memset` |
| devctl reply (point 7 before) | `MsgReplyv(ctp->rcvid, ...)` then `_RESMGR_NOREPLY`; `rcvid` is 0 inside a combine message | kept, with a library reply when `rcvid` is 0 |
| `SETIOV` | takes `void *`; `SETIOV_CONST` takes `const void *` | read handler uses `SETIOV_CONST` |
| `read64` / `write64` | separate entries, no default; `_IO_READ64` only above 4 GB | set to the same handlers, as the docs sample does |
| write handler | sample filters `nbytes` against `ctp->info.srcmsglen` (EBADMSG) | added |
| `_DCMD_MISC` command 0x51 (point 4 before) | `_DCMD_MISC` is a documented class; its documented commands are the two mqueue ones | no clash found; only pqcd receives it |
| Priorities | unprivileged range ends at 63 by default | 10, 40 and 60 need no `PROCMGR_AID_PRIORITY` |

## Points the target run still has to show

1. A pool thread runs at the client's priority while it handles a request on
   a normal channel (`prio_trace` and `pidin` during ML-DSA-87 signing).
2. N requests really overlap after the attribute unlock (stress, bench).
3. Stack size 1 MiB per pool thread is enough for ML-DSA-87 signing.
4. `root` on the target image has `PROCMGR_AID_PUBLIC_CHANNEL` (needed by
   `dispatch_create()` and a public `ChannelCreate()`).
5. The real 8.0 headers match the doc synopses (the stub check cannot show this),
   and whether `-lsocket` is still needed for diagd and the tools.
