"""Cross-check the numbers and facts in the I43 drafts against raw logs.
usage: python3 -I submission/upstream/numcheck.py <qnx-2026 repo> <build-files run dir> <private dir>
  e.g. . evidence/raw/20261117-bf-r1 qnx-private/bf-r1-20261117 (oqsconfig of that run is kept out of git)
Prints one line per item (OK/BAD) and exits 1 when any item is BAD."""
import hashlib
import pathlib
import re
import sys

repo = pathlib.Path(sys.argv[1])
bf = pathlib.Path(sys.argv[2])
priv = pathlib.Path(sys.argv[3])
r1 = repo / "evidence/raw/20261116-223856-r1"
envdir = repo / "evidence/raw/2026-11-16-env"
up = repo / "submission/upstream"
pr = (up / "qnx-ports-pr.md").read_text()
issue = (up / "liboqs-issue.md").read_text()
diff = (up / "qnx-ports-pr.diff").read_text()
rd = lambda p: p.read_text(errors="replace")
items = []


def check(name, cond, detail=""):
    items.append((name, bool(cond), detail))


tests = rd(r1 / "tests.txt")
check("r1 test_kem 3/3", len(re.findall(r"^TEST test_kem \S+ PASS", tests, re.M)) == 3 and "| 3/3 pass |" in pr)
check("r1 test_sig 3/3", len(re.findall(r"^TEST test_sig \S+ PASS", tests, re.M)) == 3)
check("r1 KAT 12/12", "RESULT kat 12/12" in rd(r1 / "kat.txt") and "| 12/12 match |" in pr and "| 12/12 match |" in issue)
summ = rd(r1 / "acvp-summary.txt")
check("r1 ACVP 180/180", "180 total of 180 rows | 180 PASS | 0 FAIL | 0 N/A | exit=0" in summ and "| 180/180 pass |" in pr and "| 180/180 pass |" in issue)
check("r1 mutated 0/180", "180 total of 180 rows | 0 PASS | 180 FAIL | 0 N/A | exit=1" in summ and pr.count("0/180 pass, as intended") == 1 and issue.count("0/180 pass, as intended") == 1)
acvp = rd(r1 / "acvp.txt")
sv = sum(int(m) for m in re.findall(r"^RESULT liboqs-0\.16\.0 dsa\.sigver\.(?:prehash|internal|mu) (\d+)/\d+", acvp, re.M))
check("issue 45 of 180 (prehash+internal+mu)", sv == 45 and "(45 of the 180 cases)" in issue, f"sum={sv}")
env = rd(r1 / "env.txt")
check("qcc 12.2.0 gcc_ntox86_64", "12.2.0,gcc_ntox86_64\t(default)" in env and "qcc 12.2.0 (`gcc_ntox86_64`)" in pr)
check("CMake 3.22.1", "cmake version 3.22.1" in env and "CMake 3.22.1" in pr and "CMake 3.22.1" in issue)
check("Ninja in r1", "ninja 1.10.1" in env and "Ninja" in pr and "Ninja" in issue)
host = rd(envdir / "host.txt")
check("QEMU 6.2", "QEMU emulator version 6.2.0" in host and "QEMU 6.2 with KVM" in pr and "QEMU 6.2 with KVM" in issue)
check("KVM in r1", "accel kvm" in env and "--enable-kvm" in rd(r1 / "qemu-cmdline.txt"))
check("Ubuntu 22.04 host", "Ubuntu 22.04" in host and "Ubuntu 22.04 x86_64" in pr and "Ubuntu 22.04 x86_64 host" in issue)
check("QNX 8.0.0 x86_64 uname", "QNX qnx-pqc 8.0.0" in rd(r1 / "target-uname.txt") and "x86_64" in rd(r1 / "target-uname.txt") and "QNX 8.0.0 x86_64" in pr)
check("mkqnximage --type=qemu", "--type=qemu" in rd(envdir / "mkqnximage-cmd.txt") and "`mkqnximage --type=qemu`" in pr)
check("tarball sha256", "MATCH sha256=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae" in rd(r1 / "fetch.txt") and "162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae" in issue)
check("ACVP-Server 975de31", "975de31" in rd(r1 / "acvp-selftest.txt") and "`975de31`" in issue)
check("r1 warnings 0", "warnings 0" in rd(r1 / "build-status.txt"))
args = [l for l in rd(r1 / "cmake-args.txt").splitlines() if l.strip()]
nontool = [l for l in args if "CMAKE_TOOLCHAIN_FILE" not in l]
check("issue options = r1 cmake-args minus toolchain (19)", len(args) == 20 and len(nontool) == 19, f"{len(args)} lines")

# build-files run
st = rd(bf / "steps.tsv")
for s in ("env", "source", "project_root", "build", "target", "push", "tests", "kat"):
    check(f"bf step {s} PASS", re.search(rf"^{s}\tPASS", st, re.M))
bs = rd(bf / "build-status.txt")
check("bf make exit 0", "make_install_exit 0" in bs)
check("bf JLEVEL=4 command", "command make -C build-files/ports/liboqs install JLEVEL=4" in bs and "`make -C build-files/ports/liboqs install JLEVEL=4`" in pr)
x = bs.split("## nto-aarch64-le")[0]; a = bs.split("## nto-aarch64-le")[1]
check("bf x86_64 built (no MISSING)", "MISSING" not in x and "BIN tests/test_kem" in x and "x86-64" in x)
check("bf aarch64le built (no MISSING)", "MISSING" not in a and "BIN lib/liboqs.a" in a and "ARM aarch64" in a and "| builds (not run on a target) |" in pr)
bt = rd(bf / "tests.txt")
check("bf test_kem 3/3 test_sig 3/3", len(re.findall(r"^TEST test_kem \S+ PASS", bt, re.M)) == 3 and len(re.findall(r"^TEST test_sig \S+ PASS", bt, re.M)) == 3
      and "`test_kem` 3/3, `test_sig` 3/3 and KAT 12/12 pass on the target" in pr)
check("bf KAT 12/12", "RESULT kat 12/12" in rd(bf / "kat.txt"))
check("bf target QNX 8.0.0 x86_64 KVM", "QNX qnx-pqc 8.0.0" in rd(bf / "target-uname.txt") and "accel kvm" in rd(bf / "env.txt"))
cl = rd(bf / "clone.txt")
check("bf liboqs clone at 0.16.0", "describe 0.16.0" in cl and "cloned at `0.16.0`" in pr)
check("bf clone = r1 tarball tree", "RESULT same tree as the r1 tarball" in rd(bf / "clone-vs-tarball.txt"))
check("bf oqsconfig.h x86_64 == r1", (priv / "oqsconfig-nto-x86_64-o.h").read_bytes() == (r1 / "oqsconfig.h").read_bytes() and "same `oqsconfig.h` as my script" in pr)
up_r1 = sorted(l for l in rd(r1 / "cmakecache.txt").splitlines() if re.match(r"OQS_[A-Z_]+:", l))
up_bf = sorted(l for l in rd(bf / "cmakecache-nto-x86_64-o.txt").splitlines() if re.match(r"OQS_[A-Z_]+:", l))
check("bf OQS_* (upper-case cache entries) == r1", up_r1 == up_bf and len(up_r1) == 35, f"{len(up_r1)} entries")
log = rd(bf / "make-install.log")
cw = [l for l in log.splitlines() if "warning:" in l and not re.search(r"overriding recipe|ignoring old recipe|jobserver", l)]
check("bf compiler warnings 0 (make warnings only)", not cw and "no warnings for the liboqs sources in either build" in pr, f"{len(cw)}")
xc = [l for l in log.splitlines() if re.search(r"qcc -Vgcc_ntox86_64 .* -c ", l)]
check("issue 113 x86_64 compile commands, none with -Wa,--noexecstack", len(xc) == 113 and not any("noexecstack" in l for l in xc)
      and "none of the 113 x86_64 compile commands has that flag" in issue, f"{len(xc)}")
check("CC_SUPPORTS_WA_NOEXECSTACK Success (bf)", "Performing Test CC_SUPPORTS_WA_NOEXECSTACK - Success" in rd(bf / "configure-lines.txt"))
check("getentropy not found, memset_s found (bf)", "Looking for getentropy - not found" in rd(bf / "configure-lines.txt") and "Looking for memset_s - found" in rd(bf / "configure-lines.txt"))
check("QCC 12.2.0 identification (bf)", "The C compiler identification is QCC 12.2.0" in rd(bf / "configure-lines.txt") and "`QCC 12.2.0`" in issue)
pj = rd(bf / "project-root.txt")
check("QNX_PROJECT_ROOT env and command line override", "/opt/elsewhere/liboqs" in pj and "/opt/cmdline/liboqs" in pj and "QNX_PROJECT_ROOT ?= $(PRODUCT_ROOT)/../../$(NAME)" in diff)

# diff content vs what ran (all files except ports/liboqs/README.md)
check("diff has no UNVERIFIED / 'Nothing here has been built'", "UNVERIFIED" not in diff and "Nothing here has been built" not in diff)
check("diff sentence 105 fixed", "Check the SDP 8.0 release notes for supported host OS releases." in diff and "is not checked here" not in diff)
check("diff sentence 197 fixed", "+ACVP vector checks are outside this port." in diff and "port/build-liboqs.sh" not in diff)
check("no placeholder left in PR", "[after the build-files run]" not in pr)
added = sum(int(m) for m in re.findall(r"^@@ -\d+(?:,\d+)? \+\d+,(\d+) @@", diff, re.M))
check("diff 8 files", diff.count("diff --git ") == 8, f"added-hunk-lines {added}")

bad = [n for n, ok, _ in items if not ok]
for n, ok, d in items:
    print(("OK  " if ok else "BAD ") + n + (f" ({d})" if d else ""))
print(f"RESULT {len(items) - len(bad)}/{len(items)}")
sys.exit(1 if bad else 0)
