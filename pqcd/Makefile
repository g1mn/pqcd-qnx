# pqcd: PQC service core, socket daemon, client backends, QNX resource manager.
#
# Linux / macOS (host check build):
#   make -C pqcd LIBOQS_PREFIX=<liboqs install dir> [BUILD=<out dir>] all test
# LIBOQS_PREFIX is the install directory printed by port/build-liboqs.sh
# (it holds include/oqs/ and lib/liboqs.a).
#
# QNX (needs QNX SDP 8.0, qcc in PATH; not run yet):
#   make -C pqcd qnx QNX_ARCH=x86_64 QNX_LIBOQS_PREFIX=<liboqs built with qcc>
# The qcc variant name gcc_nto$(QNX_ARCH) and the -lsocket requirement are
# UNVERIFIED until checked against the SDP 8.0 docs.

LIBOQS_PREFIX ?= $(abspath ../build-linux/liboqs-install)
BUILD ?= $(abspath ../build-linux/pqcd)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -pthread -D_POSIX_C_SOURCE=200809L
# Include paths are kept out of CFLAGS so a CFLAGS given on the command line
# (the qnx target does this) does not drop them.
PQC_INC = -Icore -Idirect -Isockd -Iqnx -I$(LIBOQS_PREFIX)/include

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
PLATFORM_LIBS ?= -lrt -lm
else
PLATFORM_LIBS ?= -lm
endif
LDLIBS = $(LIBOQS_PREFIX)/lib/liboqs.a -pthread $(PLATFORM_LIBS)

CORE_SRCS := core/pqc_wire.c core/pqc_core.c core/pqc_exec.c core/pqc_stats.c core/pqc_queue.c core/pqc_backend.c
CORE_OBJS := $(patsubst core/%.c,$(BUILD)/core/%.o,$(CORE_SRCS))
DIRECT_OBJS := $(BUILD)/direct/direct_backend.o
SOCK_OBJS := $(BUILD)/sockd/sock_client.o
DEVCLI_OBJS := $(BUILD)/qnx/devpqc_client.o

STATIC_LIBS := $(BUILD)/libpqccore.a $(BUILD)/libpqcdirect.a $(BUILD)/libpqcsock.a $(BUILD)/libpqcdevcli.a
# libpqccore.a (pqc_backend.o) calls into the three backend libraries, and those
# call back into libpqccore.a. Single pass linkers (GNU ld, QNX ld) need core
# listed again after the backends.
ifeq ($(UNAME_S),Darwin)
PQC_LINK_TAIL :=
else
PQC_LINK_TAIL := $(BUILD)/libpqccore.a
endif
PQC_LINK = $(BUILD)/libpqccore.a $(BUILD)/libpqcdirect.a $(BUILD)/libpqcsock.a $(BUILD)/libpqcdevcli.a $(PQC_LINK_TAIL)

BINS := $(BUILD)/pqcd-sockd $(BUILD)/pqc-keygen $(BUILD)/test_core $(BUILD)/test_sock
# QX12 tools: answer checks through the service path, concurrent clients, key scan.
TOOL_BINS := $(BUILD)/pqc-vectors $(BUILD)/pqc-stress $(BUILD)/pqc-keyscan

.PHONY: all libs tools test qnx all-qnx clean

all: $(STATIC_LIBS) $(BINS) $(TOOL_BINS)

tools: $(TOOL_BINS)

$(BUILD)/pqc-vectors: $(BUILD)/tools/pqc_vectors.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

$(BUILD)/pqc-stress: $(BUILD)/tools/pqc_stress.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

# pqc-keyscan reads other processes' memory only; it links nothing from pqcd or liboqs.
$(BUILD)/pqc-keyscan: $(BUILD)/tools/pqc_keyscan.o
	$(CC) $(CFLAGS) -o $@ $< $(PLATFORM_LIBS)

libs: $(STATIC_LIBS)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(PQC_INC) -c $< -o $@

$(BUILD)/libpqccore.a: $(CORE_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libpqcdirect.a: $(DIRECT_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libpqcsock.a: $(SOCK_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libpqcdevcli.a: $(DEVCLI_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/pqcd-sockd: $(BUILD)/sockd/pqcd_sockd.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

$(BUILD)/pqc-keygen: $(BUILD)/core/pqc_keygen.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

$(BUILD)/test_core: $(BUILD)/core/test_core.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

$(BUILD)/test_sock: $(BUILD)/sockd/test_sock.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

test: $(BUILD)/test_core
	$(BUILD)/test_core

# ---- QNX cross build (configuration 3 plus the same tools for the target) ----
QNX_ARCH ?= x86_64
QCC ?= qcc
# Archiver name differs between SDP releases (UNVERIFIED for 8.0).
QNX_AR ?= nto$(QNX_ARCH)-ar
QNX_BUILD ?= $(abspath ../build-qnx-$(QNX_ARCH)/pqcd)
QNX_LIBOQS_PREFIX ?= $(abspath ../build-qnx-$(QNX_ARCH)/liboqs-install)
# -DPQCD_LOCKDOWN enables pqcd -L (procmgr_ability lockdown); vm/svc.sh passes it with QNX_SVC_HARDEN=1.
QNX_EXTRA_CFLAGS ?=

qnx:
	@if command -v $(QCC) >/dev/null 2>&1; then \
		$(MAKE) all-qnx CC="$(QCC) -Vgcc_nto$(QNX_ARCH)" AR="$(QNX_AR)" \
			BUILD="$(QNX_BUILD)" LIBOQS_PREFIX="$(QNX_LIBOQS_PREFIX)" \
			PLATFORM_LIBS="-lsocket -lm" \
			CFLAGS="-std=gnu11 -O2 -Wall -Wextra -D_QNX_SOURCE -D_POSIX_C_SOURCE=200809L $(QNX_EXTRA_CFLAGS)"; \
	else \
		echo "qcc not found in PATH; QNX build skipped (needs QNX SDP 8.0, source qnxsdp-env.sh)"; \
	fi

all-qnx: all $(BUILD)/pqcd-resmgr

$(BUILD)/pqcd-resmgr: $(BUILD)/qnx/pqcd_resmgr.o $(STATIC_LIBS)
	$(CC) $(CFLAGS) -o $@ $< $(PQC_LINK) $(LDLIBS)

clean:
	rm -rf $(BUILD)
