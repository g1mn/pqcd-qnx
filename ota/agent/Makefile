# ota/agent: OTA bundle verification agent and its tests
#   make -C ota/agent LIBOQS_PREFIX=<liboqs install dir> [BUILD=...] [PQCD_BUILD=...] all test
# Links pqcd client libraries and liboqs for the direct backend.
# Sources never call liboqs directly; only pqc_backend_* APIs are used.

LIBOQS_PREFIX ?= $(abspath ../../build-linux/liboqs-install)
BUILD ?= $(abspath ../../build-linux/ota-agent)
PQCD_BUILD ?= $(abspath ../../build-linux/pqcd)

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -pthread -D_POSIX_C_SOURCE=200809L
OTA_INC = -I. -I../../pqcd/core

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
PLATFORM_LIBS ?= -lrt -lm
else
PLATFORM_LIBS ?= -lm
endif
ifeq ($(UNAME_S),Darwin)
PQC_LINK_TAIL :=
else
PQC_LINK_TAIL := $(PQCD_BUILD)/libpqccore.a
endif

# Same link order rule as diag/Makefile
LDLIBS = $(PQCD_BUILD)/libpqccore.a $(PQCD_BUILD)/libpqcdirect.a $(PQCD_BUILD)/libpqcsock.a \
         $(PQCD_BUILD)/libpqcdevcli.a $(PQC_LINK_TAIL) $(LIBOQS_PREFIX)/lib/liboqs.a -pthread $(PLATFORM_LIBS)

OTA_AGENT_OBJS := $(BUILD)/ota_agent.o $(BUILD)/sha256.o
TEST_SHA256_OBJS := $(BUILD)/test_sha256.o $(BUILD)/sha256.o

.PHONY: all test clean libs_pqcd

all: $(BUILD)/ota-agent $(BUILD)/test_sha256

libs_pqcd:
	$(MAKE) -C ../../pqcd libs LIBOQS_PREFIX=$(LIBOQS_PREFIX) BUILD=$(PQCD_BUILD)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(OTA_INC) -c $< -o $@

$(BUILD)/ota-agent: libs_pqcd $(OTA_AGENT_OBJS)
	$(CC) $(CFLAGS) -o $@ $(OTA_AGENT_OBJS) $(LDLIBS)

$(BUILD)/test_sha256: $(TEST_SHA256_OBJS)
	$(CC) $(CFLAGS) -o $@ $(TEST_SHA256_OBJS)

test: $(BUILD)/test_sha256
	$(BUILD)/test_sha256

clean:
	rm -rf $(BUILD)
