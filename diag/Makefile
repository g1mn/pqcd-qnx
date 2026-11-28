# diag: target diagnostic app (diagd) and its tests.
#   make -C diag LIBOQS_PREFIX=<liboqs install dir> [BUILD=...] [PQCD_BUILD=...] all test
# The pqcd libraries are built first through ../pqcd (target libs).
# diag sources never call liboqs; liboqs.a is linked because the direct
# backend (configuration 1) puts the service core inside the app.

LIBOQS_PREFIX ?= $(abspath ../build-linux/liboqs-install)
BUILD ?= $(abspath ../build-linux/diag)
PQCD_BUILD ?= $(abspath ../build-linux/pqcd)

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -pthread -D_POSIX_C_SOURCE=200809L
DIAG_INC = -I. -I../pqcd/core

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
# Same order rule as pqcd/Makefile: core again after the backends for single pass linkers.
LDLIBS = $(PQCD_BUILD)/libpqccore.a $(PQCD_BUILD)/libpqcdirect.a $(PQCD_BUILD)/libpqcsock.a \
         $(PQCD_BUILD)/libpqcdevcli.a $(PQC_LINK_TAIL) $(LIBOQS_PREFIX)/lib/liboqs.a -pthread $(PLATFORM_LIBS)

DIAGD_OBJS := $(BUILD)/diagd.o $(BUILD)/uds29.o $(BUILD)/x509min.o
TEST_OBJS := $(BUILD)/test_x509min.o $(BUILD)/uds29.o $(BUILD)/x509min.o

.PHONY: all test clean libs_pqcd

all: $(BUILD)/diagd $(BUILD)/test_x509min

libs_pqcd:
	$(MAKE) -C ../pqcd libs LIBOQS_PREFIX=$(LIBOQS_PREFIX) BUILD=$(PQCD_BUILD)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DIAG_INC) -c $< -o $@

$(BUILD)/diagd: libs_pqcd $(DIAGD_OBJS)
	$(CC) $(CFLAGS) -o $@ $(DIAGD_OBJS) $(LDLIBS)

$(BUILD)/test_x509min: libs_pqcd $(TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $(TEST_OBJS) $(LDLIBS)

test: $(BUILD)/test_x509min
	$(BUILD)/test_x509min

clean:
	rm -rf $(BUILD)
