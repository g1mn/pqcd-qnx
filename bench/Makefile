# bench/Makefile: CPU load generator
#   make -C bench [BUILD=...] all

BUILD ?= $(abspath ../build-linux/bench)

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -pthread -D_POSIX_C_SOURCE=200809L
BENCH_INC = -I../pqcd/core

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
PLATFORM_LIBS ?= -lrt -lm
else
PLATFORM_LIBS ?= -lm
endif

.PHONY: all clean

all: $(BUILD)/cpuload

$(BUILD)/cpuload: cpuload.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(BENCH_INC) -o $@ $< -pthread $(PLATFORM_LIBS)

clean:
	rm -rf $(BUILD)
