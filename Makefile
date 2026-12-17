# SPDX-License-Identifier: GPL-2.0-only
CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BUILD_DIR := build
VMLINUX_H := include/vmlinux.h
BPF_SRC   := bpf/agk_lsm.bpf.c
BPF_OBJ   := $(BUILD_DIR)/agk_lsm.bpf.o

CFLAGS := -O2 -g -Wall -Wextra -Werror \
          -Wno-unused-parameter -Wno-missing-declarations \
          -target bpf \
          -D__TARGET_ARCH_$(ARCH) \
          -Iinclude

.PHONY: all vmlinux clean

all: $(BPF_OBJ)

vmlinux: $(VMLINUX_H)

$(VMLINUX_H):
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then \
		echo "Error: /sys/kernel/btf/vmlinux not found (must run on a BTF-enabled Linux kernel)"; \
		exit 1; \
	fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX_H)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BPF_OBJ): $(BPF_SRC) include/agk_abi.h $(VMLINUX_H) | $(BUILD_DIR)
	$(CLANG) $(CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)

clean:
	rm -rf $(BUILD_DIR)
