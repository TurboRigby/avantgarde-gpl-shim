# Avantgarde GPL Kernel Shim (`gpl-shim`)

**License:** GPL-2.0-only

This directory contains the open-source CO-RE eBPF / BPF LSM sensor and access-control shim for Avantgarde (`agk`).
It intentionally contains **no** proprietary detection rules, signatures, or server credentials — it only:

1. Enforces kernel-level access controls around registered protected PIDs (the game process and the `agk` daemon).
2. Streams raw kernel security telemetry to user space over a BPF ring buffer (`events`).

## BPF LSM Hooks Implemented

| Hook | Purpose |
|---|---|
| `lsm/ptrace_access_check` | Blocks unauthorized `PTRACE_MODE_ATTACH` debugger attaches against protected PIDs while allowing read-only `/proc` queries (`ps`, `/proc/<pid>/maps`). |
| `lsm/task_kill` | Protects `agk` from unauthorized termination signals and blocks debug/freeze signals (`SIGTRAP`, `SIGSTOP`, `SIGTSTP`) against games while exempting `systemd` (PID 1) and allowing users to `SIGTERM`/`SIGKILL` hung games. |
| `lsm/file_open` | Blocks external opens of `/proc/<pid>/mem` targeting protected PIDs; monitors (and optionally blocks with `--strict-input-block`) `/dev/uinput` and `/dev/input/event*` `O_RDWR` opens while a game is active. |
| `lsm/mmap_file` | Reports executable (`PROT_EXEC`) file mappings inside protected PIDs for `.so` injection monitoring. |
| `lsm/file_mprotect` | Blocks making existing executable (`.text` / `VM_EXEC`) pages writable inside protected games; monitors (and optionally blocks with `--strict-mprotect`) anonymous RW→RX transitions while remaining compatible with Mesa/Proton JITs by default. |
| `lsm/bprm_check_security` | Reports process execution events for telemetry correlation. |

## Building on Linux

Requires Linux 5.7+ with `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, and `lsm=...,bpf` in the kernel command line.

```bash
# Generate vmlinux.h from the host kernel's BTF and compile agk_lsm.bpf.o
make vmlinux
make
```

The resulting object is written to `build/agk_lsm.bpf.o` and loaded by `agk`.
