/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AGK_ABI_H
#define AGK_ABI_H

#ifdef __BPF__
/* Types come from vmlinux.h when compiling BPF C */
#else
#include <stdint.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#define AGK_ABI_VERSION 1
#define AGK_COMM_LEN    16
#define AGK_PATH_LEN    128

/* Event kinds emitted over the BPF ring buffer */
enum agk_event_type {
    AGK_EVT_PTRACE_BLOCKED    = 1,
    AGK_EVT_KILL_BLOCKED      = 2,
    AGK_EVT_PROC_MEM_BLOCKED  = 3,
    AGK_EVT_EXEC_OBSERVED     = 4,
    AGK_EVT_EXEC_MMAP         = 5,
    AGK_EVT_UINPUT_OPEN       = 6,
    AGK_EVT_MPROTECT_EXEC     = 7,
    AGK_EVT_INPUT_EVDEV_WRITE = 8,
};

/* Flags stored as value in protected_pids map */
enum agk_pid_role {
    AGK_ROLE_NONE   = 0,
    AGK_ROLE_DAEMON = 1, /* agk daemon itself */
    AGK_ROLE_GAME   = 2, /* protected game process */
};

/* Runtime configuration stored in agk_config_map[0] */
struct agk_config {
    __u32 enforce_mode;          /* 0 = audit-only, 1 = enforce core ptrace/proc-mem */
    __u32 daemon_tgid;           /* TGID of agk daemon (exempt from self-blocks) */
    __u32 log_all_exec;          /* 1 = stream bprm exec events */
    __u32 active_games;          /* Number of currently registered game PIDs */
    __u32 enforce_input_block;   /* 0 = audit-only (default, safe for libinput/Steam), 1 = -EPERM */
    __u32 enforce_mprotect_anon; /* 0 = audit-only for anon RX (safe for Mesa/Proton JIT), 1 = -EPERM */
};

/* Fixed-size telemetry event pushed into BPF_MAP_TYPE_RINGBUF */
struct agk_event {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 blocked;       /* 1 if hook returned -EPERM, 0 if audit/info */
    __u32 actor_pid;     /* TGID initiating the action */
    __u32 actor_uid;
    __u32 target_pid;    /* Protected TGID (if applicable) */
    __u32 extra;         /* signal number, ptrace mode, or mmap prot */
    char  actor_comm[AGK_COMM_LEN];
    char  detail[AGK_PATH_LEN];
};

#endif /* AGK_ABI_H */
