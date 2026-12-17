// SPDX-License-Identifier: GPL-2.0-only
/*
 * Avantgarde (agk) CO-RE eBPF LSM Kernel Sensor & Access-Control Shim.
 *
 * Open-source GPL-2.0 component. Enforces process boundary protections for
 * registered PIDs and streams raw security telemetry to user space via a
 * BPF ring buffer. All proprietary detection logic lives in user space / server.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "agk_abi.h"

#ifndef EPERM
#define EPERM 1
#endif

#ifndef PTRACE_MODE_ATTACH
#define PTRACE_MODE_ATTACH 0x02
#endif

#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif

#ifndef PROT_EXEC
#define PROT_EXEC 0x4
#endif

#ifndef VM_EXEC
#define VM_EXEC 0x00000004
#endif

#ifndef O_WRONLY
#define O_WRONLY 01
#endif

#ifndef O_RDWR
#define O_RDWR 02
#endif

char LICENSE[] SEC("license") = "GPL";

/* Map of protected TGIDs -> enum agk_pid_role */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} protected_pids SEC(".maps");

/* Single-entry runtime configuration map */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct agk_config);
} agk_config_map SEC(".maps");

/* Telemetry ring buffer consumed by the proprietary agk daemon */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); /* 1 MiB */
} events SEC(".maps");

/*
 * Anti-detach liveness canary map:
 *   key 0 -> monotonic u64 counter incremented when agk sends sig=0 to itself
 *   key 1 -> bpf_ktime_get_ns() timestamp of last canary tick
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} agk_liveness SEC(".maps");

static __always_inline struct agk_config *get_config(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&agk_config_map, &key);
}

static __always_inline __u32 get_pid_role(__u32 tgid)
{
    __u32 *role = bpf_map_lookup_elem(&protected_pids, &tgid);
    return role ? *role : AGK_ROLE_NONE;
}

static __always_inline int is_privileged_actor(__u32 actor_tgid, struct agk_config *cfg)
{
    if (cfg && cfg->daemon_tgid != 0 && actor_tgid == cfg->daemon_tgid)
        return 1;
    return 0;
}

static __always_inline void emit_event(__u32 type, __u32 blocked, __u32 target_pid,
                                       __u32 extra, const char *detail_str)
{
    struct agk_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return;

    __builtin_memset(evt, 0, sizeof(*evt));
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->event_type   = type;
    evt->blocked      = blocked;
    evt->actor_pid    = (__u32)(bpf_get_current_pid_tgid() >> 32);
    evt->actor_uid    = (__u32)bpf_get_current_uid_gid();
    evt->target_pid   = target_pid;
    evt->extra        = extra;
    bpf_get_current_comm(&evt->actor_comm, sizeof(evt->actor_comm));

    if (detail_str)
        bpf_probe_read_kernel_str(evt->detail, sizeof(evt->detail), detail_str);

    bpf_ringbuf_submit(evt, 0);
}

/*
 * 1. Block unauthorized ptrace / process_vm_readv / process_vm_writev / pidfd_getfd
 *    against protected PIDs. Masks `mode` to PTRACE_MODE_ATTACH so read-only /proc
 *    queries (PTRACE_MODE_READ by ps/htop/systemd) keep working cleanly.
 */
SEC("lsm/ptrace_access_check")
int BPF_PROG(agk_ptrace_access_check, struct task_struct *child, unsigned int mode)
{
    if (!(mode & PTRACE_MODE_ATTACH))
        return 0;

    __u32 target_tgid = BPF_CORE_READ(child, tgid);
    if (get_pid_role(target_tgid) == AGK_ROLE_NONE)
        return 0;

    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (actor_tgid == target_tgid)
        return 0;

    struct agk_config *cfg = get_config();
    if (is_privileged_actor(actor_tgid, cfg))
        return 0;

    __u32 enforce = (cfg && cfg->enforce_mode) ? 1 : 0;
    emit_event(AGK_EVT_PTRACE_BLOCKED, enforce, target_tgid, mode, NULL);
    barrier_var(enforce);
    if (enforce)
        return -EPERM;
    return 0;
}

/*
 * 2. Protect agk daemon from unauthorized kill/freeze signals, and protect game processes
 *    from unauthorized freeze/debug signals (SIGSTOP/SIGTSTP/SIGTRAP).
 *    Always exempts PID 1 (systemd) and kernel threads so shutdown & systemctl stop never hang,
 *    and lets users kill hung games cleanly.
 */
SEC("lsm/task_kill")
int BPF_PROG(agk_task_kill, struct task_struct *p, struct kernel_siginfo *info,
             int sig, const struct cred *cred)
{
    __u32 target_tgid = BPF_CORE_READ(p, tgid);
    __u32 role = get_pid_role(target_tgid);
    if (role == AGK_ROLE_NONE)
        return 0;

    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (actor_tgid == target_tgid) {
        /* Anti-detach canary: daemon sending sig=0 to itself increments liveness map */
        if (sig == 0 && role == AGK_ROLE_DAEMON) {
            __u32 k0 = 0, k1 = 1;
            __u64 *cnt = bpf_map_lookup_elem(&agk_liveness, &k0);
            if (cnt)
                __sync_fetch_and_add(cnt, 1);
            __u64 *ts = bpf_map_lookup_elem(&agk_liveness, &k1);
            if (ts)
                *ts = bpf_ktime_get_ns();
        }
        return 0;
    }

    /* Never block kernel or PID 1 (systemd) so shutdown/restart never hangs */
    if (actor_tgid == 0 || actor_tgid == 1)
        return 0;

    struct agk_config *cfg = get_config();
    if (is_privileged_actor(actor_tgid, cfg))
        return 0;

    /* For game PIDs: guard freeze/debug signals (SIGSTOP=19, SIGTSTP=20, SIGTRAP=5).
     * For the agk daemon: also guard SIGKILL=9, SIGTERM=15, SIGHUP=1, SIGABRT=6. */
    int guard = (sig == 5 || sig == 19 || sig == 20);
    if (role == AGK_ROLE_DAEMON && (sig == 1 || sig == 6 || sig == 9 || sig == 15))
        guard = 1;

    if (guard) {
        __u32 enforce = (cfg && cfg->enforce_mode) ? 1 : 0;
        emit_event(AGK_EVT_KILL_BLOCKED, enforce, target_tgid, (__u32)sig, NULL);
        barrier_var(enforce);
        if (enforce)
            return -EPERM;
        return 0;
    }

    return 0;
}

static __always_inline __u32 parse_proc_pid(const char *s)
{
    __u32 val = 0;
    #pragma unroll
    for (int i = 0; i < 10; i++) {
        char c = s[i];
        if (c == '\0')
            break;
        if (c < '0' || c > '9')
            return 0;
        val = val * 10 + (__u32)(c - '0');
    }
    return val;
}

/*
 * 3. Detect & block external opens of /proc/<protected_pid>/mem AND watch /dev/uinput
 *    (used by external Linux aimbots/triggerbots to inject synthetic mouse/keyboard input).
 */
SEC("lsm/file_open")
int BPF_PROG(agk_file_open, struct file *file)
{
    const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    char name_buf[12] = {};
    if (!dname)
        return 0;

    bpf_probe_read_kernel_str(name_buf, sizeof(name_buf), dname);

    /* Case A: /dev/uinput virtual input device open (scoped to active game, audit-only by default
     * so Steam Input & desktop input remappers are never broken unless enforce_input_block=1). */
    if (name_buf[0] == 'u' && name_buf[1] == 'i' && name_buf[2] == 'n' &&
        name_buf[3] == 'p' && name_buf[4] == 'u' && name_buf[5] == 't' &&
        name_buf[6] == '\0') {
        struct agk_config *cfg = get_config();
        if (!cfg || cfg->active_games == 0)
            return 0;
        __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (is_privileged_actor(actor_tgid, cfg))
            return 0;

        __u32 enforce = cfg->enforce_input_block ? 1 : 0;
        emit_event(AGK_EVT_UINPUT_OPEN, enforce, 0, 0, (const char *)dname);
        barrier_var(enforce);
        if (enforce)
            return -EPERM;
        return 0;
    }

    /* Case A2: Direct write open of /dev/input/event* (scoped to active game, audit-only by
     * default so libinput/logind/compositors are never broken unless enforce_input_block=1). */
    if (name_buf[0] == 'e' && name_buf[1] == 'v' && name_buf[2] == 'e' &&
        name_buf[3] == 'n' && name_buf[4] == 't') {
        struct agk_config *cfg = get_config();
        if (!cfg || cfg->active_games == 0)
            return 0;
        unsigned int f_flags = BPF_CORE_READ(file, f_flags);
        if ((f_flags & (O_WRONLY | O_RDWR)) != 0) {
            const unsigned char *pdir = BPF_CORE_READ(file, f_path.dentry, d_parent, d_name.name);
            char pbuf[8] = {};
            if (pdir) {
                bpf_probe_read_kernel_str(pbuf, sizeof(pbuf), pdir);
                if (pbuf[0] == 'i' && pbuf[1] == 'n' && pbuf[2] == 'p' &&
                    pbuf[3] == 'u' && pbuf[4] == 't' && pbuf[5] == '\0') {
                    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
                    if (!is_privileged_actor(actor_tgid, cfg)) {
                        __u32 enforce = cfg->enforce_input_block ? 1 : 0;
                        emit_event(AGK_EVT_INPUT_EVDEV_WRITE, enforce, 0, f_flags, (const char *)dname);
                        barrier_var(enforce);
                        if (enforce)
                            return -EPERM;
                        return 0;
                    }
                }
            }
        }
    }

    /* Case B: /proc/<protected_pid>/mem */
    if (name_buf[0] != 'm' || name_buf[1] != 'e' || name_buf[2] != 'm' || name_buf[3] != '\0')
        return 0;

    /* Check if filesystem is procfs (magic 0x9fa0) */
    unsigned long magic = BPF_CORE_READ(file, f_inode, i_sb, s_magic);
    if (magic != 0x9fa0)
        return 0;

    const unsigned char *parent_name = BPF_CORE_READ(file, f_path.dentry, d_parent, d_name.name);
    if (!parent_name)
        return 0;

    char pid_buf[12] = {};
    bpf_probe_read_kernel_str(pid_buf, sizeof(pid_buf), parent_name);
    __u32 target_tgid = parse_proc_pid(pid_buf);
    if (target_tgid == 0 || get_pid_role(target_tgid) == AGK_ROLE_NONE)
        return 0;

    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (actor_tgid == target_tgid)
        return 0;

    struct agk_config *cfg = get_config();
    if (is_privileged_actor(actor_tgid, cfg))
        return 0;

    __u32 enforce = (cfg && cfg->enforce_mode) ? 1 : 0;
    emit_event(AGK_EVT_PROC_MEM_BLOCKED, enforce, target_tgid, 0, (const char *)parent_name);
    barrier_var(enforce);
    if (enforce)
        return -EPERM;
    return 0;
}

/*
 * 4. Stream executable file mappings (PROT_EXEC) inside protected processes to detect
 *    injected shared libraries (.so), /tmp or /dev/shm payloads, or memfd code mappings.
 */
SEC("lsm/mmap_file")
int BPF_PROG(agk_mmap_file, struct file *file, unsigned long reqprot,
             unsigned long prot, unsigned long flags)
{
    if (!(prot & PROT_EXEC))
        return 0;

    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (get_pid_role(actor_tgid) == AGK_ROLE_NONE)
        return 0;

    struct agk_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;

    __builtin_memset(evt, 0, sizeof(*evt));
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->event_type   = AGK_EVT_EXEC_MMAP;
    evt->blocked      = 0;
    evt->actor_pid    = actor_tgid;
    evt->actor_uid    = (__u32)bpf_get_current_uid_gid();
    evt->target_pid   = actor_tgid;
    evt->extra        = (__u32)prot;
    bpf_get_current_comm(&evt->actor_comm, sizeof(evt->actor_comm));

    if (file) {
        /* Pack parent_dir + "/" + filename into evt->detail (64 + 64 split) */
        const unsigned char *pdir = BPF_CORE_READ(file, f_path.dentry, d_parent, d_name.name);
        const unsigned char *fname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
        if (pdir) {
            long n = bpf_probe_read_kernel_str(evt->detail, 60, pdir);
            if (n > 1 && n < 60) {
                __u32 slash_pos = ((__u32)(n - 1)) & 0x3f;
                __u32 next_pos  = (__u32)n;
                barrier_var(next_pos);
                next_pos &= 0x3f;
                evt->detail[slash_pos] = '/';
                if (fname)
                    bpf_probe_read_kernel_str(&evt->detail[next_pos], 60, fname);
            } else if (fname) {
                bpf_probe_read_kernel_str(evt->detail, sizeof(evt->detail), fname);
            }
        } else if (fname) {
            bpf_probe_read_kernel_str(evt->detail, sizeof(evt->detail), fname);
        }
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * 6. Block RW->RX shellcode (anonymous mprotect PROT_EXEC) and live .text / RELRO
 *    unprotect-to-patch (mprotect PROT_WRITE on VM_EXEC or PROT_WRITE|PROT_EXEC)
 *    inside protected game processes.
 */
SEC("lsm/file_mprotect")
int BPF_PROG(agk_file_mprotect, struct vm_area_struct *vma,
             unsigned long reqprot, unsigned long prot)
{
    __u32 actor_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (get_pid_role(actor_tgid) != AGK_ROLE_GAME)
        return 0;

    struct file *vm_file = BPF_CORE_READ(vma, vm_file);
    unsigned long vm_flags = BPF_CORE_READ(vma, vm_flags);

    int is_anon_exec = (!vm_file && (prot & PROT_EXEC));
    int is_wx        = ((prot & PROT_WRITE) && (prot & PROT_EXEC));
    int is_text_w    = ((vm_flags & VM_EXEC) && (prot & PROT_WRITE));

    if (!is_anon_exec && !is_wx && !is_text_w)
        return 0;

    struct agk_config *cfg = get_config();
    /* Always enforce blocking PROT_WRITE on existing VM_EXEC (.text hook unprotect) when
     * enforce_mode=1; only block anonymous RW->RX if enforce_mprotect_anon=1 (safe for Mesa/Proton JITs). */
    __u32 enforce = 0;
    if (cfg && cfg->enforce_mode && is_text_w)
        enforce = 1;
    if (cfg && cfg->enforce_mprotect_anon && (is_anon_exec || is_wx))
        enforce = 1;

    __u32 reason_bits = (is_anon_exec ? 1 : 0) | (is_wx ? 2 : 0) | (is_text_w ? 4 : 0);
    emit_event(AGK_EVT_MPROTECT_EXEC, enforce, actor_tgid, reason_bits, NULL);
    barrier_var(enforce);
    if (enforce)
        return -EPERM;
    return 0;
}

/*
 * 5. Emit process execution telemetry when enabled in config.
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(agk_bprm_check_security, struct linux_binprm *bprm)
{
    struct agk_config *cfg = get_config();
    if (!cfg || !cfg->log_all_exec)
        return 0;

    const char *filename = BPF_CORE_READ(bprm, filename);
    emit_event(AGK_EVT_EXEC_OBSERVED, 0, 0, 0, filename);
    return 0;
}
