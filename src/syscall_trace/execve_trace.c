#include <linux/sched.h>

// eBPF program that traces execve system calls

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    char comm[TASK_COMM_LEN];
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Get the process name
    bpf_get_current_comm(&comm, sizeof(comm));
    
    // Print trace message
    bpf_trace_printk("execve() called: process='%s' pid=%d\\n", comm, pid);
    
    return 0;
} 