#include <linux/sched.h>

// BPF hash map to store syscall counts
BPF_HASH(syscall_count, u64, u64);

// eBPF program that counts system calls
// This demonstrates using BPF maps for data collection
// This program will count all system calls for 10 seconds
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u64 syscall_id = args->id;
    u64 *count;
    u64 one = 1;
    
    // Increment counter for this syscall
    count = syscall_count.lookup_or_try_init(&syscall_id, &one);
    if (count) {
        (*count)++;
    }
    
    return 0;
} 