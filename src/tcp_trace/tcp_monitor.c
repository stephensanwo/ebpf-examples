#include <linux/sched.h>

// eBPF program that monitors connections to Google domains
// Simple function to check if an IP looks like Google
// We'll just check the first two octets for common Google ranges
static inline int is_google_ip_simple(u32 ip) {
    u8 a = ip & 0xFF;
    u8 b = (ip >> 8) & 0xFF;
    
    // Google DNS: 8.8.x.x
    if (a == 8 && b == 8) return 1;
    
    // Google services: 142.250.x.x
    if (a == 142 && b == 250) return 1;
    
    // Google services: 172.217.x.x  
    if (a == 172 && b == 217) return 1;
    
    // Google services: 216.58.x.x
    if (a == 216 && b == 58) return 1;
    
    // Google services: 74.125.x.x
    if (a == 74 && b == 125) return 1;
    
    return 0;
}

// Use a simpler approach - trace connect syscalls and filter in userspace
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    char comm[TASK_COMM_LEN];
    bpf_get_current_comm(&comm, sizeof(comm));
    
    // For now, just log all connect attempts
    // We'll add IP filtering later if needed
    bpf_trace_printk("CONNECT: %s[%d]\\n", comm, pid);
    
    return 0;
}
