// File I/O Blocking Monitor with eBPF
// Monitors file open attempts to protected_file.txt
// Simple detection of file opening at kernel level

#include <linux/sched.h>

// Statistics for file operations
struct file_stats {
    u64 total_file_opens;
    u64 protected_file_attempts;
};

BPF_ARRAY(stats, struct file_stats, 1);

// Event structure for file access alerts
struct file_access_event {
    u64 timestamp;
    u32 pid;
    char comm[16];          // Process name
    char filename[64];      // File being accessed
};

BPF_PERF_OUTPUT(file_events);

// Helper function to check if filename contains "protected_file.txt"
static inline int is_protected_file(char *filename) {
    // Simple pattern matching for "protected_file.txt"
    char target[] = "protected_file.txt";
    int target_len = 18; // length of "protected_file.txt"
    
    // Check if filename contains the target string
    for (int i = 0; i < 64 - target_len; i++) {
        int match = 1;
        for (int j = 0; j < target_len; j++) {
            if (filename[i + j] != target[j]) {
                match = 0;
                break;
            }
        }
        if (match) {
            return 1;
        }
    }
    return 0;
}

// Monitor file open operations only
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    char filename[64];
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 timestamp = bpf_ktime_get_ns();
    
    // Get filename from user space
    bpf_probe_read_user_str(filename, sizeof(filename), 
                           (void *)args->filename);
    
    // Skip empty filenames
    if (filename[0] == '\0') {
        return 0;
    }
    
    // Update statistics
    u32 stats_key = 0;
    struct file_stats *file_stats = stats.lookup(&stats_key);
    if (file_stats) {
        file_stats->total_file_opens++;
        
        if (is_protected_file(filename)) {
            file_stats->protected_file_attempts++;
        }
    }
    
    // Only send events for protected files
    if (is_protected_file(filename)) {
        struct file_access_event event = {};
        event.timestamp = timestamp;
        event.pid = pid;
        
        // Get process name
        bpf_get_current_comm(&event.comm, sizeof(event.comm));
        
        // Copy filename (truncated to fit)
        bpf_probe_read_user_str(event.filename, sizeof(event.filename),
                               (void *)args->filename);
        
        file_events.perf_submit(args, &event, sizeof(event));
    }
    
    return 0;
} 