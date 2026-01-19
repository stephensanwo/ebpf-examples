// HTTP Session Tracer - eBPF Kernel Program
// Based on Datadog's eBPF HTTP monitoring tutorial
// Captures actual HTTP payload data

#include <linux/sched.h>

// Maximum message size for HTTP payload capture (reduced for stack limit)
#define MAX_MSG_SIZE 128

// HTTP data event with payload
struct http_event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 fd;
    u8 direction;  // 0=read, 1=write, 2=connect, 3=close
    u32 size;
    char data[MAX_MSG_SIZE];
};

// Simple map to track HTTP connections
BPF_HASH(http_connections, u64, u8, 1024);  // pid_fd -> is_http

// Maps to track syscall entry data for payload capture
BPF_HASH(active_read_args, u64, u64);  // pid_tgid -> buffer_ptr
BPF_HASH(active_write_args, u64, u64); // pid_tgid -> buffer_ptr
BPF_HASH(active_recv_args, u64, u64);  // pid_tgid -> buffer_ptr
BPF_HASH(active_send_args, u64, u64);  // pid_tgid -> buffer_ptr

// Maps to track file descriptors
BPF_HASH(read_fd_map, u64, u32);  // pid_tgid -> fd
BPF_HASH(write_fd_map, u64, u32); // pid_tgid -> fd
BPF_HASH(recv_fd_map, u64, u32);  // pid_tgid -> fd
BPF_HASH(send_fd_map, u64, u32);  // pid_tgid -> fd

// Perf event output
BPF_PERF_OUTPUT(http_events);

// Check if data looks like HTTP
static inline int is_http_data(const char* buf, int size) {
    if (size < 4) return 0;
    
    // Check for HTTP request methods
    if (buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T' && buf[3] == ' ') return 1;
    if (buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T') return 1;
    if (buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'T' && buf[3] == ' ') return 1;
    
    // Check for HTTP response
    if (buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T' && buf[3] == 'P') return 1;
    
    return 0;
}

// Helper function to send HTTP event
static inline void send_http_event(void* ctx, u32 pid, u32 fd, u8 direction, u32 size, const char* data) {
    struct http_event_t event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.fd = fd;
    event.direction = direction;
    event.size = size;
    
    // Use verifier's suggested approach for bounds checking
    if (data && size > 0) {
        // Ensure size is within bounds using bitwise AND as suggested by verifier
        u32 copy_size = size;
        copy_size &= (MAX_MSG_SIZE - 1); // This ensures copy_size < MAX_MSG_SIZE
        
        // Additional safety check
        if (copy_size > 0 && copy_size < MAX_MSG_SIZE) {
            bpf_probe_read_user(event.data, copy_size, data);
            
            // Only send if it looks like HTTP
            if (is_http_data(event.data, copy_size)) {
                http_events.perf_submit(ctx, &event, sizeof(event));
            }
        }
    }
}

// Track read syscall entry
TRACEPOINT_PROBE(syscalls, sys_enter_read) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 fd = args->fd;
    u64 buf_ptr = (u64)args->buf;
    
    if (fd > 2) {  // Skip stdin/stdout/stderr
        active_read_args.update(&pid_tgid, &buf_ptr);
        read_fd_map.update(&pid_tgid, &fd);
    }
    
    return 0;
}

// Monitor read syscall exit with payload capture
TRACEPOINT_PROBE(syscalls, sys_exit_read) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    s64 size = args->ret;
    
    if (size <= 0) {
        active_read_args.delete(&pid_tgid);
        read_fd_map.delete(&pid_tgid);
        return 0;
    }
    
    u64* buf_ptr = active_read_args.lookup(&pid_tgid);
    u32* fd_ptr = read_fd_map.lookup(&pid_tgid);
    
    if (buf_ptr && fd_ptr && size > 0) {
        // Only proceed with positive sizes
        u32 bounded_size = (u32)size;
        if (bounded_size <= MAX_MSG_SIZE) {
            send_http_event(args, pid, *fd_ptr, 0, bounded_size, (const char*)*buf_ptr);
        }
    }
    
    active_read_args.delete(&pid_tgid);
    read_fd_map.delete(&pid_tgid);
    return 0;
}

// Track write syscall entry
TRACEPOINT_PROBE(syscalls, sys_enter_write) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 fd = args->fd;
    u64 buf_ptr = (u64)args->buf;
    
    if (fd > 2) {  // Skip stdin/stdout/stderr
        active_write_args.update(&pid_tgid, &buf_ptr);
        write_fd_map.update(&pid_tgid, &fd);
    }
    
    return 0;
}

// Monitor write syscall exit with payload capture
TRACEPOINT_PROBE(syscalls, sys_exit_write) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    s64 size = args->ret;
    
    if (size <= 0) {
        active_write_args.delete(&pid_tgid);
        write_fd_map.delete(&pid_tgid);
        return 0;
    }
    
    u64* buf_ptr = active_write_args.lookup(&pid_tgid);
    u32* fd_ptr = write_fd_map.lookup(&pid_tgid);
    
    if (buf_ptr && fd_ptr && size > 0) {
        // Only proceed with positive sizes
        u32 bounded_size = (u32)size;
        if (bounded_size <= MAX_MSG_SIZE) {
            send_http_event(args, pid, *fd_ptr, 1, bounded_size, (const char*)*buf_ptr);
        }
    }
    
    active_write_args.delete(&pid_tgid);
    write_fd_map.delete(&pid_tgid);
    return 0;
}

// Track recvfrom syscall entry
TRACEPOINT_PROBE(syscalls, sys_enter_recvfrom) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 fd = args->fd;
    u64 buf_ptr = (u64)args->ubuf;
    
    if (fd > 2) {
        active_recv_args.update(&pid_tgid, &buf_ptr);
        recv_fd_map.update(&pid_tgid, &fd);
    }
    
    return 0;
}

// Monitor recvfrom syscall exit
TRACEPOINT_PROBE(syscalls, sys_exit_recvfrom) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    s64 size = args->ret;
    
    if (size <= 0) {
        active_recv_args.delete(&pid_tgid);
        recv_fd_map.delete(&pid_tgid);
        return 0;
    }
    
    u64* buf_ptr = active_recv_args.lookup(&pid_tgid);
    u32* fd_ptr = recv_fd_map.lookup(&pid_tgid);
    
    if (buf_ptr && fd_ptr && size > 0) {
        // Only proceed with positive sizes
        u32 bounded_size = (u32)size;
        if (bounded_size <= MAX_MSG_SIZE) {
            send_http_event(args, pid, *fd_ptr, 0, bounded_size, (const char*)*buf_ptr);
        }
    }
    
    active_recv_args.delete(&pid_tgid);
    recv_fd_map.delete(&pid_tgid);
    return 0;
}

// Track sendto syscall entry
TRACEPOINT_PROBE(syscalls, sys_enter_sendto) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 fd = args->fd;
    u64 buf_ptr = (u64)args->buff;
    
    if (fd > 2) {
        active_send_args.update(&pid_tgid, &buf_ptr);
        send_fd_map.update(&pid_tgid, &fd);
    }
    
    return 0;
}

// Monitor sendto syscall exit
TRACEPOINT_PROBE(syscalls, sys_exit_sendto) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    s64 size = args->ret;
    
    if (size <= 0) {
        active_send_args.delete(&pid_tgid);
        send_fd_map.delete(&pid_tgid);
        return 0;
    }
    
    u64* buf_ptr = active_send_args.lookup(&pid_tgid);
    u32* fd_ptr = send_fd_map.lookup(&pid_tgid);
    
    if (buf_ptr && fd_ptr && size > 0) {
        // Only proceed with positive sizes
        u32 bounded_size = (u32)size;
        if (bounded_size <= MAX_MSG_SIZE) {
            send_http_event(args, pid, *fd_ptr, 1, bounded_size, (const char*)*buf_ptr);
        }
    }
    
    active_send_args.delete(&pid_tgid);
    send_fd_map.delete(&pid_tgid);
    return 0;
}

// Monitor accept4 syscalls for new connections
TRACEPOINT_PROBE(syscalls, sys_exit_accept4) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    int fd = args->ret;
    
    if (fd <= 0) return 0;
    
    // Mark this as a potential HTTP connection
    u64 pid_fd = ((u64)pid << 32) | (u32)fd;
    u8 is_http = 1;
    http_connections.update(&pid_fd, &is_http);
    
    // Create connection event using struct initialization
    struct http_event_t event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.fd = fd;
    event.direction = 2; // new connection
    event.size = 0;
    
    http_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

// Monitor close syscalls
TRACEPOINT_PROBE(syscalls, sys_enter_close) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 fd = args->fd;
    
    if (fd <= 2) return 0;
    
    u64 pid_fd = ((u64)pid << 32) | fd;
    
    // Check if this was an HTTP connection
    u8* is_http = http_connections.lookup(&pid_fd);
    if (is_http) {
        // Create close event using struct initialization
        struct http_event_t event = {};
        event.timestamp_ns = bpf_ktime_get_ns();
        event.pid = pid;
        event.fd = fd;
        event.direction = 3; // close
        event.size = 0;
        
        http_events.perf_submit(args, &event, sizeof(event));
        
        // Remove from map
        http_connections.delete(&pid_fd);
    }
    
    return 0;
} 