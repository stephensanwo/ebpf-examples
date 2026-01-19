#!/usr/bin/env python3
"""
eBPF system call counter.
Collects and displays system call statistics.
"""

from bcc import BPF
import time
import signal
import sys
import os

# Common syscall numbers and names (x86_64)
SYSCALL_NAMES = {
    0: "read", 1: "write", 2: "open", 3: "close", 4: "stat",
    5: "fstat", 9: "mmap", 10: "mprotect", 11: "munmap", 
    12: "brk", 21: "access", 22: "pipe", 32: "dup", 33: "dup2",
    57: "fork", 58: "vfork", 59: "execve", 60: "exit", 61: "wait4",
    72: "fcntl", 78: "getdents", 79: "getcwd", 80: "chdir",
    89: "readlink", 95: "umask", 96: "gettimeofday", 102: "getuid",
    104: "getgid", 107: "geteuid", 108: "getegid", 110: "getppid",
    111: "getpgrp", 186: "gettid", 231: "exit_group", 257: "openat",
    262: "newfstatat", 318: "getrandom"
}

def signal_handler(sig, frame):
    print("\n[INFO] Shutting down counter...")
    sys.exit(0)

def main():
    print("=== eBPF System Call Counter ===")
    print("This program counts system calls for 10 seconds")
    print("Run some commands to see syscall activity\n")
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    try:
        # Get the directory where this script is located
        script_dir = os.path.dirname(os.path.abspath(__file__))
        c_file_path = os.path.join(script_dir, "syscall_count.c")
        
        # Read the eBPF C code from file
        with open(c_file_path, 'r') as f:
            bpf_source = f.read()
        
        print(f"[INFO] Loading eBPF program from: {c_file_path}")
        
        # Compile and load the eBPF program
        b = BPF(text=bpf_source)
        
        print("[INFO] eBPF program loaded successfully!")
        print("[INFO] Collecting syscall data for 10 seconds...")
        
        # Run for 10 seconds
        time.sleep(10)
        
        # Get syscall counts from the BPF map
        syscall_count = b["syscall_count"]
        
        print("\n" + "=" * 50)
        print("System Call Summary")
        print("=" * 50)
        print(f"{'Syscall':<20} {'Count':<10}")
        print("-" * 30)
        
        total_calls = 0
        syscall_data = []
        
        for k, v in syscall_count.items():
            syscall_id = k.value
            count = v.value
            total_calls += count
            
            # Get syscall name if we know it
            name = SYSCALL_NAMES.get(syscall_id, f"syscall_{syscall_id}")
            syscall_data.append((name, count))
        
        # Sort by count (descending)
        syscall_data.sort(key=lambda x: x[1], reverse=True)
        
        # Display results
        for name, count in syscall_data:
            print(f"{name:<20} {count:<10}")
        
        print("-" * 30)
        print(f"{'Total':<20} {total_calls:<10}")
        print(f"\n[INFO] Captured {len(syscall_data)} unique system calls")
        
    except FileNotFoundError:
        print(f"[ERROR] Could not find syscall_count.c in {script_dir}")
        print("Make sure syscall_count.c is in the same directory as this script")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to load eBPF program: {e}")
        print("Make sure you're running this with root privileges inside the Lima VM")
        sys.exit(1)

if __name__ == "__main__":
    main() 