#!/usr/bin/env python3
"""
eBPF execve() system call tracer.
Demonstrates loading eBPF C code from a separate file.
"""

from bcc import BPF
import signal
import sys
import os

def signal_handler(sig, frame):
    print("\n[INFO] Shutting down tracer...")
    sys.exit(0)

def main():
    print("=== eBPF execve() System Call Tracer ===")
    print("This program traces execve() system calls")
    print("Press Ctrl+C to exit\n")
    
    # Set up signal handler for graceful exit
    signal.signal(signal.SIGINT, signal_handler)
    
    try:
        # Get the directory where this script is located
        script_dir = os.path.dirname(os.path.abspath(__file__))
        c_file_path = os.path.join(script_dir, "execve_trace.c")
        
        # Read the eBPF C code from file
        with open(c_file_path, 'r') as f:
            bpf_source = f.read()
        
        print(f"[INFO] Loading eBPF program from: {c_file_path}")
        
        # Compile and load the eBPF program
        b = BPF(text=bpf_source)
        
        print("[INFO] eBPF program loaded successfully!")
        print("[INFO] Tracing execve() calls... (Ctrl+C to stop)")
        print("-" * 60)
        
        # Print trace messages in real-time
        b.trace_print()
        
    except FileNotFoundError:
        print(f"[ERROR] Could not find execve_trace.c in {script_dir}")
        print("Make sure execve_trace.c is in the same directory as this script")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to load eBPF program: {e}")
        print("Make sure you're running this with root privileges inside the Lima VM")
        sys.exit(1)

if __name__ == "__main__":
    main() 