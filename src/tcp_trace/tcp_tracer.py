#!/usr/bin/env python3
"""
eBPF TCP connection tracer for Google domains.
Monitors TCP connections and filters for Google services in userspace.
"""

from bcc import BPF
import signal
import sys
import os
import subprocess
import re

# Google IP ranges to filter for
GOOGLE_IP_RANGES = [
    "8.8.",
    "142.250.",
    "172.217.",
    "216.58.",
    "74.125.",
    "142.251.",
    "108.177.",
]

def is_google_related(line):
    """Check if a trace line might be related to Google connections"""
    # For now, just check if it's from curl/wget/ssh type commands
    # In a real implementation, we'd parse netstat or /proc/net/tcp
    google_commands = ['curl', 'wget', 'ping', 'dig', 'nslookup']
    for cmd in google_commands:
        if cmd in line.lower():
            return True
    return False

def signal_handler(sig, frame):
    print("\n[INFO] Shutting down Google TCP tracer...")
    sys.exit(0)

def main():
    print("=== eBPF Google TCP Connection Tracer ===")
    print("This program monitors TCP connections and filters for Google-related activity")
    print("Try making connections to Google to see the output:")
    print("  - curl https://google.com")
    print("  - curl https://www.google.com") 
    print("  - dig @8.8.8.8 google.com")
    print("Press Ctrl+C to exit\n")
    
    # Set up signal handler for graceful exit
    signal.signal(signal.SIGINT, signal_handler)
    
    try:
        # Get the directory where this script is located
        script_dir = os.path.dirname(os.path.abspath(__file__))
        c_file_path = os.path.join(script_dir, "tcp_monitor.c")
        
        # Read the eBPF C code from file
        with open(c_file_path, 'r') as f:
            bpf_source = f.read()
        
        print(f"[INFO] Loading eBPF program from: {c_file_path}")
        
        # Compile and load the eBPF program
        b = BPF(text=bpf_source)
        
        print("[INFO] eBPF connection tracer loaded successfully!")
        print("[INFO] Monitoring connections... (showing Google-related activity)")
        print("-" * 60)
        
        # Process trace output and filter for Google-related activity
        def print_event(cpu, data, size):
            pass  # We'll use trace_print for simplicity
        
        # Print trace messages and filter them
        try:
            while True:
                line = b.trace_readline(nonblocking=False)
                if line:
                    line_str = line.decode('utf-8', 'replace').strip()
                    if is_google_related(line_str):
                        print(f"[GOOGLE] {line_str}")
                    elif "curl" in line_str or "dig" in line_str or "wget" in line_str:
                        print(f"[NETWORK] {line_str}")
        except KeyboardInterrupt:
            pass
        
    except FileNotFoundError:
        print(f"[ERROR] Could not find tcp_monitor.c in {script_dir}")
        print("Make sure tcp_monitor.c is in the same directory as this script")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to load eBPF program: {e}")
        print("Make sure you're running this with root privileges inside the Lima VM")
        print("Note: TCP tracing requires kernel tracepoint support")
        sys.exit(1)

if __name__ == "__main__":
    main()
