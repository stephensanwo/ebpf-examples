#!/usr/bin/env python3
"""
File I/O Blocking Monitor
Monitors file open attempts to protected_file.txt specifically.
Clean detection of file opening at kernel level.
"""

import time
import signal
import sys
import os
from bcc import BPF
from datetime import datetime

class FileIOMonitor:
    def __init__(self):
        self.running = True
        self.start_time = None
        self.bpf = None
        
        # Event tracking
        self.blocked_attempts = []
        self.process_stats = {}
        
        # Statistics
        self.stats = {
            'protected_attempts': 0,
            'unique_processes': 0
        }
        
    def load_ebpf_program(self):
        """Load eBPF file monitoring program"""
        script_dir = os.path.dirname(os.path.abspath(__file__))
        c_file_path = os.path.join(script_dir, "file_monitor.c")
        
        try:
            with open(c_file_path, 'r') as f:
                bpf_source = f.read()
            
            print("[INFO] Loading eBPF file monitor...")
            self.bpf = BPF(text=bpf_source)
            print("[INFO] eBPF monitor loaded successfully!")
            return True
            
        except Exception as e:
            print(f"[ERROR] Failed to load eBPF program: {e}")
            return False
    
    def get_timestamp_str(self):
        """Get current timestamp as string"""
        return datetime.now().strftime('%H:%M:%S.%f')[:-3]
    
    def file_event_handler(self, cpu, data, size):
        """Handle file access events from eBPF"""
        event = self.bpf["file_events"].event(data)
        
        # Decode strings
        comm = event.comm.decode('utf-8', 'replace')
        filename = event.filename.decode('utf-8', 'replace')
        timestamp_str = self.get_timestamp_str()
        
        # Store event
        event_info = {
            'timestamp': event.timestamp,
            'timestamp_str': timestamp_str,
            'pid': event.pid,
            'comm': comm,
            'filename': filename
        }
        
        self.stats['protected_attempts'] += 1
        
        # Track process statistics
        if comm not in self.process_stats:
            self.process_stats[comm] = {
                'attempts': 0,
                'first_seen': timestamp_str
            }
            self.stats['unique_processes'] += 1
        
        self.process_stats[comm]['attempts'] += 1
        
        # Store blocked attempt
        self.blocked_attempts.append(event_info)
        
        # Print clean security alert
        print(f"🚨 ALERT #{len(self.blocked_attempts)}: {comm} (PID: {event.pid}) opened protected_file.txt at {timestamp_str}")
    
    def get_kernel_statistics(self):
        """Get statistics from kernel BPF maps"""
        try:
            stats_map = self.bpf["stats"]
            kernel_stats = stats_map[0]
            
            return {
                'total_file_opens': kernel_stats.total_file_opens,
                'protected_file_attempts': kernel_stats.protected_file_attempts
            }
        except Exception as e:
            print(f"[WARNING] Could not read kernel statistics: {e}")
            return None
    
    def print_security_report(self):
        """Generate security monitoring report"""
        end_time = time.time()
        duration = end_time - self.start_time
        
        print(f"\n{'='*50}")
        print("PROTECTED FILE MONITORING REPORT")
        print(f"{'='*50}")
        print(f"Duration: {duration:.1f}s | Target: protected_file.txt")
        
        # Get kernel statistics
        kernel_stats = self.get_kernel_statistics()
        
        if kernel_stats:
            print(f"\nKernel Statistics:")
            print(f"  Total file opens: {kernel_stats['total_file_opens']:,}")
            print(f"  Protected file opens: {kernel_stats['protected_file_attempts']:,}")
        
        print(f"\nSecurity Events:")
        print(f"  Alerts generated: {len(self.blocked_attempts):,}")
        print(f"  Processes detected: {self.stats['unique_processes']:,}")
        
        # Show violations
        if self.blocked_attempts:
            print(f"\nUnauthorized Access Attempts:")
            for i, attempt in enumerate(self.blocked_attempts, 1):
                print(f"  {i}. {attempt['timestamp_str']} | {attempt['comm']} (PID: {attempt['pid']})")
        
        # Process summary
        if self.process_stats:
            print(f"\nProcess Summary:")
            for proc, stats in self.process_stats.items():
                print(f"  🚨 {proc}: {stats['attempts']} attempts")
        
        # Final status
        if len(self.blocked_attempts) > 0:
            print(f"\n⚠️  {len(self.blocked_attempts)} unauthorized access attempts detected!")
        else:
            print(f"\n✅ No unauthorized access attempts detected.")
    
    def signal_handler(self, sig, frame):
        """Handle Ctrl+C gracefully"""
        print(f"\n[INFO] Stopping monitor...")
        self.running = False
    
    def run(self):
        """Main execution function"""
        print("=== PROTECTED FILE MONITOR ===")
        print("Monitoring: protected_file.txt")
        print("Detects: File open operations (os.open, fs.open, etc.)")
        print("")
        
        # Set up signal handler
        signal.signal(signal.SIGINT, self.signal_handler)
        
        # Load eBPF program
        if not self.load_ebpf_program():
            return 1
        
        try:
            # Initialize kernel statistics
            stats_map = self.bpf["stats"]
            zero_stats = stats_map.Leaf()
            stats_map[0] = zero_stats
            
            # Start file event processing
            self.bpf["file_events"].open_perf_buffer(self.file_event_handler)
            
            self.start_time = time.time()
            print("[INFO] Monitoring started - watching for file opens")
            print("[INFO] Try: cat /home/lima/ebpf-examples/scripts/protected_file.txt")
            print("[INFO] Press Ctrl+C to stop and see report")
            print("-" * 50)
            
            # Main monitoring loop
            while self.running:
                try:
                    self.bpf.perf_buffer_poll(timeout=100)
                    time.sleep(0.01)
                except KeyboardInterrupt:
                    break
            
        except Exception as e:
            print(f"[ERROR] Runtime error: {e}")
            return 1
        
        finally:
            self.print_security_report()
            return 0

def main():
    if os.geteuid() != 0:
        print("[ERROR] This program requires root privileges for eBPF")
        print("Please run with: sudo python3 io_monitor.py")
        return 1
    
    monitor = FileIOMonitor()
    return monitor.run()

if __name__ == "__main__":
    sys.exit(main()) 