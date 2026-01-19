#!/usr/bin/env python3
"""
HTTP Session Tracer - Based on Datadog eBPF Tutorial
Captures HTTP traffic and writes structured sessions to file.
"""

import time
import signal
import sys
import os
import json
from datetime import datetime
from bcc import BPF

class HTTPSession:
    def __init__(self, pid, fd, timestamp):
        self.pid = pid
        self.fd = fd
        self.start_time = timestamp
        self.request_data = b""
        self.response_data = b""
        self.request_complete = False
        self.response_complete = False
        self.closed = False
        
    def add_request_data(self, data):
        self.request_data += data
        # Simple check for complete request
        if b"\r\n\r\n" in self.request_data:
            self.request_complete = True
            
    def add_response_data(self, data):
        self.response_data += data
        # Simple check for complete response
        if b"\r\n\r\n" in self.response_data:
            self.response_complete = True
            
    def is_complete(self):
        return self.request_complete and self.response_complete
        
    def to_json(self):
        try:
            request_str = self.request_data.decode('utf-8', errors='ignore')
            response_str = self.response_data.decode('utf-8', errors='ignore')
        except:
            request_str = str(self.request_data)
            response_str = str(self.response_data)
            
        return {
            "timestamp": self.start_time,
            "pid": self.pid,
            "fd": self.fd,
            "request": {
                "size": len(self.request_data),
                "data": request_str
            },
            "response": {
                "size": len(self.response_data), 
                "data": response_str
            },
            "complete": self.is_complete()
        }

class HTTPTracer:
    def __init__(self):
        self.running = True
        self.bpf = None
        self.sessions = {}  # pid_fd -> HTTPSession
        self.completed_sessions = []
        self.output_file = "http_sessions.json"
        
    def load_ebpf_program(self):
        """Load eBPF HTTP monitoring program"""
        script_dir = os.path.dirname(os.path.abspath(__file__))
        c_file_path = os.path.join(script_dir, "http_monitor.c")
        
        try:
            with open(c_file_path, 'r') as f:
                bpf_source = f.read()
            
            print("[INFO] Loading eBPF HTTP session tracer...")
            self.bpf = BPF(text=bpf_source)
            print("[INFO] eBPF program loaded successfully!")
            return True
            
        except Exception as e:
            print(f"[ERROR] Failed to load eBPF program: {e}")
            return False
    
    def get_timestamp_str(self):
        """Get current timestamp string"""
        return datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    
    def handle_http_event(self, cpu, data, size):
        """Handle HTTP events from eBPF"""
        event = self.bpf["http_events"].event(data)
        
        timestamp_str = self.get_timestamp_str()
        session_key = f"{event.pid}_{event.fd}"
        
        if event.direction == 2:  # New connection
            session = HTTPSession(event.pid, event.fd, timestamp_str)
            self.sessions[session_key] = session
            print(f"[{timestamp_str}] 🔗 NEW HTTP CONNECTION: PID={event.pid} FD={event.fd}")
            
        elif event.direction == 3:  # Close connection
            session = self.sessions.get(session_key)
            if session:
                session.closed = True
                if session.request_data or session.response_data:
                    self.complete_session(session)
                del self.sessions[session_key]
                print(f"[{timestamp_str}] 💔 CLOSE HTTP CONNECTION: PID={event.pid} FD={event.fd}")
                
        elif event.direction == 1:  # Write (HTTP request)
            session = self.sessions.get(session_key)
            if session and event.size > 0:
                payload = event.data[:event.size]
                session.add_request_data(payload)
                
                try:
                    payload_str = payload.decode('utf-8', errors='ignore').strip()
                    print(f"[{timestamp_str}] 📤 HTTP REQUEST: PID={event.pid} FD={event.fd} Size={event.size}")
                    print(f"    {repr(payload_str[:100])}")
                except:
                    print(f"[{timestamp_str}] 📤 HTTP REQUEST: PID={event.pid} FD={event.fd} Size={event.size} [binary]")
                
        elif event.direction == 0:  # Read (HTTP response)
            session = self.sessions.get(session_key)
            if session and event.size > 0:
                payload = event.data[:event.size]
                session.add_response_data(payload)
                
                try:
                    payload_str = payload.decode('utf-8', errors='ignore').strip()
                    print(f"[{timestamp_str}] 📥 HTTP RESPONSE: PID={event.pid} FD={event.fd} Size={event.size}")
                    print(f"    {repr(payload_str[:100])}")
                except:
                    print(f"[{timestamp_str}] 📥 HTTP RESPONSE: PID={event.pid} FD={event.fd} Size={event.size} [binary]")
                    
                # Check if session is complete
                if session.is_complete():
                    self.complete_session(session)
    
    def complete_session(self, session):
        """Mark session as complete and write to file"""
        if session in self.completed_sessions:
            return
            
        self.completed_sessions.append(session)
        
        # Write session to JSON file
        session_data = session.to_json()
        
        try:
            # Append to JSON lines file
            with open(self.output_file, 'a') as f:
                f.write(json.dumps(session_data, indent=2) + "\n")
                f.write("=" * 80 + "\n")
                
            print(f"✅ HTTP SESSION SAVED: PID={session.pid} FD={session.fd} -> {self.output_file}")
            
        except Exception as e:
            print(f"❌ Failed to write session: {e}")
    
    def print_summary(self):
        """Print session summary"""
        print(f"\n{'='*60}")
        print("HTTP SESSION TRACER SUMMARY")
        print(f"{'='*60}")
        print(f"Total sessions captured: {len(self.completed_sessions)}")
        print(f"Active sessions: {len(self.sessions)}")
        print(f"Output file: {self.output_file}")
        
        if self.completed_sessions:
            total_request_bytes = sum(len(s.request_data) for s in self.completed_sessions)
            total_response_bytes = sum(len(s.response_data) for s in self.completed_sessions)
            
            print(f"Total HTTP request bytes: {total_request_bytes:,}")
            print(f"Total HTTP response bytes: {total_response_bytes:,}")
            
            print(f"\nCompleted Sessions:")
            for i, session in enumerate(self.completed_sessions, 1):
                req_size = len(session.request_data)
                resp_size = len(session.response_data)
                print(f"  {i}. PID={session.pid} FD={session.fd} | "
                      f"Req: {req_size}B | Resp: {resp_size}B | "
                      f"Complete: {session.is_complete()}")
        
        print(f"\n📄 Full HTTP sessions written to: {self.output_file}")
    
    def signal_handler(self, sig, frame):
        """Handle Ctrl+C"""
        print(f"\n[INFO] Stopping HTTP tracer...")
        self.running = False
    
    def run(self):
        """Main execution"""
        print("=== HTTP SESSION TRACER (Datadog Style) ===")
        print("Captures HTTP request/response pairs and writes to file")
        print("Monitors syscalls: accept4, read, write, close")
        print(f"Output file: {self.output_file}")
        print("")
        
        # Clear output file
        try:
            with open(self.output_file, 'w') as f:
                f.write(f"HTTP Sessions - Started at {self.get_timestamp_str()}\n")
                f.write("=" * 80 + "\n")
        except Exception as e:
            print(f"[WARNING] Could not initialize output file: {e}")
        
        signal.signal(signal.SIGINT, self.signal_handler)
        
        if not self.load_ebpf_program():
            return 1
        
        try:
            # Open perf buffer
            self.bpf["http_events"].open_perf_buffer(self.handle_http_event)
            
            print("[INFO] HTTP tracer started - monitoring HTTP traffic")
            print("[INFO] Generate traffic: curl -X POST http://localhost:8080/customResponse -H 'Content-Type: application/json' -d '{\"size\": 100}'")
            print("[INFO] Press Ctrl+C to stop")
            print("-" * 70)
            
            # Main event loop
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
            # Complete any remaining sessions
            for session in list(self.sessions.values()):
                if session.request_data or session.response_data:
                    self.complete_session(session)
                    
            self.print_summary()
            return 0

def main():
    if os.geteuid() != 0:
        print("[ERROR] This program requires root privileges for eBPF")
        print("Please run with: sudo python3 tracer.py")
        return 1
    
    tracer = HTTPTracer()
    return tracer.run()

if __name__ == "__main__":
    sys.exit(main()) 