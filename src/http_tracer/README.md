# HTTP Session Tracer with eBPF

eBPF-based HTTP session monitoring that captures complete request/response traffic from FastAPI applications running in Lima VM.

## Overview

This implementation follows the Datadog eBPF tutorial, demonstrating how to:
- Hook system calls (`accept4`, `read`, `write`, `close`) to capture HTTP traffic
- Process application-layer data without instrumenting application code
- Monitor complete HTTP sessions with minimal performance overhead
- Run both FastAPI server and eBPF tracer in the same Lima VM environment

## Architecture

```
FastAPI Server (Lima VM) → syscalls → eBPF Hooks → Python Tracer → HTTP Sessions
```

**eBPF Kernel Program** (`http_monitor.c`):
- Hooks `accept4` for connection tracking
- Hooks `read/write` for HTTP payload capture
- Filters and processes HTTP traffic in kernel space

**Python Tracer** (`tracer.py`):
- Loads eBPF program and handles events
- Reconstructs HTTP sessions from syscall data
- Displays complete request/response pairs

**FastAPI Server** (`server.py`):
- Test HTTP server with configurable response sizes
- Runs directly in Lima VM with all eBPF capabilities

## Quick Start

```bash
# Terminal 1: Start FastAPI server in Lima VM
make run-http-server

# Terminal 2: Start eBPF tracer in Lima VM
make run-http-tracer

# Terminal 3: Generate traffic from within VM
make shell
curl -X POST http://localhost:8080/customResponse -d '{"size": 100}'
```

## Files

- `http_monitor.c` - eBPF kernel program (syscall hooks)
- `tracer.py` - Python userspace program (BCC framework)
- `server.py` - FastAPI test server
- `requirements.txt` - Python dependencies (auto-installed in VM)

## Expected Output

```
=== HTTP SESSION TRACER ===
[12:34:56] 🔗 New connection: PID=1234 FD=7 Client=127.0.0.1:45678

============================================================
[12:34:56] HTTP Session Complete
Connection: PID=1234 FD=7 Client=127.0.0.1:45678
Duration: 0.023s | Total: 412 bytes
============================================================

📤 HTTP Request (175 bytes):
----------------------------------------
POST /customResponse HTTP/1.1
Host: localhost:8080
Content-Type: application/json
{"size": 100}

📥 HTTP Response (237 bytes):
----------------------------------------
HTTP/1.1 200 OK
Content-Type: application/json
{"answer": "random_string_here..."}

[12:34:56] 💔 Connection closed: PID=1234 FD=7 (412 bytes)
```

## Technical Details

- **Syscall Hooking**: Uses eBPF kprobes for `accept4`, `read`, `write`, `close`
- **HTTP Detection**: Identifies HTTP traffic by analyzing payload patterns
- **Session Reconstruction**: Links syscalls by PID/FD to build complete sessions
- **Lima VM**: All components run in same Linux kernel space for full eBPF access

## Why Lima Instead of Docker?

- **Direct Kernel Access**: eBPF needs to attach to the actual kernel running the target application
- **Simplified Setup**: No container networking or privilege complications
- **Better Performance**: No virtualization overhead between components
- **Mac Compatibility**: Works perfectly on Mac M1/M2 with Lima's ARM64 support 