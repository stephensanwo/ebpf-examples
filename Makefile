LIMA_INSTANCE = ebpf-dev
LIMA_CONFIG = ubuntu-lts-ebpf.yaml

.PHONY: help setup start stop shell run-tracer run-counter run-tcp run-io-monitor run-http-server run-http-tracer test-info clean status

help:
	@echo "eBPF Lima Tutorial - Available commands:"
	@echo ""
	@echo "  setup         - Create and start Lima VM for eBPF development"
	@echo "  start         - Start the Lima VM"
	@echo "  stop          - Stop the Lima VM"
	@echo "  shell         - Open shell in Lima VM"
	@echo "  status        - Show Lima VM status"
	@echo "  run-tracer    - Run execve() system call tracer"
	@echo "  run-counter   - Run system call counter"
	@echo "  run-tcp       - Run TCP connection tracer"
	@echo "  run-io-monitor - Run file I/O security monitor (blocks protected files)"
	@echo ""
	@echo "  HTTP Session Tracer:"
	@echo "  run-http-server - Run FastAPI server in Lima VM"
	@echo "  run-http-tracer - Run eBPF HTTP session tracer in Lima VM"
	@echo ""
	@echo "  test-info     - Show how to run tests inside the VM"
	@echo "  clean         - Remove Lima VM instance"
	@echo ""

setup:
	@echo "Creating Lima VM for eBPF development..."
	limactl create --name $(LIMA_INSTANCE) $(LIMA_CONFIG)
	limactl start $(LIMA_INSTANCE)
	@echo ""
	@echo "VM setup complete! Run 'make shell' to access the VM"

start:
	@echo "Starting Lima VM..."
	limactl start $(LIMA_INSTANCE)

stop:
	@echo "Stopping Lima VM..."
	limactl stop $(LIMA_INSTANCE)

shell:
	@echo "Opening shell in Lima VM..."
	limactl shell $(LIMA_INSTANCE)

status:
	@echo "Lima VM Status:"
	limactl list

run-tracer:
	@echo "Running execve() System Call Tracer..."
	@echo "Note: This requires root privileges in the VM"
	limactl shell $(LIMA_INSTANCE) sudo python3 /home/lima/ebpf-examples/src/syscall_trace/execve_tracer.py

run-counter:
	@echo "Running System Call Counter..."
	@echo "Note: This requires root privileges in the VM"
	limactl shell $(LIMA_INSTANCE) sudo python3 /home/lima/ebpf-examples/src/syscall_counter/counter.py

run-tcp:
	@echo "Running TCP Connection Tracer..."
	@echo "Note: This requires root privileges in the VM"
	limactl shell $(LIMA_INSTANCE) sudo python3 /home/lima/ebpf-examples/src/tcp_trace/tcp_tracer.py

run-io-monitor:
	@echo "Running File I/O Security Monitor..."
	@echo "Note: This requires root privileges in the VM"
	@echo "Monitors file access and alerts on protected file access attempts"
	limactl shell $(LIMA_INSTANCE) sudo python3 /home/lima/ebpf-examples/src/io_blocking/io_monitor.py

run-http-server:
	@echo "Running FastAPI HTTP server in Lima VM..."
	@echo "Server will be available at http://localhost:8080"
	@echo "Starting HTTP server (will run in foreground)..."
	limactl shell $(LIMA_INSTANCE) python3 /home/lima/ebpf-examples/src/http_tracer/server.py

run-http-tracer:
	@echo "Running eBPF HTTP Session Tracer..."
	@echo "Note: This requires root privileges and the HTTP server to be running"
	@echo "Make sure to run 'make run-http-server' first"
	limactl shell $(LIMA_INSTANCE) sudo python3 /home/lima/ebpf-examples/src/http_tracer/tracer.py

clean:
	@echo "Removing Lima VM instance..."
	limactl delete $(LIMA_INSTANCE)

# Check if Lima is installed
check-lima:
	@which limactl > /dev/null || (echo "Error: limactl not found. Please install Lima first." && exit 1)
	@echo "Lima version: $$(limactl version)"