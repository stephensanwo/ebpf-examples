#!/bin/bash

echo "=== Testing execve() System Call Tracer ==="
echo "This script generates execve() activity for the system call tracer"
echo "Make sure you're running 'sudo python3 /home/lima/ebpf-examples/src/syscall_trace/execve_tracer.py' in another terminal"
echo ""
echo "Executing various commands..."

# Execute different commands to generate execve() calls
echo "✓ Running ls command..."
ls /bin > /dev/null
sleep 1

echo "✓ Running whoami command..."
whoami > /dev/null
sleep 1

echo "✓ Running date command..."
date > /dev/null
sleep 1

echo "✓ Running ps command..."
ps aux > /dev/null
sleep 1

echo "✓ Running uname command..."
uname -a > /dev/null
sleep 1

echo "✓ Running cat command..."
cat /proc/version > /dev/null
sleep 1

echo "✓ Running which command..."
which python3 > /dev/null
sleep 1

echo "✓ Running id command..."
id > /dev/null
sleep 1

echo "✓ Running hostname command..."
hostname > /dev/null
sleep 1

echo "✓ Running uptime command..."
uptime > /dev/null
sleep 1

echo ""
echo "execve() test activity complete!"
echo "Check the tracer output for process execution events" 