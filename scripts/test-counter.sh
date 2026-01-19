#!/bin/bash

echo "=== Testing System Call Counter ==="
echo "This script generates diverse syscall activity for the system call counter"
echo "Make sure you're running 'sudo python3 /home/lima/ebpf-examples/src/syscall_counter/counter.py' in another terminal"
echo ""
echo "Performing file operations..."

# Generate various types of system calls
echo "✓ Directory listing..."
ls -la /tmp > /dev/null
sleep 0.5

echo "✓ File search..."
find /usr -name "*.so" -type f 2>/dev/null | head -10 > /dev/null
sleep 0.5

echo "✓ Reading /proc files..."
cat /proc/meminfo > /dev/null
sleep 0.5

echo "✓ File create/delete..."
echo "test data" > /tmp/test.txt
rm /tmp/test.txt
sleep 0.5

echo "✓ File copy/remove..."
cp /etc/passwd /tmp/passwd.bak
rm /tmp/passwd.bak
sleep 0.5

echo "✓ Process listing with pipe..."
ps aux | grep python > /dev/null
sleep 0.5

echo "✓ File stat operations..."
stat /etc/hosts > /dev/null
sleep 0.5

echo "✓ Disk usage check..."
df -h > /dev/null
sleep 0.5

echo "✓ Memory usage check..."
free -h > /dev/null
sleep 0.5

echo "✓ Network interface check..."
ip addr show > /dev/null 2>&1 || ifconfig > /dev/null 2>&1
sleep 0.5

echo "✓ Reading multiple files..."
cat /proc/cpuinfo > /dev/null
cat /proc/loadavg > /dev/null
cat /etc/os-release > /dev/null
sleep 0.5

echo "✓ Directory operations..."
mkdir -p /tmp/test_dir
touch /tmp/test_dir/file1 /tmp/test_dir/file2
ls /tmp/test_dir > /dev/null
rm -rf /tmp/test_dir
sleep 0.5

echo ""
echo "Syscall test activity complete!"
echo "Check the counter output for system call statistics" 