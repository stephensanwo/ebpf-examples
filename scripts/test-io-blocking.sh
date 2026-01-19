#!/bin/bash

# File I/O Blocking Test Script
# Tests the eBPF file monitoring system by attempting various file operations
# Run this in one terminal while the io_monitor.py is running in another

echo "=== FILE I/O BLOCKING TEST SCRIPT ==="
echo "This script will attempt various file operations to test eBPF monitoring"
echo "Make sure the I/O monitor is running in another terminal!"
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test function
run_test() {
    local test_name="$1"
    local command="$2"
    local expected="$3"
    
    echo -e "${BLUE}TEST:${NC} $test_name"
    echo -e "${YELLOW}CMD:${NC} $command"
    
    # Run the command and capture result
    if eval "$command" 2>/dev/null; then
        echo -e "${GREEN}RESULT:${NC} Command executed (should trigger monitoring)"
    else
        echo -e "${RED}RESULT:${NC} Command failed (expected for protected files)"
    fi
    echo ""
    sleep 2
}

echo "Starting file operation tests..."
echo "Watch the I/O monitor terminal for security alerts!"
echo ""

# Test 1: Try to read the protected file
run_test "Read Protected File" \
         "cat /home/lima/ebpf-examples/scripts/protected_file.txt" \
         "Should trigger SECURITY ALERT"

# Test 2: Try to copy the protected file
run_test "Copy Protected File" \
         "cp /home/lima/ebpf-examples/scripts/protected_file.txt /tmp/copied_protected.txt" \
         "Should trigger SECURITY ALERT"

# Test 3: Normal file operations (should NOT trigger alerts)
echo -e "${BLUE}CONTROL TESTS:${NC} Normal file operations (should NOT trigger alerts)"
echo ""

run_test "Create Normal File" \
         "echo 'normal data' > /tmp/normal_file.txt" \
         "Should NOT trigger alert"

run_test "Read Normal File" \
         "cat /tmp/normal_file.txt" \
         "Should NOT trigger alert"

echo ""
echo -e "${GREEN}All tests completed!${NC}"
echo ""

# Cleanup
echo "Cleaning up test files..."
rm -f /tmp/copied_protected.txt /tmp/my_secret_file.txt /tmp/normal_file.txt

echo -e "${GREEN}Test script completed!${NC}"
echo "Check the I/O monitor terminal for the security report." 