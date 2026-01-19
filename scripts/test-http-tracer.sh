#!/bin/bash

# HTTP Session Tracer Test Script
# Generates various HTTP requests to test eBPF session monitoring
# Run this while the HTTP tracer is active in another terminal

echo "=== HTTP SESSION TRACER TEST SCRIPT ==="
echo "This script generates HTTP traffic to test eBPF monitoring"
echo "Make sure the HTTP tracer is running in another terminal!"
echo ""

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test function
run_test() {
    local test_name="$1"
    local command="$2"
    
    echo -e "${BLUE}TEST:${NC} $test_name"
    echo -e "${YELLOW}CMD:${NC} $command"
    
    # Run the command
    if eval "$command" 2>/dev/null; then
        echo -e "${GREEN}✓ Request completed${NC}"
    else
        echo -e "✗ Request failed"
    fi
    echo ""
    sleep 2
}

echo "Starting HTTP session tests..."
echo "Watch the HTTP tracer terminal for captured sessions!"
echo ""

# Test 1: Small response
run_test "Small Response (100 bytes)" \
         "curl -s -X POST http://localhost:8080/customResponse -d '{\"size\": 100}'"

# Test 2: Medium response
run_test "Medium Response (1KB)" \
         "curl -s -X POST http://localhost:8080/customResponse -d '{\"size\": 1024}'"

# Test 3: Large response
run_test "Large Response (10KB)" \
         "curl -s -X POST http://localhost:8080/customResponse -d '{\"size\": 10240}'"

# Test 4: Health check endpoint
run_test "Health Check (GET request)" \
         "curl -s http://localhost:8080/health"

# Test 5: Root endpoint
run_test "Root Endpoint (GET request)" \
         "curl -s http://localhost:8080/"

# Test 6: Multiple rapid requests
echo -e "${BLUE}STRESS TEST:${NC} Multiple rapid requests"
echo ""

for i in {1..5}; do
    echo -e "${YELLOW}Request $i/5:${NC} Small payload"
    curl -s -X POST http://localhost:8080/customResponse -d '{"size": 50}' > /dev/null &
    sleep 0.5
done

# Wait for background requests to complete
wait

echo ""
echo -e "${GREEN}All tests completed!${NC}"
echo ""
echo "Expected Results in HTTP Tracer:"
echo "  🔗 Multiple connection events"
echo "  📤📥 Complete HTTP request/response pairs"
echo "  💔 Connection close events"
echo "  📊 Session timing and byte count statistics"
echo ""
echo "Check the HTTP tracer terminal for detailed session capture!" 