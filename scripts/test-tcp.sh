#!/bin/bash

echo "=== Testing TCP Connection Tracer ==="
echo "This script generates TCP connections to Google services for the TCP tracer"
echo "Make sure you're running 'sudo python3 /home/lima/ebpf-examples/src/tcp_trace/tcp_tracer.py' in another terminal"
echo ""
echo "Making requests to various Google endpoints..."

# Make various network connections to Google services
echo "✓ Connecting to google.com..."
curl -s --max-time 5 https://google.com > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Connecting to www.google.com..."
curl -s --max-time 5 https://www.google.com > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Using Google DNS (8.8.8.8)..."
dig @8.8.8.8 google.com > /dev/null 2>&1 && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Connecting to Gmail..."
curl -s --max-time 5 https://mail.google.com > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Connecting to Google Maps..."
curl -s --max-time 5 https://maps.google.com > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Using Google DNS for another lookup..."
nslookup github.com 8.8.8.8 > /dev/null 2>&1 && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Connecting to YouTube..."
curl -s --max-time 5 -I https://youtube.com > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo "✓ Making another Google search connection..."
curl -s --max-time 5 -I https://google.com/search?q=ebpf > /dev/null && echo "  Success!" || echo "  Failed (may still show in tracer)"
sleep 1

echo ""
echo "TCP traffic generation complete!"
echo "Check the TCP tracer output for Google connection details"
echo "Note: Even failed connections will show up in the tracer as connect() attempts" 