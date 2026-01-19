#!/usr/bin/env python3
"""
FastAPI HTTP Server for eBPF Testing
Based on the Datadog tutorial's Go server example.
"""

import random
import string
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uvicorn

app = FastAPI()

# Configuration
DEFAULT_PORT = 8080
MAX_PAYLOAD_SIZE = 10 * 1024 * 1024  # 10 MB
LETTER_BYTES = string.ascii_letters + string.digits

class CustomResponse(BaseModel):
    size: int

def rand_string_bytes(n: int) -> str:
    """Generate random string of specified length"""
    return ''.join(random.choice(LETTER_BYTES) for _ in range(n))

@app.post("/customResponse")
async def post_custom_response(custom_resp: CustomResponse):
    """
    Generate HTTP response with configurable payload size.
    Matches the Go server functionality from Datadog tutorial.
    """
    if custom_resp.size > MAX_PAYLOAD_SIZE:
        raise HTTPException(
            status_code=400, 
            detail=f"Requested size {custom_resp.size} is bigger than max allowed {MAX_PAYLOAD_SIZE}"
        )
    
    # Generate random payload of requested size
    answer = rand_string_bytes(custom_resp.size)
    
    return {"answer": answer}

@app.get("/health")
async def health_check():
    """Simple health check endpoint"""
    return {"status": "healthy", "service": "ebpf-test-server"}

@app.get("/")
async def root():
    """Root endpoint with usage instructions"""
    return {
        "message": "eBPF HTTP Tracer Test Server",
        "usage": "POST /customResponse with {\"size\": N} to generate N-byte response",
        "example": "curl -X POST http://localhost:8080/customResponse -d '{\"size\": 100}'",
        "max_size": MAX_PAYLOAD_SIZE
    }

if __name__ == "__main__":
    print(f"Starting FastAPI server on 0.0.0.0:{DEFAULT_PORT}")
    print("Endpoints:")
    print("  POST /customResponse - Generate custom-sized response")
    print("  GET  /health        - Health check")
    print("  GET  /              - Usage information")
    print()
    print("Test with:")
    print(f"  curl -X POST http://localhost:{DEFAULT_PORT}/customResponse -d '{{\"size\": 100}}'")
    print()
    
    uvicorn.run(
        app, 
        host="0.0.0.0", 
        port=DEFAULT_PORT,
        log_level="info"
    ) 