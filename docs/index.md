# ZeroTrustZone (ZTZ) Documentation

Welcome to the ZeroTrustZone documentation. ZeroTrustZone (ZTZ) is an offline-first cryptographic pre-flight firewall for local AI weights and context payloads.

## Table of Contents
1. [Architecture Overview](architecture.md)
2. [CLI Reference](cli_reference.md)

## Core Concepts

ZTZ gates AI execution flows to verify that:
- **Model Weights** (`.gguf`, `.safetensors`, `.bin`) carry a valid signature from a trusted key before `ztz run` pins and launches them, or before `ztz proxy` forwards a request for backend-reported layers (note: signature verification attests provenance and integrity, not that signed content is inherently safe).
- **Context Payloads** (prompts) are scrubbed of secrets, API keys, and sensitive data *before* they are sent to the execution environment.

It operates entirely offline with an instantaneous machine-bound SQLite cache to ensure sub-millisecond overhead after the initial stream verification.

## Quick Start
```bash
# 1. Initialize environment and root authority keys (1-step setup)
ztz init

# 2. Check system diagnostics and running AI daemons
ztz doctor

# 3. Discover and attest local Ollama models in 1 click
ztz models list
ztz models sign llama3.2

# 4. Run llama.cpp or protect Ollama via reverse proxy
ztz run --llama-bin ./llama-cli -m models/model.gguf
ztz proxy --port 11434 --upstream-port 11435
```
