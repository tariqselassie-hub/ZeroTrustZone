# ZeroTrustZone (ZTZ) 🛡️

[![CI](https://github.com/tariqselassie-hub/ZeroTrustZone/actions/workflows/ci.yml/badge.svg)](https://github.com/tariqselassie-hub/ZeroTrustZone/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-available-brightgreen.svg)](docs/index.md)

**Offline-First Zero-Trust Cryptographic Pre-Flight Firewall for Local AI Runtimes**

> 📖 **Full documentation is available in the [`docs/` folder](docs/index.md).**

ZTZ gates local LLM execution (`llama.cpp` via `ztz run`, Ollama via `ztz proxy`, and in-process runtimes such as ONNX Runtime, Safetensors or PyTorch via the Python SDK) **before** inference runs. `ztz run` and the Python SDK pin the input files they verify so the bytes loaded match what was attested, while `ztz proxy` verifies the layer files reported by Ollama's `/api/show` before forwarding requests. Cryptographic signatures attest provenance and integrity against your trusted keys—they do not make signed weights or prompts inherently safe.

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║                       ZTZ — PRE-FLIGHT GATEWAY                               ║
║                  Zero-Trust Hardware Attestation Sentinel                    ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

---

## Key Invariants

1. **Pre-Flight Verification**: Runs before `llama.cpp` launches or before `ztz proxy` forwards a request to Ollama. If verification fails, execution or forwarding halts immediately. Signatures prove provenance and integrity from a trusted key, not that signed content is inherently safe.
2. **Anti-TOCTOU File Pinning (`ztz run` & SDK) vs. Backend-Reported Layer Verification (`ztz proxy`)**: `ztz run` and the SDK's `attested` / `@guard` pin every input file *before* verification and hold it until the runtime exits (or the SDK block ends), so the bytes loaded are the bytes attested. By contrast, `ztz proxy` verifies the layer paths reported by Ollama's `/api/show` before forwarding the HTTP request and does not hold OS file pins across Ollama's own file open.
   - **Windows**: mandatory. Files are opened read-share-only, so the OS refuses any other process's attempt to write, rename or delete them. If another process already has a file open for writing, ZTZ aborts instead of verifying.
   - **Linux**: descriptor-bound. Each file is opened once; verification and the runtime both read that open descriptor (`/proc/self/fd/N`), so renaming, deleting or swapping the path after launch has no effect on what gets loaded. Any write to, or swap of, the file between pinning and launch is detected and aborts the launch; writes to the same file after launch are not prevented. An exclusive `flock` held by another process also aborts.
   - **macOS**: advisory shared `flock`, plus the same pre-launch check that the file was not modified or swapped during verification. The runtime still opens the path.
3. **100% Offline Math**: Signature validation only requires asymmetric cryptography (`Ed25519` / `RSA-PSS`) and pre-loaded public keys. Zero telemetry, zero external network queries.
4. **Multi-Gigabyte Streaming Verification**: Computes SHA-256 digests in chunks, enabling instant verification of 50GB+ GGUF weights without exhausting system memory.
5. **Machine-Bound Cache with Anti-Rollback**: First loads stream entirely; subsequent loads hit an SQLite cache whose rows are HMAC-bound to your hardware fingerprint, the exact `.sig` bytes, and the signing authority's public key, reducing 30-second verification times to <50ms. POSIX rows are also bound to change time (ctime), so restoring mtime after a rewrite does not help. Windows uses the NTFS change time; if that query is unavailable, the row stores and verifies a full SHA-256 of the bytes instead of trusting mtime. Replacing a signature, removing a key, or revoking a key invalidates the cached result immediately. The proxy's warm path re-checks the signing key on every hit.

---

## Architectural Workflow

```
   [ Local Weights (.gguf) / Context (.txt) ] ──► [ Detached Signature (.sig) ]
                                                            │
                                                            ▼
                                               ┌─────────────────────────┐
                                               │   ZTZ Pre-Flight        │
                                               │  (Zero RAM/Tensor Alloc)│
                                               └────────────┬────────────┘
                                                            │
                                   ┌─────────────────────────┴─────────────────────────┐
                                   │                                                   │
                               [ Valid ]                                           [ Invalid ]
                                   ▼                                                   ▼
                      ┌─────────────────────────┐                         ╔═════════════════════════╗
                      │ llama.cpp Process Exec  │                         ║  CRITICAL HARD ISOLATION║
                      │  (Memory Allocation OK) │                         ║   Execution Terminated  ║
                      └─────────────────────────┘                         ╚═════════════════════════╝
```

---

## Installation

```bash
# Clone the standalone repository
git clone https://github.com/tariqselassie-hub/ZeroTrustZone.git
cd ZeroTrustZone

# Install locally in editable mode
pip install -e .
```

---

## Quickstart Guide

### 1. Initialize ZeroTrustZone (1-Step Setup)
```bash
ztz init
```
Automatically provisions your root authority keypair (`authority_priv.pem` and `authority_pub.pem`) and installs the global trust store in `~/.ztz/keys`. ZTZ now works seamlessly across any folder. Re-running `ztz init` never replaces an existing private key (that takes `--force`); if only `authority_pub.pem` is missing, it is rebuilt from the private key.

> **Trust roots:** by default ZTZ trusts public keys only from `~/.ztz/keys`, `~/.zerotrustzone/keys` and `~/.ztz/trusted_keys`. A `./keys` folder in the current directory is **not** trusted automatically (a downloaded model folder could ship its own key). Opt in per command with `--trust-store ./keys`, or globally with `ZTZ_TRUST_LOCAL=1`. Every distinct key in those folders is trusted, even when two share a file name (the later one is listed as e.g. `authority#1a2b3c4d`).

### 2. Verify System Health & Runtime Diagnostics
```bash
ztz doctor
```
Audits your cryptography engine, loaded keys, cache health, the Ollama models directory in use, and whether the ZTZ proxy actually covers the Ollama port. A `BYPASS_RISK` verdict means something other than ZTZ also answers on that port (on `127.0.0.1` or `::1`), so clients can reach Ollama unchecked. With the proxy running, the Ollama line reports the backend on the proxy's upstream port (e.g. `OFFLINE :11435`); an offline backend is normal if you start Ollama only when you need it, and does not change the verdict.

### 3. Discover & Sign Local Ollama Models in 1 Step
```bash
# View all installed models and their attestation status
ztz models list

# Automatically resolve and sign an Ollama model tag (a bare name means ':latest', as in Ollama)
ztz models sign llama3.2

# Verify all attested layers of an Ollama model tag
ztz models verify llama3.2

# Structural container inspection for bytecode / pickle / SSTI / external-data risks
ztz models inspect llama3.2
```

`ztz models sign` signs every layer Ollama loads for that tag: the weights plus any vision projector or adapter layer. Model names follow Ollama's: `llama3` is the official library model, while namespaced (`someuser/llama3:latest`) and Hugging Face (`hf.co/org/repo:Q4_K_M`) models keep their prefix, so two models sharing a short name are never confused. The models directory comes from `OLLAMA_MODELS`, else the Ollama desktop app's own *models location* setting (Windows), else `~/.ollama/models`.

### 4. Verify Any File or Model Offline
```bash
ztz verify models/qwen2.5-7b-instruct-q4_k_m.gguf
```

### 5. Start the Zero-Trust Reverse Proxy
To protect Ollama clients such as Open WebUI or Cursor without changing their config, launch the ZTZ Interceptor on the default Ollama port:
```bash
ztz proxy --port 11434 --upstream-port 11435
```
ZTZ intercepts every request that would load a model (`/api/generate`, `/api/chat`, `/api/embed`, the OpenAI-compatible `/v1/*` routes, and any other POST naming a `model`; only management calls such as `/api/pull` or `/api/show` pass untouched). For each, it asks Ollama's `/api/show` which files that model loads (weights, vision projector, LoRA adapters) and verifies every reported layer before forwarding—unlike `ztz run`, the proxy relies on the backend's `/api/show` report and does not pin files across Ollama's own open, and a valid signature proves provenance/integrity rather than making signed content inherently safe. It fails closed: an unknown model, an unreachable backend, or a model with no local files (cloud models) is refused. Prompts, `/api/generate` system prompts, `suffix` parameters, and chat messages (including the text parts of multimodal OpenAI-style content lists; images and tool calls are passed through untouched) are scrubbed of secrets on the way through, and each request carries `X-ZTZ-Enclave-Seal` / `X-ZTZ-Enclave-Status` headers (plus `X-ZTZ-Digest` for `prompt` requests) describing its attestation seal.

To keep the proxy running in the background, install it as a per-user service (systemd user unit on Linux, launchd agent on macOS, hidden logon task on Windows; no admin rights needed). Then move Ollama to the upstream port, e.g. `OLLAMA_HOST=127.0.0.1:11435`:
```bash
ztz service install            # add --dry-run to preview, --no-start to install without starting
ztz service status
ztz service uninstall
```
Service output goes to `~/.ztz/logs/proxy.log`. The proxy can stay up while Ollama is off: requests then get a `502` naming the upstream address to start Ollama on, and `GET /__ztz__/health` is answered by the proxy itself (`{"status": "ok", "upstream_port": 11435}`).

The proxy refuses to start if anything else already listens on its port at `127.0.0.1` or `::1`: clients reaching that address would skip ZTZ entirely. The usual cause is Ollama's **Expose Ollama to the network** setting, which forces Ollama onto port 11434 on all addresses and overrides `OLLAMA_HOST`; turn it off. Clients that talk to Ollama's own port directly (including the Ollama desktop app's chat window) are not covered.

The proxy speaks the Ollama API only; LM Studio is not supported as a backend.

### 6. Run `llama.cpp` or `RustyLlama` under Pre-Flight Protection
```bash
ztz run --llama-bin ./llama-cli -m models/qwen2.5-7b-instruct-q4_k_m.gguf -f prompt.txt --ctx-size 4096
ztz run --llama-bin C:\Users\zoddj\rustyllama\target\release\rusty_llama.exe run models/gemma-4-E2B-it-Q8_0.gguf --tokenizer models/gemma-tokenizer.json
```
If any input file lacks a valid `.sig` or has been tampered with by even a single bit, ZTZ terminates the process with a critical lockdown banner before `llama-cli` starts.

Every file llama.cpp would load is attested, not just `-m`/`-f`: LoRA adapters (`--lora`, `--lora-scaled`), draft/vocoder models (`-md`, `-mv`, `--draft-file`), multimodal projectors (`--mmproj`), control vectors, and context/cache files (`--in-file`, `--system-prompt-file`, `--grammar-file`, `--json-schema-file`, `--chat-template-file`, `--lookup-cache-file`, `--cfg-negative-prompt-file`, `-bf`). Flags that download weights at runtime (`-hf`, `-hff`, `-mu`, `--docker-repo`, `--mmproj-url`, …) are refused outright. All other arguments, including `--help`, are passed straight to the llama binary. llama.cpp also reads flags from `LLAMA_ARG_*` environment variables; any that could name a file or a download (`LLAMA_ARG_MODEL`, `LLAMA_ARG_HF_REPO`, `LLAMA_ARG_MMPROJ`, `LLAMA_ARG_IN_FILE`, `LLAMA_ARG_LOOKUP_CACHE_FILE`, …) make `ztz run` refuse to launch, since such files would never be attested. Pass them as flags instead.

Split GGUF models are covered too: for `-m model-00001-of-00003.gguf`, every shard llama.cpp would load (`-00002-of-00003`, `-00003-of-00003`) must be present and carry its own valid `.sig` (sign each shard with `ztz sign`), and all of them are pinned. On Linux, llama.cpp reaches the shards through a private directory of shard-named symlinks to the pinned descriptors; ZTZ re-checks those links just before launch, but a process running as the same user could still swap them in the moment before llama.cpp opens the shards.

### 7. Pre-Flight Context Scanning & Secret Scrubbing
Neutralize credentials before feeding prompts into inference engines. Built-in rules cover PEM private keys (RSA, EC, DSA, OpenSSH, PGP), OpenAI and Anthropic API keys (including long `sk-proj-` / `sk-ant-api03-` keys, always masked in full), GitHub tokens, AWS access key IDs, Google API keys, Slack tokens, JWTs, database URIs with embedded credentials, and quoted `password=`/`api_key=`-style assignments. You can add custom regex rules via `~/.ztz/shield_rules.json` (or `ZTZ_SHIELD_RULES`), and block requests on any leak with `ZTZ_STRICT_SHIELD=1` or `ztz proxy --strict-shield`:
```bash
ztz context-scan "Deploy with AWS key AKIAIOSFODNN7EXAMPLE" --out sanitized_prompt.txt
cat confidential_prompt.txt | ztz context-scan - --json
```

### 8. Manage the Instant Attestation Cache
ZTZ maintains a hardware-bound SQLite cache with Windows NTFS FileIndex and POSIX inode stability to make warm loads instantaneous (<50ms). On POSIX a row is also bound to the file's change time (ctime), so rewriting a file in place and restoring its mtime still forces a full re-hash. On Windows the row is bound to the NTFS change time; if that API is unavailable, ZTZ stores a full SHA-256 of the bytes and verifies it instead of trusting mtime. To manually purge it:
```bash
ztz cache clear
```

### 9. Revocation and Trust Rotation
Revoke a compromised or retired authority immediately:
```bash
ztz keygen                 # if you need a new authority; prints its Key ID
ztz revoke <key-id>
```
`ztz keygen` prints the key ID to revoke. Revocation appends to `~/.ztz/revoked.txt` (or the file in `ZTZ_REVOCATION_FILE`) and takes effect without restarting the proxy or SDK: the trust store reloads per request, the proxy's warm model cache re-checks the signing key on every hit, and cache rows bound to that key no longer match. This is revocation by key removal, not a CRL — any key you re-add to a trust directory is trusted again, so protect trust directories and revocation files from same-user tampering.

### 10. Container Fail-Closed Rules
- **ONNX with `external_data`** is refused: the detached signature covers only the main protobuf, not the tensor bytes in other files that the runtime loads directly. Convert to a single embedded model or provide explicit multi-file attestation.
- **Legacy PyTorch pickle** (`.pt`/`.bin`/`.pkl`/`.ckpt`) is refused even in permissive mode; it is an RCE surface. Convert to Safetensors/GGUF.
- Strict mode (`ztz run`, `ztz proxy`, and the SDK's `@guard`/`attested`) also refuses unrecognized/RAW containers, so an unsigned or unknown container cannot reach a runtime by slipping past a format check. `ztz verify` remains permissive for forensic inspection, but still refuses pickle, corrupt protobufs, and unsafe external paths.

---

## Python SDK & Dual-Namespace Support

ZeroTrustZone can be imported interchangeably as `zerotrustzone` or `ztz`. Both names resolve to the same modules, so `zerotrustzone.core.crypto is ztz.core.crypto`.

```python
from ztz.core import TrustStore, PreFlightValidator, ContextShield, ModelFormatInspector

# Inspect weights container
verdict = ModelFormatInspector.inspect("models/weights.gguf")
print(f"Format: {verdict.format}, Safe container: {verdict.is_safe_format}, Risk: {verdict.risk_level}")

# Sanitize context and prompts
result = ContextShield.sanitize("System prompt containing confidential tokens...")
clean_prompt = result.clean_text

# Pre-flight validate model and context before inference
trust_store = TrustStore()  # home trust roots; or TrustStore(["/path/to/keys"])
with PreFlightValidator(trust_store) as validator:
    all_clean, rows, elapsed = validator.audit_batch([
        "models/weights.gguf",
        "prompts/system.txt",
    ])
for row in rows:
    print(row["resource"], row["status"], row["error"] or "")
assert all_clean, "Quarantined! Untrusted model or context detected."
```

Each row's `status` is `VERIFIED` / `VERIFIED_CACHE` on success, or one of `MISSING`, `UNSAFE_FORMAT`, `NO_SIG`, `NO_ROOTS`, `TAMPERED`.

Load any in-process runtime (ONNX Runtime, Safetensors, PyTorch...) inside an attested block. The files are pinned, verified, and stay pinned until the block exits. Load the paths the block yields, not the originals: on Linux they are the verified descriptors (`/proc/self/fd/N`); elsewhere they are the same paths you passed in.

```python
import onnxruntime
import ztz

with ztz.attested("models/model.onnx") as (model,):
    session = onnxruntime.InferenceSession(model)
```

Loaders that pick a format from the file extension will not see one on a `/proc/self/fd/N` path. Either pass them the format explicitly, or use `keep_names=True` (on `attested` or `@guard`): on Linux this yields `<private dir>/model.onnx`, a symlink to the verified descriptor, so the extension survives. The trade-off is that a process running as the same user could swap that symlink in the moment before the loader opens it; bare descriptor paths do not have that gap. Off Linux, `keep_names` changes nothing.

Or guard a function so its file arguments are attested and pinned while it runs. The guarded arguments are replaced with the yielded paths:

```python
import ztz
from ztz.sdk.exceptions import UntrustedPayloadError

@ztz.guard(targets=["model_path", "context_path"])
def load(model_path: str, context_path: str):
    ...

try:
    load("models/weights.gguf", "prompts/system.txt")
except UntrustedPayloadError as e:
    print(e)
```

---

## License
ZeroTrustZone is fully open source under the Apache License, Version 2.0; every feature in this README is included. See [LICENSE](LICENSE) for details.

For information on open-source libraries used in this project, please refer to the [Third-Party Notices](THIRDPARTY.md).
