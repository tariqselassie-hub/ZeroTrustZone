# CLI Reference

ZeroTrustZone provides a unified, zero-trust CLI accessible via `ztz` or `zerotrustzone`.

---

### `ztz init`
Initializes the ZeroTrustZone environment, creates configuration files, and provisions the Root Authority keypair in `~/.ztz/keys`.
- `--force`: Force re-generation of authority keys and config files. Without it an existing private key is never replaced; a missing `authority_pub.pem` is rebuilt from it.
- `--type`: Keypair algorithm (`ed25519` or `rsa`, default: `ed25519`).
- `--json`: Emit configuration summary in JSON format.

```bash
ztz init
```

---

### `ztz doctor`
Runs comprehensive system health, runtime connectivity, and cryptographic security diagnostics.
- Checks Python environment & OpenSSL/Cryptography acceleration.
- Validates trust stores and loaded authority keys (`~/.ztz/keys`, `~/.zerotrustzone/keys`, `~/.ztz/trusted_keys`; plus `./keys` when `ZTZ_TRUST_LOCAL=1`).
- Probes the local Ollama service and the models directory it uses. Behind a running proxy the backend is looked for on the proxy's upstream port; an offline backend is reported, not treated as a fault.
- Reports who answers on port 11434 at `127.0.0.1` and `::1` (`ZTZ`, `DIRECT` or closed). If the ZTZ proxy is running but another server also answers on that port, the verdict is `BYPASS_RISK`.
- Reports Attestation Cache metrics and Context Shield secret inspection rules.
- `--json`: Output full health diagnostics report in JSON format.

```bash
ztz doctor
```

---

### `ztz models`
Discovers, inspects, and attests local Ollama and GGUF models.

#### `ztz models list`
Scans local Ollama manifests and reports models, physical blob paths, sizes, container formats, and attestation status. The models directory is `$OLLAMA_MODELS`, else the Ollama desktop app's *models location* setting (Windows), else `~/.ollama/models`. A model counts as signed only when every layer Ollama loads (weights, vision projector, adapters) has a valid `.sig`.
- `--dir`: Optional custom Ollama models directory.
- `--json`: Output inventory in JSON format.

```bash
ztz models list
```

#### `ztz models sign <model_name>`
Resolves a model tag (e.g. `llama3.2`, `mistral:latest`) to the blobs Ollama loads for it and writes a detached signature (`.sig`) next to each, using the authority key. A bare name means `:latest`, exactly as in Ollama; another tag is never substituted. Namespaced and Hugging Face models are named as Ollama names them (`someuser/llama3:latest`, `hf.co/org/repo:Q4_K_M`). Every loaded layer is signed: the weights plus any vision projector or adapter.
- `--key`: Path to private signing key (defaults to your initialized Root Authority key).
- `--dir`: Optional custom Ollama models directory.
- `--json`: Output signature result in JSON format.

```bash
ztz models sign llama3.2
```

#### `ztz models inspect <model_name>`
Resolves a model tag to disk and performs structural bytecode inspection for GGUF metadata (including architecture, parameter count, context length, embedding dimensions, layer counts, attention heads, and `tokenizer.chat_template` SSTI hazards), Safetensors headers/tensor bounds, ONNX protobuf graphs/external data paths, or dangerous PyTorch pickle opcodes. Direct $O(1)$ manifest lookup resolves models instantly without auditing unrelated inventory.
- `--json`: Output inspection report in JSON format.

```bash
ztz models inspect llama3.2
```

#### `ztz models verify <model_name>`
Resolves a model tag or file path and verifies every layer Ollama loads (weights, vision projector, adapters) against the trust store.
- `--dir`: Optional custom Ollama models directory.
- `--trust-store`: Directory containing trusted public keys.
- `--no-cache`: Bypass the instant attestation cache.
- `--json`: Output verification result in JSON format.

```bash
ztz models verify llama3.2
```

#### `ztz models unsign <model_name>`
Deletes detached `.sig` files for a model tag or file path.
- `--dir`: Optional custom Ollama models directory.
- `--dry-run`: Preview `.sig` files that would be removed.
- `--json`: Output result in JSON format.

```bash
ztz models unsign llama3.2
```

---

### `ztz sign <file>`
Generates a detached cryptographic signature (`<file>.sig`) for any model weight or context document.
- `--key`: Path to private PEM key (defaults to initialized Root Authority key if omitted).
- `--out`: Custom output path for the signature (cannot be combined with `--recursive`).
- `--recursive`, `-r`: Recursively sign all non-`.sig` files inside a target directory.

```bash
ztz sign models/qwen2.5-7b.gguf
ztz sign --recursive models/qwen2.5-shards/
```

---

### `ztz verify <file>`
Verifies a target file against its detached signature offline before memory allocation.
- `--sig`: Custom path to detached `.sig` (defaults to `<file>.sig`).
- `--trust-store`: Directory containing trusted public keys (defaults to the home trust roots under `~/.ztz`; `./keys` is only trusted when passed explicitly or with `ZTZ_TRUST_LOCAL=1`).
- `--no-cache`: Bypass the machine-bound instant attestation cache.
- `--json`: Output verification row in JSON format.

```bash
ztz verify models/qwen2.5-7b.gguf
```

---

### `ztz run`
Executes an AI runtime binary (`llama-cli` / `llama.cpp`) inside the ZTZ pre-flight quarantine boundary.
- `--llama-bin`: Path to the underlying runtime binary (e.g., `./llama-cli`).
- `--trust-store`: Public key directory (default: the home trust roots).
- `--no-cache`: Bypass the attestation cache and stream-hash every file.
- Attests every file llama.cpp would load (`-m`, `-f`, `--in-file`, `--lora`, `-md`, `--draft-file`, `--mmproj`, `--system-prompt-file`, `--grammar-file`, `--lookup-cache-file`, `--cfg-negative-prompt-file`, …) and halts process startup if any fails. Remote-fetch flags (`-hf`, `-mu`, …) are refused, and so are `LLAMA_ARG_*` environment variables that could name a file or download (`LLAMA_ARG_MODEL`, `LLAMA_ARG_HF_REPO`, `LLAMA_ARG_IN_FILE`, `LLAMA_ARG_LOOKUP_CACHE_FILE`, …).
- Split GGUF models (`-m model-00001-of-00003.gguf`): every shard must be present and signed; all are attested and pinned.
- Inputs are pinned before verification and held until the runtime exits (see the README's *Anti-TOCTOU File Pinning*).

```bash
ztz run --llama-bin ./llama-cli -m model.gguf -f prompt.txt
```

---

### `ztz proxy`
Starts the Zero-Trust Reverse Proxy Interceptor in front of Ollama or RustyLlama (`rusty_llama serve` / `rusty_server`).
- `--host`: Host to bind (default: `127.0.0.1`).
- `--port`: Interceptor port (default: `11434`).
- `--upstream-port`: Real backend daemon port (default: `11435` for Ollama/auto, `8080` when `--backend rustyllama`).
- `--backend`: Backend API mode (`auto`, `ollama`, or `rustyllama`, default: `auto`).
- `--model-file`: Local model or tokenizer file(s) to pin and attest for the RustyLlama backend (repeatable).
- `--trust-store`: Public key directory (cascades to `~/.ztz/keys`).
- `--no-cache`: Bypass the attestation cache.
- `--strict-shield`: Block requests (HTTP `403`) instead of forwarding redacted prompts when Context Shield detects secrets (also enabled via `ZTZ_STRICT_SHIELD=1`).
- `--log-file`: Append all output to this file instead of the console.
- Attests every request that would load a model: `/api/generate`, `/api/chat`, `/api/embed`, `/v1/*`, and any other POST naming a `model`. Management calls (`/api/show`, `/api/pull`, `/api/push`, `/api/delete`, `/api/copy`, `/api/create`) pass untouched.
- For Ollama, resolves a model's files by asking `/api/show` (weights, vision projector, LoRA adapters). For RustyLlama (detected automatically via `/health` or selected via `--backend rustyllama`), pins and attests the configured `--model-file` paths before forwarding (and fails closed with `403` if none are configured). Unknown models, an unreachable backend, and models with no local files are refused.
- Redacts confidential credentials from `prompt`, `system`, `suffix` and `messages` (string content and the text parts of multimodal content lists) before forwarding; other message fields are kept.
- Refuses to start if another process already listens on `--port` at `127.0.0.1` or `::1` (clients there would bypass ZTZ).
- Every response carries `X-ZTZ-Proxy: 1`. `GET /__ztz__/health` is answered by the proxy itself, even with the backend off, and reports `upstream_port`; `ztz doctor` probes it to tell the proxy from the backend.

```bash
ztz proxy --port 11434 --upstream-port 11435
ztz proxy --backend rustyllama --port 11434 --upstream-port 8080 --model-file models/model.gguf --strict-shield
```

---

### `ztz service install | update | uninstall | status`
Runs `ztz proxy` as a per-user background service that starts at login and restarts on failure. No admin rights are needed:

| Platform | Mechanism | Definition file |
| :--- | :--- | :--- |
| Linux | systemd user unit | `~/.config/systemd/user/ztz-proxy.service` |
| macOS | launchd LaunchAgent | `~/Library/LaunchAgents/com.zerotrustzone.proxy.plist` |
| Windows | Task Scheduler logon task "ZeroTrustZone Proxy" (hidden, `pythonw.exe`) | `~/.ztz/service/ztz-proxy.xml` |

- `install` and `update` accept the proxy options `--host`, `--port`, `--upstream-port`, `--backend`, `--model-file`, `--trust-store`, `--no-cache`, `--strict-shield`, plus:
  - `--no-start`: register the service without starting it now.
  - `--dry-run`: print the definition file and the commands; change nothing.
- `update` preserves any existing installed service settings (ports, host, trust store, `--no-cache`, `--strict-shield`) and merges only the flags explicitly passed.
- Output goes to `~/.ztz/logs/proxy.log`.
- Your backend's configuration is not changed: move Ollama to the upstream port yourself (`OLLAMA_HOST=127.0.0.1:11435`) and restart it.
- `status` exits `3` when the service is not installed.

```bash
ztz service install --dry-run
ztz service install
```

---

### `ztz inspect-model <file>`
Inspects GGUF, Safetensors, or PyTorch Pickle files on disk for structural risks, header integrity, and bytecode vulnerabilities.
- `--json`: Emit inspection verdict and metadata in JSON.

```bash
ztz inspect-model weights.gguf --json
```

---

### `ztz context-scan <target>`
Scans text strings, prompt files, or standard input (`-`) for leaked API keys, tokens, database URIs, or private keys.
- `--out`: Write scrubbed/sanitized text to output file.
- `--json`: Emit audit findings and SHA-256 digest in JSON format.

```bash
ztz context-scan "Run prompt with AWS key AKIAIOSFODNN7EXAMPLE" --out clean.txt
cat confidential_prompt.txt | ztz context-scan - --json
```

---

### `ztz fingerprint`
Displays the anonymous, deterministic hardware fingerprint hash bound to this physical machine.

```bash
ztz fingerprint
```

---

### `ztz revoke <key-id>`
Appends a trusted authority key ID (or full SHA-256) to `~/.ztz/revoked.txt`, or to the file in `--file` / `ZTZ_REVOCATION_FILE`. The proxy reloads trust per request and re-checks the signing key on every warm-cache hit, so revocation applies without restarting it; SDK calls reload per call, and cache rows bound to that key stop matching. Use the ID printed by `ztz keygen` (or a 16/64-char hex key ID). Revoking an already-revoked key is a no-op with exit 0. This is key removal, not a CRL: re-adding the key to a trust directory trusts it again.

```bash
ztz revoke 2e84c31c8f7f0e55
ztz revoke 2e84c31c8f7f0e55 --file /tmp/revoked.txt
```

---

### `ztz cache clear`
Purges the instant hardware-bound SQLite attestation cache.

```bash
ztz cache clear
```

---

### `ztz install`
Initializes `~/.ztz`, stamps installation metadata in `~/.ztz/config.json`, and optionally installs the background proxy service.
- `--force`: Force re-generation of keys and config.
- `--type`: Key algorithm (`ed25519` or `rsa`, default: `ed25519`).
- `--with-service`: Also install and start `ztz service`.
- `--strict-shield`: Enable `--strict-shield` on the installed service.
- `--dry-run`: Preview installation steps without modifying disk.
- `--json`: Output result in JSON format.

---

### `ztz update`
Updates ZeroTrustZone (via `git pull --ff-only && pip install -e . --no-deps` for editable checkouts, or `pip install --upgrade ztz`), refreshes `~/.ztz/config.json` metadata, and restarts the background proxy service if installed while preserving its configured ports and flags (such as `--strict-shield`). Package and service outcomes are reported separately (`package_updated`, `service_attempted`, `service_updated`, `service_exit_code`, `service_error` in `--json`), and the command exits `1` if the service refresh fails.
- `--check`: Show current version and update commands without applying.
- `--dry-run`: Preview update commands without applying.
- `--no-restart`: Skip refreshing/restarting the background service.
- `--json`: Output result in JSON format.

**Standalone executables:** a frozen onefile/standalone build cannot replace its own running process. When run from a checkout, `ztz update` pulls the source and prints a rebuild note; it does not overwrite `ztz.exe`. A standalone exe outside a checkout cannot self-update — replace it with the release build or reinstall the package. Rebuild with `scripts/build_windows.ps1` (requires Nuitka in a Python environment).

---

### `ztz uninstall`
Stops and removes the background proxy service (if installed) and deletes `~/.ztz` state (`config.json`, `logs/`, `service/`, and `cache.db*`). Authority keys in `~/.ztz/keys` are preserved by default so existing `.sig` files are not orphaned.
- `--purge-keys`: Also delete `~/.ztz/keys` (requires `--yes`).
- `--keep-cache`: Preserve `~/.ztz/cache.db`.
- `--keep-package`: Keep the installed ztz Python package/console scripts.
- `--yes`, `-y`: Confirm destructive key purge.
- `--dry-run`: Preview files and services that would be removed.
- `--json`: Output result in JSON format.

A frozen executable cannot remove itself while running; `ztz uninstall` leaves `ztz.exe` in place and prints the path to delete manually (stop the proxy/service first). Use `--keep-package` when you only want to remove `~/.ztz` state but retain the Python install.

---

## Building standalone executables

The CLI can be built as a onefile or standalone Windows executable with Nuitka:

```powershell
python -m pip install nuitka
.\scriptsuild_windows.ps1
```

The script replaces the repository's `ztz.exe` (onefile) and builds a standalone `cli.dist\ztz.exe` with its DLLs. The onefile build uses `--no-deployment-flag=self-execution` so llama.cpp flags such as `-m model.gguf` are not mistaken for Nuitka deployment flags. After changing source, rebuild both artifacts; a frozen build cannot rebuild itself, and `ztz update` from a checkout will only pull source.
