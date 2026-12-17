"""
Unified Command-Line Interface for ZeroTrustZone (ZTZ).
Commands:
  - init: Initialize global configuration, trust store, and Root Authority keypair
  - doctor: Comprehensive system health, crypto, and runtime diagnostics
  - models: Discover, inspect, and attest local Ollama and GGUF models
  - run: Execute local model runtime (llama.cpp) with pre-flight cryptographic gate
  - proxy: Start the Ollama reverse proxy interceptor
  - sign: Cryptographically sign a model weight or context file (detached .sig)
  - verify: Verify integrity of a model weight or context file offline
  - inspect-model: Inspect GGUF / Safetensors / PyTorch weights for bytecode risks
  - context-scan: Scan prompt or context file for leaked secrets & tokens
  - keygen: Generate Ed25519 or RSA-PSS keypair
  - fingerprint: Display the anonymous hardware hash the cache is bound to
  - cache: Manage the instant attestation cache
"""

import sys
import os
import json
import argparse
from typing import List, Any

try:
    if sys.stdout.encoding != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if sys.stderr.encoding != "utf-8":
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from ztz.core.crypto import ZTZSigner, ZTZVerifier, generate_keypair, public_key_id
from ztz.core.trust_store import TrustStore, find_private_key, REVOCATION_FILE
from ztz.core.validator import PreFlightValidator
from ztz.core.setup import init_environment
from ztz.core.doctor import run_diagnostics
from ztz.core.model_manager import (
    discover_ollama_models,
    sign_model_target,
    resolve_model_target,
)
from ztz.core.fingerprint import HardwareFingerprint
from ztz.runners.llama_cpp import run_llama_protected
from ztz.runners.proxy import run_proxy
from ztz.ui.banners import (
    print_header,
    print_audit_table,
    print_lockdown_banner,
    print_summary_card,
    print_init_card,
    print_doctor_report,
    print_model_inventory_table,
)

def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024**3:
        return f"{num_bytes / (1024**3):.2f} GB ({num_bytes:,} bytes)"
    if num_bytes >= 1024**2:
        return f"{num_bytes / (1024**2):.1f} MB ({num_bytes:,} bytes)"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB ({num_bytes:,} bytes)"
    return f"{num_bytes} bytes"

def _format_meta_val(key: str, val: Any) -> str:
    if key == "parameter_count" and isinstance(val, (int, float)):
        if val >= 1e9:
            return f"{val:,} ({val / 1e9:.2f}B)"
        if val >= 1e6:
            return f"{val:,} ({val / 1e6:.1f}M)"
        return f"{val:,}"
    if key == "context_length" and isinstance(val, (int, float)):
        return f"{val:,} tokens"
    return str(val)

def cmd_init(args: argparse.Namespace) -> int:
    try:
        info = init_environment(force=args.force, key_type=args.type)
        if getattr(args, "json", False):
            print(json.dumps(info, indent=2))
        else:
            print_init_card(info)
        return 0
    except Exception as e:
        print(f"[ERROR] Initialization failed: {e}", file=sys.stderr)
        return 1

def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        checks = run_diagnostics()
        if getattr(args, "json", False):
            print(json.dumps(checks, indent=2))
        else:
            print_doctor_report(checks)
        return 0
    except Exception as e:
        print(f"[ERROR] Diagnostics check failed: {e}", file=sys.stderr)
        return 1

def cmd_models(args: argparse.Namespace) -> int:
    action = getattr(args, "models_action", None)
    if action in ("list", "scan", None):
        models = discover_ollama_models(getattr(args, "dir", None))
        if getattr(args, "json", False):
            print(json.dumps(models, indent=2))
        else:
            print_header(title="ZEROTRUSTZONE — LOCAL MODEL INVENTORY", subtitle="Ollama & Local Runtime Attestation Sentinel")
            if not models:
                print("No Ollama models detected. Use Ollama to pull models or verify your storage directory.")
            else:
                print_model_inventory_table(models)
                verified = sum(1 for m in models if m.get("status") in ("VERIFIED", "VERIFIED_CACHE"))
                unsigned = len(models) - verified
                print(f"\nInventory: {len(models)} total | {verified} verified | {unsigned} unsigned")
                if unsigned > 0:
                    print("Tip: Run 'ztz models sign <model_name>' to sign and attest any model.")
        return 0
    elif action == "sign":
        try:
            res = sign_model_target(args.target, private_key_path=args.key, model_base_dir=args.dir)
            if getattr(args, "json", False):
                print(json.dumps(res, indent=2))
            else:
                print(f"[SUCCESS] Model '{res['name']}' signed successfully.")
                # Weights first, then any projector / adapter layers Ollama also loads.
                for i, (blob, sig) in enumerate(zip(res["blob_paths"], res["sig_paths"])):
                    label = "Physical File" if i == 0 else "Extra Layer  "
                    print(f"  {label} : {blob}")
                    print(f"  Signature     : {sig}")
                print(f"  Signer Key    : {res['signer_key']}")
            return 0
        except Exception as e:
            print(f"[ERROR] Model signing failed: {e}", file=sys.stderr)
            return 1
    elif action == "inspect":
        from ztz.core.model_inspector import ModelFormatInspector
        target_info = resolve_model_target(args.target, args.dir)
        if not target_info or not os.path.exists(target_info["blob_path"]):
            print(f"[ERROR] Model not found: {args.target}", file=sys.stderr)
            return 1
        rep = ModelFormatInspector.inspect(target_info["blob_path"])
        if getattr(args, "json", False):
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print_header(title="ZEROTRUSTZONE — MODEL WEIGHT INSPECTOR", subtitle="Container & Bytecode Security Probe")
            print(f"Target Model    : {args.target}")
            print(f"Physical File   : {rep.file_path}")
            print(f"Format          : {rep.format}")
            print(f"Size            : {_format_size(rep.file_size_bytes)}")
            print(f"Safety Verdict  : {'SAFE CONTAINER' if rep.is_safe_format else 'RISKY CONTAINER'}")
            print(f"Risk Level      : {rep.risk_level}")
            if rep.metadata:
                print("Metadata        :")
                for k, v in rep.metadata.items():
                    print(f"  - {k:<20}: {_format_meta_val(k, v)}")
            if rep.warnings:
                print("Warnings        :")
                for w in rep.warnings:
                    print(f"  ⚠ {w}")
        return 0 if rep.is_safe_format else 1
    elif action == "verify":
        target_info = resolve_model_target(args.target, args.dir)
        if not target_info:
            print(f"[ERROR] Model not found: {args.target}", file=sys.stderr)
            return 1
        blob_paths = target_info.get("blob_paths") or [target_info["blob_path"]]
        trust_store = TrustStore([args.trust_store] if args.trust_store else None)
        with PreFlightValidator(trust_store, use_cache=not args.no_cache) as validator:
            all_clean, rows, _ = validator.audit_batch(blob_paths)
        if getattr(args, "json", False):
            print(json.dumps({"model": target_info.get("name", args.target), "verified": all_clean, "layers": rows}, indent=2))
        else:
            print_audit_table(rows)
            if all_clean:
                print(f"[PASS] All {len(rows)} layer(s) for '{target_info.get('name', args.target)}' verified.")
            else:
                failed = next((r for r in rows if r["status"] not in ("VERIFIED", "VERIFIED_CACHE")), rows[0])
                print_lockdown_banner(failed["full_path"], reason=f"{failed['status']}: {failed['error']}")
        return 0 if all_clean else 1
    elif action == "unsign":
        target_info = resolve_model_target(args.target, args.dir)
        if not target_info:
            print(f"[ERROR] Model not found: {args.target}", file=sys.stderr)
            return 1
        blob_paths = target_info.get("blob_paths") or [target_info["blob_path"]]
        removed = []
        for p in blob_paths:
            sig = f"{p}.sig"
            if os.path.exists(sig):
                if not getattr(args, "dry_run", False):
                    os.remove(sig)
                removed.append(sig)
        if getattr(args, "json", False):
            print(json.dumps({"model": target_info.get("name", args.target), "removed_sigs": removed, "dry_run": getattr(args, "dry_run", False)}, indent=2))
        else:
            if not removed:
                print(f"[ZTZ] No detached .sig files found for '{target_info.get('name', args.target)}'.")
            else:
                prefix = "[DRY-RUN] Would remove" if getattr(args, "dry_run", False) else "[SUCCESS] Removed"
                for sig in removed:
                    print(f"{prefix}: {sig}")
        return 0
    else:
        print("[ERROR] Unknown action. Use 'list', 'sign', 'verify', 'unsign', or 'inspect'.", file=sys.stderr)
        return 1

def cmd_run(args: argparse.Namespace, passthrough: List[str]) -> int:
    trust_store = TrustStore([args.trust_store] if args.trust_store else None)
    return run_llama_protected(
        llama_bin=args.llama_bin,
        safe_args=passthrough,
        trust_store=trust_store,
        use_cache=not args.no_cache,
    )

def _redirect_output(log_file: str):
    """Send stdout/stderr to log_file (append, line-buffered); used when running as a service."""
    os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
    log = open(log_file, "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stderr = log

def cmd_proxy(args: argparse.Namespace) -> int:
    if args.log_file:
        _redirect_output(args.log_file)
    try:
        backend = getattr(args, "backend", "auto")
        upstream_port = args.upstream_port
        if upstream_port is None:
            upstream_port = 8080 if backend == "rustyllama" else 11435
        run_proxy(
            host=args.host,
            port=args.port,
            upstream_port=upstream_port,
            trust_store_path=args.trust_store,
            use_cache=not args.no_cache,
            strict_shield=getattr(args, "strict_shield", False),
            backend=backend,
            model_files=getattr(args, "model_files", None),
        )
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as e:
        print(f"[ERROR] Proxy failed: {e}", file=sys.stderr)
        return 1

def cmd_sign(args: argparse.Namespace) -> int:
    try:
        key_path = find_private_key(args.key)
        if not key_path:
            print("[ERROR] No private key found. Run 'ztz init' or provide --key <path>.", file=sys.stderr)
            return 1
        signer = ZTZSigner(key_path)
        if getattr(args, "recursive", False):
            if not os.path.isdir(args.target):
                print(f"[ERROR] --recursive requires a directory target: {args.target}", file=sys.stderr)
                return 1
            if args.out:
                print("[ERROR] --out cannot be used with --recursive.", file=sys.stderr)
                return 1
            signed_count = 0
            for root, _, files in os.walk(args.target):
                for fname in sorted(files):
                    if fname.endswith(".sig"):
                        continue
                    fpath = os.path.join(root, fname)
                    out_sig = signer.sign_file(fpath)
                    print(f"[SUCCESS] Signed: {fpath} -> {out_sig}")
                    signed_count += 1
            if signed_count == 0:
                print(f"[WARN] No files found to sign in {args.target}")
            else:
                print(f"[SUCCESS] Signed {signed_count} file(s) recursively.")
            return 0
        out_sig = signer.sign_file(args.target, output_sig_path=args.out)
        print(f"[SUCCESS] Detached signature generated: {out_sig}")
        return 0
    except Exception as e:
        print(f"[ERROR] Signing failed: {e}", file=sys.stderr)
        return 1

def cmd_verify(args: argparse.Namespace) -> int:
    trust_store = TrustStore([args.trust_store] if args.trust_store else None)
    validator = PreFlightValidator(trust_store, use_cache=not args.no_cache)
    
    row = validator.validate_file(args.target, sig_path=args.sig)
    if getattr(args, "json", False):
        print(json.dumps(row, indent=2))
    else:
        print_audit_table([row])

    if row["status"] in ("VERIFIED", "VERIFIED_CACHE"):
        cache_note = " [from instant cache]" if row["status"] == "VERIFIED_CACHE" else ""
        if not getattr(args, "json", False):
            print(f"[PASS] File attested by authority: {row['key']} ({row['algo']}){cache_note}")
        return 0
    else:
        if not getattr(args, "json", False):
            print_lockdown_banner(args.target, reason=f"{row['status']}: {row['error']}")
        return 1

def cmd_keygen(args: argparse.Namespace) -> int:
    try:
        priv, pub = generate_keypair(
            key_type=args.type,
            out_dir=args.out_dir,
            name=args.name,
            rsa_bits=args.bits,
        )
        print(f"[SUCCESS] Keypair generated:")
        print(f"  Private key (KEEP SECRET): {priv}")
        print(f"  Public key  (DISTRIBUTE) : {pub}")
        from cryptography.hazmat.primitives import serialization
        with open(pub, "rb") as pf:
            pub_key = serialization.load_pem_public_key(pf.read())
        print(f"  Key ID (revoke with this) : {public_key_id(pub_key)}")
        return 0
    except Exception as e:
        print(f"[ERROR] Key generation failed: {e}", file=sys.stderr)
        return 1

def cmd_fingerprint(args: argparse.Namespace) -> int:
    print_header(title="ZTZ — HARDWARE FINGERPRINT", subtitle="Anonymous Local Identity Generator")
    raw = HardwareFingerprint.get_raw_components()
    fp = HardwareFingerprint.compute_fingerprint()
    print(f"Raw Components  : {raw}")
    print(f"Machine Hash    : {fp}")
    print("\nNote: This hash keys the attestation cache to this machine; copied cache rows fail on other hosts.")
    print("Zero personal data or telemetry is transmitted.\n")
    return 0

def cmd_revoke(args: argparse.Namespace) -> int:
    key_id = args.key_id.strip().lower()
    if key_id.startswith("0x"):
        key_id = key_id[2:]
    if len(key_id) not in (16, 64) or any(c not in "0123456789abcdef" for c in key_id):
        print("[ERROR] Key ID must be 16 hex chars or a full 64-char SHA-256 hex digest.", file=sys.stderr)
        return 2
    path = os.path.abspath(os.path.expanduser(args.file or REVOCATION_FILE))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    existing = set()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            existing = {ln.split("#", 1)[0].strip().lower()[:16] for ln in f if ln.strip()}
    if key_id[:16] in existing:
        print(f"[ZTZ] Key {key_id[:16]} is already revoked in {path}.")
        return 0
    with open(path, "a", encoding="utf-8") as f:
        f.write(key_id + "\n")
    print(f"[SUCCESS] Revoked key {key_id[:16]} (recorded in {path}).")
    return 0


def cmd_cache(args: argparse.Namespace) -> int:
    if args.action == "clear":
        from ztz.core.cache import AttestationCache
        cache = AttestationCache()
        cache.clear()
        print("[SUCCESS] Instant Attestation Cache cleared.")
        return 0
    return 1

def cmd_service(args: argparse.Namespace) -> int:
    from ztz.runners import service
    try:
        if args.action in ("install", "update"):
            base = (
                service.load_installed_config() or service.ServiceConfig()
                if args.action == "update"
                else service.ServiceConfig()
            )
            backend = args.backend if args.backend is not None else base.backend
            upstream_port = args.upstream_port
            if upstream_port is None:
                upstream_port = 8080 if (args.action == "install" and backend == "rustyllama") else base.upstream_port
            cfg = service.ServiceConfig(
                host=args.host if args.host is not None else base.host,
                port=args.port if args.port is not None else base.port,
                upstream_port=upstream_port,
                trust_store=args.trust_store if args.trust_store is not None else base.trust_store,
                no_cache=args.no_cache if args.no_cache is not None else base.no_cache,
                strict_shield=args.strict_shield if args.strict_shield is not None else base.strict_shield,
                backend=backend,
                model_files=args.model_files if args.model_files is not None else list(base.model_files),
                log_file=base.log_file,
            )
            fn = service.install if args.action == "install" else service.update
            return fn(cfg, start=not args.no_start, dry_run=args.dry_run)
        if args.action == "uninstall":
            return service.uninstall()
        return service.status()
    except (OSError, ValueError) as e:
        print(f"[ERROR] ztz service {args.action} failed: {e}", file=sys.stderr)
        return 1


def cmd_install(args: argparse.Namespace) -> int:
    from ztz.core.lifecycle import install_system
    from ztz.runners import service
    try:
        svc_cfg = service.ServiceConfig(strict_shield=getattr(args, "strict_shield", False))
        res = install_system(
            force=args.force,
            key_type=args.type,
            with_service=args.with_service,
            service_cfg=svc_cfg,
            dry_run=args.dry_run,
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            if args.dry_run:
                print(f"[DRY-RUN] Would install ZTZ v{res['version']} ({res['install_mode']}) into {res['home_dir']}")
            else:
                print(f"[SUCCESS] ZeroTrustZone v{res['version']} installed ({res['install_mode']}).")
                print(f"  Home / Keys : {res['home_dir']} | {res['keys_dir']}")
                if args.with_service:
                    print(f"  Service     : {'active' if res.get('service_installed') else 'failed'}")
        return 0
    except Exception as e:
        print(f"[ERROR] Install failed: {e}", file=sys.stderr)
        return 1


def cmd_update(args: argparse.Namespace) -> int:
    from ztz.core.lifecycle import update_system
    try:
        res = update_system(
            check_only=args.check,
            dry_run=args.dry_run,
            restart_service=not args.no_restart,
        )
        svc_failed = bool(res.get("service_attempted") and not res.get("service_updated"))
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 1 if svc_failed else 0
        elif args.check or args.dry_run:
            label = "[CHECK]" if args.check else "[DRY-RUN]"
            print(f"{label} Current version: {res['current_version']} ({res['install_mode']})")
            for cmd in res["commands"]:
                print(f"  Command: {cmd}")
            if res.get("note"):
                print(f"  Note: {res['note']}")
        else:
            status_tag = "[WARNING]" if svc_failed else "[SUCCESS]"
            print(f"{status_tag} ZeroTrustZone package updated ({res['previous_version']} -> {res['current_version']}).")
            if res.get("service_updated"):
                print("  Service: background proxy service refreshed.")
            elif svc_failed:
                detail = res.get("service_error") or f"exit code {res.get('service_exit_code')}"
                print(f"  Service: background proxy service refresh failed ({detail}).", file=sys.stderr)
            elif res.get("service_installed"):
                print("  Service: refresh skipped (--no-restart).")
            if res.get("note"):
                print(f"  {res['note']}")
        return 1 if svc_failed else 0
    except Exception as e:
        print(f"[ERROR] Update failed: {e}", file=sys.stderr)
        return 1


def cmd_uninstall(args: argparse.Namespace) -> int:
    from ztz.core.lifecycle import uninstall_system
    if args.purge_keys and not args.yes and not args.dry_run:
        print("[ERROR] --purge-keys deletes your authority keys and orphans existing .sig files. Pass --yes to confirm.", file=sys.stderr)
        return 1
    try:
        res = uninstall_system(
            purge_keys=args.purge_keys,
            keep_cache=args.keep_cache,
            dry_run=args.dry_run,
            uninstall_package=not args.keep_package,
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        elif args.dry_run:
            print("[DRY-RUN] Uninstall plan:")
            if res["service_will_remove"]:
                print(f"  Would remove service: {res['service_file']}")
            for p in res["paths_to_delete"]:
                print(f"  Would delete: {p}")
            if res.get("package_will_uninstall"):
                print("  Would remove the ztz Python package/console scripts")
            if res.get("standalone_executable"):
                print(f"  Remove the standalone executable manually: {res['standalone_executable']} (it is running)")
            if res["keys_preserved"]:
                print("  Authority keys would be preserved (pass --purge-keys to remove).")
        else:
            print("[SUCCESS] ZeroTrustZone uninstalled.")
            for p in res["deleted"]:
                print(f"  Removed: {p}")
            if res.get("package_uninstalled"):
                print("  Removed the ztz Python package/console scripts")
            if res.get("package_error"):
                print(f"  Package removal warning: {res['package_error']}")
            if res.get("standalone_executable"):
                print(f"  Remove the standalone executable manually: {res['standalone_executable']} (it is running)")
            if res["keys_preserved"]:
                print("  Authority keys preserved in ~/.ztz/keys (pass --purge-keys --yes to remove).")
        return 0
    except Exception as e:
        print(f"[ERROR] Uninstall failed: {e}", file=sys.stderr)
        return 1

def cmd_inspect_model(args: argparse.Namespace) -> int:
    from ztz.core.model_inspector import ModelFormatInspector
    rep = ModelFormatInspector.inspect(args.target)
    if getattr(args, "json", False):
        print(json.dumps(rep.to_dict(), indent=2))
        return 0 if rep.is_safe_format else 1

    print_header(title="ZEROTRUSTZONE — MODEL WEIGHT INSPECTOR", subtitle="Container & Bytecode Security Probe")
    print(f"Target File     : {rep.file_path}")
    print(f"Format          : {rep.format}")
    print(f"Size            : {_format_size(rep.file_size_bytes)}")
    print(f"Safety Verdict  : {'SAFE CONTAINER' if rep.is_safe_format else 'RISKY CONTAINER'}")
    print(f"Risk Level      : {rep.risk_level}")
    if rep.metadata:
        print("Metadata        :")
        for k, v in rep.metadata.items():
            print(f"  - {k:<20}: {_format_meta_val(k, v)}")
    if rep.warnings:
        print("Warnings        :")
        for w in rep.warnings:
            print(f"  ⚠ {w}")
    return 0 if rep.is_safe_format else 1

def cmd_context_scan(args: argparse.Namespace) -> int:
    from ztz.core.context_shield import ContextShield
    
    if args.target == "-":
        content = sys.stdin.read()
    elif os.path.exists(args.target):
        with open(args.target, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    else:
        content = args.target

    res = ContextShield.sanitize(content)
    if getattr(args, "json", False):
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print_header(title="ZEROTRUSTZONE — CONTEXT FIREWALL SCAN", subtitle="Secret Scrubbing & Pre-Flight Token Sanitizer")
        print(f"Total Redactions : {res.redactions_count}")
        print(f"Payload Digest   : {res.digest_sha256}")
        if res.findings:
            print("Detected Secrets :")
            for f in res.findings:
                cat = f.get('category') or f.get('type') or 'SECRET'
                offset = f.get('offset', 0)
                length = f.get('length', 0)
                print(f"  🚨 [{cat}] Offset: {offset} (length: {length})")
        else:
            print("✔ No sensitive secrets or private keys detected in context payload.")
    
    if args.out and res.clean_text:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(res.clean_text)
        if not getattr(args, "json", False):
            print(f"[SUCCESS] Sanitized content written to: {args.out}")
    return 0

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ztz",
        description=(
            "🛡️ ZeroTrustZone (ZTZ): Zero-Trust Cryptographic Pre-Flight Firewall\n\n"
            "Secures local AI inference by enforcing strict asymmetric cryptographic\n"
            "attestation on model weights and contexts before memory allocation."
        ),
        epilog="Run 'ztz <command> --help' for detailed usage instructions.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Init subparser
    init_p = subparsers.add_parser("init", help="Initialize ZeroTrustZone (ZTZ) configuration, global trust store, and keypair")
    init_p.add_argument("--force", action="store_true", help="Force re-generation of keys and config")
    init_p.add_argument("--type", choices=["ed25519", "rsa"], default="ed25519", help="Key algorithm (default: ed25519)")
    init_p.add_argument("--json", action="store_true", help="Output initialization status in JSON format")

    # Doctor subparser
    doctor_p = subparsers.add_parser("doctor", help="Run comprehensive system health, runtime, and security diagnostics")
    doctor_p.add_argument("--json", action="store_true", help="Output diagnostic report in JSON format")

    # Models subparser
    models_p = subparsers.add_parser("models", help="Discover, inspect, and attest local Ollama and GGUF models")
    models_sub = models_p.add_subparsers(dest="models_action", help="Models action (list, sign, inspect)")
    
    models_list_p = models_sub.add_parser("list", help="List local Ollama models with attestation status")
    models_list_p.add_argument("--dir", default=None, help="Custom Ollama models directory")
    models_list_p.add_argument("--json", action="store_true", help="Output model inventory in JSON format")

    models_sign_p = models_sub.add_parser("sign", help="Sign a model by tag name or path")
    models_sign_p.add_argument("target", help="Model name (e.g. llama3:latest) or physical file path")
    models_sign_p.add_argument("--key", default=None, help="Path to private signing key (.pem)")
    models_sign_p.add_argument("--dir", default=None, help="Custom Ollama models directory")
    models_sign_p.add_argument("--json", action="store_true", help="Output sign status in JSON format")

    models_insp_p = models_sub.add_parser("inspect", help="Inspect a model container by tag name or path")
    models_insp_p.add_argument("target", help="Model name (e.g. llama3:latest) or physical file path")
    models_insp_p.add_argument("--dir", default=None, help="Custom Ollama models directory")
    models_insp_p.add_argument("--json", action="store_true", help="Output report in JSON format")

    models_ver_p = models_sub.add_parser("verify", help="Verify all layers of a model by tag name or path")
    models_ver_p.add_argument("target", help="Model name (e.g. llama3:latest) or physical file path")
    models_ver_p.add_argument("--dir", default=None, help="Custom Ollama models directory")
    models_ver_p.add_argument("--trust-store", default=None, help="Directory containing trusted public keys")
    models_ver_p.add_argument("--no-cache", action="store_true", help="Bypass the instant attestation cache")
    models_ver_p.add_argument("--json", action="store_true", help="Output verification result in JSON format")

    models_unsign_p = models_sub.add_parser("unsign", help="Delete detached .sig files for a model by tag name or path")
    models_unsign_p.add_argument("target", help="Model name (e.g. llama3:latest) or physical file path")
    models_unsign_p.add_argument("--dir", default=None, help="Custom Ollama models directory")
    models_unsign_p.add_argument("--dry-run", action="store_true", help="Preview signatures that would be deleted")
    models_unsign_p.add_argument("--json", action="store_true", help="Output result in JSON format")

    # Run subparser
    run_p = subparsers.add_parser("run", help="Run llama-cli / llama.cpp with pre-flight protection")
    _add_run_options(run_p)

    # Proxy subparser
    proxy_p = subparsers.add_parser("proxy", help="Start the Ollama / RustyLlama reverse proxy interceptor")
    proxy_p.add_argument("--host", default="127.0.0.1", help="Host to bind proxy")
    proxy_p.add_argument("--port", type=int, default=11434, help="Port to listen on (default 11434)")
    proxy_p.add_argument("--upstream-port", type=int, default=None, help="Port of the real backend (default 11435 for Ollama, 8080 for RustyLlama)")
    proxy_p.add_argument("--backend", choices=["auto", "ollama", "rustyllama"], default="auto", help="Backend API mode (default: auto)")
    proxy_p.add_argument("--model-file", action="append", dest="model_files", default=None, help="Local model/tokenizer file(s) to attest for RustyLlama backend (repeatable)")
    proxy_p.add_argument("--trust-store", default=None, help="Directory containing trusted public keys")
    proxy_p.add_argument("--no-cache", action="store_true", help="Bypass the instant attestation cache")
    proxy_p.add_argument("--strict-shield", action="store_true", help="Block requests when Context Shield detects secrets")
    proxy_p.add_argument("--log-file", default=None, help="Append all output to this file instead of the console")

    # Sign subparser
    sign_p = subparsers.add_parser("sign", help="Sign a model weight or context payload")
    sign_p.add_argument("target", help="File (or directory with --recursive) to sign")
    sign_p.add_argument("--key", default=None, help="Path to private signing key (.pem, defaults to authority key)")
    sign_p.add_argument("--out", default=None, help="Output signature path (defaults to <target>.sig)")
    sign_p.add_argument("--recursive", "-r", action="store_true", help="Recursively sign all non-.sig files in target directory")

    # Verify subparser
    ver_p = subparsers.add_parser("verify", help="Verify integrity of an asset against trust store")
    ver_p.add_argument("target", help="File to verify")
    ver_p.add_argument("--sig", default=None, help="Detached .sig path (defaults to <target>.sig)")
    ver_p.add_argument("--trust-store", default=None, help="Directory containing trusted public keys")
    ver_p.add_argument("--no-cache", action="store_true", help="Bypass the instant attestation cache")
    ver_p.add_argument("--json", action="store_true", help="Output verification audit row in JSON format")

    # Keygen subparser
    kg_p = subparsers.add_parser("keygen", help="Generate asymmetric signing keypair")
    kg_p.add_argument("--type", choices=["ed25519", "rsa"], default="ed25519", help="Key algorithm")
    kg_p.add_argument("--out-dir", default="./keys", help="Directory to save keys")
    kg_p.add_argument("--name", default="authority", help="Prefix name for key files")
    kg_p.add_argument("--bits", type=int, default=4096, help="RSA key bits (if type=rsa)")

    # Fingerprint subparser
    subparsers.add_parser("fingerprint", help="Display local anonymous hardware fingerprint")

    # Revocation subparser
    revoke_p = subparsers.add_parser("revoke", help="Revoke a trusted authority key ID")
    revoke_p.add_argument("key_id", help="16-hex key ID (or full 64-char SHA-256)")
    revoke_p.add_argument("--file", default=None, help="Revocation file (default ~/.ztz/revoked.txt)")

    # Cache subparser
    cache_p = subparsers.add_parser("cache", help="Manage the instant attestation cache")
    cache_p.add_argument("action", choices=["clear"], help="Action to perform (e.g. clear)")

    # Service subparser
    svc_p = subparsers.add_parser("service", help="Run the ZTZ proxy as a per-user background service")
    svc_p.add_argument("action", choices=["install", "update", "uninstall", "status"], help="Action to perform")
    svc_p.add_argument("--host", default=None, help="Host for the proxy to bind (default 127.0.0.1)")
    svc_p.add_argument("--port", type=int, default=None, help="Port the proxy listens on (default 11434)")
    svc_p.add_argument("--upstream-port", type=int, default=None, help="Port of the real backend (default 11435)")
    svc_p.add_argument("--trust-store", default=None, help="Directory containing trusted public keys")
    svc_p.add_argument("--no-cache", action="store_true", default=None, help="Bypass the instant attestation cache")
    svc_p.add_argument("--strict-shield", action="store_true", default=None, help="Block requests when Context Shield detects secrets")
    svc_p.add_argument("--backend", choices=["auto", "ollama", "rustyllama"], default=None, help="Backend API mode (default: auto)")
    svc_p.add_argument("--model-file", action="append", dest="model_files", default=None, help="Local model/tokenizer file(s) to attest for RustyLlama backend (repeatable)")
    svc_p.add_argument("--no-start", action="store_true", help="Install without starting it now")
    svc_p.add_argument("--dry-run", action="store_true", help="Print the service definition and commands only")

    # Install / Update / Uninstall subparsers
    inst_p = subparsers.add_parser("install", help="Initialize ZTZ environment, record install metadata, and optionally install the proxy service")
    inst_p.add_argument("--force", action="store_true", help="Force re-generation of keys and config")
    inst_p.add_argument("--type", choices=["ed25519", "rsa"], default="ed25519", help="Key algorithm (default: ed25519)")
    inst_p.add_argument("--with-service", action="store_true", help="Also install and start the background proxy service")
    inst_p.add_argument("--strict-shield", action="store_true", help="Enable strict Context Shield on the installed service")
    inst_p.add_argument("--dry-run", action="store_true", help="Preview installation steps without modifying disk")
    inst_p.add_argument("--json", action="store_true", help="Output result in JSON format")

    upd_p = subparsers.add_parser("update", help="Update ZeroTrustZone package, config metadata, and background service")
    upd_p.add_argument("--check", action="store_true", help="Show current version and update commands without applying")
    upd_p.add_argument("--dry-run", action="store_true", help="Preview update commands without applying")
    upd_p.add_argument("--no-restart", action="store_true", help="Do not refresh/restart the background service")
    upd_p.add_argument("--json", action="store_true", help="Output result in JSON format")

    uninst_p = subparsers.add_parser("uninstall", help="Remove ZTZ background service, cache, logs, and config")
    uninst_p.add_argument("--purge-keys", action="store_true", help="Also delete ~/.ztz/keys (requires --yes)")
    uninst_p.add_argument("--keep-cache", action="store_true", help="Preserve ~/.ztz/cache.db")
    uninst_p.add_argument("--keep-package", action="store_true", help="Keep the installed ztz Python package/console scripts")
    uninst_p.add_argument("--yes", "-y", action="store_true", help="Confirm destructive key purge")
    uninst_p.add_argument("--dry-run", action="store_true", help="Preview files and services that would be removed")
    uninst_p.add_argument("--json", action="store_true", help="Output result in JSON format")

    # Inspect-model subparser
    inspect_p = subparsers.add_parser("inspect-model", help="Inspect GGUF / Safetensors / PyTorch weights for structural safety & bytecode risks")
    inspect_p.add_argument("target", help="Model weight file to inspect")
    inspect_p.add_argument("--json", action="store_true", help="Output inspection report in JSON format")

    # Context-scan subparser
    scan_p = subparsers.add_parser("context-scan", help="Scan prompt or context file for leaked API keys, tokens, or private keys")
    scan_p.add_argument("target", help="Text or file path to scan, or '-' for stdin")
    scan_p.add_argument("--out", default=None, help="Optional output path for scrubbed/sanitized text")
    scan_p.add_argument("--json", action="store_true", help="Output findings and audit result in JSON format")

    return parser

def _add_run_options(p: argparse.ArgumentParser):
    p.add_argument("--llama-bin", default="./llama-cli", help="Path to llama-cli / llama.cpp binary")
    p.add_argument("--trust-store", default=None, help="Directory containing trusted public keys")
    p.add_argument("--no-cache", action="store_true", help="Bypass the instant attestation cache")

def build_run_parser() -> argparse.ArgumentParser:
    """
    Parser for `ztz run` passthrough mode. No -h and no prefix abbreviation, so
    llama.cpp flags such as -hf or --lora... reach the pre-flight guard untouched.
    """
    p = argparse.ArgumentParser(prog="ztz run", add_help=False, allow_abbrev=False)
    _add_run_options(p)
    return p

def main():
    parser = build_parser()

    if len(sys.argv) > 1 and sys.argv[1] == "run":
        args, passthrough = build_run_parser().parse_known_args(sys.argv[2:])
        sys.exit(cmd_run(args, passthrough))
    else:
        args = parser.parse_args()
        if not args.command:
            parser.print_help()
            sys.exit(0)
            
        handlers = {
            "init": cmd_init,
            "doctor": cmd_doctor,
            "models": cmd_models,
            "proxy": cmd_proxy,
            "sign": cmd_sign,
            "verify": cmd_verify,
            "keygen": cmd_keygen,
            "fingerprint": cmd_fingerprint,
            "revoke": cmd_revoke,
            "cache": cmd_cache,
            "service": cmd_service,
            "install": cmd_install,
            "update": cmd_update,
            "uninstall": cmd_uninstall,
            "inspect-model": cmd_inspect_model,
            "context-scan": cmd_context_scan,
        }
        handler = handlers.get(args.command)
        if handler:
            sys.exit(handler(args))
        else:
            parser.print_help()
            sys.exit(1)

def run_cli():
    """Entrypoint for `ztz-run` script."""
    sys.argv.insert(1, "run")
    main()

def sign_cli():
    """Entrypoint for `ztz-sign` script."""
    sys.argv.insert(1, "sign")
    main()

def verify_cli():
    """Entrypoint for `ztz-verify` script."""
    sys.argv.insert(1, "verify")
    main()

if __name__ == "__main__":
    main()
