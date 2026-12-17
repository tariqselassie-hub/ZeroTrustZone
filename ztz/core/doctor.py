"""
Diagnostics & System Health Sentinel for ZeroTrustZone (ztz/core/doctor.py).
Evaluates crypto backends, trust stores, model directories, runtime daemons,
and attestation cache health.
"""

import os
import sys
import json
import platform
import shutil
import socket
import urllib.request
from typing import Dict, Any, List

from ztz.core.trust_store import TrustStore, default_search_paths, find_private_key
from ztz.core.model_manager import get_ollama_base_dir, discover_ollama_models
from ztz.core.fingerprint import HardwareFingerprint
from ztz.core.context_shield import SECRET_PATTERNS
from ztz.core.cache import AttestationCache, CACHE_DB_PATH
from ztz.core.netcheck import classify_port, proxy_upstream_port

PROXY_PORT = 11434
DEFAULT_UPSTREAM_PORT = 11435
RUSTYLLAMA_DEFAULT_PORT = 8080

def check_socket_port(host: str, port: int, timeout: float = 0.5) -> bool:
    """Checks if a TCP port is actively listening locally."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def run_diagnostics() -> Dict[str, Any]:
    """Runs full-system diagnostics and returns health checks."""
    checks = {}

    # 1. Environment & Platform
    checks["platform"] = {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "python_version": sys.version.split()[0],
        "is_64bit": sys.maxsize > 2**32,
    }

    # 2. Cryptographic Engine
    try:
        import cryptography
        crypto_ver = cryptography.__version__
        crypto_ok = True
    except Exception as e:
        crypto_ver = str(e)
        crypto_ok = False

    try:
        hw_fp = HardwareFingerprint.compute_fingerprint()
        hw_ok = True
    except Exception:
        hw_fp = "UNAVAILABLE"
        hw_ok = False

    checks["crypto"] = {
        "ok": crypto_ok and hw_ok,
        "cryptography_version": crypto_ver,
        "hardware_fingerprint": hw_fp,
    }

    # 3. Trust Stores & Authorities
    ts = TrustStore()
    authorities = ts.list_authorities()
    priv_key = find_private_key()
    
    searched_stores = []
    for p in default_search_paths():
        searched_stores.append({
            "path": p,
            "exists": os.path.isdir(p),
        })

    checks["trust_store"] = {
        "ok": len(authorities) > 0,
        "loaded_authorities_count": len(authorities),
        "authorities": [a["name"] for a in authorities],
        "searched_paths": searched_stores,
        "default_signing_key": priv_key,
        "can_sign": priv_key is not None,
    }

    # 4. ZTZ proxy coverage: who answers on the Ollama port at each loopback address.
    # 'direct' next to a running proxy means clients can reach the backend unchecked.
    endpoints = classify_port(PROXY_PORT)
    proxy_hosts = [h for h, kind in endpoints.items() if kind == "ztz"]
    proxy_active = bool(proxy_hosts)
    # Behind a running proxy the backend lives on the proxy's upstream port; the
    # proxy itself holding 11434 says nothing about whether Ollama is up.
    if proxy_active:
        backend_port = proxy_upstream_port(proxy_hosts[0], PROXY_PORT) or DEFAULT_UPSTREAM_PORT
    else:
        backend_port = PROXY_PORT
    checks["proxy"] = {
        "port": PROXY_PORT,
        "endpoints": endpoints,
        "active": proxy_active,
        "bypass": [h for h, kind in endpoints.items() if kind == "direct"] if proxy_active else [],
    }

    # 4b. RustyLlama HTTP / CLI Runtime (probed before Ollama's port check)
    rusty_online = False
    rusty_model = None
    if check_socket_port("127.0.0.1", RUSTYLLAMA_DEFAULT_PORT):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{RUSTYLLAMA_DEFAULT_PORT}/health", timeout=0.8) as resp:
                info = json.loads(resp.read().decode("utf-8"))
                if isinstance(info, dict) and (info.get("backend") == "numrust" or "RustyLlama" in str(info.get("engine", ""))):
                    rusty_online = True
                    rusty_model = info.get("model")
        except Exception:
            pass
    rusty_bin = shutil.which("rusty_llama") or shutil.which("rusty_llama.exe")
    if not rusty_bin:
        candidate = os.path.expanduser(os.path.join("~", "rustyllama", "target", "release", "rusty_llama.exe" if os.name == "nt" else "rusty_llama"))
        if os.path.isfile(candidate):
            rusty_bin = candidate
    checks["rustyllama"] = {
        "service_online": rusty_online,
        "port": RUSTYLLAMA_DEFAULT_PORT,
        "active_model": rusty_model,
        "binary": rusty_bin,
    }

    # 4c. Ollama Runtime & Models (an offline backend is normal: start it on demand)
    ollama_dir = get_ollama_base_dir()
    ollama_dir_exists = os.path.isdir(ollama_dir)
    ollama_port_active = check_socket_port("127.0.0.1", backend_port)
    
    discovered_models = []
    if ollama_dir_exists:
        try:
            discovered_models = discover_ollama_models(ollama_dir)
        except Exception:
            pass

    checks["ollama"] = {
        "directory": ollama_dir,
        "directory_exists": ollama_dir_exists,
        "service_online": ollama_port_active,
        "backend_port": backend_port,
        "models_count": len(discovered_models),
        "signed_models_count": sum(1 for m in discovered_models if m.get("has_sig")),
    }

    # 5. Pre-Flight Attestation Cache
    cache_path = CACHE_DB_PATH
    cache_exists = os.path.exists(cache_path)
    cache_entries = 0
    cache_size_kb = 0
    if cache_exists:
        try:
            with AttestationCache(cache_path) as cache:
                row = cache.safe_conn.execute("SELECT COUNT(*) FROM attestation_cache").fetchone()
            cache_entries = row[0] if row else 0
            cache_size_kb = round(os.path.getsize(cache_path) / 1024, 2)
        except Exception:
            pass

    checks["cache"] = {
        "path": cache_path,
        "exists": cache_exists,
        "records": cache_entries,
        "size_kb": cache_size_kb,
    }

    # 6. Context Shield Engine
    checks["context_shield"] = {
        "active_rules_count": len(SECRET_PATTERNS),
        "rules": [p[0] for p in SECRET_PATTERNS],
    }

    # Overall verdict
    is_ready = checks["crypto"]["ok"] and checks["trust_store"]["ok"]
    if checks["proxy"]["bypass"]:
        checks["verdict"] = "BYPASS_RISK"
    else:
        checks["verdict"] = "READY" if is_ready else "SETUP_RECOMMENDED"

    return checks
