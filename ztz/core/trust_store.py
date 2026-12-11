"""
Local Trust Store manager for ZTZ.
Loads and caches pre-loaded public roots of trust from local unprivileged paths.
"""

import os
import glob
from typing import Dict, Any, List, Optional
from cryptography.hazmat.primitives import serialization
from ztz.core.crypto import public_key_id

DEFAULT_ZTZ_STORE = os.path.expanduser("~/.ztz/keys")
DEFAULT_ZEROTRUSTZONE_STORE = os.path.expanduser("~/.zerotrustzone/keys")
DEFAULT_USER_STORE = os.path.expanduser("~/.ztz/trusted_keys")
DEFAULT_LOCAL_STORE = "./keys"
# Trusted roots come only from the user's home by default. ./keys is relative to the
# current folder, so trusting it implicitly would let any downloaded model directory
# ship its own "trusted" key. Opt in with --trust-store ./keys or ZTZ_TRUST_LOCAL=1.
DEFAULT_SEARCH_PATHS = [DEFAULT_ZTZ_STORE, DEFAULT_ZEROTRUSTZONE_STORE, DEFAULT_USER_STORE]
TRUST_LOCAL_ENV = "ZTZ_TRUST_LOCAL"
REVOCATION_FILE = os.path.expanduser("~/.ztz/revoked.txt")
REVOCATION_ENV = "ZTZ_REVOCATION_FILE"


def load_revoked_key_ids(path: Optional[str] = None) -> set:
    """Load revoked authority key IDs (16-char or full SHA-256 hex).

    One ID per line, '#' starts a comment. Revoking a key removes it from the
    trust store immediately; the attestation cache cannot honour it either
    because the authority is no longer listed.
    """
    path = path or os.environ.get(REVOCATION_ENV) or REVOCATION_FILE
    revoked = set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                revoked.add(line[:16])
    except OSError:
        return revoked
    return revoked

def default_search_paths() -> List[str]:
    """Returns the default trust roots, prepending ./keys only when ZTZ_TRUST_LOCAL=1."""
    paths = list(DEFAULT_SEARCH_PATHS)
    if os.environ.get(TRUST_LOCAL_ENV) == "1":
        paths.insert(0, DEFAULT_LOCAL_STORE)
    return paths

def get_default_key_dir() -> str:
    """Returns the primary directory for storing keys (~/.ztz/keys)."""
    return DEFAULT_ZTZ_STORE

def find_private_key(preferred_path: str = None, name: str = "authority") -> str:
    """
    Attempts to locate a private signing key:
    1. preferred_path (if provided and exists)
    2. ./keys/{name}_priv.pem
    3. ~/.ztz/keys/{name}_priv.pem
    4. ~/.zerotrustzone/keys/{name}_priv.pem
    5. ~/.ztz/trusted_keys/{name}_priv.pem
    """
    if preferred_path and os.path.exists(preferred_path):
        return preferred_path
    
    candidates = [
        os.path.join(DEFAULT_LOCAL_STORE, f"{name}_priv.pem"),
        os.path.join(DEFAULT_LOCAL_STORE, f"{name}.pem"),
        os.path.join(DEFAULT_ZTZ_STORE, f"{name}_priv.pem"),
        os.path.join(DEFAULT_ZTZ_STORE, f"{name}.pem"),
        os.path.join(DEFAULT_ZEROTRUSTZONE_STORE, f"{name}_priv.pem"),
        os.path.join(DEFAULT_ZEROTRUSTZONE_STORE, f"{name}.pem"),
        os.path.join(DEFAULT_USER_STORE, f"{name}_priv.pem"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None

class TrustStore:
    def __init__(self, search_paths: List[str] = None):
        if search_paths is None:
            self.search_paths = default_search_paths()
        elif isinstance(search_paths, str):
            self.search_paths = [search_paths]
        else:
            # Filter out None and ensure fallback paths are available if specified paths don't exist
            filtered = [p for p in search_paths if p]
            if not filtered:
                self.search_paths = default_search_paths()
            else:
                self.search_paths = filtered
        self.authorities: Dict[str, Any] = {}
        self.reload()

    def reload(self):
        """Scans search paths and loads all valid public keys, minus revoked IDs."""
        self.authorities.clear()
        self.revoked_keys = load_revoked_key_ids()
        seen_ids = set()
        for path in self.search_paths:
            if not os.path.isdir(path):
                continue
            for ext in ("*.pub.pem", "*_pub.pem", "*.pem"):
                for key_file in glob.glob(os.path.join(path, ext)):
                    # Avoid loading private keys by naming convention
                    if "priv" in os.path.basename(key_file):
                        continue
                    authority_name = os.path.basename(key_file).split(".")[0].replace("_pub", "")
                    try:
                        with open(key_file, "rb") as kf:
                            pub_key = serialization.load_pem_public_key(kf.read())
                    except Exception:
                        continue
                    key_id = public_key_id(pub_key)
                    if key_id in self.revoked_keys:
                        continue  # revoked: never trusted, and cache binding misses
                    if key_id in seen_ids:
                        continue  # same key reached via another pattern or folder
                    seen_ids.add(key_id)
                    if authority_name in self.authorities:
                        # Two different keys share a file name (e.g. authority_pub.pem in two
                        # roots): keep both trusted, the later one under a key-qualified name.
                        authority_name = f"{authority_name}#{key_id[:8]}"
                    self.authorities[authority_name] = {
                        "name": authority_name,
                        "path": key_file,
                        "key": pub_key,
                        "key_id": key_id,
                    }

    def is_revoked(self, key_id: str) -> bool:
        """True if a key ID (or full SHA-256) is in the revocation file."""
        return key_id[:16] in getattr(self, "revoked_keys", load_revoked_key_ids())

    def get_authority(self, name: str) -> Any:
        return self.authorities.get(name)

    def list_authorities(self) -> List[Dict[str, Any]]:
        return list(self.authorities.values())
