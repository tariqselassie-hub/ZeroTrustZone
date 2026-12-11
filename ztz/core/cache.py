"""
Instant Model Attestation Cache for ZTZ.
Eliminates full SHA-256 streaming on warm model loads by caching inode/mtime/size
and cryptographically binding the cache row to the local machine fingerprint via HMAC.
"""

import sqlite3
import os
import sys
import hmac
import hashlib
import pathlib
from typing import Callable, Optional
from ztz.core.fingerprint import HardwareFingerprint

CACHE_DB_PATH = os.path.expanduser("~/.ztz/cache.db")


def _windows_change_time(path: str) -> int:
    """Windows change time (last metadata update) in ns.

    Windows' st_ctime is creation time, so it cannot detect an in-place rewrite
    with a restored mtime. GetFileInformationByHandleEx exposes the real
    change time; fall back to st_ctime_ns if the call is unavailable.
    """
    import ctypes
    from ctypes import wintypes

    class FILE_BASIC_INFO(ctypes.Structure):
        _fields_ = [
            ("CreationTime", wintypes.FILETIME),
            ("LastAccessTime", wintypes.FILETIME),
            ("LastWriteTime", wintypes.FILETIME),
            ("ChangeTime", wintypes.FILETIME),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    get_info = kernel32.GetFileInformationByHandleEx
    get_info.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    get_info.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    FileBasicInfo = 0  # FILE_INFO_BY_HANDLE_CLASS::FileBasicInfo

    # Query-only handle: allow all sharing so it can inspect a file that a
    # writer currently holds open (e.g. a pinned model during a load).
    handle = create_file(
        os.path.abspath(path), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, None,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None,
    )
    if handle == wintypes.HANDLE(-1).value or handle is None:
        raise OSError(ctypes.get_last_error(), "could not open file for change time", path)
    try:
        info = FILE_BASIC_INFO()
        if not get_info(handle, FileBasicInfo, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "could not query change time", path)
    finally:
        close_handle(handle)

    def ft_ns(ft) -> int:
        return ((ft.dwHighDateTime << 32) | ft.dwLowDateTime) * 100

    return ft_ns(info.ChangeTime)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class AttestationCache:
    def __init__(self, safe_db_path=CACHE_DB_PATH, allow_outside_base: bool = False):
        self.db_path = str(pathlib.Path(safe_db_path).expanduser().resolve())

        # Security invariant: keep the cache inside ~/.ztz unless a caller
        # explicitly opts out (tests / advanced deployments). The old code
        # skipped containment for every custom path.
        base_dir = pathlib.Path("~/.ztz").expanduser().resolve()
        target_path = pathlib.Path(self.db_path)
        if not allow_outside_base and not target_path.is_relative_to(base_dir):
            raise PermissionError(
                f"CRITICAL: Attestation cache path breached containment boundary: {self.db_path}"
            )
            
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        # Validation may run on a worker thread (e.g. the async proxy); callers serialize access.
        self.safe_conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._set_pragmas()
        self._init_db()
        self.machine_key = HardwareFingerprint.compute_fingerprint().encode('utf-8')

    def _set_pragmas(self):
        self.safe_conn.execute("PRAGMA journal_mode = WAL;", ())  # karnak: ignore
        self.safe_conn.execute("PRAGMA synchronous = NORMAL;", ())
        self.safe_conn.execute("PRAGMA busy_timeout = 5000;", ())

    def _init_db(self):
        self.safe_conn.execute('''
            CREATE TABLE IF NOT EXISTS attestation_cache (
                file_path TEXT PRIMARY KEY,
                inode INTEGER,
                size INTEGER,
                mtime_ns INTEGER,
                auth_key TEXT,
                algo TEXT,
                signature TEXT,
                content_hash TEXT
            )
        ''', ())
        cols = {row[1] for row in self.safe_conn.execute("PRAGMA table_info(attestation_cache)")}
        if "content_hash" not in cols:
            # Upgrade path for databases created before this column existed.
            self.safe_conn.execute("ALTER TABLE attestation_cache ADD COLUMN content_hash TEXT")
        self.safe_conn.commit()

    @staticmethod
    def normalize_cache_path(file_path: str) -> str:
        """Normalizes file path for stable cache indexing across relative/absolute and Windows casing."""
        return os.path.normcase(os.path.abspath(file_path))

    def _resolve_inode(self, file_path: str, stat_ino: int) -> Optional[int]:
        if stat_ino != 0:
            return stat_ino
        if sys.platform == "win32":
            # On Windows NTFS/FAT, os.stat.st_ino may be 0; compute stable 56-bit pseudo-inode from path
            normalized = self.normalize_cache_path(file_path).encode('utf-8')
            return int(hashlib.sha256(normalized).hexdigest()[:14], 16)
        return None

    def _change_ns(self, path: str, stat: os.stat_result) -> Optional[int]:
        """Change time used for anti-rollback binding, or None if unavailable.

        POSIX: st_ctime (userspace cannot set it). Windows: st_ctime is creation
        time, so query the real change time; if the query is unavailable we return
        None and callers fall back to a content hash rather than trusting mtime.
        """
        if os.name == "nt":
            try:
                return _windows_change_time(path)
            except OSError:
                return None
        return stat.st_ctime_ns

    def _sign_row(self, file_path, inode, size, mtime_ns, auth_key, algo, binding="", ctime_ns=0,
                  content_hash: str = "") -> str:
        # ctime is signed but not stored: userspace can restore mtime after rewriting a
        # file in place, never ctime (POSIX), so such a rewrite fails the HMAC check.
        # On Windows where the change-time query is unavailable, content_hash is a
        # full SHA-256 of the bytes and is signed in its place.
        payload = (
            f"{file_path}:{inode}:{size}:{mtime_ns}:{auth_key}:{algo}:{binding}:"
            f"{ctime_ns}:{content_hash}"
        ).encode('utf-8')
        return hmac.new(self.machine_key, payload, hashlib.sha256).hexdigest()

    def get_cached_attestation(
        self,
        file_path: str,
        binding_for: Optional[Callable[[str], Optional[str]]] = None,
        stat_path: Optional[str] = None,
    ):
        """
        Returns the cached attestation for file_path, or None on any miss.
        binding_for(auth_key) must reproduce the binding passed to store_attestation
        (e.g. a digest of the .sig and the authority's public key); returning None
        means the authority is no longer trusted and forces a miss.
        stat_path (e.g. a pinned /proc/self/fd/N) is stat'ed instead of file_path, so
        the hit describes the file that will actually be loaded.
        """
        norm_file_path = self.normalize_cache_path(file_path)
        stat_path = stat_path or file_path
        if not os.path.exists(stat_path):
            return None
            
        stat = os.stat(stat_path)
        size, mtime_ns = stat.st_size, stat.st_mtime_ns
        inode = self._resolve_inode(norm_file_path, stat.st_ino)
        
        if inode is None:
            return None # Unstable inode on remote/unsupported NAS share
            
        cur = self.safe_conn.execute('SELECT inode, size, mtime_ns, auth_key, algo, signature, content_hash FROM attestation_cache WHERE file_path = ?', (norm_file_path,))
        row = cur.fetchone()
        if not row:
            return None
            
        c_inode, c_size, c_mtime_ns, c_auth_key, c_algo, c_signature, c_content_hash = row
        
        # Verify filesystem metadata hasn't changed
        if c_inode != inode or c_size != size or c_mtime_ns != mtime_ns:
            return None
            
        binding = binding_for(c_auth_key) if binding_for else ""
        if binding is None:
            return None # Authority revoked or signature material changed

        # Anti-rollback: use the real change time when available; otherwise the
        # row must carry a content hash and the bytes must still match it.
        change_ns = self._change_ns(stat_path, stat)
        content_hash = c_content_hash or ""
        if change_ns is None:
            if not content_hash:
                return None
            if not hmac.compare_digest(_sha256_file(stat_path), content_hash):
                return None

        # Verify the cryptographic signature of the cache row (Machine Binding + Anti-Tamper)
        expected_sig = self._sign_row(
            norm_file_path, c_inode, c_size, c_mtime_ns, c_auth_key, c_algo, binding,
            change_ns if change_ns is not None else -1, content_hash=content_hash,
        )
        if not hmac.compare_digest(c_signature, expected_sig):
            return None # Tampered cache row
            
        return {
            "key": c_auth_key,
            "algo": c_algo,
            "status": "VERIFIED_CACHE",
            "error": None
        }

    def store_attestation(self, file_path: str, auth_key: str, algo: str, binding: str = "",
                          stat_path: Optional[str] = None):
        norm_file_path = self.normalize_cache_path(file_path)
        stat_path = stat_path or file_path
        if not os.path.exists(stat_path):
            return
        stat = os.stat(stat_path)
        size, mtime_ns = stat.st_size, stat.st_mtime_ns
        inode = self._resolve_inode(norm_file_path, stat.st_ino)
        
        if inode is None:
            return # Don't cache unstable inodes
            
        change_ns = self._change_ns(stat_path, stat)
        content_hash = "" if change_ns is not None else _sha256_file(stat_path)
        signature = self._sign_row(
            norm_file_path, inode, size, mtime_ns, auth_key, algo, binding,
            change_ns if change_ns is not None else -1, content_hash=content_hash,
        )
        
        self.safe_conn.execute('''
            INSERT OR REPLACE INTO attestation_cache (file_path, inode, size, mtime_ns, auth_key, algo, signature, content_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (norm_file_path, inode, size, mtime_ns, auth_key, algo, signature, content_hash))
        self.safe_conn.commit()
        
    def clear(self):
        self.safe_conn.execute('DELETE FROM attestation_cache', ())
        self.safe_conn.commit()

    def close(self):
        if hasattr(self, 'safe_conn') and self.safe_conn:
            self.safe_conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

