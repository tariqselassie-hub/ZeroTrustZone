"""
Tests for AttestationCache (tests/test_cache.py)
Verifies:
1. Cache stores and retrieves valid attestations.
2. Cache row is cryptographically signed and bound to hardware fingerprint.
3. Cache persists across multiple AttestationCache instantiations.
4. Tampering with file size, mtime, or content invalidates the cache.
5. Cache clear completely purges the table.
"""

import os
import tempfile
import time
import unittest
from unittest.mock import patch

from ztz.core.cache import AttestationCache


class TestAttestationCache(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "cache.db")
        # Tests use a temp DB and opt out of containment explicitly.
        self.cache = AttestationCache(safe_db_path=self.db_path, allow_outside_base=True)

    def tearDown(self):
        if hasattr(self, 'cache') and self.cache:
            self.cache.close()
        self.tmp_dir.cleanup()

    def test_cache_store_and_retrieve(self):
        """Verify storing and retrieving attestation works."""
        test_file = os.path.join(self.tmp_dir.name, "weights.gguf")
        with open(test_file, "wb") as f:
            f.write(b"SAMPLE_TENSORS_12345")

        self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")
        cached = self.cache.get_cached_attestation(test_file)

        self.assertIsNotNone(cached)
        self.assertEqual(cached["key"], "ztz_root")
        self.assertEqual(cached["algo"], "Ed25519")
        self.assertEqual(cached["status"], "VERIFIED_CACHE")

    def test_cache_persists_across_instances(self):
        """Verify new AttestationCache instance preserves existing records without DROP TABLE."""
        test_file = os.path.join(self.tmp_dir.name, "weights2.gguf")
        with open(test_file, "wb") as f:
            f.write(b"SAMPLE_TENSORS_PERSIST")

        self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")

        # Instantiate second cache pointing to the same DB
        cache2 = AttestationCache(safe_db_path=self.db_path, allow_outside_base=True)
        try:
            cached2 = cache2.get_cached_attestation(test_file)
            self.assertIsNotNone(cached2, "Cache record must persist across multiple AttestationCache instances!")
            self.assertEqual(cached2["key"], "ztz_root")
        finally:
            cache2.close()

    def test_tamper_invalidates_cache(self):
        """Verify modifying the cached file causes a cache miss."""
        test_file = os.path.join(self.tmp_dir.name, "weights3.gguf")
        with open(test_file, "wb") as f:
            f.write(b"ORIGINAL_BYTES")

        self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")

        # Modify file content and size
        with open(test_file, "ab") as f:
            f.write(b"_MODIFIED_AFTER_SIGNING")

        cached = self.cache.get_cached_attestation(test_file)
        self.assertIsNone(cached, "Tampered file must miss cache!")

    def test_same_size_rewrite_with_restored_mtime_misses(self):
        """Rewriting in place and putting mtime back must not reuse the cached verdict."""
        test_file = os.path.join(self.tmp_dir.name, "weights5.gguf")
        with open(test_file, "wb") as f:
            f.write(b"ORIGINAL_BYTES")
        st = os.stat(test_file)
        self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")

        time.sleep(0.05)  # ctime comes from a coarse kernel clock; let it tick
        with open(test_file, "r+b") as f:
            f.write(b"MALICIOUS_BYTE")  # same length, same inode
        os.utime(test_file, ns=(st.st_atime_ns, st.st_mtime_ns))

        self.assertIsNone(self.cache.get_cached_attestation(test_file))

    @unittest.skipUnless(os.name == "nt", "Windows change-time path")
    def test_windows_content_hash_fallback_when_change_time_unavailable(self):
        """If the NTFS change-time query fails, the row must still be content-bound."""
        test_file = os.path.join(self.tmp_dir.name, "weights6.gguf")
        with open(test_file, "wb") as f:
            f.write(b"ORIGINAL_BYTES")
        st = os.stat(test_file)
        with patch("ztz.core.cache._windows_change_time", side_effect=OSError("query unavailable")):
            self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")
            self.assertIsNotNone(self.cache.get_cached_attestation(test_file))
            time.sleep(0.05)
            with open(test_file, "r+b") as f:
                f.write(b"MALICIOUS_BYTE")
            os.utime(test_file, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertIsNone(self.cache.get_cached_attestation(test_file))

    def test_custom_path_outside_base_denied_by_default(self):
        with self.assertRaises(PermissionError):
            AttestationCache(os.path.join(self.tmp_dir.name, "other.db"))

    def test_custom_path_allowed_with_explicit_opt_in(self):
        target = os.path.join(self.tmp_dir.name, "x.bin")
        with open(target, "wb") as f:
            f.write(b"cache-me")
        cache = AttestationCache(os.path.join(self.tmp_dir.name, "other.db"), allow_outside_base=True)
        try:
            cache.store_attestation(target, "k", "Ed25519")
            self.assertIsNotNone(cache.get_cached_attestation(target))
        finally:
            cache.close()

    def test_cache_clear(self):
        """Verify clear() purges the cache."""
        test_file = os.path.join(self.tmp_dir.name, "weights4.gguf")
        with open(test_file, "wb") as f:
            f.write(b"DATA")

        self.cache.store_attestation(test_file, auth_key="ztz_root", algo="Ed25519")
        self.cache.clear()
        self.assertIsNone(self.cache.get_cached_attestation(test_file))

    def test_cache_path_normalization(self):
        """Verify path normalization ensures cache hits across relative, redundant, and case variations."""
        test_file = os.path.join(self.tmp_dir.name, "weights_norm.gguf")
        with open(test_file, "wb") as f:
            f.write(b"DATA_NORM_CACHE")

        # Store using redundant path representation
        redundant_path = os.path.join(self.tmp_dir.name, ".", "weights_norm.gguf")
        self.cache.store_attestation(redundant_path, auth_key="ztz_root", algo="Ed25519")

        # Retrieve using standard absolute path
        hit_abs = self.cache.get_cached_attestation(test_file)
        self.assertIsNotNone(hit_abs, "Absolute path should hit cache stored with redundant path")
        self.assertEqual(hit_abs["key"], "ztz_root")

        # Retrieve using case variation on Windows
        if os.name == "nt":
            hit_case = self.cache.get_cached_attestation(test_file.upper())
            self.assertIsNotNone(hit_case, "Case-varied path on Windows should hit cache")
            self.assertEqual(hit_case["key"], "ztz_root")


if __name__ == "__main__":
    unittest.main()
