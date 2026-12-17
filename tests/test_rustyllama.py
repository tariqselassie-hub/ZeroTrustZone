"""
Integration & unit tests for RustyLlama CLI and HTTP proxy support.
"""

import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer

from ztz.core.crypto import ZTZSigner, generate_keypair
from ztz.core.trust_store import TrustStore
from ztz.runners.llama_cpp import bind_target_files, extract_target_files
from ztz.runners.proxy import InferenceProxy, build_app
from ztz.runners import service


class TestRustyLlamaCLI(unittest.TestCase):
    def test_extract_and_bind_rustyllama_subcommands_and_tokenizer(self):
        for subcmd in ("run", "chat", "serve", "bench", "info", "align"):
            with self.subTest(subcmd=subcmd):
                args = [subcmd, "models/qwen.gguf", "--tokenizer", "tok/qwen.json", "--port", "8080"]
                self.assertEqual(extract_target_files(args), ["models/qwen.gguf", "tok/qwen.json"])
                bound = bind_target_files(
                    args,
                    {"models/qwen.gguf": "/fd/3", "tok/qwen.json": "/fd/4"},
                )
                self.assertEqual(bound, [subcmd, "/fd/3", "--tokenizer", "/fd/4", "--port", "8080"])

    def test_rejects_flag_injection_after_subcommand(self):
        with self.assertRaises(ValueError):
            extract_target_files(["run", "--model"])

    def test_json_tokenizer_and_ssti_chat_template_in_strict_mode(self):
        from ztz.core.validator import PreFlightValidator

        tmp = tempfile.mkdtemp()
        try:
            keys_dir = os.path.join(tmp, "keys")
            priv, _ = generate_keypair(out_dir=keys_dir, name="tok-auth")
            safe_tok = os.path.join(tmp, "tokenizer.json")
            with open(safe_tok, "w", encoding="utf-8") as f:
                f.write('{"version": "1.0", "model": {"type": "BPE"}}')
            ZTZSigner(priv).sign_file(safe_tok)

            evil_tok = os.path.join(tmp, "tokenizer_config.json")
            with open(evil_tok, "w", encoding="utf-8") as f:
                f.write('{"chat_template": "{{ \'\'.__class__.__mro__[1].__subclasses__() }}"}')
            ZTZSigner(priv).sign_file(evil_tok)

            with PreFlightValidator(TrustStore([keys_dir]), use_cache=False, strict_formats=True) as v:
                ok_row = v.validate_file(safe_tok)
                bad_row = v.validate_file(evil_tok)

            self.assertEqual(ok_row["status"], "VERIFIED")
            self.assertEqual(ok_row["format"], "JSON")
            self.assertEqual(bad_row["status"], "UNSAFE_FORMAT")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_service_config_roundtrip_with_rustyllama(self):
        tmp = tempfile.mkdtemp()
        try:
            svc_path = os.path.join(tmp, "ztz-proxy.xml")
            cfg = service.ServiceConfig(
                port=11434,
                upstream_port=8080,
                backend="rustyllama",
                model_files=[os.path.join(tmp, "model.gguf"), os.path.join(tmp, "tok.json")],
                strict_shield=True,
                log_file=os.path.join(tmp, "proxy.log"),
            )
            with patch("ztz.runners.service.service_file", return_value=svc_path):
                self.assertEqual(service.install(cfg, platform="windows", runner=lambda _c: 0), 0)
                loaded = service.load_installed_config(platform="windows")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.backend, "rustyllama")
            self.assertEqual(loaded.upstream_port, 8080)
            self.assertTrue(loaded.strict_shield)
            self.assertEqual(
                [os.path.abspath(p) for p in loaded.model_files],
                [os.path.abspath(p) for p in cfg.model_files],
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestRustyLlamaProxy(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.mkdtemp()
        self.keys_dir = os.path.join(self.tmp, "keys")
        priv, _ = generate_keypair(out_dir=self.keys_dir, name="rusty-auth")
        self.trust_store = TrustStore([self.keys_dir])

        self.model_path = os.path.join(self.tmp, "model.gguf")
        with open(self.model_path, "wb") as f:
            f.write(b"GGUF\x03\x00\x00\x00" + b"\x00" * 32)
        ZTZSigner(priv).sign_file(self.model_path)

        # Mock RustyLlama upstream HTTP server (/health + /v1/chat/completions; no /api/show)
        async def handle_health(_request):
            return web.json_response({"status": "ok", "backend": "numrust", "engine": "RustyLlama Sovereign Inference Engine"})

        async def handle_chat(request):
            payload = await request.json()
            return web.json_response({"ok": True, "echo": payload})

        upstream_app = web.Application()
        upstream_app.router.add_get("/health", handle_health)
        upstream_app.router.add_post("/v1/chat/completions", handle_chat)
        self.upstream = TestServer(upstream_app)
        await self.upstream.start_server()

    async def asyncTearDown(self):
        await self.upstream.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_rustyllama_proxy_requires_model_files(self):
        proxy = InferenceProxy(
            self.trust_store,
            upstream_port=self.upstream.port,
            use_cache=False,
            backend="rustyllama",
            model_files=[],
        )
        srv = TestServer(build_app(proxy))
        await srv.start_server()
        try:
            async with ClientSession() as session:
                async with session.post(
                    srv.make_url("/v1/chat/completions"),
                    json={"messages": [{"role": "user", "content": "hello"}]},
                ) as resp:
                    self.assertEqual(resp.status, 403)
        finally:
            await srv.close()

    async def test_rustyllama_auto_detect_and_attested_forwarding(self):
        proxy = InferenceProxy(
            self.trust_store,
            upstream_port=self.upstream.port,
            use_cache=False,
            backend="auto",
            model_files=[self.model_path],
        )
        srv = TestServer(build_app(proxy))
        await srv.start_server()
        try:
            async with ClientSession() as session:
                async with session.post(
                    srv.make_url("/v1/chat/completions"),
                    json={"model": "rusty-llama", "messages": [{"role": "user", "content": "hi"}]},
                ) as resp:
                    self.assertEqual(resp.status, 200)
                    data = await resp.json()
                    self.assertTrue(data["ok"])
        finally:
            await srv.close()
