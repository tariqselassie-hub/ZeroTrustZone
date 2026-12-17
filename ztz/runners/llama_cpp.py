"""
llama.cpp / llama-cli Pre-Flight Execution Runner for ZTZ.
Intercepts command line arguments, validates model weights and context payloads offline,
and halts execution before process memory allocation if invariants are violated.
"""

import os
import re
import sys
import shutil
import subprocess
from typing import Dict, Iterator, List, Optional, Tuple
from ztz.core.trust_store import TrustStore
from ztz.core.validator import PreFlightValidator
from ztz.core.file_pin import (
    FD_BINDING, NamedLinks, changed_files, load_paths, pass_fds, pin_files, unpin_files,
)
from ztz.ui.banners import (
    print_header,
    print_phase,
    print_audit_table,
    print_lockdown_banner,
    print_summary_card,
)

# Flags whose value is a file llama.cpp loads into memory (weights, adapters, context).
# Every one of these must be attested, or it becomes an unverified side-loading channel.
FILE_FLAGS = frozenset({
    # Weights & adapters
    "-m", "--model",
    "-md", "--model-draft", "--draft-model", "--draft-file",
    "-mv", "--model-vocoder",
    "-mm", "--mmproj",
    "--lora", "--lora-scaled",
    "--control-vector", "--control-vector-scaled",
    "--tokenizer",
    # Context payloads
    "-f", "--file", "--prompt-file", "--in-file",
    "-bf", "--binary-file",
    "-sysf", "--system-prompt-file",
    "--grammar-file",
    "-jf", "--json-schema-file",
    "--chat-template-file",
    "--lookup-cache-file",
    "--cfg-negative-prompt-file",
    "--negative-prompt-file",
    "--control-vector-file",
    "--prompt-cache-file",
    "--trigger-file",
})

# Flags that make llama.cpp fetch weights from the network, bypassing local attestation.
REMOTE_FLAGS = frozenset({
    "-mu", "--model-url",
    "-hf", "-hfr", "--hf-repo",
    "-hff", "--hf-file",
    "-hfd", "-hfrd", "--hf-repo-draft",
    "-hfv", "-hfrv", "--hf-repo-v",
    "-hffv", "--hf-file-v",
    "-dr", "--docker-repo",
    "--mmproj-url",
})

# llama.cpp also reads most flags from LLAMA_ARG_* environment variables
# (LLAMA_ARG_MODEL, LLAMA_ARG_HF_REPO, ...). A file or download named there never
# appears on the command line, so it would load unattested.
_ENV_PREFIX = "LLAMA_ARG_"
_ENV_FILE_MARKERS = (
    "MODEL", "HF_", "HFD_", "MMPROJ", "LORA", "CONTROL_VECTOR", "DOCKER", "URL",
    "PROMPT_FILE", "GRAMMAR_FILE", "JSON_SCHEMA_FILE", "CHAT_TEMPLATE_FILE", "BINARY_FILE",
    "IN_FILE", "LOOKUP_CACHE", "DRAFT_FILE", "NEGATIVE_PROMPT", "KEY_FILE", "TRIGGER",
    "FNAME", "ADAPTER", "VOCODER", "CACHE_FILE",
)

_ENV_MARKER_CACHE: Optional[frozenset] = None


def _env_file_markers() -> frozenset:
    """Markers from config plus every known file/remote flag's env spelling."""
    global _ENV_MARKER_CACHE
    if _ENV_MARKER_CACHE is None:
        markers = set(_ENV_FILE_MARKERS)
        for flag in FILE_FLAGS | REMOTE_FLAGS:
            name = flag.lstrip("-").replace("-", "_").upper()
            markers.add(name)
            parts = name.split("_")
            for i in range(1, len(parts)):
                markers.add("_".join(parts[i:]))
        _ENV_MARKER_CACHE = frozenset(markers)
    return _ENV_MARKER_CACHE

def file_env_overrides(environ) -> List[str]:
    """LLAMA_ARG_* variables that could make llama.cpp load or fetch a file ZTZ never saw."""
    markers = _env_file_markers()
    return sorted(
        name for name in environ
        if name.upper().startswith(_ENV_PREFIX)
        and any(m in name.upper()[len(_ENV_PREFIX):] for m in markers)
    )

def _split_flag(arg: str):
    if arg.startswith("--") and "=" in arg:
        flag, value = arg.split("=", 1)
        return flag, value
    return arg, None

# RustyLlama subcommands whose first positional argument is a model/weight file.
_RUSTYLLAMA_FILE_SUBCOMMANDS = frozenset({"run", "chat", "serve", "bench", "info", "align"})


def _iter_file_args(args: List[str], file_flags: Optional[frozenset] = None) -> Iterator[Tuple[int, str, str, bool]]:
    """
    Yields (index, flag, path, inline) for every file argument; inline means
    args[index] is '--flag=path', otherwise args[index] is the path itself.
    Raises ValueError on argument injection or on remote-fetch flags (see REMOTE_FLAGS).
    """
    file_flags = FILE_FLAGS if file_flags is None else file_flags
    i = 0
    if len(args) >= 2 and args[0] in _RUSTYLLAMA_FILE_SUBCOMMANDS:
        subcmd, target = args[0], args[1]
        if target.startswith("-"):
            raise ValueError(f"Argument Injection Detected: Expected model path after '{subcmd}', got '{target}'")
        yield 1, subcmd, target, False
        i = 2
    while i < len(args):
        flag, value = _split_flag(args[i])
        if flag in REMOTE_FLAGS:
            raise ValueError(
                f"Remote model fetch '{flag}' is forbidden: weights must be local and attested"
            )
        if flag in file_flags:
            inline = value is not None
            if not inline:
                if i + 1 >= len(args):
                    raise ValueError(f"Flag '{flag}' is missing its file path")
                value = args[i + 1]
                i += 1
            if value.startswith("-"):
                raise ValueError(f"Argument Injection Detected: Expected file path, got flag '{value}'")
            yield i, flag, value, inline
        i += 1

# Flags that take a FILE but are outputs, not inputs: treating them as
# attestation targets would pin/create a log the user has not written yet.
_OUTPUT_FILE_FLAGS = frozenset({"--log-file", "--output-file", "--save-file"})

_HELP_FLAG_CACHE: Dict[str, frozenset] = {}
_HELP_FLAG_RE = re.compile(
    r"(?<!\S)(--?[A-Za-z0-9][A-Za-z0-9-]*(?:\s*,\s*--?[A-Za-z0-9][A-Za-z0-9-]*)*)\s+([A-Z][A-Z0-9_]*)"
)


def parse_help_file_flags(text: str) -> set:
    """Pull flags whose help metavar is FILE/PATH/FNAME out of `--help` output."""
    flags = set()
    for line in text.splitlines():
        for match in _HELP_FLAG_RE.finditer(line):
            meta = match.group(2)
            if any(tok in meta for tok in ("FILE", "PATH", "FNAME")):
                for flag in match.group(1).split(","):
                    flags.add(flag.strip())
    return flags


def file_flags_from_help(text: str) -> set:
    return {f for f in parse_help_file_flags(text) if f not in _OUTPUT_FILE_FLAGS}


def help_file_flags(llama_bin: str) -> set:
    """Ask the real binary for file-taking flags, cached per executable path.

    This catches newly added llama.cpp options without a ZTZ release. If the
    binary cannot be queried, we fall back to the static list. Set
    ZTZ_DISABLE_FLAG_DISCOVERY=1 to skip the --help probe entirely.
    """
    if os.environ.get("ZTZ_DISABLE_FLAG_DISCOVERY") == "1":
        return set()
    exe = shutil.which(llama_bin) or llama_bin
    key = os.path.abspath(exe)
    if key in _HELP_FLAG_CACHE:
        return _HELP_FLAG_CACHE[key]
    flags = set()
    # Only query a real executable; this also keeps tests/mocks that inject a
    # bogus name from accidentally invoking it.
    if not os.path.isfile(exe):
        _HELP_FLAG_CACHE[key] = flags
        return flags
    try:
        proc = subprocess.run(
            [exe, "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            shell=False,
        )
        flags = file_flags_from_help((proc.stdout or "") + (proc.stderr or ""))
    except Exception:
        flags = set()
    _HELP_FLAG_CACHE[key] = flags
    return flags


def extract_target_files(args: List[str], llama_bin: Optional[str] = None) -> List[str]:
    """
    Extracts every file llama.cpp would load from its CLI arguments.

    Uses FILE_FLAGS plus any FILE/PATH/FNAME flags advertised by the binary's
    own `--help`. Raises ValueError on argument injection or on remote-fetch
    flags (see REMOTE_FLAGS).
    """
    flags = set(FILE_FLAGS)
    if llama_bin:
        flags |= help_file_flags(llama_bin)
    return [path for _, _, path, _ in _iter_file_args(args, flags)]

def bind_target_files(args: List[str], mapping: Dict[str, str], llama_bin: Optional[str] = None) -> List[str]:
    """Returns a copy of args with every file argument replaced by mapping[path]."""
    flags = set(FILE_FLAGS)
    if llama_bin:
        flags |= help_file_flags(llama_bin)
    bound = list(args)
    for i, flag, path, inline in _iter_file_args(args, flags):
        new = mapping.get(path, path)
        bound[i] = f"{flag}={new}" if inline else new
    return bound

# llama.cpp only loads sibling shards when the given path is the first split,
# named exactly <prefix>-00001-of-NNNNN.gguf (llama_split_prefix), and then opens
# <prefix>-0000i-of-NNNNN.gguf by name.
_SPLIT_HEAD = re.compile(r"^(?P<prefix>.+)-00001-of-(?P<count>\d{5})\.gguf$")

def split_shards(path: str) -> List[str]:
    """All shards llama.cpp would load for path (just [path] if it is not a split head)."""
    m = _SPLIT_HEAD.match(path)
    if not m or int(m["count"]) < 2:
        return [path]
    count = int(m["count"])
    return [f"{m['prefix']}-{i:05d}-of-{count:05d}.gguf" for i in range(1, count + 1)]

def expand_split_targets(targets: List[str]) -> List[str]:
    """targets plus every sibling shard of split GGUF heads, in order, without duplicates."""
    return list(dict.fromkeys(s for t in targets for s in split_shards(t)))

def _link_split_shards(targets: List[str], bound: Dict[str, str]) -> Optional[NamedLinks]:
    """
    Linux: the runtime gets /proc/self/fd/N paths, which carry no shard name, so
    llama.cpp could not find a split model's siblings. Give each split head a
    NamedLinks folder of shard-named links to the pinned descriptors and point the
    head's argument there (updates bound in place). None if there is no split.
    """
    heads = [t for t in dict.fromkeys(targets) if len(split_shards(t)) > 1]
    if not FD_BINDING or not heads:
        return None
    links = NamedLinks((split_shards(h) for h in heads), bound)
    for head in heads:
        bound[head] = links.paths[head]
    return links

def run_llama_protected(
    llama_bin: str,
    safe_args: List[str],
    trust_store: TrustStore,
    use_cache: bool = True,
) -> int:
    """
    Executes llama.cpp within the ZTZ pre-flight quarantine boundary.
    """
    print_header()
    print_phase(1, "Cryptographic Invariant & Attestation Audit")

    # Mitigate CWE-78 by resolving and validating the executable via shutil.which
    safe_bin = shutil.which(llama_bin)
    if not safe_bin:
        print(f"[ZTZ ERROR] Binary not found or not executable: {llama_bin}", file=sys.stderr)
        return 127

    env_files = file_env_overrides(os.environ)
    if env_files:
        print_lockdown_banner(
            failed_target="<environment>",
            reason=f"{', '.join(env_files)} set: llama.cpp would load files named there without "
                   "attestation. Unset them and pass the files as flags instead.",
        )
        return 1

    try:
        targets = extract_target_files(safe_args, llama_bin=safe_bin)
    except ValueError as e:
        print_lockdown_banner(failed_target="<command line>", reason=str(e))
        return 1

    if not targets:
        # Never hand an unverified command line to the runtime by default.
        # --help/--version and an explicit escape hatch remain available.
        if os.environ.get("ZTZ_ALLOW_NO_FILES") == "1" or any(
            a in ("-h", "--help", "--version") for a in safe_args
        ):
            print("[ZTZ] No file targets; allowed non-inference invocation.\n")
            cmd = [safe_bin] + safe_args
            return subprocess.run(cmd, check=False, shell=False, close_fds=True).returncode
        print_lockdown_banner(
            failed_target="<command line>",
            reason="No model/file arguments found; refusing to execute without pre-flight attestation. "
                   "Use --help/--version for non-inference commands, or set ZTZ_ALLOW_NO_FILES=1.",
        )
        return 1

    # Sibling shards of a split GGUF are loaded too, so they are attested and pinned too.
    files = expand_split_targets(targets)

    # TOCTOU Protection: pin files before validation, hold until the runtime exits
    try:
        pins = pin_files(files)
    except OSError as e:
        print_lockdown_banner(
            failed_target=e.filename or "<unknown>",
            reason=f"LOCK_FAILED: cannot pin file against modification ({e.strerror}). "
                   "Another process may have it open for writing.",
        )
        return 1
    split_links = None
    try:
        bound = load_paths(pins)
        with PreFlightValidator(trust_store, use_cache=use_cache, strict_formats=True) as validator:
            all_clean, rows, elapsed = validator.audit_batch(files, read_paths=bound)

        # Print the structured Unicode audit table
        print_audit_table(rows)

        passed_count = sum(1 for r in rows if r["status"] in ("VERIFIED", "VERIFIED_CACHE"))
        failed_count = len(rows) - passed_count

        if not all_clean:
            failed_item = next(r for r in rows if r["status"] not in ("VERIFIED", "VERIFIED_CACHE"))
            print_lockdown_banner(
                failed_target=failed_item["full_path"],
                reason=f"{failed_item['status']}: {failed_item.get('error')}",
            )
            print_summary_card(
                status="CRITICAL LOCKDOWN (ABORTED)",
                total_checked=len(rows),
                passed=passed_count,
                failed=failed_count,
                duration_sec=elapsed,
            )
            # Abort before memory allocation
            return 1

        print_summary_card(
            status="PASS (INVARIANTS CONFIRMED)",
            total_checked=len(rows),
            passed=passed_count,
            failed=failed_count,
            duration_sec=elapsed,
        )

        split_links = _link_split_shards(targets, bound)

        changed = changed_files(pins)
        if changed or (split_links and not split_links.intact()):
            print_lockdown_banner(
                failed_target=changed[0] if changed else split_links.root,
                reason="MODIFIED_AFTER_PIN: file changed or was replaced during verification",
            )
            return 1

        print_phase(2, f"Passing Execution to Runtime Binary: {os.path.basename(safe_bin)}")
        # Linux: the runtime opens the verified descriptors (/proc/self/fd/N), not the paths;
        # split heads point into split_links, whose shard-named links lead to the descriptors.
        cmd = [safe_bin] + bind_target_files(safe_args, bound, llama_bin=safe_bin)

        proc = subprocess.Popen(cmd, shell=False, close_fds=True, pass_fds=pass_fds(pins))
        proc.wait()
        return proc.returncode
    except FileNotFoundError:
        print(f"\n[ZTZ ERROR] Target inference binary not found: {llama_bin}", file=sys.stderr)
        return 127
    finally:
        if split_links:
            split_links.close()
        unpin_files(pins)
