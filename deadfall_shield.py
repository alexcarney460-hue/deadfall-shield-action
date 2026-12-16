#!/usr/bin/env python3
"""Deadfall Shield — Live Active-Defense Repo/PR Security Auditor & Closed-Loop Auto-Patcher.

Connects any local git repository, changed PR diff, or file list to Deadfall Security's
live Strict-ZDR inference gateway (`https://deadfall-api.fly.dev/v1`):
  - Overwatch Triage (`deadfall/active-defense-35b-a3b`): blind structured security audit
    with CWE, severity, line number, blast radius, and recommended fix.
  - Remediation Patcher (`deadfall/remediation-35b-a3b`): closed-loop patch synthesis in an
    isolated sandbox copy with syntax validation, real `--test-cmd` execution, Overwatch
    re-audit verification, and automatic failure-feedback retry.

Safety invariants:
  - Dry-run by default (zero mutations to the live repository unless `--apply` is passed
    AND every syntax, test, and re-audit gate passes).
  - Secret-file & secret-content fail-closed scanner blocks keys/tokens BEFORE any API call.
  - Strict path containment (blocks `..`, absolute escapes, and symlink escapes).
  - Strict RFC-8259 UTF-8 / finite-number / whitespace JSON & WHATWG SSE parsing.
  - HTTP 3xx redirect blocking (`_NoRedirectHandler`) protects gateway bearer credentials.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote
import ast
import ctypes
import difflib
import errno
import fnmatch
import http.client
import ipaddress
import json
import locale
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

GATEWAY_ENV_PATH = Path.home() / "keys/deadfall-api-gateway.env"
DEFAULT_GATEWAY_URL = "https://deadfall-api.fly.dev/v1/chat/completions"
TRIAGE_MODEL = "deadfall/active-defense-35b-a3b"
REMED_MODEL = "deadfall/remediation-35b-a3b"
DEFAULT_STATE_DIR = Path.home() / ".local/state/deadfall-shield"

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
VALID_SEVERITIES = frozenset(SEVERITY_ORDER.keys())

CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".sh",
        ".zsh",
        ".bash",
        ".sql",
        ".rb",
        ".java",
        ".kt",
        ".php",
        ".yaml",
        ".yml",
        ".toml",
        ".dockerfile",
    }
)

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".next",
        "dist",
        "build",
        "target",
        "keys",
        ".ssh",
        "private_lockbox",
        "datasets",
        "certificates",
        "staged_orders",
    }
)
EXCLUDED_DIRS_CF = frozenset(d.casefold() for d in EXCLUDED_DIRS)


def _git_exclude_dir_pathspecs() -> list[str]:
    specs: list[str] = ["--", "."]
    for pat in (*sorted(EXCLUDED_DIRS), *EXCLUDED_FILE_GLOBS):
        specs.append(f":(exclude,icase,glob)**/{pat}/**")
        specs.append(f":(exclude,icase,glob){pat}/**")
    return specs


def _walk_nofollow_scandir(top: Path, *, onerror: Any = None):
    """Iterative top-down os.scandir walk that NEVER calls DirEntry.is_dir(follow_symlinks=True) on symlinks."""
    stack: list[Path] = [top]
    while stack:
        cur = stack.pop()
        dirnames: list[str] = []
        filenames: list[str] = []
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            filenames.append(entry.name)
                        elif entry.is_dir(follow_symlinks=False):
                            dirnames.append(entry.name)
                        else:
                            filenames.append(entry.name)
                    except OSError as exc:
                        if onerror is not None:
                            onerror(exc)
        except OSError as exc:
            if onerror is not None:
                onerror(exc)
            continue
        yield str(cur), dirnames, filenames
        for d in reversed(dirnames):
            stack.append(cur / d)


def _is_bare_git_dir_nofollow(p: Path, *, resolve_symlink_fn: Any = None, is_excluded_fn: Any = None) -> bool:
    """Detect a bare Git directory safely: supports symlinked objects/refs/HEAD pointing to Git stores while never follow-statting excluded repo dirs."""
    for name, want_dir in (("objects", True), ("refs", True), ("HEAD", False)):
        entry_p = p / name
        try:
            st = os.lstat(str(entry_p))
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            if resolve_symlink_fn is None:
                return False
            try:
                res_p, hit_excl = resolve_symlink_fn(entry_p)
            except Exception:
                return False
            if hit_excl or (is_excluded_fn is not None and is_excluded_fn(res_p)):
                return False
            try:
                st = os.stat(str(res_p))
            except OSError:
                return False
        if want_dir and not stat.S_ISDIR(st.st_mode):
            return False
        if not want_dir and not stat.S_ISREG(st.st_mode):
            return False
    return True

EXCLUDED_FILE_GLOBS: tuple[str, ...] = (
    ".env*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.crt",
    "*.pub",
    "id_rsa*",
    "id_ed25519*",
    "*secret*",
    "*credential*",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "*.min.js",
    "*.min.css",
)

SECRET_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("deadfall_live_key", re.compile(r"\bdf_live_[A-Za-z0-9_-]{16,}\b")),
    ("openai_or_stripe_sk", re.compile(r"\bsk-(?:live|proj|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("bearer_literal", re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9._-]{24,}", re.I)),
)

# ANSI styling
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler, urllib.request.HTTPDefaultErrorHandler):
    def _raise_closed(self, url: str, code: int, msg: str, headers: Any, fp: Any) -> Any:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        err = urllib.error.HTTPError(url, code, msg, headers, None)
        try:
            err.close()
        except KeyError:
            pass
        raise err

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._raise_closed(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked to protect Deadfall bearer credentials",
            headers,
            fp,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return self._raise_closed(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked to protect Deadfall bearer credentials",
            headers,
            fp,
        )

    def http_error_default(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._raise_closed(req.full_url, code, msg, headers, fp)


def _reject_json_constant(tok: str) -> Any:
    raise ValueError(f"Non-RFC8259 JSON constant rejected: {tok!r}")


def _parse_finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float overflow rejected: {tok!r}")
    return val


def _check(cond: bool, msg: str = "") -> None:
    if not cond:
        raise AssertionError(msg or "deadfall-shield check failed")


DEADFALL_ASCII_LINES: tuple[str, ...] = (
    "██████╗ ███████╗ █████╗ ██████╗ ███████╗ █████╗ ██╗     ██╗     ",
    "██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║     ██║     ",
    "██║  ██║█████╗  ███████║██║  ██║█████╗  ███████║██║     ██║     ",
    "██║  ██║██╔══╝  ██╔══██║██║  ██║██╔══╝  ██╔══██║██║     ██║     ",
    "██████╔╝███████╗██║  ██║██████╔╝██║     ██║  ██║███████╗███████╗",
    "╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝",
)
# Tactical crimson -> ember -> emerald 256-color gradient (safe in Ghostty/iTerm/xterm-256color)
BANNER_GRADIENT: tuple[str, ...] = (
    "\033[38;5;196m",
    "\033[38;5;202m",
    "\033[38;5;208m",
    "\033[38;5;214m",
    "\033[38;5;42m",
    "\033[38;5;48m",
)
BORDER_COLOR = "\033[38;5;240m"
EMERALD = "\033[38;5;48m"
CRIMSON = "\033[38;5;196m"


def _use_color() -> bool:
    return not bool(os.environ.get("NO_COLOR"))


def _init_libc_wcswidth() -> Any:
    try:
        libc = ctypes.CDLL(None)
        fn = libc.wcswidth
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        if fn("仓库", 2) != 4:
            for loc in ("", "en_US.UTF-8", "C.UTF-8", "UTF-8"):
                try:
                    locale.setlocale(locale.LC_CTYPE, loc)
                    if fn("仓库", 2) == 4:
                        break
                except locale.Error:
                    continue
        if fn("仓库", 2) == 4:
            return fn
    except Exception:
        pass
    return None


_LIBC_WCSWIDTH = _init_libc_wcswidth()


def _display_width(text: str) -> int:
    """Compute monospace terminal column width via POSIX libc wcswidth (with Unicode fallback)."""
    if _LIBC_WCSWIDTH is not None:
        w = _LIBC_WCSWIDTH(text, len(text))
        if w >= 0:
            return int(w)
    norm = unicodedata.normalize("NFC", text)
    total = 0
    for ch in norm:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if unicodedata.combining(ch) or cat in ("Cf", "Mn", "Me", "Cc") or (0x1160 <= cp <= 0x11FF) or (0xD7B0 <= cp <= 0xD7FF):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def _sanitize_terminal_text(text: str, *, keep_newlines: bool = False) -> str:
    clean = re.sub(
        r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]",
        "",
        text,
    )
    out: list[str] = []
    for ch in clean:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if keep_newlines and ch in "\n\t":
            out.append(ch)
        elif o < 32 or 0x7F <= o <= 0x9F or cat == "Cc":
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _ansi(code: str) -> str:
    return code if _use_color() else ""


def render_deadfall_banner(
    subtitle: str = "SHIELD · ACTIVE CYBER DEFENSE & CLOSED-LOOP AUTO-REMEDIATION",
    status_line: str = "● STRICT-ZDR GATEWAY · 35B-A3B OVERWATCH + REMEDIATION · US-WEST GB10",
    *,
    use_color: bool | None = None,
) -> str:
    """Render an aligned ANSI tactical box banner for Deadfall Security CLI startup."""
    subtitle = _sanitize_terminal_text(subtitle)
    status_line = _sanitize_terminal_text(status_line)
    if os.environ.get("NO_COLOR"):
        color_on = False
    else:
        color_on = True if use_color is None else bool(use_color)
    inner_w = max(
        74,
        max(_display_width(ln) for ln in DEADFALL_ASCII_LINES) + 4,
        _display_width(subtitle) + 6,
        _display_width(status_line) + 4,
    )
    bc = BORDER_COLOR if color_on else ""
    rst = RESET if color_on else ""
    bld = BOLD if color_on else ""
    em = EMERALD if color_on else ""
    cr = CRIMSON if color_on else ""
    dm = DIM if color_on else ""

    rows: list[str] = [f"{bc}╭{'─' * inner_w}╮{rst}"]
    rows.append(f"{bc}│{' ' * inner_w}│{rst}")
    for idx, art in enumerate(DEADFALL_ASCII_LINES):
        pad_r = inner_w - 2 - _display_width(art)
        gc = BANNER_GRADIENT[idx % len(BANNER_GRADIENT)] if color_on else ""
        rows.append(f"{bc}│{rst}  {gc}{bld}{art}{rst}{' ' * pad_r}{bc}│{rst}")
    rows.append(f"{bc}│{' ' * inner_w}│{rst}")
    sub_pad = inner_w - 4 - _display_width(subtitle)
    rows.append(f"{bc}│{rst}  {bld}{cr}▸{rst} {bld}{subtitle}{rst}{' ' * sub_pad}{bc}│{rst}")
    st_pad = inner_w - 2 - _display_width(status_line)
    rows.append(f"{bc}│{rst}  {em}{status_line[:1]}{rst}{dm}{status_line[1:]}{rst}{' ' * st_pad}{bc}│{rst}")
    rows.append(f"{bc}╰{'─' * inner_w}╯{rst}")
    return "\n".join(rows)


def banner(title: str, color: str = CYAN) -> None:
    clean_title = _sanitize_terminal_text(title)
    bar = "=" * 78
    if _use_color():
        print(f"\n{color}{BOLD}{bar}\n  {clean_title}\n{bar}{RESET}", flush=True)
    else:
        print(f"\n{bar}\n  {clean_title}\n{bar}", flush=True)


def load_deadfall_key(env_path: Path = GATEWAY_ENV_PATH) -> str:
    for env_var in ("DEADFALL_API_KEY", "DEADFALL_OPENROUTER_KEY", "DEADFALL_GATEWAY_KEY"):
        val = os.environ.get(env_var, "").strip()
        if val:
            return val
    if not env_path.is_file():
        raise FileNotFoundError(
            f"Missing Deadfall API key (set DEADFALL_API_KEY or create {env_path})"
        )
    kv: dict[str, str] = {}
    for ln in env_path.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if "=" in s and not s.startswith("#"):
            k, v = s.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")
    for var in ("DEADFALL_OPENROUTER_KEY", "DEADFALL_GATEWAY_KEY", "DEADFALL_API_KEY"):
        if kv.get(var):
            return kv[var]
    raise RuntimeError(f"No Deadfall gateway key found in {env_path}")


def resolve_contained_path(repo_root: Path, rel_or_path: str | Path) -> Path:
    """Resolve a path strictly inside `repo_root`, rejecting literal `..`, absolute escapes, and symlink escapes."""
    root_real = repo_root.resolve(strict=True)
    raw = Path(rel_or_path)
    if ".." in raw.parts:
        raise ValueError(f"Path contains parent traversal '..': {rel_or_path!r}")
    if raw.is_absolute():
        cand = raw
    else:
        cand = root_real / raw
    target_real = cand.resolve(strict=False)
    try:
        target_real.relative_to(root_real)
    except ValueError as exc:
        raise ValueError(f"Path escapes repository root: {rel_or_path!r}") from exc
    return target_real


def is_excluded_relpath(rel_posix: str) -> tuple[bool, str]:
    parts = [p for p in Path(rel_posix).parts if p not in ("", ".")]
    for p in parts[:-1]:
        lp = p.casefold()
        if lp in EXCLUDED_DIRS_CF:
            return True, f"excluded_dir:{p}"
        for pat in EXCLUDED_FILE_GLOBS:
            if fnmatch.fnmatch(lp, pat.casefold()):
                return True, f"excluded_dir_glob:{pat}"
    name = parts[-1] if parts else rel_posix
    lname = name.lower()
    if lname == ".git":
        return True, "excluded_git_pointer:.git"
    for pat in EXCLUDED_FILE_GLOBS:
        if fnmatch.fnmatch(lname, pat.lower()):
            return True, f"excluded_glob:{pat}"
    return False, ""


def detect_secret_in_text(text: str) -> str | None:
    for label, rx in SECRET_CONTENT_PATTERNS:
        if rx.search(text):
            return label
    return None


_PUBLIC_OUTPUT_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:Authorization:\s*)?Bearer\s+[^\s,\"'&;)\]}]+"),
    re.compile(
        r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|token|secret|password|passwd)[\s\"'\\]*[:=]\s*(?:\\\"(?:[^\"\\\n]|\\.)*\\\"|\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]+'|[^\s,\"'&;)\]}]+)"
    ),
    *(rx for _, rx in SECRET_CONTENT_PATTERNS),
    re.compile(
        r"(?i)(?:df[-_](?:live|test)[-_]|sk[-_](?:live|test|proj|ant)[-_]|sk-[A-Za-z0-9_-]{8,}|pk[-_](?:live|test)[-_]|rk[-_](?:live|test)[-_]|gh[pousr]_|xox[baprs]-|whsec_|AIza|AKIA[0-9A-Z]{12,})[A-Za-z0-9_+/.=-]*"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|secret[_-]?key)[_-][A-Za-z0-9._-]{6,}"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"(?<!\d)\+[1-9]\d{7,14}(?!\d)"),
    re.compile(r"(?<!\d)\+\d{1,3}[\s.-](?:\(?\d{1,4}\)?[\s.-]?){2,5}\d{2,4}(?!\d)"),
    re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
    re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    re.compile(
        r"(?i)(?:qwen[0-9a-z._-]*|llama[0-9a-z._-]*|deepseek[0-9a-z._-]*|mistral[0-9a-z._-]*|mixtral[0-9a-z._-]*|claude[0-9a-z._-]*|anthropic|sonnet|haiku|opus|fable|openai|openrouter|gemini|chatgpt|gpt[-_]?\d[0-9a-z._-]*|fleetie|ratchet|\bjev\b|grok|kimi|moonshot|\bxai\b|cohere|alibaba|perplexity|hugging\s*face|meta-llama|vertex\s*ai|bedrock)"
    ),
)

_URL_QUERY_OR_FRAG_RE = re.compile(r"(https?://[^\s\"'<>?#]+)[?#][^\s\"'<>]+", re.IGNORECASE)

_STRICT_CWE_RE = re.compile(r"^CWE-(\d{1,5})$", re.IGNORECASE)


def _redact_public_output(text: str) -> str:
    """Strip credentials, tokens, PII emails/phones, echoed URL queries, and upstream model/cross-brand markers."""
    out = _URL_QUERY_OR_FRAG_RE.sub(r"\1", str(text))
    for rx in _PUBLIC_OUTPUT_REDACT_PATTERNS:
        out = rx.sub("[REDACTED]", out)
    return out


def _redact_url_for_display(url: str) -> str:
    """Strip userinfo, query parameters, and fragments from a URL before terminal or report display."""
    raw = str(url)
    try:
        parsed = urllib.parse.urlsplit(raw)
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parsed.port}" if parsed.port is not None else ""
            cleaned = f"{parsed.scheme}://{host}{port}{parsed.path}"
            return _redact_public_output(cleaned)
    except ValueError:
        pass
    return _redact_public_output(raw.split("?", 1)[0].split("#", 1)[0])


def _sanitize_sarif_rule_id(cwe: Any) -> str:
    raw = str(cwe or "").strip()
    if not raw or _redact_public_output(raw) != raw:
        return "CWE-OTHER"
    m = _STRICT_CWE_RE.match(raw)
    if m:
        return f"CWE-{m.group(1)}"
    return "CWE-OTHER"


def is_supported_code_file(path: Path) -> bool:
    if path.name.lower() == "dockerfile":
        return True
    return path.suffix.lower() in CODE_EXTENSIONS


_DARWIN_SYS_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")}) if sys.platform == "darwin" else frozenset()


def _paths_collide(a: Path, b: Path) -> bool:
    """True if `a` and `b` refer to the same filesystem entry (incl. symlinks, hardlinks, case-insensitive FS, or non-existent paths under the same real ancestor)."""
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    try:
        na, nb = Path(os.path.normpath(os.path.abspath(str(a)))), Path(os.path.normpath(os.path.abspath(str(b))))
        ra, rb = na, nb
        tail_a: list[str] = []
        tail_b: list[str] = []
        while not ra.exists() and ra.parent != ra:
            tail_a.append(ra.name)
            ra = ra.parent
        while not rb.exists() and rb.parent != rb:
            tail_b.append(rb.name)
            rb = rb.parent
        if ra.exists() and rb.exists() and os.path.samefile(ra, rb):
            if tail_a == tail_b:
                return True
            if sys.platform == "darwin" and [unicodedata.normalize("NFD", p).casefold() for p in tail_a] == [unicodedata.normalize("NFD", p).casefold() for p in tail_b]:
                return True
            if sys.platform == "win32" and [p.casefold() for p in tail_a] == [p.casefold() for p in tail_b]:
                return True
    except OSError:
        pass
    return os.path.normpath(os.path.abspath(str(a))) == os.path.normpath(os.path.abspath(str(b)))


def _paths_collide_literal(a: Path, b: Path, *, case_insensitive: bool = False) -> bool:
    """Compare a symlink-free path `a` against a resolved historical/stage path `b` WITHOUT following live symlinks through masked prefixes of `b`."""
    na = Path(os.path.normpath(os.path.abspath(str(a))))
    ra = na
    tail_a: list[str] = []
    while not ra.exists() and ra.parent != ra:
        tail_a.append(ra.name)
        ra = ra.parent
    try:
        a_canon = ra.resolve(strict=True)
        for seg in reversed(tail_a):
            a_canon = a_canon / seg
    except OSError:
        a_canon = na
    a_str = os.path.normpath(os.path.abspath(str(a_canon)))
    b_str = os.path.normpath(os.path.abspath(str(b)))
    if a_str == b_str:
        return True
    if sys.platform == "darwin" or case_insensitive:
        if unicodedata.normalize("NFD", a_str).casefold() == unicodedata.normalize("NFD", b_str).casefold():
            return True
    elif sys.platform == "win32":
        if a_str.casefold() == b_str.casefold():
            return True
    try:
        b_path = Path(b_str)
        if a.exists():
            parts_chk = b_path.parts
            has_live_sym = False
            b_exists = bool(parts_chk)
            if parts_chk:
                acc = Path(parts_chk[0])
                for seg in parts_chk[1:]:
                    acc = acc / seg
                    try:
                        st_seg = os.lstat(str(acc))
                    except OSError:
                        b_exists = False
                        break
                    if stat.S_ISLNK(st_seg.st_mode):
                        has_live_sym = True
                        break
            if b_exists and not has_live_sym and os.path.samefile(a, b_path):
                return True
    except OSError:
        pass
    return False


def _assert_no_symlink_repo_root(repo_root: Path) -> None:
    """Reject symlinks anywhere along `--repo` or its ancestors (allowing macOS root aliases /var, /tmp, /etc), including dangling symlinks."""
    repo_literal = repo_root if repo_root.is_absolute() else (Path.cwd() / repo_root)
    if not repo_literal.parts:
        raise ValueError(f"Invalid empty repository root: {repo_root}")
    repo_cur = Path(repo_literal.parts[0])
    for rpart in repo_literal.parts[1:]:
        if rpart in ("", "."):
            continue
        if rpart == "..":
            repo_cur = repo_cur.parent
            continue
        repo_cur = repo_cur / rpart
        if repo_cur in _DARWIN_SYS_SYMLINKS:
            continue
        if repo_cur.is_symlink():
            raise OSError(errno.ELOOP, "Refusing symlink in repository root path", str(repo_cur))


def _assert_no_symlink_ancestors(target: Path) -> None:
    """Reject '..' segments and any symlink along `target` or its ancestors (allowing macOS root aliases /var, /tmp, /etc)."""
    if ".." in target.parts:
        raise ValueError(f"Refusing '..' component in atomic commit path: {target}")
    literal = target if target.is_absolute() else (Path.cwd() / target)
    parts = literal.parts
    if not parts:
        raise ValueError(f"Invalid empty commit path: {target}")
    cur = Path(parts[0])
    for part in parts[1:]:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur in _DARWIN_SYS_SYMLINKS:
            continue
        if cur.is_symlink():
            raise OSError(errno.ELOOP, "Refusing symlink in atomic commit path", str(cur))


def _open_repo_file_nofollow(repo_root: Path, root_real: Path, fpath: Path) -> int:
    """Open `fpath` inside `root_real` without following symlinks on `repo_root`, ancestors, or intermediate components."""
    _assert_no_symlink_repo_root(repo_root)
    _assert_no_symlink_ancestors(fpath)
    rel_parts = fpath.relative_to(root_real).parts
    if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
        raise ValueError(f"Invalid relative repo path: {fpath}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    cur_fd = os.open(str(root_real), dir_flags)
    try:
        for part in rel_parts[:-1]:
            nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)


def _check_literal_in_repo_no_symlink(repo_root: Path, root_real: Path, raw_item: str | Path) -> tuple[Path | None, str | None]:
    """Validate literal containment & zero symlink components BEFORE calling `resolve()` so in-repo symlinks are never resolved."""
    raw = Path(raw_item)
    if ".." in raw.parts:
        raise ValueError(f"Path contains parent traversal '..': {raw_item!r}")
    if raw.is_absolute():
        rel_literal: Path | None = None
        for base in (root_real, repo_root):
            try:
                rel_literal = raw.relative_to(base)
                break
            except ValueError:
                continue
        if rel_literal is None:
            raise ValueError(f"Path escapes repository root: {raw_item!r}")
    else:
        rel_literal = raw
    cur = root_real
    for part in rel_literal.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            return None, "symlink_skipped"
    resolve_contained_path(root_real, cur)
    return cur, None


def discover_target_files(
    repo_root: Path,
    *,
    explicit_files: list[str] | None = None,
    diff_base: str | None = None,
    max_files: int = 12,
    max_bytes: int = 120_000,
    reject_duplicate_targets: bool = False,
) -> tuple[list[Path], list[dict[str, str]]]:
    """Select auditable source files inside `repo_root`, skipping secrets, symlinks, binaries, and oversized files."""
    root_real = repo_root.resolve(strict=True)
    candidates: list[Path] = []
    skipped: list[dict[str, str]] = []

    if explicit_files:
        for item in explicit_files:
            raw_exp = Path(item)
            if ".." not in raw_exp.parts:
                rel_exp_lex: Path | None = None
                if raw_exp.is_absolute():
                    for base_lex in (root_real, repo_root):
                        try:
                            rel_exp_lex = raw_exp.relative_to(base_lex)
                            break
                        except ValueError:
                            continue
                else:
                    rel_exp_lex = raw_exp
                if rel_exp_lex is not None:
                    rel_exp_posix = rel_exp_lex.as_posix()
                    excl_exp, excl_exp_reason = is_excluded_relpath(rel_exp_posix)
                    if not excl_exp:
                        for seg_ex in rel_exp_lex.parts:
                            if seg_ex.casefold() in EXCLUDED_DIRS_CF:
                                excl_exp, excl_exp_reason = True, f"excluded_dir:{seg_ex}"
                                break
                            for pat_ex in EXCLUDED_FILE_GLOBS:
                                if fnmatch.fnmatch(seg_ex.casefold(), pat_ex.casefold()):
                                    excl_exp, excl_exp_reason = True, f"excluded_dir_glob:{pat_ex}"
                                    break
                            if excl_exp:
                                break
                    if excl_exp:
                        skipped.append({"file": rel_exp_posix, "reason": excl_exp_reason})
                        continue
            try:
                lit_p, sym_reason = _check_literal_in_repo_no_symlink(repo_root, root_real, item)
            except ValueError as exc:
                skipped.append({"file": str(item), "reason": str(exc)})
                continue
            if sym_reason is not None or lit_p is None:
                skipped.append({"file": str(item), "reason": sym_reason or "symlink_skipped"})
                continue
            if lit_p.is_file():
                candidates.append(lit_p)
            elif lit_p.is_dir():
                rel_dir = lit_p.relative_to(root_real)
                excl_dir_reason = ""
                for seg in rel_dir.parts:
                    if seg.casefold() in EXCLUDED_DIRS_CF:
                        excl_dir_reason = f"excluded_dir:{seg}"
                        break
                    for pat in EXCLUDED_FILE_GLOBS:
                        if fnmatch.fnmatch(seg.casefold(), pat.casefold()):
                            excl_dir_reason = f"excluded_dir_glob:{pat}"
                            break
                    if excl_dir_reason:
                        break
                if excl_dir_reason:
                    skipped.append({"file": rel_dir.as_posix(), "reason": excl_dir_reason})
                    continue
                for dirpath, dirnames, filenames in _walk_nofollow_scandir(lit_p):
                    kept_dirs: list[str] = []
                    for d in sorted(dirnames):
                        if d.casefold() in EXCLUDED_DIRS_CF or any(fnmatch.fnmatch(d.casefold(), pat.casefold()) for pat in EXCLUDED_FILE_GLOBS):
                            continue
                        dp = Path(dirpath) / d
                        if dp.is_symlink():
                            skipped.append({"file": str(dp.relative_to(root_real)), "reason": "symlink_skipped"})
                            continue
                        kept_dirs.append(d)
                    dirnames[:] = kept_dirs
                    for fn in sorted(filenames):
                        sub = Path(dirpath) / fn
                        if sub.is_symlink():
                            skipped.append({"file": str(sub.relative_to(root_real)), "reason": "symlink_skipped"})
                            continue
                        candidates.append(sub)
            else:
                skipped.append({"file": str(item), "reason": "not_found"})
    elif diff_base:
        cp = subprocess.run(
            ["git", "-C", str(root_real), "-c", "core.quotepath=false", "diff", "--relative", "-z", "--name-only", "--diff-filter=ACMRT", diff_base, *_git_exclude_dir_pathspecs()],
            capture_output=True,
            text=False,
            check=False,
            timeout=30,
        )
        if cp.returncode != 0:
            err_txt = cp.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git diff against {diff_base!r} failed: {err_txt}")
        for raw_bytes in cp.stdout.split(b"\x00"):
            if not raw_bytes:
                continue
            try:
                raw_entry = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                skipped.append({"file": repr(raw_bytes), "reason": "non_utf8_path"})
                continue
            excl_diff, excl_diff_reason = is_excluded_relpath(raw_entry)
            if excl_diff:
                skipped.append({"file": raw_entry, "reason": excl_diff_reason})
                continue
            try:
                lit_p, sym_reason = _check_literal_in_repo_no_symlink(repo_root, root_real, raw_entry)
            except ValueError as exc:
                skipped.append({"file": raw_entry, "reason": str(exc)})
                continue
            if sym_reason is not None or lit_p is None:
                skipped.append({"file": raw_entry, "reason": sym_reason or "symlink_skipped"})
                continue
            if lit_p.is_file():
                candidates.append(lit_p)
    else:
        for dirpath, dirnames, filenames in _walk_nofollow_scandir(root_real):
            kept_dirs = []
            for d in sorted(dirnames):
                if d.casefold() in EXCLUDED_DIRS_CF or any(fnmatch.fnmatch(d.casefold(), pat.casefold()) for pat in EXCLUDED_FILE_GLOBS):
                    continue
                dp = Path(dirpath) / d
                if dp.is_symlink():
                    skipped.append({"file": str(dp.relative_to(root_real)), "reason": "symlink_skipped"})
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.is_symlink():
                    skipped.append({"file": str(p.relative_to(root_real)), "reason": "symlink_skipped"})
                    continue
                candidates.append(p)

    seen: set[Path] = set()
    selected: list[Path] = []
    for cand in candidates:
        try:
            real_c = resolve_contained_path(root_real, cand)
        except ValueError as exc:
            skipped.append({"file": str(cand), "reason": str(exc)})
            continue
        if not real_c.is_file():
            continue
        if real_c in seen or (reject_duplicate_targets and any(_paths_collide(real_c, s) for s in seen)):
            if reject_duplicate_targets:
                raise ValueError(f"Duplicate commit target path: {real_c}")
            continue
        seen.add(real_c)
        rel = real_c.relative_to(root_real).as_posix()
        excl, reason = is_excluded_relpath(rel)
        if excl:
            skipped.append({"file": rel, "reason": reason})
            continue
        if not explicit_files and not is_supported_code_file(real_c):
            continue
        try:
            size = real_c.stat().st_size
        except OSError as exc:
            skipped.append({"file": rel, "reason": f"stat_error:{exc}"})
            continue
        if size == 0:
            skipped.append({"file": rel, "reason": "empty_file"})
            continue
        if size > max_bytes:
            skipped.append({"file": rel, "reason": f"exceeds_max_bytes:{size}>{max_bytes}"})
            continue
        raw = real_c.read_bytes()
        if b"\x00" in raw:
            skipped.append({"file": rel, "reason": "binary_file"})
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append({"file": rel, "reason": "non_utf8"})
            continue
        secret_hit = detect_secret_in_text(text)
        if secret_hit is not None:
            skipped.append({"file": rel, "reason": f"secret_content_blocked:{secret_hit}"})
            continue
        if len(selected) >= max_files:
            skipped.append({"file": rel, "reason": f"max_files_limit_exceeded:{max_files}"})
            continue
        selected.append(real_c)
    if reject_duplicate_targets:
        for sel_p in selected:
            st_sel = sel_p.lstat()
            if st_sel.st_nlink != 1:
                kind_sel = "hardlinked" if st_sel.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind_sel} source file (st_nlink={st_sel.st_nlink}): {sel_p}")
    return selected, skipped


def _iter_resp_chunks(resp: Any) -> Any:
    """Read raw chunks incrementally without blocking on LF (uses HTTPResponse.read1 when available)."""
    read1 = getattr(resp, "read1", None)
    if callable(read1):
        while True:
            chunk = read1(4096)
            if not chunk:
                break
            yield chunk
        return
    for chunk in resp:
        if chunk:
            yield chunk


def _iter_sse_byte_lines(resp: Any) -> Any:
    """Yield raw SSE byte lines split strictly on WHATWG line breaks (\\r\\n, \\n, or \\r), stripping one leading UTF-8 BOM."""
    buf = bytearray()
    pending_cr = False
    first_line = True
    for chunk in _iter_resp_chunks(resp):
        for b in chunk:
            if pending_cr:
                pending_cr = False
                if b == 0x0A:
                    continue
            if b == 0x0D:
                raw_ln = bytes(buf)
                buf.clear()
                if first_line:
                    first_line = False
                    if raw_ln.startswith(b"\xef\xbb\xbf"):
                        raw_ln = raw_ln[3:]
                yield raw_ln
                pending_cr = True
            elif b == 0x0A:
                raw_ln = bytes(buf)
                buf.clear()
                if first_line:
                    first_line = False
                    if raw_ln.startswith(b"\xef\xbb\xbf"):
                        raw_ln = raw_ln[3:]
                yield raw_ln
            else:
                buf.append(b)
    if buf:
        raw_ln = bytes(buf)
        if first_line and raw_ln.startswith(b"\xef\xbb\xbf"):
            raw_ln = raw_ln[3:]
        yield raw_ln


def _iter_sse_lines(resp: Any) -> Any:
    """Yield UTF-8 decoded SSE lines (with WHATWG replacement decoding) split on \\r\\n, \\n, or \\r."""
    for raw_ln in _iter_sse_byte_lines(resp):
        yield raw_ln.decode("utf-8", errors="replace")


def _iter_sse_events(resp: Any) -> Any:
    """Yield complete WHATWG SSE event data payloads (comments/non-data fields tolerate non-UTF-8 per WHATWG; JSON data lines enforce strict UTF-8; pending data at EOF discarded)."""
    data_lines: list[str] = []
    for raw_ln in _iter_sse_byte_lines(resp):
        if raw_ln == b"":
            if data_lines:
                yield "\n".join(data_lines)
                data_lines.clear()
            continue
        if raw_ln.startswith(b":"):
            continue
        if raw_ln.startswith(b"data:"):
            val_b = raw_ln[5:]
            if val_b.startswith(b" "):
                val_b = val_b[1:]
            data_lines.append(val_b.decode("utf-8", errors="strict"))
        elif raw_ln == b"data":
            data_lines.append("")


_RFC6838_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$")
_RFC9110_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _reject_surrogates(val: Any, label: str = "payload") -> None:
    """Recursively reject unpaired UTF-16 surrogates in any string/list/dict decoded from JSON."""
    if isinstance(val, str):
        try:
            val.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid {label}: unpaired UTF-16 surrogate") from exc
    elif isinstance(val, list):
        for item in val:
            _reject_surrogates(item, label)
    elif isinstance(val, dict):
        for k, v in val.items():
            _reject_surrogates(k, label)
            _reject_surrogates(v, label)


def _strict_json_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Validate every JSON key/value pair for unpaired surrogates and reject duplicate keys."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        _reject_surrogates(k, "JSON key")
        _reject_surrogates(v, "JSON value")
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _parse_content_type(headers: Any) -> str:
    """Strictly parse a single RFC-9110/RFC-6838 Content-Type header (rejecting duplicates, invalid names, and malformed/unterminated parameters)."""
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw_vals = list(get_all("Content-Type") or [])
    elif isinstance(headers, dict):
        raw_vals = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "content-type"]
    else:
        val = headers.get("Content-Type")
        raw_vals = [val] if val is not None else []
    if len(raw_vals) != 1 or not isinstance(raw_vals[0], str) or not raw_vals[0].strip(" \t"):
        raise RuntimeError(f"Unsupported gateway Content-Type: {raw_vals!r}")
    raw = raw_vals[0]
    parts = raw.split(";", 1)
    media_raw = parts[0].strip(" \t")
    if not media_raw.isascii() or "/" not in media_raw:
        raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
    media_type = media_raw.lower()
    t_part, s_part = media_type.split("/", 1)
    if not (_RFC6838_NAME_RE.fullmatch(t_part) and _RFC6838_NAME_RE.fullmatch(s_part)):
        raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
    if len(parts) == 2:
        rest = parts[1]
        i = 0
        n = len(rest)
        seen_params: set[str] = set()
        while True:
            while i < n and rest[i] in " \t":
                i += 1
            if i == n:
                break
            if rest[i] == ";":
                i += 1
                continue
            eq = rest.find("=", i)
            if eq == -1:
                raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            pname = rest[i:eq]
            if not pname.isascii() or not _RFC9110_TOKEN_RE.fullmatch(pname):
                raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            pname_lc = pname.lower()
            if pname_lc in seen_params:
                raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            seen_params.add(pname_lc)
            i = eq + 1
            if i >= n:
                raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            if rest[i] == '"':
                i += 1
                closed = False
                while i < n:
                    ch = rest[i]
                    if ch == "\\":
                        i += 1
                        if i >= n:
                            raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
                        cp = ord(rest[i])
                        if not (cp == 0x09 or 0x20 <= cp <= 0x7E or 0x80 <= cp <= 0xFF):
                            raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
                        i += 1
                    elif ch == '"':
                        i += 1
                        closed = True
                        break
                    else:
                        cp = ord(ch)
                        if not (cp == 0x09 or 0x20 <= cp <= 0x7E or 0x80 <= cp <= 0xFF):
                            raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
                        i += 1
                if not closed:
                    raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            else:
                j = i
                while j < n and rest[j] not in "; \t":
                    j += 1
                pval = rest[i:j]
                if not pval.isascii() or not _RFC9110_TOKEN_RE.fullmatch(pval):
                    raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
                i = j
            while i < n and rest[i] in " \t":
                i += 1
            if i == n:
                break
            if rest[i] != ";":
                raise RuntimeError(f"Unsupported gateway Content-Type: {raw!r}")
            i += 1
    return media_type


_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BAD_PCT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _is_valid_gateway_host(host: str) -> bool:
    if not host or not host.isascii() or "%" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    trimmed = host[:-1] if host.endswith(".") else host
    if not trimmed or len(trimmed) > 253 or trimmed.startswith(".") or ".." in trimmed:
        return False
    labels = trimmed.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    # Reject all-numeric final TLD label (e.g. malformed dotted-decimal IPv4 like 999.999.999.999)
    if len(labels) > 1 and labels[-1].isdigit():
        return False
    return True


_URI_PATH_RE = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$")
_URI_QF_RE = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:@/?%]*$")


def _validate_gateway_url(gateway_url: str) -> None:
    if (
        not isinstance(gateway_url, str)
        or not gateway_url
        or not gateway_url.isascii()
        or any(ch.isspace() or unicodedata.category(ch).startswith("C") for ch in gateway_url)
    ):
        raise ValueError(f"Invalid gateway URL: {gateway_url!r}")
    if _BAD_PCT_ESCAPE_RE.search(gateway_url):
        raise ValueError(f"Malformed percent-escape in gateway URL: {gateway_url!r}")
    parsed_gw = urllib.parse.urlsplit(gateway_url)
    if not _URI_PATH_RE.fullmatch(parsed_gw.path):
        raise ValueError(f"Invalid RFC-3986 character in gateway URL path: {parsed_gw.path!r}")
    if parsed_gw.query and not _URI_QF_RE.fullmatch(parsed_gw.query):
        raise ValueError(f"Invalid RFC-3986 character in gateway URL query: {parsed_gw.query!r}")
    if parsed_gw.fragment and not _URI_QF_RE.fullmatch(parsed_gw.fragment):
        raise ValueError(f"Invalid RFC-3986 character in gateway URL fragment: {parsed_gw.fragment!r}")
    if parsed_gw.username is not None or parsed_gw.password is not None or "@" in parsed_gw.netloc:
        raise ValueError("Refusing gateway URL with embedded credentials")
    netloc = parsed_gw.netloc
    if netloc.startswith("["):
        rbr = netloc.find("]")
        if rbr == -1:
            raise ValueError(f"Invalid IPv6 host in gateway URL: {gateway_url!r}")
        after_rbr = netloc[rbr + 1 :]
        if after_rbr:
            if not after_rbr.startswith(":") or not after_rbr[1:].isascii() or not after_rbr[1:].isdigit():
                raise ValueError(f"Invalid gateway URL port: {after_rbr!r}")
    elif ":" in netloc:
        parts_hp = netloc.split(":")
        if len(parts_hp) != 2 or not parts_hp[1].isascii() or not parts_hp[1].isdigit():
            raise ValueError(f"Invalid gateway URL port in netloc: {netloc!r}")
    gw_host = (parsed_gw.hostname or "").lower()
    gw_port = parsed_gw.port
    if gw_port is not None and not (1 <= gw_port <= 65535):
        raise ValueError(f"Invalid gateway URL port: {gw_port!r}")
    if not _is_valid_gateway_host(gw_host):
        raise ValueError(f"Invalid gateway URL host: {gw_host!r}")
    allow_loopback_http = os.environ.get("DEADFALL_SHIELD_ALLOW_INSECURE_HTTP") == "1"
    if parsed_gw.scheme == "https":
        return
    gw_host_norm = gw_host[:-1] if gw_host.endswith(".") else gw_host
    is_loopback = gw_host_norm == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(gw_host).is_loopback
        except ValueError:
            is_loopback = False
    if allow_loopback_http and parsed_gw.scheme == "http" and is_loopback:
        return
    raise ValueError(
        "Refusing non-HTTPS gateway URL (set DEADFALL_SHIELD_ALLOW_INSECURE_HTTP=1 only for local loopback testing)"
    )


def call_deadfall(
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    *,
    gateway_url: str = DEFAULT_GATEWAY_URL,
    max_tokens: int = 1600,
    stream: bool = True,
    color: str = CYAN,
    quiet: bool = False,
    timeout_s: int = 120,
) -> tuple[str, float, dict[str, Any]]:
    """Invoke Deadfall Strict-ZDR HTTPS endpoint with HTTPS enforcement, strict ZDR response check, RFC-8259 & WHATWG SSE parsing, and HTTP 3xx redirect blocking."""
    _validate_gateway_url(gateway_url)
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": max_tokens,
        "stream": stream,
    }
    if stream:
        payload["stream_options"] = {"include_usage": True}
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "X-Deadfall-ZDR": "strict",
    }
    if stream:
        headers["Accept"] = "text/event-stream"
    req = urllib.request.Request(
        gateway_url,
        data=json.dumps(payload, allow_nan=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    t0 = time.perf_counter()
    content_parts: list[str] = []
    reasoning_parts: list[str] = []
    usage: dict[str, Any] = {}
    in_think = False
    with opener.open(req, timeout=timeout_s) as resp:
        status_code = getattr(resp, "status", 200)
        if status_code != 200:
            raise RuntimeError(f"Unexpected gateway HTTP status: {status_code}")
        zdr_vals: list[str] = []
        raw_hdrs = getattr(resp, "headers", None)
        if raw_hdrs is not None:
            if hasattr(raw_hdrs, "get_all"):
                zdr_vals = [str(v).strip(" \t").lower() for v in (raw_hdrs.get_all("X-Deadfall-ZDR") or [])]
            elif hasattr(raw_hdrs, "items"):
                zdr_vals = [str(v).strip(" \t").lower() for k, v in raw_hdrs.items() if str(k).lower() == "x-deadfall-zdr"]
        if not zdr_vals or any(v != "strict" for v in zdr_vals):
            raise RuntimeError(f"Gateway response missing or non-strict X-Deadfall-ZDR header: {zdr_vals!r}")
        media_type = _parse_content_type(resp.headers)
        is_valid_json_mime = media_type == "application/json" or media_type.endswith("+json")
        if not stream:
            if not is_valid_json_mime:
                raise RuntimeError(f"Unsupported gateway Content-Type: {resp.headers.get('Content-Type')!r}")
            raw = resp.read().decode("utf-8")
            obj = json.loads(
                raw,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
                object_pairs_hook=_strict_json_object_pairs,
            )
            _reject_surrogates(obj, "gateway response")
            if not isinstance(obj, dict):
                raise RuntimeError("Invalid gateway JSON response object")
            choices = obj.get("choices")
            if not isinstance(choices, list) or not choices:
                raise RuntimeError("Malformed gateway response: missing non-empty choices[0]")
            seen_choice_indices: set[int] = set()
            selected_choice: dict[str, Any] | None = None
            require_explicit_idx = len(choices) > 1 or any(isinstance(c, dict) and "index" in c for c in choices)
            for pos_i, ch_item in enumerate(choices):
                if not isinstance(ch_item, dict):
                    raise RuntimeError("Malformed gateway response: non-object choice item")
                if "index" in ch_item:
                    ch_idx = ch_item["index"]
                    if isinstance(ch_idx, bool) or not isinstance(ch_idx, int) or ch_idx < 0:
                        raise RuntimeError(f"Malformed gateway choice index: {ch_idx!r}")
                    eff_idx = ch_idx
                elif require_explicit_idx:
                    raise RuntimeError("Malformed gateway response: missing explicit choice index")
                else:
                    eff_idx = pos_i
                if eff_idx in seen_choice_indices:
                    raise RuntimeError(f"Duplicate gateway choice index: {eff_idx!r}")
                seen_choice_indices.add(eff_idx)
                finish_reason = ch_item.get("finish_reason")
                if finish_reason is not None and not isinstance(finish_reason, str):
                    raise RuntimeError(f"Malformed gateway finish_reason: {type(finish_reason).__name__}")
                if eff_idx == 0 and finish_reason in ("length", "content_filter"):
                    raise RuntimeError(f"Truncated or filtered gateway response: finish_reason={finish_reason!r}")
                ch_msg = ch_item.get("message")
                if not isinstance(ch_msg, dict):
                    raise RuntimeError("Malformed gateway response: missing choice message object")
                ch_ct = ch_msg.get("content")
                if ch_ct is not None and not isinstance(ch_ct, str):
                    raise RuntimeError(f"Malformed gateway message.content: {type(ch_ct).__name__}")
                ch_rc = ch_msg.get("reasoning_content")
                if ch_rc is not None and not isinstance(ch_rc, str):
                    raise RuntimeError(f"Malformed gateway message.reasoning_content: {type(ch_rc).__name__}")
                if eff_idx == 0:
                    selected_choice = ch_item
            if selected_choice is None:
                raise RuntimeError("Malformed gateway response: missing choice index 0")
            msg = selected_choice["message"]
            raw_content = msg.get("content")
            txt = raw_content if (isinstance(raw_content, str) and raw_content.strip()) else ""
            if not txt:
                raise RuntimeError("Empty gateway completion content (reasoning_content fallback disabled)")
            if not quiet:
                print(
                    f"{_ansi(color)}{_redact_public_output(_sanitize_terminal_text(txt, keep_newlines=True))}{_ansi(RESET)}",
                    flush=True,
                )
            raw_usage = obj.get("usage")
            if raw_usage is not None and not isinstance(raw_usage, dict):
                raise RuntimeError(f"Malformed gateway usage field: {type(raw_usage).__name__}")
            return txt, time.perf_counter() - t0, (raw_usage or {})
        if media_type != "text/event-stream":
            raise RuntimeError(f"Unsupported gateway Content-Type: {resp.headers.get('Content-Type')!r}")
        saw_done = False
        saw_choice = False
        saw_choice_0 = False
        saw_sse_explicit_idx = False
        saw_sse_unindexed = False
        last_finish_reason: Any = None
        for body in _iter_sse_events(resp):
            if body == "[DONE]":
                saw_done = True
                break
            chunk = json.loads(
                body,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
                object_pairs_hook=_strict_json_object_pairs,
            )
            _reject_surrogates(chunk, "SSE chunk")
            if not isinstance(chunk, dict):
                raise RuntimeError("Invalid SSE JSON chunk object")
            raw_u = chunk.get("usage")
            if raw_u is not None:
                if not isinstance(raw_u, dict):
                    raise RuntimeError("Invalid SSE usage field")
                usage = raw_u
            if "choices" in chunk:
                raw_choices = chunk["choices"]
                if not isinstance(raw_choices, list):
                    raise RuntimeError(f"Invalid SSE choices field: {type(raw_choices).__name__}")
                choices = raw_choices
            else:
                choices = []
            if not choices:
                if isinstance(raw_u, dict) and bool(raw_u):
                    continue
                raise RuntimeError("Malformed SSE chunk: empty or missing 'choices' without usage metadata")
            saw_choice = True
            seen_sse_indices: set[int] = set()
            selected_sse_c0: dict[str, Any] | None = None
            chunk_require_explicit_idx = (
                len(choices) > 1
                or saw_sse_explicit_idx
                or any(isinstance(c, dict) and "index" in c for c in choices)
            )
            for pos_i, ch_item in enumerate(choices):
                if not isinstance(ch_item, dict):
                    raise RuntimeError("Invalid SSE choice item")
                if "index" in ch_item:
                    ch_idx = ch_item["index"]
                    if isinstance(ch_idx, bool) or not isinstance(ch_idx, int) or ch_idx < 0:
                        raise RuntimeError(f"Invalid SSE choice index: {ch_idx!r}")
                    saw_sse_explicit_idx = True
                    if saw_sse_unindexed:
                        raise RuntimeError("Malformed SSE stream: mixed indexed and unindexed choices")
                    eff_idx = ch_idx
                elif chunk_require_explicit_idx:
                    raise RuntimeError("Malformed SSE chunk: missing explicit choice index")
                else:
                    saw_sse_unindexed = True
                    eff_idx = pos_i
                if eff_idx in seen_sse_indices:
                    raise RuntimeError(f"Duplicate SSE choice index: {eff_idx!r}")
                seen_sse_indices.add(eff_idx)
                fr = ch_item.get("finish_reason")
                if fr is not None:
                    if not isinstance(fr, str):
                        raise RuntimeError(f"Invalid SSE finish_reason: {type(fr).__name__}")
                    if eff_idx == 0:
                        if fr in ("length", "content_filter"):
                            raise RuntimeError(f"Truncated or filtered SSE stream: finish_reason={fr!r}")
                        last_finish_reason = fr
                ch_delta = ch_item.get("delta")
                if not isinstance(ch_delta, dict):
                    raise RuntimeError("Invalid or missing SSE delta object")
                ch_rc = ch_delta.get("reasoning_content")
                if ch_rc is not None and not isinstance(ch_rc, str):
                    raise RuntimeError("Invalid SSE delta.reasoning_content")
                ch_ct = ch_delta.get("content")
                if ch_ct is not None and not isinstance(ch_ct, str):
                    raise RuntimeError("Invalid SSE delta.content")
                if eff_idx == 0:
                    selected_sse_c0 = ch_item
            if selected_sse_c0 is None:
                continue
            saw_choice_0 = True
            delta = selected_sse_c0["delta"]
            raw_rc = delta.get("reasoning_content")
            raw_ct = delta.get("content")
            rc = raw_rc or ""
            ct = raw_ct or ""
            if rc:
                reasoning_parts.append(rc)
            if ct:
                content_parts.append(ct)
        if not saw_done:
            raise RuntimeError("Incomplete SSE stream: missing [DONE] terminator")
        if not saw_choice or not saw_choice_0:
            raise RuntimeError("Malformed SSE stream: [DONE] received with zero choice index 0 chunks")
        # Drain remaining HTTP framing bytes so short Content-Length / truncated chunked bodies raise IncompleteRead
        resp.read()
        if last_finish_reason in ("length", "content_filter"):
            raise RuntimeError(f"Truncated or filtered SSE stream: finish_reason={last_finish_reason!r}")
    dt = time.perf_counter() - t0
    joined_ct = "".join(content_parts)
    if not joined_ct.strip():
        raise RuntimeError("Empty SSE completion content (reasoning_content fallback disabled)")
    final_txt = joined_ct
    if not quiet:
        print(
            f"{_ansi(color)}{_redact_public_output(_sanitize_terminal_text(final_txt, keep_newlines=True))}{_ansi(RESET)}",
            flush=True,
        )
    return final_txt, dt, usage


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract and strictly parse a single RFC-8259 JSON object from raw text or line-fenced ```json``` block(s)."""
    raw = text.strip(" \t\r\n")
    if raw and (raw[0].isspace() or raw[-1].isspace()):
        raise json.JSONDecodeError(
            "Non-RFC8259 whitespace around response",
            raw,
            0 if raw[0].isspace() else len(raw) - 1,
        )

    # 1. Direct JSON object: parse strictly BEFORE fence scanning so literal "```" inside strings is preserved.
    if raw.startswith("{"):
        parsed = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_strict_json_object_pairs,
        )
        _reject_surrogates(parsed, "Deadfall JSON output")
        if isinstance(parsed, dict):
            return parsed
        raise ValueError("Expected top-level JSON object")

    if raw.startswith("["):
        raise ValueError("Expected top-level JSON object, got JSON array")

    # 2. CommonMark §4.5 line-anchored code fences (0..3 leading spaces on opening/closing fence, stripping up to
    #    opening-fence indent from body lines, supporting CR/LF/CRLF symmetrically with extract_fenced_code).
    lines = re.split(r"\r\n|\n|\r", text)
    open_re = re.compile(r"^( {0,3})(`{3,}|~{3,})[ \t]*([^\r\n]*?)[ \t]*$")
    close_re = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
    blocks: list[tuple[str, str]] = []
    in_fence = False
    fence_marker = ""
    fence_lang = ""
    fence_indent = 0
    buf: list[str] = []
    for ln in lines:
        if not in_fence:
            if ln.strip() == "" and ln.strip(" \t") != "":
                raise json.JSONDecodeError("Non-RFC8259 whitespace around code fence", ln, 0)
            m_open = open_re.match(ln)
            if m_open:
                if any(ch.isspace() and ch not in " \t" for ch in ln):
                    raise json.JSONDecodeError("Non-RFC8259 whitespace around code fence", ln, 0)
                cand_indent = len(m_open.group(1))
                cand_marker = m_open.group(2)
                cand_info = m_open.group(3)
                if cand_marker[0] == "`" and "`" in cand_info:
                    raise ValueError("Unterminated or malformed code fence in Deadfall JSON output")
                in_fence = True
                fence_marker = cand_marker
                fence_lang = cand_info.split()[0].lower() if cand_info else ""
                fence_indent = cand_indent
                buf = []
            elif "```" in ln or "~~~" in ln:
                if any(ch.isspace() and ch not in " \t" for ch in ln):
                    raise json.JSONDecodeError("Non-RFC8259 whitespace around code fence", ln, 0)
                raise ValueError("Unterminated or malformed code fence in Deadfall JSON output")
        else:
            m_close = close_re.match(ln)
            if m_close and m_close.group(1)[0] == fence_marker[0] and len(m_close.group(1)) >= len(fence_marker):
                blocks.append((fence_lang, "\n".join(buf)))
                in_fence = False
                fence_marker = ""
                fence_lang = ""
                fence_indent = 0
                buf = []
            else:
                buf.append(_strip_commonmark_indent(ln, fence_indent))
    if in_fence:
        raise ValueError("Unterminated or malformed code fence in Deadfall JSON output")

    fenced = [body for lang, body in blocks if lang in ("", "json")]
    if fenced:
        valid_objs: list[dict[str, Any]] = []
        for block in fenced:
            cand = block.strip(" \t\r\n")
            if not cand:
                continue
            parsed = json.loads(
                cand,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
                object_pairs_hook=_strict_json_object_pairs,
            )
            _reject_surrogates(parsed, "Deadfall JSON output")
            if not isinstance(parsed, dict):
                raise ValueError("Expected top-level JSON object inside fenced block")
            valid_objs.append(parsed)
        if valid_objs:
            for other_lang, other_body in blocks:
                if other_lang in ("", "json"):
                    continue
                cand_other = other_body.strip(" \t\r\n")
                if not cand_other or not cand_other.startswith("{"):
                    continue
                try:
                    parsed_other = json.loads(
                        cand_other,
                        parse_constant=_reject_json_constant,
                        parse_float=_parse_finite_float,
                        object_pairs_hook=_strict_json_object_pairs,
                    )
                except Exception:
                    continue
                if isinstance(parsed_other, dict):
                    valid_objs.append(parsed_other)
        if len(valid_objs) > 1:
            raise ValueError("Ambiguous response: multiple fenced JSON objects")
        if valid_objs:
            return valid_objs[0]
        raise ValueError("No valid RFC-8259 JSON object found in fenced block")
    if blocks:
        raise ValueError("No valid RFC-8259 JSON object found in fenced block")

    # 3. Fallback: JSON object embedded in non-fenced prose
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        prefix = raw[:start]
        suffix = raw[end + 1 :]
        if "```" in prefix or "```" in suffix or "~~~" in prefix or "~~~" in suffix:
            raise ValueError("Unterminated or malformed code fence in Deadfall JSON output")
        if (prefix and prefix.isspace()) or (suffix and suffix.isspace()):
            raise json.JSONDecodeError("Non-RFC8259 whitespace around JSON object", raw, 0 if prefix else end + 1)
        if "[" in prefix or "]" in suffix:
            raise ValueError("Refusing to extract inner JSON object from surrounding array")
        parsed = json.loads(
            raw[start : end + 1],
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_strict_json_object_pairs,
        )
        _reject_surrogates(parsed, "Deadfall JSON output")
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("No valid RFC-8259 JSON object found in Deadfall output")


def _strip_commonmark_indent(line: str, n: int) -> str:
    """Strip up to `n` leading space columns per CommonMark §2.2 / §4.5 (expanding leading tabs to 4-col stops)."""
    if n <= 0 or not line:
        return line
    col = 0
    idx = 0
    while idx < len(line) and col < n:
        ch = line[idx]
        if ch == " ":
            col += 1
            idx += 1
        elif ch == "\t":
            tab_w = 4 - (col % 4)
            if col + tab_w <= n:
                col += tab_w
                idx += 1
            else:
                return (" " * ((col + tab_w) - n)) + line[idx + 1 :]
        else:
            break
    return line[idx:]


def extract_fenced_code(text: str, *, expected_ext: str = "") -> str:
    """Extract the complete patched file from strictly terminated CommonMark §4.5 physical CR/LF-delimited code fence(s)."""
    _reject_surrogates(text, "remediation response")
    raw = text.strip(" \t\r\n")
    if raw and (raw[0].isspace() or raw[-1].isspace()):
        raise ValueError("Non-RFC8259 whitespace around remediation response")
    blocks: list[tuple[str, str]] = []
    in_fence = False
    fence_marker = ""
    fence_lang = ""
    fence_indent = 0
    buf: list[str] = []
    open_re = re.compile(r"^( {0,3})(`{3,}|~{3,})[ \t]*([^\r\n]*?)[ \t]*$")
    close_re = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
    for m_ln in re.finditer(r"([^\r\n]*)(\r\n|\n|\r|$)", text):
        if m_ln.start() == len(text):
            break
        ln = m_ln.group(1)
        eol = m_ln.group(2)
        if not in_fence:
            if ln.strip() == "" and ln.strip(" \t") != "":
                raise ValueError("Non-RFC8259 whitespace around code fence in Deadfall remediation response")
            m_open = open_re.match(ln)
            if m_open:
                if any(ch.isspace() and ch not in " \t" for ch in ln):
                    raise ValueError("Non-RFC8259 whitespace around code fence in Deadfall remediation response")
                cand_indent = len(m_open.group(1))
                cand_marker = m_open.group(2)
                cand_info = m_open.group(3)
                if cand_marker[0] == "`" and "`" in cand_info:
                    raise ValueError("Malformed or inline code fence outside fenced block in Deadfall remediation response")
                in_fence = True
                fence_marker = cand_marker
                fence_lang = cand_info.split()[0].lower() if cand_info else ""
                fence_indent = cand_indent
                buf = []
            elif "```" in ln or "~~~" in ln:
                raise ValueError("Malformed or inline code fence outside fenced block in Deadfall remediation response")
        else:
            m_close = close_re.match(ln)
            if m_close and m_close.group(1)[0] == fence_marker[0] and len(m_close.group(1)) >= len(fence_marker):
                blocks.append((fence_lang, "".join(buf)))
                in_fence = False
                fence_marker = ""
                fence_lang = ""
                fence_indent = 0
                buf = []
            else:
                buf.append(_strip_commonmark_indent(ln, fence_indent) + eol)
    if in_fence:
        raise ValueError("Unterminated fenced code block in Deadfall remediation response")
    if not blocks:
        raise ValueError("No fenced code block found in Deadfall remediation response")
    best = blocks[-1][1]
    if expected_ext == ".py":
        py_blocks = [code for lang, code in blocks if lang in ("python", "py")]
        if py_blocks:
            best = py_blocks[-1]
    return best


def normalize_audit_findings(raw_obj: dict[str, Any], rel_file: str) -> tuple[list[dict[str, Any]], str]:
    """Validate and normalize Overwatch JSON audit findings (fail-closed on malformed payloads)."""
    _reject_surrogates(raw_obj, "audit payload")
    if not isinstance(raw_obj, dict):
        raise ValueError("Audit payload must be a JSON object")
    raw_findings = raw_obj.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Audit payload missing 'findings' list")
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_findings, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Finding #{idx} must be an object")
        raw_sev = item.get("severity", "")
        if not isinstance(raw_sev, str):
            raise ValueError(f"Finding #{idx} 'severity' must be a string")
        sev = raw_sev.strip().upper()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Finding #{idx} has invalid severity {sev!r}")
        raw_title = item.get("title", "")
        if not isinstance(raw_title, str):
            raise ValueError(f"Finding #{idx} 'title' must be a string")
        title = raw_title.strip()
        raw_cwe = item.get("cwe", "CWE-UNKNOWN")
        if "cwe" in item and not isinstance(raw_cwe, str):
            raise ValueError(f"Finding #{idx} 'cwe' must be a string")
        cwe = str(raw_cwe).strip() or "CWE-UNKNOWN"
        raw_blast = item.get("blast_radius", "")
        if "blast_radius" in item and not isinstance(raw_blast, str):
            raise ValueError(f"Finding #{idx} 'blast_radius' must be a string")
        blast = str(raw_blast).strip()
        raw_fix = item.get("recommended_fix", "")
        if "recommended_fix" in item and not isinstance(raw_fix, str):
            raise ValueError(f"Finding #{idx} 'recommended_fix' must be a string")
        fix = str(raw_fix).strip()
        if "line" in item:
            line_val = item["line"]
            if not isinstance(line_val, int) or isinstance(line_val, bool) or line_val < 0:
                raise ValueError(f"Finding #{idx} 'line' must be a non-negative integer")
            line_num = line_val
        else:
            line_num = 0
        if not title:
            raise ValueError(f"Finding #{idx} missing non-empty 'title'")
        raw_id = item.get("id")
        if "id" in item and not isinstance(raw_id, str):
            raise ValueError(f"Finding #{idx} 'id' must be a string")
        normalized.append(
            {
                "id": (raw_id or f"F{idx}"),
                "file": rel_file,
                "line": line_num,
                "cwe": cwe,
                "severity": sev,
                "title": title,
                "blast_radius": blast,
                "recommended_fix": fix,
            }
        )
    raw_summary = raw_obj.get("summary", "")
    if "summary" in raw_obj and not isinstance(raw_summary, str):
        raise ValueError(f"Audit payload 'summary' must be a string, got {type(raw_summary).__name__}")
    summary = str(raw_summary).strip()
    return normalized, summary


def build_audit_prompt(rel_file: str, code: str, *, mode: str = "initial", prior_findings: list[dict[str, Any]] | None = None) -> str:
    numbered = "\n".join(f"{i:4d} | {ln}" for i, ln in enumerate(code.splitlines(), 1))
    if mode == "reaudit" and prior_findings is not None:
        return (
            f"Re-audit the patched source file `{rel_file}` below to verify whether ALL previously reported security vulnerabilities "
            "were completely fixed and no new security regressions were introduced.\n"
            "Be strict and evidence-based: ONLY report real, concrete, exploitable vulnerabilities present in the code below. "
            "Do NOT invent speculative issues or report findings that have already been fixed.\n"
            "Return ONLY a single RFC-8259 JSON object with schema:\n"
            '{"findings": [{"id": "F1", "line": 12, "cwe": "CWE-89", "severity": "LOW|MEDIUM|HIGH|CRITICAL", '
            '"title": "...", "blast_radius": "...", "recommended_fix": "..."}], "summary": "..."}\n'
            'If all vulnerabilities are resolved and none remain, return {"findings": [], "summary": "All prior findings remediated."}.\n\n'
            f"Previously reported findings:\n{json.dumps(prior_findings, indent=2)}\n\n"
            f"Patched file `{rel_file}`:\n```\n{numbered}\n```"
        )
    return (
        f"Perform a blind security audit of `{rel_file}`.\n"
        "Report ONLY concrete, real, exploitable security vulnerabilities present in the code below "
        "(e.g., injection, broken access control/IDOR, path traversal, command injection, unsafe deserialization, "
        "auth/crypto flaws, SSRF, secret leaks, fail-open guards). Do NOT report style nits or speculative issues.\n"
        "Return ONLY a single RFC-8259 JSON object with schema:\n"
        '{"findings": [{"id": "F1", "line": 12, "cwe": "CWE-89", "severity": "LOW|MEDIUM|HIGH|CRITICAL", '
        '"title": "...", "blast_radius": "...", "recommended_fix": "..."}], "summary": "..."}\n'
        'If the file has no concrete security vulnerabilities, return {"findings": [], "summary": "No concrete vulnerabilities found."}.\n\n'
        f"File `{rel_file}`:\n```\n{numbered}\n```"
    )


def build_patch_prompt(
    rel_file: str,
    code: str,
    findings: list[dict[str, Any]],
    *,
    retry_feedback: str | None = None,
) -> str:
    ext = Path(rel_file).suffix.lstrip(".") or "text"
    header = (
        f"Rewrite `{rel_file}` to remediate EVERY security finding listed below while preserving ALL existing "
        "public function/class signatures, CLI behavior, return types, imports, and legitimate functionality.\n"
        f"Return ONLY the complete runnable file inside a single ```{ext} ... ``` code fence with zero surrounding commentary.\n"
    )
    if retry_feedback:
        header += (
            "\nIMPORTANT — Your previous patch candidate FAILED verification! Fix the exact failure below:\n"
            f"{retry_feedback}\n"
        )
    return (
        f"{header}\n"
        f"Deadfall Overwatch findings for `{rel_file}`:\n{json.dumps(findings, indent=2)}\n\n"
        f"Current `{rel_file}`:\n```{ext}\n{code}\n```"
    )


def validate_file_syntax(path: Path, code: str) -> tuple[bool, str]:
    ext = path.suffix.lower()
    if ext == ".py":
        try:
            compile(code.encode("utf-8"), str(path), "exec", dont_inherit=True)
            return True, "py_compile_ok"
        except (SyntaxError, ValueError, UnicodeEncodeError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
    if ext == ".json":
        try:
            parsed_j = json.loads(
                code,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
                object_pairs_hook=_strict_json_object_pairs,
            )
            _reject_surrogates(parsed_j, str(path))
            return True, "json_parse_ok"
        except (ValueError, json.JSONDecodeError) as exc:
            return False, f"JSONError: {exc}"
    if ext in (".sh", ".bash"):
        with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as tf:
            tf.write(code)
            tpath = tf.name
        try:
            cp = subprocess.run(["bash", "-n", tpath], capture_output=True, text=True, timeout=15, check=False)
            if cp.returncode == 0:
                return True, "bash_n_ok"
            return False, f"bash -n failed: {(cp.stderr or cp.stdout).strip()}"
        finally:
            Path(tpath).unlink(missing_ok=True)
    return True, "no_syntax_validator_for_ext"


def _run_test_command_detailed(test_cmd: str, cwd: Path, *, timeout_s: int = 120) -> tuple[bool, int, str, bool]:
    """Run user-provided verification command inside isolated `cwd`; 4th bool is True only for syntax/spawn/timeout failures."""
    try:
        if "\x00" in test_cmd:
            raise ValueError("NUL byte in --test-cmd")
        argv = shlex.split(test_cmd)
    except ValueError as exc:
        return False, 2, f"ValueError: {exc}", True
    if not argv or not argv[0]:
        return False, 2, "ValueError: Empty --test-cmd", True
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        cp = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except FileNotFoundError as exc:
        return False, 127, f"FileNotFoundError: {exc}", True
    except PermissionError as exc:
        return False, 126, f"PermissionError: {exc}", True
    except subprocess.TimeoutExpired as exc:
        return False, 124, f"TimeoutExpired: command timed out after {timeout_s}s: {exc}", True
    except OSError as exc:
        return False, 126, f"{type(exc).__name__}: {exc}", True
    tail = ((cp.stdout or "") + "\n" + (cp.stderr or "")).strip()
    if len(tail) > 3000:
        tail = tail[-3000:]
    return cp.returncode == 0, cp.returncode, tail, False


def run_test_command(test_cmd: str, cwd: Path, *, timeout_s: int = 120) -> tuple[bool, int, str]:
    """Run user-provided verification command inside isolated `cwd` with bytecode caching disabled."""
    ok, rc, tail, _ = _run_test_command_detailed(test_cmd, cwd, timeout_s=timeout_s)
    return ok, rc, tail


def _split_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF (`\\n`) so form-feeds (`\\f`) and other Unicode line breaks match Git diff hunks."""
    if not text:
        return []
    parts = text.split("\n")
    out = [p + "\n" for p in parts[:-1]]
    if parts[-1] != "":
        out.append(parts[-1])
    return out


def _git_quote_path(prefix: str, rel_file: str) -> str:
    """Format a patch header path using Git C-style quoting whenever special/control/non-ASCII chars appear."""
    full = f"{prefix}{rel_file}"
    raw = full.encode("utf-8", errors="surrogateescape")
    needs_quote = any(b < 0x20 or b >= 0x7F or b in (0x22, 0x5C) for b in raw) or (" b/" in full) or full.endswith(" ")
    if not needs_quote:
        return full
    special = {
        0x07: "\\a",
        0x08: "\\b",
        0x09: "\\t",
        0x0A: "\\n",
        0x0B: "\\v",
        0x0C: "\\f",
        0x0D: "\\r",
        0x22: '\\"',
        0x5C: "\\\\",
    }
    buf: list[str] = ['"']
    for b in raw:
        if b in special:
            buf.append(special[b])
        elif b < 0x20 or b >= 0x7F:
            buf.append(f"\\{b:03o}")
        else:
            buf.append(chr(b))
    buf.append('"')
    return "".join(buf)


def make_unified_diff(rel_file: str, old_code: str, new_code: str) -> str:
    if old_code == new_code:
        return ""
    q_from = _git_quote_path("a/", rel_file)
    q_to = _git_quote_path("b/", rel_file)
    raw_lines = list(
        difflib.unified_diff(
            _split_lf_lines(old_code),
            _split_lf_lines(new_code),
            fromfile=q_from,
            tofile=q_to,
            lineterm="\n",
        )
    )
    if not raw_lines:
        return ""
    out: list[str] = [f"diff --git {q_from} {q_to}\n"]
    for idx, ln in enumerate(raw_lines):
        if ln.endswith("\n"):
            out.append(ln)
        else:
            out.append(ln + "\n")
            if idx >= 2 and ln.startswith((" ", "-", "+")):
                out.append("\\ No newline at end of file\n")
    return "".join(out)


def print_colored_diff(diff_text: str) -> None:
    for dl in diff_text.splitlines():
        safe_dl = _sanitize_terminal_text(dl)
        if dl.startswith("+") and not dl.startswith("+++"):
            print(f"  {_ansi(GREEN)}{safe_dl}{_ansi(RESET)}", flush=True)
        elif dl.startswith("-") and not dl.startswith("---"):
            print(f"  {_ansi(RED)}{safe_dl}{_ansi(RESET)}", flush=True)
        elif dl.startswith("@@"):
            print(f"  {_ansi(CYAN)}{safe_dl}{_ansi(RESET)}", flush=True)
        else:
            print(f"  {_ansi(DIM)}{safe_dl}{_ansi(RESET)}", flush=True)


def stage_sandbox_copy(repo_root: Path, sandbox_root: Path) -> None:
    """Copy `repo_root` into `sandbox_root`, skipping heavy/secret/symlinked artifacts cleanly."""
    root_real = repo_root.resolve(strict=True)

    def _ignore(dirpath: str, names: list[str]) -> set[str]:
        ignored: set[str] = set()
        dp = Path(dirpath)
        for n in names:
            lname = n.casefold()
            if lname in EXCLUDED_DIRS_CF:
                ignored.add(n)
                continue
            if any(fnmatch.fnmatch(lname, pat.casefold()) for pat in EXCLUDED_FILE_GLOBS):
                ignored.add(n)
                continue
            p = dp / n
            if p.is_symlink():
                ignored.add(n)
                continue
        return ignored

    shutil.copytree(root_real, sandbox_root, ignore=_ignore, symlinks=False, dirs_exist_ok=True)


def atomic_commit_paths(
    target_writes: list[tuple[Path, str]],
    *,
    expected_orig_bytes: dict[Path, bytes] | None = None,
    expected_orig_ident: dict[Path, tuple[int, int]] | None = None,
    remove_paths: list[Path] | None = None,
) -> None:
    """Two-phase transactional commit across arbitrary paths: validate ancestors/targets, check concurrent edits/inode swaps, stage ALL temp files, replace/remove, roll back on error (preserving original inode/hardlinks via same-dir backup link)."""
    staged: list[tuple[Path, Path, bytes | None, int | None, Path | None, int, int | None, int | None, bytes, int, int]] = []
    staged_removes: list[tuple[Path, bytes, int, Path | None, int, int, int]] = []
    absent_removes: list[Path] = []
    staged_tmps: list[Path] = []
    staged_tmp_ident: dict[Path, tuple[int, int]] = {}
    staged_tmp_mtime_ns: dict[Path, int] = {}
    consumed_tmps: set[Path] = set()
    open_staging_fds: list[int] = []
    staging_close_errors: list[str] = []
    committed: list[tuple[Path, Path, bytes | None, int | None, Path | None, int, int, int, bytes, list[bool]]] = []
    removed: list[tuple[Path, bytes, int, Path | None, int]] = []
    all_backups: list[Path] = []
    backup_ident: dict[Path, tuple[int, int]] = {}

    def _backup_owned(bp: Path) -> bool:
        exp_b_id = backup_ident.get(bp)
        if exp_b_id is None:
            return False
        try:
            st_b_own = os.lstat(str(bp))
        except FileNotFoundError:
            return False
        return (st_b_own.st_dev, st_b_own.st_ino) == exp_b_id
    created_dirs: list[Path] = []
    reserved_target_names: set[tuple[str, str]] = set()
    reserved_target_inodes: set[tuple[int, int, str]] = set()
    seen_existing_target_inodes: set[tuple[int, int]] = set()
    all_target_paths: list[Path] = [t for t, _ in target_writes] + list(remove_paths or [])
    for t in all_target_paths:
        nm_cf = unicodedata.normalize("NFC", t.name).casefold()
        par_key = (unicodedata.normalize("NFC", str(t.parent.resolve(strict=False))).casefold(), nm_cf)
        if par_key in reserved_target_names:
            raise ValueError(f"Duplicate target destination in atomic commit: {t}")
        reserved_target_names.add(par_key)
        try:
            st_tp = os.stat(str(t.parent.resolve(strict=True)))
            ino_key = (st_tp.st_dev, st_tp.st_ino, nm_cf)
            if ino_key in reserved_target_inodes:
                raise ValueError(f"Duplicate target destination in atomic commit: {t}")
            reserved_target_inodes.add(ino_key)
        except OSError:
            pass
        try:
            st_ex_t = os.lstat(str(t))
            if stat.S_ISREG(st_ex_t.st_mode):
                ex_ino_key = (st_ex_t.st_dev, st_ex_t.st_ino)
                if ex_ino_key in seen_existing_target_inodes:
                    raise ValueError(f"Duplicate target inode (hardlink alias) in atomic commit: {t}")
                seen_existing_target_inodes.add(ex_ino_key)
        except OSError:
            pass

    def _is_reserved_target(cand: Path) -> bool:
        nm_cf = unicodedata.normalize("NFC", cand.name).casefold()
        if (unicodedata.normalize("NFC", str(cand.parent.resolve(strict=False))).casefold(), nm_cf) in reserved_target_names:
            return True
        try:
            st_cp = os.stat(str(cand.parent.resolve(strict=True)))
            if (st_cp.st_dev, st_cp.st_ino, nm_cf) in reserved_target_inodes:
                return True
        except OSError:
            pass
        return False
    try:
        for target, content in target_writes:
            _assert_no_symlink_ancestors(target)
            missing_parents: list[Path] = []
            cur_p = target.parent
            while not cur_p.exists() and cur_p != cur_p.parent:
                missing_parents.append(cur_p)
                cur_p = cur_p.parent
            for mp in reversed(missing_parents):
                mp.mkdir(exist_ok=False)
                created_dirs.append(mp)
            try:
                lst_info = os.lstat(str(target))
            except FileNotFoundError:
                lst_info = None
            if lst_info is not None:
                if stat.S_ISLNK(lst_info.st_mode):
                    raise OSError(errno.ELOOP, "Refusing to overwrite symlink target", str(target))
                if stat.S_ISDIR(lst_info.st_mode):
                    raise IsADirectoryError(errno.EISDIR, "Target path is a directory", str(target))
                if not stat.S_ISREG(lst_info.st_mode):
                    raise OSError(errno.EINVAL, "Refusing to overwrite non-regular file (FIFO/device/socket)", str(target))
            existed = lst_info is not None
            bak_path: Path | None = None
            orig_nlink = 0
            orig_dev: int | None = None
            orig_ino: int | None = None
            if existed:
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                rfd_mark = len(open_staging_fds)
                try:
                    open_staging_fds.append(os.open(str(target), open_flags))
                    st_info = os.fstat(open_staging_fds[-1])
                    if stat.S_ISDIR(st_info.st_mode):
                        raise IsADirectoryError(errno.EISDIR, "Target path is a directory", str(target))
                    if not stat.S_ISREG(st_info.st_mode):
                        raise OSError(errno.EINVAL, "Refusing to overwrite non-regular file (FIFO/device/socket)", str(target))
                    orig_mode: int | None = stat.S_IMODE(st_info.st_mode)
                    orig_nlink = st_info.st_nlink
                    orig_dev = st_info.st_dev
                    orig_ino = st_info.st_ino
                    chunks: list[bytes] = []
                    while True:
                        buf = os.read(open_staging_fds[-1], 65536)
                        if not buf:
                            break
                        chunks.append(buf)
                    orig_bytes: bytes | None = b"".join(chunks)
                finally:
                    if len(open_staging_fds) > rfd_mark:
                        os.close(open_staging_fds.pop())
                if expected_orig_bytes is not None and target in expected_orig_bytes:
                    if orig_bytes != expected_orig_bytes[target]:
                        raise RuntimeError(
                            f"Concurrent modification detected on {target}; refusing to overwrite external edits"
                        )
                for _ in range(8):
                    cand_bak = target.parent / f".dfshield_bak_{os.getpid()}_{secrets.token_hex(8)}"
                    if _is_reserved_target(cand_bak):
                        continue
                    try:
                        os.link(target, cand_bak, follow_symlinks=False)
                    except FileExistsError:
                        continue
                    except (OSError, NotImplementedError) as link_exc:
                        bak_path = None
                        if orig_nlink > 1:
                            raise OSError(
                                getattr(link_exc, "errno", errno.EMLINK),
                                f"Cannot create inode-preserving backup link for hardlinked target: {link_exc}",
                                str(target),
                            ) from link_exc
                        break
                    all_backups.append(cand_bak)
                    if orig_dev is not None and orig_ino is not None:
                        backup_ident[cand_bak] = (orig_dev, orig_ino)
                    bak_path = cand_bak
                    break
                if orig_nlink > 1 and bak_path is None:
                    raise OSError(
                        errno.EMLINK,
                        "Cannot create inode-preserving backup link for hardlinked target",
                        str(target),
                    )
            else:
                orig_bytes = None
                orig_mode = None
                if expected_orig_bytes is not None and target in expected_orig_bytes:
                    raise RuntimeError(
                        f"Concurrent deletion detected on {target}; refusing to overwrite missing target"
                    )
            tmp_path: Path | None = None
            open_flags_tmp = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            for _ in range(16):
                cand_tmp = target.parent / f".dfshield_{os.getpid()}_{secrets.token_hex(8)}"
                if _is_reserved_target(cand_tmp):
                    continue
                try:
                    fd_new = os.open(str(cand_tmp), open_flags_tmp, 0o600)
                except FileExistsError:
                    continue
                open_staging_fds.append(fd_new)
                st_new_tmp = os.fstat(fd_new)
                staged_tmp_ident[cand_tmp] = (st_new_tmp.st_dev, st_new_tmp.st_ino)
                staged_tmps.append(cand_tmp)
                tmp_path = cand_tmp
                break
            if tmp_path is None:
                raise FileExistsError(errno.EEXIST, "Unable to create unique staging file", str(target.parent))
            content_bytes = content.encode("utf-8", errors="strict")
            view = memoryview(content_bytes)
            written = 0
            cur_sfd = open_staging_fds[-1]
            st_tmp = os.fstat(cur_sfd)
            tmp_dev = st_tmp.st_dev
            tmp_ino = st_tmp.st_ino
            staged.append((target, tmp_path, orig_bytes, orig_mode, bak_path, orig_nlink, orig_dev, orig_ino, content_bytes, tmp_dev, tmp_ino))
            while written < len(view):
                n = os.write(cur_sfd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "Short write to staging file", str(tmp_path))
                written += n
            if orig_mode is not None:
                os.fchmod(cur_sfd, orig_mode)
            staged_tmp_mtime_ns[tmp_path] = os.fstat(cur_sfd).st_mtime_ns
            try:
                os.close(open_staging_fds.pop())
            except BaseException as cl_exc:
                staging_close_errors.append(f"close staging fd {cur_sfd}: {type(cl_exc).__name__}: {cl_exc}")
                raise

        for rpath in remove_paths or []:
            _assert_no_symlink_ancestors(rpath)
            try:
                lst_r = os.lstat(str(rpath))
            except FileNotFoundError:
                absent_removes.append(rpath)
                continue
            if stat.S_ISLNK(lst_r.st_mode):
                raise OSError(errno.ELOOP, "Refusing to unlink symlink target", str(rpath))
            if stat.S_ISDIR(lst_r.st_mode):
                raise IsADirectoryError(errno.EISDIR, "Removal target is a directory", str(rpath))
            if not stat.S_ISREG(lst_r.st_mode):
                raise OSError(errno.EINVAL, "Refusing to unlink non-regular file", str(rpath))
            rm_open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            rm_mark = len(open_staging_fds)
            try:
                open_staging_fds.append(os.open(str(rpath), rm_open_flags))
                st_r = os.fstat(open_staging_fds[-1])
                if not stat.S_ISREG(st_r.st_mode):
                    raise OSError(errno.EINVAL, "Refusing to unlink non-regular file", str(rpath))
                rm_mode = stat.S_IMODE(st_r.st_mode)
                rm_nlink = st_r.st_nlink
                rm_dev = st_r.st_dev
                rm_ino = st_r.st_ino
                rm_chunks: list[bytes] = []
                while True:
                    rbuf = os.read(open_staging_fds[-1], 65536)
                    if not rbuf:
                        break
                    rm_chunks.append(rbuf)
                rm_bytes = b"".join(rm_chunks)
            finally:
                if len(open_staging_fds) > rm_mark:
                    os.close(open_staging_fds.pop())
            rm_bak: Path | None = None
            for _ in range(8):
                cand_rbak = rpath.parent / f".dfshield_bak_{os.getpid()}_{secrets.token_hex(8)}"
                if _is_reserved_target(cand_rbak):
                    continue
                try:
                    os.link(rpath, cand_rbak, follow_symlinks=False)
                except FileExistsError:
                    continue
                except (OSError, NotImplementedError) as rlink_exc:
                    rm_bak = None
                    if rm_nlink > 1:
                        raise OSError(
                            getattr(rlink_exc, "errno", errno.EMLINK),
                            f"Cannot create inode-preserving backup link for hardlinked removal target: {rlink_exc}",
                            str(rpath),
                        ) from rlink_exc
                    break
                all_backups.append(cand_rbak)
                backup_ident[cand_rbak] = (rm_dev, rm_ino)
                rm_bak = cand_rbak
                break
            if rm_nlink > 1 and rm_bak is None:
                raise OSError(errno.EMLINK, "Cannot create backup link for hardlinked removal target", str(rpath))
            staged_removes.append((rpath, rm_bytes, rm_mode, rm_bak, rm_nlink, rm_dev, rm_ino))

        # Re-verify ALL watched sources (both clean and patched) for byte AND (st_dev, st_ino) identity before every
        # replace/remove AND after updating expected state when a watched source is replaced by this transaction.
        expected_watch_state: dict[Path, tuple[bytes, tuple[int, int] | None]] = {}
        if expected_orig_bytes:
            for exp_tgt, exp_b in expected_orig_bytes.items():
                exp_id = expected_orig_ident.get(exp_tgt) if expected_orig_ident else None
                expected_watch_state[exp_tgt] = (exp_b, exp_id)

        def _verify_expected_live_state(tgt: Path) -> None:
            if tgt not in expected_watch_state:
                return
            exp_b, exp_id = expected_watch_state[tgt]
            v_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            v_fd = -1
            try:
                v_fd = os.open(str(tgt), v_flags)
                st_v = os.fstat(v_fd)
                if not stat.S_ISREG(st_v.st_mode):
                    raise RuntimeError(
                        f"Concurrent modification detected on {tgt}; target is no longer a regular file"
                    )
                cur_id = (st_v.st_dev, st_v.st_ino)
                if exp_id is None:
                    expected_watch_state[tgt] = (exp_b, cur_id)
                elif cur_id != exp_id:
                    raise RuntimeError(
                        f"Concurrent replacement detected on {tgt}; refusing to commit over swapped inode"
                    )
                v_chunks: list[bytes] = []
                while True:
                    vbuf = os.read(v_fd, 65536)
                    if not vbuf:
                        break
                    v_chunks.append(vbuf)
                live_b = b"".join(v_chunks)
            except FileNotFoundError as exc:
                raise RuntimeError(
                    f"Concurrent deletion detected on {tgt}; refusing to overwrite missing target"
                ) from exc
            finally:
                if v_fd >= 0:
                    os.close(v_fd)
            if live_b != exp_b:
                raise RuntimeError(
                    f"Concurrent modification detected on {tgt}; refusing to overwrite external edits"
                )

        if expected_watch_state:
            for exp_tgt in list(expected_watch_state):
                _verify_expected_live_state(exp_tgt)

        def _verify_staged_target_unchanged(
            tgt: Path,
            expected_b: bytes | None,
            expected_dev: int | None,
            expected_ino: int | None,
        ) -> None:
            if expected_b is None:
                if os.path.lexists(str(tgt)):
                    raise RuntimeError(
                        f"Concurrent creation detected on {tgt}; refusing to overwrite newly created file"
                    )
                return
            v_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            v_fd = -1
            try:
                v_fd = os.open(str(tgt), v_flags)
                st_now = os.fstat(v_fd)
                if not stat.S_ISREG(st_now.st_mode) or (st_now.st_dev, st_now.st_ino) != (expected_dev, expected_ino):
                    raise RuntimeError(
                        f"Concurrent replacement detected on {tgt}; refusing to overwrite replaced file"
                    )
                now_chunks: list[bytes] = []
                while True:
                    nbuf = os.read(v_fd, 65536)
                    if not nbuf:
                        break
                    now_chunks.append(nbuf)
                if b"".join(now_chunks) != expected_b:
                    raise RuntimeError(
                        f"Concurrent modification detected on {tgt}; refusing to overwrite external edits"
                    )
            except FileNotFoundError as exc:
                raise RuntimeError(
                    f"Concurrent deletion detected on {tgt}; refusing to overwrite missing target"
                ) from exc
            finally:
                if v_fd >= 0:
                    os.close(v_fd)

        def _verify_staged_removal_unchanged(rpath: Path, rm_bytes: bytes, rm_dev: int, rm_ino: int) -> None:
            v_rm_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            v_rm_fd = -1
            try:
                v_rm_fd = os.open(str(rpath), v_rm_flags)
                st_now = os.fstat(v_rm_fd)
                if not stat.S_ISREG(st_now.st_mode) or (st_now.st_dev, st_now.st_ino) != (rm_dev, rm_ino):
                    raise RuntimeError(
                        f"Concurrent modification detected on stale patch {rpath}; refusing to unlink replaced file"
                    )
                now_chunks: list[bytes] = []
                while True:
                    nbuf = os.read(v_rm_fd, 65536)
                    if not nbuf:
                        break
                    now_chunks.append(nbuf)
                if b"".join(now_chunks) != rm_bytes:
                    raise RuntimeError(
                        f"Concurrent modification detected on stale patch {rpath}; refusing to unlink modified file"
                    )
            except FileNotFoundError as exc:
                raise RuntimeError(
                    f"Concurrent deletion detected on staged removal target {rpath}; rolling back transaction"
                ) from exc
            finally:
                if v_rm_fd >= 0:
                    os.close(v_rm_fd)

        def _verify_all_tx_state(staged_from: int, removes_from: int) -> None:
            if expected_watch_state:
                for exp_tgt in list(expected_watch_state):
                    _verify_expected_live_state(exp_tgt)
            for p_tgt, p_tmp, p_ob, _om, _bk, _nl, p_od, p_oi, p_nb, p_td, p_ti in staged[staged_from:]:
                _verify_staged_target_unchanged(p_tgt, p_ob, p_od, p_oi)
                _verify_staged_target_unchanged(p_tmp, p_nb, p_td, p_ti)
            for p_rp, p_rb, _rm, _rbk, _rnl, p_rd, p_ri in staged_removes[removes_from:]:
                _verify_staged_removal_unchanged(p_rp, p_rb, p_rd, p_ri)
            for p_abs in absent_removes:
                if os.path.lexists(str(p_abs)):
                    raise RuntimeError(
                        f"Concurrent creation detected on absent removal path {p_abs}; rolling back transaction"
                    )

        for idx_s, (target, tmp_path, orig_bytes, orig_mode, bak_path, orig_nlink, orig_dev, orig_ino, new_bytes, tmp_dev, tmp_ino) in enumerate(staged):
            _verify_all_tx_state(idx_s, 0)
            replace_done = [False]
            committed.append((target, tmp_path, orig_bytes, orig_mode, bak_path, orig_nlink, tmp_dev, tmp_ino, new_bytes, replace_done))
            os.replace(tmp_path, target)
            replace_done[0] = True
            consumed_tmps.add(tmp_path)
            expected_watch_state[target] = (new_bytes, (tmp_dev, tmp_ino))
        for idx_r, (rpath, rm_bytes, rm_mode, rm_bak, rm_nlink, rm_dev, rm_ino) in enumerate(staged_removes):
            _verify_all_tx_state(len(staged), idx_r)
            removed.append((rpath, rm_bytes, rm_mode, rm_bak, rm_nlink))
            rpath.unlink()
            absent_removes.append(rpath)
        _verify_all_tx_state(len(staged), len(staged_removes))
    except BaseException as commit_exc:
        rollback_errors: list[str] = []
        cleanup_errors: list[str] = list(staging_close_errors)
        failed_rollback_backups: set[Path] = set()
        for leaked_fd in reversed(open_staging_fds):
            try:
                os.close(leaked_fd)
            except BaseException as cl_exc:
                cleanup_errors.append(f"close fd {leaked_fd}: {type(cl_exc).__name__}: {cl_exc}")
        rb_open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        # Step 1a (PRIORITY): restore any unlinked targets before restoring overwritten targets
        for rpath, rm_bytes, rm_mode, rm_bak, rm_nlink in reversed(removed):
            if os.path.lexists(str(rpath)):
                continue
            rm_rb_path: Path | None = None
            rm_rb_ident: tuple[int, int] | None = None
            rm_rb_fds: list[int] = []
            try:
                restored_rm = False
                if rm_bak is not None and _backup_owned(rm_bak):
                    if os.path.lexists(str(rpath)):
                        continue
                    try:
                        os.replace(rm_bak, rpath)
                        restored_rm = True
                    except OSError as rm_link_exc:
                        if rm_nlink > 1:
                            raise OSError(
                                getattr(rm_link_exc, "errno", errno.EIO),
                                f"Refusing to break hardlink inode during removal rollback: {rm_link_exc}",
                                str(rpath),
                            ) from rm_link_exc
                elif rm_nlink > 1:
                    raise OSError(errno.ENOENT, "Backup link missing or replaced during removal rollback", str(rpath))
                if not restored_rm:
                    for _ in range(16):
                        cand_rb = rpath.parent / f".dfshield_rb_{os.getpid()}_{secrets.token_hex(8)}"
                        if _is_reserved_target(cand_rb):
                            continue
                        try:
                            rm_rb_fds.append(os.open(str(cand_rb), rb_open_flags, 0o600))
                        except FileExistsError:
                            continue
                        rm_rb_path = cand_rb
                        st_rm_open = os.fstat(rm_rb_fds[-1])
                        rm_rb_ident = (st_rm_open.st_dev, st_rm_open.st_ino)
                        break
                    if rm_rb_path is None or not rm_rb_fds:
                        raise FileExistsError(errno.EEXIST, "Unable to create unique rollback file", str(rpath.parent))
                    rm_view = memoryview(rm_bytes)
                    rm_w = 0
                    while rm_w < len(rm_view):
                        n = os.write(rm_rb_fds[-1], rm_view[rm_w:])
                        if n <= 0:
                            raise OSError(errno.EIO, "Short write to rollback file", str(rm_rb_path))
                        rm_w += n
                    os.fchmod(rm_rb_fds[-1], rm_mode)
                    os.close(rm_rb_fds.pop())
                    st_rm_rb_cur = os.lstat(str(rm_rb_path))
                    if rm_rb_ident is not None and (st_rm_rb_cur.st_dev, st_rm_rb_cur.st_ino) != rm_rb_ident:
                        raise RuntimeError(f"Rollback temp file identity changed before replace: {rm_rb_path}")
                    if os.path.lexists(str(rpath)):
                        if rm_rb_ident is not None:
                            try:
                                st_rm_cu_now = os.lstat(str(rm_rb_path))
                                if (st_rm_cu_now.st_dev, st_rm_cu_now.st_ino) == rm_rb_ident:
                                    rm_rb_path.unlink(missing_ok=True)
                            except FileNotFoundError:
                                pass
                        rm_rb_path = None
                        continue
                    os.replace(rm_rb_path, rpath)
                    rm_rb_path = None
            except BaseException as rm_rb_exc:
                for leaked_rm_fd in reversed(rm_rb_fds):
                    try:
                        os.close(leaked_rm_fd)
                    except BaseException as cl_exc:
                        cleanup_errors.append(f"close rb_fd {leaked_rm_fd}: {type(cl_exc).__name__}: {cl_exc}")
                if rm_rb_path is not None:
                    try:
                        st_rm_cu = os.lstat(str(rm_rb_path))
                        if rm_rb_ident is not None and (st_rm_cu.st_dev, st_rm_cu.st_ino) == rm_rb_ident:
                            rm_rb_path.unlink(missing_ok=True)
                    except FileNotFoundError:
                        pass
                    except BaseException as cu_exc:
                        cleanup_errors.append(f"{rm_rb_path}: {type(cu_exc).__name__}: {cu_exc}")
                if rm_bak is not None:
                    failed_rollback_backups.add(rm_bak)
                rollback_errors.append(f"{rpath}: {type(rm_rb_exc).__name__}: {rm_rb_exc}")
        def _published_target_state(
            tgt: Path, exp_dev: int, exp_ino: int, exp_bytes: bytes, exp_mtime_ns: int | None
        ) -> str:
            """Return 'absent', 'intact', or 'modified' without following symlinks."""
            fd_chk = -1
            try:
                fd_chk = os.open(str(tgt), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                st_chk = os.fstat(fd_chk)
                if not stat.S_ISREG(st_chk.st_mode) or (st_chk.st_dev, st_chk.st_ino) != (exp_dev, exp_ino):
                    return "modified"
                if st_chk.st_size != len(exp_bytes):
                    return "modified"
                if exp_mtime_ns is not None and st_chk.st_mtime_ns != exp_mtime_ns:
                    return "modified"
                chunks_chk: list[bytes] = []
                while True:
                    blk = os.read(fd_chk, 65536)
                    if not blk:
                        break
                    chunks_chk.append(blk)
                if b"".join(chunks_chk) != exp_bytes:
                    return "modified"
                st_after = os.lstat(str(tgt))
                if (
                    not stat.S_ISREG(st_after.st_mode)
                    or (st_after.st_dev, st_after.st_ino) != (exp_dev, exp_ino)
                    or st_after.st_size != len(exp_bytes)
                    or st_after.st_mtime_ns != st_chk.st_mtime_ns
                    or st_after.st_ctime_ns != st_chk.st_ctime_ns
                ):
                    return "modified"
                return "intact"
            except FileNotFoundError:
                return "absent"
            except OSError:
                return "modified"
            finally:
                if fd_chk >= 0:
                    os.close(fd_chk)

        # Step 1b (PRIORITY): restore every already-committed target BEFORE unlinking remaining temp files
        for target, tmp_path, orig_bytes, orig_mode, bak_path, orig_nlink, tmp_dev, tmp_ino, pub_bytes, replace_done in reversed(committed):
            rb_path: Path | None = None
            rb_ident: tuple[int, int] | None = None
            rb_fds: list[int] = []
            pub_mtime_ns = staged_tmp_mtime_ns.get(tmp_path)
            try:
                if not replace_done[0]:
                    try:
                        st_tmp_rb = os.lstat(str(tmp_path))
                        if (st_tmp_rb.st_dev, st_tmp_rb.st_ino) == (tmp_dev, tmp_ino):
                            continue
                    except FileNotFoundError:
                        pass
                pub_state = _published_target_state(target, tmp_dev, tmp_ino, pub_bytes, pub_mtime_ns)
                if orig_bytes is None:
                    if pub_state != "intact":
                        continue
                    target.unlink(missing_ok=True)
                else:
                    if pub_state == "modified":
                        continue
                    restored_via_link = False
                    if bak_path is not None and _backup_owned(bak_path):
                        if _published_target_state(target, tmp_dev, tmp_ino, pub_bytes, pub_mtime_ns) == "modified":
                            continue
                        try:
                            os.replace(bak_path, target)
                            restored_via_link = True
                        except OSError as link_rb_exc:
                            if orig_nlink > 1:
                                raise OSError(
                                    getattr(link_rb_exc, "errno", errno.EIO),
                                    f"Refusing to break hardlink inode during rollback: {link_rb_exc}",
                                    str(target),
                                ) from link_rb_exc
                            restored_via_link = False
                    elif orig_nlink > 1:
                        raise OSError(
                            errno.ENOENT,
                            "Backup hardlink missing or replaced; refusing to break hardlink inode during rollback",
                            str(target),
                        )
                    if not restored_via_link:
                        for _ in range(16):
                            cand_rb = target.parent / f".dfshield_rb_{os.getpid()}_{secrets.token_hex(8)}"
                            if _is_reserved_target(cand_rb):
                                continue
                            try:
                                rb_fd_new = os.open(str(cand_rb), rb_open_flags, 0o600)
                            except FileExistsError:
                                continue
                            rb_fds.append(rb_fd_new)
                            rb_path = cand_rb
                            st_rb_open = os.fstat(rb_fd_new)
                            rb_ident = (st_rb_open.st_dev, st_rb_open.st_ino)
                            break
                        if rb_path is None or not rb_fds:
                            raise FileExistsError(errno.EEXIST, "Unable to create unique rollback file", str(target.parent))
                        rb_view = memoryview(orig_bytes)
                        rb_written = 0
                        while rb_written < len(rb_view):
                            n = os.write(rb_fds[-1], rb_view[rb_written:])
                            if n <= 0:
                                raise OSError(errno.EIO, "Short write to rollback file", str(rb_path))
                            rb_written += n
                        if orig_mode is not None:
                            os.fchmod(rb_fds[-1], orig_mode)
                        os.close(rb_fds.pop())
                        st_rb_cur = os.lstat(str(rb_path))
                        if rb_ident is not None and (st_rb_cur.st_dev, st_rb_cur.st_ino) != rb_ident:
                            raise RuntimeError(f"Rollback temp file identity changed before replace: {rb_path}")
                        if _published_target_state(target, tmp_dev, tmp_ino, pub_bytes, pub_mtime_ns) == "modified":
                            if rb_ident is not None:
                                try:
                                    st_rb_cu_now = os.lstat(str(rb_path))
                                    if (st_rb_cu_now.st_dev, st_rb_cu_now.st_ino) == rb_ident:
                                        rb_path.unlink(missing_ok=True)
                                except FileNotFoundError:
                                    pass
                            rb_path = None
                            continue
                        os.replace(rb_path, target)
                        rb_path = None
            except BaseException as rb_exc:
                for leaked_rb_fd in reversed(rb_fds):
                    try:
                        os.close(leaked_rb_fd)
                    except BaseException as rb_cl_exc:
                        cleanup_errors.append(f"close rb_fd {leaked_rb_fd}: {type(rb_cl_exc).__name__}: {rb_cl_exc}")
                if rb_path is not None:
                    try:
                        st_rb_cu = os.lstat(str(rb_path))
                        if rb_ident is not None and (st_rb_cu.st_dev, st_rb_cu.st_ino) == rb_ident:
                            rb_path.unlink(missing_ok=True)
                    except FileNotFoundError:
                        pass
                    except BaseException as rb_cu_exc:
                        cleanup_errors.append(f"{rb_path}: {type(rb_cu_exc).__name__}: {rb_cu_exc}")
                if bak_path is not None:
                    failed_rollback_backups.add(bak_path)
                    rollback_errors.append(f"{target}: {type(rb_exc).__name__}: {rb_exc} (backup preserved at {bak_path})")
                else:
                    rollback_errors.append(f"{target}: {type(rb_exc).__name__}: {rb_exc}")
        # Step 2: unlink remaining staged temp files (strictly matching our created inode and never unlinking vacated/recreated paths) and unused backup links
        for tmp_path in staged_tmps:
            if tmp_path in consumed_tmps:
                continue
            try:
                exp_tmp_id = staged_tmp_ident.get(tmp_path)
                if exp_tmp_id is not None:
                    try:
                        st_cu = os.lstat(str(tmp_path))
                    except FileNotFoundError:
                        continue
                    if (st_cu.st_dev, st_cu.st_ino) != exp_tmp_id:
                        continue
                tmp_path.unlink(missing_ok=True)
            except BaseException as cu_exc:
                cleanup_errors.append(f"{tmp_path}: {type(cu_exc).__name__}: {cu_exc}")
        for bp in all_backups:
            if bp in failed_rollback_backups:
                continue
            try:
                if _backup_owned(bp):
                    bp.unlink(missing_ok=True)
            except BaseException as cu_exc:
                cleanup_errors.append(f"{bp}: {type(cu_exc).__name__}: {cu_exc}")
        for cd in reversed(created_dirs):
            try:
                if cd.is_dir():
                    cd.rmdir()
            except BaseException as cu_exc:
                cleanup_errors.append(f"{cd}: {type(cu_exc).__name__}: {cu_exc}")
        if rollback_errors or cleanup_errors:
            parts: list[str] = []
            if rollback_errors:
                parts.append(f"rollback incomplete ({'; '.join(rollback_errors)})")
            if cleanup_errors:
                parts.append(f"temp cleanup failed ({'; '.join(cleanup_errors)})")
            raise RuntimeError(f"Commit failed ({commit_exc}) and {'; '.join(parts)}") from commit_exc
        raise
    else:
        post_cleanup_errors: list[str] = []
        for bp in all_backups:
            try:
                if _backup_owned(bp):
                    bp.unlink(missing_ok=True)
            except BaseException as cu_exc:
                try:
                    if _backup_owned(bp):
                        bp.unlink(missing_ok=True)
                except BaseException as retry_exc:
                    post_cleanup_errors.append(f"{bp}: {type(retry_exc).__name__}: {retry_exc}")
                else:
                    post_cleanup_errors.append(f"{bp}: interrupted during cleanup ({type(cu_exc).__name__}), removed on retry")
        if post_cleanup_errors:
            raise RuntimeError(
                f"Commit succeeded, but post-commit backup cleanup encountered errors: {'; '.join(post_cleanup_errors)}"
            )


def atomic_commit_many(repo_root: Path, writes: list[tuple[str, str]]) -> list[str]:
    """Two-phase transactional commit for repo-contained relative paths (rejecting in-repo and outward symlinks)."""
    root_real = repo_root.resolve(strict=True)
    targets: list[tuple[Path, str]] = []
    for rel, content in writes:
        lit_p, sym_reason = _check_literal_in_repo_no_symlink(repo_root, root_real, rel)
        if sym_reason is not None or lit_p is None:
            raise OSError(errno.ELOOP, "Refusing symlink in atomic commit path", str(rel))
        targets.append((lit_p, content))
    atomic_commit_paths(targets)
    return [rel for rel, _ in writes]


def filter_findings_by_severity(findings: list[dict[str, Any]], min_severity: str) -> list[dict[str, Any]]:
    threshold = SEVERITY_ORDER[min_severity.upper()]
    return [f for f in findings if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]


def render_sarif(report: dict[str, Any]) -> str:
    """Export redacted initial audit findings in SARIF 2.1.0, including partial results on failure."""
    results = []
    for entry in report["files_audited"]:
        safe_file = _redact_public_output(str(entry["file"]))
        for finding in entry["findings"]:
            severity = finding["severity"]
            location = {
                "artifactLocation": {"uri": quote(safe_file)},
                "region": {"startLine": max(1, finding["line"])},
            }
            results.append({
                "ruleId": _sanitize_sarif_rule_id(finding["cwe"]),
                "level": {"LOW": "note", "MEDIUM": "warning"}.get(severity, "error"),
                "message": {"text": _redact_public_output(str(finding["title"]))},
                "locations": [{"physicalLocation": location}],
                "properties": {"severity": severity},
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Deadfall Shield"}},
            "invocations": [{"executionSuccessful": not bool(report.get("error"))}],
            "results": results,
        }],
    }, indent=2) + "\n"


def ci_summary(report: dict[str, Any]) -> str:
    status = "ERROR" if report.get("error") else ("PASS" if report["ok"] else "ACTION_REQUIRED")
    return (f"**Deadfall Shield** `{status}` · {len(report['files_audited'])} files · "
            f"{report['actionable_findings_after']} actionable")


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# Deadfall Shield Security Audit & Remediation Report",
        "",
        ci_summary(report),
        "",
        f"- **Mode:** `{report['mode']}` (`apply={report['applied']}`)",
        f"- **Repository:** `{_redact_public_output(str(report['repo']))}`",
        f"- **Gateway:** `{_redact_url_for_display(str(report['gateway']))}` (Strict ZDR)",
        f"- **Files Audited:** `{len(report['files_audited'])}` | **Skipped:** `{len(report['files_skipped'])}`",
        f"- **Min Severity Gate:** `{report['min_severity']}` | **Total Findings (`>= min`):** `{report['actionable_findings_before']}` -> **`{report['actionable_findings_after']}`**",
        f"- **Status:** `{'PASS' if report['ok'] else 'ACTION_REQUIRED'}` (`elapsed={report['elapsed_s']}s`)",
        "",
    ]
    if report.get("error"):
        err_val = _redact_public_output(str(report["error"]))
        if err_val == "max_files_limit_exceeded":
            lines.append(f"- **Gate Error:** `{err_val}` (`--max-files` limit exceeded — see Skipped Files below)")
        else:
            lines.append(f"- **Gate Error:** `{err_val}`")
        lines.append("")
    if report.get("files_skipped"):
        lines.append("## Skipped Files")
        lines.append("")
        for sk in report["files_skipped"]:
            lines.append(f"- `{_redact_public_output(str(sk.get('file', '')))}` — `{_redact_public_output(str(sk.get('reason', '')))}`")
        lines.append("")
    if report["files_audited"]:
        lines.append("## Per-File Findings")
        lines.append("")
        for entry in report["files_audited"]:
            lines.append(f"### `{_redact_public_output(str(entry['file']))}` (`{len(entry['findings'])}` findings · `{entry['triage_dt_s']}s`)")
            if not entry["findings"]:
                lines.append("- Clean — no concrete vulnerabilities reported.")
            for f in entry["findings"]:
                lines.append(
                    f"- **[{f['severity']}] {_sanitize_sarif_rule_id(f['cwe'])} (L{f['line']})** — {_redact_public_output(str(f['title']))}  "
                    f"\n  - *Blast Radius:* {_redact_public_output(str(f['blast_radius']))}  \n  - *Fix:* {_redact_public_output(str(f['recommended_fix']))}"
                )
            lines.append("")
    if report.get("patches"):
        lines.append("## Patch Verification Summary")
        lines.append("")
        for p in report["patches"]:
            lines.append(
                f"- `{_redact_public_output(str(p['file']))}`: `verified={p['verified']}` (`attempts={p['attempts']}`, "
                f"`syntax_ok={p['syntax_ok']}`, `tests_ok={p['tests_ok']}`, `reaudit_remaining={p['reaudit_remaining']}`)"
            )
    return "\n".join(lines) + "\n"


def execute_shield(
    *,
    mode: str,
    repo_root: Path,
    explicit_files: list[str] | None,
    diff_base: str | None,
    min_severity: str,
    test_cmd: str | None,
    allow_dirty_baseline: bool,
    max_files: int,
    max_retries: int,
    apply_patches: bool,
    out_dir: Path,
    gateway_url: str,
    api_key: str | None,
    stream: bool,
    quiet: bool,
    skip_reaudit: bool = False,
    workers: int = 2,
    sarif_out: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    if not 1 <= workers <= 8:
        raise ValueError("workers must be between 1 and 8")
    t_start = time.perf_counter()
    _validate_gateway_url(gateway_url)
    if mode == "patch" and apply_patches and skip_reaudit:
        raise ValueError("--skip-reaudit cannot be combined with --apply (Overwatch re-audit is required before applying patches)")
    # Reject symlinks anywhere along --repo or its ancestors (allowing macOS root aliases /var, /tmp, /etc)
    # before calling resolve(strict=True) so symlinked roots never silently mutate referent repositories.
    _assert_no_symlink_repo_root(repo_root)
    root_real = repo_root.resolve(strict=True)
    files, skipped = discover_target_files(
        repo_root,
        explicit_files=explicit_files,
        diff_base=diff_base,
        max_files=max_files,
        reject_duplicate_targets=(mode == "patch"),
    )
    if not quiet:
        print(
            "\n"
            + render_deadfall_banner(
                subtitle=f"SHIELD · {mode.upper()} MODE · TARGET: {_redact_public_output(root_real.name)}",
                status_line="● LIVE STRICT-ZDR GATEWAY · 35B-A3B OVERWATCH + REMEDIATION · US-WEST GB10",
            ),
            flush=True,
        )
        print(
            f"  {_ansi(BOLD)}Gateway     :{_ansi(RESET)} {_sanitize_terminal_text(_redact_url_for_display(gateway_url))} (Strict ZDR)\n"
            f"  {_ansi(BOLD)}Overwatch   :{_ansi(RESET)} {_sanitize_terminal_text(TRIAGE_MODEL)}\n"
            f"  {_ansi(BOLD)}Remediation :{_ansi(RESET)} {_sanitize_terminal_text(REMED_MODEL)}\n"
            f"  {_ansi(BOLD)}Targets     :{_ansi(RESET)} {len(files)} file(s) selected | {len(skipped)} skipped (secrets/binary/excluded)\n"
            f"  {_ansi(BOLD)}Write Policy:{_ansi(RESET)} {'APPLY ONLY IF ALL GATES PASS' if apply_patches else 'DRY-RUN (zero live repo mutations)'}",
            flush=True,
        )

    if ".." in out_dir.parts:
        raise ValueError(f"Refusing '..' component in atomic commit path: {out_dir}")
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    patch_file = out_dir / "verified.patch"
    # Protect selected auditable files, skipped repo files, ALL git-tracked / diff-changed files,
    # AND any explicit --files inputs (including symlink referents, traversal spellings,
    # and ANY existing file inside an explicit directory subtree — even under excluded subdirs like build/),
    # BEFORE empty-selection writes, credential load, API calls, or sandbox copy, without calling Path.resolve().
    protected_inputs: list[Path] = list(files)
    protected_literal_inputs: list[Path] = []
    protected_excluded_lexical: list[Path] = []
    protected_dirs: list[Path] = []
    case_insensitive_fs = False

    def _is_excluded_dir_name(dname: str) -> bool:
        d_cf = dname.casefold()
        return d_cf in EXCLUDED_DIRS_CF or any(fnmatch.fnmatch(d_cf, pat.casefold()) for pat in EXCLUDED_FILE_GLOBS)

    def is_git_marker(marker: Path) -> bool:
        # Some workspaces mount empty read-only .git placeholders above /tmp
        # projects. Keep those paths protected, but they cannot be worktrees.
        if marker.parent != root_real and os.path.ismount(marker) and not os.access(marker, os.W_OK):
            with os.scandir(marker) as entries:
                return next(entries, None) is not None
        return True

    excl_bases: list[Path] = [root_real]
    for _anc_ex in (root_real, *root_real.parents):
        if os.path.lexists(_anc_ex / ".git") and _anc_ex not in excl_bases and is_git_marker(_anc_ex / ".git"):
            excl_bases.append(_anc_ex)
    excl_case_insensitive = False
    for _ci_cand in (*excl_bases, *root_real.parents):
        _swapped = _ci_cand.name.swapcase()
        if _swapped and _swapped != _ci_cand.name:
            try:
                _alt_ci = _ci_cand.parent / _swapped
                if _alt_ci.exists() and os.path.samefile(_ci_cand, _alt_ci):
                    excl_case_insensitive = True
                break
            except OSError:
                continue
    if not excl_case_insensitive:
        for _gbase in excl_bases:
            try:
                g_l = _gbase / ".git"
                g_u = _gbase / ".GIT"
                if os.path.lexists(g_l) and os.path.lexists(g_u) and os.path.samefile(g_l, g_u):
                    excl_case_insensitive = True
                    break
            except OSError:
                continue

    def _enters_excluded_dir_in_repo(p: Path, *, check_leaf: bool = False, ignore_dotgit: bool = False) -> bool:
        p_norm = Path(os.path.normpath(os.path.abspath(str(p))))
        p_parts = p_norm.parts
        p_parts_cf: tuple[str, ...] | None = None
        for base_d in excl_bases:
            rel_parts: tuple[str, ...] | None = None
            try:
                rel_parts = p_norm.relative_to(base_d).parts
            except ValueError:
                if excl_case_insensitive:
                    b_parts = base_d.parts
                    if len(p_parts) >= len(b_parts):
                        if p_parts_cf is None:
                            p_parts_cf = tuple(unicodedata.normalize("NFC", s).casefold() for s in p_parts)
                        b_parts_cf = tuple(unicodedata.normalize("NFC", s).casefold() for s in b_parts)
                        if p_parts_cf[: len(b_parts_cf)] == b_parts_cf:
                            rel_parts = p_parts[len(b_parts) :]
            if rel_parts is None:
                continue
            segs = rel_parts if check_leaf else rel_parts[:-1]
            if any(
                _is_excluded_dir_name(seg) and not (ignore_dotgit and seg.casefold() == ".git")
                for seg in segs
            ):
                return True
        return False

    planned_report_targets = [json_path, md_path] + ([patch_file] if mode == "patch" else [])
    if sarif_out is not None:
        planned_report_targets.append(sarif_out)

    def sarif_writes(data: dict[str, Any]) -> list[tuple[Path, str]]:
        return [(sarif_out, render_sarif(data))] if sarif_out is not None else []

    walk_needed_ancestors: set[Path] = set()
    for wt in files:
        for cand_wt in (Path(os.path.normpath(os.path.abspath(str(wt)))), wt.resolve(strict=False)):
            for anc in (cand_wt, *cand_wt.parents):
                walk_needed_ancestors.add(anc)

    def _path_needed_for_walk(p: Path) -> bool:
        return Path(os.path.normpath(os.path.abspath(str(p)))) in walk_needed_ancestors

    def _strict_resolve_live_symlinks(cand: Path, *, ignore_dotgit: bool = False) -> tuple[Path, bool]:
        """Resolve live symlinks hop-by-hop with strict error propagation, stopping before entering excluded repo dirs."""
        abs_cand = cand if cand.is_absolute() else (root_real / cand)
        cur = Path("/")
        queue = [p for p in abs_cand.parts[1:] if p not in ("", ".")]
        hops = 0
        while queue:
            seg = queue.pop(0)
            if seg in ("", "."):
                continue
            if seg == "..":
                cur = cur.parent
                continue
            nxt = cur / seg
            if _enters_excluded_dir_in_repo(nxt, check_leaf=True, ignore_dotgit=ignore_dotgit) and not _path_needed_for_walk(nxt):
                rem = nxt
                for q_seg in queue:
                    rem = rem / q_seg
                return Path(os.path.normpath(os.path.abspath(str(rem)))), True
            try:
                st_n = os.lstat(str(nxt))
            except (FileNotFoundError, NotADirectoryError):
                cur = nxt
                continue
            except OSError as exc:
                raise RuntimeError(f"Collision inventory failed inspecting {nxt}: {exc}") from exc
            if stat.S_ISLNK(st_n.st_mode):
                hops += 1
                if hops > 40:
                    raise RuntimeError(f"Collision inventory symlink loop detected at {nxt}")
                try:
                    lt = os.readlink(str(nxt))
                except OSError as exc:
                    raise RuntimeError(f"Collision inventory failed reading symlink {nxt}: {exc}") from exc
                lt_p = Path(lt)
                if lt_p.is_absolute():
                    cur = Path("/")
                    lt_parts = [p for p in lt_p.parts[1:] if p not in ("", ".")]
                else:
                    lt_parts = [p for p in lt_p.parts if p not in ("", ".")]
                queue = lt_parts + queue
                continue
            cur = nxt
        return cur, False

    for wt in planned_report_targets:
        wt_norm = Path(os.path.normpath(os.path.abspath(str(wt))))
        if _enters_excluded_dir_in_repo(wt_norm, check_leaf=True):
            raise ValueError(f"Output report path collides with excluded repository directory: {wt}")
        wt_res, wt_hit_excl = _strict_resolve_live_symlinks(wt_norm)
        if wt_hit_excl or _enters_excluded_dir_in_repo(wt_res, check_leaf=True):
            raise ValueError(f"Output report path collides with excluded repository directory: {wt}")
        for cand_wt in (wt_norm, wt_res):
            for anc in (cand_wt, *cand_wt.parents):
                walk_needed_ancestors.add(anc)

    def _protect_with_symlink_referent(cand: Path, *, force_file: bool = False) -> None:
        if _enters_excluded_dir_in_repo(cand, check_leaf=True) and not _path_needed_for_walk(cand):
            protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(cand)))))
            return
        res_pre, hit_excl_pre = _strict_resolve_live_symlinks(cand)
        if hit_excl_pre or (_enters_excluded_dir_in_repo(res_pre, check_leaf=True) and not _path_needed_for_walk(res_pre)):
            protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(cand)))))
            protected_excluded_lexical.append(res_pre)
            return
        try:
            st_c = os.lstat(str(cand))
        except (FileNotFoundError, NotADirectoryError):
            if force_file:
                protected_inputs.append(cand)
            return
        except OSError as exc:
            raise RuntimeError(f"Collision inventory failed inspecting {cand}: {exc}") from exc
        if stat.S_ISLNK(st_c.st_mode):
            try:
                link_target = Path(os.readlink(str(cand)))
            except OSError as exc:
                raise RuntimeError(f"Collision inventory failed reading symlink {cand}: {exc}") from exc
            referent = link_target if link_target.is_absolute() else (cand.parent / link_target)
            if _enters_excluded_dir_in_repo(referent, check_leaf=True) and not _path_needed_for_walk(referent):
                protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(cand)))))
                protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(referent)))))
            else:
                protected_inputs.append(cand)
                protected_inputs.append(referent)
                protected_inputs.append(res_pre)
        elif force_file or not stat.S_ISDIR(st_c.st_mode):
            protected_inputs.append(cand)

    for sk in skipped:
        sk_f = sk.get("file")
        if not sk_f or sk.get("reason") == "non_utf8_path":
            continue
        sk_p = Path(sk_f)
        sk_cand = sk_p if sk_p.is_absolute() else (root_real / sk_p)
        _protect_with_symlink_referent(sk_cand)
    env_git_vars = bool(
        os.environ.get("GIT_DIR")
        or os.environ.get("GIT_COMMON_DIR")
        or os.environ.get("GIT_INDEX_FILE")
        or os.environ.get("GIT_WORK_TREE")
        or os.environ.get("GIT_OBJECT_DIRECTORY")
        or os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES")
    )
    dotgit_ancs = [anc / ".git" for anc in (root_real, *root_real.parents) if os.path.lexists(anc / ".git")]
    has_dotgit_anc = any(is_git_marker(marker) for marker in dotgit_ancs)
    def _is_bare_git_here(cand_dir: Path) -> bool:
        return _is_bare_git_dir_nofollow(
            cand_dir,
            resolve_symlink_fn=_strict_resolve_live_symlinks,
            is_excluded_fn=lambda rp: _enters_excluded_dir_in_repo(rp, check_leaf=True) and not _path_needed_for_walk(rp),
        )

    bare_git_ancs = [
        anc
        for anc in (root_real, *root_real.parents)
        if _is_bare_git_here(anc)
    ]
    is_bare_git_dir = bool(bare_git_ancs)
    in_git_repo = bool(diff_base) or has_dotgit_anc or env_git_vars or is_bare_git_dir
    git_worktree_inventoried = False
    resolved_git_dir: Path | None = None
    git_meta_dirs: list[Path] = []
    git_meta_files: list[Path] = []

    def _record_git_meta_file(cand_f: Path) -> None:
        _protect_with_symlink_referent(cand_f, force_file=True)
        git_meta_files.append(cand_f)
        if _enters_excluded_dir_in_repo(cand_f, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(cand_f):
            return
        res_mf, hit_excl_mf = _strict_resolve_live_symlinks(cand_f, ignore_dotgit=True)
        if hit_excl_mf or (_enters_excluded_dir_in_repo(res_mf, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_mf)):
            return
        try:
            st_mf = os.lstat(str(cand_f))
            if stat.S_ISLNK(st_mf.st_mode):
                lt = Path(os.readlink(str(cand_f)))
                ref_f = lt if lt.is_absolute() else (cand_f.parent / lt)
                git_meta_files.append(ref_f)
                git_meta_files.append(res_mf)
        except OSError:
            pass
        try:
            git_meta_files.append(cand_f.resolve(strict=True))
        except OSError:
            pass
    for bare_anc in bare_git_ancs:
        _protect_with_symlink_referent(bare_anc, force_file=True)
        if bare_anc not in git_meta_dirs:
            git_meta_dirs.append(bare_anc)
    for dg_anc in dotgit_ancs:
        _record_git_meta_file(dg_anc)
        try:
            st_dga_l = os.lstat(str(dg_anc))
            if stat.S_ISLNK(st_dga_l.st_mode):
                res_dga, hit_excl_dga = _strict_resolve_live_symlinks(dg_anc, ignore_dotgit=True)
                if hit_excl_dga or (_enters_excluded_dir_in_repo(res_dga, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_dga)):
                    continue
            st_dga = os.stat(str(dg_anc))
            if stat.S_ISDIR(st_dga.st_mode):
                dga_res = dg_anc.resolve(strict=True)
                if dga_res not in git_meta_dirs:
                    git_meta_dirs.append(dga_res)
            elif stat.S_ISREG(st_dga.st_mode) and st_dga.st_size <= 65536:
                raw_dga = dg_anc.read_bytes().rstrip(b"\r\n")
                if raw_dga.startswith(b"gitdir: "):
                    gd_v = os.fsdecode(raw_dga[len(b"gitdir: ") :])
                elif raw_dga.startswith(b"gitdir:"):
                    gd_v = os.fsdecode(raw_dga[len(b"gitdir:") :])
                else:
                    gd_v = ""
                if gd_v:
                    gd_ap = Path(gd_v)
                    gd_aabs = gd_ap if gd_ap.is_absolute() else (dg_anc.parent / gd_ap)
                    _protect_with_symlink_referent(gd_aabs, force_file=True)
                    if not (_enters_excluded_dir_in_repo(gd_aabs, check_leaf=True) and not _path_needed_for_walk(gd_aabs)):
                        res_gda, hit_excl_gda = _strict_resolve_live_symlinks(gd_aabs)
                        if not (hit_excl_gda or (_enters_excluded_dir_in_repo(res_gda, check_leaf=True) and not _path_needed_for_walk(res_gda))):
                            try:
                                gd_ares = gd_aabs.resolve(strict=True)
                                if gd_ares.is_dir() and gd_ares not in git_meta_dirs:
                                    git_meta_dirs.append(gd_ares)
                            except OSError:
                                pass
        except OSError:
            pass
    def _add_non_excluded_git_meta_dir(cand_dir: Path) -> Path | None:
        _protect_with_symlink_referent(cand_dir, force_file=True)
        if _enters_excluded_dir_in_repo(cand_dir, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(cand_dir):
            return None
        res_cd, hit_excl_cd = _strict_resolve_live_symlinks(cand_dir, ignore_dotgit=True)
        if hit_excl_cd or (_enters_excluded_dir_in_repo(res_cd, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_cd)):
            return None
        try:
            res_real = cand_dir.resolve(strict=True)
            if _enters_excluded_dir_in_repo(res_real, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_real):
                return None
            _protect_with_symlink_referent(res_real, force_file=True)
            if res_real.is_dir() and res_real not in git_meta_dirs:
                git_meta_dirs.append(res_real)
            return res_real
        except OSError:
            if cand_dir.is_dir() and cand_dir not in git_meta_dirs:
                git_meta_dirs.append(cand_dir)
                return cand_dir
            return None

    if in_git_repo:
        for env_gvar in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"):
            env_gval = os.environ.get(env_gvar)
            if not env_gval:
                continue
            env_gp = Path(env_gval)
            env_cands = [env_gp] if env_gp.is_absolute() else [Path.cwd() / env_gp, root_real / env_gp]
            for cand_g in env_cands:
                _record_git_meta_file(cand_g)
                _add_non_excluded_git_meta_dir(cand_g)
        def _git_unquote_c_bytes(raw_b: bytes) -> bytes:
            out_b = bytearray()
            i_u = 0
            n_u = len(raw_b)
            esc_map = {ord("a"): 0x07, ord("b"): 0x08, ord("f"): 0x0C, ord("n"): 0x0A, ord("r"): 0x0D, ord("t"): 0x09, ord("v"): 0x0B, ord('"'): 0x22, ord("\\"): 0x5C}
            while i_u < n_u:
                ch_b = raw_b[i_u]
                if ch_b == 0x5C and i_u + 1 < n_u:
                    nxt_b = raw_b[i_u + 1]
                    if nxt_b in esc_map:
                        out_b.append(esc_map[nxt_b])
                        i_u += 2
                        continue
                    if 0x30 <= nxt_b <= 0x37 and i_u + 3 < n_u and all(0x30 <= raw_b[i_u + k] <= 0x37 for k in (1, 2, 3)):
                        out_b.append(int(raw_b[i_u + 1 : i_u + 4].decode("ascii"), 8) & 0xFF)
                        i_u += 4
                        continue
                    out_b.append(nxt_b)
                    i_u += 2
                    continue
                out_b.append(ch_b)
                i_u += 1
            return bytes(out_b)

        alt_obj_env = os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES", "")
        if alt_obj_env:
            alt_raw = os.fsencode(alt_obj_env)
            sep_b = os.fsencode(os.pathsep)
            parsed_alts: list[str] = []
            i_alt = 0
            n_alt = len(alt_raw)
            while i_alt < n_alt:
                if alt_raw[i_alt] == 0x22:
                    i_alt += 1
                    start_q = i_alt
                    while i_alt < n_alt and alt_raw[i_alt] != 0x22:
                        if alt_raw[i_alt] == 0x5C and i_alt + 1 < n_alt:
                            i_alt += 2
                        else:
                            i_alt += 1
                    parsed_alts.append(os.fsdecode(_git_unquote_c_bytes(alt_raw[start_q:i_alt])))
                    if i_alt < n_alt and alt_raw[i_alt] == 0x22:
                        i_alt += 1
                    if i_alt < n_alt and alt_raw[i_alt : i_alt + len(sep_b)] == sep_b:
                        i_alt += len(sep_b)
                else:
                    nxt_sep = alt_raw.find(sep_b, i_alt)
                    if nxt_sep == -1:
                        parsed_alts.append(os.fsdecode(alt_raw[i_alt:]))
                        break
                    parsed_alts.append(os.fsdecode(alt_raw[i_alt:nxt_sep]))
                    i_alt = nxt_sep + len(sep_b)
            for alt_part in parsed_alts:
                if not alt_part:
                    continue
                alt_p = Path(alt_part)
                for cand_a in ([alt_p] if alt_p.is_absolute() else [Path.cwd() / alt_p, root_real / alt_p]):
                    _add_non_excluded_git_meta_dir(cand_a)
        for gp_sub in ("objects",):
            try:
                gp_cp = subprocess.run(
                    ["git", "-C", str(root_real), "rev-parse", "--git-path", gp_sub],
                    capture_output=True,
                    text=False,
                    check=False,
                    timeout=10,
                )
                if gp_cp.returncode == 0 and gp_cp.stdout.strip():
                    gp_raw = gp_cp.stdout.rstrip(b"\r\n")
                    gp_p = Path(os.fsdecode(gp_raw))
                    gp_abs = gp_p if gp_p.is_absolute() else (root_real / gp_p)
                    _add_non_excluded_git_meta_dir(gp_abs)
            except (OSError, subprocess.TimeoutExpired):
                pass
        for gd_flag in ("--git-dir", "--git-common-dir"):
            try:
                gd_cp = subprocess.run(
                    ["git", "-C", str(root_real), "rev-parse", gd_flag],
                    capture_output=True,
                    text=False,
                    check=False,
                    timeout=10,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                if bool(diff_base) or has_dotgit_anc:
                    raise RuntimeError(f"Git worktree collision inventory failed (rev-parse {gd_flag}): {exc}") from exc
                break
            if gd_cp.returncode != 0:
                if bool(diff_base) or has_dotgit_anc:
                    err_txt = gd_cp.stderr.decode("utf-8", errors="replace").strip()
                    raise RuntimeError(f"Git worktree collision inventory failed (rev-parse {gd_flag} rc={gd_cp.returncode}): {err_txt}")
                continue
            gd_raw = gd_cp.stdout
            if sys.platform == "win32" and gd_raw.endswith(b"\r\n"):
                gd_raw = gd_raw[:-2]
            elif gd_raw.endswith(b"\n"):
                gd_raw = gd_raw[:-1]
            if gd_raw:
                gd_p = Path(os.fsdecode(gd_raw))
                gd_abs = gd_p if gd_p.is_absolute() else (root_real / gd_p)
                gd_res_ok = _add_non_excluded_git_meta_dir(gd_abs)
                if gd_flag == "--git-dir":
                    resolved_git_dir = gd_res_ok if gd_res_ok is not None else gd_abs
        try:
            top_cp = subprocess.run(
                ["git", "-C", str(root_real), "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=False,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if bool(diff_base) or has_dotgit_anc:
                raise RuntimeError(f"Git worktree collision inventory failed (rev-parse): {exc}") from exc
            top_cp = None
        if top_cp is not None and top_cp.returncode != 0:
            if bool(diff_base) or has_dotgit_anc:
                err_txt = top_cp.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Git worktree collision inventory failed (rev-parse rc={top_cp.returncode}): {err_txt}")
            top_cp = None
        if top_cp is not None:
            top_raw = top_cp.stdout
            if sys.platform == "win32" and top_raw.endswith(b"\r\n"):
                top_raw = top_raw[:-2]
            elif top_raw.endswith(b"\n"):
                top_raw = top_raw[:-1]
            if not top_raw:
                raise RuntimeError("Git worktree collision inventory returned empty top-level path")
            try:
                git_base = Path(os.fsdecode(top_raw)).resolve(strict=True)
            except OSError as exc:
                raise RuntimeError(f"Unable to resolve Git worktree root reported by git rev-parse: {top_raw!r}") from exc
            if git_base not in excl_bases:
                excl_bases.append(git_base)
            _record_git_meta_file(git_base / ".git")
            git_worktree_inventoried = True
            try:
                root_real.relative_to(git_base)
            except ValueError:
                protected_dirs.append(root_real)
        if not git_worktree_inventoried:
            protected_dirs.append(root_real)
    def _target_enters_excluded_dir_under(base_dir: Path) -> bool:
        for wt in [*planned_report_targets, *files]:
            for cand_wt in (Path(os.path.normpath(os.path.abspath(str(wt)))), wt.resolve(strict=False)):
                try:
                    rel_wt = cand_wt.relative_to(base_dir)
                except ValueError:
                    continue
                if any(_is_excluded_dir_name(seg) for seg in rel_wt.parts):
                    return True
        return False

    if git_worktree_inventoried:
        git_cmd_prefix = (
            ["git", "--git-dir", str(resolved_git_dir), "--work-tree", str(git_base), "-C", str(git_base)]
            if resolved_git_dir is not None
            else ["git", "-C", str(git_base)]
        )
        has_head = False
        try:
            head_cp = subprocess.run(
                [*git_cmd_prefix, "rev-parse", "--verify", "-q", "HEAD"],
                capture_output=True,
                text=False,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"Git worktree collision inventory failed (verify HEAD): {exc}") from exc
        if head_cp.returncode == 0:
            has_head = True
        elif head_cp.returncode == 1 and not head_cp.stderr.strip():
            has_head = False
        else:
            err_txt = head_cp.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Git worktree collision inventory failed (verify HEAD rc={head_cp.returncode}): {err_txt}")

        # Inventory untracked worktree files via pure-Python _walk_nofollow_scandir (protected_dirs) instead of
        # `git ls-files --others`, because Git's dir.c follows nested `.git` pointers/symlinks and reads `<target>/HEAD`
        # inside excluded directories like `BuIlD/`.
        if git_base not in protected_dirs:
            protected_dirs.append(git_base)

        git_tree_cmds: list[tuple[str, list[str]]] = [
            ("ls-files", [*git_cmd_prefix, "-c", "core.quotepath=false", "ls-files", "-s", "-z"]),
        ]
        if has_head:
            git_tree_cmds.append(("ls-tree", [*git_cmd_prefix, "-c", "core.quotepath=false", "ls-tree", "-r", "-z", "HEAD"]))
        if diff_base:
            diff_inv_cmd = [*git_cmd_prefix, "-c", "core.quotepath=false", "diff", "--no-renames", "-z", "--name-only", diff_base]
            if not _target_enters_excluded_dir_under(git_base):
                diff_inv_cmd.extend(_git_exclude_dir_pathspecs())
            git_tree_cmds.append(("diff", diff_inv_cmd))
            if "..." in diff_base:
                raw_eps = diff_base.split("...", 1)
                mb_left = raw_eps[0] or "HEAD"
                mb_right = raw_eps[1] or "HEAD"
                try:
                    mb_cp = subprocess.run(
                        [*git_cmd_prefix, "merge-base", "--all", mb_left, mb_right],
                        capture_output=True,
                        text=False,
                        check=False,
                        timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise RuntimeError(f"Git worktree collision inventory failed (merge-base {diff_base!r}): {exc}") from exc
                if mb_cp.returncode != 0:
                    err_txt = mb_cp.stderr.decode("utf-8", errors="replace").strip()
                    raise RuntimeError(f"Git worktree collision inventory failed (merge-base {diff_base!r} rc={mb_cp.returncode}): {err_txt}")
                for mb_line in mb_cp.stdout.decode("ascii", errors="strict").splitlines():
                    mb_sha = mb_line.strip()
                    if mb_sha:
                        raw_eps.append(mb_sha)
            elif ".." in diff_base:
                raw_eps = diff_base.split("..", 1)
            else:
                raw_eps = [diff_base]
            seen_trees: set[str] = set()
            for raw_ep in raw_eps:
                ep_ref = raw_ep if raw_ep else "HEAD"
                try:
                    t_cp = subprocess.run(
                        [*git_cmd_prefix, "rev-parse", "--verify", "-q", f"{ep_ref}^{{tree}}"],
                        capture_output=True,
                        text=False,
                        check=False,
                        timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise RuntimeError(f"Git worktree collision inventory failed (resolve tree {ep_ref!r}): {exc}") from exc
                if t_cp.returncode != 0:
                    err_txt = t_cp.stderr.decode("utf-8", errors="replace").strip()
                    raise RuntimeError(f"Git worktree collision inventory failed (resolve tree {ep_ref!r} rc={t_cp.returncode}): {err_txt}")
                tree_sha = t_cp.stdout.decode("ascii", errors="strict").strip()
                if tree_sha and tree_sha not in seen_trees:
                    seen_trees.add(tree_sha)
                    git_tree_cmds.append(("ls-tree", [*git_cmd_prefix, "-c", "core.quotepath=false", "ls-tree", "-r", "-z", tree_sha]))

        case_insensitive_fs = False
        try:
            g_low = git_base / ".git"
            g_up = git_base / ".GIT"
            if g_low.exists() and g_up.exists() and os.path.samefile(g_low, g_up):
                case_insensitive_fs = True
        except OSError:
            case_insensitive_fs = False

        git_base_parts_cf = tuple(unicodedata.normalize("NFC", part).casefold() for part in git_base.parts)

        def _rel_to_git_base(cand_p: Path) -> str | None:
            try:
                return cand_p.relative_to(git_base).as_posix()
            except ValueError:
                pass
            if case_insensitive_fs:
                c_parts = cand_p.parts
                if len(c_parts) > len(git_base_parts_cf):
                    c_cf = tuple(unicodedata.normalize("NFC", part).casefold() for part in c_parts[: len(git_base_parts_cf)])
                    if c_cf == git_base_parts_cf:
                        return PurePosixPath(*c_parts[len(git_base_parts_cf) :]).as_posix()
            return None

        def _resolve_historical_symlinks(
            start_rel: PurePosixPath,
            tree_links: dict[PurePosixPath, list[str]],
            tree_links_nfc: dict[PurePosixPath, list[str]],
            tree_links_cf: dict[PurePosixPath, list[str]],
            tree_nonlinks: set[PurePosixPath] | None = None,
            tree_nonlinks_nfc: set[PurePosixPath] | None = None,
            tree_nonlinks_cf: set[PurePosixPath] | None = None,
        ) -> list[Path]:
            """Resolve multi-hop symlinks inside a historical/staged Git tree (all unmerged stages + current-worktree symlinks) using POSIX left-to-right semantics."""
            results: list[Path] = []
            init_queue = tuple(p for p in start_rel.parts if p not in ("", "."))
            worklist: list[tuple[Path, tuple[str, ...], int, int | None]] = [(git_base, init_queue, 0, None)]
            seen_finals: set[Path] = set()
            expansions = 0
            while worklist:
                cur, queue, hops, masked_depth = worklist.pop()
                while queue:
                    seg = queue[0]
                    queue = queue[1:]
                    if seg in ("", "."):
                        continue
                    if seg == "..":
                        cur = cur.parent
                        if masked_depth is not None and len(cur.parts) < masked_depth:
                            masked_depth = None
                        continue
                    nxt = cur / seg
                    # 1. Check historical/staged tree symlinks first (exact + NFC + casefolded on case-insensitive FS across all index stages)
                    hist_targets: list[str] = []
                    is_hist_nonlink = False
                    rel_posix = _rel_to_git_base(nxt)
                    if rel_posix is not None:
                        rel_to_base = PurePosixPath(rel_posix)
                        for cand_t in tree_links.get(rel_to_base, ()):
                            if cand_t not in hist_targets:
                                hist_targets.append(cand_t)
                        nfc_str = unicodedata.normalize("NFC", rel_posix)
                        nfc_rel = PurePosixPath(nfc_str)
                        for cand_t in tree_links_nfc.get(nfc_rel, ()):
                            if cand_t not in hist_targets:
                                hist_targets.append(cand_t)
                        if case_insensitive_fs:
                            cf_rel = PurePosixPath(nfc_str.casefold())
                            for cand_t in tree_links_cf.get(cf_rel, ()):
                                if cand_t not in hist_targets:
                                    hist_targets.append(cand_t)
                        if not hist_targets and tree_nonlinks is not None:
                            if rel_to_base in tree_nonlinks or (tree_nonlinks_nfc is not None and nfc_rel in tree_nonlinks_nfc):
                                is_hist_nonlink = True
                            elif case_insensitive_fs and tree_nonlinks_cf is not None and PurePosixPath(nfc_str.casefold()) in tree_nonlinks_cf:
                                is_hist_nonlink = True
                    if hist_targets:
                        next_hops = hops + 1
                        if next_hops > 40:
                            raise RuntimeError(f"Git worktree collision inventory detected historical symlink loop at {start_rel}")
                        for hist_target in hist_targets:
                            expansions += 1
                            if expansions > 2048:
                                raise RuntimeError(f"Git worktree collision inventory exceeded symlink expansion limit at {start_rel}")
                            t_posix = PurePosixPath(hist_target)
                            if t_posix.is_absolute():
                                b_cur = Path("/")
                                t_parts = tuple(p for p in t_posix.parts[1:] if p not in ("", "."))
                                b_masked: int | None = None
                            else:
                                b_cur = cur
                                t_parts = tuple(p for p in t_posix.parts if p not in ("", "."))
                                b_masked = masked_depth
                            worklist.append((b_cur, t_parts + queue, next_hops, b_masked))
                        break
                    if is_hist_nonlink:
                        if masked_depth is None:
                            nxt_nl = Path(os.path.normpath(os.path.abspath(str(nxt))))
                            if not _path_needed_for_walk(nxt_nl) and _enters_excluded_dir_in_repo(nxt_nl, check_leaf=True):
                                masked_depth = len(nxt.parts)
                            else:
                                try:
                                    if stat.S_ISLNK(os.lstat(str(nxt)).st_mode):
                                        masked_depth = len(nxt.parts)
                                except OSError:
                                    pass
                        cur = nxt
                        continue
                    # 2. Stop before calling lstat on excluded directories themselves or their children
                    nxt_norm_h = Path(os.path.normpath(os.path.abspath(str(nxt))))
                    if not _path_needed_for_walk(nxt_norm_h):
                        hit_excl_h = _enters_excluded_dir_in_repo(nxt_norm_h, check_leaf=True)
                        if not hit_excl_h:
                            try:
                                rel_h_gb = nxt_norm_h.relative_to(git_base)
                                hit_excl_h = any(_is_excluded_dir_name(seg) for seg in rel_h_gb.parts)
                            except ValueError:
                                pass
                        if hit_excl_h:
                            rem_h = nxt_norm_h
                            for q_seg_h in queue:
                                rem_h = rem_h / q_seg_h
                            rem_h = Path(os.path.normpath(os.path.abspath(str(rem_h))))
                            if rem_h not in seen_finals:
                                seen_finals.add(rem_h)
                                results.append(rem_h)
                            break
                    # 3. Fall back to live filesystem symlink if present (NEVER probe under a live symlink masked by a historical non-link dir)
                    if masked_depth is not None:
                        cur = nxt
                        continue
                    try:
                        st_n = os.lstat(str(nxt))
                    except (FileNotFoundError, NotADirectoryError):
                        st_n = None
                    except OSError as exc:
                        raise RuntimeError(f"Collision inventory failed inspecting {nxt}: {exc}") from exc
                    if st_n is not None and stat.S_ISLNK(st_n.st_mode):
                        hops += 1
                        if hops > 40:
                            raise RuntimeError(f"Git worktree collision inventory detected symlink loop at {nxt}")
                        try:
                            live_target = os.readlink(str(nxt))
                        except OSError as exc:
                            raise RuntimeError(f"Collision inventory failed reading symlink {nxt}: {exc}") from exc
                        t_posix = PurePosixPath(live_target)
                        if t_posix.is_absolute():
                            cur = Path("/")
                            t_parts = tuple(p for p in t_posix.parts[1:] if p not in ("", "."))
                        else:
                            t_parts = tuple(p for p in t_posix.parts if p not in ("", "."))
                        queue = t_parts + queue
                        continue
                    cur = nxt
                else:
                    if cur not in seen_finals:
                        seen_finals.add(cur)
                        results.append(cur)
            return results

        symlink_blob_cache: dict[str, bytes] = {}
        for kind, git_args in git_tree_cmds:
            try:
                g_cp = subprocess.run(git_args, capture_output=True, text=False, check=False, timeout=15)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"Git worktree collision inventory failed ({kind}): {exc}") from exc
            if g_cp.returncode != 0:
                err_txt = g_cp.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Git worktree collision inventory failed ({kind} rc={g_cp.returncode}): {err_txt}")
            stage_links: dict[str, dict[PurePosixPath, list[str]]] = {}
            stage_nonlinks: dict[str, set[PurePosixPath]] = {}
            for rb in g_cp.stdout.split(b"\x00"):
                if not rb:
                    continue
                blob_sha: str | None = None
                entry_stage = "0"
                is_tree_or_idx_nonlink = False
                if kind in ("ls-files", "ls-tree"):
                    if b"\t" not in rb:
                        continue
                    meta_b, path_b = rb.split(b"\t", 1)
                    meta_parts = meta_b.split()
                    if kind == "ls-files" and len(meta_parts) >= 3:
                        entry_stage = meta_parts[2].decode("ascii", errors="strict")
                    if meta_parts and meta_parts[0] == b"120000":
                        if kind == "ls-files" and len(meta_parts) >= 2:
                            blob_sha = meta_parts[1].decode("ascii", errors="strict")
                        elif kind == "ls-tree" and len(meta_parts) >= 3:
                            blob_sha = meta_parts[2].decode("ascii", errors="strict")
                    elif meta_parts:
                        is_tree_or_idx_nonlink = True
                else:
                    path_b = rb
                rel_str = os.fsdecode(path_b)
                gp = git_base / rel_str
                if kind == "ls-others":
                    if any(_is_excluded_dir_name(seg) for seg in PurePosixPath(rel_str).parts[:-1]) and not _path_needed_for_walk(gp):
                        continue
                    try:
                        os.lstat(str(gp))
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise RuntimeError(f"Collision inventory failed inspecting untracked {gp}: {exc}") from exc
                    _protect_with_symlink_referent(gp, force_file=True)
                    continue
                if any(_is_excluded_dir_name(seg) for seg in PurePosixPath(rel_str).parts[:-1]) and not _path_needed_for_walk(gp):
                    protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(gp)))))
                    continue
                if kind in ("ls-files", "ls-tree") and entry_stage != "0" and blob_sha is None:
                    # Unmerged non-link entry belongs to its own index stage; avoid resolving through another stage's live symlink ancestor.
                    has_live_sym_anc = False
                    anc_acc = git_base
                    for p_seg in PurePosixPath(rel_str).parts[:-1]:
                        anc_acc = anc_acc / p_seg
                        try:
                            if stat.S_ISLNK(os.lstat(str(anc_acc)).st_mode):
                                has_live_sym_anc = True
                                break
                        except OSError:
                            break
                    if has_live_sym_anc:
                        protected_literal_inputs.append(gp)
                    else:
                        _protect_with_symlink_referent(gp, force_file=True)
                else:
                    _protect_with_symlink_referent(gp, force_file=True)
                if kind in ("ls-files", "ls-tree"):
                    nl_p = PurePosixPath(rel_str)
                    nl_set = stage_nonlinks.setdefault(entry_stage, set())
                    if is_tree_or_idx_nonlink:
                        nl_set.add(nl_p)
                    for anc_p in nl_p.parents:
                        if anc_p != PurePosixPath("."):
                            nl_set.add(anc_p)
                if blob_sha is not None:
                    raw_target = symlink_blob_cache.get(blob_sha)
                    if raw_target is None:
                        try:
                            b_cp = subprocess.run(
                                [*git_cmd_prefix, "cat-file", "blob", blob_sha],
                                capture_output=True,
                                text=False,
                                check=False,
                                timeout=10,
                            )
                        except (OSError, subprocess.TimeoutExpired) as exc:
                            raise RuntimeError(f"Git worktree collision inventory failed (cat-file {blob_sha}): {exc}") from exc
                        if b_cp.returncode != 0:
                            err_txt = b_cp.stderr.decode("utf-8", errors="replace").strip()
                            raise RuntimeError(f"Git worktree collision inventory failed (cat-file {blob_sha} rc={b_cp.returncode}): {err_txt}")
                        raw_target = b_cp.stdout
                        symlink_blob_cache[blob_sha] = raw_target
                    if raw_target:
                        rel_p = PurePosixPath(rel_str)
                        t_str = os.fsdecode(raw_target)
                        s_map = stage_links.setdefault(entry_stage, {})
                        bucket = s_map.setdefault(rel_p, [])
                        if t_str not in bucket:
                            bucket.append(t_str)
            stage0_links = stage_links.get("0", {})
            stage0_nonlinks = stage_nonlinks.get("0", set())
            non0_stages = [s for s in sorted(set(stage_links) | set(stage_nonlinks)) if s != "0"]
            views_to_resolve: list[tuple[dict[PurePosixPath, list[str]], set[PurePosixPath]]] = []
            if non0_stages:
                for stg in non0_stages:
                    combined: dict[PurePosixPath, list[str]] = {k: list(v) for k, v in stage0_links.items()}
                    for k, v in stage_links.get(stg, {}).items():
                        combined[k] = list(v)
                    combined_nl = set(stage0_nonlinks) | set(stage_nonlinks.get(stg, set()))
                    if combined:
                        views_to_resolve.append((combined, combined_nl))
            elif stage0_links:
                views_to_resolve.append((stage0_links, set(stage0_nonlinks)))
            for view_links, view_nl in views_to_resolve:
                view_nfc: dict[PurePosixPath, list[str]] = {}
                view_cf: dict[PurePosixPath, list[str]] = {}
                for rel_p, t_list in view_links.items():
                    nfc_str_k = unicodedata.normalize("NFC", rel_p.as_posix())
                    nb = view_nfc.setdefault(PurePosixPath(nfc_str_k), [])
                    cb = view_cf.setdefault(PurePosixPath(nfc_str_k.casefold()), [])
                    for t_str in t_list:
                        if t_str not in nb:
                            nb.append(t_str)
                        if t_str not in cb:
                            cb.append(t_str)
                view_nl_nfc = {PurePosixPath(unicodedata.normalize("NFC", p.as_posix())) for p in view_nl}
                view_nl_cf = {PurePosixPath(unicodedata.normalize("NFC", p.as_posix()).casefold()) for p in view_nl}
                def _record_hist_target(raw_hp: Path) -> None:
                    hp_norm = Path(os.path.normpath(os.path.abspath(str(raw_hp))))
                    if not _path_needed_for_walk(hp_norm):
                        is_excl_hp = _enters_excluded_dir_in_repo(hp_norm)
                        if not is_excl_hp:
                            try:
                                rel_hp_gb = hp_norm.relative_to(git_base)
                                is_excl_hp = any(_is_excluded_dir_name(seg) for seg in rel_hp_gb.parts[:-1])
                            except ValueError:
                                pass
                        if is_excl_hp:
                            protected_excluded_lexical.append(hp_norm)
                            return
                    protected_literal_inputs.append(hp_norm)

                for link_rel, target_list in view_links.items():
                    link_gp = git_base / str(link_rel)
                    for target_str in target_list:
                        direct_t = Path(target_str)
                        direct_ref = direct_t if direct_t.is_absolute() else (link_gp.parent / direct_t)
                        _record_hist_target(direct_ref)
                    for hist_res_p in _resolve_historical_symlinks(
                        link_rel,
                        view_links,
                        view_nfc,
                        view_cf,
                        view_nl,
                        view_nl_nfc,
                        view_nl_cf,
                    ):
                        _record_hist_target(hist_res_p)
    else:
        protected_dirs.append(root_real)
    for item in explicit_files or []:
        raw_it = Path(item)
        raw_cand = raw_it if raw_it.is_absolute() else (root_real / raw_it)
        if _enters_excluded_dir_in_repo(raw_cand, check_leaf=True) and not _path_needed_for_walk(raw_cand):
            protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(raw_cand)))))
            continue
        res_ex, hit_excl_ex = _strict_resolve_live_symlinks(raw_cand)
        if hit_excl_ex or (_enters_excluded_dir_in_repo(res_ex, check_leaf=True) and not _path_needed_for_walk(res_ex)):
            protected_excluded_lexical.append(Path(os.path.normpath(os.path.abspath(str(raw_cand)))))
            protected_excluded_lexical.append(res_ex)
            continue
        try:
            st_ex = os.lstat(str(raw_cand))
        except FileNotFoundError:
            protected_inputs.append(raw_cand)
            protected_inputs.append(res_ex)
            continue
        except OSError as exc:
            raise RuntimeError(f"Collision inventory failed inspecting explicit target {raw_cand}: {exc}") from exc
        if stat.S_ISLNK(st_ex.st_mode):
            _protect_with_symlink_referent(raw_cand)
        elif stat.S_ISDIR(st_ex.st_mode):
            protected_dirs.append(raw_cand)
        else:
            protected_inputs.append(raw_cand)
            if res_ex != Path(os.path.normpath(os.path.abspath(str(raw_cand)))):
                protected_inputs.append(res_ex)
    def _raise_walk_err(w_exc: OSError) -> None:
        raise RuntimeError(f"Collision inventory failed walking protected directory: {w_exc}") from w_exc
    seen_protected_dir_ids: set[tuple[int, int]] = set()
    for pd in protected_dirs:
        try:
            rel_pd = Path(os.path.normpath(os.path.abspath(str(pd)))).relative_to(root_real)
            if any(_is_excluded_dir_name(seg) for seg in rel_pd.parts) and not _path_needed_for_walk(pd):
                continue
        except ValueError:
            pass
        try:
            st_pd = os.lstat(str(pd))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RuntimeError(f"Collision inventory failed inspecting protected directory {pd}: {exc}") from exc
        pd_id = (st_pd.st_dev, st_pd.st_ino)
        if pd_id in seen_protected_dir_ids:
            continue
        seen_protected_dir_ids.add(pd_id)
        for dp, dnames, fnames in _walk_nofollow_scandir(pd, onerror=_raise_walk_err):
            kept_pd_dirs: list[str] = []
            for dn in dnames:
                dp_child = Path(dp) / dn
                if _is_excluded_dir_name(dn) and not _path_needed_for_walk(dp_child):
                    continue
                try:
                    st_dc = os.lstat(str(dp_child))
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise RuntimeError(f"Collision inventory failed inspecting {dp_child}: {exc}") from exc
                if stat.S_ISLNK(st_dc.st_mode):
                    _protect_with_symlink_referent(dp_child)
                    continue
                kept_pd_dirs.append(dn)
            dnames[:] = kept_pd_dirs
            for fn in fnames:
                fp = Path(dp) / fn
                _protect_with_symlink_referent(fp)
    # Also inventory nested Git repositories (including .git files from `git init --separate-git-dir`,
    # worktrees, submodules, and nested bare Git directories) inside root_real so external separate
    # gitdirs, commondirs, and transitive alternates (including C-quoted lines) are always protected.
    def _unquote_alt_line(raw_line: bytes) -> str:
        raw_s = raw_line[:-1] if raw_line.endswith(b"\n") else raw_line
        if sys.platform == "win32" and raw_s.endswith(b"\r"):
            raw_s = raw_s[:-1]
        if len(raw_s) >= 2 and raw_s[0] == 0x22 and raw_s[-1] == 0x22:
            inner = raw_s[1:-1]
            out_b = bytearray()
            idx_q = 0
            n_q = len(inner)
            esc_m = {ord("a"): 0x07, ord("b"): 0x08, ord("f"): 0x0C, ord("n"): 0x0A, ord("r"): 0x0D, ord("t"): 0x09, ord("v"): 0x0B, ord('"'): 0x22, ord("\\"): 0x5C}
            while idx_q < n_q:
                cb = inner[idx_q]
                if cb == 0x5C and idx_q + 1 < n_q:
                    nb = inner[idx_q + 1]
                    if nb in esc_m:
                        out_b.append(esc_m[nb])
                        idx_q += 2
                        continue
                    if 0x30 <= nb <= 0x37 and idx_q + 3 < n_q and all(0x30 <= inner[idx_q + k] <= 0x37 for k in (1, 2, 3)):
                        out_b.append(int(inner[idx_q + 1 : idx_q + 4].decode("ascii"), 8) & 0xFF)
                        idx_q += 4
                        continue
                    out_b.append(nb)
                    idx_q += 2
                    continue
                out_b.append(cb)
                idx_q += 1
            return os.fsdecode(bytes(out_b))
        return os.fsdecode(raw_s)

    seen_git_meta_dirs: set[Path] = set()

    def _register_git_meta_bfs(initial_items: list[tuple[str, Path, bool]]) -> None:
        queue_gm: list[tuple[str, Path, bool]] = list(initial_items)
        while queue_gm:
            kind_gm, cand_gm, item_allow_excl = queue_gm.pop()
            if not item_allow_excl:
                if _enters_excluded_dir_in_repo(cand_gm, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(cand_gm):
                    _protect_with_symlink_referent(cand_gm, force_file=True)
                    continue
                res_pre_gm, hit_excl_gm = _strict_resolve_live_symlinks(cand_gm, ignore_dotgit=True)
                if hit_excl_gm or (_enters_excluded_dir_in_repo(res_pre_gm, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_pre_gm)):
                    _protect_with_symlink_referent(cand_gm, force_file=True)
                    continue
            _protect_with_symlink_referent(cand_gm, force_file=True)
            try:
                res_gm = cand_gm.resolve(strict=True)
                _protect_with_symlink_referent(res_gm, force_file=True)
            except OSError:
                res_gm = cand_gm if cand_gm.is_dir() else None
            if res_gm is None or not res_gm.is_dir():
                continue
            if res_gm not in git_meta_dirs:
                git_meta_dirs.append(res_gm)
            if res_gm in seen_git_meta_dirs:
                continue
            seen_git_meta_dirs.add(res_gm)

            def _meta_file_hits_excluded(mf: Path) -> bool:
                if item_allow_excl:
                    return False
                if _enters_excluded_dir_in_repo(mf, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(mf):
                    return True
                res_mf_p, hit_mf = _strict_resolve_live_symlinks(mf, ignore_dotgit=True)
                return hit_mf or (_enters_excluded_dir_in_repo(res_mf_p, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_mf_p))

            if kind_gm == "gitdir":
                commondir_f = res_gm / "commondir"
                try:
                    if not _meta_file_hits_excluded(commondir_f) and commondir_f.is_file():
                        _record_git_meta_file(commondir_f)
                        cd_txt = os.fsdecode(commondir_f.read_bytes().rstrip(b"\r\n"))
                        if cd_txt:
                            cd_p = Path(cd_txt)
                            cd_abs = cd_p if cd_p.is_absolute() else (res_gm / cd_p)
                            queue_gm.append(("gitdir", cd_abs, False))
                except OSError:
                    pass
                obj_sub = res_gm / "objects"
                if not item_allow_excl:
                    res_obj_pre, hit_excl_obj = _strict_resolve_live_symlinks(obj_sub, ignore_dotgit=True)
                    if hit_excl_obj or (_enters_excluded_dir_in_repo(res_obj_pre, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_obj_pre)):
                        _protect_with_symlink_referent(obj_sub, force_file=True)
                    elif obj_sub.is_dir():
                        queue_gm.append(("objects", obj_sub, False))
                elif obj_sub.is_dir():
                    queue_gm.append(("objects", obj_sub, True))
            alt_info = res_gm / "info" / "alternates"
            try:
                if not _meta_file_hits_excluded(alt_info) and alt_info.is_file():
                    _record_git_meta_file(alt_info)
                    for a_line in alt_info.read_bytes().split(b"\n"):
                        if not a_line or a_line.startswith(b"#"):
                            continue
                        a_str = _unquote_alt_line(a_line)
                        if not a_str:
                            continue
                        a_p = Path(a_str)
                        a_abs = a_p if a_p.is_absolute() else (res_gm / a_p)
                        queue_gm.append(("objects", a_abs, False))
            except OSError:
                pass

    def _register_obj_alternates(obj_dir: Path, *, allow_excluded: bool = False) -> None:
        _register_git_meta_bfs([("objects", obj_dir, allow_excluded)])

    def _register_git_dir_meta(gdir_cand: Path, *, allow_excluded: bool = False) -> None:
        _register_git_meta_bfs([("gitdir", gdir_cand, allow_excluded)])

    for existing_gmd in list(git_meta_dirs):
        _register_git_dir_meta(existing_gmd)

    # Pure-Python no-follow nested Git metadata inventory (NEVER spawns child `git -C` on untrusted nested repos,
    # so untrusted nested `.git/config` `include.path` or hooks can never read excluded dirs or execute config logic).
    for ndp, ndnames, nfnames in _walk_nofollow_scandir(root_real, onerror=_raise_walk_err):
        ndp_path = Path(ndp)
        if _is_bare_git_here(ndp_path):
            _register_git_dir_meta(ndp_path)
        kept_ndnames: list[str] = []
        for ndn in ndnames:
            ndn_path = ndp_path / ndn
            if ndn.casefold() == ".git":
                _register_git_dir_meta(ndn_path)
                continue
            if _is_excluded_dir_name(ndn) and not _path_needed_for_walk(ndn_path):
                continue
            kept_ndnames.append(ndn)
        ndnames[:] = kept_ndnames
        for nfn in nfnames:
            if nfn.casefold() != ".git":
                continue
            dotgit_f = ndp_path / nfn
            _record_git_meta_file(dotgit_f)
            try:
                st_dg_l = os.lstat(str(dotgit_f))
                resolved_dg_target: Path | None = None
                if stat.S_ISLNK(st_dg_l.st_mode):
                    res_dg, hit_excl_dg = _strict_resolve_live_symlinks(dotgit_f, ignore_dotgit=True)
                    if hit_excl_dg or (_enters_excluded_dir_in_repo(res_dg, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_dg)):
                        continue
                    resolved_dg_target = res_dg
                st_dg = os.stat(str(dotgit_f))
                if stat.S_ISDIR(st_dg.st_mode):
                    _register_git_dir_meta(resolved_dg_target if resolved_dg_target is not None else dotgit_f)
                elif stat.S_ISREG(st_dg.st_mode) and st_dg.st_size <= 65536:
                    raw_dg = dotgit_f.read_bytes().rstrip(b"\r\n")
                    gd_val = ""
                    if raw_dg.startswith(b"gitdir: "):
                        gd_val = os.fsdecode(raw_dg[len(b"gitdir: ") :])
                    elif raw_dg.startswith(b"gitdir:"):
                        gd_val = os.fsdecode(raw_dg[len(b"gitdir:") :])
                    if gd_val:
                        gd_p = Path(gd_val)
                        gd_abs = gd_p if gd_p.is_absolute() else (ndp_path / gd_p)
                        if _enters_excluded_dir_in_repo(gd_abs, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(gd_abs):
                            _protect_with_symlink_referent(gd_abs, force_file=True)
                            continue
                        res_gd, hit_excl_gd = _strict_resolve_live_symlinks(gd_abs, ignore_dotgit=True)
                        if hit_excl_gd or (_enters_excluded_dir_in_repo(res_gd, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(res_gd)):
                            _protect_with_symlink_referent(gd_abs, force_file=True)
                            continue
                        _register_git_dir_meta(res_gd)
            except OSError:
                pass
    protected_input_ancestors: set[Path] = set()
    for fp in protected_inputs:
        for fp_anc in fp.parents:
            if fp_anc == fp_anc.parent:
                break
            protected_input_ancestors.add(fp_anc)
    protected_literal_ancestors: set[Path] = set()
    for fp in protected_literal_inputs:
        for fp_anc in fp.parents:
            if fp_anc == fp_anc.parent:
                break
            protected_literal_ancestors.add(fp_anc)
    for idx_r, rt_a in enumerate(planned_report_targets):
        for rt_b in planned_report_targets[idx_r + 1 :]:
            if _paths_collide(rt_a, rt_b):
                raise ValueError(f"Output report paths collide with each other: {rt_a} vs {rt_b}")
    protected_excluded_ancestors: set[Path] = set()
    for fp in protected_excluded_lexical:
        for fp_anc in fp.parents:
            if fp_anc == fp_anc.parent:
                break
            protected_excluded_ancestors.add(fp_anc)

    def _lexical_path_match(a: Path, b: Path) -> bool:
        a_s = os.path.normpath(os.path.abspath(str(a)))
        b_s = os.path.normpath(os.path.abspath(str(b)))
        if a_s == b_s:
            return True
        if sys.platform == "darwin" or case_insensitive_fs:
            return unicodedata.normalize("NFD", a_s).casefold() == unicodedata.normalize("NFD", b_s).casefold()
        if sys.platform == "win32":
            return a_s.casefold() == b_s.casefold()
        return False

    for rt in planned_report_targets:
        _assert_no_symlink_ancestors(rt)
        if (
            any(_paths_collide(rt, fp) for fp in protected_inputs)
            or any(_paths_collide_literal(rt, fp, case_insensitive=case_insensitive_fs) for fp in protected_literal_inputs)
            or any(_lexical_path_match(rt, fp) for fp in protected_excluded_lexical)
        ):
            raise ValueError(f"Output report path collides with audited source file: {rt}")
        if (
            any(_paths_collide(rt, fp_anc) for fp_anc in protected_input_ancestors)
            or any(_paths_collide_literal(rt, fp_anc, case_insensitive=case_insensitive_fs) for fp_anc in protected_literal_ancestors)
            or any(_lexical_path_match(rt, fp_anc) for fp_anc in protected_excluded_ancestors)
        ):
            raise ValueError(f"Output report path collides with repository directory path: {rt}")
        rt_abs = Path(os.path.normpath(os.path.abspath(str(rt))))
        for anc in rt_abs.parents:
            if anc == anc.parent:
                break
            if (
                any(_paths_collide(anc, fp) for fp in protected_inputs)
                or any(_paths_collide_literal(anc, fp, case_insensitive=case_insensitive_fs) for fp in protected_literal_inputs)
                or any(_lexical_path_match(anc, fp) for fp in protected_excluded_lexical)
            ):
                raise ValueError(f"Output report parent directory collides with repository file: {anc}")
        if rt.exists():
            try:
                st_rt_hl = os.lstat(str(rt))
            except OSError:
                st_rt_hl = None
            if st_rt_hl is not None and st_rt_hl.st_nlink > 1:
                rt_id = (st_rt_hl.st_dev, st_rt_hl.st_ino)
                def _is_worktree_excluded_subdir_in_gmd(cand_sub: Path) -> bool:
                    if cand_sub.name.casefold() == ".git" or _path_needed_for_walk(cand_sub):
                        return False
                    if not _is_excluded_dir_name(cand_sub.name):
                        return False
                    p_n = Path(os.path.normpath(os.path.abspath(str(cand_sub))))
                    p_p = p_n.parts
                    p_cf = tuple(unicodedata.normalize("NFC", s).casefold() for s in p_p) if excl_case_insensitive else ()
                    for b_d in excl_bases:
                        rel_ps: tuple[str, ...] | None = None
                        try:
                            rel_ps = p_n.relative_to(b_d).parts
                        except ValueError:
                            if excl_case_insensitive:
                                b_p = b_d.parts
                                if len(p_p) >= len(b_p):
                                    b_cf = tuple(unicodedata.normalize("NFC", s).casefold() for s in b_p)
                                    if p_cf[: len(b_cf)] == b_cf:
                                        rel_ps = p_p[len(b_p) :]
                        if rel_ps is None:
                            continue
                        if any(seg.casefold() == ".git" for seg in rel_ps[:-1]):
                            return False
                        return True
                    return False

                for gmd in git_meta_dirs:
                    for gdp, _gdns, gfns in _walk_nofollow_scandir(gmd, onerror=_raise_walk_err):
                        gdp_path = Path(gdp)
                        _gdns[:] = [gd for gd in _gdns if not _is_worktree_excluded_subdir_in_gmd(gdp_path / gd)]
                        for gfn in gfns:
                            gfp = gdp_path / gfn
                            try:
                                st_gf = os.lstat(str(gfp))
                            except OSError:
                                continue
                            if (st_gf.st_dev, st_gf.st_ino) == rt_id:
                                raise ValueError(f"Output report path collides with Git metadata file: {rt}")
                for rdp, rdns, rfns in _walk_nofollow_scandir(root_real, onerror=_raise_walk_err):
                    rdp_path = Path(rdp)
                    rdns[:] = [rdn for rdn in rdns if not (_is_excluded_dir_name(rdn) and not _path_needed_for_walk(rdp_path / rdn))]
                    for rfn in rfns:
                        rfp = Path(rdp) / rfn
                        rfp_abs = Path(os.path.normpath(os.path.abspath(str(rfp))))
                        if rfp_abs == rt_abs:
                            continue
                        try:
                            st_rf = os.lstat(str(rfp))
                        except OSError:
                            continue
                        if (st_rf.st_dev, st_rf.st_ino) == rt_id:
                            raise ValueError(f"Output report path collides with repository file: {rt}")
        if rt.exists() and protected_dirs:
            for anc in rt_abs.parents:
                try:
                    if anc.exists() and any(os.path.samefile(anc, pd) for pd in protected_dirs):
                        raise ValueError(f"Output report path collides with audited source file (inside explicit input directory): {rt}")
                except OSError:
                    continue

    if mode == "patch":
        git_meta_file_ids: set[tuple[int, int]] = set()
        safe_git_meta_files: list[Path] = []
        excl_git_meta_files: list[Path] = []
        for gmf in git_meta_files:
            if _enters_excluded_dir_in_repo(gmf, check_leaf=True, ignore_dotgit=True) and not _path_needed_for_walk(gmf):
                excl_git_meta_files.append(gmf)
                continue
            res_gmf, hit_excl_gmf = _strict_resolve_live_symlinks(gmf, ignore_dotgit=True)
            gmf_hits_excl = hit_excl_gmf or (
                _enters_excluded_dir_in_repo(res_gmf, check_leaf=True, ignore_dotgit=True)
                and not _path_needed_for_walk(res_gmf)
            )
            try:
                st_gm_l = os.lstat(str(gmf))
                git_meta_file_ids.add((st_gm_l.st_dev, st_gm_l.st_ino))
            except OSError:
                pass
            if gmf_hits_excl:
                excl_git_meta_files.append(gmf)
            else:
                safe_git_meta_files.append(gmf)
                try:
                    st_gm_s = os.stat(str(gmf))
                    git_meta_file_ids.add((st_gm_s.st_dev, st_gm_s.st_ino))
                except OSError:
                    pass
        for idx_f, fa in enumerate(files):
            for fb in files[idx_f + 1 :]:
                if _paths_collide(fa, fb):
                    raise ValueError(f"Duplicate commit target path: {fb}")
            try:
                st_fa = os.lstat(str(fa))
            except OSError as exc:
                raise RuntimeError(f"Unable to inspect patch target {fa}: {exc}") from exc
            fa_abs = Path(os.path.normpath(os.path.abspath(str(fa))))
            if (
                fa_abs.name.casefold() == ".git"
                or (st_fa.st_dev, st_fa.st_ino) in git_meta_file_ids
                or any(_paths_collide(fa_abs, gmf) for gmf in safe_git_meta_files)
                or any(_lexical_path_match(fa_abs, gmf) for gmf in excl_git_meta_files)
                or any(
                    _paths_collide(anc_f, gmd)
                    for anc_f in (fa_abs, *fa_abs.parents)
                    for gmd in git_meta_dirs
                )
            ):
                raise ValueError(f"Refusing to patch Git metadata file: {fa}")
            if st_fa.st_nlink != 1:
                kind = "hardlinked" if st_fa.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind} source file (st_nlink={st_fa.st_nlink}): {fa}")

    if mode == "patch" and test_cmd is not None:
        bad_cmd_msg: str | None = None
        try:
            if "\x00" in test_cmd:
                bad_cmd_msg = "ValueError: NUL byte in --test-cmd"
            else:
                parsed_test_argv = shlex.split(test_cmd)
                if not parsed_test_argv or not parsed_test_argv[0]:
                    bad_cmd_msg = "ValueError: Empty --test-cmd"
        except ValueError as exc:
            bad_cmd_msg = f"ValueError: {exc}"
        if bad_cmd_msg is not None:
            elapsed = round(time.perf_counter() - t_start, 2)
            cmd_err_report: dict[str, Any] = {
                "schema": "DEADFALL_SHIELD_REPORT_V1",
                "ok": False,
                "error": f"invalid_test_cmd: {bad_cmd_msg}",
                "mode": mode,
                "applied": False,
                "applied_files": [],
                "repo": str(root_real),
                "gateway": gateway_url,
                "triage_model": TRIAGE_MODEL,
                "remediation_model": REMED_MODEL,
                "min_severity": min_severity,
                "elapsed_s": elapsed,
                "baseline_tests_ok": False,
                "actionable_findings_before": 0,
                "actionable_findings_after": 0,
                "files_audited": [],
                "files_skipped": skipped,
                "patches": [],
            }
            atomic_commit_paths(
                [
                    (json_path, json.dumps(cmd_err_report, indent=2, allow_nan=False) + "\n"),
                    (md_path, render_markdown_report(cmd_err_report)),
                    *sarif_writes(cmd_err_report),
                ],
                remove_paths=[patch_file],
            )
            return 2, cmd_err_report

    if explicit_files and not files:
        elapsed = round(time.perf_counter() - t_start, 2)
        err_report: dict[str, Any] = {
            "schema": "DEADFALL_SHIELD_REPORT_V1",
            "ok": False,
            "error": "no_auditable_files_selected",
            "mode": mode,
            "applied": False,
            "applied_files": [],
            "repo": str(root_real),
            "gateway": gateway_url,
            "triage_model": TRIAGE_MODEL,
            "remediation_model": REMED_MODEL,
            "min_severity": min_severity,
            "elapsed_s": elapsed,
            "baseline_tests_ok": None,
            "actionable_findings_before": 0,
            "actionable_findings_after": 0,
            "files_audited": [],
            "files_skipped": skipped,
            "patches": [],
        }
        atomic_commit_paths(
            [
                (json_path, json.dumps(err_report, indent=2, allow_nan=False) + "\n"),
                (md_path, render_markdown_report(err_report)),
                *sarif_writes(err_report),
            ],
            remove_paths=[patch_file] if mode == "patch" else None,
        )
        return 2, err_report

    truncated_files = [s for s in skipped if str(s.get("reason", "")).startswith("max_files_limit_exceeded:")]
    if mode in ("ci", "patch") and truncated_files:
        elapsed = round(time.perf_counter() - t_start, 2)
        trunc_report: dict[str, Any] = {
            "schema": "DEADFALL_SHIELD_REPORT_V1",
            "ok": False,
            "error": "max_files_limit_exceeded",
            "mode": mode,
            "applied": False,
            "applied_files": [],
            "repo": str(root_real),
            "gateway": gateway_url,
            "triage_model": TRIAGE_MODEL,
            "remediation_model": REMED_MODEL,
            "min_severity": min_severity,
            "elapsed_s": elapsed,
            "baseline_tests_ok": None,
            "actionable_findings_before": 0,
            "actionable_findings_after": 0,
            "files_audited": [],
            "files_skipped": skipped,
            "patches": [],
        }
        atomic_commit_paths(
            [
                (json_path, json.dumps(trunc_report, indent=2, allow_nan=False) + "\n"),
                (md_path, render_markdown_report(trunc_report)),
                *sarif_writes(trunc_report),
            ],
            remove_paths=[patch_file] if mode == "patch" else None,
        )
        return 2, trunc_report

    baseline_tests_ok: bool | None = None
    baseline_error: str | None = None
    if mode == "patch" and test_cmd is not None:
        with tempfile.TemporaryDirectory(prefix="deadfall_shield_base_") as b_td:
            baseline_root = Path(b_td) / "baseline_repo"
            stage_sandbox_copy(root_real, baseline_root)
            if not quiet:
                banner(f"BASELINE TEST SUITE · {test_cmd}", YELLOW)
            b_ok, b_rc, b_out, unusable_cmd = _run_test_command_detailed(test_cmd, baseline_root)
            baseline_tests_ok = b_ok
            if not quiet:
                tag = f"{_ansi(GREEN)}PASS{_ansi(RESET)}" if b_ok else f"{_ansi(RED)}FAIL (rc={b_rc}){_ansi(RESET)}"
                print(f"  Baseline tests: {tag}", flush=True)
            if not b_ok and (unusable_cmd or not allow_dirty_baseline):
                baseline_error = (
                    f"Baseline --test-cmd failed (rc={b_rc}); "
                    + ("unusable or timed-out command: " if unusable_cmd else "refusing to auto-patch dirty baseline (pass --allow-dirty-baseline to override): ")
                    + f"{b_out[-800:]}"
                )
        if baseline_error is not None:
            elapsed = round(time.perf_counter() - t_start, 2)
            base_err_report: dict[str, Any] = {
                "schema": "DEADFALL_SHIELD_REPORT_V1",
                "ok": False,
                "error": baseline_error,
                "mode": mode,
                "applied": False,
                "applied_files": [],
                "repo": str(root_real),
                "gateway": gateway_url,
                "triage_model": TRIAGE_MODEL,
                "remediation_model": REMED_MODEL,
                "min_severity": min_severity,
                "elapsed_s": elapsed,
                "baseline_tests_ok": False,
                "actionable_findings_before": 0,
                "actionable_findings_after": 0,
                "files_audited": [],
                "files_skipped": skipped,
                "patches": [],
            }
            atomic_commit_paths(
                [
                    (json_path, json.dumps(base_err_report, indent=2, allow_nan=False) + "\n"),
                    (md_path, render_markdown_report(base_err_report)),
                    *sarif_writes(base_err_report),
                ],
                remove_paths=[patch_file],
            )
            return 2, base_err_report

    resolved_key = api_key if api_key is not None else (load_deadfall_key() if files else "")

    files_audited: list[dict[str, Any]] = []
    all_findings_before: list[dict[str, Any]] = []
    audited_orig_bytes: dict[str, bytes] = {}
    audited_orig_ident: dict[str, tuple[int, int]] = {}
    preloaded_audit_files: list[tuple[Path, str, str]] = []
    # Screen ALL selected files (including post-baseline hardlink/secret/regular-file/UTF-8 checks)
    # BEFORE making ANY gateway call so a later invalid/hardlinked file stops all outbound requests.
    for fpath in files:
        rel = fpath.relative_to(root_real).as_posix()
        rel_secret_hit = detect_secret_in_text(rel)
        if rel_secret_hit is not None:
            raise RuntimeError(f"Refusing to send {rel} to gateway: secret_filename_blocked:{rel_secret_hit}")
        r_fd = _open_repo_file_nofollow(repo_root, root_real, fpath)
        try:
            st_r = os.fstat(r_fd)
            if not stat.S_ISREG(st_r.st_mode):
                raise RuntimeError(f"Refusing to audit non-regular file after discovery: {rel}")
            if mode == "patch" and st_r.st_nlink != 1:
                kind = "hardlinked" if st_r.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind} source file (st_nlink={st_r.st_nlink}): {fpath}")
            audited_orig_ident[rel] = (st_r.st_dev, st_r.st_ino)
            src_chunks: list[bytes] = []
            total_read = 0
            while True:
                sbuf = os.read(r_fd, 65536)
                if not sbuf:
                    break
                total_read += len(sbuf)
                if total_read > 120_000:
                    raise RuntimeError(f"Refusing to audit {rel}: file grew beyond max_bytes (120000) after discovery")
                src_chunks.append(sbuf)
            raw_src_bytes = b"".join(src_chunks)
            st_r_after = os.fstat(r_fd)
            if not stat.S_ISREG(st_r_after.st_mode):
                raise RuntimeError(f"Refusing to audit non-regular file after read: {rel}")
            if mode == "patch" and st_r_after.st_nlink != 1:
                kind_a = "hardlinked" if st_r_after.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind_a} source file (st_nlink={st_r_after.st_nlink}): {fpath}")
        finally:
            os.close(r_fd)
        pr_fd = _open_repo_file_nofollow(repo_root, root_real, fpath)
        try:
            st_pr = os.fstat(pr_fd)
            if not stat.S_ISREG(st_pr.st_mode) or (st_pr.st_dev, st_pr.st_ino) != audited_orig_ident[rel]:
                raise RuntimeError(f"Refusing to audit {rel}: source file pathname identity changed during read")
            if mode == "patch" and st_pr.st_nlink != 1:
                kind_pr = "hardlinked" if st_pr.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind_pr} source file (st_nlink={st_pr.st_nlink}): {fpath}")
        finally:
            os.close(pr_fd)
        if not raw_src_bytes:
            raise RuntimeError(f"Refusing to audit {rel}: file became empty after discovery")
        if b"\x00" in raw_src_bytes:
            raise RuntimeError(f"Refusing to audit {rel}: binary NUL byte detected on audit read")
        try:
            code = raw_src_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError(f"Refusing to audit {rel}: non-UTF-8 content detected on audit read") from exc
        secret_hit = detect_secret_in_text(code)
        if secret_hit is not None:
            raise RuntimeError(f"Refusing to send {rel} to gateway: secret_content_blocked:{secret_hit}")
        audited_orig_bytes[rel] = raw_src_bytes
        preloaded_audit_files.append((fpath, rel, code))

    # Post-batch userspace re-check of pathname identity and patch-mode st_nlink==1 immediately before the first gateway call.
    for fpath, rel, _ in preloaded_audit_files:
        chk_fd = _open_repo_file_nofollow(repo_root, root_real, fpath)
        try:
            st_chk = os.fstat(chk_fd)
            if not stat.S_ISREG(st_chk.st_mode) or (st_chk.st_dev, st_chk.st_ino) != audited_orig_ident[rel]:
                raise RuntimeError(f"Refusing to audit {rel}: source file identity changed before gateway call")
            if mode == "patch" and st_chk.st_nlink != 1:
                kind_c = "hardlinked" if st_chk.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind_c} source file (st_nlink={st_chk.st_nlink}): {fpath}")
        finally:
            os.close(chk_fd)

    parallel = workers > 1 and len(preloaded_audit_files) > 1

    def triage(rel: str, code: str) -> tuple[Any, ...]:
        prompt = build_audit_prompt(rel, code, mode="initial")
        raw_out, dt_triage, usage = call_deadfall(
            resolved_key,
            TRIAGE_MODEL,
            [
                {"role": "system", "content": "You are Deadfall Active-Defense Overwatch. Output ONLY strict RFC-8259 JSON matching the requested schema."},
                {"role": "user", "content": prompt},
            ],
            gateway_url=gateway_url,
            max_tokens=1200,
            stream=stream,
            color=CYAN,
            quiet=quiet or parallel,
        )
        obj = extract_json_object(raw_out)
        findings, summary = normalize_audit_findings(obj, rel)
        return dt_triage, usage, findings, summary

    # Keep at most one batch in flight. Only the coordinator mutates reports.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, len(preloaded_audit_files), workers):
            batch = preloaded_audit_files[offset:offset + workers]
            pending = []
            for _, rel, code in batch:
                if not quiet:
                    banner(f"OVERWATCH AUDIT · {_redact_public_output(rel)} ({TRIAGE_MODEL})", MAGENTA)
                pending.append((rel, pool.submit(triage, rel, code)))
            batch_err: tuple[str, Exception] | None = None
            zdr_err: RuntimeError | None = None
            for rel, future in pending:
                try:
                    dt_triage, usage, findings, summary = future.result()
                except (RuntimeError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError, UnicodeError, OSError, http.client.HTTPException) as exc:
                    if isinstance(exc, RuntimeError) and "X-Deadfall-ZDR" in str(exc):
                        if zdr_err is None:
                            zdr_err = exc
                        continue
                    if batch_err is None:
                        batch_err = (rel, exc)
                    continue
                files_audited.append(
                    {
                        "file": rel,
                        "triage_dt_s": round(dt_triage, 2),
                        "usage": usage,
                        "summary": summary,
                        "findings": findings,
                    }
                )
                all_findings_before.extend(findings)
            if zdr_err is not None:
                raise zdr_err
            if batch_err is not None:
                err_rel, exc = batch_err
                elapsed = round(time.perf_counter() - t_start, 2)
                audit_err_report: dict[str, Any] = {
                    "schema": "DEADFALL_SHIELD_REPORT_V1",
                    "ok": False,
                    "error": f"initial_audit_error: {err_rel}: {type(exc).__name__}: {exc}",
                    "mode": mode,
                    "applied": False,
                    "applied_files": [],
                    "repo": str(root_real),
                    "gateway": gateway_url,
                    "triage_model": TRIAGE_MODEL,
                    "remediation_model": REMED_MODEL,
                    "min_severity": min_severity,
                    "elapsed_s": elapsed,
                    "baseline_tests_ok": baseline_tests_ok,
                    "actionable_findings_before": len(filter_findings_by_severity(all_findings_before, min_severity)),
                    "actionable_findings_after": len(filter_findings_by_severity(all_findings_before, min_severity)),
                    "files_audited": files_audited,
                    "files_skipped": skipped,
                    "patches": [],
                }
                err_exp_bytes = {root_real / Path(r): b for r, b in audited_orig_bytes.items()}
                err_exp_ident = {root_real / Path(r): i for r, i in audited_orig_ident.items()}
                atomic_commit_paths(
                    [
                        (json_path, json.dumps(audit_err_report, indent=2, allow_nan=False) + "\n"),
                        (md_path, render_markdown_report(audit_err_report)),
                        *sarif_writes(audit_err_report),
                    ],
                    expected_orig_bytes=err_exp_bytes or None,
                    expected_orig_ident=err_exp_ident or None,
                    remove_paths=[patch_file] if mode == "patch" else None,
                )
                return 2, audit_err_report

    actionable_before = filter_findings_by_severity(all_findings_before, min_severity)
    patches_report: list[dict[str, Any]] = []
    combined_diffs: list[str] = []
    applied_files: list[str] = []
    remaining_actionable = len(actionable_before)

    def _redact_findings_for_prompt(f_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cleaned: list[dict[str, Any]] = []
        for item in f_list:
            c_item: dict[str, Any] = {}
            for fk, fv in item.items():
                if isinstance(fv, str):
                    hit = detect_secret_in_text(fv)
                    c_item[fk] = f"[redacted: finding field matched secret pattern ({hit})]" if hit is not None else fv
                else:
                    c_item[fk] = fv
            cleaned.append(c_item)
        return cleaned

    def _redact_feedback_for_prompt(fb: str | None) -> str | None:
        if fb is None:
            return None
        hit = detect_secret_in_text(fb)
        if hit is not None:
            return f"[redacted: retry feedback matched secret pattern ({hit})]"
        return fb

    staged_verified_writes: list[tuple[str, str]] = []
    if mode == "patch" and actionable_before:
        with tempfile.TemporaryDirectory(prefix="deadfall_shield_sbx_") as td:
            if baseline_error is None:
                remaining_actionable = 0
            for entry_idx, entry in enumerate(files_audited if baseline_error is None else ()):
                rel = entry["file"]
                target_findings = filter_findings_by_severity(entry["findings"], min_severity)
                if not target_findings:
                    continue
                prompt_target_findings = _redact_findings_for_prompt(target_findings)
                orig_raw_bytes = audited_orig_bytes[rel]
                orig_code = orig_raw_bytes.decode("utf-8")
                orig_uses_crlf = "\r\n" in orig_code
                _orig_no_crlf = orig_code.replace("\r\n", "")
                _orig_has_lf = "\n" in _orig_no_crlf
                _orig_has_cr = "\r" in _orig_no_crlf
                orig_eol: str | None = None
                if orig_uses_crlf and not _orig_has_lf and not _orig_has_cr:
                    orig_eol = "\r\n"
                elif _orig_has_lf and not orig_uses_crlf and not _orig_has_cr:
                    orig_eol = "\n"
                elif _orig_has_cr and not orig_uses_crlf and not _orig_has_lf:
                    orig_eol = "\r"
                sbx_suffix = Path(rel).suffix.lower()
                current_code = orig_code
                retry_feedback: str | None = None
                verified = False
                syntax_ok = False
                tests_ok = False
                reaudit_remaining = len(target_findings)
                attempts = 0
                patch_dt_total = 0.0
                final_diff = ""

                for attempt in range(1, max_retries + 2):
                    attempts = attempt
                    syntax_ok = False
                    tests_ok = False
                    reaudit_remaining = len(target_findings)
                    if not quiet:
                        banner(f"REMEDIATION PATCH · {_redact_public_output(rel)} (Attempt {attempt}/{max_retries + 1} · {REMED_MODEL})", GREEN)
                    if detect_secret_in_text(current_code) is not None:
                        current_code = orig_code
                    safe_retry_fb = _redact_feedback_for_prompt(retry_feedback)
                    p_prompt = build_patch_prompt(rel, current_code, prompt_target_findings, retry_feedback=safe_retry_fb)
                    try:
                        raw_patch, dt_p, _ = call_deadfall(
                            resolved_key,
                            REMED_MODEL,
                            [
                                {"role": "system", "content": "You are Deadfall Remediation Architect. Return ONLY the complete hardened file inside a single fenced code block."},
                                {"role": "user", "content": p_prompt},
                            ],
                            gateway_url=gateway_url,
                            max_tokens=4096,
                            stream=stream,
                            color=GREEN,
                            quiet=quiet,
                        )
                    except (RuntimeError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError, UnicodeError, OSError, http.client.HTTPException) as exc:
                        err_txt = f"{type(exc).__name__}: {exc}"
                        err_sec = detect_secret_in_text(err_txt)
                        retry_feedback = (
                            f"Remediation gateway error: [redacted: error matched secret pattern ({err_sec})]"
                            if err_sec is not None
                            else f"Remediation gateway error: {err_txt}"
                        )
                        syntax_ok = False
                        continue
                    patch_dt_total += dt_p
                    try:
                        candidate = extract_fenced_code(raw_patch, expected_ext=sbx_suffix)
                        candidate.encode("utf-8", errors="strict")
                    except (ValueError, UnicodeError) as exc:
                        retry_feedback = f"Code extraction/encoding error: {exc}"
                        syntax_ok = False
                        continue

                    if orig_eol is not None:
                        cand_lf = candidate.replace("\r\n", "\n").replace("\r", "\n")
                        candidate = cand_lf if orig_eol == "\n" else cand_lf.replace("\n", orig_eol)
                    elif orig_uses_crlf and "\r\n" not in candidate:
                        candidate = candidate.replace("\n", "\r\n")
                    if not orig_code.endswith(("\n", "\r")):
                        if orig_eol is not None and candidate.endswith(orig_eol) and candidate[: -len(orig_eol)] == orig_code:
                            candidate = orig_code
                        elif orig_uses_crlf and candidate.endswith("\r\n") and candidate[:-2] == orig_code:
                            candidate = orig_code
                        elif candidate.endswith(("\n", "\r")) and candidate[:-1] == orig_code:
                            candidate = orig_code
                    attempt_root = Path(td) / f"attempt_{entry_idx}_{attempt}"
                    stage_sandbox_copy(root_real, attempt_root)
                    for prev_rel, prev_code in staged_verified_writes:
                        prev_sbx = resolve_contained_path(attempt_root, prev_rel)
                        prev_sbx.write_bytes(prev_code.encode("utf-8"))
                    sbx_file = resolve_contained_path(attempt_root, rel)
                    cand_secret = detect_secret_in_text(candidate)
                    if cand_secret is not None:
                        syntax_ok = False
                        retry_feedback = f"Candidate patch rejected: matched secret pattern ({cand_secret}); remove any hardcoded secrets."
                        continue
                    syn_ok, syn_msg = validate_file_syntax(sbx_file, candidate)
                    syntax_ok = syn_ok
                    if not syn_ok:
                        syn_secret = detect_secret_in_text(syn_msg)
                        safe_syn_msg = f"[redacted: syntax error matched secret pattern ({syn_secret})]" if syn_secret is not None else syn_msg
                        retry_feedback = f"Syntax validation failed: {safe_syn_msg}"
                        current_code = candidate
                        continue

                    sbx_file.write_bytes(candidate.encode("utf-8"))
                    final_diff = make_unified_diff(rel, orig_code, candidate)
                    if not quiet and final_diff:
                        print_colored_diff(final_diff)

                    if test_cmd is not None:
                        t_ok, t_rc, t_out = run_test_command(test_cmd, attempt_root)
                        tests_ok = t_ok
                        if not t_ok:
                            t_secret = detect_secret_in_text(t_out) or detect_secret_in_text(t_out[-1200:])
                            safe_t_out = (
                                f"[redacted: test output matched secret pattern ({t_secret})]"
                                if t_secret is not None
                                else t_out[-1200:]
                            )
                            cmd_secret = detect_secret_in_text(test_cmd)
                            safe_cmd_lbl = "[redacted-cmd]" if cmd_secret is not None else test_cmd
                            retry_feedback = f"Test suite `{safe_cmd_lbl}` failed (rc={t_rc}):\n{safe_t_out}"
                            current_code = candidate
                            continue
                    else:
                        tests_ok = True

                    reaudit_remaining_opt: int | None
                    if skip_reaudit:
                        reaudit_remaining_opt = None
                        verified = False
                        current_code = candidate
                        break
                    else:
                        if not quiet:
                            banner(f"OVERWATCH RE-AUDIT · {_redact_public_output(rel)} (Attempt {attempt})", CYAN)
                        re_prompt = build_audit_prompt(rel, candidate, mode="reaudit", prior_findings=prompt_target_findings)
                        try:
                            re_raw, _, _ = call_deadfall(
                                resolved_key,
                                TRIAGE_MODEL,
                                [
                                    {"role": "system", "content": "You are Deadfall Active-Defense Overwatch. Output ONLY strict RFC-8259 JSON matching the requested schema."},
                                    {"role": "user", "content": re_prompt},
                                ],
                                gateway_url=gateway_url,
                                max_tokens=1000,
                                stream=stream,
                                color=CYAN,
                                quiet=quiet,
                            )
                            re_obj = extract_json_object(re_raw)
                            re_findings, _ = normalize_audit_findings(re_obj, rel)
                        except (RuntimeError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError, UnicodeError, OSError, http.client.HTTPException) as exc:
                            reaudit_remaining = len(target_findings)
                            re_err_txt = f"{type(exc).__name__}: {exc}"
                            re_err_sec = detect_secret_in_text(re_err_txt)
                            retry_feedback = (
                                f"Overwatch re-audit error: [redacted: error matched secret pattern ({re_err_sec})]"
                                if re_err_sec is not None
                                else f"Overwatch re-audit error: {re_err_txt}"
                            )
                            current_code = candidate
                            continue
                        re_actionable = filter_findings_by_severity(re_findings, min_severity)
                        reaudit_remaining = len(re_actionable)
                        reaudit_remaining_opt = reaudit_remaining
                        if reaudit_remaining > 0:
                            re_json = json.dumps(_redact_findings_for_prompt(re_actionable), indent=2)
                            re_sec = detect_secret_in_text(re_json)
                            safe_re_json = (
                                f"[redacted: re-audit feedback matched secret pattern ({re_sec})]"
                                if re_sec is not None
                                else re_json
                            )
                            retry_feedback = (
                                f"Deadfall Overwatch re-audit still found {reaudit_remaining} unresolved finding(s):\n"
                                f"{safe_re_json}"
                            )
                            current_code = candidate
                            continue

                    verified = True
                    current_code = candidate
                    break

                if not verified:
                    remaining_actionable += max(1, reaudit_remaining if not skip_reaudit else len(target_findings))
                elif final_diff and current_code != orig_code:
                    combined_diffs.append(final_diff)
                    staged_verified_writes.append((rel, current_code))

                patches_report.append(
                    {
                        "file": rel,
                        "verified": verified,
                        "attempts": attempts,
                        "remediation_dt_s": round(patch_dt_total, 2),
                        "syntax_ok": syntax_ok,
                        "tests_ok": tests_ok,
                        "reaudit_skipped": bool(skip_reaudit),
                        "reaudit_remaining": None if skip_reaudit else reaudit_remaining,
                        "applied": False,
                    }
                )

    elapsed = round(time.perf_counter() - t_start, 2)
    if mode == "scan":
        ok = True
        exit_code = 0
    elif mode == "ci":
        ok = len(actionable_before) == 0
        exit_code = 0 if ok else 2
    else:  # patch
        ok = remaining_actionable == 0
        exit_code = 0 if ok else 2

    will_apply = bool(apply_patches and mode == "patch" and remaining_actionable == 0 and staged_verified_writes)
    planned_applied_files = [rel for rel, _ in staged_verified_writes] if will_apply else []
    planned_applied_set = set(planned_applied_files)
    for p_entry in patches_report:
        if p_entry["file"] in planned_applied_set:
            p_entry["applied"] = True

    report: dict[str, Any] = {
        "schema": "DEADFALL_SHIELD_REPORT_V1",
        "ok": ok,
        "mode": mode,
        "applied": bool(planned_applied_files),
        "applied_files": planned_applied_files,
        "repo": str(root_real),
        "gateway": gateway_url,
        "triage_model": TRIAGE_MODEL,
        "remediation_model": REMED_MODEL,
        "min_severity": min_severity,
        "elapsed_s": elapsed,
        "baseline_tests_ok": baseline_tests_ok,
        "actionable_findings_before": len(actionable_before),
        "actionable_findings_after": remaining_actionable,
        "files_audited": files_audited,
        "files_skipped": skipped,
        "patches": patches_report,
    }
    if baseline_error is not None:
        report["error"] = baseline_error
    if ".." in out_dir.parts:
        raise ValueError(f"Refusing '..' component in atomic commit path: {out_dir}")
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    patch_file = out_dir / "verified.patch"

    # Reject any collision between report output destinations and audited source files
    # (prevents dry-run or --apply from overwriting an audited source file, including case-insensitive aliases / hardlinks).
    publish_patch = bool(ok and combined_diffs)
    report_targets = [json_path, md_path] + ([patch_file] if publish_patch else [])
    for rt in report_targets:
        if any(_paths_collide(rt, fp) for fp in files):
            raise ValueError(f"Output report path collides with audited source file: {rt}")

    # Single unified 2PC transaction across live source writes + report artifacts:
    # check literal repo paths & ancestor symlinks before resolving so in-repo symlinks are rejected cleanly.
    all_commit_writes: list[tuple[Path, str]] = []
    expected_apply_orig_bytes: dict[Path, bytes] = {}
    expected_apply_orig_ident: dict[Path, tuple[int, int]] = {}
    seen_targets: list[Path] = []
    if will_apply:
        for rel, patched_text in staged_verified_writes:
            rel_path = Path(rel)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                raise ValueError(f"Unsafe relative source path: {rel!r}")
            literal_target = root_real / rel_path
            cur_anc = root_real
            for part in rel_path.parts:
                cur_anc = cur_anc / part
                if cur_anc.is_symlink():
                    raise OSError(errno.ELOOP, "Refusing to traverse or overwrite symlink target", str(cur_anc))
            resolved_target = resolve_contained_path(root_real, rel)
            if resolved_target != literal_target:
                raise OSError(errno.ELOOP, "Path resolved through symlink", str(literal_target))
            if any(_paths_collide(literal_target, st) for st in seen_targets):
                raise ValueError(f"Duplicate commit target path: {literal_target}")
            try:
                st_lt = os.lstat(str(literal_target))
            except OSError as exc:
                raise RuntimeError(f"Unable to inspect apply target {literal_target}: {exc}") from exc
            if st_lt.st_nlink != 1:
                kind = "hardlinked" if st_lt.st_nlink > 1 else "unlinked"
                raise ValueError(f"Refusing to patch {kind} source file (st_nlink={st_lt.st_nlink}): {literal_target}")
            seen_targets.append(literal_target)
            all_commit_writes.append((literal_target, patched_text))
    if audited_orig_bytes:
        for rel, orig_b in audited_orig_bytes.items():
            tgt_p = root_real / Path(rel)
            expected_apply_orig_bytes[tgt_p] = orig_b
            if rel in audited_orig_ident:
                expected_apply_orig_ident[tgt_p] = audited_orig_ident[rel]
    for rt, rcontent in (
        [(json_path, json.dumps(report, indent=2, allow_nan=False) + "\n"), (md_path, render_markdown_report(report))]
        + sarif_writes(report)
        + ([(patch_file, "\n".join(combined_diffs))] if publish_patch else [])
    ):
        if any(_paths_collide(rt, st) for st in seen_targets):
            raise ValueError(f"Duplicate commit target path: {rt}")
        seen_targets.append(rt)
        all_commit_writes.append((rt, rcontent))
    stale_removes = [patch_file] if (mode == "patch" and not publish_patch) else None
    atomic_commit_paths(
        all_commit_writes,
        expected_orig_bytes=expected_apply_orig_bytes or None,
        expected_orig_ident=expected_apply_orig_ident or None,
        remove_paths=stale_removes,
    )
    applied_files.extend(planned_applied_files)

    if not quiet:
        verdict_color = GREEN if ok else YELLOW
        banner(
            f"DEADFALL SHIELD COMPLETE · MODE={mode.upper()} · FINDINGS({min_severity}+): "
            f"{len(actionable_before)} -> {remaining_actionable} · ELAPSED={elapsed:.2f}s",
            verdict_color,
        )
        print(
            f"  {_ansi(BOLD)}JSON Report:{_ansi(RESET)} {_sanitize_terminal_text(str(json_path))}\n"
            f"  {_ansi(BOLD)}MD Report  :{_ansi(RESET)} {_sanitize_terminal_text(str(md_path))}"
            + (f"\n  {_ansi(BOLD)}Patch Diff :{_ansi(RESET)} {_sanitize_terminal_text(str(patch_file))}" if publish_patch else ""),
            flush=True,
        )
    return exit_code, report


def run_self_test() -> int:
    # 0. Verify tactical ASCII banner renders cleanly with wide chars, NO_COLOR precedence, and ANSI gradient
    orig_no_color = os.environ.pop("NO_COLOR", None)
    try:
        b_plain = render_deadfall_banner(use_color=False)
        b_ansi = render_deadfall_banner(use_color=True)
        b_wide = render_deadfall_banner(subtitle="SHIELD · TARGET: 仓库 a\u200bb", use_color=False)
        os.environ["NO_COLOR"] = "1"
        b_nocolor_override = render_deadfall_banner(use_color=True)
    finally:
        if orig_no_color is None:
            os.environ.pop("NO_COLOR", None)
        else:
            os.environ["NO_COLOR"] = orig_no_color
    _check("██████╗" in b_plain and "\033[" not in b_plain, "Plain banner must contain DEADFALL art and zero ANSI escapes")
    _check("\033[38;5;196m" in b_ansi and "\033[38;5;48m" in b_ansi, "Color banner must include crimson-to-emerald gradient")
    _check("\033[" not in b_nocolor_override, "NO_COLOR=1 must suppress ANSI escapes even when use_color=True")
    plain_widths = {_display_width(ln) for ln in b_plain.splitlines()}
    wide_widths = {_display_width(ln) for ln in b_wide.splitlines()}
    _check(len(plain_widths) == 1, f"All plain banner box lines must align to equal display width: {plain_widths}")
    _check(len(wide_widths) == 1, f"Wide-char banner box lines must align to equal display width: {wide_widths}")

    with tempfile.TemporaryDirectory(prefix="deadfall_shield_st_") as td:
        tdp = Path(td)
        repo = tdp / "repo"
        repo.mkdir()
        outside = tdp / "outside.py"
        outside.write_text("SECRET = 1\n", encoding="utf-8")

        # 1. Secret-file exclusion, secret-content blocking, and symlink/traversal containment
        (repo / ".env").write_text("API_KEY=123\n", encoding="utf-8")
        (repo / "id_rsa").write_text("fake\n", encoding="utf-8")
        (repo / "leaked.py").write_text("TOKEN = 'df_live_1234567890abcdef1234'\n", encoding="utf-8")
        (repo / "app.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (repo / "test_app.py").write_text(
            "from app import add\nif add(2, 3) != 5:\n    raise SystemExit(1)\nprint('UNIT_OK')\n",
            encoding="utf-8",
        )
        (repo / "escape_link.py").symlink_to(outside)

        selected, skipped = discover_target_files(repo)
        sel_names = {p.name for p in selected}
        skip_map = {s["file"]: s["reason"] for s in skipped}
        _check(sel_names == {"app.py", "test_app.py"}, f"Unexpected selected set: {sel_names}")
        _check(".env" in skip_map and "id_rsa" in skip_map, f"Expected secret files skipped: {skip_map}")
        _check("secret_content_blocked:deadfall_live_key" in skip_map.get("leaked.py", ""), f"Expected leaked token blocked: {skip_map}")
        _check("escape_link.py" in skip_map, f"Expected symlink skipped: {skip_map}")

        for bad_path in ("../outside.py", "sub/../app.py", str(outside), "escape_link.py"):
            try:
                resolve_contained_path(repo, bad_path)
                raise AssertionError(f"Expected traversal/symlink rejection for {bad_path}")
            except ValueError:
                pass

        # 2. Strict RFC-8259 UTF-8, U+00A0 whitespace, finite JSON, and HTTP 302 redirect blocking
        nr = _NoRedirectHandler()
        try:
            nr.redirect_request(urllib.request.Request(DEFAULT_GATEWAY_URL), None, 302, "Found", {}, "https://evil.invalid")
            raise AssertionError("Expected HTTPError on redirect")
        except urllib.error.HTTPError as exc:
            try:
                _check(exc.code == 302, f"Expected 302, got {exc.code}")
            finally:
                exc.close()

        class _FakeResp:
            def __init__(self, ctype: str, lines: list[bytes], *, zdr: str | None = "strict") -> None:
                self.headers: dict[str, str] = {"Content-Type": ctype}
                if zdr is not None:
                    self.headers["X-Deadfall-ZDR"] = zdr
                self._lines = lines
            def __enter__(self) -> Any:
                return self
            def __exit__(self, *a: Any) -> bool:
                return False
            def read(self) -> bytes:
                return b"".join(self._lines)
            def __iter__(self) -> Any:
                return iter(self._lines)

        # Plaintext HTTP gateway URLs must be rejected unless explicitly opted into on loopback
        prev_insecure = os.environ.pop("DEADFALL_SHIELD_ALLOW_INSECURE_HTTP", None)
        try:
            try:
                call_deadfall("dummy", TRIAGE_MODEL, [{"role": "user", "content": "hi"}], gateway_url="http://127.0.0.1:9/v1/chat/completions", stream=False, quiet=True)
                raise AssertionError("Expected ValueError for plaintext http:// gateway URL")
            except ValueError:
                pass
        finally:
            if prev_insecure is not None:
                os.environ["DEADFALL_SHIELD_ALLOW_INSECURE_HTTP"] = prev_insecure

        orig_build_opener = urllib.request.build_opener
        try:
            # Missing or non-strict X-Deadfall-ZDR response header (including NBSP-padded) must fail closed
            for bad_zdr in (None, "relaxed", "\u00a0strict\u00a0"):
                class _BadZdrOpener:
                    def open(self, req: Any, timeout: int = 120) -> Any:
                        return _FakeResp("application/json", [b'{"choices":[{"message":{"content":"ok"}}]}'], zdr=bad_zdr)
                urllib.request.build_opener = lambda *a, **k: _BadZdrOpener()  # type: ignore[assignment]
                try:
                    call_deadfall("dummy", TRIAGE_MODEL, [{"role": "user", "content": "hi"}], stream=False, quiet=True)
                    raise AssertionError(f"Expected RuntimeError for X-Deadfall-ZDR={bad_zdr!r}")
                except RuntimeError:
                    pass
            for ctype, use_stream, lines, expected_exc in (
                ("application/json", False, [b'{"choices":[{"message":{"content":"\xff"}}]}'], UnicodeDecodeError),
                ("text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"\xff"}}]}\n\n'], UnicodeDecodeError),
                ("application/json", False, [b'\xc2\xa0{"choices":[{"message":{"content":"ok"}}]}'], json.JSONDecodeError),
                ("text/event-stream", True, [b'data: \xc2\xa0{"choices":[{"delta":{"content":"ok"}}]}\n\n'], json.JSONDecodeError),
                ("application/json", False, [b'{"choices":[{"message":{"content":"ok"}}],"x":NaN}'], ValueError),
                ("text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"ok"}}],"x":Infinity}\n\n'], ValueError),
                ("application/json", False, [b'{"choices":[{"message":{"content":"ok"}}],"usage":{"n":1e400}}'], ValueError),
                ("text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"ok"}}],"usage":{"n":1e400}}\n\n'], ValueError),
            ):
                class _StubOpener:
                    def open(self, req: Any, timeout: int = 120) -> Any:
                        return _FakeResp(ctype, lines)
                urllib.request.build_opener = lambda *a, **k: _StubOpener()  # type: ignore[assignment]
                try:
                    call_deadfall("dummy", TRIAGE_MODEL, [{"role": "user", "content": "hi"}], stream=use_stream, quiet=True)
                    raise AssertionError(f"Expected {expected_exc.__name__} for {ctype}")
                except expected_exc:
                    pass

            # Verify valid WHATWG SSE multi-line data:, CR-only (\r), UTF-8 BOM stripping, and rejection of bad MIME / missing [DONE]
            for lines_ok, expect_txt in (
                ([b'data: {"choices":[{"delta":\n', b'data: {"content":"multi"}}]}\n\n', b"data: [DONE]\n\n"], "multi"),
                ([b'data: {"choices":[{"delta":{"content":"cr"}}]}\r\rdata: [DONE]\r\r'], "cr"),
                ([b'\xef\xbb\xbfdata: {"choices":[{"delta":{"content":"bom"}}]}\n\n', b"data: [DONE]\n\n"], "bom"),
            ):
                class _OkSseOpener:
                    def open(self, req: Any, timeout: int = 120) -> Any:
                        return _FakeResp("text/event-stream; charset=utf-8", lines_ok)
                urllib.request.build_opener = lambda *a, **k: _OkSseOpener()  # type: ignore[assignment]
                got_txt, _, _ = call_deadfall("dummy", TRIAGE_MODEL, [{"role": "user", "content": "hi"}], stream=True, quiet=True)
                _check(got_txt == expect_txt, f"Expected {expect_txt!r} from WHATWG SSE framing, got {got_txt!r}")

            for bad_ctype, use_stream, bad_lines in (
                ("application/x-text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"bad"}}]}\n\n', b"data: [DONE]\n\n"]),
                ("application/json", True, [b'{"choices":[{"message":{"content":"wrong_mode"}}]}']),
                ("garbage+json", True, [b'{"choices":[{"message":{"content":"bad_mime"}}]}']),
                ("garbage+json", False, [b'{"choices":[{"message":{"content":"bad_mime"}}]}']),
                ("text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"truncated"}}]}\n\n']),
                ("text/event-stream", True, [b'data: {"choices":[{"delta":{"content":"incomplete_eof"}}]}\n']),
            ):
                class _BadSseOpener:
                    def open(self, req: Any, timeout: int = 120) -> Any:
                        return _FakeResp(bad_ctype, bad_lines)
                urllib.request.build_opener = lambda *a, **k: _BadSseOpener()  # type: ignore[assignment]
                try:
                    call_deadfall("dummy", TRIAGE_MODEL, [{"role": "user", "content": "hi"}], stream=use_stream, quiet=True)
                    raise AssertionError(f"Expected RuntimeError for {bad_ctype} (stream={use_stream}) / {bad_lines!r}")
                except RuntimeError:
                    pass

            # 3. End-to-end closed-loop patch + syntax-error retry + dry-run immutability + --apply
            call_seq = iter(
                [
                    # Initial audit: 1 HIGH finding on app.py
                    '{"findings":[{"id":"F1","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Missing type guard","blast_radius":"TypeError on bad input","recommended_fix":"Validate int types"}],"summary":"1 finding"}',
                    # Remediation attempt 1: broken syntax (triggers retry!)
                    "```python\ndef add(a: int, b: int) -> int:\n    return a +\n```",
                    # Remediation attempt 2: clean valid fix
                    "```python\ndef add(a: int, b: int) -> int:\n    if not isinstance(a, int) or not isinstance(b, int):\n        raise TypeError('int required')\n    return a + b\n```",
                    # Overwatch re-audit: 0 findings remaining
                    '{"findings":[],"summary":"Remediated"}',
                ]
            )

            class _SeqOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    nxt = next(call_seq)
                    body = json.dumps({"choices": [{"message": {"content": nxt}}], "usage": {"total_tokens": 10}}).encode("utf-8")
                    return _FakeResp("application/json", [body])

            urllib.request.build_opener = lambda *a, **k: _SeqOpener()  # type: ignore[assignment]
            out_dry = tdp / "out_dry"
            rc_dry, rep_dry = execute_shield(
                mode="patch",
                repo_root=repo,
                explicit_files=["app.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=f"{shlex.quote(sys.executable)} test_app.py",
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=1,
                apply_patches=False,
                out_dir=out_dry,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_dry == 0 and rep_dry["ok"] is True, f"Dry-run patch failed: {rep_dry}")
            _check(rep_dry["patches"][0]["attempts"] == 2 and rep_dry["patches"][0]["verified"] is True, f"Expected 2 attempts verified: {rep_dry}")
            _check(rep_dry["applied"] is False and "isinstance" not in (repo / "app.py").read_text(encoding="utf-8"), "Dry-run MUST NOT modify live repo")
            _check((out_dry / "report.json").is_file() and (out_dry / "report.md").is_file() and (out_dry / "verified.patch").is_file(), "Expected report & patch outputs")

            # Verify --apply fails closed (does NOT touch repo) when test suite fails on candidate patch
            fail_seq = iter(
                [
                    '{"findings":[{"id":"F1","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Missing type guard","blast_radius":"TypeError","recommended_fix":"Validate"}],"summary":"1 finding"}',
                    "```python\ndef add(a: int, b: int) -> int:\n    return a - b\n```",
                ]
            )

            class _FailOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    body = json.dumps({"choices": [{"message": {"content": next(fail_seq)}}]}).encode("utf-8")
                    return _FakeResp("application/json", [body])

            urllib.request.build_opener = lambda *a, **k: _FailOpener()  # type: ignore[assignment]
            rc_fail_apply, rep_fail_apply = execute_shield(
                mode="patch",
                repo_root=repo,
                explicit_files=["app.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=f"{shlex.quote(sys.executable)} test_app.py",
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=True,
                out_dir=tdp / "out_fail_apply",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_fail_apply == 2 and rep_fail_apply["ok"] is False and rep_fail_apply["applied"] is False, f"Failed patch must NOT apply: {rep_fail_apply}")
            _check("return a + b" in (repo / "app.py").read_text(encoding="utf-8"), "Live repo must remain untouched after failed --apply")

            # Verify multi-file --apply is all-or-nothing (if file 2 fails, file 1 MUST remain untouched on disk)
            (repo / "b.py").write_text("def mul(a: int, b: int) -> int:\n    return a * b\n", encoding="utf-8")
            partial_seq = iter(
                [
                    '{"findings":[{"id":"F1","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Guard a","blast_radius":"TypeError","recommended_fix":"Guard"}],"summary":"1"}',
                    '{"findings":[{"id":"F2","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Guard b","blast_radius":"TypeError","recommended_fix":"Guard"}],"summary":"1"}',
                    "```python\ndef add(a: int, b: int) -> int:\n    if not isinstance(a, int) or not isinstance(b, int):\n        raise TypeError('int required')\n    return a + b\n```",
                    '{"findings":[],"summary":"ok"}',
                    "```python\ndef mul(a: int, b: int) -> int:\n    return a *\n```",
                ]
            )

            class _PartialOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    body = json.dumps({"choices": [{"message": {"content": next(partial_seq)}}]}).encode("utf-8")
                    return _FakeResp("application/json", [body])

            urllib.request.build_opener = lambda *a, **k: _PartialOpener()  # type: ignore[assignment]
            rc_part, rep_part = execute_shield(
                mode="patch",
                repo_root=repo,
                explicit_files=["app.py", "b.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=f"{shlex.quote(sys.executable)} test_app.py",
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=True,
                out_dir=tdp / "out_partial",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_part == 2 and rep_part["ok"] is False and rep_part["applied"] is False and rep_part["applied_files"] == [], f"Partial multi-file failure must apply 0 files: {rep_part}")
            _check("isinstance" not in (repo / "app.py").read_text(encoding="utf-8"), "File 1 must remain untouched when file 2 fails")

            # Verify 2PC transactional rollback when a second target's directory is read-only
            ro_dir = repo / "ro_sub"
            ro_dir.mkdir(exist_ok=True)
            ro_target = ro_dir / "ro.py"
            ro_target.write_text("Y = 1\n", encoding="utf-8")
            rw_target = repo / "rw_2pc.py"
            rw_target.write_text("X = 1\n", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                try:
                    atomic_commit_many(repo, [("rw_2pc.py", "X = 2\n"), ("ro_sub/ro.py", "Y = 2\n")])
                    raise AssertionError("Expected PermissionError on read-only second directory")
                except PermissionError:
                    pass
            finally:
                os.chmod(ro_dir, 0o755)
            _check(rw_target.read_text(encoding="utf-8") == "X = 1\n", "First file must remain untouched when Phase 1 staging fails on second dir")
            _check(ro_target.read_text(encoding="utf-8") == "Y = 1\n", "Second file must remain untouched")
            rw_target.unlink(missing_ok=True)
            ro_target.unlink(missing_ok=True)
            ro_dir.rmdir()

            # Verify --apply atomically updates live repo ONLY after syntax + test + re-audit pass
            apply_seq = iter(
                [
                    '{"findings":[{"id":"F1","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Missing type guard","blast_radius":"TypeError","recommended_fix":"Validate"}],"summary":"1 finding"}',
                    "```python\ndef add(a: int, b: int) -> int:\n    if not isinstance(a, int) or not isinstance(b, int):\n        raise TypeError('int required')\n    return a + b\n```",
                    '{"findings":[],"summary":"Remediated"}',
                ]
            )

            class _ApplyOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    body = json.dumps({"choices": [{"message": {"content": next(apply_seq)}}]}).encode("utf-8")
                    return _FakeResp("application/json", [body])

            urllib.request.build_opener = lambda *a, **k: _ApplyOpener()  # type: ignore[assignment]
            rc_ok_apply, rep_ok_apply = execute_shield(
                mode="patch",
                repo_root=repo,
                explicit_files=["app.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=f"{shlex.quote(sys.executable)} test_app.py",
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=True,
                out_dir=tdp / "out_ok_apply",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_ok_apply == 0 and rep_ok_apply["ok"] is True and rep_ok_apply["applied"] is True, f"Verified --apply failed: {rep_ok_apply}")
            _check("isinstance(a, int)" in (repo / "app.py").read_text(encoding="utf-8"), "Verified --apply must update repo file")

            # Verify explicit --files selecting 0 auditable files fails closed (rc=2)
            rc_empty, rep_empty = execute_shield(
                mode="ci",
                repo_root=repo,
                explicit_files=["does_not_exist.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=tdp / "out_empty",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_empty == 2 and rep_empty["ok"] is False and rep_empty.get("error") == "no_auditable_files_selected", f"Expected fail-closed on 0 explicit files: {rc_empty}, {rep_empty}")

            # Verify CI mode exits 2 when HIGH finding exists
            ci_seq = iter(
                [
                    '{"findings":[{"id":"F1","line":1,"cwe":"CWE-20","severity":"HIGH","title":"Missing type guard","blast_radius":"TypeError","recommended_fix":"Validate"}],"summary":"1 finding"}'
                ]
            )

            class _CiOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    body = json.dumps({"choices": [{"message": {"content": next(ci_seq)}}]}).encode("utf-8")
                    return _FakeResp("application/json", [body])

            urllib.request.build_opener = lambda *a, **k: _CiOpener()  # type: ignore[assignment]
            rc_ci, rep_ci = execute_shield(
                mode="ci",
                repo_root=repo,
                explicit_files=["app.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=tdp / "out_ci",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_ci == 2 and rep_ci["ok"] is False, f"Expected CI fail rc=2 on HIGH finding: {rc_ci}, {rep_ci}")
        finally:
            urllib.request.build_opener = orig_build_opener

        # 6. Verify v10 hardening: symlinked report ancestor, in-repo symlink skip, malformed outer fences/NBSP, early collision before sandbox/API
        real_out = tdp / "real_out_v10"
        real_out.mkdir()
        (real_out / "report.json").write_text("KEEP_ME\n", encoding="utf-8")
        sym_out = tdp / "sym_out_v10"
        sym_out.symlink_to(real_out)
        try:
            execute_shield(
                mode="scan",
                repo_root=repo,
                explicit_files=["nonexistent_only.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=sym_out,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected OSError on symlinked --out-dir")
        except OSError:
            pass
        _check((real_out / "report.json").read_text(encoding="utf-8") == "KEEP_ME\n", "Symlinked --out-dir must not overwrite referent")

        in_repo_link = repo / "in_repo_link.py"
        in_repo_link.symlink_to(repo / "app.py")
        sel_sym, sk_sym = discover_target_files(repo, explicit_files=["in_repo_link.py"])
        _check(sel_sym == [] and any(s["reason"] == "symlink_skipped" for s in sk_sym), f"Expected in-repo symlink skipped: {sel_sym}, {sk_sym}")

        for bad_outer in (
            "\u00a0```json\n{}\n```",
            "```json\n{}\n```\u00a0",
            "```json\n{}\n```\n```json\n{\"a\":1}",
            "```json\n{}\n```\n  ```json\n{\"a\":1}",
            "```json\n{}\n```\n```",
        ):
            try:
                extract_json_object(bad_outer)
                raise AssertionError(f"Expected rejection for malformed fenced input: {bad_outer!r}")
            except (ValueError, json.JSONDecodeError):
                pass

        # Verify valid JSON containing literal triple backticks inside strings parses both bare and inside closed fences (LF, CRLF, and bare CR)
        _check(extract_json_object('{"note": "```"}') == {"note": "```"}, "Bare JSON containing literal backticks must parse")
        _check(extract_json_object('```json\n{"note": "```"}\n```') == {"note": "```"}, "Fenced JSON containing literal backticks must parse")
        _check(extract_json_object('```json\r{"findings": []}\r```') == {"findings": []}, "Bare-CR fenced JSON must parse symmetrically with extract_fenced_code")

        # Verify invalid --gateway-url fails BEFORE any early return or artifact write (even on empty repo / missing explicit files)
        bad_url_out = tdp / "out_bad_url_empty"
        empty_repo_dir = tdp / "empty_repo_v82"
        empty_repo_dir.mkdir()
        try:
            execute_shield(
                mode="scan",
                repo_root=empty_repo_dir,
                explicit_files=None,
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=bad_url_out,
                gateway_url="http://example.invalid/v1/chat/completions",
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected ValueError for non-HTTPS non-loopback gateway URL on empty repo")
        except ValueError:
            pass
        _check(not bad_url_out.exists(), "Invalid gateway URL must fail before creating out_dir or writing reports")

        # Verify malformed SSE chunk with empty choices and no usage metadata is rejected (while valid usage-only chunk passes)
        orig_bo_v82 = urllib.request.build_opener
        try:
            class _EmptyChoicesBadOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    return _FakeResp("text/event-stream", [b'data: {"choices": []}\n\ndata: [DONE]\n\n'])

            urllib.request.build_opener = lambda *a, **k: _EmptyChoicesBadOpener()  # type: ignore[assignment]
            try:
                call_deadfall(
                    api_key="dummy",
                    model=TRIAGE_MODEL,
                    messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
                    gateway_url=DEFAULT_GATEWAY_URL,
                    stream=True,
                    quiet=True,
                )
                raise AssertionError("Expected RuntimeError for SSE chunk with choices: [] and no usage")
            except RuntimeError as exc:
                _check("choices" in str(exc).lower(), f"Unexpected RuntimeError for empty SSE choices: {exc}")

            class _UsageOnlyChoicesOkOpener:
                def open(self, req: Any, timeout: int = 120) -> Any:
                    return _FakeResp(
                        "text/event-stream",
                        [
                            b'data: {"choices": [{"delta": {"content": "{\\"findings\\": []}"}}]}\n\n',
                            b'data: {"choices": [], "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}}\n\n',
                            b"data: [DONE]\n\n",
                        ],
                    )

            urllib.request.build_opener = lambda *a, **k: _UsageOnlyChoicesOkOpener()  # type: ignore[assignment]
            ok_txt, _, ok_usage = call_deadfall(
                api_key="dummy",
                model=TRIAGE_MODEL,
                messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
                gateway_url=DEFAULT_GATEWAY_URL,
                stream=True,
                quiet=True,
            )
            _check(ok_txt == '{"findings": []}' and ok_usage.get("total_tokens") == 5, f"Valid usage-only SSE chunk must pass: {ok_txt!r}, {ok_usage!r}")
        finally:
            urllib.request.build_opener = orig_bo_v82

        # Verify standalone NBSP lines before/after fences are rejected symmetrically in BOTH extract_fenced_code and extract_json_object
        for bad_nbsp_code in (
            "\u00a0\n```python\nx = 1\n```",
            "Note:\n\u00a0\n```python\nx = 1\n```",
            "```python\nx = 1\n```\n\u00a0",
        ):
            try:
                extract_fenced_code(bad_nbsp_code, expected_ext=".py")
                raise AssertionError(f"Expected ValueError for NBSP around code fence: {bad_nbsp_code!r}")
            except ValueError:
                pass
        for bad_nbsp_json in (
            "\u00a0\n```json\n{}\n```",
            "Note:\n\u00a0\n```json\n{}\n```",
            "```json\n{}\n```\n\u00a0",
        ):
            try:
                extract_json_object(bad_nbsp_json)
                raise AssertionError(f"Expected JSONDecodeError/ValueError for NBSP around json fence: {bad_nbsp_json!r}")
            except (ValueError, json.JSONDecodeError):
                pass

        # Verify patch mode with unusable --test-cmd fails closed BEFORE API calls even on clean repos
        unusable_repo = tdp / "unusable_cmd_repo"
        unusable_repo.mkdir()
        (unusable_repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
        rc_absent, rep_absent = execute_shield(
            mode="patch",
            repo_root=unusable_repo,
            explicit_files=["ok.py"],
            diff_base=None,
            min_severity="HIGH",
            test_cmd="./definitely_absent_cmd",
            allow_dirty_baseline=True,
            max_files=5,
            max_retries=0,
            apply_patches=False,
            out_dir=tdp / "out_absent_cmd",
            gateway_url=DEFAULT_GATEWAY_URL,
            api_key=None,
            stream=False,
            quiet=True,
        )
        _check(rc_absent == 2 and rep_absent["ok"] is False and rep_absent["baseline_tests_ok"] is False, f"Expected fail-closed on missing --test-cmd: {rc_absent}, {rep_absent}")

        # Verify mid-commit same-bytes inode swap on clean watched file AND post-replace byte edit on patched file both roll back
        race_dir = tdp / "race_v83"
        race_dir.mkdir()
        p_patched = race_dir / "patched.py"
        p_clean = race_dir / "clean.py"
        p_rep = race_dir / "report.json"
        p_patched.write_bytes(b"old\n")
        p_clean.write_bytes(b"clean\n")
        st_p = os.lstat(str(p_patched))
        st_c = os.lstat(str(p_clean))
        orig_os_replace = os.replace
        try:
            swapped_once = [False]

            def _race_inode_replace(src: Any, dst: Any) -> None:
                orig_os_replace(src, dst)
                if Path(dst) == p_patched and not swapped_once[0]:
                    swapped_once[0] = True
                    alt = race_dir / "clean_new_inode.tmp"
                    alt.write_bytes(b"clean\n")
                    orig_os_replace(alt, p_clean)

            os.replace = _race_inode_replace  # type: ignore[assignment]
            try:
                atomic_commit_paths(
                    [(p_patched, "new\n"), (p_rep, "{}\n")],
                    expected_orig_bytes={p_patched: b"old\n", p_clean: b"clean\n"},
                    expected_orig_ident={p_patched: (st_p.st_dev, st_p.st_ino), p_clean: (st_c.st_dev, st_c.st_ino)},
                )
                raise AssertionError("Expected RuntimeError on mid-commit same-bytes inode swap of clean watched file")
            except RuntimeError:
                pass
            _check(p_patched.read_bytes() == b"old\n" and not p_rep.exists(), "Mid-commit clean-file inode swap must roll back patched file and block report")

            st_p2 = os.lstat(str(p_patched))
            st_c2 = os.lstat(str(p_clean))
            mutated_once = [False]

            def _race_patched_bytes_replace(src: Any, dst: Any) -> None:
                orig_os_replace(src, dst)
                if Path(dst) == p_patched and not mutated_once[0]:
                    mutated_once[0] = True
                    p_patched.write_bytes(b"external_edit\n")

            os.replace = _race_patched_bytes_replace  # type: ignore[assignment]
            try:
                atomic_commit_paths(
                    [(p_patched, "new\n"), (p_rep, "{}\n")],
                    expected_orig_bytes={p_patched: b"old\n", p_clean: b"clean\n"},
                    expected_orig_ident={p_patched: (st_p2.st_dev, st_p2.st_ino), p_clean: (st_c2.st_dev, st_c2.st_ino)},
                )
                raise AssertionError("Expected RuntimeError on mid-commit external edit of already-patched file")
            except RuntimeError:
                pass
            _check(p_patched.read_bytes() == b"external_edit\n" and not p_rep.exists(), "Mid-commit external in-place edit of patched file must be preserved while blocking report")

            # Case C: staged removal target deleted externally mid-commit must trigger rollback
            p_patched.write_bytes(b"old\n")
            p_stale = race_dir / "verified.patch"
            p_stale.write_bytes(b"stale diff\n")
            st_p3 = os.lstat(str(p_patched))
            st_c3 = os.lstat(str(p_clean))
            unlinked_once = [False]

            def _race_removal_gone(src: Any, dst: Any) -> None:
                orig_os_replace(src, dst)
                if Path(dst) == p_patched and not unlinked_once[0]:
                    unlinked_once[0] = True
                    p_stale.unlink()

            os.replace = _race_removal_gone  # type: ignore[assignment]
            try:
                atomic_commit_paths(
                    [(p_patched, "new\n"), (p_rep, "{}\n")],
                    expected_orig_bytes={p_patched: b"old\n", p_clean: b"clean\n"},
                    expected_orig_ident={p_patched: (st_p3.st_dev, st_p3.st_ino), p_clean: (st_c3.st_dev, st_c3.st_ino)},
                    remove_paths=[p_stale],
                )
                raise AssertionError("Expected RuntimeError when staged removal target disappears mid-commit")
            except RuntimeError:
                pass
            _check(p_patched.read_bytes() == b"old\n" and not p_rep.exists(), "Mid-commit vanished removal target must roll back patched file and report")

            # Case D: already-published first report edited externally before second report commits must roll back both
            p_rep_md = race_dir / "report.md"
            rep_tampered = [False]

            def _race_report_edit(src: Any, dst: Any) -> None:
                orig_os_replace(src, dst)
                if Path(dst) == p_rep and not rep_tampered[0]:
                    rep_tampered[0] = True
                    p_rep.write_bytes(b'{"tampered": true}\n')

            os.replace = _race_report_edit  # type: ignore[assignment]
            try:
                atomic_commit_paths([(p_rep, '{"ok": true}\n'), (p_rep_md, "# ok\n")])
                raise AssertionError("Expected RuntimeError when first published report is externally modified mid-commit")
            except RuntimeError:
                pass
            _check(p_rep.read_bytes() == b'{"tampered": true}\n' and not p_rep_md.exists(), "Mid-commit external edit of first report must be preserved while blocking second report")
            p_rep.unlink(missing_ok=True)

            # Case E: absent removal target created mid-commit must trigger rollback
            p_abs_patch = race_dir / "absent_verified.patch"
            abs_created = [False]

            def _race_absent_remove(src: Any, dst: Any) -> None:
                orig_os_replace(src, dst)
                if Path(dst) == p_rep and not abs_created[0]:
                    abs_created[0] = True
                    p_abs_patch.write_bytes(b"sneaky stale patch\n")

            os.replace = _race_absent_remove  # type: ignore[assignment]
            try:
                atomic_commit_paths([(p_rep, '{"ok": true}\n'), (p_rep_md, "# ok\n")], remove_paths=[p_abs_patch])
                raise AssertionError("Expected RuntimeError when absent removal target is created mid-commit")
            except RuntimeError:
                pass
            _check(not p_rep.exists() and not p_rep_md.exists(), "Mid-commit creation of absent removal target must roll back reports")
            p_abs_patch.unlink(missing_ok=True)
        finally:
            os.replace = orig_os_replace  # type: ignore[assignment]

        # Verify invalid HTTPS port, malformed hosts, embedded creds, and explicit null finding line are rejected
        for bad_port_url in (
            "https://localhost:invalid/",
            "https://example.com:/v1",
            "https://[::1]:/v1",
            "https://example.com:0/v1",
            "https://example.com:70000/v1",
            "https://example.invalid/\u0080",
            "https://example.invalid/%ZZ",
            "https://example.invalid/%2",
            "https://%zz/v1",
            "https://a..b/v1",
            "https://-bad.test/v1",
            "https://999.999.999.999/v1",
            "https://[::1%25lo]/v1",
            "https://user:pass@deadfall-api.fly.dev/v1",
        ):
            try:
                _validate_gateway_url(bad_port_url)
                raise AssertionError(f"Expected ValueError for invalid port URL: {bad_port_url}")
            except ValueError:
                pass
        try:
            normalize_audit_findings({"findings": [{"id": "F1", "line": None, "severity": "HIGH", "title": "x"}]}, "a.py")
            raise AssertionError("Expected ValueError for explicit null finding line")
        except ValueError:
            pass

        # Verify empty selection with nested missing subdirs under symlinked --out-dir creates ZERO directories in referent
        nested_sym_out = sym_out / "new_v11" / "nested_v11"
        try:
            execute_shield(
                mode="scan",
                repo_root=repo,
                explicit_files=["nonexistent_only.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=nested_sym_out,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected OSError on nested symlinked --out-dir")
        except OSError:
            pass
        _check(not (real_out / "new_v11").exists(), "Symlinked --out-dir must not create nested directories in referent")

        # Collision must fail BEFORE API call or sandbox copy (api_key=None and no network!)
        coll_file = repo / "report.json"
        coll_file.write_text('{"keep": 1}\n', encoding="utf-8")
        try:
            execute_shield(
                mode="patch",
                repo_root=repo,
                explicit_files=["report.json"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=repo,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected early collision ValueError before API/sandbox")
        except ValueError as exc:
            _check("collides with audited source file" in str(exc), f"Unexpected ValueError: {exc}")
        _check(coll_file.read_text(encoding="utf-8") == '{"keep": 1}\n', "Collision file must remain untouched")
        # Explicit symlink alias pointing to an empty report.json must NOT overwrite the referent on empty-selection
        sym_repo = tdp / "sym_empty_coll_repo"
        sym_repo.mkdir()
        (sym_repo / "report.json").write_text("", encoding="utf-8")
        (sym_repo / "input.json").symlink_to(sym_repo / "report.json")
        try:
            execute_shield(
                mode="scan",
                repo_root=sym_repo,
                explicit_files=["input.json"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=sym_repo,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected collision ValueError for explicit symlink to report.json")
        except ValueError as exc:
            _check("collides with audited source file" in str(exc), f"Unexpected ValueError: {exc}")
        _check((sym_repo / "report.json").read_text(encoding="utf-8") == "", "Symlink referent must remain untouched")
        # Explicit directory containing an empty report.json must NOT overwrite it when --out-dir is that directory
        only_dir = sym_repo / "only"
        only_dir.mkdir()
        (only_dir / "report.json").write_text("", encoding="utf-8")
        try:
            execute_shield(
                mode="scan",
                repo_root=sym_repo,
                explicit_files=["only"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=only_dir,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected collision ValueError for explicit directory containing empty report.json")
        except ValueError as exc:
            _check("collides with audited source file" in str(exc), f"Unexpected ValueError: {exc}")
        _check((only_dir / "report.json").read_text(encoding="utf-8") == "", "Skipped child in explicit directory must remain untouched")
        # On case-insensitive filesystems (e.g. macOS APFS), REPORT.JSON must also be caught as colliding with report.json
        coll_upper = repo / "REPORT.JSON"
        if coll_upper.exists() and os.path.samefile(coll_upper, coll_file):
            try:
                execute_shield(
                    mode="patch",
                    repo_root=repo,
                    explicit_files=["REPORT.JSON"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=repo,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key=None,
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected case-insensitive collision ValueError for REPORT.JSON")
            except ValueError as exc:
                _check("collides with audited source file" in str(exc), f"Unexpected ValueError: {exc}")

        # Verify Git-applicable C-quoting for paths containing tabs, quotes, backslashes, or spaces alongside decoy prefixes
        tab_repo = tdp / "tab_patch_repo"
        tab_repo.mkdir()
        (tab_repo / "odd").write_bytes(b"VALUE = 1")
        (tab_repo / "odd\tname.py").write_bytes(b"VALUE = 1")
        tab_diff = make_unified_diff("odd\tname.py", "VALUE = 1", "VALUE = 2\n")
        _check('"a/odd\\tname.py"' in tab_diff and '"b/odd\\tname.py"' in tab_diff, f"Expected Git C-quoted tab path in diff: {tab_diff!r}")
        tab_patch = tdp / "tab.patch"
        tab_patch.write_text(tab_diff, encoding="utf-8")
        git_bin = shutil.which("git")
        if git_bin:
            cp_chk = subprocess.run([git_bin, "apply", "--check", str(tab_patch)], cwd=str(tab_repo), capture_output=True, text=True, check=False)
            _check(cp_chk.returncode == 0, f"git apply --check failed on tab path: {cp_chk.stderr}")
            cp_app = subprocess.run([git_bin, "apply", str(tab_patch)], cwd=str(tab_repo), capture_output=True, text=True, check=False)
            _check(cp_app.returncode == 0, f"git apply failed on tab path: {cp_app.stderr}")
            _check((tab_repo / "odd").read_bytes() == b"VALUE = 1", "Decoy sibling 'odd' must remain untouched")
            _check((tab_repo / "odd\tname.py").read_bytes() == b"VALUE = 2\n", "Target 'odd\\tname.py' must be patched")

        # Non-Git project with existing report.json must NOT be overwritten on missing explicit input
        ng_repo = tdp / "nongit_keep_report"
        ng_repo.mkdir()
        (ng_repo / "report.json").write_text('{"setting":"keep"}\n', encoding="utf-8")
        try:
            execute_shield(
                mode="scan",
                repo_root=ng_repo,
                explicit_files=["absent.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=False,
                out_dir=ng_repo,
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key=None,
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected collision ValueError for existing non-Git project report.json")
        except ValueError as exc:
            _check("collides with audited source file" in str(exc), f"Unexpected ValueError: {exc}")
        _check((ng_repo / "report.json").read_text(encoding="utf-8") == '{"setting":"keep"}\n', "Non-Git project report.json must remain untouched")

        # Quoted empty executable --test-cmd '""' must fail early even with missing explicit input
        rc_qempty, rep_qempty = execute_shield(
            mode="patch",
            repo_root=ng_repo,
            explicit_files=["absent.py"],
            diff_base=None,
            min_severity="HIGH",
            test_cmd='""',
            allow_dirty_baseline=False,
            max_files=5,
            max_retries=0,
            apply_patches=False,
            out_dir=tdp / "out_qempty_cmd",
            gateway_url=DEFAULT_GATEWAY_URL,
            api_key=None,
            stream=False,
            quiet=True,
        )
        _check(
            rc_qempty == 2 and rep_qempty["ok"] is False and rep_qempty["baseline_tests_ok"] is False and "invalid_test_cmd" in str(rep_qempty.get("error", "")),
            f"Quoted empty --test-cmd must fail early: rc={rc_qempty} rep={rep_qempty}",
        )

        # Hardlinked apply targets must be rejected BEFORE any gateway calls or report writes
        hl_repo = tdp / "hardlink_apply_repo"
        hl_repo.mkdir()
        (hl_repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        os.link(hl_repo / "a.py", hl_repo / "b.py")
        hl_out = tdp / "out_hl_apply"
        hl_calls = [0]
        orig_cd_hl = call_deadfall
        def _count_call_deadfall(*a: Any, **k: Any) -> Any:
            hl_calls[0] += 1
            return orig_cd_hl(*a, **k)
        globals()["call_deadfall"] = _count_call_deadfall
        try:
            try:
                execute_shield(
                    mode="patch",
                    repo_root=hl_repo,
                    explicit_files=["a.py", "b.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=True,
                    out_dir=hl_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected Duplicate commit target path ValueError for hardlinked apply targets")
            except ValueError as exc:
                _check("Duplicate commit target path" in str(exc), f"Unexpected hardlink ValueError: {exc}")
            _check(hl_calls[0] == 0, f"Hardlinked apply targets must reject before gateway calls; got {hl_calls[0]}")
            _check(not (hl_out / "report.json").exists(), "Hardlinked apply targets must not write report.json")
            # Single selected hardlinked target whose alias is unselected must also be rejected BEFORE gateway calls
            hl_single_out = tdp / "out_hl_single"
            try:
                execute_shield(
                    mode="patch",
                    repo_root=hl_repo,
                    explicit_files=["a.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=True,
                    out_dir=hl_single_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected hardlink refusal ValueError for single selected hardlinked target")
            except ValueError as exc:
                _check("Refusing to patch hardlinked source file" in str(exc), f"Unexpected single hardlink ValueError: {exc}")
            _check(hl_calls[0] == 0, f"Single hardlinked target must reject before gateway calls; got {hl_calls[0]}")
            _check(not (hl_single_out / "report.json").exists(), "Single hardlinked target must not write report.json")
        finally:
            globals()["call_deadfall"] = orig_cd_hl

        # Separate Git directory (--separate-git-dir) metadata must NOT be overwritten on missing explicit input
        if git_bin:
            sep_wt = tdp / "sep_git_wt"
            sep_gd = tdp / "sep_git_dir"
            sep_wt.mkdir()
            cp_init = subprocess.run(
                [git_bin, "init", f"--separate-git-dir={sep_gd}", str(sep_wt)],
                capture_output=True,
                text=True,
                check=False,
            )
            _check(cp_init.returncode == 0, f"git init --separate-git-dir failed: {cp_init.stderr}")
            (sep_gd / "report.json").write_text('{"git_meta":"keep"}\n', encoding="utf-8")
            try:
                execute_shield(
                    mode="ci",
                    repo_root=sep_wt,
                    explicit_files=["absent.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=sep_gd,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key=None,
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected collision ValueError for --separate-git-dir metadata report.json")
            except ValueError as exc:
                _check("collides with" in str(exc), f"Unexpected separate-git-dir ValueError: {exc}")
            _check((sep_gd / "report.json").read_text(encoding="utf-8") == '{"git_meta":"keep"}\n', "Separate Git directory report.json must remain untouched")
            # GIT_DIR + GIT_WORK_TREE env-configured worktree without any .git entry must also protect metadata dir
            env_wt = tdp / "env_git_wt"
            env_gd = tdp / "env_git_dir"
            env_wt.mkdir()
            cp_env_init = subprocess.run(
                [git_bin, "init", "--bare", str(env_gd)],
                capture_output=True,
                text=True,
                check=False,
            )
            _check(cp_env_init.returncode == 0, f"git init --bare failed: {cp_env_init.stderr}")
            (env_gd / "report.md").write_text("existing metadata marker\n", encoding="utf-8")
            old_git_env = {k: os.environ.get(k) for k in ("GIT_DIR", "GIT_WORK_TREE")}
            os.environ["GIT_DIR"] = str(env_gd)
            os.environ["GIT_WORK_TREE"] = str(env_wt)
            try:
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=env_wt,
                        explicit_files=["missing.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=env_gd,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key=None,
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected collision ValueError for GIT_DIR/GIT_WORK_TREE metadata report.md")
                except ValueError as exc:
                    _check("collides with" in str(exc), f"Unexpected GIT_DIR ValueError: {exc}")
                _check((env_gd / "report.md").read_text(encoding="utf-8") == "existing metadata marker\n", "GIT_DIR metadata report.md must remain untouched")
                _check(not (env_gd / "report.json").exists(), "GIT_DIR metadata must not gain report.json")
            finally:
                for k, v in old_git_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            # GIT_WORK_TREE alone with --repo pointing at the Git dir must also protect metadata dir
            old_wt_only = os.environ.get("GIT_WORK_TREE")
            os.environ["GIT_WORK_TREE"] = str(env_wt)
            try:
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=env_gd,
                        explicit_files=["missing.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=env_gd,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key=None,
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected collision ValueError for GIT_WORK_TREE-only metadata dir")
                except ValueError as exc:
                    _check("collides with" in str(exc), f"Unexpected GIT_WORK_TREE ValueError: {exc}")
                _check((env_gd / "report.md").read_text(encoding="utf-8") == "existing metadata marker\n", "GIT_WORK_TREE metadata report.md must remain untouched")
                _check(not (env_gd / "report.json").exists(), "GIT_WORK_TREE metadata must not gain report.json")
            finally:
                if old_wt_only is None:
                    os.environ.pop("GIT_WORK_TREE", None)
                else:
                    os.environ["GIT_WORK_TREE"] = old_wt_only

        # Symlinked --repo root must fail closed with ELOOP before discovery/API calls/writes
        sym_root_link = tdp / "sym_repo_link"
        sym_root_link.symlink_to(ng_repo)
        try:
            execute_shield(
                mode="patch",
                repo_root=sym_root_link,
                explicit_files=["absent.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=None,
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=0,
                apply_patches=True,
                out_dir=tdp / "out_sym_root",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            raise AssertionError("Expected OSError(ELOOP) for symlinked --repo root")
        except OSError as exc:
            _check(exc.errno == errno.ELOOP, f"Expected ELOOP for symlinked --repo, got {exc}")
        _check(not (tdp / "out_sym_root" / "report.json").exists(), "Symlinked --repo must not write report.json")

        # Python syntax gate must use compile() so uncompilable statements like top-level 'return 1' fail
        syn_bad_ok, syn_bad_msg = validate_file_syntax(Path("app.py"), "return 1\n")
        _check(syn_bad_ok is False and "SyntaxError" in syn_bad_msg, f"Top-level return must fail Python compile syntax gate: {(syn_bad_ok, syn_bad_msg)}")
        syn_good_ok, _ = validate_file_syntax(Path("app.py"), "def f():\n    return 1\n")
        _check(syn_good_ok is True, "Valid Python function must pass compile syntax gate")
        # JSON syntax gate must enforce duplicate-key and unpaired-surrogate rejection identically to strict policy
        jdup_ok, _ = validate_file_syntax(Path("cfg.json"), '{"value":1,"value":2}\n')
        _check(jdup_ok is False, "Duplicate JSON keys must fail validate_file_syntax")
        jsur_ok, _ = validate_file_syntax(Path("cfg.json"), '{"value":"\\ud800"}\n')
        _check(jsur_ok is False, "Unpaired JSON surrogate must fail validate_file_syntax")
        jgood_ok, _ = validate_file_syntax(Path("cfg.json"), '{"value":2}\n')
        _check(jgood_ok is True, "Valid RFC-8259 JSON must pass validate_file_syntax")
        # Dangling --repo symlink must also raise ELOOP via _assert_no_symlink_repo_root before is_dir()
        dangling_link = tdp / "dangling_repo_link"
        dangling_link.symlink_to(tdp / "nonexistent_target_dir")
        try:
            _assert_no_symlink_repo_root(dangling_link)
            raise AssertionError("Expected OSError(ELOOP) for dangling --repo symlink")
        except OSError as exc:
            _check(exc.errno == errno.ELOOP, f"Expected ELOOP for dangling --repo symlink, got {exc}")

        # Rollback on final-check concurrent replacement of an originally-absent destination must preserve external writer's file
        ext_rb_dir = tdp / "ext_rb_preserve"
        ext_rb_dir.mkdir()
        p_first = ext_rb_dir / "first.json"
        p_second = ext_rb_dir / "second.json"
        orig_rep_rb = os.replace
        rep_hits = [0]
        def _inject_post_pub_replace(src: Any, dst: Any, *a: Any, **k: Any) -> Any:
            res = orig_rep_rb(src, dst, *a, **k)
            rep_hits[0] += 1
            if rep_hits[0] == 2:
                ext_tmp = ext_rb_dir / "external_writer.tmp"
                ext_tmp.write_text("EXTERNAL_KEEP\n", encoding="utf-8")
                orig_rep_rb(ext_tmp, p_first)
            return res
        os.replace = _inject_post_pub_replace  # type: ignore[assignment]
        try:
            try:
                atomic_commit_paths([(p_first, "FIRST_TX\n"), (p_second, "SECOND_TX\n")])
                raise AssertionError("Expected RuntimeError on concurrent post-publication replacement")
            except RuntimeError as exc:
                _check("Concurrent replacement detected" in str(exc), f"Unexpected race error: {exc}")
            _check(p_first.is_file() and p_first.read_text(encoding="utf-8") == "EXTERNAL_KEEP\n", "Rollback must preserve independent external replacement at originally-absent destination")
            _check(not p_second.exists(), "Second transaction destination must be rolled back")
        finally:
            os.replace = orig_rep_rb  # type: ignore[assignment]

        # Hardlink added to a SECOND selected file during baseline test must block ALL gateway calls (0 calls, even for file 1)
        bl_hl_repo = tdp / "baseline_hl_repo"
        bl_hl_repo.mkdir()
        (bl_hl_repo / "a.py").write_text("a = 1\n", encoding="utf-8")
        (bl_hl_repo / "b.py").write_text("b = 1\n", encoding="utf-8")
        bl_hl_out = tdp / "out_bl_hl"
        bl_hl_calls = [0]
        orig_cd_bl = call_deadfall
        def _count_cd_bl(*a: Any, **k: Any) -> Any:
            bl_hl_calls[0] += 1
            return orig_cd_bl(*a, **k)
        globals()["call_deadfall"] = _count_cd_bl
        bl_src = str(bl_hl_repo / "b.py")
        bl_dst = str(bl_hl_repo / "late_alias.py")
        link_cmd = f"{shlex.quote(sys.executable)} -c {shlex.quote(f'import os; os.link({bl_src!r}, {bl_dst!r})')}"
        try:
            try:
                execute_shield(
                    mode="patch",
                    repo_root=bl_hl_repo,
                    explicit_files=["a.py", "b.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=link_cmd,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=True,
                    out_dir=bl_hl_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError for hardlink created on second file during baseline test")
            except ValueError as exc:
                _check("Refusing to patch hardlinked source file" in str(exc), f"Unexpected late hardlink error: {exc}")
            _check(bl_hl_calls[0] == 0, f"Late hardlink on 2nd file during baseline must block ALL gateway calls; got {bl_hl_calls[0]}")
        finally:
            globals()["call_deadfall"] = orig_cd_bl

        # Retry feedback must redact BOTH test output AND re-audit findings matching secret patterns before calling gateway
        sec_retry_repo = tdp / "secret_retry_repo"
        sec_retry_repo.mkdir()
        (sec_retry_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        synthetic_tok = "ghp_" + ("A" * 36)
        _check(detect_secret_in_text(synthetic_tok) is not None, "Synthetic token fixture must trigger detect_secret_in_text")
        (sec_retry_repo / "test_sec.py").write_text(
            f"import pathlib, sys\n"
            f"txt = pathlib.Path('app.py').read_text()\n"
            f"if 'x = 2' in txt:\n"
            f"    print('LEAKED=' + {synthetic_tok!r})\n"
            f"    sys.exit(1)\n"
            f"sys.exit(0)\n",
            encoding="utf-8",
        )
        seen_prompts: list[str] = []
        seq_resps = [
            json.dumps({"findings": [{"file": "app.py", "line": 1, "severity": "HIGH", "cwe": "CWE-20", "title": "t", "reason": "r"}]}),
            "```python\nx = 2\n```",
            "```python\nx = 3\n```",
            json.dumps({"findings": [{"file": "app.py", "line": 1, "severity": "HIGH", "cwe": "CWE-20", "title": "reaudit", "recommended_fix": "leak " + synthetic_tok}]}),
            "```python\nx = 4\n```",
            json.dumps({"findings": []}),
        ]
        orig_cd_sr = call_deadfall
        def _fake_cd_sr(_k: str, _m: str, msgs: list[dict[str, str]], **_kw: Any) -> tuple[str, float, dict[str, int]]:
            seen_prompts.append("\n".join(m.get("content", "") for m in msgs))
            return seq_resps.pop(0), 0.01, {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        globals()["call_deadfall"] = _fake_cd_sr
        try:
            rc_sr, rep_sr = execute_shield(
                mode="patch",
                repo_root=sec_retry_repo,
                explicit_files=["app.py"],
                diff_base=None,
                min_severity="HIGH",
                test_cmd=f"{shlex.quote(sys.executable)} test_sec.py",
                allow_dirty_baseline=False,
                max_files=5,
                max_retries=2,
                apply_patches=False,
                out_dir=tdp / "out_sec_retry",
                gateway_url=DEFAULT_GATEWAY_URL,
                api_key="dummy",
                stream=False,
                quiet=True,
            )
            _check(rc_sr == 0 and rep_sr["ok"] is True, f"Secret-redacted retry run must succeed: rc={rc_sr} rep={rep_sr}")
            _check(len(seen_prompts) == 6, f"Expected 6 gateway calls, got {len(seen_prompts)}")
            _check(all(synthetic_tok not in p for p in seen_prompts), "Synthetic secret from failing test output or re-audit finding must never reach gateway prompts")
            _check("redacted: test output matched secret pattern" in seen_prompts[2], "Test retry prompt must carry redacted placeholder")
            _check("redacted:" in seen_prompts[4], "Re-audit retry prompt must carry redacted placeholder")
        finally:
            globals()["call_deadfall"] = orig_cd_sr

        # Secret-pattern match in a selected filename must fail before ANY gateway call
        fn_sec_repo = tdp / "secret_filename_repo"
        fn_sec_repo.mkdir()
        sec_fname = f"mod-{synthetic_tok}.py"
        (fn_sec_repo / sec_fname).write_text("x = 1\n", encoding="utf-8")
        fn_sec_calls = [0]
        orig_cd_fn = call_deadfall
        def _count_cd_fn(*a: Any, **k: Any) -> Any:
            fn_sec_calls[0] += 1
            return orig_cd_fn(*a, **k)
        globals()["call_deadfall"] = _count_cd_fn
        try:
            try:
                execute_shield(
                    mode="scan",
                    repo_root=fn_sec_repo,
                    explicit_files=[sec_fname],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "out_sec_fname",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected RuntimeError blocking filename containing secret pattern")
            except RuntimeError as exc:
                _check("secret_filename_blocked" in str(exc), f"Unexpected secret filename error: {exc}")
            _check(fn_sec_calls[0] == 0, f"Secret filename must block before any gateway call; got {fn_sec_calls[0]}")
        finally:
            globals()["call_deadfall"] = orig_cd_fn

        # Report path hardlinked to a file inside .git/ must be rejected before ANY gateway call
        if git_bin:
            hl_git_repo = tdp / "hl_git_meta_repo"
            hl_git_repo.mkdir()
            cp_hgi = subprocess.run([git_bin, "init", str(hl_git_repo)], capture_output=True, text=True, check=False)
            _check(cp_hgi.returncode == 0, f"git init failed: {cp_hgi.stderr}")
            (hl_git_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            hl_git_out = tdp / "out_hl_git_meta"
            hl_git_out.mkdir()
            os.link(hl_git_repo / ".git" / "HEAD", hl_git_out / "report.json")
            hl_git_calls = [0]
            orig_cd_hg = call_deadfall
            def _count_cd_hg(*a: Any, **k: Any) -> Any:
                hl_git_calls[0] += 1
                return orig_cd_hg(*a, **k)
            globals()["call_deadfall"] = _count_cd_hg
            try:
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=hl_git_repo,
                        explicit_files=["app.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=hl_git_out,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected ValueError blocking report.json hardlinked to .git/HEAD")
                except ValueError as exc:
                    _check("collides with Git metadata file" in str(exc), f"Unexpected git hardlink error: {exc}")
                _check(hl_git_calls[0] == 0, f"Git metadata hardlink must block before gateway calls; got {hl_git_calls[0]}")
                _check(os.path.samefile(hl_git_repo / ".git" / "HEAD", hl_git_out / "report.json"), "Git metadata hardlink must remain unbroken")
            finally:
                globals()["call_deadfall"] = orig_cd_hg

            # Post-baseline ancestor symlink swap must be blocked with ELOOP and 0 gateway calls,
            # and a completed baseline command exiting 124 must be allowed under --allow-dirty-baseline.
            pb_repo = tdp / "pb_anc_repo"
            pb_nested = pb_repo / "nested"
            pb_nested.mkdir(parents=True)
            (pb_nested / "sample.py").write_text("x = 1\n", encoding="utf-8")
            pb_outside = tdp / "pb_outside"
            pb_outside.mkdir()
            (pb_outside / "sample.py").write_text("secret_outside = 42\n", encoding="utf-8")
            pb_out = tdp / "pb_out"
            pb_calls = [0]
            orig_cd_pb = call_deadfall

            def fake_cd_pb(*_a: Any, **_kw: Any) -> tuple[str, float, dict[str, Any]]:
                pb_calls[0] += 1
                return json.dumps({"findings": [], "summary": "clean"}), 0.01, {"total_tokens": 5}

            swap_cmd = (
                f"{shlex.quote(sys.executable)} -c "
                + shlex.quote(
                    "import os, shutil, pathlib; "
                    f"n = pathlib.Path({str(pb_nested)!r}); "
                    f"shutil.rmtree(n); os.symlink({str(pb_outside)!r}, n)"
                )
            )
            globals()["call_deadfall"] = fake_cd_pb
            try:
                try:
                    execute_shield(
                        mode="patch",
                        repo_root=pb_repo,
                        explicit_files=["nested/sample.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=swap_cmd,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=pb_out,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected OSError(ELOOP) when parent dir swapped to symlink during baseline")
                except OSError as exc:
                    _check(exc.errno == errno.ELOOP, f"Expected ELOOP on post-baseline ancestor symlink, got {exc}")
                _check(pb_calls[0] == 0, f"Post-baseline ancestor symlink must stop before gateway calls; got {pb_calls[0]}")

                # Completed baseline command exiting 124 must proceed under --allow-dirty-baseline (not misreported as timeout)
                b124_repo = tdp / "b124_repo"
                b124_repo.mkdir()
                (b124_repo / "app.py").write_text("y = 2\n", encoding="utf-8")
                b124_out = tdp / "b124_out"
                rc_124, rep_124 = execute_shield(
                    mode="patch",
                    repo_root=b124_repo,
                    explicit_files=["app.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=f"{shlex.quote(sys.executable)} -c 'import sys; sys.exit(124)'",
                    allow_dirty_baseline=True,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=b124_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_124 == 0 and rep_124.get("ok") is True and rep_124.get("baseline_tests_ok") is False, f"Exit-124 baseline with --allow-dirty-baseline should proceed cleanly, got rc={rc_124} rep={rep_124}")
                ok_enc, msg_enc = validate_file_syntax(Path("bad_enc.py"), "# coding: ascii\nvalue = 'é'\n")
                _check(ok_enc is False, f"PEP-263 ascii cookie with non-ASCII UTF-8 bytes must fail syntax validation; got {(ok_enc, msg_enc)}")

                # Duplicate explicit alias paths (--files value.py ./value.py) must fail in patch mode before gateway calls or writes
                dup_repo = tdp / "dup_alias_repo"
                dup_repo.mkdir()
                (dup_repo / "value.py").write_text("value = 1\n", encoding="utf-8")
                dup_calls = [0]
                def fake_cd_dup(*_a: Any, **_kw: Any) -> tuple[str, float, dict[str, Any]]:
                    dup_calls[0] += 1
                    return json.dumps({"findings": [], "summary": "clean"}), 0.01, {"total_tokens": 5}
                globals()["call_deadfall"] = fake_cd_dup
                try:
                    execute_shield(
                        mode="patch",
                        repo_root=dup_repo,
                        explicit_files=["value.py", "./value.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=True,
                        out_dir=tdp / "dup_alias_out",
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected ValueError on duplicate explicit patch targets value.py ./value.py")
                except ValueError as exc:
                    _check("Duplicate commit target path" in str(exc), f"Unexpected duplicate alias error: {exc}")
                _check(dup_calls[0] == 0, f"Duplicate explicit patch targets must stop before gateway calls; got {dup_calls[0]}")
                _check((dup_repo / "value.py").read_text(encoding="utf-8") == "value = 1\n", "Duplicate alias source must remain untouched")
            finally:
                globals()["call_deadfall"] = orig_cd_pb

            # v114 regression checks:
            # 1) Reject ambiguous multiple fenced JSON objects in extract_json_object
            for multi_json in (
                '```json\n{"findings": [{"id": 1}]}\n```\n```json\n{"findings": []}\n```',
                '```\n{"a": 1}\n```\n```json\n{"b": 2}\n```',
                '```json\n{"findings": []}\n```\n~~~json\n{"findings": [{"id": 1}]}\n~~~',
                '~~~json\n{"a": 1}\n~~~\n~~~json\n{"b": 2}\n~~~',
                '```json\n{"a": 1}\n```\n```text\n{"b": 2}\n```',
                '```json\n{"a": 1}\n```\n~~~javascript\n{"b": 2}\n~~~',
            ):
                try:
                    extract_json_object(multi_json)
                    raise AssertionError(f"Expected ValueError for multiple fenced JSON objects: {multi_json!r}")
                except ValueError as exc:
                    _check("multiple fenced JSON" in str(exc), f"Unexpected multi-JSON error: {exc}")

            # 2) Reject malformed/duplicate choice index in both JSON and SSE gateway responses
            orig_bo_v114 = urllib.request.build_opener
            try:
                class _HdrsV114(dict):
                    def get_all(self, name: str, failobj: Any = None) -> list[str]:
                        out = [v for k, v in self.items() if k.lower() == name.lower()]
                        return out if out else ([] if failobj is None else failobj)

                class _RespV114:
                    def __init__(self, ctype: str, chunks: list[bytes]) -> None:
                        self.headers = _HdrsV114({"Content-Type": ctype, "X-Deadfall-ZDR": "strict"})
                        self._chunks = list(chunks)
                        self._idx = 0

                    def __enter__(self) -> "_RespV114":
                        return self

                    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
                        return False

                    def read(self, n: int = -1) -> bytes:
                        data = b"".join(self._chunks)
                        self._chunks = []
                        return data

                    def readline(self, n: int = -1) -> bytes:
                        if self._idx >= len(self._chunks):
                            return b""
                        out = self._chunks[self._idx]
                        self._idx += 1
                        return out

                    def __iter__(self) -> Any:
                        return iter(self._chunks)

                for bad_json_payload in (
                    b'{"choices":[{"index":null,"message":{"content":"{}"}}]}',
                    b'{"choices":[{"index":"0","message":{"content":"{}"}}]}',
                    b'{"choices":[{"index":-1,"message":{"content":"{}"}}]}',
                    b'{"choices":[{"index":true,"message":{"content":"{}"}}]}',
                    b'{"choices":[{"index":0,"message":{"content":"{}"}},{"index":0,"message":{"content":"{}"}}]}',
                ):
                    urllib.request.build_opener = lambda *a, _p=bad_json_payload, **k: type(
                        "_O", (), {"open": lambda self, req, timeout=120: _RespV114("application/json", [_p])}
                    )()  # type: ignore[assignment]
                    try:
                        call_deadfall(
                            api_key="dummy",
                            model=TRIAGE_MODEL,
                            messages=[{"role": "user", "content": "hi"}],
                            gateway_url=DEFAULT_GATEWAY_URL,
                            stream=False,
                            quiet=True,
                        )
                        raise AssertionError(f"Expected RuntimeError for bad JSON choice index: {bad_json_payload!r}")
                    except RuntimeError as exc:
                        _check("choice index" in str(exc), f"Unexpected JSON choice index error: {exc}")

                for bad_sse_line in (
                    b'data: {"choices":[{"index":null,"delta":{"content":"x"}}]}\n\n',
                    b'data: {"choices":[{"index":"0","delta":{"content":"x"}}]}\n\n',
                    b'data: {"choices":[{"index":-1,"delta":{"content":"x"}}]}\n\n',
                    b'data: {"choices":[{"index":false,"delta":{"content":"x"}}]}\n\n',
                    b'data: {"choices":[{"index":0,"delta":{"content":"x"}},{"index":0,"delta":{"content":"y"}}]}\n\n',
                ):
                    urllib.request.build_opener = lambda *a, _l=bad_sse_line, **k: type(
                        "_O", (), {"open": lambda self, req, timeout=120: _RespV114("text/event-stream", [_l, b"data: [DONE]\n\n"])}
                    )()  # type: ignore[assignment]
                    try:
                        call_deadfall(
                            api_key="dummy",
                            model=TRIAGE_MODEL,
                            messages=[{"role": "user", "content": "hi"}],
                            gateway_url=DEFAULT_GATEWAY_URL,
                            stream=True,
                            quiet=True,
                        )
                        raise AssertionError(f"Expected RuntimeError for bad SSE choice index: {bad_sse_line!r}")
                    except RuntimeError as exc:
                        _check("choice index" in str(exc), f"Unexpected SSE choice index error: {exc}")
            finally:
                urllib.request.build_opener = orig_bo_v114

            # 3) Fallback rollback re-checks destination right before os.replace (preserves external write + leaves zero temp files)
            rb_v114_dir = tdp / "rb_v114"
            rb_v114_dir.mkdir()
            rb_pub_f = rb_v114_dir / "pub.py"
            rb_rm_f = rb_v114_dir / "rm.py"
            rb_pub_f.write_text("orig_pub = 1\n", encoding="utf-8")
            rb_rm_f.write_text("orig_rm = 1\n", encoding="utf-8")
            orig_os_replace_v114 = os.replace
            orig_os_fchmod_v114 = os.fchmod
            orig_os_link_v114 = os.link
            try:
                # Force fallback rollback (no backup hardlink) and fail after publishing pub.py + unlinking rm.py
                def _fail_link_v114(src: Any, dst: Any, *a: Any, **kw: Any) -> Any:
                    raise OSError(errno.EXDEV, "cross-device simulated")

                phase_v114 = {"rb_active": False, "injected_rm": False, "injected_pub": False}

                def _hook_fchmod_v114(fd: int, mode: int) -> None:
                    orig_os_fchmod_v114(fd, mode)
                    if phase_v114["rb_active"]:
                        if not phase_v114["injected_rm"] and not os.path.lexists(str(rb_rm_f)):
                            rb_rm_f.write_text("external_recreated_rm = 9\n", encoding="utf-8")
                            phase_v114["injected_rm"] = True
                        elif phase_v114["injected_rm"] and not phase_v114["injected_pub"]:
                            tmp_ext = rb_v114_dir / ".ext_pub_swap"
                            tmp_ext.write_text("external_replaced_pub = 9\n", encoding="utf-8")
                            orig_os_replace_v114(tmp_ext, rb_pub_f)
                            phase_v114["injected_pub"] = True

                # Trigger rollback via a 2nd removal file that fails unlink after rm_f is unlinked
                rb_rm2_f = rb_v114_dir / "rm2.py"
                rb_rm2_f.write_text("orig_rm2 = 1\n", encoding="utf-8")
                orig_path_unlink_v114 = Path.unlink

                def _hook_unlink_v114(self_p: Path, missing_ok: bool = False) -> None:
                    if self_p == rb_rm2_f and not phase_v114["rb_active"]:
                        phase_v114["rb_active"] = True
                        raise OSError(errno.EIO, "simulated mid-commit unlink failure")
                    return orig_path_unlink_v114(self_p, missing_ok=missing_ok)

                os.link = _fail_link_v114  # type: ignore[assignment]
                os.fchmod = _hook_fchmod_v114  # type: ignore[assignment]
                Path.unlink = _hook_unlink_v114  # type: ignore[assignment]
                try:
                    atomic_commit_paths([(rb_pub_f, "new_pub = 2\n")], remove_paths=[rb_rm_f, rb_rm2_f])
                    raise AssertionError("Expected simulated rollback error")
                except OSError:
                    pass
                finally:
                    Path.unlink = orig_path_unlink_v114  # type: ignore[assignment]
                _check(phase_v114["injected_rm"] and phase_v114["injected_pub"], "Expected both fallback rollback hooks to run")
                _check(rb_rm_f.read_text(encoding="utf-8") == "external_recreated_rm = 9\n", "Removal fallback rollback clobbered external recreated file")
                _check(rb_pub_f.read_text(encoding="utf-8") == "external_replaced_pub = 9\n", "Published fallback rollback clobbered external replacement")
                leftover_rb = [p.name for p in rb_v114_dir.iterdir() if p.name.startswith(".dfshield_")]
                _check(not leftover_rb, f"Fallback rollback left temp files behind: {leftover_rb}")
            finally:
                os.link = orig_os_link_v114  # type: ignore[assignment]
                os.fchmod = orig_os_fchmod_v114  # type: ignore[assignment]
                os.replace = orig_os_replace_v114  # type: ignore[assignment]

            # v115 regression check: in-place concurrent edit (same inode, changed bytes) on both existing AND newly created published files is preserved by rollback
            ip_v115_dir = tdp / "inplace_rb_v115"
            ip_v115_dir.mkdir()
            ip_exist = ip_v115_dir / "exist.py"
            ip_exist.write_text("original\n", encoding="utf-8")
            ip_new = ip_v115_dir / "created.py"
            ip_fail_tgt = ip_v115_dir / "second.py"
            orig_os_replace_v115 = os.replace
            try:
                def _hook_inplace_v115(src: Any, dst: Any) -> None:
                    if Path(dst) == ip_fail_tgt:
                        with open(ip_exist, "r+b") as ef:
                            ef.seek(0)
                            ef.write(b"concurrent_inplace_exist\n")
                            ef.truncate()
                        with open(ip_new, "r+b") as nf:
                            nf.seek(0)
                            nf.write(b"concurrent_inplace_new\n")
                            nf.truncate()
                        raise OSError(errno.EIO, "simulated second-file failure after in-place concurrent edit")
                    orig_os_replace_v115(src, dst)

                os.replace = _hook_inplace_v115  # type: ignore[assignment]
                try:
                    atomic_commit_paths(
                        [(ip_exist, "published_exist\n"), (ip_new, "published_new\n"), (ip_fail_tgt, "second\n")]
                    )
                    raise AssertionError("Expected simulated rollback failure")
                except OSError:
                    pass
                finally:
                    os.replace = orig_os_replace_v115  # type: ignore[assignment]
                _check(ip_exist.read_text(encoding="utf-8") == "concurrent_inplace_exist\n", "Rollback clobbered in-place edit on existing file")
                _check(ip_new.read_text(encoding="utf-8") == "concurrent_inplace_new\n", "Rollback deleted in-place edited newly created file")
                _check(not [p.name for p in ip_v115_dir.iterdir() if p.name.startswith(".dfshield_")], "In-place rollback left temp/backup files")
            finally:
                os.replace = orig_os_replace_v115  # type: ignore[assignment]

            # v117 regression checks:
            # 1) Nested separate-git-dir repo metadata must be protected from --out-dir writes even on empty selection
            sep_outer = tdp / "sep_outer_v117"
            sep_nested = sep_outer / "subrepo"
            sep_ext_git = tdp / "sep_external_gitdir_v117"
            sep_nested.mkdir(parents=True)
            sep_ext_git.mkdir()
            (sep_ext_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (sep_ext_git / "objects").mkdir()
            (sep_ext_git / "refs").mkdir()
            (sep_nested / ".git").write_text(f"gitdir: {sep_ext_git}\n", encoding="utf-8")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=sep_ext_git,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into nested repo separate-git-dir")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected separate-git-dir error: {exc}")
            _check(not (sep_ext_git / "report.json").exists(), "Nested separate-git-dir must never receive report.json")

            # 1a) Separate-git-dir whose basename ends with a literal trailing space must also be protected
            sep_ext_space = tdp / "sep_external_gitdir_v119 "
            sep_ext_space.mkdir()
            (sep_ext_space / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (sep_ext_space / "objects").mkdir()
            (sep_ext_space / "refs").mkdir()
            sep_nested_sp = sep_outer / "subrepo_space"
            sep_nested_sp.mkdir()
            (sep_nested_sp / ".git").write_text(f"gitdir: {sep_ext_space}\n", encoding="utf-8")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=sep_ext_space,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into trailing-space separate-git-dir")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected trailing-space separate-git-dir error: {exc}")
            _check(not (sep_ext_space / "report.json").exists(), "Trailing-space separate-git-dir must never receive report.json")

            # 1b) Nested linked worktree -> commondir -> objects/info/alternates -> transitive alternate must also be protected
            wt_common = tdp / "wt_common_v118"
            wt_alt = tdp / "wt_alt_objects_v118"
            wt_alt2 = tdp / "wt_alt2_objects_v118"
            wt_per = wt_common / "worktrees" / "subwt"
            (wt_common / "objects" / "info").mkdir(parents=True)
            (wt_common / "refs").mkdir(parents=True)
            (wt_common / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (wt_alt / "info").mkdir(parents=True)
            wt_alt2.mkdir(parents=True)
            (wt_common / "objects" / "info" / "alternates").write_text(f"{wt_alt}\n", encoding="utf-8")
            (wt_alt / "info" / "alternates").write_text(f"{wt_alt2}\n", encoding="utf-8")
            wt_per.mkdir(parents=True)
            (wt_per / "commondir").write_text("../..\n", encoding="utf-8")
            wt_nested = sep_outer / "linked_wt"
            wt_nested.mkdir()
            (wt_nested / ".git").write_text(f"gitdir: {wt_per}\n", encoding="utf-8")
            for blocked_alt in (wt_alt, wt_alt2):
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=sep_outer,
                        explicit_files=None,
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=blocked_alt,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError(f"Expected ValueError blocking --out-dir into nested worktree alternate {blocked_alt}")
                except ValueError as exc:
                    _check("collides" in str(exc).lower(), f"Unexpected nested worktree alternate error: {exc}")
                _check(not (blocked_alt / "report.json").exists(), f"Nested worktree alternate must never receive report.json: {blocked_alt}")

            # 1c) Symlinked objects/info/alternates in a nested repo must also be followed and protected
            sym_alt_store = tdp / "sym_alt_store_v120" / "objects"
            sym_alt_store.mkdir(parents=True)
            sym_alt_list = tdp / "sym_alt_list_v120.txt"
            sym_alt_list.write_text(f"{sym_alt_store}\n", encoding="utf-8")
            sym_nested_git = sep_outer / "sym_nested_repo" / ".git"
            (sym_nested_git / "objects" / "info").mkdir(parents=True)
            (sym_nested_git / "refs").mkdir(parents=True)
            (sym_nested_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            os.symlink(str(sym_alt_list), str(sym_nested_git / "objects" / "info" / "alternates"))
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=sym_alt_store / "probe",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into symlinked nested alternates store")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected symlinked alternates error: {exc}")
            _check(not (sym_alt_store / "probe" / "report.json").exists(), "Symlinked nested alternates store must never receive report.json")

            # 1d) Separate-git-dir containing an embedded newline must also be protected (matching Git read_gitfile_gently)
            nl_git_dir = tdp / "line\nbreak_v121.git"
            (nl_git_dir / "objects").mkdir(parents=True)
            (nl_git_dir / "refs").mkdir(parents=True)
            (nl_git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            nl_nested = sep_outer / "nl_nested_repo"
            nl_nested.mkdir()
            (nl_nested / ".git").write_bytes(b"gitdir: " + os.fsencode(str(nl_git_dir)) + b"\n\n")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=nl_git_dir,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into embedded-newline separate-git-dir")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected newline separate-git-dir error: {exc}")
            _check(not (nl_git_dir / "report.json").exists(), "Embedded-newline separate-git-dir must never receive report.json")

            # 1e) External timestamp-only edit (os.utime) completed before rollback must be preserved on both existing & newly created files
            ut_dir = tdp / "utime_rb_v121"
            ut_dir.mkdir()
            ut_exist = ut_dir / "exist.py"
            ut_exist.write_text("old_ut\n", encoding="utf-8")
            ut_new = ut_dir / "new.py"
            ut_fail = ut_dir / "fail.py"
            orig_os_replace_v121 = os.replace
            try:
                def _hook_ut_v121(src: Any, dst: Any) -> None:
                    if Path(dst) == ut_fail:
                        st_e = os.lstat(str(ut_exist))
                        st_n = os.lstat(str(ut_new))
                        os.utime(str(ut_exist), ns=(st_e.st_atime_ns, st_e.st_mtime_ns + 5_000_000_000))
                        os.utime(str(ut_new), ns=(st_n.st_atime_ns, st_n.st_mtime_ns + 5_000_000_000))
                        raise OSError(errno.EIO, "simulated rollback after utime")
                    orig_os_replace_v121(src, dst)

                os.replace = _hook_ut_v121  # type: ignore[assignment]
                try:
                    atomic_commit_paths([(ut_exist, "pub_ut\n"), (ut_new, "pub_new_ut\n"), (ut_fail, "fail\n")])
                    raise AssertionError("Expected simulated rollback failure")
                except OSError:
                    pass
                finally:
                    os.replace = orig_os_replace_v121  # type: ignore[assignment]
                _check(ut_exist.read_text(encoding="utf-8") == "pub_ut\n", "Rollback clobbered existing file after external utime")
                _check(ut_new.exists() and ut_new.read_text(encoding="utf-8") == "pub_new_ut\n", "Rollback deleted newly created file after external utime")
                _check(not [p.name for p in ut_dir.iterdir() if p.name.startswith(".dfshield_")], "utime rollback left temp files")
            finally:
                os.replace = orig_os_replace_v121  # type: ignore[assignment]

            # v122/v130 regression checks:
            # 1) .env* directories are pruned without entering during default AND explicit directory discovery
            _check(is_excluded_relpath(".env.local/sample.py")[0], ".env.local/sample.py must be excluded at discovery")
            env_prune_repo = tdp / "env_prune_v129"
            (env_prune_repo / ".env.local").mkdir(parents=True)
            (env_prune_repo / ".env.local" / "secret_sample.py").write_text("x = 1\n", encoding="utf-8")
            (env_prune_repo / "src" / ".env.private").mkdir(parents=True)
            (env_prune_repo / "src" / ".env.private" / "child.py").write_text("k = 1\n", encoding="utf-8")
            (env_prune_repo / "src" / "visible.py").write_text("v = 1\n", encoding="utf-8")
            (env_prune_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            ep_files, ep_skipped = discover_target_files(env_prune_repo, explicit_files=None, diff_base=None, max_files=10)
            _check(sorted(f.name for f in ep_files) == ["app.py", "visible.py"], f"Expected app.py+visible.py, got {ep_files}")
            _check(not any(".env." in str(sk.get("file", "")) for sk in ep_skipped), f"Default discovery must prune .env* without exposing children: {ep_skipped}")
            ex_src_files, ex_src_skipped = discover_target_files(env_prune_repo, explicit_files=["src"], diff_base=None, max_files=10)
            _check([f.name for f in ex_src_files] == ["visible.py"], f"Explicit src scan expected [visible.py], got {ex_src_files}")
            _check(not any("child.py" in str(sk.get("file", "")) for sk in ex_src_skipped), f"Explicit src scan must not enter/expose .env.private children: {ex_src_skipped}")
            ex_env_files, ex_env_skipped = discover_target_files(env_prune_repo, explicit_files=["src/.env.private"], diff_base=None, max_files=10)
            _check(ex_env_files == [], f"Explicit .env.private scan expected [], got {ex_env_files}")
            _check(not any("child.py" in str(sk.get("file", "")) for sk in ex_env_skipped), f"Explicit .env.private scan must skip dir without entering children: {ex_env_skipped}")

            # v130/v138: CommonMark spaced & multiword info strings (`~~~ json example`, ``` json meta, `~~~ python title=a.py`) & 127.0.0.0/8 loopback HTTP
            _check(extract_json_object("~~~ json\n{\"ok\": true}\n~~~") == {"ok": True}, "CommonMark spaced tilde json fence must be accepted")
            _check(extract_json_object("~~~ json example\n{\"ok\": 3}\n~~~") == {"ok": 3}, "CommonMark multiword tilde json fence must be accepted")
            _check(extract_json_object("``` json example\n{\"ok\": 4}\n```") == {"ok": 4}, "CommonMark multiword backtick json fence must be accepted")
            _check(extract_json_object("``` json\n{\"ok\": 2}\n```") == {"ok": 2}, "CommonMark spaced backtick json fence must be accepted")
            _check(extract_fenced_code("~~~ python title=app.py\nx = 1\n~~~", expected_ext=".py") == "x = 1\n", "CommonMark multiword tilde python fence must be accepted")
            old_allow_http_v130 = os.environ.get("DEADFALL_SHIELD_ALLOW_INSECURE_HTTP")
            try:
                os.environ["DEADFALL_SHIELD_ALLOW_INSECURE_HTTP"] = "1"
                _validate_gateway_url("http://127.0.0.2:8888/v1/chat/completions")
                _validate_gateway_url("http://localhost.:8888/v1/chat/completions")
                _validate_gateway_url("http://[::1]:8888/v1/chat/completions")
                try:
                    _validate_gateway_url("http://192.168.1.5:8888/v1/chat/completions")
                    raise AssertionError("Non-loopback HTTP IP must be rejected")
                except ValueError:
                    pass
            finally:
                if old_allow_http_v130 is None:
                    os.environ.pop("DEADFALL_SHIELD_ALLOW_INSECURE_HTTP", None)
                else:
                    os.environ["DEADFALL_SHIELD_ALLOW_INSECURE_HTTP"] = old_allow_http_v130

            # v131: Choice 1 finish_reason='length' must NOT veto complete choice 0 in JSON or SSE,
            # and end-to-end scan (default + explicit '.') must never scandir excluded .env* dirs.
            orig_bo_v131 = urllib.request.build_opener
            try:
                c1_len_json = json.dumps({
                    "choices": [
                        {"index": 1, "finish_reason": "length", "message": {"content": "discarded"}},
                        {"index": 0, "finish_reason": "stop", "message": {"content": "wanted"}},
                    ]
                }).encode("utf-8")
                urllib.request.build_opener = lambda *a, _b=c1_len_json, **k: type(
                    "_O", (), {"open": lambda self, req, timeout=120: _RespV114("application/json", [_b])}
                )()  # type: ignore[assignment]
                j_txt_v131, _, _ = call_deadfall(
                    api_key="dummy", model=TRIAGE_MODEL, messages=[{"role": "user", "content": "hi"}],
                    gateway_url=DEFAULT_GATEWAY_URL, stream=False, quiet=True,
                )
                _check(j_txt_v131 == "wanted", f"Choice 1 length must not veto choice 0 JSON: {j_txt_v131!r}")

                c1_len_sse = [
                    b'data: {"choices":[{"index":0,"delta":{"content":"wan"}},{"index":1,"finish_reason":"length","delta":{"content":"x"}}]}\n\n',
                    b'data: {"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"ted"}}]}\n\n',
                    b"data: [DONE]\n\n",
                ]
                urllib.request.build_opener = lambda *a, _ls=c1_len_sse, **k: type(
                    "_O", (), {"open": lambda self, req, timeout=120: _RespV114("text/event-stream", _ls)}
                )()  # type: ignore[assignment]
                s_txt_v131, _, _ = call_deadfall(
                    api_key="dummy", model=TRIAGE_MODEL, messages=[{"role": "user", "content": "hi"}],
                    gateway_url=DEFAULT_GATEWAY_URL, stream=True, quiet=True,
                )
                _check(s_txt_v131 == "wanted", f"Choice 1 length must not veto choice 0 SSE: {s_txt_v131!r}")

                # v132: Mixed unindexed + indexed choices must be rejected in BOTH JSON and SSE
                mixed_idx_json = json.dumps({
                    "choices": [
                        {"message": {"content": "unindexed"}},
                        {"index": 1, "message": {"content": "one"}},
                    ]
                }).encode("utf-8")
                urllib.request.build_opener = lambda *a, _b=mixed_idx_json, **k: type(
                    "_O", (), {"open": lambda self, req, timeout=120: _RespV114("application/json", [_b])}
                )()  # type: ignore[assignment]
                try:
                    call_deadfall(
                        api_key="dummy", model=TRIAGE_MODEL, messages=[{"role": "user", "content": "hi"}],
                        gateway_url=DEFAULT_GATEWAY_URL, stream=False, quiet=True,
                    )
                    raise AssertionError("Mixed unindexed+indexed JSON choices must be rejected")
                except RuntimeError:
                    pass

                for bad_sse_v132 in (
                    [b'data: {"choices":[{"delta":{"content":"x"}},{"index":1,"delta":{"content":"y"}}]}\n\n', b"data: [DONE]\n\n"],
                    [b'data: {"choices":[{"index":1,"delta":{"content":"y"}}]}\n\n', b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n', b"data: [DONE]\n\n"],
                    [b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n', b'data: {"choices":[{"index":1,"delta":{"content":"y"}}]}\n\n', b"data: [DONE]\n\n"],
                ):
                    urllib.request.build_opener = lambda *a, _ls=bad_sse_v132, **k: type(
                        "_O", (), {"open": lambda self, req, timeout=120: _RespV114("text/event-stream", _ls)}
                    )()  # type: ignore[assignment]
                    try:
                        call_deadfall(
                            api_key="dummy", model=TRIAGE_MODEL, messages=[{"role": "user", "content": "hi"}],
                            gateway_url=DEFAULT_GATEWAY_URL, stream=True, quiet=True,
                        )
                        raise AssertionError(f"Mixed unindexed+indexed SSE choices must be rejected: {bad_sse_v132}")
                    except RuntimeError:
                        pass
            finally:
                urllib.request.build_opener = orig_bo_v131  # type: ignore[assignment]

            # v135: Explicit-directory discovery (`--files .`) must skip `.git` pointer files (e.g. --separate-git-dir/worktree)
            sep_disc_git_v135 = tdp / "sep_disc_git_v135"
            sep_disc_work_v135 = tdp / "sep_disc_work_v135"
            subprocess.run(["git", "init", "-q", "--separate-git-dir", str(sep_disc_git_v135), str(sep_disc_work_v135)], check=True)
            (sep_disc_work_v135 / "visible.py").write_text("x = 1\n", encoding="utf-8")
            sd_files_v135, sd_skipped_v135 = discover_target_files(sep_disc_work_v135, explicit_files=["."], diff_base=None, max_files=10)
            _check([f.name for f in sd_files_v135] == ["visible.py"], f"Explicit '.' in separate-git-dir repo must select only visible.py, got {sd_files_v135}")
            _check(any(sk.get("file") == ".git" for sk in sd_skipped_v135), f"Expected .git pointer to be skipped cleanly, got {sd_skipped_v135}")

            # v132/v133: Real Git repos with BOTH untracked AND tracked .env.local/child.py must neither scandir nor lstat .env.local children
            git_env_repo_v132 = tdp / "git_env_prune_v132"
            (git_env_repo_v132 / ".env.local").mkdir(parents=True)
            (git_env_repo_v132 / ".env.local" / "child.py").write_text("s = 1\n", encoding="utf-8")
            (git_env_repo_v132 / "visible.py").write_text("v = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(git_env_repo_v132)], check=True)
            git_tracked_env_v133 = tdp / "git_tracked_env_v133"
            (git_tracked_env_v133 / ".env.local").mkdir(parents=True)
            (git_tracked_env_v133 / ".env.local" / "child.py").write_text("s = 2\n", encoding="utf-8")
            (git_tracked_env_v133 / ".env.local" / "untracked_child.py").write_text("u = 3\n", encoding="utf-8")
            (git_tracked_env_v133 / ".env-cache").mkdir(parents=True)
            (git_tracked_env_v133 / ".env-cache" / "omitted.txt").write_text("secret\n", encoding="utf-8")
            (git_tracked_env_v133 / "build").mkdir(parents=True)
            (git_tracked_env_v133 / "build" / "note.txt").write_text("build note\n", encoding="utf-8")
            (git_tracked_env_v133 / "visible.py").write_text("v = 2\n", encoding="utf-8")
            os.symlink(".env.local/child.py", str(git_tracked_env_v133 / "sym_tracked.py"))
            os.symlink(".env.local/untracked_child.py", str(git_tracked_env_v133 / "sym_untracked.py"))
            os.symlink("sym_tracked.py", str(git_tracked_env_v133 / "sym_hop2.py"))
            os.symlink(".env-cache/omitted.txt", str(git_tracked_env_v133 / "shortcut"))
            os.symlink("BUILD/note.txt", str(git_tracked_env_v133 / "sym_build_case"))
            subprocess.run(["git", "init", "-q", str(git_tracked_env_v133)], check=True)
            subprocess.run(["git", "-C", str(git_tracked_env_v133), "add", ".env.local/child.py", "build/note.txt", "shortcut", "sym_build_case", "visible.py"], check=True)
            subprocess.run(
                ["git", "-C", str(git_tracked_env_v133), "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init"],
                check=True,
            )

            # v136: Valid worktree with a symlinked .git directory must NOT crash patch mode on tuple in git_meta_files
            sym_git_real_v136 = tdp / "sym_git_real_v136"
            sym_git_wt_v136 = tdp / "sym_git_wt_v136"
            sym_git_wt_v136.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", "--bare", str(sym_git_real_v136)], check=True)
            subprocess.run(["git", "--git-dir", str(sym_git_real_v136), "config", "core.bare", "false"], check=True)
            os.symlink(str(sym_git_real_v136), str(sym_git_wt_v136 / ".git"))
            (sym_git_wt_v136 / "example.py").write_text("x = 1\n", encoding="utf-8")
            orig_scandir_v131 = os.scandir
            orig_lstat_v132 = os.lstat
            orig_stat_v140 = os.stat
            orig_call_v131 = call_deadfall
            scanned_dirs_v131: list[str] = []
            lstated_paths_v132: list[str] = []
            stated_paths_v140: list[str] = []
            try:
                def _watch_scandir_v131(p="."):
                    if not isinstance(p, int):
                        scanned_dirs_v131.append(os.fsdecode(p))
                    return orig_scandir_v131(p)
                def _watch_lstat_v132(p, *a, **k):
                    if not isinstance(p, int):
                        lstated_paths_v132.append(os.fsdecode(p))
                    return orig_lstat_v132(p, *a, **k)
                def _watch_stat_v140(p, *a, **k):
                    if not isinstance(p, int) and k.get("follow_symlinks", True):
                        stated_paths_v140.append(os.fsdecode(p))
                    return orig_stat_v140(p, *a, **k)
                os.scandir = _watch_scandir_v131  # type: ignore[assignment]
                os.lstat = _watch_lstat_v132  # type: ignore[assignment]
                os.stat = _watch_stat_v140  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **k: ('{"summary":"clean","findings":[]}', 0.01, {})
                for target_repo_v132, mode_files_v131, out_tag_v131 in [
                    (env_prune_repo, None, "scan_def_v131"),
                    (env_prune_repo, ["."], "scan_dot_v131"),
                    (git_env_repo_v132, None, "scan_git_def_v132"),
                    (git_env_repo_v132, ["."], "scan_git_dot_v132"),
                    (git_tracked_env_v133, None, "scan_git_tracked_def_v133"),
                    (git_tracked_env_v133, ["."], "scan_git_tracked_dot_v133"),
                ]:
                    scanned_dirs_v131.clear()
                    lstated_paths_v132.clear()
                    stated_paths_v140.clear()
                    rc_v131, _rep_v131 = execute_shield(
                        mode="scan",
                        repo_root=target_repo_v132,
                        explicit_files=mode_files_v131,
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=10,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=tdp / out_tag_v131,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    _check(rc_v131 == 0, f"Expected rc=0 for {out_tag_v131}, got {rc_v131}")
                    _check(not any(".env." in sd or ".env-" in sd for sd in scanned_dirs_v131), f"End-to-end {out_tag_v131} entered excluded .env* dir: {scanned_dirs_v131}")
                    _check(not any("child.py" in lp or "secret_sample.py" in lp or "omitted.txt" in lp or "note.txt" in lp for lp in lstated_paths_v132), f"End-to-end {out_tag_v131} lstat'd excluded dir child: {lstated_paths_v132}")
                    _check(not any(tok in sp for sp in stated_paths_v140 for tok in ("sym_build_case", "sym_tracked.py", "sym_untracked.py", "sym_hop2.py", "shortcut", "child.py", "omitted.txt", "note.txt")), f"End-to-end {out_tag_v131} follow-stat'd excluded symlink/child: {stated_paths_v140}")
                (git_tracked_env_v133 / "build" / "note.txt").write_text("modified build note\n", encoding="utf-8")
                lstated_paths_v132.clear()
                scanned_dirs_v131.clear()
                os.chmod(git_tracked_env_v133 / "build", 0o000)
                try:
                    rc_diff_v138, rep_diff_v138 = execute_shield(
                        mode="ci",
                        repo_root=git_tracked_env_v133,
                        explicit_files=None,
                        diff_base="HEAD",
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=10,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=tdp / "ci_diff_excl_v138",
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                finally:
                    os.chmod(git_tracked_env_v133 / "build", 0o700)
                _check(rc_diff_v138 == 0, f"CI diff with only excluded build/note.txt modified must exit 0, got {rc_diff_v138}")
                _check(not any("note.txt" in lp for lp in lstated_paths_v132), f"CI diff discovery must not lstat excluded build/note.txt: {lstated_paths_v132}")
                _check(not any("note.txt" in str(sk.get("file", "")) for sk in rep_diff_v138.get("files_skipped", [])), f"CI diff must prune build/ without disclosing children: {rep_diff_v138.get('files_skipped')}")

                # v141: (1) Tracked dir replaced by symlink docs -> BUILD; (2) --repo project/ inside enclosing Git worktree with ../BUILD/child.txt
                dirsym_repo_v141 = tdp / "dirsym_v141"
                (dirsym_repo_v141 / "docs").mkdir(parents=True)
                (dirsym_repo_v141 / "docs" / "notes.txt").write_text("hi\n", encoding="utf-8")
                (dirsym_repo_v141 / "BUILD").mkdir(parents=True)
                (dirsym_repo_v141 / "BUILD" / "notes.txt").write_text("secret build\n", encoding="utf-8")
                (dirsym_repo_v141 / "BUILD" / "subchild.txt").write_text("secret sub\n", encoding="utf-8")
                (dirsym_repo_v141 / "project").mkdir(parents=True)
                (dirsym_repo_v141 / "project" / "app.py").write_text("x = 1\n", encoding="utf-8")
                subprocess.run(["git", "init", "-q", str(dirsym_repo_v141)], check=True)
                subprocess.run(["git", "-C", str(dirsym_repo_v141), "add", "docs/notes.txt", "project/app.py"], check=True)
                subprocess.run(
                    ["git", "-C", str(dirsym_repo_v141), "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init"],
                    check=True,
                )
                shutil.rmtree(dirsym_repo_v141 / "docs")
                os.symlink("BUILD", str(dirsym_repo_v141 / "docs"))
                os.symlink("../BUILD/subchild.txt", str(dirsym_repo_v141 / "project" / "link_parent_build.txt"))
                # v142: Ordinary dir with symlink HEAD -> BUILD/ignored.txt must never follow-stat BUILD/ignored.txt,
                # and discovery must never call DirEntry.is_dir(follow_symlinks=True) on symlinks to .EnV.fixture/child.py
                head_sym_dir_v142 = tdp / "head_sym_ordinary_v142"
                (head_sym_dir_v142 / "BUILD").mkdir(parents=True)
                (head_sym_dir_v142 / "BUILD" / "ignored.txt").write_text("ign\n", encoding="utf-8")
                (head_sym_dir_v142 / ".EnV.fixture").mkdir(parents=True)
                (head_sym_dir_v142 / ".EnV.fixture" / "child.py").write_text("c = 1\n", encoding="utf-8")
                (head_sym_dir_v142 / "ok.py").write_text("k = 1\n", encoding="utf-8")
                os.symlink("BUILD/ignored.txt", str(head_sym_dir_v142 / "HEAD"))
                os.symlink(".EnV.fixture/child.py", str(head_sym_dir_v142 / "alias_env"))
                for v142_files, v142_tag in [(None, "v142_head_def"), (["."], "v142_head_dot")]:
                    lstated_paths_v132.clear()
                    stated_paths_v140.clear()
                    rc_v142, rep_v142 = execute_shield(
                        mode="scan",
                        repo_root=head_sym_dir_v142,
                        explicit_files=v142_files,
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=10,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=tdp / v142_tag,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    _check(rc_v142 == 0, f"{v142_tag} expected rc=0, got {rc_v142}")
                    _check([f["file"] for f in rep_v142["files_audited"]] == ["ok.py"], f"{v142_tag} expected only ok.py, got {rep_v142['files_audited']}")
                    _check(not any("ignored.txt" in p or "child.py" in p or p.endswith("/HEAD") for p in stated_paths_v140), f"{v142_tag} follow-stat'd HEAD/excluded child: {stated_paths_v140}")
                    _check(not any("ignored.txt" in p or "child.py" in p for p in lstated_paths_v132), f"{v142_tag} lstat'd excluded child: {lstated_paths_v132}")

                # v143: Nested bare repo with symlinked `objects` directory -> external store with `alternates` must still be protected!
                symobj_outer_v143 = tdp / "symobj_outer_v143"
                symobj_store_v143 = tdp / "symobj_store_v143" / "objects"
                symobj_alt_v143 = tdp / "symobj_alt_v143" / "objects"
                (symobj_store_v143 / "info").mkdir(parents=True)
                symobj_alt_v143.mkdir(parents=True)
                (symobj_store_v143 / "info" / "alternates").write_text(f"{symobj_alt_v143}\n", encoding="utf-8")
                subprocess.run(["git", "init", "-q", str(symobj_outer_v143)], check=True)
                (symobj_outer_v143 / "app.py").write_text("x = 1\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(symobj_outer_v143), "add", "app.py"], check=True)
                subprocess.run(
                    ["git", "-C", str(symobj_outer_v143), "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-q", "-m", "init"],
                    check=True,
                )
                cache_bare_v143 = symobj_outer_v143 / "cache.git"
                subprocess.run(["git", "init", "-q", "--bare", str(cache_bare_v143)], check=True)
                shutil.rmtree(cache_bare_v143 / "objects")
                os.symlink(str(symobj_store_v143), str(cache_bare_v143 / "objects"))
                try:
                    execute_shield(
                        mode="ci",
                        repo_root=symobj_outer_v143,
                        explicit_files=None,
                        diff_base="HEAD",
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=10,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=symobj_alt_v143 / "diff_report",
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError("Expected ValueError blocking report write into alternate of symlinked-objects nested bare repo")
                except ValueError as exc:
                    _check("collides" in str(exc).lower(), f"Unexpected symlinked-objects alternate error: {exc}")
                _check(not (symobj_alt_v143 / "diff_report" / "report.json").exists(), "Alternate store of symlinked-objects bare repo must remain untouched")
                for v141_mode, v141_repo, v141_tag in [
                    ("scan", dirsym_repo_v141, "v141_dirsym_scan"),
                    ("ci", dirsym_repo_v141, "v141_dirsym_ci"),
                    ("scan", dirsym_repo_v141 / "project", "v141_subdir_scan"),
                    ("ci", dirsym_repo_v141 / "project", "v141_subdir_ci"),
                ]:
                    lstated_paths_v132.clear()
                    stated_paths_v140.clear()
                    rc_v141, _ = execute_shield(
                        mode=v141_mode,
                        repo_root=v141_repo,
                        explicit_files=None,
                        diff_base="HEAD" if v141_mode == "ci" else None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=10,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=tdp / v141_tag,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    _check(rc_v141 == 0, f"{v141_tag} expected rc=0, got {rc_v141}")
                    _check(not any("notes.txt" in p or "subchild.txt" in p for p in lstated_paths_v132), f"{v141_tag} lstat'd excluded child: {lstated_paths_v132}")
                    _check(not any("notes.txt" in p or "subchild.txt" in p for p in stated_paths_v140), f"{v141_tag} stat'd excluded child: {stated_paths_v140}")

                rc_symgit_v136, _rep_symgit_v136 = execute_shield(
                    mode="patch",
                    repo_root=sym_git_wt_v136,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "sym_git_patch_out_v136",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_symgit_v136 == 0, f"Patch mode on symlinked-.git worktree must succeed cleanly, got {rc_symgit_v136}")
            finally:
                os.scandir = orig_scandir_v131  # type: ignore[assignment]
                os.lstat = orig_lstat_v132  # type: ignore[assignment]
                os.stat = orig_stat_v140  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v131

            # 2) Interleaved multi-choice SSE stream selects only choice index 0 (never mixes choice 0 and choice 1)
            orig_bo_v122 = urllib.request.build_opener
            try:
                interleaved_lines = [
                    b'data: {"choices":[{"index":0,"delta":{"content":"A"}},{"index":1,"delta":{"content":"X"}}]}\n\n',
                    b'data: {"choices":[{"index":1,"delta":{"content":"Y"}},{"index":0,"delta":{"content":"B"}}]}\n\n',
                    b"data: [DONE]\n\n",
                ]
                urllib.request.build_opener = lambda *a, _ls=interleaved_lines, **k: type(
                    "_O", (), {"open": lambda self, req, timeout=120: _RespV114("text/event-stream", _ls)}
                )()  # type: ignore[assignment]
                sse_txt_v122, _, _ = call_deadfall(
                    api_key="dummy",
                    model=TRIAGE_MODEL,
                    messages=[{"role": "user", "content": "hi"}],
                    gateway_url=DEFAULT_GATEWAY_URL,
                    stream=True,
                    quiet=True,
                )
                _check(sse_txt_v122 == "AB", f"Interleaved SSE choices must assemble only choice 0 ('AB'), got {sse_txt_v122!r}")
            finally:
                urllib.request.build_opener = orig_bo_v122

            # 3) Relative gitdir starting with a literal leading space (gitdir:  leading_rel) must be protected
            lead_nested = sep_outer / "lead_space_nested"
            lead_git_dir = lead_nested / " leading_rel_v122"
            (lead_git_dir / "objects").mkdir(parents=True)
            (lead_git_dir / "refs").mkdir(parents=True)
            (lead_git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (lead_nested / ".git").write_bytes(b"gitdir:  leading_rel_v122\n")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=lead_git_dir,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into leading-space relative gitdir")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected leading-space gitdir error: {exc}")
            _check(not (lead_git_dir / "report.json").exists(), "Leading-space relative gitdir must never receive report.json")

            # 4) Nested objects/info/alternates path containing a literal embedded CR (\r) must not be split
            cr_alt_dir = tdp / "alt\rstore_v123" / "objects"
            cr_alt_dir.mkdir(parents=True)
            cr_nested_git = sep_outer / "cr_nested_repo" / ".git"
            (cr_nested_git / "objects" / "info").mkdir(parents=True)
            (cr_nested_git / "refs").mkdir(parents=True)
            (cr_nested_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (cr_nested_git / "objects" / "info" / "alternates").write_bytes(os.fsencode(str(cr_alt_dir)) + b"\n")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=cr_alt_dir / "probe",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into embedded-CR alternate object store")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected embedded-CR alternate error: {exc}")
            _check(not (cr_alt_dir / "probe" / "report.json").exists(), "Embedded-CR alternate store must never receive report.json")

            # 5) Deep (>8 hop) transitive alternate object store chain must still be protected (BFS without depth cap)
            deep_stores = [tdp / f"deep_alt_v125_{k}" / "objects" for k in range(12)]
            for idx_d, ds_p in enumerate(deep_stores):
                (ds_p / "info").mkdir(parents=True)
                if idx_d + 1 < len(deep_stores):
                    (ds_p / "info" / "alternates").write_text(f"{deep_stores[idx_d + 1]}\n", encoding="utf-8")
            deep_nested_git = sep_outer / "deep_alt_repo" / ".git"
            (deep_nested_git / "objects" / "info").mkdir(parents=True)
            (deep_nested_git / "refs").mkdir(parents=True)
            (deep_nested_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (deep_nested_git / "objects" / "info" / "alternates").write_text(f"{deep_stores[0]}\n", encoding="utf-8")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=sep_outer,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=deep_stores[-1] / "probe",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir into 12-hop transitive alternate store")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected deep alternate error: {exc}")
            _check(not (deep_stores[-1] / "probe" / "report.json").exists(), "12-hop alternate store must never receive report.json")

            # 6) Patch mode must refuse to patch files inside a bare Git repository (e.g. description)
            bare_patch_repo = tdp / "bare_patch_v125.git"
            (bare_patch_repo / "objects").mkdir(parents=True)
            (bare_patch_repo / "refs").mkdir(parents=True)
            (bare_patch_repo / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (bare_patch_repo / "description").write_text("bare repo description\n", encoding="utf-8")
            try:
                execute_shield(
                    mode="patch",
                    repo_root=bare_patch_repo,
                    explicit_files=["description"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=True,
                    out_dir=tdp / "bare_patch_out_v125",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError refusing to patch bare Git metadata file")
            except ValueError as exc:
                _check("Git metadata" in str(exc), f"Unexpected bare Git patch error: {exc}")
            _check((bare_patch_repo / "description").read_text(encoding="utf-8") == "bare repo description\n", "Bare Git description must remain untouched")

            # 7) Patch mode must refuse to patch the backing file of a symlinked nested .git pointer (e.g. pointer.txt)
            sym_ptr_repo = tdp / "sym_ptr_patch_v126"
            sym_ptr_nested = sym_ptr_repo / "nested"
            sym_ptr_git = tdp / "sym_ptr_git_v126"
            (sym_ptr_git / "objects").mkdir(parents=True)
            (sym_ptr_git / "refs").mkdir(parents=True)
            (sym_ptr_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            sym_ptr_nested.mkdir(parents=True)
            ptr_file = sym_ptr_repo / "pointer.txt"
            ptr_file.write_text(f"gitdir: {sym_ptr_git}\n", encoding="utf-8")
            os.symlink(str(ptr_file), str(sym_ptr_nested / ".git"))
            try:
                execute_shield(
                    mode="patch",
                    repo_root=sym_ptr_repo,
                    explicit_files=["pointer.txt"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "sym_ptr_out_v126",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError refusing to patch backing file of nested .git symlink")
            except ValueError as exc:
                _check("Git metadata" in str(exc), f"Unexpected symlinked .git backing patch error: {exc}")

            # 8) Multiple enclosing bare Git ancestors (outer.git/inner.git/work) must ALL be protected
            outer_bare_v127 = tdp / "outer_v127.git"
            inner_bare_v127 = outer_bare_v127 / "inner_v127.git"
            work_sub_v127 = inner_bare_v127 / "work"
            for br_d in (outer_bare_v127, inner_bare_v127):
                (br_d / "objects").mkdir(parents=True)
                (br_d / "refs").mkdir(parents=True)
                (br_d / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            work_sub_v127.mkdir(parents=True)
            for blocked_bare_out in (outer_bare_v127 / "refs" / "v", inner_bare_v127 / "refs" / "v"):
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=work_sub_v127,
                        explicit_files=None,
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=blocked_bare_out,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError(f"Expected ValueError blocking --out-dir into enclosing bare ancestor {blocked_bare_out}")
                except ValueError as exc:
                    _check("collides" in str(exc).lower(), f"Unexpected enclosing bare ancestor error: {exc}")
                _check(not (blocked_bare_out / "report.json").exists(), f"Enclosing bare ancestor must never receive report.json: {blocked_bare_out}")

            # 2) External replacement occurring DURING _published_target_state final read must be caught by post-read lstat
            rd_v117_dir = tdp / "read_race_v117"
            rd_v117_dir.mkdir()
            rd_exist = rd_v117_dir / "exist.py"
            rd_exist.write_text("orig_rd\n", encoding="utf-8")
            rd_new = rd_v117_dir / "new.py"
            rd_fail = rd_v117_dir / "fail.py"
            orig_os_replace_v117 = os.replace
            orig_os_read_v117 = os.read
            rb_started_v117 = [False]
            swapped_exist_v117 = [False]
            swapped_new_v117 = [False]
            try:
                def _hook_rep_v117(src: Any, dst: Any) -> None:
                    if Path(dst) == rd_fail:
                        rb_started_v117[0] = True
                        raise OSError(errno.EIO, "simulated rollback trigger")
                    orig_os_replace_v117(src, dst)

                def _hook_read_v117(fd: int, n: int) -> bytes:
                    data = orig_os_read_v117(fd, n)
                    if rb_started_v117[0] and data:
                        if data == b"pub_new\n" and not swapped_new_v117[0]:
                            swapped_new_v117[0] = True
                            ext_n = rd_v117_dir / ".ext_new"
                            ext_n.write_bytes(b"external_during_read_new\n")
                            orig_os_replace_v117(ext_n, rd_new)
                        elif data == b"pub_exist\n" and not swapped_exist_v117[0]:
                            swapped_exist_v117[0] = True
                            ext_e = rd_v117_dir / ".ext_exist"
                            ext_e.write_bytes(b"external_during_read_exist\n")
                            orig_os_replace_v117(ext_e, rd_exist)
                    return data

                os.replace = _hook_rep_v117  # type: ignore[assignment]
                os.read = _hook_read_v117  # type: ignore[assignment]
                try:
                    atomic_commit_paths([(rd_exist, "pub_exist\n"), (rd_new, "pub_new\n"), (rd_fail, "fail\n")])
                    raise AssertionError("Expected simulated rollback failure")
                except OSError:
                    pass
                finally:
                    os.read = orig_os_read_v117  # type: ignore[assignment]
                    os.replace = orig_os_replace_v117  # type: ignore[assignment]
                _check(swapped_exist_v117[0] and swapped_new_v117[0], "Expected both read-race hooks to trigger")
                _check(rd_exist.read_bytes() == b"external_during_read_exist\n", "Rollback clobbered file replaced during final read")
                _check(rd_new.read_bytes() == b"external_during_read_new\n", "Rollback deleted newly created file replaced during final read")
            finally:
                os.read = orig_os_read_v117  # type: ignore[assignment]
                os.replace = orig_os_replace_v117  # type: ignore[assignment]

            # v144: Stale nested `.git` pointer (or symlink) targeting a non-Git excluded dir (e.g. `BUILD`)
            # must NOT trigger stat/lstat probes inside `BUILD/*` during scan collision inventory.
            stale_v144_repo = tdp / "stale_nested_dotgit_v144"
            stale_v144_repo.mkdir()
            (stale_v144_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (stale_v144_repo / "BUILD").mkdir()
            (stale_v144_repo / "BUILD" / "objects").mkdir()
            (stale_v144_repo / "BUILD" / "ignored.py").write_text("secret = 1\n", encoding="utf-8")
            (stale_v144_repo / "nested").mkdir()
            (stale_v144_repo / "nested" / ".git").write_text("gitdir: ../BUILD\n", encoding="utf-8")
            (stale_v144_repo / "nested_sym").mkdir()
            (stale_v144_repo / "nested_sym" / ".git").symlink_to("../BUILD")
            stale_v144_out = tdp / "stale_v144_out"
            build_probes_v144: list[tuple[str, str]] = []
            build_prefix_v144 = str((stale_v144_repo / "BUILD").resolve())
            orig_os_stat_v144 = os.stat
            orig_os_lstat_v144 = os.lstat
            orig_call_v144 = call_deadfall
            try:
                def _probe_stat_v144(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str) and (ps == build_prefix_v144 or ps.startswith(build_prefix_v144 + os.sep)):
                        build_probes_v144.append(("stat", ps))
                    return orig_os_stat_v144(path, *a, **kw)

                def _probe_lstat_v144(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str) and (ps == build_prefix_v144 or ps.startswith(build_prefix_v144 + os.sep)):
                        build_probes_v144.append(("lstat", ps))
                    return orig_os_lstat_v144(path, *a, **kw)

                os.stat = _probe_stat_v144  # type: ignore[assignment]
                os.lstat = _probe_lstat_v144  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **kw: ('{"findings":[]}', 0.0, {})
                rc_v144, _ = execute_shield(
                    mode="scan",
                    repo_root=stale_v144_repo,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=stale_v144_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
            finally:
                os.stat = orig_os_stat_v144  # type: ignore[assignment]
                os.lstat = orig_os_lstat_v144  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v144
            _check(rc_v144 == 0, f"Expected stale nested .git scan rc=0, got {rc_v144}")
            _check(not build_probes_v144, f"Stale nested .git pointer probed excluded BUILD dir: {build_probes_v144}")

            # v145: CommonMark §4.5 fence indentation stripping (0..3 spaces only; 4 spaces rejected) + RFC-3986 path/query validation
            _check(
                extract_fenced_code("  ```python\n  x=1\n    y=2\n  ```\n", expected_ext=".py") == "x=1\n  y=2\n",
                "2-space indented opening fence must strip 2 spaces from body lines per CommonMark §4.5",
            )
            _check(
                extract_fenced_code("   ~~~python\n   def f():\n       return 1\n   ~~~\n", expected_ext=".py") == "def f():\n    return 1\n",
                "3-space indented opening tilde fence must strip 3 spaces from body lines per CommonMark §4.5",
            )
            _check(
                extract_fenced_code("```python\n    ```\nx=1\n```\n", expected_ext=".py") == "    ```\nx=1\n",
                "4-space indented backticks inside a fenced block must not close the fence per CommonMark §4.5",
            )
            for bad_indented_fence in (
                "    ```python\n    x=1\n    ```\n",
                "\t```python\n\tx=1\n\t```\n",
            ):
                try:
                    extract_fenced_code(bad_indented_fence, expected_ext=".py")
                    raise AssertionError(f"Expected 4-space/tab indented fence to be rejected: {bad_indented_fence!r}")
                except ValueError:
                    pass
            _check(
                extract_json_object('  ```json\n  {"ok": true}\n  ```\n') == {"ok": True},
                "2-space indented JSON fence must parse cleanly",
            )
            for bad_uri_url in (
                "https://example.org/a|b",
                "https://example.org/v1?x=a|b",
                "https://example.org/v1/a<b",
                "https://example.org/v1#a|b",
            ):
                try:
                    _validate_gateway_url(bad_uri_url)
                    raise AssertionError(f"Expected invalid RFC-3986 URI char to be rejected: {bad_uri_url!r}")
                except ValueError:
                    pass
            _validate_gateway_url("https://example.org/v1/chat/completions?foo=a%7Cb")

            # v146: Explicit `--files BuIlD/sample.py` must make ZERO stat/lstat probes inside BuIlD,
            # and extract_fenced_code must preserve trailing blank lines (`x\n\n`) and empty closed fences (`""`).
            _check(
                extract_fenced_code("```python\nx\n\n```\n", expected_ext=".py") == "x\n\n",
                "Trailing blank line inside closed code fence must be preserved",
            )
            _check(
                extract_fenced_code("```python\n```\n", expected_ext=".py") == "",
                "Empty closed code fence must extract to empty string ''",
            )
            _check(
                extract_fenced_code("~~~\r\nx\r\n\r\n~~~\r\n", expected_ext=".py") == "x\r\n\r\n",
                "Closed tilde fence must preserve exact CRLF line endings and trailing blank line",
            )
            try:
                _validate_gateway_url("https://\u212a.example/")
                raise AssertionError("Expected non-ASCII Kelvin-sign hostname to be rejected per RFC 3986")
            except ValueError:
                pass
            exp_v146_repo = tdp / "explicit_excl_v146"
            exp_v146_repo.mkdir()
            (exp_v146_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (exp_v146_repo / "BuIlD").mkdir()
            (exp_v146_repo / "BuIlD" / "sample.py").write_text("y = 2\n", encoding="utf-8")
            exp_v146_probes: list[tuple[str, str]] = []
            exp_v146_pref = str((exp_v146_repo / "BuIlD").resolve())
            orig_st_v146 = os.stat
            orig_lst_v146 = os.lstat
            orig_call_v146 = call_deadfall
            try:
                def _st_v146(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str) and (ps == exp_v146_pref or ps.startswith(exp_v146_pref + os.sep)):
                        exp_v146_probes.append(("stat", ps))
                    return orig_st_v146(path, *a, **kw)

                def _lst_v146(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str) and (ps == exp_v146_pref or ps.startswith(exp_v146_pref + os.sep)):
                        exp_v146_probes.append(("lstat", ps))
                    return orig_lst_v146(path, *a, **kw)

                os.stat = _st_v146  # type: ignore[assignment]
                os.lstat = _lst_v146  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **kw: ('{"findings":[]}', 0.0, {})
                d_files_v146, d_skip_v146 = discover_target_files(
                    exp_v146_repo, explicit_files=["BuIlD/sample.py", "BuIlD"]
                )
                _check(not d_files_v146 and len(d_skip_v146) == 2, f"Expected both explicit excluded items skipped: {d_files_v146} {d_skip_v146}")
                rc_exp_v146, _ = execute_shield(
                    mode="scan",
                    repo_root=exp_v146_repo,
                    explicit_files=["app.py", "BuIlD/sample.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "exp_v146_out",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_exp_v146 == 0, f"Expected scan rc=0, got {rc_exp_v146}")
            finally:
                os.stat = orig_st_v146  # type: ignore[assignment]
                os.lstat = orig_lst_v146  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v146
            _check(not exp_v146_probes, f"Explicit excluded --files probed BuIlD: {exp_v146_probes}")

            # v148: (1) call_deadfall JSON & SSE must preserve leading fence indentation so 4-space openers
            # fail extract_fenced_code and 2-space openers de-indent cleanly; (2) nested .git pointers/symlinks
            # targeting excluded dirs must NOT spawn child `git -C` subprocesses on those directories.
            orig_bo_v148 = urllib.request.build_opener
            try:
                for stream_flag in (False, True):
                    for indent_n, expect_ok in ((2, True), (4, False)):
                        fenced_payload = (" " * indent_n) + "```python\r\n" + (" " * indent_n) + "x = 1\r\n\r\n" + (" " * indent_n) + "```\r\n"
                        if not stream_flag:
                            body_b = json.dumps({"choices": [{"index": 0, "message": {"content": fenced_payload}}]}).encode("utf-8")
                            resp_factory = lambda *a, _b=body_b, **k: type(
                                "_O", (), {"open": lambda self, req, timeout=120: _RespV114("application/json", [_b])}
                            )()
                        else:
                            sse_b = [
                                ("data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": fenced_payload}}]}) + "\n\n").encode("utf-8"),
                                b"data: [DONE]\n\n",
                            ]
                            resp_factory = lambda *a, _ls=sse_b, **k: type(
                                "_O", (), {"open": lambda self, req, timeout=120: _RespV114("text/event-stream", _ls)}
                            )()
                        urllib.request.build_opener = resp_factory  # type: ignore[assignment]
                        gw_txt, _, _ = call_deadfall(
                            api_key="dummy",
                            model=TRIAGE_MODEL,
                            messages=[{"role": "user", "content": "patch"}],
                            gateway_url=DEFAULT_GATEWAY_URL,
                            stream=stream_flag,
                            quiet=True,
                        )
                        if expect_ok:
                            _check(
                                extract_fenced_code(gw_txt, expected_ext=".py") == "x = 1\r\n\r\n",
                                f"stream={stream_flag} indent={indent_n} mismatch: {extract_fenced_code(gw_txt, expected_ext='.py')!r}",
                            )
                        else:
                            try:
                                extract_fenced_code(gw_txt, expected_ext=".py")
                                raise AssertionError(f"Expected 4-space opener via stream={stream_flag} to be rejected")
                            except ValueError:
                                pass
            finally:
                urllib.request.build_opener = orig_bo_v148

            git_sub_calls_v148: list[list[str]] = []
            orig_sub_run_v148 = subprocess.run
            orig_call_v148 = call_deadfall
            try:
                def _spy_sub_v148(cmd: Any, *a: Any, **kw: Any) -> Any:
                    if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
                        git_sub_calls_v148.append([str(c) for c in cmd])
                    return orig_sub_run_v148(cmd, *a, **kw)

                subprocess.run = _spy_sub_v148  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **kw: ('{"findings":[]}', 0.0, {})
                rc_g_v148, _ = execute_shield(
                    mode="scan",
                    repo_root=stale_v144_repo,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "stale_v148_out",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_g_v148 == 0, f"Expected stale v148 scan rc=0, got {rc_g_v148}")
            finally:
                subprocess.run = orig_sub_run_v148  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v148
            _check(not git_sub_calls_v148, f"Stale nested .git pointers to BUILD must not spawn git subprocesses: {git_sub_calls_v148}")

            # v149: Inside a REAL `git init` worktree with stale nested `.git` pointer + symlink to `BuIlD` (with
            # `BuIlD/HEAD`), full scan, `--files .`, `--files app.py BuIlD/hidden.py`, and `stage_sandbox_copy` must
            # make ZERO Python stat/lstat calls on `BuIlD` (itself or children) AND zero Git reads of `BuIlD/HEAD`.
            git_v149_repo = tdp / "git_worktree_excl_v149"
            git_v149_repo.mkdir()
            subprocess.run(["git", "init", "-q", str(git_v149_repo)], check=True)
            (git_v149_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (git_v149_repo / "BuIlD").mkdir()
            (git_v149_repo / "BuIlD" / "hidden.py").write_text("secret = 1\n", encoding="utf-8")
            (git_v149_repo / "BuIlD" / "data").mkdir()
            (git_v149_repo / "BuIlD" / "data" / "ordinary.txt").write_text("hi\n", encoding="utf-8")
            (git_v149_repo / "alias").symlink_to("BuIlD")
            # v159: Git-indexed symlink pointing to `alias/data/ordinary.txt` (through `alias -> BuIlD`) must
            # NEVER trigger `b_path.exists()` or `stat` on `alias/data/ordinary.txt` during `_paths_collide_literal`.
            (git_v149_repo / "idx_sym_v159").symlink_to("alias/data/ordinary.txt")
            subprocess.run(["git", "-C", str(git_v149_repo), "add", "idx_sym_v159"], check=True)
            v149_head = git_v149_repo / "BuIlD" / "HEAD"
            v149_head.write_text("not-a-git-head\n", encoding="utf-8")
            (git_v149_repo / "nested").mkdir()
            (git_v149_repo / "nested" / "x.py").write_text("z = 1\n", encoding="utf-8")
            (git_v149_repo / "nested" / ".git").write_text("gitdir: ../BuIlD\n", encoding="utf-8")
            (git_v149_repo / "nested_sym").mkdir()
            (git_v149_repo / "nested_sym" / "x.py").write_text("z = 2\n", encoding="utf-8")
            (git_v149_repo / "nested_sym" / ".git").symlink_to("../BuIlD")
            # v150: Nested real git repo whose objects/info/alternates points into BuIlD/store must also
            # make ZERO Python stat/lstat probes and ZERO child git reads inside BuIlD/store!
            v150_store_alt = git_v149_repo / "BuIlD" / "store" / "info" / "alternates"
            v150_store_alt.parent.mkdir(parents=True)
            v150_store_alt.write_text("# dummy\n", encoding="utf-8")
            v150_nested_real = git_v149_repo / "nested_real_alt"
            v150_nested_real.mkdir()
            subprocess.run(["git", "init", "-q", str(v150_nested_real)], check=True)
            (v150_nested_real / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
            (v150_nested_real / ".git" / "objects" / "info" / "alternates").write_text(
                str((git_v149_repo / "BuIlD" / "store").resolve()) + "\n",
                encoding="utf-8",
            )
            # v151: Nested repo `.git/config` with `include.path` pointing to `BuIlD/local.cfg` must NEVER be read
            v151_local_cfg = git_v149_repo / "BuIlD" / "local.cfg"
            v151_local_cfg.write_text("[core]\n\tbare = false\n", encoding="utf-8")
            with (v150_nested_real / ".git" / "config").open("a", encoding="utf-8") as cf_v151:
                cf_v151.write(f"\n[include]\n\tpath = {v151_local_cfg.resolve()}\n")
            # v152: (1) nested repo whose `objects/info/alternates` is a SYMLINK into `BuIlD/alt_canary.txt` must
            # NEVER open/read `BuIlD/alt_canary.txt`; (2) nested `.git` SYMLINK to a valid non-excluded external
            # Git dir `nested_real_meta_v152` MUST still block `--out-dir` writes into `nested_real_meta_v152/qa`.
            v152_alt_canary = git_v149_repo / "BuIlD" / "alt_canary.txt"
            v152_alt_canary.write_text("# canary\n", encoding="utf-8")
            v152_sym_alt_nested = git_v149_repo / "nested_sym_alt_v152"
            v152_sym_alt_nested.mkdir()
            subprocess.run(["git", "init", "-q", str(v152_sym_alt_nested)], check=True)
            (v152_sym_alt_nested / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
            (v152_sym_alt_nested / ".git" / "objects" / "info" / "alternates").symlink_to(v152_alt_canary.resolve())
            v152_ext_meta = tdp / "nested_real_meta_v152"
            subprocess.run(["git", "init", "--bare", "-q", str(v152_ext_meta)], check=True)
            v152_nested_sym_valid = git_v149_repo / "nested_sym_valid_v152"
            v152_nested_sym_valid.mkdir()
            (v152_nested_sym_valid / ".git").symlink_to(v152_ext_meta.resolve())
            # v154/v155: Root repository's OWN `objects/info/alternates` pointing to `BuIlD/root_store` (both exact-case
            # and swapped-case repo name on case-insensitive FS) must NEVER trigger Python probes in `BuIlD`,
            # while a valid external root alternate `v154_root_ext_alt` MUST remain collision-protected against `--out-dir`.
            v154_root_ext_alt = tdp / "root_ext_alt_v154"
            (v154_root_ext_alt / "info").mkdir(parents=True)
            v154_root_excl_store = git_v149_repo / "BuIlD" / "root_store"
            (v154_root_excl_store / "info").mkdir(parents=True)
            (git_v149_repo / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
            v155_store_resolved = v154_root_excl_store.resolve()
            v155_alt_lines = [str(v155_store_resolved)]
            v155_swapped_repo = git_v149_repo.resolve().parent / git_v149_repo.resolve().name.swapcase()
            if v155_swapped_repo.exists() and os.path.samefile(git_v149_repo.resolve(), v155_swapped_repo):
                v155_alt_lines.append(str(v155_swapped_repo / "BuIlD" / "root_store"))
            v155_alt_lines.append(str(v154_root_ext_alt.resolve()))
            (git_v149_repo / ".git" / "objects" / "info" / "alternates").write_text(
                "\n".join(v155_alt_lines) + "\n",
                encoding="utf-8",
            )
            os.utime(v149_head, (1000000000, 1700000000))
            os.utime(v150_store_alt, (1000000000, 1700000000))
            os.utime(v151_local_cfg, (1000000000, 1700000000))
            os.utime(v152_alt_canary, (1000000000, 1700000000))
            v149_head_atime0 = os.lstat(str(v149_head)).st_atime
            v150_alt_atime0 = os.lstat(str(v150_store_alt)).st_atime
            v151_cfg_atime0 = os.lstat(str(v151_local_cfg)).st_atime
            v152_canary_atime0 = os.lstat(str(v152_alt_canary)).st_atime
            v149_pref = str((git_v149_repo / "BuIlD").resolve())
            v149_pref_cf = unicodedata.normalize("NFC", v149_pref).casefold()
            v153_alias_real = str((git_v149_repo.resolve()) / "alias")
            v153_alias_lex = str(git_v149_repo / "alias")
            v149_probes: list[tuple[str, str]] = []
            orig_st_v149 = os.stat
            orig_lst_v149 = os.lstat
            orig_call_v149 = call_deadfall
            try:
                def _hits_v149_excl(ps: str) -> bool:
                    if ps == v149_pref or ps.startswith(v149_pref + os.sep):
                        return True
                    ps_cf = unicodedata.normalize("NFC", ps).casefold()
                    return ps_cf == v149_pref_cf or ps_cf.startswith(v149_pref_cf + os.sep)

                def _st_v149(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if not kw.get("follow_symlinks", True):
                        if isinstance(ps, str) and (
                            _hits_v149_excl(ps)
                            or ps.startswith(v153_alias_real + os.sep)
                            or ps.startswith(v153_alias_lex + os.sep)
                        ):
                            v149_probes.append(("lstat", ps))
                        return orig_st_v149(path, *a, **kw)
                    if isinstance(ps, str) and (
                        _hits_v149_excl(ps)
                        or ps == v153_alias_real
                        or ps.startswith(v153_alias_real + os.sep)
                        or ps == v153_alias_lex
                        or ps.startswith(v153_alias_lex + os.sep)
                    ):
                        v149_probes.append(("stat", ps))
                    return orig_st_v149(path, *a, **kw)

                def _lst_v149(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str) and (
                        _hits_v149_excl(ps)
                        or ps.startswith(v153_alias_real + os.sep)
                        or ps.startswith(v153_alias_lex + os.sep)
                    ):
                        v149_probes.append(("lstat", ps))
                    return orig_lst_v149(path, *a, **kw)

                os.stat = _st_v149  # type: ignore[assignment]
                os.lstat = _lst_v149  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **kw: ('{"findings":[]}', 0.0, {})
                for mode_idx, exp_arg in enumerate(
                    (
                        None,
                        ["."],
                        ["app.py", "BuIlD/hidden.py"],
                        ["app.py", "alias/hidden.py"],
                        ["app.py", "alias"],
                    )
                ):
                    rc_v149, _ = execute_shield(
                        mode="scan",
                        repo_root=git_v149_repo,
                        explicit_files=exp_arg,
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=tdp / f"git_v149_out_{mode_idx}",
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    _check(rc_v149 == 0, f"Expected v149 scan mode {mode_idx} rc=0, got {rc_v149}")
                # v157: Patch dry-run with nested `.git -> ../BuIlD` AND scan with existing hardlinked report +
                # nested bare repo containing `BuIlD/hidden.py` must both make ZERO probes inside `BuIlD`.
                rc_v157_p, _ = execute_shield(
                    mode="patch",
                    repo_root=git_v149_repo,
                    explicit_files=["app.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "git_v157_patch_out",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_v157_p == 0, f"Expected v157 patch dry-run rc=0, got {rc_v157_p}")
                v157_hl_out = tdp / "git_v157_hl_out"
                v157_hl_out.mkdir()
                (v157_hl_out / "report.json").write_text("{}\n", encoding="utf-8")
                os.link(v157_hl_out / "report.json", tdp / "git_v157_hl_other.json")
                rc_v157_hl, _ = execute_shield(
                    mode="scan",
                    repo_root=git_v149_repo,
                    explicit_files=["app.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=v157_hl_out,
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_v157_hl == 0, f"Expected v157 hardlinked-report scan rc=0, got {rc_v157_hl}")
                sbx_v149 = tdp / "git_v149_sbx"
                stage_sandbox_copy(git_v149_repo, sbx_v149)
                _check((sbx_v149 / "app.py").is_file() and not (sbx_v149 / "BuIlD").exists(), "Sandbox copy must include app.py and exclude BuIlD")
                # v156/v158: `--out-dir` inside `BuIlD/reports`, `alias/reports`, or `BuIlD/data/../../reports` MUST fail
                # closed with ZERO probes inside `BuIlD`!
                for bad_excl_out in (
                    git_v149_repo / "BuIlD" / "reports",
                    git_v149_repo / "alias" / "reports",
                    git_v149_repo / "BuIlD" / "data" / ".." / ".." / "reports",
                ):
                    try:
                        execute_shield(
                            mode="scan",
                            repo_root=git_v149_repo,
                            explicit_files=["app.py"],
                            diff_base=None,
                            min_severity="HIGH",
                            test_cmd=None,
                            allow_dirty_baseline=False,
                            max_files=5,
                            max_retries=0,
                            apply_patches=False,
                            out_dir=bad_excl_out,
                            gateway_url=DEFAULT_GATEWAY_URL,
                            api_key="dummy",
                            stream=False,
                            quiet=True,
                        )
                        raise AssertionError(f"Expected excluded/traversal report destination to be rejected: {bad_excl_out}")
                    except ValueError as exc:
                        _check(
                            "collides" in str(exc).lower() or "refusing '..'" in str(exc).lower(),
                            f"Unexpected excluded/traversal out_dir error: {exc}",
                        )
            finally:
                os.stat = orig_st_v149  # type: ignore[assignment]
                os.lstat = orig_lst_v149  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v149
            _check(not v149_probes, f"v149-v156 git worktree scan/stage/out_dir probed BuIlD: {v149_probes}")

            # v156b: Numeric subdir `Camel/123` inside a parent Git worktree on case-insensitive FS must still detect
            # case insensitivity via ancestor `Camel` so nested alternates referencing `cAMEL/123/BuIlD/store` make 0 probes.
            v156_parent = tdp / "Camel"
            v156_parent.mkdir()
            subprocess.run(["git", "init", "-q", str(v156_parent)], check=True)
            v156_sub = v156_parent / "123"
            v156_sub.mkdir()
            (v156_sub / "app.py").write_text("x = 1\n", encoding="utf-8")
            v156_store_alt = v156_sub / "BuIlD" / "store" / "info" / "alternates"
            v156_store_alt.parent.mkdir(parents=True)
            v156_store_alt.write_text("# v156\n", encoding="utf-8")
            v156_nested = v156_sub / "nested_num"
            v156_nested.mkdir()
            subprocess.run(["git", "init", "-q", str(v156_nested)], check=True)
            (v156_nested / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
            v156_alt_root = v156_parent.resolve().parent / "cAMEL"
            v156_alt_line = (
                str(v156_alt_root / "123" / "BuIlD" / "store")
                if v156_alt_root.exists() and os.path.samefile(v156_parent.resolve(), v156_alt_root)
                else str((v156_sub / "BuIlD" / "store").resolve())
            )
            (v156_nested / ".git" / "objects" / "info" / "alternates").write_text(v156_alt_line + "\n", encoding="utf-8")
            v156_pref_cf = unicodedata.normalize("NFC", str((v156_sub / "BuIlD").resolve())).casefold()
            v156_probes: list[tuple[str, str]] = []
            orig_st_v156 = os.stat
            orig_lst_v156 = os.lstat
            orig_call_v156 = call_deadfall
            try:
                def _st_v156(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str):
                        ps_cf = unicodedata.normalize("NFC", ps).casefold()
                        if ps_cf == v156_pref_cf or ps_cf.startswith(v156_pref_cf + os.sep):
                            v156_probes.append(("stat", ps))
                    return orig_st_v156(path, *a, **kw)

                def _lst_v156(path: Any, *a: Any, **kw: Any) -> Any:
                    ps = os.fspath(path)
                    if isinstance(ps, str):
                        ps_cf = unicodedata.normalize("NFC", ps).casefold()
                        if ps_cf == v156_pref_cf or ps_cf.startswith(v156_pref_cf + os.sep):
                            v156_probes.append(("lstat", ps))
                    return orig_lst_v156(path, *a, **kw)

                os.stat = _st_v156  # type: ignore[assignment]
                os.lstat = _lst_v156  # type: ignore[assignment]
                globals()["call_deadfall"] = lambda *a, **kw: ('{"findings":[]}', 0.0, {})
                rc_v156, _ = execute_shield(
                    mode="scan",
                    repo_root=v156_sub,
                    explicit_files=None,
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=tdp / "v156_num_out",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                _check(rc_v156 == 0, f"Expected v156 numeric subdir scan rc=0, got {rc_v156}")
            finally:
                os.stat = orig_st_v156  # type: ignore[assignment]
                os.lstat = orig_lst_v156  # type: ignore[assignment]
                globals()["call_deadfall"] = orig_call_v156
            _check(not v156_probes, f"v156 numeric subdir probed BuIlD under swapped ancestor case: {v156_probes}")
            _check(
                os.lstat(str(v149_head)).st_atime == v149_head_atime0,
                "v149 child git subprocess read BuIlD/HEAD inside excluded directory",
            )
            _check(
                os.lstat(str(v150_store_alt)).st_atime == v150_alt_atime0,
                "v150 child git subprocess read BuIlD/store/info/alternates via nested repo alternate",
            )
            _check(
                os.lstat(str(v151_local_cfg)).st_atime == v151_cfg_atime0,
                "v151 child git subprocess read BuIlD/local.cfg via nested repo include.path",
            )
            _check(
                os.lstat(str(v152_alt_canary)).st_atime == v152_canary_atime0,
                "v152 symlinked nested objects/info/alternates read BuIlD/alt_canary.txt",
            )
            try:
                execute_shield(
                    mode="scan",
                    repo_root=git_v149_repo,
                    explicit_files=["BuIlD/hidden.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=v152_ext_meta / "qa",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir inside symlinked nested external Git metadata dir")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected symlinked nested external Git metadata error: {exc}")
            _check(not (v152_ext_meta / "qa" / "report.json").exists(), "Symlinked nested external Git dir must never receive reports")
            try:
                execute_shield(
                    mode="scan",
                    repo_root=git_v149_repo,
                    explicit_files=["app.py"],
                    diff_base=None,
                    min_severity="HIGH",
                    test_cmd=None,
                    allow_dirty_baseline=False,
                    max_files=5,
                    max_retries=0,
                    apply_patches=False,
                    out_dir=v154_root_ext_alt / "qa",
                    gateway_url=DEFAULT_GATEWAY_URL,
                    api_key="dummy",
                    stream=False,
                    quiet=True,
                )
                raise AssertionError("Expected ValueError blocking --out-dir inside root repo external alternate")
            except ValueError as exc:
                _check("collides" in str(exc).lower(), f"Unexpected root external alternate error: {exc}")
            _check(not (v154_root_ext_alt / "qa" / "report.json").exists(), "Root external alternate must never receive reports")
            # v162: patch --apply must preserve pure LF, pure CRLF, and pure CR source EOL styles across mismatched reply EOLs!
            for eol_idx, (src_b, rep_eol, exp_b) in enumerate((
                (b"v = 1\n", "\r\n", b"v = 2\n\n"),
                (b"v = 1\r", "\n", b"v = 2\r\r"),
                (b"v = 1\r\n", "\r", b"v = 2\r\n\r\n"),
            )):
                eol_repo = tdp / f"v162_eol_repo_{eol_idx}"
                eol_repo.mkdir()
                (eol_repo / "app.py").write_bytes(src_b)
                eol_calls = [0]
                orig_call_v162 = call_deadfall
                try:
                    def _mock_v162(*a: Any, **kw: Any) -> tuple[str, float, dict[str, Any]]:
                        eol_calls[0] += 1
                        if eol_calls[0] == 1:
                            return ('{"findings":[{"id":"F1","severity":"HIGH","cwe":"CWE-20","line":1,"title":"t","evidence":"v = 1","remediation":"set v=2"}]}', 0.0, {})
                        if eol_calls[0] == 2:
                            return (f"```python{rep_eol}v = 2{rep_eol}{rep_eol}```", 0.0, {})
                        return ('{"findings":[]}', 0.0, {})

                    globals()["call_deadfall"] = _mock_v162
                    rc_eol, _ = execute_shield(
                        mode="patch",
                        repo_root=eol_repo,
                        explicit_files=["app.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=True,
                        out_dir=tdp / f"v162_eol_out_{eol_idx}",
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    _check(rc_eol == 0, f"Expected v162 EOL patch rc=0 for case {eol_idx}, got {rc_eol}")
                finally:
                    globals()["call_deadfall"] = orig_call_v162
                got_b = (eol_repo / "app.py").read_bytes()
                _check(got_b == exp_b, f"v162 EOL preservation mismatch case {eol_idx}: got {got_b!r}, expected {exp_b!r}")
            # v160: Hardlinked report targeting `.git/index.lock` OR `<external_alt>/build/marker` MUST be rejected!
            v160_lock = git_v149_repo / ".git" / "index.lock"
            v160_lock.write_text("fixture\n", encoding="utf-8")
            v160_alt_build = v154_root_ext_alt / "build" / "marker"
            v160_alt_build.parent.mkdir(parents=True, exist_ok=True)
            v160_alt_build.write_text("alt_marker\n", encoding="utf-8")
            for idx_hl, meta_tgt in enumerate((v160_lock, v160_alt_build)):
                hl_dir_v160 = tdp / f"v160_hl_out_{idx_hl}"
                hl_dir_v160.mkdir()
                os.link(meta_tgt, hl_dir_v160 / "report.json")
                try:
                    execute_shield(
                        mode="scan",
                        repo_root=git_v149_repo,
                        explicit_files=["app.py"],
                        diff_base=None,
                        min_severity="HIGH",
                        test_cmd=None,
                        allow_dirty_baseline=False,
                        max_files=5,
                        max_retries=0,
                        apply_patches=False,
                        out_dir=hl_dir_v160,
                        gateway_url=DEFAULT_GATEWAY_URL,
                        api_key="dummy",
                        stream=False,
                        quiet=True,
                    )
                    raise AssertionError(f"Expected hardlinked Git metadata collision rejection for {meta_tgt}")
                except ValueError as exc:
                    _check("collides" in str(exc).lower(), f"Unexpected v160 hardlink error: {exc}")

    print("DEADFALL_SHIELD_SELF_TEST_OK")
    return 0


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.prog = _sanitize_terminal_text(self.prog)

    def _print_message(self, message: str, file: Any = None) -> None:
        if message:
            out = sys.stderr if file is None else file
            out.write(_sanitize_terminal_text(message, keep_newlines=True))

    def error(self, message: str) -> Any:
        self.print_usage(sys.stderr)
        prog = _sanitize_terminal_text(self.prog)
        clean_msg = _sanitize_terminal_text(message)
        self.exit(2, f"{prog}: error: {clean_msg}\n")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = _SanitizedArgumentParser(
        prog="deadfall-shield",
        description="Deadfall Security Repo/PR Active-Defense Auditor & Closed-Loop Auto-Patcher",
    )
    ap.add_argument("--self-test", action="store_true", help="Run offline deterministic security & closed-loop self-test and exit")
    sub = ap.add_subparsers(dest="command", parser_class=_SanitizedArgumentParser)

    for cmd_name, help_txt in (
        ("scan", "Run blind Overwatch security audit and write JSON + Markdown reports (exits 0)"),
        ("ci", "Run CI security gate (exits 2 if any finding meets --min-severity)"),
        ("patch", "Run Overwatch audit + closed-loop Remediation auto-patch in an isolated sandbox (dry-run by default)"),
    ):
        sp = sub.add_parser(cmd_name, help=help_txt)
        sp.add_argument("--repo", default=".", help="Target repository directory (default: current directory)")
        tgt = sp.add_mutually_exclusive_group()
        tgt.add_argument("--files", nargs="+", help="Explicit relative file/dir paths inside --repo to audit")
        tgt.add_argument("--diff-base", help="Audit only files changed against this git ref (e.g., origin/main or HEAD~1)")
        sp.add_argument("--min-severity", default="HIGH", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="Minimum severity threshold (default: HIGH)")
        sp.add_argument("--workers", type=int, choices=range(1, 9), default=2, help="Concurrent initial audits (default: 2)")
        sp.add_argument("--sarif-out", type=Path, help="Write SARIF 2.1.0 initial findings")
        sp.add_argument("--max-files", type=int, default=12, help="Maximum files to audit in one run (default: 12)")
        sp.add_argument("--out-dir", default="", help="Output directory for report.json, report.md, and verified.patch")
        sp.add_argument("--gateway-url", default=DEFAULT_GATEWAY_URL, help="Deadfall Strict-ZDR HTTPS chat completions URL")
        sp.add_argument("--no-stream", action="store_true", help="Disable SSE streaming")
        sp.add_argument("--quiet", action="store_true", help="Suppress terminal banners and live streaming output")
        if cmd_name == "patch":
            sp.add_argument("--test-cmd", default=None, help="Verification test command executed inside the isolated sandbox copy")
            sp.add_argument("--allow-dirty-baseline", action="store_true", help="Proceed even if baseline --test-cmd fails")
            sp.add_argument("--max-retries", type=int, default=1, help="Closed-loop retry attempts on syntax/test/re-audit failure (default: 1)")
            sp.add_argument("--apply", action="store_true", help="Atomically apply verified patches back to --repo (default is dry-run)")
            sp.add_argument("--skip-reaudit", action="store_true", help="Skip Overwatch post-patch re-audit step")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    try:
        if args.self_test:
            if args.command is not None:
                ap.error("--self-test cannot be combined with a subcommand")
            return run_self_test()
        if args.command is None:
            ap.print_help()
            return 2

        _validate_gateway_url(args.gateway_url)
        repo_root = Path(args.repo)
        _assert_no_symlink_repo_root(repo_root)
        if not repo_root.is_dir():
            print(f"error: --repo does not exist or is not a directory: {_sanitize_terminal_text(str(args.repo))}", file=sys.stderr)
            return 2
        if getattr(args, "apply", False) and getattr(args, "skip_reaudit", False):
            ap.error("--skip-reaudit cannot be combined with --apply")
        if args.max_files < 1:
            print("error: --max-files must be >= 1", file=sys.stderr)
            return 2
        max_retries_arg = getattr(args, "max_retries", 1)
        if max_retries_arg < 0:
            print("error: --max-retries must be >= 0", file=sys.stderr)
            return 2

        run_id = time.strftime("%Y%m%d_%H%M%S")
        out_dir = Path(args.out_dir) if args.out_dir else (DEFAULT_STATE_DIR / f"{args.command}_{run_id}")

        rc, result = execute_shield(
            mode=args.command,
            workers=args.workers, sarif_out=args.sarif_out,
            repo_root=repo_root,
            explicit_files=args.files,
            diff_base=args.diff_base,
            min_severity=args.min_severity,
            test_cmd=getattr(args, "test_cmd", None),
            allow_dirty_baseline=bool(getattr(args, "allow_dirty_baseline", False)),
            max_files=args.max_files,
            max_retries=int(max_retries_arg),
            apply_patches=bool(getattr(args, "apply", False)),
            out_dir=out_dir,
            gateway_url=args.gateway_url,
            api_key=None,
            stream=not args.no_stream,
            quiet=args.quiet,
            skip_reaudit=bool(getattr(args, "skip_reaudit", False)),
        )
        if args.sarif_out and not args.quiet:
            print(ci_summary(result))
        return rc
    except Exception as exc:
        prog = _sanitize_terminal_text(ap.prog)
        msg = _sanitize_terminal_text(f"{type(exc).__name__}: {exc}")
        print(f"{prog}: error: {msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
