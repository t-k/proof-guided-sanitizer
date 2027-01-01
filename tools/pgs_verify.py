#!/usr/bin/env python3
"""
pgs-verify: Proof-Guided Sanitizer verification engine.

Analyzes C source files annotated with PAL (pal.h), verifies candidate functions
with PAL + F* (--report_assumes error, zero admits, no #ifndef C2PULSE divergence),
extracts entry-checkable boundary preconditions, and emits a SHA-256-bound
pgs-cert.json certificate for libPgsPass.dylib.
"""

import argparse
import ast
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import stat
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pgs_cli import (  # noqa: E402
    ABI_FLAG_PREFIXES,
    ALL_VALUE_FLAGS,
    effective_sanitizer_pp_flags,
    pal_include_flags,
    rewrite_iquote_for_pal,
    compute_tu_sha256,
    extract_effective_std,
    extract_target_and_sysroot_flags,
    split_clang_flags,
    split_verify_cli_args,
    strip_linemarkers_for_analysis,
    strip_std_flags,
)

IS_DARWIN = sys.platform == "darwin"
DEFAULT_LLVM_CLANG = (
    "/opt/homebrew/opt/llvm@22/bin/clang"
    if IS_DARWIN and Path("/opt/homebrew/opt/llvm@22/bin/clang").exists()
    else (shutil.which("clang") or "clang")
)
LLVM_CLANG = os.environ.get("PGS_CLANG", DEFAULT_LLVM_CLANG)
PAL_BIN = os.environ.get("PGS_PAL", shutil.which("pal") or "pal")
FSTAR_BIN = os.environ.get("PGS_FSTAR", shutil.which("fstar.exe") or "fstar.exe")
PAL_ROOT = os.environ.get(
    "PAL_ROOT", os.path.expanduser("~/.local/share/toolchains/pal")
)
PULSE_EQUIV_ROOT = os.environ.get(
    "PULSE_EQUIV_ROOT", os.path.expanduser("~/work/pulse-equiv")
)

VERIFIER_RULES_VERSION = "pgs-verify-v4.2"
CERT_INT64_MIN = -(1 << 63)
CERT_INT64_MAX = (1 << 63) - 1

STD_INT_LIMITS: Dict[str, int] = {
    "INT8_MIN": -128,
    "INT8_MAX": 127,
    "UINT8_MAX": 255,
    "INT16_MIN": -32768,
    "INT16_MAX": 32767,
    "UINT16_MAX": 65535,
    "INT32_MIN": -2147483648,
    "INT32_MAX": 2147483647,
    "UINT32_MAX": 4294967295,
    "INT64_MIN": -(1 << 63),
    "INT64_MAX": (1 << 63) - 1,
    "UINT64_MAX": (1 << 64) - 1,
    "INT_MIN": -2147483648,
    "INT_MAX": 2147483647,
    "UINT_MAX": 4294967295,
    "LONG_MIN": -(1 << 63),
    "LONG_MAX": (1 << 63) - 1,
    "ULONG_MAX": (1 << 64) - 1,
    "SIZE_MAX": (1 << 64) - 1,
    "PTRDIFF_MIN": -(1 << 63),
    "PTRDIFF_MAX": (1 << 63) - 1,
    "INTPTR_MIN": -(1 << 63),
    "INTPTR_MAX": (1 << 63) - 1,
    "UINTPTR_MAX": (1 << 64) - 1,
}

# LP64 arm64/x86_64 C scalar type layout: (size, align, is_signed)
SCALAR_TYPES: Dict[str, Tuple[int, int, Optional[bool]]] = {
    "_Bool": (1, 1, False),
    "bool": (1, 1, False),
    "char": (1, 1, None),
    "signed char": (1, 1, True),
    "unsigned char": (1, 1, False),
    "int8_t": (1, 1, True),
    "uint8_t": (1, 1, False),
    "short": (2, 2, True),
    "signed short": (2, 2, True),
    "unsigned short": (2, 2, False),
    "int16_t": (2, 2, True),
    "uint16_t": (2, 2, False),
    "int": (4, 4, True),
    "signed int": (4, 4, True),
    "unsigned int": (4, 4, False),
    "int32_t": (4, 4, True),
    "uint32_t": (4, 4, False),
    "long": (8, 8, True),
    "signed long": (8, 8, True),
    "unsigned long": (8, 8, False),
    "long long": (8, 8, True),
    "signed long long": (8, 8, True),
    "unsigned long long": (8, 8, False),
    "int64_t": (8, 8, True),
    "uint64_t": (8, 8, False),
    "size_t": (8, 8, False),
    "ssize_t": (8, 8, True),
    "ptrdiff_t": (8, 8, True),
    "intptr_t": (8, 8, True),
    "uintptr_t": (8, 8, False),
    "float": (4, 4, True),
    "double": (8, 8, True),
}

UNSOUND_PAL_ANNOTATIONS = {"pal-admit", "pal-ignore", "pal-overread"}
PAL_INDICATOR_ANNOTATIONS = {
    "pal-requires",
    "pal-ensures",
    "pal-array",
    "pal-arrayptr",
    "pal-invariant",
    "pal-pure",
    "pal-total",
    "pal-nullable",
    "pal-mutable",
    "pal-out",
}
ALLOWED_FN_ANNOTATIONS = {
    "pal-requires",
    "pal-ensures",
    "pal-pure",
    "pal-total",
    "pal-rec",
    "pal-decreases",
}
ALLOWED_PARAM_ANNOTATIONS = {
    "pal-array",
    "pal-arrayptr",
    "pal-mutable",
    "pal-out",
    "pal-nullable",
}
ALLOWED_BODY_ANNOTATIONS = {
    "pal-invariant",
    "pal-decreases",
    "pal-assert",
    "pal-ghost-stmt",
    "pal-do-while-first",
    "pal-do-while-cond",
}
ALLOWED_FIELD_ANNOTATIONS = {
    "pal-array",
    "pal-arrayptr",
}
ALLOWED_EXTERNAL_CALLEES = {
    "__pal_c_assert",
    "pal_c_assert_enabled",
    "__builtin_expect",
    "__builtin_bswap16",
    "__builtin_bswap32",
    "__builtin_bswap64",
    "__builtin_clz",
    "__builtin_clzl",
    "__builtin_clzll",
    "__builtin_ctz",
    "__builtin_ctzl",
    "__builtin_ctzll",
    "__builtin_popcount",
    "__builtin_popcountl",
    "__builtin_popcountll",
}


def get_macos_sdk() -> Optional[str]:
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(
            ["xcrun", "--show-sdk-path"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        return out if out else None
    except Exception:
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def strip_qualifiers(t: str) -> str:
    t = re.sub(r"\b(const|volatile|restrict|__restrict__|__restrict)\b", "", t)
    return re.sub(r"\s+", " ", t).strip()


def dump_record_layouts(
    src_path: Path,
    extra_flags: List[str],
    target_flags: Optional[List[str]] = None,
    isysroot: Optional[str] = None,
    with_c2pulse: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Use Clang -fdump-record-layouts to get exact sizeof, align, and field offsets for all structs."""
    sdk = isysroot if isysroot is not None else get_macos_sdk()
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    if target_flags:
        cmd += target_flags
    cmd += [
        "-S",
        "-emit-llvm",
        "-o",
        os.devnull,
        "-Xclang",
        "-fdump-record-layouts",
        *(["-DC2PULSE"] if with_c2pulse else []),
        *extra_flags,
        *pal_include_flags(PAL_ROOT, extra_flags, [src_path]),
        str(src_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    layouts: Dict[str, Dict[str, Any]] = {}
    if res.returncode != 0:
        return layouts

    lines = res.stdout.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == "*** Dumping AST Record Layout":
            i += 1
            if i >= len(lines):
                break
            m_hdr = re.match(r"^\s*0\s*\|\s*(struct\s+)?([A-Za-z_]\w*)\s*$", lines[i])
            if not m_hdr:
                i += 1
                continue
            sname = ("" if m_hdr.group(1) else "typedef:") + m_hdr.group(2)
            fields: Dict[str, Dict[str, Any]] = {}
            sz = 0
            al = 0
            i += 1
            while i < len(lines):
                ln = lines[i]
                m_end = re.search(r"\[sizeof=(\d+),\s*(?:dsize=\d+,\s*)?align=(\d+)\]", ln)
                if m_end:
                    sz = int(m_end.group(1))
                    al = int(m_end.group(2))
                    break
                # Only match direct fields of this struct (exact 3 spaces after '|': 1 sep + 2 indent; nested fields have >=5)
                m_fld = re.match(r"^\s*(\d+)\s*\|\s{3}([^ ].+?)\s+([A-Za-z_]\w*)\s*$", ln)
                if m_fld:
                    fields[m_fld.group(3)] = {
                        "offset": int(m_fld.group(1)),
                        "type": m_fld.group(2).strip(),
                    }
                i += 1
            if sz > 0 and al > 0:
                layouts[sname] = {"sizeof": sz, "align": al, "fields": fields}
        i += 1
    return layouts


def _struct_layout_closure_matches(
    struct_name: str,
    layouts_a: Dict[str, Dict[str, Any]],
    layouts_b: Dict[str, Dict[str, Any]],
    pp_a: Dict[str, str],
    pp_b: Dict[str, str],
) -> bool:
    """
    Compare Clang record layouts and preprocessed definitions for `struct_name` and all
    transitively nested `struct <Name>` field types (catching inner-struct changes masked
    by outer alignment padding).
    """
    visited: Set[str] = set()
    stack: List[str] = [struct_name]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        la = layouts_a.get(cur)
        lb = layouts_b.get(cur)
        if la != lb or pp_a.get(cur) != pp_b.get(cur):
            return False
        if isinstance(la, dict):
            for f_info in la.get("fields", {}).values():
                ft = f_info.get("type", "")
                for nested in re.findall(r"\bstruct\s+([A-Za-z_]\w*)\b", ft):
                    if nested not in visited:
                        stack.append(nested)
    return True


def parse_pointer_type(
    qual_type: str,
    desugared: str,
    record_layouts: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Tuple[bool, int, int, Optional[str]]]:
    """
    Returns (is_const_pointee, elem_size, elem_align, struct_name_or_None)
    if pointer to known scalar or known struct, or None if unsupported.
    """
    for candidate in (qual_type, desugared):
        s = candidate.strip()
        if not s.endswith("*"):
            m = re.match(r"^(.*)\*\s*(const|restrict|volatile|\s)*$", s)
            if not m:
                continue
            pointee = m.group(1).strip()
        else:
            pointee = s[:-1].strip()
        is_const = bool(re.search(r"\bconst\b", pointee))
        base = strip_qualifiers(pointee)
        if base in SCALAR_TYPES:
            sz, al, _ = SCALAR_TYPES[base]
            return (is_const, sz, al, None)
        if record_layouts:
            sname = base[7:].strip() if base.startswith("struct ") else f"typedef:{base}"
            if sname in record_layouts:
                rl = record_layouts[sname]
                return (is_const, rl["sizeof"], rl["align"], sname)
    return None


def _find_matching_brace(text: str, brace_start: int) -> int:
    """Return index just after matching '}' for '{' at brace_start, skipping C string/char literals, or -1."""
    n = len(text)
    depth = 1
    i = brace_start + 1
    while i < n and depth > 0:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return i if depth == 0 else -1


def extract_pp_struct_defs(pp_text: str) -> Dict[str, str]:
    """Extract normalized preprocessed 'struct Name { ... }' bodies."""
    defs: Dict[str, str] = {}
    pat = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*\{")
    for m in pat.finditer(pp_text):
        sname = m.group(1)
        brace_start = m.end() - 1
        end_idx = _find_matching_brace(pp_text, brace_start)
        if end_idx > 0:
            defs[sname] = normalize_c_tokens(pp_text[brace_start:end_idx])
    return defs


def get_target_triple(target_flags: List[str]) -> str:
    cmd = [LLVM_CLANG, "-dumpmachine", *target_flags]
    return subprocess.check_output(cmd, text=True).strip()


def get_tool_fingerprint() -> str:
    parts = []
    for name, cmd in (
        ("clang", [LLVM_CLANG, "--version"]),
        ("pal", [PAL_BIN, "--version"]),
        ("fstar", [FSTAR_BIN, "--version"]),
    ):
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
            parts.append(f"{name}:{out.splitlines()[0].strip()}")
        except Exception:
            parts.append(f"{name}:unknown")
    return "|".join(parts)


def preprocess_tu_bytes(
    src_path: Path,
    extra_flags: List[str],
    with_c2pulse: bool,
    target_flags: Optional[List[str]] = None,
    isysroot: Optional[str] = None,
) -> bytes:
    sdk = isysroot if isysroot is not None else get_macos_sdk()
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    if target_flags:
        cmd += target_flags
    cmd += ["-E"]
    if with_c2pulse:
        cmd.append("-DC2PULSE")
    cmd += [*extra_flags, *pal_include_flags(PAL_ROOT, extra_flags, [src_path]), str(src_path)]
    res = subprocess.run(cmd, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"clang -E failed for {src_path}:\n{res.stderr.decode('utf-8', errors='replace')}"
        )
    return res.stdout


def preprocess_dD_lines(
    src_path: Path,
    extra_flags: List[str],
    target_flags: Optional[List[str]] = None,
    isysroot: Optional[str] = None,
) -> Optional[List[str]]:
    """
    Run `clang -E -dD` under the build configuration (without `-DC2PULSE`) so `#define`
    and `#undef` directives are preserved in source order alongside linemarkers.
    Returns None if preprocessing fails.
    """
    sdk = isysroot if isysroot is not None else get_macos_sdk()
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    if target_flags:
        cmd += target_flags
    cmd += ["-E", "-dD", *extra_flags, *pal_include_flags(PAL_ROOT, extra_flags, [src_path]), str(src_path)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return None
    return res.stdout.splitlines()


def get_macros_at_location(
    dd_lines: Optional[List[str]],
    target_file: str,
    target_line: int,
    target_source: Optional[str] = None,
    *, fallback_final: bool = False,
) -> Optional[Dict[str, Optional[str]]]:
    """
    Replay `#define` / `#undef` events from `clang -E -dD` output up to `(target_file, target_line)`
    and return the macro table active immediately before `target_line` is evaluated.
    Macros affected by `#pragma pop_macro(...)` in `target_source` before `target_line` are
    marked `None` (`unknown`) until subsequently redefined or undefined.
    With fallback_final, retain function-like signatures and use the final table if unmapped.
    """
    if dd_lines is None:
        return None
    target_resolved = str(Path(target_file).resolve())
    pop_events: List[Tuple[int, str]] = []
    if target_source:
        for idx, raw_ln in enumerate(target_source.splitlines(), start=1):
            if idx >= target_line:
                break
            for pm in re.finditer(r'\bpop_macro\s*\(\s*\\?"([A-Za-z_][A-Za-z0-9_]*)\\?"\s*\)', raw_ln):
                pop_events.append((idx, pm.group(1)))
    pop_idx = 0

    resolved_cache: Dict[str, str] = {}
    cur_file = ""
    cur_line = 0
    macros: Dict[str, Optional[str]] = {}
    lm_re = re.compile(r'^#\s+(\d+)\s+"([^"]+)"')
    def_re = re.compile(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?(?:\s+(.*))?$")
    undef_re = re.compile(r"^#\s*undef\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    pop_re = re.compile(r'^#\s*pragma\s+pop_macro\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')

    def _apply_pending_pops(up_to_line: int) -> None:
        nonlocal pop_idx
        while pop_idx < len(pop_events) and pop_events[pop_idx][0] < up_to_line:
            macros[pop_events[pop_idx][1]] = None
            pop_idx += 1

    for line in dd_lines:
        m_lm = lm_re.match(line)
        if m_lm:
            new_line = int(m_lm.group(1))
            raw_file = m_lm.group(2)
            if raw_file.startswith("<") and raw_file.endswith(">"):
                new_file = raw_file
            else:
                if raw_file not in resolved_cache:
                    try:
                        resolved_cache[raw_file] = str(Path(raw_file).resolve())
                    except OSError:
                        resolved_cache[raw_file] = raw_file
                new_file = resolved_cache[raw_file]
            cur_file = new_file
            cur_line = new_line
            if cur_file == target_resolved:
                _apply_pending_pops(cur_line)
                if cur_line >= target_line:
                    return dict(macros)
            continue

        if cur_file == target_resolved:
            _apply_pending_pops(cur_line)
            if cur_line >= target_line:
                return dict(macros)

        if line.startswith("#"):
            m_def = def_re.match(line)
            if m_def:
                value = (m_def.group(2) or "").strip()
                if fallback_final and line[m_def.end(1):].startswith("("):
                    # Preserve the parameter list for integer suffix constructors.
                    value = line[m_def.end(1):]
                macros[m_def.group(1)] = value
            else:
                m_undef = undef_re.match(line)
                if m_undef:
                    macros.pop(m_undef.group(1), None)
                else:
                    m_pop = pop_re.match(line)
                    if m_pop:
                        macros[m_pop.group(1)] = None
        cur_line += 1
    return macros if fallback_final else None


def extract_cli_defines(extra_flags: List[str]) -> List[str]:
    """Extract effective user `-D` macro definitions from compiler flags (respecting `-U`)."""
    ordered: List[str] = []
    values: Dict[str, str] = {}
    i = 0
    n = len(extra_flags)
    while i < n:
        tok = extra_flags[i]
        if tok == "-D" and i + 1 < n:
            spec = extra_flags[i + 1]
            i += 2
        elif tok.startswith("-D") and len(tok) > 2:
            spec = tok[2:]
            i += 1
        elif tok == "-U" and i + 1 < n:
            name = extra_flags[i + 1].split("(", 1)[0].strip()
            values.pop(name, None)
            ordered = [k for k in ordered if k != name]
            i += 2
            continue
        elif tok.startswith("-U") and len(tok) > 2:
            name = tok[2:].split("(", 1)[0].strip()
            values.pop(name, None)
            ordered = [k for k in ordered if k != name]
            i += 1
            continue
        else:
            i += 1
            continue
        if "=" in spec:
            lhs, val = spec.split("=", 1)
        else:
            lhs, val = spec, "1"
        name = lhs.split("(", 1)[0].strip()
        if name:
            if name not in values:
                ordered.append(name)
            values[name] = f"{lhs}={val}"
    return [values[k] for k in ordered]


def strip_pal_from_preprocessed(pp_text: str) -> str:
    """Strip __attribute__((annotate("pal-..."))) and __pal_c_assert/pal_c_assert_enabled."""
    # Remove balanced __attribute__((annotate(...)))
    out = []
    i = 0
    n = len(pp_text)
    while i < n:
        m = re.match(r"__attribute(?:__)?\s*\(\(\s*annotate\s*\(", pp_text[i:])
        if m:
            j = i + m.end()
            depth = 3  # opened (( and (
            while j < n and depth > 0:
                if pp_text[j] == "(":
                    depth += 1
                elif pp_text[j] == ")":
                    depth -= 1
                j += 1
            out.append(" ")
            i = j
            continue
        out.append(pp_text[i])
        i += 1
    s = "".join(out)
    # Remove ({ }) empty blocks left by _assert / _ghost_stmt
    s = re.sub(r"\(\{\s*\{\s*\}\s*\}\)", "((void)0)", s)
    return s


_C_TOKEN_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"'
    r"|'(?:[^'\\]|\\.)*'"
    r"|[A-Za-z_]\w*"
    r"|\d+(?:\.\d*)?(?:[eEpP][+-]?\d+)?[A-Za-z0-9_]*"
    r"|<<=|>>=|\.\.\.|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[+\-*/%&|^]=|##"
    r"|[^\s]"
)


def _normalize_bool_tokens(tokens):
    return "\x00".join("bool" if t == "_Bool" else t for t in tokens.split("\x00"))


def normalize_c_tokens(s: str) -> str:
    """Tokenize C code while preserving string/char literal contents and operator token boundaries."""
    return "\x00".join(_C_TOKEN_RE.findall(s))


def extract_pp_function_bodies(pp_text: str, fn_names: Set[str], include_prefix: bool = False) -> Dict[str, str]:
    """
    Extract normalized tokens from each function name through its body, optionally including leading attributes.
    Scans only at brace depth 0 with balanced-parenthesis matching so calls inside control-flow
    statements (e.g. `if (fn(x)) { ... }` before a forward-declared definition) are never matched.
    """
    prefix_start = 0
    bodies: Dict[str, str] = {}
    if not fn_names:
        return bodies
    n = len(pp_text)
    i = 0
    brace_depth = 0
    in_str: Optional[str] = None
    in_line_comment = False
    in_block_comment = False

    def _skip_ws_and_comments(pos: int) -> int:
        while pos < n:
            ch = pp_text[pos]
            if ch in " \t\r\n":
                pos += 1
            elif ch == "/" and pos + 1 < n and pp_text[pos + 1] == "/":
                pos += 2
                while pos < n and pp_text[pos] != "\n":
                    pos += 1
            elif ch == "/" and pos + 1 < n and pp_text[pos + 1] == "*":
                pos += 2
                while pos + 1 < n and not (pp_text[pos] == "*" and pp_text[pos + 1] == "/"):
                    pos += 1
                pos = min(n, pos + 2)
            else:
                break
        return pos

    def _match_balanced_parens(pos: int) -> int:
        """Given pp_text[pos] == '(', return index immediately after matching ')' or -1."""
        depth = 0
        p = pos
        s_ch: Optional[str] = None
        while p < n:
            c = pp_text[p]
            if s_ch is not None:
                if c == "\\" and p + 1 < n:
                    p += 2
                    continue
                if c == s_ch:
                    s_ch = None
                p += 1
                continue
            if c in ('"', "'"):
                s_ch = c
                p += 1
                continue
            if c == "/" and p + 1 < n and pp_text[p + 1] == "/":
                p += 2
                while p < n and pp_text[p] != "\n":
                    p += 1
                continue
            if c == "/" and p + 1 < n and pp_text[p + 1] == "*":
                p += 2
                while p + 1 < n and not (pp_text[p] == "*" and pp_text[p + 1] == "/"):
                    p += 1
                p = min(n, p + 2)
                continue
            if c in (";", "{", "}"):
                return -1
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return p + 1
            p += 1
        return -1

    while i < n:
        ch = pp_text[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and i + 1 < n and pp_text[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and pp_text[i + 1] == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and i + 1 < n and pp_text[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "{":
            brace_depth += 1
            i += 1
            continue
        if ch == "}":
            brace_depth = max(0, brace_depth - 1)
            i += 1
            continue

        if brace_depth == 0 and ch == ";":
            prefix_start = i + 1
        if brace_depth == 0 and (ch.isalpha() or ch == "_"):
            start = i
            i += 1
            while i < n and (pp_text[i].isalnum() or pp_text[i] == "_"):
                i += 1
            ident = pp_text[start:i]
            if include_prefix or (ident in fn_names and ident not in bodies):
                p = _skip_ws_and_comments(i)
                if p < n and pp_text[p] == "(":
                    after_params = _match_balanced_parens(p)
                    if after_params != -1:
                        q = _skip_ws_and_comments(after_params)
                        # Allow optional trailing __attribute__((...)) / __attribute((...)) before '{'
                        while q < n and (
                            pp_text.startswith("__attribute__", q)
                            or pp_text.startswith("__attribute", q)
                        ):
                            attr_kw = "__attribute__" if pp_text.startswith("__attribute__", q) else "__attribute"
                            q = _skip_ws_and_comments(q + len(attr_kw))
                            if q < n and pp_text[q] == "(":
                                q2 = _match_balanced_parens(q)
                                if q2 == -1:
                                    q = -1
                                    break
                                q = _skip_ws_and_comments(q2)
                            else:
                                q = -1
                                break
                        if q != -1 and q < n and pp_text[q] == "{":
                            end_idx = _find_matching_brace(pp_text, q)
                            if end_idx > 0:
                                if ident in fn_names and ident not in bodies:
                                    bodies[ident] = normalize_c_tokens(pp_text[prefix_start if include_prefix else start:end_idx])
                                prefix_start = end_idx
                                i = end_idx
                                continue
            continue
        i += 1
    return bodies


def _detect_char_is_signed(target_flags, abi_flags, isysroot) -> Optional[bool]:
    sdk = isysroot if isysroot is not None else get_macos_sdk()
    cmd = [LLVM_CLANG, *(["-isysroot", sdk] if sdk else []), *target_flags, *abi_flags,
           "-dM", "-E", "-x", "c", "/dev/null"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
    except OSError:
        return None
    if res.returncode:
        return None
    return "#define __CHAR_UNSIGNED__ 1" not in res.stdout.splitlines()


def int_type_bounds(qual_type: str, desugared: str, char_is_signed: Optional[bool] = None) -> Optional[Tuple[int, int, bool]]:
    """Returns (min_val, max_val, is_signed) for known C integer types."""
    for candidate in (qual_type, desugared):
        base = strip_qualifiers(candidate)
        if base in SCALAR_TYPES and base not in ("float", "double"):
            sz, _, is_signed = SCALAR_TYPES[base]
            if base == "char":
                if char_is_signed is None:
                    return None
                is_signed = char_is_signed
            bits = sz * 8
            if is_signed:
                return (-(1 << (bits - 1)), (1 << (bits - 1)) - 1, True)
            return (0, (1 << bits) - 1, False)
    return None


def collect_ast_info(node: Dict[str, Any]) -> Dict[str, Any]:
    """Walk a FunctionDecl AST subtree to inspect annotations, calls, asm, etc."""
    info: Dict[str, Any] = {
        "annotations": set(),
        "has_asm": False,
        "has_indirect_call": False,
        "direct_callees": set(),
        "has_floating_point": False,
    }

    def walk(n: Any) -> None:
        if not isinstance(n, dict):
            return
        kind = n.get("kind", "")
        if kind == "AnnotateAttr":
            # In clang AST JSON, annotation string is in inner or we parse from source;
            # check both 'annotation' and text if present.
            pass
        if kind in ("GCCAsmStmt", "MSAsmStmt"):
            info["has_asm"] = True
        if kind == "CallExpr":
            inner = n.get("inner", [])
            callee_found = None
            if inner:
                c0 = inner[0]
                # Drill through ImplicitCastExpr
                while isinstance(c0, dict) and c0.get("kind") == "ImplicitCastExpr":
                    ci = c0.get("inner", [])
                    c0 = ci[0] if ci else {}
                if isinstance(c0, dict) and c0.get("kind") == "DeclRefExpr":
                    ref = c0.get("referencedDecl", {})
                    if ref.get("kind") == "FunctionDecl":
                        callee_found = ref.get("name")
            if callee_found:
                info["direct_callees"].add(callee_found)
            else:
                info["has_indirect_call"] = True
        qt = n.get("type", {}).get("qualType", "")
        if qt in ("float", "double", "long double"):
            info["has_floating_point"] = True
        for child in n.get("inner", []):
            walk(child)

    walk(node)
    return info


def extract_balanced_macro_calls(text: str, macro_name: str) -> List[str]:
    """Extract all top-level arguments to macro_name(...) with balanced parens."""
    results: List[str] = []
    pattern = re.compile(r"\b" + re.escape(macro_name) + r"\s*\(")
    pos = 0
    while True:
        m = pattern.search(text, pos)
        if not m:
            break
        start = m.end()
        depth = 1
        i = start
        while i < len(text) and depth > 0:
            ch = text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        if depth == 0:
            results.append(text[start : i - 1].strip())
            pos = i
        else:
            break
    return results


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    s = re.sub(r"//[^\n]*", " ", s)
    return s


def split_top_level_and(expr: str) -> List[str]:
    """Split an expression by top-level '&&', respecting parentheses."""
    parts: List[str] = []
    depth = 0
    start = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and expr[i : i + 2] == "&&":
            parts.append(expr[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def parse_int_const(tok: str) -> Optional[int]:
    tok = tok.strip()
    if tok in STD_INT_LIMITS:
        return STD_INT_LIMITS[tok]
    m = re.match(
        r"^(-?)(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)"
        r"(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?$",
        tok,
    )
    if not m:
        return None
    sign = -1 if m.group(1) == "-" else 1
    lit = m.group(2)
    try:
        if lit.startswith(("0x", "0X")):
            val = int(lit, 16)
        elif lit.startswith(("0b", "0B")):
            val = int(lit, 2)
        elif lit.startswith("0") and len(lit) > 1:
            val = int(lit, 8)
        else:
            val = int(lit, 10)
    except ValueError:
        return None
    return sign * val


def _is_supported_return_type(ret_qt: str, typedef_index: Dict[str, List[Dict[str, Any]]]) -> bool:
    cur = strip_qualifiers(ret_qt)
    seen = set()
    while cur and cur != "void":
        if cur in SCALAR_TYPES or ("*" in cur and "(" not in cur):
            return True
        if cur.startswith("enum "):
            return "(" not in cur or cur.startswith(
                (
                    "enum (unnamed at ",
                    "enum (unnamed enum at ",
                    "enum (anonymous at ",
                    "enum (anonymous enum at ",
                )
            )
        if cur in seen:
            return False
        seen.add(cur)
        definitions = set()
        for td in typedef_index.get(cur, []):
            typ = td.get("type", {})
            underlying = typ.get("desugaredQualType")
            if not underlying or underlying == cur:
                underlying = typ.get("qualType")
            if not underlying:
                return False
            definitions.add(strip_qualifiers(underlying))
        if len(definitions) != 1:
            return False
        cur = definitions.pop()
    return True


def _is_unsigned_c_literal(tok: str, val: int) -> bool:
    if tok in {"UINT8_MAX", "UINT16_MAX", "UINT32_MAX", "UINT_MAX", "ULONG_MAX",
               "UINT64_MAX", "SIZE_MAX", "UINTPTR_MAX"} or re.search(r"[uU][lL]*$", tok):
        return True
    return bool(re.match(r"-?0[xXbB0-9]", tok)) and (0x80000000 <= abs(val) <= 0xffffffff or abs(val) >= 1 << 63)


def _offset_comparison(expr: str, params: Dict[str, Dict[str, Any]]) -> Optional[Tuple[str, str, str, int]]:
    """Normalize one binary sum/difference to lhs op rhs + offset over integers."""
    parts = re.fullmatch(r"(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+)", expr)
    if not parts:
        return None
    left, op, right = parts.groups()
    atom = r"(?:[A-Za-z_]\w*\._length|\w+)"
    binary = rf"({atom})\s*([+-])\s*({atom})"
    match = re.fullmatch(binary, left)
    binary_on_left = match is not None
    if not match:
        match = re.fullmatch(binary, right)
        right, op = left, invert_op(op)
    if not match or not re.fullmatch(atom, right):
        return None
    x, sign, y = match.groups()
    # Reject directions where wrapping can turn a true wrapper check into false.
    length = any(t.endswith("._length") for t in (x, y, right))
    operands = [params[t] for t in (x, y, right) if t in params]
    if not length and any(not p.get("is_signed") for p in operands):
        if op not in ((">=", ">", "==") if sign == "-" else ("<=", "<", "==")):
            return None
    # x - y op c  <=>  x op y + c. Keep length on the left.
    if sign == "-" and x.endswith("._length"):
        lhs, rhs, literal = x, y, right
        if y not in params:
            rhs, literal = right, y
        factor = 1
    elif sign == "-" and y in params:
        # x - y op c  <=>  y inverse(op) x - c.
        lhs, rhs, literal, op, factor = y, x, right, invert_op(op), -1
    else:
        if sign == "+" and x not in params:
            x, y = y, x
        if (sign == "+" and op == "==" and x in params and right in params
                and params[x].get("is_signed") is False
                and params[x].get("max_val", -1) < params[right].get("max_val", 0)):
            return None
        lhs, rhs, literal, op = right, x, y, invert_op(op)
        factor = 1 if sign == "+" else -1
        if binary_on_left and not lhs.endswith("._length"):
            lhs, rhs, op, factor = rhs, lhs, invert_op(op), -factor
    if re.search(r"[uUlL]$", literal):
        return None
    c = None if literal in params else parse_int_const(literal)
    if c is None or not 0 <= c <= CERT_INT64_MAX:
        return None
    if not length and any(p.get("is_signed") for p in operands) and _is_unsigned_c_literal(literal, c):
        return None
    return lhs, op, rhs, factor * c


def invert_op(op: str) -> str:
    return {
        "==": "==",
        "!=": "!=",
        "<": ">",
        "<=": ">=",
        ">": "<",
        ">=": "<=",
    }[op]


def to_icmp_op(op: str, is_signed: bool) -> str:
    if op == "==":
        return "eq"
    if op == "!=":
        return "ne"
    prefix = "s" if is_signed else "u"
    return prefix + {"<": "lt", "<=": "le", ">": "gt", ">=": "ge"}[op]


def unwrap_parens(s: str) -> str:
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if depth == 0 and idx < len(s) - 1:
                balanced = False
                break
        if balanced:
            s = s[1:-1].strip()
        else:
            break
    return s


_PP_EXPR_KEYWORDS = frozenset(
    {
        "if",
        "ifdef",
        "ifndef",
        "elif",
        "defined",
        "C2PULSE",
        "__has_builtin",
        "__has_feature",
        "__has_attribute",
        "__has_c_attribute",
        "__has_extension",
        "__has_include",
        "__has_include_next",
    }
)


_PP_HAS_QUERY_RE = re.compile(
    r"\b(?:__has_builtin|__has_feature|__has_attribute|__has_c_attribute|"
    r"__has_extension|__has_include|__has_include_next)\s*\([^)]*\)"
)
_CHAR_LITERAL_RE = re.compile(r"'(?:[^'\\]|\\.)*'")


def _extract_directive_macros(directive: str) -> List[str]:
    """Return ordered unique non-C2PULSE macro identifiers referenced by a preprocessor conditional."""
    body = _CHAR_LITERAL_RE.sub(" ", _PP_HAS_QUERY_RE.sub(" ", strip_c_comments(directive)))
    seen: Set[str] = set()
    out: List[str] = []
    for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", body):
        if ident in _PP_EXPR_KEYWORDS or ident in seen:
            continue
        seen.add(ident)
        out.append(ident)
    return out


def _logical_pp_lines(text: str, base_line: int = 1) -> List[Tuple[int, str]]:
    """
    Convert raw C source text into logical lines following C translation phases 2-3:
      1. Splice backslash-newline continuations WITHOUT inserting spaces (so `#ifd\\n ef` -> `#ifdef`).
      2. Replace C comments (`/* ... */` and `// ...`) with a single space while preserving
         newlines and string/char literals (so `/**/ #ifdef` and `# /**/ ifdef` normalize cleanly).
      3. Normalize leading C digraph `%:` to `#`.
    Returns `(start_line_1based, stripped_logical_line)` pairs.
    """
    # Phase 2: splice backslash-newline while tracking original 1-based line numbers
    spliced_chars: List[str] = []
    char_lines: List[int] = []
    line_no = base_line
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            line_no += 1
            continue
        if ch == "\\" and i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
            i += 3
            line_no += 1
            continue
        spliced_chars.append(ch)
        char_lines.append(line_no)
        if ch == "\n":
            line_no += 1
        i += 1
    spliced = "".join(spliced_chars)

    # Phase 3: strip comments preserving newlines and string/char literals
    clean_chars: List[str] = []
    clean_lines: List[int] = []
    m = len(spliced)
    i = 0
    in_str: Optional[str] = None
    while i < m:
        ch = spliced[i]
        ln = char_lines[i]
        if in_str is not None:
            clean_chars.append(ch)
            clean_lines.append(ln)
            if ch == "\\" and i + 1 < m:
                clean_chars.append(spliced[i + 1])
                clean_lines.append(char_lines[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            clean_chars.append(ch)
            clean_lines.append(ln)
            i += 1
            continue
        if ch == "/" and i + 1 < m and spliced[i + 1] == "/":
            clean_chars.append(" ")
            clean_lines.append(ln)
            i += 2
            while i < m and spliced[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < m and spliced[i + 1] == "*":
            clean_chars.append(" ")
            clean_lines.append(ln)
            i += 2
            while i + 1 < m and not (spliced[i] == "*" and spliced[i + 1] == "/"):
                if spliced[i] == "\n":
                    clean_chars.append("\n")
                    clean_lines.append(char_lines[i])
                i += 1
            i = min(m, i + 2)
            continue
        clean_chars.append(ch)
        clean_lines.append(ln)
        i += 1

    # Split into lines with original start line numbers and normalize leading `%:` digraph
    out: List[Tuple[int, str]] = []
    cur_buf: List[str] = []
    cur_start: Optional[int] = None
    for ch, ln in zip(clean_chars, clean_lines):
        if ch == "\n":
            s = "".join(cur_buf).strip()
            if s.startswith("%:"):
                s = "#" + s[2:]
            out.append((cur_start if cur_start is not None else ln, s))
            cur_buf = []
            cur_start = None
        else:
            if cur_start is None:
                cur_start = ln
            cur_buf.append(ch)
    if cur_buf:
        s = "".join(cur_buf).strip()
        if s.startswith("%:"):
            s = "#" + s[2:]
        out.append((cur_start if cur_start is not None else line_no, s))
    return out


def has_non_pal_preprocessor_conditional(text: str) -> bool:
    """
    Return True if `text` (e.g., a function signature before `{`) contains any preprocessor
    conditional (`#if`/`#ifdef`/`#ifndef`/`#elif`) or unmatched `#else`/`#endif` fragment
    other than pure `#ifdef C2PULSE` / `#if defined(C2PULSE)` blocks wrapping only PAL
    annotation macros with no `#else`/`#elif`.
    """
    logical_lines = _logical_pp_lines(text, base_line=1)
    in_pure_c2p = False
    for _line_no, s in logical_lines:
        if in_pure_c2p:
            if re.match(r"^#\s*(if|ifdef|ifndef|else|elif)\b", s):
                return True
            if re.match(r"^#\s*endif\b", s):
                in_pure_c2p = False
                continue
            if s and not re.match(
                r"^(_requires|_ensures|_invariant|_decreases|_assert|_ghost_stmt)\b",
                s,
            ):
                return True
            continue
        if re.match(r"^#\s*(if|ifdef|ifndef|else|elif|endif)\b", s):
            is_simple_c2p = bool(
                re.match(r"^#\s*ifdef\s+C2PULSE\s*$", s)
                or re.match(r"^#\s*if\s+defined\s*(?:\(\s*C2PULSE\s*\)|\s+C2PULSE)\s*$", s)
            )
            if is_simple_c2p:
                in_pure_c2p = True
            else:
                return True
    return False


def find_c2pulse_directives(fn_text: str, base_line: int = 1) -> List[Dict[str, Any]]:
    """
    Find all non-pure-PAL preprocessor conditionals referencing `C2PULSE` (and any sibling
    `#elif` branches in the same conditional group) inside `fn_text`.
    Pure `#ifdef C2PULSE` / `#if defined(C2PULSE)` blocks containing only PAL annotation
    macros (`_requires`, `_ensures`, `_invariant`, `_decreases`, `_assert`, `_ghost_stmt`)
    and no `#else`/`#elif` are excluded.
    """
    logical_lines = _logical_pp_lines(fn_text, base_line=base_line)
    findings: List[Dict[str, Any]] = []
    in_pure_c2p = False
    pure_c2p_depth = 0
    pure_c2p_start: Optional[Tuple[int, str]] = None
    pure_c2p_recorded = False
    # Track nesting depth of active non-pure C2PULSE conditional groups so sibling #elif branches are recorded
    c2p_group_depths: List[int] = []
    pp_depth = 0

    for line_no, s in logical_lines:
        if in_pure_c2p:
            if re.match(r"^#\s*(if|ifdef|ifndef)\b", s):
                pure_c2p_depth += 1
                pp_depth += 1
                if not pure_c2p_recorded and pure_c2p_start is not None:
                    findings.append(
                        {
                            "line": pure_c2p_start[0],
                            "directive": pure_c2p_start[1],
                            "macros": _extract_directive_macros(pure_c2p_start[1]),
                        }
                    )
                    pure_c2p_recorded = True
                continue
            if re.match(r"^#\s*endif\b", s):
                pp_depth = max(0, pp_depth - 1)
                if pure_c2p_depth == 0:
                    in_pure_c2p = False
                    pure_c2p_start = None
                    pure_c2p_recorded = False
                else:
                    pure_c2p_depth -= 1
                continue
            if pure_c2p_depth == 0 and re.match(r"^#\s*(else|elif)\b", s):
                if not pure_c2p_recorded and pure_c2p_start is not None:
                    findings.append(
                        {
                            "line": pure_c2p_start[0],
                            "directive": pure_c2p_start[1],
                            "macros": _extract_directive_macros(pure_c2p_start[1]),
                        }
                    )
                    pure_c2p_recorded = True
                if re.match(r"^#\s*elif\b", s):
                    findings.append(
                        {
                            "line": line_no,
                            "directive": s,
                            "macros": _extract_directive_macros(s),
                        }
                    )
                continue
            if s and not re.match(
                r"^(_requires|_ensures|_invariant|_decreases|_assert|_ghost_stmt)\b",
                s,
            ):
                if not pure_c2p_recorded and pure_c2p_start is not None:
                    findings.append(
                        {
                            "line": pure_c2p_start[0],
                            "directive": pure_c2p_start[1],
                            "macros": _extract_directive_macros(pure_c2p_start[1]),
                        }
                    )
                    pure_c2p_recorded = True
            continue

        if re.match(r"^#\s*(if|ifdef|ifndef)\b", s):
            pp_depth += 1
            if re.search(r"\bC2PULSE\b", s):
                is_simple_ifdef = bool(
                    re.match(r"^#\s*ifdef\s+C2PULSE\s*$", s)
                    or re.match(r"^#\s*if\s+defined\s*(?:\(\s*C2PULSE\s*\)|\s+C2PULSE)\s*$", s)
                )
                if is_simple_ifdef:
                    in_pure_c2p = True
                    pure_c2p_depth = 0
                    pure_c2p_start = (line_no, s)
                    pure_c2p_recorded = False
                else:
                    c2p_group_depths.append(pp_depth)
                    findings.append(
                        {
                            "line": line_no,
                            "directive": s,
                            "macros": _extract_directive_macros(s),
                        }
                    )
            continue

        if re.match(r"^#\s*elif\b", s):
            if re.search(r"\bC2PULSE\b", s) or (c2p_group_depths and c2p_group_depths[-1] == pp_depth):
                if not (c2p_group_depths and c2p_group_depths[-1] == pp_depth):
                    c2p_group_depths.append(pp_depth)
                findings.append(
                    {
                        "line": line_no,
                        "directive": s,
                        "macros": _extract_directive_macros(s),
                    }
                )
            continue

        if re.match(r"^#\s*endif\b", s):
            if c2p_group_depths and c2p_group_depths[-1] == pp_depth:
                c2p_group_depths.pop()
            pp_depth = max(0, pp_depth - 1)
    return findings


def check_c2pulse_divergence(fn_text: str) -> bool:
    """
    Return True if the function text contains any non-pure-PAL C2PULSE preprocessor
    conditional (#ifdef/#ifndef/#if/#elif C2PULSE).
    """
    return bool(find_c2pulse_directives(fn_text, base_line=1))


def _strip_fstar_comments(txt: str) -> str:
    """Strip nested (* ... *) comments and // line comments from F* source text."""
    out: List[str] = []
    i = 0
    n = len(txt)
    depth = 0
    in_str = False
    while i < n:
        if depth > 0:
            if txt[i : i + 2] == "(*":
                depth += 1
                i += 2
            elif txt[i : i + 2] == "*)":
                depth -= 1
                i += 2
                if depth == 0:
                    out.append(" ")
            else:
                i += 1
            continue
        if in_str:
            if txt[i] == "\\" and i + 1 < n:
                out.append(txt[i : i + 2])
                i += 2
            elif txt[i] == '"':
                in_str = False
                out.append(txt[i])
                i += 1
            else:
                out.append(txt[i])
                i += 1
            continue
        if txt[i : i + 2] == "(*":
            depth = 1
            i += 2
            continue
        if txt[i : i + 2] == "//":
            while i < n and txt[i] != "\n":
                i += 1
            continue
        if txt[i] == '"':
            in_str = True
        out.append(txt[i])
        i += 1
    return "".join(out)


def _index_annotate_attrs(
    ast: Dict[str, Any], default_file: Path, file_bytes_cache: Dict[str, bytes]
) -> Dict[int, str]:
    """
    Walk Clang's `-ast-dump=json` tree in preorder and resolve every `AnnotateAttr`
    node's exact annotation string (e.g. 'pal-requires', 'pal-refine') from its
    spellingLoc source slice. Fail-closed: returns '<unknown-annotate>' if unreadable.
    """
    last_file: List[Optional[str]] = [str(default_file.resolve())]
    resolve_cache: Dict[str, str] = {}
    ann_map: Dict[int, str] = {}

    def _visit_loc_for_spell(loc_obj: Any) -> Tuple[Optional[str], Optional[int], Optional[int]]:
        if not isinstance(loc_obj, dict):
            return last_file[0], None, None
        saved_file = last_file[0]
        spell_file: Optional[str] = None
        spell_off: Optional[int] = None
        spell_len: Optional[int] = None
        has_sub = False
        if "file" in loc_obj and isinstance(loc_obj["file"], str):
            last_file[0] = _resolve_file_str(loc_obj["file"], resolve_cache)
            saved_file = last_file[0]
        if "spellingLoc" in loc_obj and isinstance(loc_obj["spellingLoc"], dict):
            has_sub = True
            last_file[0] = saved_file
            spell_file, spell_off, spell_len = _visit_loc_for_spell(loc_obj["spellingLoc"])
        if "expansionLoc" in loc_obj and isinstance(loc_obj["expansionLoc"], dict):
            has_sub = True
            _visit_loc_for_spell(loc_obj["expansionLoc"])
        for k, v in loc_obj.items():
            if k in ("file", "spellingLoc", "expansionLoc", "includedFrom"):
                continue
            if isinstance(v, (dict, list)):
                _walk(v)
        if not has_sub:
            return (
                last_file[0],
                loc_obj.get("offset") if isinstance(loc_obj.get("offset"), int) else None,
                loc_obj.get("tokLen") if isinstance(loc_obj.get("tokLen"), int) else None,
            )
        return (
            spell_file if spell_file is not None else saved_file,
            spell_off,
            spell_len,
        )

    def _slice_annotation(
        f_path: Optional[str],
        b_off: Optional[int],
        e_off: Optional[int],
        e_len: Optional[int],
    ) -> str:
        if not f_path or b_off is None or e_off is None:
            return "<unknown-annotate>"
        raw = file_bytes_cache.get(f_path)
        if raw is None:
            try:
                raw = Path(f_path).read_bytes()
                file_bytes_cache[f_path] = raw
            except OSError:
                return "<unknown-annotate>"
        end_pos = e_off + (e_len if e_len is not None else 1)
        if b_off < 0 or end_pos > len(raw) or b_off >= end_pos:
            return "<unknown-annotate>"
        frag = strip_c_comments(raw[b_off:end_pos].decode("utf-8", errors="replace"))
        # Match first string literal argument to annotate("...") without matching comments
        m = re.search(r'"((?:[^"\\]|\\.)*)"', frag)
        if not m:
            return "<unknown-annotate>"
        raw_ann = m.group(1)
        if raw_ann.startswith("pal-") and ":" in raw_ann:
            return raw_ann.split(":", 1)[0]
        return raw_ann

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            kind = node.get("kind")
            b_info: Tuple[Optional[str], Optional[int], Optional[int]] = (None, None, None)
            e_info: Tuple[Optional[str], Optional[int], Optional[int]] = (None, None, None)
            for k, v in node.items():
                if k == "loc" and isinstance(v, dict):
                    _visit_loc_for_spell(v)
                elif k == "range" and isinstance(v, dict):
                    if "begin" in v and isinstance(v["begin"], dict):
                        b_info = _visit_loc_for_spell(v["begin"])
                    if "end" in v and isinstance(v["end"], dict):
                        e_info = _visit_loc_for_spell(v["end"])
                elif isinstance(v, (dict, list)):
                    _walk(v)
            if kind == "AnnotateAttr":
                if b_info[0] and e_info[0] and b_info[0] != e_info[0]:
                    ann_map[id(node)] = "<unknown-annotate>"
                else:
                    f_path = b_info[0] or e_info[0]
                    ann_map[id(node)] = _slice_annotation(f_path, b_info[1], e_info[1], e_info[2])
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(ast)
    return ann_map


def _index_ast_types(
    ast: Dict[str, Any],
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    """Index all TypedefDecl and complete RecordDecl nodes in the AST by name."""
    typedefs: Dict[str, List[Dict[str, Any]]] = {}
    records: Dict[str, List[Dict[str, Any]]] = {}

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            kind = node.get("kind")
            name = node.get("name")
            if kind == "TypedefDecl" and isinstance(name, str) and name:
                typedefs.setdefault(name, []).append(node)
            elif kind == "RecordDecl" and isinstance(name, str) and name:
                if node.get("completeDefinition") or any(
                    isinstance(c, dict) and c.get("kind") == "FieldDecl"
                    for c in node.get("inner", [])
                ):
                    records.setdefault(name, []).append(node)
            for c in node.get("inner", []):
                _walk(c)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(ast)
    return typedefs, records


def _collect_referenced_type_names(node: Any, out: Set[str]) -> None:
    """Collect candidate typedef/struct identifiers referenced anywhere in an AST subtree."""
    if isinstance(node, dict):
        t_obj = node.get("type")
        if isinstance(t_obj, dict):
            for key in ("qualType", "desugaredQualType"):
                val = t_obj.get(key)
                if isinstance(val, str):
                    for tok in re.findall(r"\b[A-Za-z_]\w*\b", val):
                        out.add(tok)
        for v in node.values():
            if isinstance(v, (dict, list)):
                _collect_referenced_type_names(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_referenced_type_names(item, out)


def audit_function_pal_annotations(
    decl: Dict[str, Any],
    req_exprs: List[str],
    ann_map: Dict[int, str],
    typedef_index: Dict[str, List[Dict[str, Any]]],
    record_index: Dict[str, List[Dict[str, Any]]],
) -> Tuple[bool, Optional[str], Dict[int, Set[str]], bool]:
    """
    Allowlist audit of ALL AnnotateAttr nodes affecting a FunctionDecl:
      - FunctionDecl direct attributes
      - ParmVarDecl attributes (returned per-param so callers never rely on text regex)
      - Transitive TypedefDecl attributes referenced by signature or body
      - Transitive RecordDecl & FieldDecl attributes referenced by signature or body
      - Function body (CompoundStmt) attributes
    Returns (ok, error_reason, param_anns_by_index, has_any_pal_annotation).
    """
    inner = decl.get("inner", [])
    has_any_pal = False

    # 1. FunctionDecl direct AnnotateAttr
    fn_req_count = 0
    for c in inner:
        if not isinstance(c, dict) or c.get("kind") != "AnnotateAttr":
            continue
        ann = ann_map.get(id(c), "<unknown-annotate>")
        if ann.startswith("pal-"):
            has_any_pal = True
        if ann in UNSOUND_PAL_ANNOTATIONS:
            return False, f"unsound_function_annotation:{ann}", {}, has_any_pal
        if ann not in ALLOWED_FN_ANNOTATIONS:
            return False, f"unsupported_function_annotation:{ann}", {}, has_any_pal
        if ann == "pal-requires":
            fn_req_count += 1
    if fn_req_count != len(req_exprs):
        return False, "macro_hidden_function_annotations", {}, has_any_pal

    # 2. ParmVarDecl AnnotateAttr
    param_anns: Dict[int, Set[str]] = {}
    parm_decls = [x for x in inner if isinstance(x, dict) and x.get("kind") == "ParmVarDecl"]
    for idx, pdecl in enumerate(parm_decls):
        pname = pdecl.get("name", f"arg{idx}")
        p_set: Set[str] = set()
        for pc in pdecl.get("inner", []):
            if not isinstance(pc, dict) or pc.get("kind") != "AnnotateAttr":
                continue
            ann = ann_map.get(id(pc), "<unknown-annotate>")
            if ann.startswith("pal-"):
                has_any_pal = True
            if ann not in ALLOWED_PARAM_ANNOTATIONS:
                return False, f"unsupported_param_annotation:{pname}:{ann}", {}, has_any_pal
            p_set.add(ann)
        param_anns[idx] = p_set

    # 3. Function body (CompoundStmt) AnnotateAttr
    def _audit_body(node: Any) -> Optional[str]:
        nonlocal has_any_pal
        if isinstance(node, dict):
            if node.get("kind") == "AnnotateAttr":
                ann = ann_map.get(id(node), "<unknown-annotate>")
                if ann.startswith("pal-"):
                    has_any_pal = True
                if ann in UNSOUND_PAL_ANNOTATIONS:
                    return f"unsound_body_annotation:{ann}"
                if ann not in ALLOWED_BODY_ANNOTATIONS:
                    return f"unsupported_body_annotation:{ann}"
            for v in node.values():
                if isinstance(v, (dict, list)):
                    err = _audit_body(v)
                    if err:
                        return err
        elif isinstance(node, list):
            for item in node:
                err = _audit_body(item)
                if err:
                    return err
        return None

    for c in inner:
        if isinstance(c, dict) and c.get("kind") == "CompoundStmt":
            berr = _audit_body(c)
            if berr:
                return False, berr, {}, has_any_pal

    # 4. Transitive TypedefDecl & RecordDecl / FieldDecl AnnotateAttr
    ref_names: Set[str] = set()
    _collect_referenced_type_names(decl, ref_names)
    visited_types: Set[str] = set()
    queue = list(ref_names)
    while queue:
        tname = queue.pop()
        if tname in visited_types:
            continue
        visited_types.add(tname)

        for td in typedef_index.get(tname, []):
            for tc in td.get("inner", []):
                if isinstance(tc, dict) and tc.get("kind") == "AnnotateAttr":
                    ann = ann_map.get(id(tc), "<unknown-annotate>")
                    return False, f"unsupported_typedef_annotation:{tname}:{ann}", {}, True
            sub_names: Set[str] = set()
            _collect_referenced_type_names(td, sub_names)
            for sn in sub_names:
                if sn not in visited_types:
                    queue.append(sn)

        def _audit_record_node(rd: Dict[str, Any], label: str) -> Optional[str]:
            for rc in rd.get("inner", []):
                if not isinstance(rc, dict):
                    continue
                rk = rc.get("kind")
                if rk == "AnnotateAttr":
                    ann = ann_map.get(id(rc), "<unknown-annotate>")
                    return f"unsupported_record_annotation:{label}:{ann}"
                if rk == "RecordDecl":
                    nested_lbl = rc.get("name") or f"{label}.<anon>"
                    nerr = _audit_record_node(rc, nested_lbl)
                    if nerr:
                        return nerr
                    continue
                if rk == "FieldDecl":
                    fname = rc.get("name", "<anon>")
                    for fc in rc.get("inner", []):
                        if isinstance(fc, dict) and fc.get("kind") == "AnnotateAttr":
                            ann = ann_map.get(id(fc), "<unknown-annotate>")
                            if ann not in ALLOWED_FIELD_ANNOTATIONS:
                                return f"unsupported_field_annotation:{label}.{fname}:{ann}"
                    sub_names = set()
                    _collect_referenced_type_names(rc, sub_names)
                    for sn in sub_names:
                        if sn not in visited_types:
                            queue.append(sn)
            return None

        for rd in record_index.get(tname, []):
            rerr = _audit_record_node(rd, tname)
            if rerr:
                return False, rerr, {}, True

    return True, None, param_anns, has_any_pal


def _strip_fixed_array_dims(t_str: str) -> Tuple[str, bool]:
    """Strip trailing fixed-size array dimensions `[N]` from a C type string."""
    s = t_str.strip()
    is_arr = False
    while True:
        m = re.match(r"^(.+?)\s*\[\s*\d+\s*\]$", s)
        if not m:
            break
        s = m.group(1).strip()
        is_arr = True
    return s, is_arr


def _resolve_typedef_chain(
    t_str: str, typedef_index: Dict[str, List[Dict[str, Any]]]
) -> Tuple[str, bool, bool]:
    """
    Resolve typedefs and fixed array dimensions to a fixpoint.
    Returns (resolved_base_type, saw_array, ambiguous_typedef).
    """
    cur = t_str.strip()
    saw_array = False
    seen: Set[str] = set()
    for _ in range(32):
        cur, arr = _strip_fixed_array_dims(cur)
        if arr:
            saw_array = True
        cur = strip_qualifiers(cur)
        if cur in seen:
            break
        seen.add(cur)
        if cur in SCALAR_TYPES or cur.startswith(("struct ", "union ")) or "*" in cur or "(" in cur:
            break
        tds = typedef_index.get(cur)
        if not tds:
            break
        if len(tds) > 1:
            return cur, saw_array, True
        td_type = tds[0].get("type", {})
        nxt = td_type.get("desugaredQualType") or td_type.get("qualType") or ""
        if not nxt or nxt == cur:
            break
        cur = nxt.strip()
    return cur, saw_array, False


def _audit_record_closure_no_unchecked_ptrs(
    struct_name: str,
    record_index: Dict[str, List[Dict[str, Any]]],
    typedef_index: Dict[str, List[Dict[str, Any]]],
    record_layouts: Dict[str, Dict[str, Any]],
    *,
    allowed_top_field_offsets: Optional[Set[int]] = None,
    allow_top_covered_ptrs: bool = False,
) -> Optional[str]:
    """
    Allowlist-based recursive audit of `struct_name` and all nested/anonymous records.
    Rejects:
      - ambiguous/shadowed struct names (multiple RecordDecls with same name)
      - unions, bitfields, flexible array members, anonymous/unnamed typedef structs
      - ANY pointer-typed field (direct, nested, array-of-pointers, or via typedef)
        UNLESS it is a direct top-level non-array field of a non-array, non-nullable
        struct parameter whose offset is covered in `allowed_top_field_offsets` (and
        whose pointee struct itself passes this audit).
      - Any field type that cannot be resolved to a known scalar, safe struct, or
        covered top-level pointer.
    """
    visited: Set[Tuple[str, bool]] = set()
    stack: List[Tuple[str, bool]] = [(struct_name, allow_top_covered_ptrs)]

    def _audit_record_children(
        rd: Dict[str, Any], cur_label: str, is_top: bool, rl_fields: Dict[str, Any]
    ) -> Optional[str]:
        if rd.get("tagUsed") == "union":
            return f"unsupported_union_in_struct:{cur_label}"
        for child in rd.get("inner", []):
            if not isinstance(child, dict):
                continue
            ckind = child.get("kind")
            if ckind == "RecordDecl":
                if child.get("tagUsed") == "union":
                    return f"unsupported_union_in_struct:{cur_label}"
                nested_lbl = child.get("name") or f"{cur_label}.<anon>"
                nerr = _audit_record_children(child, nested_lbl, False, {})
                if nerr:
                    return nerr
                continue
            if ckind != "FieldDecl":
                continue
            fname = child.get("name", "<anon>")
            if child.get("isBitfield"):
                return f"unsupported_bitfield_in_struct:{cur_label}.{fname}"
            t_obj = child.get("type", {})
            qt = t_obj.get("qualType", "")
            dt = t_obj.get("desugaredQualType", qt)
            if re.search(r"\[\s*\]", qt) or re.search(r"\[\s*\]", dt):
                return f"unsupported_flexible_array_in_struct:{cur_label}.{fname}"

            resolved, saw_arr, ambig_td = _resolve_typedef_chain(dt or qt, typedef_index)
            if ambig_td:
                return f"ambiguous_typedef_in_struct:{cur_label}.{fname}"
            if "union " in resolved or "(unnamed union" in resolved or "(anonymous union" in resolved:
                return f"unsupported_union_in_struct:{cur_label}.{fname}"
            if "(unnamed struct" in resolved or "(anonymous struct" in resolved:
                # Inline anonymous struct fields are audited via child RecordDecl above;
                # reject if it came from an external unnamed typedef struct (`typedef struct {...} T`)
                # not defined as a direct child RecordDecl of `rd`.
                has_inline_anon = any(
                    isinstance(c, dict) and c.get("kind") == "RecordDecl" and not c.get("name")
                    for c in rd.get("inner", [])
                )
                if not has_inline_anon:
                    return f"unsupported_unnamed_struct_field:{cur_label}.{fname}"
                continue
            if "*" in resolved or "*" in qt or "*" in dt:
                finfo = rl_fields.get(fname)
                is_direct_covered = (
                    is_top
                    and not saw_arr
                    and allowed_top_field_offsets is not None
                    and finfo is not None
                    and finfo.get("offset") in allowed_top_field_offsets
                    and "[" not in qt
                    and "[" not in dt
                )
                if is_direct_covered:
                    fptr = parse_pointer_type(qt, dt, record_layouts)
                    if not fptr:
                        return f"unchecked_struct_pointer_field:{cur_label}.{fname}"
                    if fptr[3] is not None:
                        stack.append((fptr[3], False))
                    continue
                return f"unchecked_struct_pointer_field:{cur_label}.{fname}"
            if resolved in SCALAR_TYPES:
                continue
            m_st = re.match(r"^struct\s+([A-Za-z_]\w*)$", resolved)
            if m_st:
                stack.append((m_st.group(1), False))
                continue
            return f"unsupported_struct_field_type:{cur_label}.{fname}:{resolved}"
        return None

    while stack:
        cur, is_top = stack.pop()
        key = (cur, is_top)
        if key in visited:
            continue
        visited.add(key)

        rds = record_index.get(cur)
        rl = record_layouts.get(cur)
        if not rds:
            return f"unknown_struct_definition:{cur}"
        if len(rds) > 1:
            return f"ambiguous_struct_definition:{cur}"
        rl_fields = rl.get("fields", {}) if isinstance(rl, dict) else {}
        err = _audit_record_children(rds[0], cur, is_top, rl_fields)
        if err:
            return err
    return None


def audit_struct_fields_for_params(
    params: List[Dict[str, Any]],
    array_len_map: Dict[str, List[Tuple[str, int, int, int]]],
    member_regions: List[Dict[str, Any]],
    record_index: Dict[str, List[Dict[str, Any]]],
    typedef_index: Dict[str, List[Dict[str, Any]]],
    record_layouts: Dict[str, Dict[str, Any]],
) -> Optional[str]:
    """Ensure every pointer field in any struct parameter (including nested structs) is runtime-checked."""
    covered_by_param: Dict[int, Set[int]] = {}
    member_deref_params: Set[int] = set()
    for mc in member_regions:
        covered_by_param.setdefault(mc["base_param"], set()).add(mc["ptr_field_offset"])
        member_deref_params.add(mc["base_param"])
        if mc.get("len_kind") == "member" and "len_base_param" in mc:
            member_deref_params.add(mc["len_base_param"])

    for p in params:
        if not p["is_pointer"] or not p.get("struct_name"):
            continue
        sname = p["struct_name"]
        pidx = p["index"]
        if p.get("is_out") and pidx in member_deref_params:
            return f"out_struct_with_member_region:{p['name']}"
        if p["is_nullable"] and pidx in member_deref_params:
            return f"nullable_struct_with_member_region:{p['name']}"
        is_single_nonnull_struct = (
            (not p["is_array"])
            and (p["name"] not in array_len_map)
            and (not p["is_nullable"])
        )
        err = _audit_record_closure_no_unchecked_ptrs(
            sname,
            record_index,
            typedef_index,
            record_layouts,
            allowed_top_field_offsets=covered_by_param.get(pidx, set()),
            allow_top_covered_ptrs=is_single_nonnull_struct,
        )
        if err:
            return err
    return None


def audit_direct_callees(
    fn_name: str,
    candidates: Dict[str, Dict[str, Any]],
    all_defined_fn_names: Set[str],
) -> Tuple[Set[str], Set[str], Set[str]]:
    """
    Compute transitive candidate closure for `fn_name`, plus:
      - unverified_callees: in-TU defined functions that are not verified candidates
      - undefined_external_callees: callees with no definition in this TU not in ALLOWED_EXTERNAL_CALLEES
    """
    closure: Set[str] = set()
    unverified_callees: Set[str] = set()
    undefined_external_callees: Set[str] = set()
    stack = [fn_name]
    while stack:
        cur = stack.pop()
        if cur in closure:
            continue
        closure.add(cur)
        if cur in candidates:
            for callee in candidates[cur]["direct_callees"]:
                if callee in candidates:
                    if callee not in closure:
                        stack.append(callee)
                elif callee in all_defined_fn_names:
                    unverified_callees.add(callee)
                elif callee not in ALLOWED_EXTERNAL_CALLEES:
                    undefined_external_callees.add(callee)
    return closure, unverified_callees, undefined_external_callees


def run_clang_ast(
    src_path: Path,
    extra_flags: List[str],
    with_c2pulse: bool = True,
    target_flags: Optional[List[str]] = None,
    isysroot: Optional[str] = None,
) -> Dict[str, Any]:
    sdk = isysroot if isysroot is not None else get_macos_sdk()
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    if target_flags:
        cmd += target_flags
    cmd += [
        "-fsyntax-only",
        "-Xclang",
        "-ast-dump=json",
    ]
    if with_c2pulse:
        cmd.append("-DC2PULSE")
    cmd += [
        *extra_flags,
        *pal_include_flags(PAL_ROOT, extra_flags, [src_path]),
        str(src_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"clang AST dump failed for {src_path}:\n{res.stderr}")
    return json.loads(res.stdout)


def _path_is_within(path: Path, parent: Path) -> bool:
    """Return True if `path` equals `parent` or is inside `parent` (Python 3.8+ compatible)."""
    return path == parent or parent in path.parents


def _extract_isystem_dirs(flags: List[str]) -> List[Path]:
    """Extract resolved directories from -isystem / -isystem-after flags, skipping other option operands."""
    dirs: List[Path] = []
    i = 0
    n = len(flags)
    while i < n:
        a = flags[i]
        if a in ("-isystem", "-isystem-after") and i + 1 < n:
            dirs.append(Path(flags[i + 1]).resolve())
            i += 2
            continue
        if a.startswith("-isystem-after") and len(a) > len("-isystem-after"):
            dirs.append(Path(a[len("-isystem-after") :]).resolve())
            i += 1
            continue
        if a.startswith("-isystem") and len(a) > len("-isystem"):
            dirs.append(Path(a[len("-isystem") :]).resolve())
            i += 1
            continue
        if a in ALL_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        i += 1
    return dirs


def _is_header_in_scope(
    file_path: Path,
    verify_header_dirs: List[Path],
    system_dirs: List[Path],
) -> bool:
    """
    Return True if `file_path` is inside one of `verify_header_dirs` and is not excluded
    as a system/SDK/PAL header (unless the matched `verify_header_dirs` entry itself is
    located inside that system directory).
    """
    if not verify_header_dirs:
        return False
    matched_dirs = [d for d in verify_header_dirs if _path_is_within(file_path, d)]
    if not matched_dirs:
        return False
    for d in matched_dirs:
        excluded = any(
            _path_is_within(file_path, s) and not _path_is_within(d, s)
            for s in system_dirs
        )
        if not excluded:
            return True
    return False


def _resolve_file_str(raw_file: str, cache: Dict[str, str]) -> str:
    res = cache.get(raw_file)
    if res is None:
        res = str(Path(raw_file).resolve())
        cache[raw_file] = res
    return res


def _annotate_ast_files(
    ast: Dict[str, Any], default_file: Path
) -> Dict[int, Dict[str, Optional[str]]]:
    """
    Walk Clang's `-ast-dump=json` tree in exact JSON preorder to track Clang's stateful
    `LastLocFilename` across all nested nodes, `loc`, `range.begin`, `range.end`,
    `spellingLoc`, and `expansionLoc`. Returns a map keyed by `id(top_level_decl)` with:
      - `decl_file`: effective resolved file where the declaration is expanded
      - `begin_exp_file`, `begin_spell_file`, `end_exp_file`, `end_spell_file`
    """
    last_file: List[Optional[str]] = [str(default_file.resolve())]
    resolve_cache: Dict[str, str] = {}
    info: Dict[int, Dict[str, Optional[str]]] = {}
    top_ids: Set[int] = {id(d) for d in ast.get("inner", []) if isinstance(d, dict)}

    def _visit_loc(loc_obj: Any) -> Tuple[Optional[str], Optional[str]]:
        """Process a SourceLocation / PresumedLoc dict in JSON key order -> (exp_file, spell_file)."""
        if not isinstance(loc_obj, dict):
            return last_file[0], last_file[0]
        exp_f: Optional[str] = None
        spell_f: Optional[str] = None
        has_sub = False
        for k, v in loc_obj.items():
            if k == "file" and isinstance(v, str):
                last_file[0] = _resolve_file_str(v, resolve_cache)
            elif k == "expansionLoc" and isinstance(v, dict):
                has_sub = True
                exp_f, _ = _visit_loc(v)
            elif k == "spellingLoc" and isinstance(v, dict):
                has_sub = True
                spell_f, _ = _visit_loc(v)
            elif k == "includedFrom" and isinstance(v, dict):
                # Clang emits includedFrom without updating LastLocFilename for the parent loc;
                # do not clobber last_file with the includer.
                pass
            elif isinstance(v, (dict, list)):
                _walk(v)
        if not has_sub:
            return last_file[0], last_file[0]
        return (exp_f if exp_f is not None else last_file[0]), (
            spell_f if spell_f is not None else last_file[0]
        )

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            is_top = id(node) in top_ids
            decl_file: Optional[str] = None
            b_exp: Optional[str] = None
            b_spell: Optional[str] = None
            e_exp: Optional[str] = None
            e_spell: Optional[str] = None
            for k, v in node.items():
                if k == "loc" and isinstance(v, dict):
                    ef, _sf = _visit_loc(v)
                    if is_top:
                        decl_file = ef
                elif k == "range" and isinstance(v, dict):
                    for rk, rv in v.items():
                        if rk == "begin" and isinstance(rv, dict):
                            be, bs = _visit_loc(rv)
                            if is_top:
                                b_exp, b_spell = be, bs
                        elif rk == "end" and isinstance(rv, dict):
                            ee, es = _visit_loc(rv)
                            if is_top:
                                e_exp, e_spell = ee, es
                        elif isinstance(rv, (dict, list)):
                            _walk(rv)
                elif k == "file" and isinstance(v, str):
                    last_file[0] = _resolve_file_str(v, resolve_cache)
                elif isinstance(v, (dict, list)):
                    _walk(v)
            if is_top:
                info[id(node)] = {
                    "decl_file": decl_file if decl_file is not None else last_file[0],
                    "begin_exp_file": b_exp,
                    "begin_spell_file": b_spell,
                    "end_exp_file": e_exp,
                    "end_spell_file": e_spell,
                }
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(ast)
    return info


def _collect_decl_refs(node: Any, fn_out: Set[str], var_out: Set[str]) -> None:
    if isinstance(node, dict):
        if node.get("kind") == "DeclRefExpr":
            ref = node.get("referencedDecl", {})
            if isinstance(ref, dict):
                rkind = ref.get("kind")
                name = ref.get("name")
                if isinstance(name, str) and name:
                    if rkind == "FunctionDecl":
                        fn_out.add(name)
                    elif rkind == "VarDecl":
                        var_out.add(name)
        for v in node.values():
            _collect_decl_refs(v, fn_out, var_out)
    elif isinstance(node, list):
        for item in node:
            _collect_decl_refs(item, fn_out, var_out)


def _collect_reachable_functions(
    ast: Dict[str, Any],
    real_path: Path,
    ast_files: Optional[Dict[int, Dict[str, Optional[str]]]] = None,
) -> Set[str]:
    """
    Compute the set of function names reachable from declarations in `real_path`
    (and any non-static function definitions in the TU) by traversing DeclRefExpr edges
    across both FunctionDecls and global VarDecl initializers (e.g. function-pointer tables).
    """
    if ast_files is None:
        ast_files = _annotate_ast_files(ast, real_path)
    fn_to_fns: Dict[str, Set[str]] = {}
    fn_to_vars: Dict[str, Set[str]] = {}
    var_to_fns: Dict[str, Set[str]] = {}
    var_to_vars: Dict[str, Set[str]] = {}
    root_fns: Set[str] = set()
    root_vars: Set[str] = set()
    real_str = str(real_path.resolve())

    for decl in ast.get("inner", []):
        if not isinstance(decl, dict):
            continue
        current_file = ast_files.get(id(decl), {}).get("decl_file") or real_str
        kind = decl.get("kind")
        if kind == "FunctionDecl":
            inner = decl.get("inner", [])
            has_body = any(c.get("kind") == "CompoundStmt" for c in inner)
            fn_name = decl.get("name", "")
            if not has_body or not fn_name:
                continue
            frefs: Set[str] = set()
            vrefs: Set[str] = set()
            _collect_decl_refs(inner, frefs, vrefs)
            fn_to_fns.setdefault(fn_name, set()).update(frefs)
            fn_to_vars.setdefault(fn_name, set()).update(vrefs)
            if current_file == real_str or decl.get("storageClass") != "static":
                root_fns.add(fn_name)
        elif kind == "VarDecl":
            vname = decl.get("name", "")
            frefs = set()
            vrefs = set()
            _collect_decl_refs(decl.get("inner", []), frefs, vrefs)
            if vname:
                var_to_fns.setdefault(vname, set()).update(frefs)
                var_to_vars.setdefault(vname, set()).update(vrefs)
            if current_file == real_str or decl.get("storageClass") != "static":
                if vname:
                    root_vars.add(vname)
                root_fns.update(frefs)
                root_vars.update(vrefs)
        elif current_file == real_str:
            frefs = set()
            vrefs = set()
            _collect_decl_refs(decl, frefs, vrefs)
            root_fns.update(frefs)
            root_vars.update(vrefs)

    reachable_fns: Set[str] = set()
    visited_vars: Set[str] = set()
    fn_queue: List[str] = list(root_fns)
    var_queue: List[str] = list(root_vars)
    while fn_queue or var_queue:
        while fn_queue:
            fn = fn_queue.pop()
            if fn in reachable_fns:
                continue
            reachable_fns.add(fn)
            for nxt_fn in fn_to_fns.get(fn, ()):
                if nxt_fn not in reachable_fns:
                    fn_queue.append(nxt_fn)
            for nxt_v in fn_to_vars.get(fn, ()):
                if nxt_v not in visited_vars:
                    var_queue.append(nxt_v)
        while var_queue:
            vn = var_queue.pop()
            if vn in visited_vars:
                continue
            visited_vars.add(vn)
            for nxt_fn in var_to_fns.get(vn, ()):
                if nxt_fn not in reachable_fns:
                    fn_queue.append(nxt_fn)
            for nxt_v in var_to_vars.get(vn, ()):
                if nxt_v not in visited_vars:
                    var_queue.append(nxt_v)
    return reachable_fns


def extract_function_span_text_checked(
    src_bytes: bytes,
    func_node: Dict[str, Any],
    expected_file: str,
    file_info: Optional[Dict[str, Optional[str]]] = None,
) -> Optional[str]:
    """
    Extract exact raw source span for `func_node` from `src_bytes`, returning None
    (fail-closed) if macro expansion crosses files or offsets are out of bounds.
    """
    if file_info is not None:
        for k in ("decl_file", "begin_exp_file", "begin_spell_file", "end_exp_file", "end_spell_file"):
            v = file_info.get(k)
            if v is not None and v != expected_file:
                return None
    rng = func_node.get("range", {})
    begin = rng.get("begin", {})
    end = rng.get("end", {})
    for bound in (begin, end):
        for sub_key in ("expansionLoc", "spellingLoc"):
            sub = bound.get(sub_key)
            if isinstance(sub, dict) and "file" in sub:
                if str(Path(sub["file"]).resolve()) != expected_file:
                    return None
        if "file" in bound and str(Path(bound["file"]).resolve()) != expected_file:
            return None
    b_off = begin.get("offset")
    if b_off is None:
        b_off = begin.get("expansionLoc", {}).get("offset")
    e_off = end.get("offset")
    if e_off is None:
        e_off = end.get("expansionLoc", {}).get("offset")
    e_len = end.get("tokLen")
    if e_len is None:
        e_len = end.get("expansionLoc", {}).get("tokLen", 1)
    if (
        not isinstance(b_off, int)
        or not isinstance(e_off, int)
        or not isinstance(e_len, int)
        or b_off < 0
        or e_off < b_off
        or e_off + e_len > len(src_bytes)
    ):
        return None
    return src_bytes[b_off : e_off + e_len].decode("utf-8", errors="replace")


def extract_function_span_text(
    src_bytes: bytes, func_node: Dict[str, Any]
) -> str:
    rng = func_node.get("range", {})
    begin = rng.get("begin", {})
    end = rng.get("end", {})
    b_off = begin.get("offset")
    if b_off is None:
        b_off = begin.get("expansionLoc", {}).get("offset", 0)
    e_off = end.get("offset")
    if e_off is None:
        e_off = end.get("expansionLoc", {}).get("offset", b_off)
    e_len = end.get("tokLen", 1)
    return src_bytes[b_off : e_off + e_len].decode("utf-8", errors="replace")


def extract_signature_text(func_text: str) -> str:
    """Return text of function header before the opening '{' of the body (skipping comments/strings)."""
    n = len(func_text)
    i = 0
    in_str: Optional[str] = None
    while i < n:
        ch = func_text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and func_text[i + 1] == "/":
            i += 2
            while i < n and func_text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and func_text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (func_text[i] == "*" and func_text[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        if ch == "{":
            return func_text[:i]
        i += 1
    return func_text


def extract_signature_text_from_ast(
    src_bytes: bytes,
    func_node: Dict[str, Any],
) -> Optional[str]:
    """
    Extract exact raw signature span from the start of `func_node` up to the opening `{`
    of its `CompoundStmt` body using Clang AST byte offsets. Returns None if unavailable.
    """
    begin = func_node.get("range", {}).get("begin", {})
    b_off = begin.get("offset")
    if b_off is None:
        b_off = begin.get("expansionLoc", {}).get("offset")
    body_node = next(
        (c for c in func_node.get("inner", []) if isinstance(c, dict) and c.get("kind") == "CompoundStmt"),
        None,
    )
    if body_node is None:
        return None
    body_begin = body_node.get("range", {}).get("begin", {})
    body_off = body_begin.get("offset")
    if body_off is None:
        body_off = body_begin.get("expansionLoc", {}).get("offset")
    if (
        not isinstance(b_off, int)
        or not isinstance(body_off, int)
        or b_off < 0
        or body_off < b_off
        or body_off > len(src_bytes)
    ):
        return None
    return src_bytes[b_off:body_off].decode("utf-8", errors="replace")


def run_pal_and_fstar(
    src_path: Path,
    func_names: List[str],
    extra_flags: List[str],
    cache_root: Path,
    tu_sha: str,
    tool_fp: str,
    raw_inputs_sha: str,
    use_cache: bool = True,
    target_triple: str = "",
    default_triple: str = "",
    isysroot: Optional[str] = None,
    default_sdk: Optional[str] = None,
    defer_cache_writes: Optional[List[Tuple[Path, str]]] = None,
) -> Tuple[bool, str]:
    """
    Runs `pal --portable --only-function ...` and `fstar.exe --report_assumes error`
    on the given function(s). Uses content-addressed cache keyed by TU SHA-256 + tool versions
    (bypassed when issuing HMAC-signed certificates).
    """
    if target_triple and default_triple and target_triple != default_triple:
        return False, f"unsupported non-default target triple for PAL verification: {target_triple}"
    if isysroot is not None and isysroot != default_sdk:
        return False, f"unsupported custom -isysroot for PAL verification: {isysroot}"

    key_input = json.dumps(
        {
            "rules_version": VERIFIER_RULES_VERSION,
            "tu_sha": tu_sha,
            "raw_inputs_sha": raw_inputs_sha,
            "tool_fp": tool_fp,
            "funcs": sorted(func_names),
            "flags": extra_flags,
            "pal_root": PAL_ROOT,
            "target_triple": target_triple,
            "isysroot": isysroot,
        },
        sort_keys=True,
    )
    cache_key = hashlib.sha256(key_input.encode()).hexdigest()[:24]
    cache_marker = cache_root / f"ok_{cache_key}.json"
    if use_cache and cache_marker.exists():
        return True, "cached"

    # Fail-closed if an ambient compile_commands.json / compile_flags.txt exists in src_path's
    # ancestor directories, because PAL's CompilationDatabase::autoDetectFromSource would
    # silently override flags. Otherwise pass src_path directly to preserve exact #include <...> / "..." order.
    for anc in (src_path.parent, *src_path.parent.parents):
        if (anc / "compile_commands.json").exists() or (anc / "compile_flags.txt").exists():
            return False, f"ambient compilation database in {anc} prevents deterministic PAL verification"

    with tempfile.TemporaryDirectory(prefix="pgs_verify_") as td:
        if use_cache:
            cache_root.mkdir(parents=True, exist_ok=True)
            fstar_cache = cache_root / "fstar_cache"
            fstar_cache.mkdir(parents=True, exist_ok=True)
        else:
            fstar_cache = Path(td) / "fstar_cache"
            fstar_cache.mkdir(parents=True, exist_ok=True)
        pulse_dir = Path(td) / "pulse"
        pulse_dir.mkdir()
        pal_cmd = [
            PAL_BIN,
            "-q",
            "--portable",
            "-DC2PULSE",
        ]
        extra_flags, _ = rewrite_iquote_for_pal(extra_flags)
        for fn in func_names:
            pal_cmd += ["--only-function", fn]
        # Forward supported flags (-I, -D, -include -> --include) to pal; fail-closed on unsupported PP flags.
        idx = 0
        while idx < len(extra_flags):
            fl = extra_flags[idx]
            if fl in ("-I", "-D") and idx + 1 < len(extra_flags):
                pal_cmd += [fl, extra_flags[idx + 1]]
                idx += 2
                continue
            if fl == "-include" and idx + 1 < len(extra_flags):
                pal_cmd += ["--include", extra_flags[idx + 1]]
                idx += 2
                continue
            if (fl.startswith("-I") and len(fl) > 2) or (fl.startswith("-D") and len(fl) > 2):
                pal_cmd.append(fl)
                idx += 1
                continue
            if fl.startswith("-include") and len(fl) > len("-include") and fl != "-include-pch":
                pal_cmd += ["--include", fl[len("-include"):]]
                idx += 1
                continue
            if fl == "--std" and idx + 1 < len(extra_flags):
                idx += 2
                continue
            if fl.startswith(("-std=", "--std=")):
                idx += 1
                continue
            if fl.startswith(ABI_FLAG_PREFIXES):
                return False, f"unsupported ABI flag for PAL verification: {fl}"
            return False, f"unsupported preprocessor flag for PAL verification: {fl}"
        if pal_include_flags(PAL_ROOT, extra_flags, [src_path]):
            pal_cmd += ["-I", f"{PAL_ROOT}/examples"]
        pal_cmd += [str(src_path), "-o", str(pulse_dir)]

        pal_res = subprocess.run(pal_cmd, capture_output=True, text=True)
        if pal_res.returncode != 0:
            return False, f"pal failed: {(pal_res.stderr or pal_res.stdout).strip()[:400]}"

        # Audit all transitively referenced generated .fst and .fsti modules for assume / admit.
        # Whenever `Func_<X>`, `FuncImpl_<X>`, or `FuncSpec_<X>` is referenced, check ALL
        # corresponding files (`Func_<X>.fst`, `Func_<X>.fsti`, `FuncImpl_<X>.fst`,
        # `FuncSpec_<X>.fst`) so an `open Func_ext` interface import cannot hide `assume`
        # in `FuncImpl_ext.fst`, while unrelated TU functions (e.g. `FuncImpl_main.fst`)
        # are not falsely flagged.
        checked_files: Set[str] = set()
        queue: List[str] = [f"Func_{fn}" for fn in func_names] + [f"FuncImpl_{fn}" for fn in func_names]
        queued_mods: Set[str] = set(queue)
        while queue:
            mod_name = queue.pop()
            # Expand Func_<X> / FuncImpl_<X> / FuncSpec_<X> to all sibling files
            m_fn = re.match(r"^Func(?:Impl|Spec)?_(.+)$", mod_name)
            if m_fn:
                stem = m_fn.group(1)
                candidates_files = [
                    pulse_dir / f"Func_{stem}.fst",
                    pulse_dir / f"Func_{stem}.fsti",
                    pulse_dir / f"FuncImpl_{stem}.fst",
                    pulse_dir / f"FuncImpl_{stem}.fsti",
                    pulse_dir / f"FuncSpec_{stem}.fst",
                    pulse_dir / f"FuncSpec_{stem}.fsti",
                ]
            else:
                candidates_files = [
                    pulse_dir / f"{mod_name}.fst",
                    pulse_dir / f"{mod_name}.fsti",
                ]
            for fst in candidates_files:
                if fst.name in checked_files or not fst.exists():
                    continue
                checked_files.add(fst.name)
                txt = fst.read_text(encoding="utf-8", errors="replace")
                stripped = _strip_fstar_comments(txt)
                if re.search(r"\b(?:admit|admitP|assume|magic|unsafe_coerce)\b", stripped):
                    return False, f"referenced module {fst.name} contains assume/admit"
                for dep_mod in re.findall(
                    r"\b((?:Func(?:Impl|Spec)?|Struct|Global|Let|Type)_[A-Za-z0-9_]+)\b",
                    stripped,
                ):
                    if dep_mod not in queued_mods:
                        queued_mods.add(dep_mod)
                        queue.append(dep_mod)

        # Verify each target function module with F* --report_assumes error
        for fn in func_names:
            target_fst = pulse_dir / f"Func_{fn}.fst"
            if not target_fst.exists():
                target_fst = pulse_dir / f"FuncImpl_{fn}.fst"
            if not target_fst.exists():
                return False, f"missing generated module Func_{fn}.fst / FuncImpl_{fn}.fst"
            fstar_cmd = [
                FSTAR_BIN,
                "--report_assumes",
                "error",
                "--include",
                f"{PAL_ROOT}/pulse",
                "--include",
                str(pulse_dir),
                "--cache_checked_modules",
                "--cache_dir",
                str(fstar_cache),
                str(target_fst),
            ]
            fstar_res = subprocess.run(fstar_cmd, capture_output=True, text=True)
            if fstar_res.returncode != 0:
                msg = (fstar_res.stderr or fstar_res.stdout).strip()
                return False, f"fstar failed on {fn}: {msg[-500:]}"

    cache_payload = json.dumps({"ok": True, "funcs": func_names})
    if defer_cache_writes is not None:
        defer_cache_writes.append((cache_marker, cache_payload))
    else:
        cache_marker.write_text(cache_payload)
    return True, "verified"


def run_pulse_equiv_check(
    pp_build_text: str,
    pp_verify_stripped: str,
    fn_name: str,
    extra_flags: List[str],
    target_triple: str,
    regions: List[Dict[str, Any]],
    member_regions: List[Dict[str, Any]],
    pulse_equiv_root: str,
) -> Tuple[bool, str, Optional[int]]:
    """
    Verify observational equivalence between the exact preprocessed shipped TU (`pp_build_text`,
    the same snapshot bound by `tu_sha256`) and the PAL-verified reference (`pp_verify_stripped`)
    using PulseEquiv's F*-verified LRAT checker.
    Returns (ok, detail, required_buffer_alignment_or_None). Fail-closed on any unsupported shape.
    """
    pequiv_script = Path(pulse_equiv_root) / "tools" / "pequiv-compare.py"
    if not pequiv_script.exists():
        return False, f"pulse_equiv_not_found:{pequiv_script}", None

    if member_regions:
        return False, "pulse_equiv_unsupported_member_regions", None

    if len(regions) == 0:
        contract_bytes = 0
    elif len(regions) == 1:
        r0 = regions[0]
        if r0.get("is_write") or r0.get("len_kind") != "const" or int(r0.get("len_const", 0)) <= 0:
            return False, "pulse_equiv_unsupported_region_contract", None
        contract_bytes = int(r0["len_const"]) * int(r0["elem_size"])
    else:
        return False, "pulse_equiv_unsupported_multi_region", None

    for fl in extra_flags:
        if fl.startswith(ABI_FLAG_PREFIXES):
            return False, f"pulse_equiv_unsupported_abi_flag:{fl}", None

    with tempfile.TemporaryDirectory(prefix="pgs_pequiv_") as td:
        side_a_c = Path(td) / "side_a_shipped.c"
        side_b_c = Path(td) / "side_b_c2pulse.c"
        side_a_c.write_text(pp_build_text, encoding="utf-8")
        side_b_c.write_text(pp_verify_stripped, encoding="utf-8")
        cmd = [
            sys.executable,
            str(pequiv_script),
            "--mode",
            "checked",
            "--json",
            "--a",
            str(side_a_c),
            fn_name,
            "--b",
            str(side_b_c),
            fn_name,
            "--target",
            target_triple,
            "--bytes",
            str(contract_bytes),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)

    try:
        payload = json.loads(res.stdout)
    except Exception:
        return False, f"pulse_equiv_invalid_output:rc={res.returncode}", None

    if not isinstance(payload, dict):
        return False, "pulse_equiv_non_object_output", None

    verdict = payload.get("verdict")
    proof_checked = payload.get("proof_checked") is True
    if res.returncode == 0 and verdict == "Equal (checked)" and proof_checked:
        contract = payload.get("contract")
        if not isinstance(contract, dict):
            return False, "pulse_equiv_missing_contract", None
        cb = contract.get("bytes")
        if type(cb) is not int or cb != contract_bytes:
            return False, "pulse_equiv_contract_bytes_mismatch", None
        req_align: Optional[int] = None
        if contract_bytes > 0:
            ca = contract.get("alignment")
            if type(ca) is not int or ca <= 0 or (ca & (ca - 1)) != 0:
                return False, "pulse_equiv_missing_or_invalid_alignment", None
            req_align = ca
        return True, "pulse-equiv-checked", req_align
    return False, f"pulse_equiv_rejected:{verdict if isinstance(verdict, str) and verdict else f'rc={res.returncode}'}", None


_AST_IGNORE_KEYS = {
    "id",
    "loc",
    "range",
    "previousDecl",
    "mangledName",
    "isReferenced",
    "isUsed",
    "referencedMemberDecl",
}


def _has_user_bool_type_decl(node: Any) -> bool:
    """
    Return True if the AST declares any user-defined typedef/struct/union/enum named `bool`.
    When False in both compared ASTs, Clang's `_Bool` vs `bool` type spelling is guaranteed
    to refer to the identical built-in boolean type.
    """
    if isinstance(node, dict):
        if node.get("kind") in ("TypedefDecl", "RecordDecl", "EnumDecl") and node.get("name") == "bool":
            return True
        for v in node.values():
            if isinstance(v, (dict, list)) and _has_user_bool_type_decl(v):
                return True
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)) and _has_user_bool_type_decl(item):
                return True
    return False


def _normalize_type_dict_bool(type_obj: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in sorted(type_obj.items()):
        if k in ("qualType", "desugaredQualType") and isinstance(v, str):
            out[k] = re.sub(r"\b_Bool\b", "bool", v)
        else:
            out[k] = v
    return out


def _canonicalize_ast_node(node: Any, normalize_builtin_bool: bool = False) -> Any:
    """Strip source locations and per-invocation pointer IDs while keeping all types, ops, and values."""
    if isinstance(node, dict):
        out: Dict[str, Any] = {}
        for k, v in sorted(node.items()):
            if k in _AST_IGNORE_KEYS or k.endswith("Id"):
                continue
            if normalize_builtin_bool and k in ("type", "argType") and isinstance(v, dict):
                out[k] = _normalize_type_dict_bool(v)
            else:
                out[k] = _canonicalize_ast_node(v, normalize_builtin_bool=normalize_builtin_bool)
        return out
    if isinstance(node, list):
        return [_canonicalize_ast_node(item, normalize_builtin_bool=normalize_builtin_bool) for item in node]
    return node


def _collect_referenced_enum_consts(node: Any, out: Set[str]) -> None:
    """Collect all EnumConstantDecl names referenced via DeclRefExpr within an AST subtree."""
    if isinstance(node, dict):
        if node.get("kind") == "DeclRefExpr":
            ref = node.get("referencedDecl", {})
            if isinstance(ref, dict) and ref.get("kind") == "EnumConstantDecl" and ref.get("name"):
                out.add(ref["name"])
        for v in node.values():
            _collect_referenced_enum_consts(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_referenced_enum_consts(item, out)


def _is_pal_annotate_attr(node: Any) -> bool:
    return isinstance(node, dict) and node.get("kind") == "AnnotateAttr"


def _is_pal_ghost_stmtexpr(node: Any) -> bool:
    """Return True if `node` is a PAL `_assert(...)` / `_ghost_stmt(...)` StmtExpr."""
    if not isinstance(node, dict) or node.get("kind") != "StmtExpr":
        return False
    inner = node.get("inner", [])
    if len(inner) != 1 or not isinstance(inner[0], dict) or inner[0].get("kind") != "CompoundStmt":
        return False
    stmts = inner[0].get("inner", [])
    if len(stmts) != 1 or not isinstance(stmts[0], dict) or stmts[0].get("kind") != "AttributedStmt":
        return False
    attr_inner = stmts[0].get("inner", [])
    attrs = [c for c in attr_inner if isinstance(c, dict) and c.get("kind") == "AnnotateAttr"]
    rest = [c for c in attr_inner if not (isinstance(c, dict) and c.get("kind") == "AnnotateAttr")]
    return (
        bool(attrs)
        and all(_is_pal_annotate_attr(a) for a in attrs)
        and len(rest) == 1
        and isinstance(rest[0], dict)
        and rest[0].get("kind") == "CompoundStmt"
        and not rest[0].get("inner")
    )


def _canonicalize_ast_strip_pal(node: Any, normalize_builtin_bool: bool = False) -> Any:
    """
    Canonicalize a Clang AST node while stripping ONLY PAL-specific annotations/ghost wrappers
    (`pal-*` AnnotateAttr, PAL-only AttributedStmt wrappers around loops/stmts, and `_assert`/
    `_ghost_stmt` StmtExprs) so `-DC2PULSE` and non-`C2PULSE` function ASTs can be compared
    for type, typedef, signedness, ConstantArrayType, linkage, and expression equivalence.
    """
    if isinstance(node, dict):
        kind = node.get("kind")
        if kind == "AttributedStmt":
            inner = node.get("inner", [])
            if isinstance(inner, list) and inner:
                kept = [c for c in inner if not _is_pal_annotate_attr(c)]
                if len(kept) == 1 and len(kept) < len(inner):
                    return _canonicalize_ast_strip_pal(kept[0], normalize_builtin_bool=normalize_builtin_bool)
        out: Dict[str, Any] = {}
        for k, v in sorted(node.items()):
            if k in _AST_IGNORE_KEYS or k.endswith("Id"):
                continue
            if k == "inner" and isinstance(v, list):
                filtered = [
                    _canonicalize_ast_strip_pal(item, normalize_builtin_bool=normalize_builtin_bool)
                    for item in v
                    if not _is_pal_annotate_attr(item) and not _is_pal_ghost_stmtexpr(item)
                ]
                if filtered:
                    out[k] = filtered
            elif normalize_builtin_bool and k in ("type", "argType") and isinstance(v, dict):
                out[k] = _normalize_type_dict_bool(v)
            else:
                out[k] = _canonicalize_ast_strip_pal(v, normalize_builtin_bool=normalize_builtin_bool)
        return out
    if isinstance(node, list):
        return [
            _canonicalize_ast_strip_pal(item, normalize_builtin_bool=normalize_builtin_bool)
            for item in node
            if not _is_pal_annotate_attr(item) and not _is_pal_ghost_stmtexpr(item)
        ]
    return node


def _collect_all_enum_decls(node: Any, enum_decl_by_const: Dict[str, Any]) -> None:
    """Recursively index all EnumDecl nodes (including RecordDecl-nested and local enums)."""
    if isinstance(node, dict):
        if node.get("kind") == "EnumDecl":
            canon_enum = _canonicalize_ast_node(node)
            for child in node.get("inner", []):
                if isinstance(child, dict) and child.get("kind") == "EnumConstantDecl" and child.get("name"):
                    cname = child["name"]
                    # Keep a list of canonical decls if the same enumerator name appears in multiple scopes
                    enum_decl_by_const.setdefault(cname, []).append(canon_enum)
        for v in node.values():
            if isinstance(v, (dict, list)):
                _collect_all_enum_decls(v, enum_decl_by_const)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                _collect_all_enum_decls(item, enum_decl_by_const)


def _collect_ast_func_decls_and_enums(
    ast: Dict[str, Any],
    real_path: Path,
    in_scope_fn: Optional[Callable[[str], bool]] = None,
    ast_files: Optional[Dict[int, Dict[str, Optional[str]]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Collect canonicalized FunctionDecl ASTs in `real_path` (and any in-scope verified
    headers when `in_scope_fn` is provided) plus a map from each EnumConstantDecl name
    to its enclosing canonicalized EnumDecl AST(s) across the entire TU (including nested
    RecordDecl and local enums).
    """
    if ast_files is None:
        ast_files = _annotate_ast_files(ast, real_path)
    fn_asts: Dict[str, Any] = {}
    enum_decl_by_const: Dict[str, Any] = {}
    _collect_all_enum_decls(ast, enum_decl_by_const)
    real_str = str(real_path.resolve())
    for decl in ast.get("inner", []):
        if not isinstance(decl, dict):
            continue
        current_file = ast_files.get(id(decl), {}).get("decl_file") or real_str
        kind = decl.get("kind")
        if kind == "FunctionDecl" and (
            in_scope_fn(current_file) if in_scope_fn is not None else current_file == real_str
        ):
            inner = decl.get("inner", [])
            fn_name = decl.get("name", "")
            if fn_name and not fn_name.startswith("__") and any(c.get("kind") == "CompoundStmt" for c in inner):
                fn_asts[fn_name] = _canonicalize_ast_node(decl)
    return fn_asts, enum_decl_by_const


def _enum_closure_matches(
    fn_ast: Any,
    verify_enums: Dict[str, Any],
    default_enums: Dict[str, Any],
) -> bool:
    """
    Compare the transitive closure of enclosing EnumDecls referenced by `fn_ast`,
    catching implicit enum value shifts, RecordDecl-nested enums, and cross-enum initializers.
    Fails closed if a referenced enumerator cannot be resolved in either map.
    """
    pending: Set[str] = set()
    _collect_referenced_enum_consts(fn_ast, pending)
    visited: Set[str] = set()
    while pending:
        cname = pending.pop()
        if cname in visited:
            continue
        visited.add(cname)
        v_decl = verify_enums.get(cname)
        d_decl = default_enums.get(cname)
        if v_decl is None or d_decl is None or v_decl != d_decl:
            return False
        nested: Set[str] = set()
        _collect_referenced_enum_consts(v_decl, nested)
        pending.update(nested - visited)
    return True


def _file_decls(ast, enums, *, strip_field_annotations=False):
    result = {("EnumConstantDecl", name): nodes for name, nodes in enums.items()}
    tags = {}

    def walk(node):
        yield node
        for child in node.get("inner", []):
            yield from walk(child)

    for node in walk(ast):
        kind = node.get("kind")
        if kind in ("RecordDecl", "EnumDecl") and "id" in node:
            canon = _canonicalize_ast_strip_pal if strip_field_annotations else _canonicalize_ast_node
            tags[node["id"]] = canon(node)
            if node.get("name"):
                result.setdefault((kind, node["name"]), []).append(tags[node["id"]])
    for decl in ast.get("inner", []):
        kind, name = decl.get("kind"), decl.get("name")
        if name and kind in ("VarDecl", "TypedefDecl"):
            entry = _canonicalize_ast_node(decl)
            if kind == "TypedefDecl":
                entry["resolvedTags"] = [tags[ref] for child in walk(decl)
                                         for ref in [child.get("decl", {}).get("id")] if ref in tags]
            result.setdefault((kind, name), []).append(entry)
    return result


def _referenced_decls_match(fn_ast, decls_a, decls_b, layouts_a, layouts_b, normalize_bool=False) -> bool:
    """Follow references through initializers, field types and typedef chains."""
    pending = set()
    visited = set()

    def collect(node):
        if isinstance(node, list):
            for child in node:
                collect(child)
        elif isinstance(node, dict):
            tag = node.get("decl", {})
            if tag.get("kind") in ("RecordDecl", "EnumDecl") and tag.get("name"):
                pending.add((tag["kind"], tag["name"]))
            ref = node.get("referencedDecl", {})
            if ref.get("kind") in ("VarDecl", "EnumConstantDecl"):
                pending.add((ref["kind"], ref.get("name")))
            for key, value in node.items():
                if key in ("qualType", "desugaredQualType"):
                    for name in re.findall(r"\b(?:struct|union)\s+(\w+)", value):
                        pending.add(("RecordDecl", name))
                    for name in re.findall(r"\benum\s+(\w+)", value):
                        pending.add(("EnumDecl", name))
                    for name in re.findall(r"\b[A-Za-z_]\w*", value):
                        pending.add(("TypedefDecl", name))
                else:
                    collect(value)

    collect(fn_ast)
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        left, right = decls_a.get(key), decls_b.get(key)
        if normalize_bool:
            left, right = (_canonicalize_ast_node(v, True) for v in (left, right))
        if left != right:
            return False
        if left is not None:
            if key[0] in ("RecordDecl", "TypedefDecl") and layouts_a.get(key[1]) != layouts_b.get(key[1]):
                return False
            collect(left)
    return True


def _raw_input_paths(src_path, configurations, target_flags, isysroot):
    # Clang dependency output names physical files even after #line remapping.
    paths = {src_path.resolve(strict=True)}
    for flags, pulse in configurations:
        deps = preprocess_tu_bytes(src_path, [*flags, "-M", "-MT", "pgs", "-MF", "-"],
                                   pulse, target_flags, isysroot)
        if not deps.startswith(b"pgs:"):
            raise RuntimeError("missing Clang dependency list")
        names = deps[4:].replace(b"\\\n", b" ")
        for token in re.findall(rb"(?:\\.|[^\s\\])+", names):
            raw = re.sub(rb"\\([ #\t\\])", rb"\1", token).replace(b"$$", b"$")
            path = Path(os.fsdecode(raw)).resolve(strict=True)
            if stat.S_ISREG(path.stat().st_mode):
                paths.add(path)
    return paths


def _compute_raw_inputs_sha256(paths) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths):
        for data in (os.fsencode(path), path.read_bytes()):
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)
    return digest.hexdigest()


def _limit_matches(macros: Optional[Dict[str, Optional[str]]], token: str) -> bool:
    if macros is None:
        return False
    if token not in macros:
        return True

    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            value = evaluate(node.operand)
            return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.BinOp):
            a, b = evaluate(node.left), evaluate(node.right)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
        raise ValueError

    expr = token
    seen = set()
    identifier = re.compile(r"\b[A-Za-z_]\w*\b")

    def constructor(match):
        definition = (macros.get(match[1]) or "").strip()
        if not re.fullmatch(
            r"\(\s*(\w+)\s*\)\s*(?:\(\s*\1\s*(?:##\s*[uUlL]+)?\s*\)|\1\s*(?:##\s*[uUlL]+)?)",
            definition,
        ):
            return match[0]
        return match[2]

    for _ in range(16):
        expr = re.sub(r"\b(\w+_C)\s*\(\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*\)", constructor, expr)
        if expr in seen:
            return False
        seen.add(expr)

        def expand(match):
            value = macros.get(match.group())
            if not value or len(value) > 4096:
                raise ValueError
            return " " + value + " "
        try:
            expr = identifier.sub(expand, expr).strip()
        except ValueError:
            return False
        if len(expr) > 4096:
            return False
        if not identifier.search(expr):
            break
    else:
        return False
    expr = re.sub(r"\b(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]+\b", r"\1", expr)
    if not re.fullmatch(r"[0-9a-fA-FxX()+*\s-]+", expr):
        return False
    try:
        return evaluate(ast.parse(expr, mode="eval").body) == STD_INT_LIMITS[token]
    except (SyntaxError, ValueError, RecursionError):
        return False


def _requires_macro_ok(lines: Optional[List[str]]) -> bool:
    if lines is None:
        return False
    for line in lines:
        if re.match(r"#define\s+__capture_args\b", line):
            if not re.fullmatch(r"#define\s+__capture_args(?:\([^)]*\))?\s+__COUNTER__\s*", line):
                return False
        if not re.match(r"#define\s+_requires\b", line):
            continue
        match = re.fullmatch(r"#define\s+_requires\(\s*([A-Za-z_]\w*)\s*\)\s*(.*)", line)
        if not match:
            return False
        param, body = match.groups()
        if not re.fullmatch(
            r'__attribute__\s*\(\s*\(\s*annotate\s*\(\s*"pal-requires"\s*'
            rf'(?:,\s*__capture_args\s*\(\s*{param}\s*\)\s*)?\)\s*\)\s*\)', body.strip()
        ):
            return False
    return True


def verify_file(
    src_path: Path,
    extra_flags: List[str],
    cache_root: Path,
    verbose: bool,
    use_cache: bool = True,
    use_pulse_equiv: bool = False,
    pulse_equiv_root: str = PULSE_EQUIV_ROOT,
    pp_flags: Optional[List[str]] = None,
    abi_flags: Optional[List[str]] = None,
    target_flags: Optional[List[str]] = None,
    isysroot: Optional[str] = None,
    verify_headers: Optional[List[Path]] = None,
    build_san_flags: Optional[List[str]] = None,
) -> Dict[str, Any]:
    real_path = src_path.resolve()
    src_bytes = real_path.read_bytes()
    file_bytes_cache: Dict[str, bytes] = {str(real_path): src_bytes}
    src_sha = hashlib.sha256(src_bytes).hexdigest()
    t_flags = list(target_flags or [])
    default_triple = get_target_triple([])
    target_triple = get_target_triple(t_flags) if t_flags else default_triple
    default_sdk = get_macos_sdk()
    effective_sdk = isysroot if isysroot is not None else default_sdk
    if pp_flags is None or abi_flags is None:
        split_pp, _, split_abi, _ = split_clang_flags(extra_flags)
        rec_pp_flags = split_pp if pp_flags is None else list(pp_flags)
        rec_abi_flags = split_abi if abi_flags is None else list(abi_flags)
    else:
        rec_pp_flags = list(pp_flags)
        rec_abi_flags = list(abi_flags)
    char_is_signed = _detect_char_is_signed(t_flags, rec_abi_flags, isysroot)
    tool_fp = get_tool_fingerprint()
    verify_header_dirs = [p.resolve() for p in (verify_headers or [])]
    system_dirs: List[Path] = _extract_isystem_dirs(extra_flags)
    if effective_sdk:
        system_dirs.append(Path(effective_sdk).resolve())
    if PAL_ROOT:
        system_dirs.append(Path(PAL_ROOT).resolve())
    for std_sys in ("/usr/include", "/usr/local/include"):
        if Path(std_sys).exists():
            system_dirs.append(Path(std_sys).resolve())

    def _is_in_scope_file(file_str: str) -> bool:
        if file_str == str(real_path):
            return True
        if not verify_header_dirs:
            return False
        return _is_header_in_scope(Path(file_str), verify_header_dirs, system_dirs)

    build_san_flags = effective_sanitizer_pp_flags(build_san_flags or [])
    build_flags = [*extra_flags, *build_san_flags]
    # Preprocess & AST-dump WITHOUT C2PULSE (exact compiled TU) first
    pp_build_bytes = preprocess_tu_bytes(
        real_path, build_flags, with_c2pulse=False, target_flags=t_flags, isysroot=isysroot
    )
    tu_sha = compute_tu_sha256(target_triple, rec_abi_flags, pp_build_bytes)
    pp_build = strip_linemarkers_for_analysis(pp_build_bytes.decode("utf-8", errors="replace"))
    pp_build_structs = extract_pp_struct_defs(pp_build)
    build_ast = run_clang_ast(
        real_path, build_flags, with_c2pulse=False, target_flags=t_flags, isysroot=isysroot
    )
    build_ast_files = _annotate_ast_files(build_ast, real_path)
    build_fn_asts, build_enum_asts = _collect_ast_func_decls_and_enums(
        build_ast, real_path, in_scope_fn=_is_in_scope_file, ast_files=build_ast_files
    )

    # Preprocess & AST-dump WITH -DC2PULSE. If a TU calls #ifndef C2PULSE helpers and fails to
    # parse under -DC2PULSE while parsing cleanly without -DC2PULSE, fail-closed with an
    # unverified certificate instead of crashing --pgs-auto-verify builds.
    try:
        pp_verify_bytes = preprocess_tu_bytes(
            real_path, extra_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
        )
        ast = run_clang_ast(
            real_path, extra_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
        )
    except RuntimeError:
        if verbose:
            print(
                f"  [UNVERIFIED-TU] {real_path}: -DC2PULSE AST parse failed "
                f"(#ifndef C2PULSE helpers); emitting fail-closed unverified certificate",
                file=sys.stderr,
            )
        return {
            "sha256": src_sha,
            "tu_sha256": tu_sha,
            "target_triple": target_triple,
            "isysroot": effective_sdk,
            "pp_flags": rec_pp_flags,
            "san_flags": build_san_flags,
            "abi_flags": rec_abi_flags,
            "functions": {},
        }

    ast_files = _annotate_ast_files(ast, real_path)
    pp_verify_sha = hashlib.sha256(pp_verify_bytes).hexdigest()
    pal_cache_tu_key = f"{tu_sha}:{pp_verify_sha}"
    pp_verify = strip_pal_from_preprocessed(
        strip_linemarkers_for_analysis(pp_verify_bytes.decode("utf-8", errors="replace"))
    )
    pp_verify_structs = extract_pp_struct_defs(pp_verify)

    # PAL uses its default standard and searches quote directories as -I.
    # Compare the exact PAL-equivalent flags against Clang so any
    # __STRICT_ANSI__ / __STDC_VERSION__ divergence in function bodies, signatures, typedefs,
    # enum constants, or struct layouts fails closed.
    has_explicit_std = extract_effective_std(rec_pp_flags) is not None
    pal_default_flags, has_iquote = rewrite_iquote_for_pal(extra_flags)
    configurations = [(build_flags, False), (extra_flags, True)]
    try:
        raw_paths = _raw_input_paths(real_path, configurations, t_flags, isysroot)
    except (OSError, RuntimeError):
        raw_paths = set()
    divergence = "iquote" if has_iquote else "std" if has_explicit_std else "palow"
    default_defs = {}
    pal_default_flags = [*pal_default_flags, "-DPALOW"]
    pal_default_failed = False
    pp_pal_default_text: Optional[str] = None
    pp_pal_default_structs: Dict[str, str] = {}
    pal_default_fn_asts: Dict[str, Any] = {}
    pal_default_enum_asts: Dict[str, Any] = {}
    verify_fn_asts, verify_enum_asts = _collect_ast_func_decls_and_enums(
        ast, real_path, in_scope_fn=_is_in_scope_file, ast_files=ast_files
    )
    can_norm_bool_c2p = not _has_user_bool_type_decl(build_ast) and not _has_user_bool_type_decl(ast)
    build_fn_asts_nopal = {
        k: _canonicalize_ast_strip_pal(v, normalize_builtin_bool=can_norm_bool_c2p)
        for k, v in build_fn_asts.items()
    }
    verify_fn_asts_nopal = {
        k: _canonicalize_ast_strip_pal(v, normalize_builtin_bool=can_norm_bool_c2p)
        for k, v in verify_fn_asts.items()
    }
    can_norm_bool_std = False
    pal_default_record_layouts: Dict[str, Dict[str, Any]] = {}
    pp_pal_def_bytes = b""
    pal_default_flags = strip_std_flags(pal_default_flags)
    try:
        pp_pal_def_bytes = preprocess_tu_bytes(
            real_path, pal_default_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
        )
        pp_pal_default_text = strip_pal_from_preprocessed(
            strip_linemarkers_for_analysis(pp_pal_def_bytes.decode("utf-8", errors="replace"))
        )
        pp_pal_default_structs = extract_pp_struct_defs(pp_pal_default_text)
        pal_default_ast = run_clang_ast(
            real_path, pal_default_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
        )
        pal_default_ast_files = _annotate_ast_files(pal_default_ast, real_path)
        default_defs = {d["name"]: d for d in pal_default_ast.get("inner", [])
                        if d.get("kind") == "FunctionDecl" and d.get("name")
                        and any(c.get("kind") == "CompoundStmt" for c in d.get("inner", []))}
        pal_default_fn_asts, pal_default_enum_asts = _collect_ast_func_decls_and_enums(
            pal_default_ast, real_path, in_scope_fn=_is_in_scope_file, ast_files=pal_default_ast_files
        )
        can_norm_bool_std = (
            not _has_user_bool_type_decl(ast) and not _has_user_bool_type_decl(pal_default_ast)
        )
        if can_norm_bool_std:
            pal_default_fn_asts = {
                k: _canonicalize_ast_node(v, normalize_builtin_bool=True)
                for k, v in pal_default_fn_asts.items()
            }
        pal_default_record_layouts = dump_record_layouts(
            real_path, pal_default_flags, target_flags=t_flags, isysroot=isysroot, with_c2pulse=True
        )
    except RuntimeError:
        pal_default_failed = True
    record_layouts = dump_record_layouts(
        real_path, build_flags, target_flags=t_flags, isysroot=isysroot, with_c2pulse=False
    )
    verify_record_layouts = dump_record_layouts(
        real_path, extra_flags, target_flags=t_flags, isysroot=isysroot, with_c2pulse=True
    )
    # Snapshot raw inputs before reading annotation text from headers or inspecting macros.
    try:
        if raw_paths and not pal_default_failed:
            configurations.append((pal_default_flags, True))
            raw_paths.update(_raw_input_paths(real_path, configurations[-1:], t_flags, isysroot))
        raw_inputs_sha = _compute_raw_inputs_sha256(raw_paths) if raw_paths else ""
        if real_path.read_bytes() != src_bytes:
            raw_inputs_sha = ""
    except (RuntimeError, OSError):
        raw_inputs_sha = ""

    ann_map = _index_annotate_attrs(ast, real_path, file_bytes_cache)
    typedef_index, record_index = _index_ast_types(ast)

    reachable_fn_names: Set[str] = (
        _collect_reachable_functions(ast, real_path, ast_files=ast_files) if verify_header_dirs else set()
    )

    # Collect all defined function names across the entire TU (to reject unverified in-TU callees)
    # and check for separate forward declarations with AnnotateAttr in scope.
    all_defined_fn_names: Set[str] = set()
    defined_names: Set[str] = set()
    fwd_annotated_names: Set[str] = set()
    for decl in ast.get("inner", []):
        if not isinstance(decl, dict) or decl.get("kind") != "FunctionDecl":
            continue
        inner = decl.get("inner", [])
        fn_name = decl.get("name", "")
        if not fn_name or fn_name.startswith("__"):
            continue
        has_body = any(c.get("kind") == "CompoundStmt" for c in inner)
        if has_body:
            all_defined_fn_names.add(fn_name)
        current_file = ast_files.get(id(decl), {}).get("decl_file") or str(real_path)
        if not _is_in_scope_file(current_file):
            continue
        if has_body:
            if current_file == str(real_path) or fn_name in reachable_fn_names:
                defined_names.add(fn_name)
        else:
            if any(c.get("kind") == "AnnotateAttr" for c in inner):
                fwd_annotated_names.add(fn_name)

    build_decls = _file_decls(build_ast, build_enum_asts, strip_field_annotations=True)
    verify_build_decls = _file_decls(ast, verify_enum_asts, strip_field_annotations=True)
    default_decls = {}
    default_tokens = {}
    verify_tokens = {}
    macro_views = [preprocess_dD_lines(real_path, ["-DC2PULSE", *extra_flags], t_flags, isysroot)]
    macro_ok = _requires_macro_ok(macro_views[0])
    if not pal_default_failed:
        verify_decls = _file_decls(ast, verify_enum_asts)
        default_decls = _file_decls(pal_default_ast, pal_default_enum_asts)
        macro_views.append(preprocess_dD_lines(real_path, ["-DC2PULSE", *pal_default_flags], t_flags, isysroot))
        macro_ok = macro_ok and _requires_macro_ok(macro_views[-1])

        def annotated_tokens(data: bytes) -> Dict[str, str]:
            text = strip_linemarkers_for_analysis(data.decode("utf-8", errors="surrogateescape"))
            tokens = extract_pp_function_bodies(text, defined_names, include_prefix=True)
            if can_norm_bool_std:
                return {k: _normalize_bool_tokens(v) for k, v in tokens.items()}
            return tokens

        verify_tokens = annotated_tokens(pp_verify_bytes)
        default_tokens = annotated_tokens(pp_pal_def_bytes)
        pal_cache_tu_key += ":" + hashlib.sha256(pp_pal_def_bytes).hexdigest()

    pp_build_bodies = extract_pp_function_bodies(pp_build, defined_names)
    pp_verify_bodies = extract_pp_function_bodies(pp_verify, defined_names)
    pp_pal_default_bodies = (
        extract_pp_function_bodies(pp_pal_default_text, defined_names)
        if pp_pal_default_text is not None
        else {}
    )

    # First pass: analyze every FunctionDecl defined in this file (and in-scope reachable headers)
    candidates: Dict[str, Dict[str, Any]] = {}
    if can_norm_bool_std:
        pp_pal_default_bodies = {k: _normalize_bool_tokens(v) for k, v in pp_pal_default_bodies.items()}
    results: Dict[str, Dict[str, Any]] = {}
    needs_pulse_equiv: Set[str] = set()
    cli_defines = extract_cli_defines(extra_flags)
    build_dd_loaded = False
    build_dd_lines: Optional[List[str]] = None

    def _get_build_dd_lines() -> Optional[List[str]]:
        nonlocal build_dd_loaded, build_dd_lines
        if not build_dd_loaded:
            build_dd_loaded = True
            build_dd_lines = preprocess_dD_lines(
                real_path, build_flags, target_flags=t_flags, isysroot=isysroot
            )
        return build_dd_lines

    def _func_start_line(src_bytes: bytes, func_node: Dict[str, Any]) -> int:
        begin = func_node.get("range", {}).get("begin", {})
        b_off = begin.get("offset")
        if b_off is None:
            b_off = begin.get("expansionLoc", {}).get("offset", 0)
        if not isinstance(b_off, int) or b_off < 0:
            return 1
        return src_bytes[:b_off].count(b"\n") + 1

    def _format_c2pulse_diagnostic(
        file_path: str,
        fn_start_line: int,
        directives: List[Dict[str, Any]],
    ) -> Tuple[Dict[str, Any], str]:
        dd_lines = _get_build_dd_lines() if directives else None
        diag: Dict[str, Any] = {}
        if directives:
            first = directives[0]
            loc = f"{file_path}:{first['line']}"
            diag["location"] = loc
            diag["directive"] = first["directive"]
            dir_entries: List[Dict[str, Any]] = []
            macro_states: Dict[str, str] = {}
            target_src_text = (
                file_bytes_cache[file_path].decode("utf-8", errors="replace")
                if file_path in file_bytes_cache
                else None
            )
            for d in directives:
                d_macros_map = (
                    get_macros_at_location(dd_lines, file_path, d["line"], target_source=target_src_text)
                    if d["macros"]
                    else None
                )
                d_states: Dict[str, str] = {}
                for m in d["macros"]:
                    if d_macros_map is None:
                        st = "unknown"
                    elif m in d_macros_map:
                        val = d_macros_map[m]
                        if val is None:
                            st = "unknown"
                        else:
                            st = "defined" if val == "" else f"defined({val})"
                    else:
                        st = "undefined"
                    d_states[m] = st
                    if m not in macro_states:
                        macro_states[m] = st
                entry: Dict[str, Any] = {
                    "location": f"{file_path}:{d['line']}",
                    "directive": d["directive"],
                }
                if d_states:
                    entry["macros"] = d_states
                dir_entries.append(entry)
            if len(dir_entries) > 1:
                diag["directives"] = dir_entries
            if macro_states:
                diag["macros"] = macro_states
        else:
            loc = f"{file_path}:{fn_start_line}"
            diag["location"] = loc
        if cli_defines:
            diag["active_defines"] = list(cli_defines)

        parts = [f"at {diag['location']}"]
        if "directive" in diag:
            parts.append(diag["directive"])
        if "macros" in diag:
            m_str = ", ".join(f"{k}={v}" for k, v in diag["macros"].items())
            parts.append(f"macros: {m_str}")
        if cli_defines:
            parts.append(f"-D: {', '.join(cli_defines)}")
        return diag, "; ".join(parts)

    for decl in ast.get("inner", []):
        if not isinstance(decl, dict) or decl.get("kind") != "FunctionDecl":
            continue
        decl_finfo = ast_files.get(id(decl))
        current_file = (decl_finfo.get("decl_file") if decl_finfo else None) or str(real_path)
        if not _is_in_scope_file(current_file):
            continue
        is_header_fn = current_file != str(real_path)
        # Only definitions (must have a CompoundStmt body)
        inner = decl.get("inner", [])
        has_body = any(c.get("kind") == "CompoundStmt" for c in inner)
        if not has_body:
            continue

        fn_name = decl.get("name", "")
        if not fn_name or fn_name.startswith("__"):
            continue
        if is_header_fn and fn_name not in reachable_fn_names:
            continue

        def mark_unverified(
            reason: str,
            diagnostic: Optional[Dict[str, Any]] = None,
            diag_summary: Optional[str] = None,
        ) -> None:
            entry: Dict[str, Any] = {"status": "unverified", "reason": reason}
            if diagnostic is not None:
                entry["diagnostic"] = diagnostic
            results[fn_name] = entry
            if verbose:
                suffix = f" ({diag_summary})" if diag_summary else ""
                print(f"  [UNVERIFIED] {fn_name}: {reason}{suffix}", file=sys.stderr)

        if not macro_ok:
            mark_unverified("tampered_pal_requires_macro")
            continue
        if not raw_inputs_sha:
            mark_unverified("raw_inputs_unavailable")
            continue
        if current_file not in file_bytes_cache:
            try:
                file_bytes_cache[current_file] = Path(current_file).read_bytes()
            except OSError:
                if not is_header_fn or any(c.get("kind") == "AnnotateAttr" for c in inner):
                    mark_unverified("header_source_unreadable")
                continue

        cur_bytes = file_bytes_cache[current_file]
        if is_header_fn:
            fn_text_opt = extract_function_span_text_checked(
                cur_bytes, decl, current_file, file_info=decl_finfo
            )
            if fn_text_opt is None:
                if any(c.get("kind") == "AnnotateAttr" for c in inner):
                    mark_unverified("macro_generated_or_span_unavailable")
                continue
            fn_text = fn_text_opt
        else:
            fn_text = extract_function_span_text(cur_bytes, decl)

        raw_sig_text_opt = extract_signature_text_from_ast(cur_bytes, decl)
        raw_sig_text = raw_sig_text_opt if raw_sig_text_opt is not None else extract_signature_text(fn_text)
        sig_text = strip_c_comments(raw_sig_text)
        body_text = strip_c_comments(fn_text)

        has_pal_ann_early = bool(
            re.search(
                r"\b(_requires|_ensures|_array|_arrayptr|_invariant|_pure|_total|_out|_nullable)\b",
                fn_text,
            )
        )
        if is_header_fn and not has_pal_ann_early:
            # Skip ordinary non-PAL static inline helpers in headers without polluting results.
            continue
        if is_header_fn and decl.get("storageClass") != "static":
            mark_unverified("non_static_header_function")
            continue

        if decl.get("variadic", False):
            mark_unverified("variadic_function")
            continue

        if re.search(r"\b(_pal_admit|_pal_ignore|_pal_overread)\b", body_text):
            mark_unverified("contains_pal_admit_or_ignore")
            continue

        fn_start_line = _func_start_line(cur_bytes, decl)
        if raw_sig_text_opt is None:
            mark_unverified("signature_span_unavailable")
            continue
        sig_c2p_directives = find_c2pulse_directives(raw_sig_text, base_line=fn_start_line)
        c2p_directives = find_c2pulse_directives(fn_text, base_line=fn_start_line)
        c2p_div = bool(c2p_directives)
        body_mismatch = (
            fn_name not in pp_build_bodies
            or fn_name not in pp_verify_bodies
            or pp_build_bodies[fn_name] != pp_verify_bodies[fn_name]
        )
        enum_mismatch = (
            fn_name in verify_fn_asts
            and not _enum_closure_matches(verify_fn_asts[fn_name], verify_enum_asts, build_enum_asts)
        )
        ast_mismatch = (
            fn_name not in build_fn_asts_nopal
            or fn_name not in verify_fn_asts_nopal
            or build_fn_asts_nopal[fn_name] != verify_fn_asts_nopal[fn_name]
        )
        # Signature-level C2PULSE conditionals can diverge in ways not visible in body/AST JSON
        # (e.g., macro-hidden _requires, [static N] array bounds, or nonnull(idx) attributes),
        # so always fail-closed on signature C2PULSE directives; only body-only conditionals
        # are allowed to pass when preprocessed body, PAL-stripped AST, and enums match.
        if sig_c2p_directives or body_mismatch or enum_mismatch or ast_mismatch:
            if not use_pulse_equiv:
                div_reason = (
                    "c2pulse_preprocessor_divergence"
                    if (sig_c2p_directives or (c2p_div and body_mismatch))
                    else (
                        "c2pulse_enum_divergence"
                        if enum_mismatch and not body_mismatch
                        else (
                            "c2pulse_ast_divergence"
                            if ast_mismatch and not body_mismatch
                            else "c2pulse_preprocessed_body_mismatch"
                        )
                    )
                )
                diag_obj, diag_msg = _format_c2pulse_diagnostic(
                    current_file,
                    fn_start_line,
                    sig_c2p_directives if sig_c2p_directives else c2p_directives,
                )
                mark_unverified(div_reason, diagnostic=diag_obj, diag_summary=diag_msg)
                continue
            needs_pulse_equiv.add(fn_name)

        conditional_sig = raw_sig_text
        if use_pulse_equiv and re.match(r"^(?:_pure|_requires\([^()\r\n]*\))[ \t]*\r?\n#[ \t]*endif[ \t]*\r?\n", raw_sig_text):
            # Clang starts the span at the first annotation, omitting its opening guard.
            # Only skip a complete annotation-only prefix with the actual guard present.
            begin = decl["range"]["begin"]
            start = begin.get("expansionLoc", begin).get("offset")
            if start is not None and re.search(rb"(?m)^#[ \t]*ifdef[ \t]+C2PULSE[ \t]*\r?\n[ \t]*\Z", cur_bytes[:start]):
                conditional_sig = raw_sig_text.split("\n", 2)[2]
        if has_non_pal_preprocessor_conditional(conditional_sig):
            diag_obj, diag_msg = _format_c2pulse_diagnostic(current_file, fn_start_line, [])
            mark_unverified("signature_preprocessor_conditional", diagnostic=diag_obj, diag_summary=diag_msg)
            continue

        req_exprs = extract_balanced_macro_calls(sig_text, "_requires")
        if pal_default_failed:
            mark_unverified(f"{divergence}_preprocessor_divergence")
            continue
        default_fn = default_defs.get(fn_name, {})
        default_file = pal_default_ast_files.get(id(default_fn), {}).get("decl_file") or str(real_path)
        default_sig = extract_signature_text_from_ast(cur_bytes, default_fn) if default_file == current_file else None
        if default_sig is None or extract_balanced_macro_calls(strip_c_comments(default_sig), "_requires") != req_exprs:
            mark_unverified(f"{divergence}_preprocessor_divergence")
            continue
        verify_fn_ast_for_std = (
            _canonicalize_ast_node(verify_fn_asts[fn_name], normalize_builtin_bool=True)
            if can_norm_bool_std and fn_name in verify_fn_asts
            else verify_fn_asts.get(fn_name)
        )
        if (
            fn_name not in verify_tokens
            or verify_tokens[fn_name] != default_tokens.get(fn_name)
            or not _referenced_decls_match(decl, verify_decls, default_decls, verify_record_layouts,
                                           pal_default_record_layouts, can_norm_bool_std)
            or fn_name not in pp_pal_default_bodies
            or (_normalize_bool_tokens(pp_verify_bodies.get(fn_name, "")) if can_norm_bool_std
                else pp_verify_bodies.get(fn_name)) != pp_pal_default_bodies[fn_name]
            or fn_name not in pal_default_fn_asts
            or verify_fn_ast_for_std != pal_default_fn_asts[fn_name]
        ):
            mark_unverified(f"{divergence}_preprocessor_divergence")
            continue
        # Compare transitive closure of enclosing EnumDecls referenced by this function
        if not _enum_closure_matches(verify_fn_asts[fn_name], verify_enum_asts, pal_default_enum_asts):
            mark_unverified(f"{divergence}_preprocessor_divergence")
            continue
        if (
            re.search(r"\b__builtin_(?:LINE|FILE|COLUMN)\b", body_text)
            or (fn_name in pp_build_bodies and re.search(r"\b__builtin_(?:LINE|FILE|COLUMN)\b", pp_build_bodies[fn_name]))
            or (fn_name in pp_verify_bodies and re.search(r"\b__builtin_(?:LINE|FILE|COLUMN)\b", pp_verify_bodies[fn_name]))
        ):
            mark_unverified("source_location_builtin")
            continue

        if fn_name in fwd_annotated_names:
            mark_unverified("annotated_separate_declaration")
            continue

        ast_info = collect_ast_info(decl)
        if ast_info["has_asm"]:
            mark_unverified("inline_assembly")
            continue
        if ast_info["has_indirect_call"]:
            mark_unverified("indirect_call")
            continue

        # Allowlist-audit ALL PAL annotations (function, params, body, referenced typedefs & structs/fields).
        limits = STD_INT_LIMITS.keys() & set(re.findall(r"\b\w+\b", " ".join(req_exprs)))
        if limits:
            source = cur_bytes.decode("utf-8", errors="surrogateescape")
            active = [get_macros_at_location(lines, current_file, fn_start_line, source, fallback_final=True)
                      for lines in [*macro_views, _get_build_dd_lines()]]
            invalid = next((tok for tok in sorted(limits)
                            if any(not _limit_matches(view, tok) for view in active)), None)
            if invalid:
                mark_unverified(f"redefined_std_int_limit:{invalid}")
                continue
        ann_ok, ann_err, param_anns, has_ast_pal = audit_function_pal_annotations(
            decl, req_exprs, ann_map, typedef_index, record_index
        )
        if not ann_ok:
            mark_unverified(ann_err or "unsupported_pal_annotation")
            continue

        # Keep annotation-specific diagnostics for unsupported fields and typedefs.
        if not _referenced_decls_match(decl, build_decls, verify_build_decls, record_layouts, verify_record_layouts, can_norm_bool_c2p):
            mark_unverified("c2pulse_decl_divergence")
            continue

        # Check if function has any PAL annotations
        has_pal_ann = has_ast_pal or bool(
            re.search(
                r"\b(_requires|_ensures|_array|_arrayptr|_invariant|_pure|_total|_nullable|_mutable|_out)\b",
                fn_text,
            )
        )
        if not has_pal_ann:
            mark_unverified("no_pal_annotations")
            continue

        # Reject non-scalar/non-pointer return types (e.g., large struct-by-value returns
        # that add an LLVM sret parameter and shift arg_size() vs param_count).
        fn_type_qt = decl.get("type", {}).get("qualType", "")
        ret_qt = ""
        depth = 0
        for pos in range(len(fn_type_qt) - 1, -1, -1):
            if fn_type_qt[pos] == ")":
                depth += 1
            elif fn_type_qt[pos] == "(":
                depth -= 1
                if depth == 0:
                    ret_qt = fn_type_qt[:pos].strip()
                    break
        if re.match(r"^[^(]*\(\s*\*", fn_type_qt) or not _is_supported_return_type(ret_qt, typedef_index):
            mark_unverified(f"unsupported_return_type:{ret_qt}")
            continue

        # Extract parameters using AST ParmVarDecl annotations (never signature-wide regex!)
        params: List[Dict[str, Any]] = []
        param_by_name: Dict[str, Dict[str, Any]] = {}
        param_err: Optional[str] = None
        for idx, c in enumerate(
            [x for x in inner if x.get("kind") == "ParmVarDecl"]
        ):
            pname = c.get("name", f"arg{idx}")
            t_obj = c.get("type", {})
            qt = t_obj.get("qualType", "")
            dt = t_obj.get("desugaredQualType", qt)
            ptr_info = parse_pointer_type(qt, dt, record_layouts)
            if ptr_info is None and qt.endswith("*"):
                resolved, array, ambiguous = _resolve_typedef_chain(qt[:-1], typedef_index)
                if resolved.startswith("struct ") and not array and not ambiguous:
                    prefix = "const " if re.search(r"\bconst\b", qt) else ""
                    ptr_info = parse_pointer_type(prefix + resolved + " *", "", record_layouts)

            p_ann_set = param_anns.get(idx, set())
            p_is_array = bool(
                ("pal-array" in p_ann_set)
                or ("pal-arrayptr" in p_ann_set)
                or ("[" in qt)
                or ("[" in dt)
            )
            p_is_nullable = "pal-nullable" in p_ann_set
            p_is_out = "pal-out" in p_ann_set
            p_is_mutable = "pal-mutable" in p_ann_set

            p_entry: Dict[str, Any] = {
                "index": idx,
                "name": pname,
                "qual_type": qt,
                "desugared": dt,
                "is_pointer": ptr_info is not None,
                "is_array": p_is_array,
                "is_nullable": p_is_nullable,
                "is_out": p_is_out,
            }
            if ptr_info is not None:
                is_const, elem_size, elem_align, struct_name = ptr_info
                if struct_name is not None:
                    if not _struct_layout_closure_matches(
                        struct_name, record_layouts, verify_record_layouts, pp_build_structs, pp_verify_structs
                    ):
                        param_err = f"c2pulse_struct_layout_divergence:{struct_name}"
                        break
                    if not _struct_layout_closure_matches(
                        struct_name, verify_record_layouts, pal_default_record_layouts, pp_verify_structs, pp_pal_default_structs
                    ):
                        param_err = f"{divergence}_struct_layout_divergence:{struct_name}"
                        break
                if p_is_out and is_const and not p_is_mutable:
                    param_err = f"out_annotation_on_const_ptr:{pname}"
                    break
                p_entry["is_write"] = (not is_const) or p_is_mutable or p_is_out
                p_entry["elem_size"] = elem_size
                p_entry["align"] = elem_align
                p_entry["struct_name"] = struct_name
            elif "*" in qt or "*" in dt:
                param_err = f"unsupported_pointer_type:{pname}:{qt}"
                break
            else:
                if p_ann_set:
                    param_err = f"pointer_annotation_on_scalar:{pname}:{','.join(sorted(p_ann_set))}"
                    break
                bounds = int_type_bounds(qt, dt, char_is_signed)
                if bounds is None:
                    param_err = f"unsupported_param_type:{pname}:{qt}"
                    break
                p_entry["min_val"] = bounds[0]
                p_entry["max_val"] = bounds[1]
                p_entry["is_signed"] = bounds[2]

            params.append(p_entry)
            param_by_name[pname] = p_entry

        if param_err:
            if param_err.startswith("c2pulse_"):
                diag_obj, diag_msg = _format_c2pulse_diagnostic(current_file, fn_start_line, [])
                mark_unverified(param_err, diagnostic=diag_obj, diag_summary=diag_msg)
            else:
                mark_unverified(param_err)
            continue

        # Support MULTIPLE length constraints per array parameter (never overwrite!)
        # Each entry is (kind, len_param, len_const, scale_multiplier)
        array_len_map: Dict[str, List[Tuple[str, int, int, int]]] = {}
        member_regions: List[Dict[str, Any]] = []
        scalar_preconds: List[Dict[str, Any]] = []
        req_err: Optional[str] = None

        for req in req_exprs:
            for conj in split_top_level_and(req):
                conj = unwrap_parens(conj)
                if not conj:
                    continue
                # Pattern 0: struct member array length: s->buf._length >= s->len | param | const
                m_mlen = re.match(
                    r"^([A-Za-z_]\w*)->([A-Za-z_]\w*)\._length\s*(>=|==)\s*([A-Za-z_0-9]+(?:->[A-Za-z_]\w*)?)$",
                    conj,
                )
                if m_mlen:
                    base_name, fld_name, rhs_tok = m_mlen.group(1), m_mlen.group(2), m_mlen.group(4)
                    if base_name not in param_by_name or not param_by_name[base_name].get("struct_name"):
                        req_err = f"unknown_struct_in_requires:{conj}"
                        break
                    bp = param_by_name[base_name]
                    rl = record_layouts.get(bp["struct_name"], {})
                    fld_info = rl.get("fields", {}).get(fld_name)
                    if not fld_info:
                        req_err = f"unknown_field_in_requires:{conj}"
                        break
                    fptr = parse_pointer_type(fld_info["type"], fld_info["type"], record_layouts)
                    if not fptr:
                        req_err = f"unsupported_member_ptr_type:{conj}:{fld_info['type']}"
                        break
                    f_is_const, f_esize, f_align, _ = fptr
                    mc: Dict[str, Any] = {
                        "base_param": bp["index"],
                        "ptr_field_offset": fld_info["offset"],
                        "field_name": f"{base_name}->{fld_name}",
                        "elem_size": f_esize,
                        "align": f_align,
                        "is_write": not f_is_const,
                        "allow_null_when_empty": True,
                    }
                    if rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                        mc["len_kind"] = "param"
                        mc["len_param"] = param_by_name[rhs_tok]["index"]
                    elif "->" in rhs_tok:
                        lb_name, lf_name = rhs_tok.split("->", 1)
                        if lb_name not in param_by_name or not param_by_name[lb_name].get("struct_name"):
                            req_err = f"unknown_len_struct:{conj}"
                            break
                        lbp = param_by_name[lb_name]
                        lrl = record_layouts.get(lbp["struct_name"], {})
                        lf_info = lrl.get("fields", {}).get(lf_name)
                        if not lf_info:
                            req_err = f"unknown_len_field:{conj}"
                            break
                        lbounds = int_type_bounds(lf_info["type"], lf_info["type"], char_is_signed)
                        if not lbounds:
                            req_err = f"unsupported_len_field_type:{conj}:{lf_info['type']}"
                            break
                        lbase = strip_qualifiers(lf_info["type"])
                        lbits = SCALAR_TYPES[lbase][0] * 8
                        mc["len_kind"] = "member"
                        mc["len_base_param"] = lbp["index"]
                        mc["len_field_offset"] = lf_info["offset"]
                        mc["len_field_bits"] = lbits
                        mc["len_field_signed"] = lbounds[2]
                    else:
                        cval = parse_int_const(rhs_tok)
                        if cval is not None and 0 <= cval <= CERT_INT64_MAX:
                            mc["len_kind"] = "const"
                            mc["len_const"] = cval
                        else:
                            req_err = f"unsupported_member_len_rhs:{conj}"
                            break
                    member_regions.append(mc)
                    continue

                offset_cmp = _offset_comparison(conj, param_by_name)
                if offset_cmp:
                    lhs, op, rhs, offset = offset_cmp
                    rp = param_by_name.get(rhs)
                    if not rp or rp["is_pointer"]:
                        req_err = f"untranslatable_requires:{conj}"
                        break
                    if lhs.endswith("._length"):
                        name = lhs.split(".")[0]
                        bound = offset + int(op == ">")
                        if (not param_by_name.get(name, {}).get("is_pointer") or rp["is_signed"]
                                or op not in (">=", ">", "==") or not 0 <= offset <= bound <= CERT_INT64_MAX):
                            req_err = f"unsupported_length_offset:{conj}"
                            break
                        array_len_map.setdefault(name, []).append(
                            ("param_plus_const" if bound else "param", rp["index"], bound, 1)
                        )
                    else:
                        lp = param_by_name.get(lhs)
                        if not lp or lp["is_pointer"] or lp["is_signed"] != rp["is_signed"]:
                            req_err = f"unsupported_scalar_offset:{conj}"
                            break
                        scalar_preconds.append({
                            "lhs_param": lp["index"], "op": to_icmp_op(op, lp["is_signed"]),
                            "rhs_kind": "param_offset", "rhs_const": 0, "rhs_param": rp["index"],
                            "rhs_offset": offset, "signed": lp["is_signed"], "text": conj,
                        })
                    continue

                # Pattern 1a: linear scaled length: p._length >= K * N  or  p._length >= N * K
                m_lin = re.match(
                    r"^([A-Za-z_]\w*)\._length\s*(>=|==)\s*(?:(0[xXbB][0-9a-fA-F]+|\d+[uUlL]*)\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*(0[xXbB][0-9a-fA-F]+|\d+[uUlL]*))$",
                    conj,
                )
                if m_lin:
                    arr_name = m_lin.group(1)
                    k_str = m_lin.group(3) or m_lin.group(6)
                    v_name = m_lin.group(4) or m_lin.group(5)
                    k_val = parse_int_const(k_str)
                    if arr_name not in param_by_name or not param_by_name[arr_name]["is_pointer"]:
                        req_err = f"unknown_array_in_requires:{conj}"
                        break
                    if (
                        k_val is None
                        or k_val <= 0
                        or k_val > CERT_INT64_MAX
                        or v_name not in param_by_name
                        or param_by_name[v_name]["is_pointer"]
                    ):
                        req_err = f"unsupported_linear_length:{conj}"
                        break
                    array_len_map.setdefault(arr_name, []).append(
                        ("param", param_by_name[v_name]["index"], 0, k_val)
                    )
                    continue

                # Pattern 1b: p._length >= N  or  p._length == N  or  N <= p._length
                m_len1 = re.match(
                    r"^([A-Za-z_]\w*)\._length\s*(>=|==)\s*([A-Za-z_0-9]+)$", conj
                )
                m_len2 = re.match(
                    r"^([A-Za-z_0-9]+)\s*(<=|==)\s*([A-Za-z_]\w*)\._length$", conj
                )
                if m_len1 or m_len2:
                    if m_len1:
                        arr_name, rhs_tok = m_len1.group(1), m_len1.group(3)
                    else:
                        arr_name, rhs_tok = m_len2.group(3), m_len2.group(1)
                    if arr_name not in param_by_name or not param_by_name[arr_name]["is_pointer"]:
                        req_err = f"unknown_array_in_requires:{conj}"
                        break
                    if rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                        array_len_map.setdefault(arr_name, []).append(
                            ("param", param_by_name[rhs_tok]["index"], 0, 1)
                        )
                    else:
                        cval = parse_int_const(rhs_tok)
                        if cval is not None and 0 <= cval <= CERT_INT64_MAX:
                            array_len_map.setdefault(arr_name, []).append(("const", 0, cval, 1))
                        else:
                            req_err = f"unsupported_length_expr:{conj}"
                            break
                    continue

                # Pattern 2: scalar comparison: A op B
                m_cmp = re.match(
                    r"^([A-Za-z_0-9]+)\s*(<=|>=|==|!=|<|>)\s*([A-Za-z_0-9]+)$", conj
                )
                if m_cmp:
                    lhs_tok, op, rhs_tok = m_cmp.group(1), m_cmp.group(2), m_cmp.group(3)
                    if lhs_tok in param_by_name and not param_by_name[lhs_tok]["is_pointer"]:
                        lp = param_by_name[lhs_tok]
                        if rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                            rp = param_by_name[rhs_tok]
                            if lp["is_signed"] != rp["is_signed"]:
                                req_err = f"mixed_signedness_cmp:{conj}"
                                break
                            scalar_preconds.append(
                                {
                                    "lhs_param": lp["index"],
                                    "op": to_icmp_op(op, lp["is_signed"]),
                                    "rhs_kind": "param",
                                    "rhs_const": 0,
                                    "rhs_param": rp["index"],
                                    "text": conj,
                                }
                            )
                            continue
                        rhs_c = parse_int_const(rhs_tok)
                        if rhs_c is not None:
                            # The unsigned type bound needs no out-of-range certificate constant.
                            if rhs_tok == "SIZE_MAX" and op == "<=" and not lp["is_signed"] and rhs_c == lp["max_val"]:
                                continue
                            if lp["is_signed"] and _is_unsigned_c_literal(rhs_tok, rhs_c):
                                req_err = f"untranslatable_requires:{conj}"
                                break
                            if not (lp["min_val"] <= rhs_c <= lp["max_val"]):
                                req_err = f"const_out_of_type_range:{conj}"
                                break
                            if not (CERT_INT64_MIN <= rhs_c <= CERT_INT64_MAX):
                                req_err = f"const_exceeds_cert_int64_limit:{conj}"
                                break
                            scalar_preconds.append(
                                {
                                    "lhs_param": lp["index"],
                                    "op": to_icmp_op(op, lp["is_signed"]),
                                    "rhs_kind": "const",
                                    "rhs_const": rhs_c,
                                    "rhs_param": -1,
                                    "text": conj,
                                }
                            )
                            continue
                    elif rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                        lhs_c = parse_int_const(lhs_tok)
                        if lhs_c is not None:
                            rp = param_by_name[rhs_tok]
                            if lhs_tok == "SIZE_MAX" and op == ">=" and not rp["is_signed"] and lhs_c == rp["max_val"]:
                                continue
                            if rp["is_signed"] and _is_unsigned_c_literal(lhs_tok, lhs_c):
                                req_err = f"untranslatable_requires:{conj}"
                                break
                            if not (rp["min_val"] <= lhs_c <= rp["max_val"]):
                                req_err = f"const_out_of_type_range:{conj}"
                                break
                            if not (CERT_INT64_MIN <= lhs_c <= CERT_INT64_MAX):
                                req_err = f"const_exceeds_cert_int64_limit:{conj}"
                                break
                            scalar_preconds.append(
                                {
                                    "lhs_param": rp["index"],
                                    "op": to_icmp_op(invert_op(op), rp["is_signed"]),
                                    "rhs_kind": "const",
                                    "rhs_const": lhs_c,
                                    "rhs_param": -1,
                                    "text": conj,
                                }
                            )
                            continue

                # Anything else (quantifiers, array element reads, compound arithmetic) -> fail-closed!
                req_err = f"untranslatable_requires:{conj}"
                break
            if req_err:
                break

        if req_err:
            mark_unverified(req_err)
            continue

        # Fail-closed audit of struct parameters: reject any unchecked pointer fields
        # (including nested structs), unions, bitfields, flexible array members, and
        # nullable structs with member_regions.
        struct_field_err = audit_struct_fields_for_params(
            params, array_len_map, member_regions, record_index, typedef_index, record_layouts
        )
        if struct_field_err:
            mark_unverified(struct_field_err)
            continue

        # Build region descriptors for every pointer parameter (one per length bound!)
        regions: List[Dict[str, Any]] = []
        reg_err: Optional[str] = None
        for p in params:
            if not p["is_pointer"]:
                continue
            pname = p["name"]
            if p["is_array"] or pname in array_len_map:
                if pname not in array_len_map:
                    reg_err = f"unbounded_array_param:{pname}"
                    break
                for lkind, lparam, lconst, lscale in array_len_map[pname]:
                    regions.append(
                        {
                            "ptr_param": p["index"],
                            "param_name": pname,
                            "len_kind": lkind,
                            "len_param": lparam,
                            "len_const": lconst,
                            "elem_size": p["elem_size"] * lscale,
                            "align": p["align"],
                            "is_write": p["is_write"],
                            "allow_null_when_empty": True,
                            "allow_null": p["is_nullable"],
                        }
                    )
            else:
                regions.append(
                    {
                        "ptr_param": p["index"],
                        "param_name": pname,
                        "len_kind": "const",
                        "len_param": 0,
                        "len_const": 1,
                        "elem_size": p["elem_size"],
                        "align": p["align"],
                        "is_write": p["is_write"],
                        "allow_null_when_empty": p["is_nullable"],
                        "allow_null": p["is_nullable"],
                    }
                )

        if reg_err:
            mark_unverified(reg_err)
            continue

        # Pairwise disjointness for all distinct pointer parameters where at least one is writable
        disjoint_pairs: List[Dict[str, int]] = []
        for i in range(len(regions)):
            for j in range(i + 1, len(regions)):
                if regions[i]["ptr_param"] == regions[j]["ptr_param"]:
                    continue
                if regions[i]["is_write"] or regions[j]["is_write"]:
                    disjoint_pairs.append({"a_region": i, "b_region": j})

        candidates[fn_name] = {
            "param_count": len(params),
            "regions": regions,
            "member_regions": member_regions,
            "disjoint_pairs": disjoint_pairs,
            "scalar_preconds": scalar_preconds,
            "direct_callees": ast_info["direct_callees"],
            "has_floating_point": ast_info["has_floating_point"],
        }

    # Second pass: compute transitive closure of same-file candidate callees
    # and verify each candidate with PAL + F*.
    deferred_cache_writes: List[Tuple[Path, str]] = []
    for fn_name, meta in candidates.items():
        closure, unverified_callees, undefined_external_callees = audit_direct_callees(
            fn_name, candidates, all_defined_fn_names
        )

        # Fail-closed if a caller transitively calls any in-TU non-candidate / rejected /
        # out-of-scope callee (prevents bypassing #ifdef C2PULSE, -std=, or scope checks).
        if unverified_callees:
            reason = f"calls_unverified_callee:{','.join(sorted(unverified_callees))}"
            results[fn_name] = {"status": "unverified", "reason": reason}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {reason}", file=sys.stderr)
            continue

        # Fail-closed if a caller transitively calls any undefined external function not in
        # ALLOWED_EXTERNAL_CALLEES (prevents relying on unverified external contracts/assumes).
        if undefined_external_callees:
            reason = f"calls_undefined_external_callee:{','.join(sorted(undefined_external_callees))}"
            results[fn_name] = {"status": "unverified", "reason": reason}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {reason}", file=sys.stderr)
            continue

        # Fail-closed if a caller transitively calls any C2PULSE-divergent callee (prevents
        # bypassing PulseEquiv rejection or extra alignment preconditions via internal direct calls).
        divergent_callees = [c for c in closure if c != fn_name and c in needs_pulse_equiv]
        if divergent_callees:
            reason = f"calls_c2pulse_divergent_callee:{','.join(sorted(divergent_callees))}"
            results[fn_name] = {"status": "unverified", "reason": reason}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {reason}", file=sys.stderr)
            continue
        if fn_name in needs_pulse_equiv and len(closure) > 1:
            reason = "pulse_equiv_unsupported_callees"
            results[fn_name] = {"status": "unverified", "reason": reason}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {reason}", file=sys.stderr)
            continue

        ok, detail = run_pal_and_fstar(
            real_path,
            sorted(closure),
            extra_flags,
            cache_root,
            pal_cache_tu_key,
            tool_fp,
            raw_inputs_sha,
            use_cache=use_cache,
            target_triple=target_triple,
            default_triple=default_triple,
            isysroot=isysroot,
            default_sdk=default_sdk,
            defer_cache_writes=deferred_cache_writes,
        )
        if not ok:
            results[fn_name] = {"status": "unverified", "reason": detail}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {detail}", file=sys.stderr)
            continue

        # Re-hash C2PULSE snapshot after PAL+F* to reject any TOCTOU drift between PAL and PulseEquiv.
        if fn_name in needs_pulse_equiv:
            try:
                post_verify_sha = hashlib.sha256(
                    preprocess_tu_bytes(
                        real_path, extra_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
                    )
                ).hexdigest()
            except RuntimeError:
                post_verify_sha = ""
            if post_verify_sha != pp_verify_sha:
                results[fn_name] = {"status": "unverified", "reason": "c2pulse_toctou_drift"}
                if verbose:
                    print(f"  [UNVERIFIED] {fn_name}: c2pulse_toctou_drift", file=sys.stderr)
                continue

        equiv_detail: Optional[str] = None
        verified_regions = [dict(r) for r in meta["regions"]]
        if fn_name in needs_pulse_equiv:
            eq_ok, eq_msg, req_align = run_pulse_equiv_check(
                pp_build,
                pp_verify,
                fn_name,
                extra_flags,
                target_triple,
                verified_regions,
                meta["member_regions"],
                pulse_equiv_root,
            )
            if not eq_ok:
                results[fn_name] = {"status": "unverified", "reason": eq_msg}
                if verbose:
                    print(f"  [UNVERIFIED] {fn_name}: {eq_msg}", file=sys.stderr)
                continue
            equiv_detail = eq_msg
            if req_align is not None and len(verified_regions) == 1:
                verified_regions[0]["align"] = max(int(verified_regions[0]["align"]), req_align)

        if equiv_detail:
            # PulseEquiv proves post-O2 IR equivalence; keep all UBSan checks so pre-O2 C UB
            # (e.g. signed integer overflow optimized away at -O2) remains caught at runtime.
            proven_classes = ["memory_safety"]
        else:
            proven_classes = [
                "memory_safety",
                "arithmetic_ub",
                "bounds_ub",
                "null_alignment_ub",
                "pointer_overflow_ub",
                "unreachable_ub",
            ]
        fn_entry: Dict[str, Any] = {
            "status": "verified",
            "param_count": meta["param_count"],
            "proven_classes": proven_classes,
            "regions": verified_regions,
            "member_regions": meta["member_regions"],
            "disjoint_pairs": meta["disjoint_pairs"],
            "scalar_preconds": meta["scalar_preconds"],
            "verification_detail": f"{detail}+{equiv_detail}" if equiv_detail else detail,
        }
        if equiv_detail:
            fn_entry["equiv_proved"] = equiv_detail
        results[fn_name] = fn_entry
        if verbose:
            print(
                f"  [VERIFIED]   {fn_name} ({fn_entry['verification_detail']}): "
                f"{len(verified_regions)} regions, "
                f"{len(meta['disjoint_pairs'])} disjoint pairs, "
                f"{len(meta['scalar_preconds'])} scalar preconds",
                file=sys.stderr,
            )

    # Re-verify BOTH build and -DC2PULSE preprocessed snapshots after all PAL/F* checks to
    # detect mid-verification TOCTOU, and only commit cache markers after both hashes match.
    if any(isinstance(v, dict) and v.get("status") == "verified" for v in results.values()):
        try:
            post_build_bytes = preprocess_tu_bytes(
                real_path, build_flags, with_c2pulse=False, target_flags=t_flags, isysroot=isysroot
            )
            post_tu_sha = compute_tu_sha256(target_triple, rec_abi_flags, post_build_bytes)
            post_verify_bytes = preprocess_tu_bytes(
                real_path, extra_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
            )
            post_verify_sha = hashlib.sha256(post_verify_bytes).hexdigest()
            post_default = preprocess_tu_bytes(
                real_path, pal_default_flags, with_c2pulse=True, target_flags=t_flags, isysroot=isysroot
            )
            post_raw = _compute_raw_inputs_sha256(_raw_input_paths(real_path, configurations, t_flags, isysroot))
            if post_raw != raw_inputs_sha or post_default != pp_pal_def_bytes:
                post_verify_sha = ""
        except (RuntimeError, OSError):
            post_tu_sha = ""
            post_verify_sha = ""
        if post_tu_sha != tu_sha or post_verify_sha != pp_verify_sha:
            for k, v in list(results.items()):
                if isinstance(v, dict) and v.get("status") == "verified":
                    results[k] = {"status": "unverified", "reason": "tu_toctou_drift"}
            if verbose:
                print(
                    f"  [UNVERIFIED-TU] {real_path}: TU changed during verification (TOCTOU drift)",
                    file=sys.stderr,
                )
        else:
            for cm_path, cm_payload in deferred_cache_writes:
                cm_path.parent.mkdir(parents=True, exist_ok=True)
                cm_path.write_text(cm_payload)

    file_entry: Dict[str, Any] = {
        "sha256": src_sha,
        "tu_sha256": tu_sha,
        "target_triple": target_triple,
        "isysroot": effective_sdk,
        "pp_flags": rec_pp_flags,
        "san_flags": build_san_flags,
        "abi_flags": rec_abi_flags,
        "tool_fingerprint": tool_fp,
        "functions": results,
    }
    if verify_header_dirs:
        file_entry["verify_headers"] = [str(d) for d in verify_header_dirs]
    return file_entry


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Verify C files with PAL+F* and emit a Proof-Guided Sanitizer certificate.",
        epilog=(
            "Clang preprocessing/language/ABI flags (-std=c11, --std c11, -I, -D, -U, -isystem, "
            "-include, -target, -isysroot, -fpack-struct=..., etc.) may be passed directly or "
            "after `--` (e.g. `pgs-verify -o cert.json a.c -- $CFLAGS`) so the certificate's "
            "TU SHA-256 matches `pgs-cc`."
        ),
    )
    ap.add_argument("-o", "--out", required=True, help="Output certificate JSON path")
    ap.add_argument("--cache-dir", default=".pgs-cache", help="Verification cache directory")
    ap.add_argument(
        "--key-file",
        default=os.environ.get("PGS_KEY_FILE", ""),
        help="Optional HMAC-SHA256 key file to sign <out>.sig",
    )
    ap.add_argument(
        "--pulse-equiv",
        action="store_true",
        help="Allow 2-stage certification of #ifdef C2PULSE optimized kernels via PulseEquiv (checked LRAT mode)",
    )
    ap.add_argument(
        "--pulse-equiv-root",
        default=PULSE_EQUIV_ROOT,
        help="Path to pulse-equiv checkout (default: $PULSE_EQUIV_ROOT or ~/work/pulse-equiv)",
    )
    ap.add_argument(
        "--verify-headers",
        action="append",
        default=[],
        metavar="DIR",
        help=(
            "Also verify reachable static/static-inline PAL kernels defined in headers "
            "under DIR (repeatable; system/-isystem/SDK/PAL headers are excluded by default)"
        ),
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    try:
        verify_opts, files, all_clang_flags = split_verify_cli_args(sys.argv[1:])
    except ValueError as e:
        ap.error(str(e))
    args = ap.parse_args(verify_opts)

    pp_flags, _dep_flags, abi_flags, _non_dep = split_clang_flags(all_clang_flags)
    try:
        target_flags, isysroot = extract_target_and_sysroot_flags(all_clang_flags)
    except ValueError as e:
        ap.error(str(e))

    if not files:
        ap.error("at least one C source file is required")

    verify_header_dirs: List[Path] = []
    for raw_dir in args.verify_headers:
        if not raw_dir or not raw_dir.strip():
            ap.error("--verify-headers requires a non-empty directory path")
        hp = Path(raw_dir).resolve()
        if not hp.exists() or not hp.is_dir():
            ap.error(f"--verify-headers path is not an existing directory: {raw_dir}")
        verify_header_dirs.append(hp)

    user_san_flags = effective_sanitizer_pp_flags(all_clang_flags)
    extra_flags: List[str] = [*pp_flags, *abi_flags]

    key_bytes: Optional[bytes] = None
    if args.key_file:
        key_bytes = Path(args.key_file).read_bytes().strip()
        if not key_bytes:
            print("pgs-verify error: --key-file is empty", file=sys.stderr)
            return 1

    cache_root = Path(args.cache_dir).resolve()
    cert: Dict[str, Any] = {
        "schema_version": 4,
        "verifier": "pgs-verify",
        "files": {},
    }

    # Bypass cache when issuing HMAC-signed certificates so signatures only attest live runs.
    use_cache = key_bytes is None
    for f in files:
        p = Path(f).resolve()
        if args.verbose:
            print(f"[pgs-verify] analyzing {p}", file=sys.stderr)
        cert["files"][str(p)] = verify_file(
            p,
            extra_flags,
            cache_root,
            args.verbose,
            use_cache=use_cache,
            use_pulse_equiv=args.pulse_equiv,
            pulse_equiv_root=args.pulse_equiv_root,
            pp_flags=pp_flags,
            abi_flags=abi_flags,
            target_flags=target_flags,
            isysroot=isysroot,
            verify_headers=verify_header_dirs,
            build_san_flags=user_san_flags,
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cert_text = json.dumps(cert, indent=2, sort_keys=True) + "\n"
    out_path.write_text(cert_text, encoding="utf-8")
    if key_bytes is not None:
        sig_hex = hmac.new(key_bytes, cert_text.encode("utf-8"), hashlib.sha256).hexdigest()
        sig_path = Path(str(out_path) + ".sig")
        sig_path.write_text(sig_hex + "\n", encoding="utf-8")
        if args.verbose:
            print(f"[pgs-verify] signed {sig_path} (HMAC-SHA256)", file=sys.stderr)
    if args.verbose:
        print(f"[pgs-verify] wrote {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
