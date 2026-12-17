#!/usr/bin/env python3
"""
pgs-verify: Proof-Guided Sanitizer verification engine.

Analyzes C source files annotated with PAL (pal.h), verifies candidate functions
with PAL + F* (--report_assumes error, zero admits, no #ifndef C2PULSE divergence),
extracts entry-checkable boundary preconditions, and emits a SHA-256-bound
pgs-cert.json certificate for libPgsPass.dylib.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pgs_cli import (  # noqa: E402
    ABI_FLAG_PREFIXES,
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
    "INT64_MIN": -9223372036854775808,
    "INT64_MAX": 9223372036854775807,
    "UINT64_MAX": 18446744073744073709551615,
    "INT_MIN": -2147483648,
    "INT_MAX": 2147483647,
    "UINT_MAX": 4294967295,
}

# LP64 arm64/x86_64 C scalar type layout: (size, align, is_signed)
SCALAR_TYPES: Dict[str, Tuple[int, int, bool]] = {
    "_Bool": (1, 1, False),
    "bool": (1, 1, False),
    "char": (1, 1, True),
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
    "pal-out",
    "pal-mutable",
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
        f"-I{PAL_ROOT}/examples",
        *extra_flags,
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
            m_hdr = re.match(r"^\s*0\s*\|\s*struct\s+([A-Za-z_]\w*)\s*$", lines[i])
            if not m_hdr:
                i += 1
                continue
            sname = m_hdr.group(1)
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
            sname = base[7:].strip() if base.startswith("struct ") else base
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
    pal_inc = [f"-I{PAL_ROOT}/examples"] if Path(PAL_ROOT, "examples").exists() else []
    cmd += ["-E", *pal_inc]
    if with_c2pulse:
        cmd.append("-DC2PULSE")
    cmd += [*extra_flags, str(src_path)]
    res = subprocess.run(cmd, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"clang -E failed for {src_path}:\n{res.stderr.decode('utf-8', errors='replace')}"
        )
    return res.stdout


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


def normalize_c_tokens(s: str) -> str:
    """Tokenize C code while preserving string/char literal contents and operator token boundaries."""
    return "\x00".join(_C_TOKEN_RE.findall(s))


def extract_pp_function_bodies(pp_text: str, fn_names: Set[str]) -> Dict[str, str]:
    """Extract normalized preprocessed body '{...}' for each named function."""
    bodies: Dict[str, str] = {}
    for fn in fn_names:
        # Match function definition header ending in ')' followed by '{'
        pat = re.compile(r"\b" + re.escape(fn) + r"\s*\([^;{}]*\)\s*\{")
        m = pat.search(pp_text)
        if not m:
            continue
        brace_start = m.end() - 1
        end_idx = _find_matching_brace(pp_text, brace_start)
        if end_idx > 0:
            bodies[fn] = normalize_c_tokens(pp_text[brace_start:end_idx])
    return bodies


def int_type_bounds(qual_type: str, desugared: str) -> Optional[Tuple[int, int, bool]]:
    """Returns (min_val, max_val, is_signed) for known C integer types."""
    for candidate in (qual_type, desugared):
        base = strip_qualifiers(candidate)
        if base in SCALAR_TYPES and base not in ("float", "double"):
            sz, _, is_signed = SCALAR_TYPES[base]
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
    m = re.match(r"^(-?(?:0x[0-9a-fA-F]+|\d+))[uUlL]*$", tok)
    if m:
        return int(m.group(1), 0)
    return None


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


def check_c2pulse_divergence(fn_text: str) -> bool:
    """
    Fail-closed check: return True if the function text contains any
    C2PULSE preprocessor conditional (#ifdef/#ifndef/#if/#elif C2PULSE)
    EXCEPT pure pal.h annotation macros.
    """
    span = fn_text.splitlines()
    in_c2pulse = False
    for line in span:
        s = line.strip()
        if re.match(r"^#\s*(if|ifdef|ifndef|elif)\b.*\bC2PULSE\b", s):
            if re.match(r"^#\s*ifndef\b", s) or "!defined" in s:
                return True
            in_c2pulse = True
            continue
        if in_c2pulse:
            if re.match(r"^#\s*(else|elif)\b", s):
                return True
            if re.match(r"^#\s*endif\b", s):
                in_c2pulse = False
                continue
            cleaned = strip_c_comments(s).strip()
            if cleaned and not re.match(
                r"^(_requires|_ensures|_invariant|_decreases|_assert|_ghost_stmt|"
                r"_refine|_refines|_refine_always|_refine_uninit|_refine_value)\b",
                cleaned,
            ):
                return True
    return False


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
    pal_inc = [f"-I{PAL_ROOT}/examples"] if Path(PAL_ROOT, "examples").exists() else []
    cmd += [
        "-fsyntax-only",
        "-Xclang",
        "-ast-dump=json",
    ]
    if with_c2pulse:
        cmd.append("-DC2PULSE")
    cmd += [
        *pal_inc,
        *extra_flags,
        str(src_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"clang AST dump failed for {src_path}:\n{res.stderr}")
    return json.loads(res.stdout)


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
    """Return text of function header before the opening '{' of the body."""
    idx = func_text.find("{")
    return func_text[:idx] if idx != -1 else func_text


def run_pal_and_fstar(
    src_path: Path,
    func_names: List[str],
    extra_flags: List[str],
    cache_root: Path,
    tu_sha: str,
    tool_fp: str,
    use_cache: bool = True,
    target_triple: str = "",
    default_triple: str = "",
    isysroot: Optional[str] = None,
    default_sdk: Optional[str] = None,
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
            "tu_sha": tu_sha,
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

    cache_root.mkdir(parents=True, exist_ok=True)
    fstar_cache = cache_root / "fstar_cache"
    fstar_cache.mkdir(parents=True, exist_ok=True)

    # Fail-closed if an ambient compile_commands.json / compile_flags.txt exists in src_path's
    # ancestor directories, because PAL's CompilationDatabase::autoDetectFromSource would
    # silently override flags. Otherwise pass src_path directly to preserve exact #include <...> / "..." order.
    for anc in (src_path.parent, *src_path.parent.parents):
        if (anc / "compile_commands.json").exists() or (anc / "compile_flags.txt").exists():
            return False, f"ambient compilation database in {anc} prevents deterministic PAL verification"

    with tempfile.TemporaryDirectory(prefix="pgs_verify_") as td:
        pulse_dir = Path(td) / "pulse"
        pulse_dir.mkdir()
        pal_cmd = [
            PAL_BIN,
            "-q",
            "--portable",
            "-I",
            f"{PAL_ROOT}/examples",
            "-DC2PULSE",
        ]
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
        pal_cmd += [str(src_path), "-o", str(pulse_dir)]

        pal_res = subprocess.run(pal_cmd, capture_output=True, text=True)
        if pal_res.returncode != 0:
            return False, f"pal failed: {(pal_res.stderr or pal_res.stdout).strip()[:400]}"

        # Audit all transitively referenced generated .fst files for assume / admit.
        checked_mods: Set[str] = set()
        queue: List[str] = []
        for fn in func_names:
            queue.append(f"Func_{fn}")
            queue.append(f"FuncImpl_{fn}")
        while queue:
            mod = queue.pop()
            if mod in checked_mods:
                continue
            checked_mods.add(mod)
            fst = pulse_dir / f"{mod}.fst"
            if not fst.exists():
                continue
            txt = fst.read_text(encoding="utf-8", errors="replace")
            if re.search(r"\badmit\b|\bassume\s*\(", txt):
                return False, f"referenced module {fst.name} contains assume/admit"
            for dep in re.findall(r"\b(Func(?:Impl|Spec)?_[A-Za-z0-9_]+)\b", txt):
                if dep not in checked_mods:
                    queue.append(dep)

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

    cache_marker.write_text(json.dumps({"ok": True, "funcs": func_names}))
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


_AST_IGNORE_KEYS = {"id", "loc", "range", "previousDecl", "mangledName", "isReferenced", "isUsed"}


def _canonicalize_ast_node(node: Any) -> Any:
    """Strip source locations and per-invocation pointer IDs while keeping all types, ops, and values."""
    if isinstance(node, dict):
        return {
            k: _canonicalize_ast_node(v)
            for k, v in sorted(node.items())
            if k not in _AST_IGNORE_KEYS and not k.endswith("Id")
        }
    if isinstance(node, list):
        return [_canonicalize_ast_node(item) for item in node]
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


def _collect_ast_func_decls_and_enums(
    ast: Dict[str, Any], real_path: Path
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Collect canonicalized FunctionDecl ASTs in `real_path` and a map from each EnumConstantDecl
    name to its enclosing canonicalized EnumDecl AST (capturing implicit values and sibling order).
    """
    fn_asts: Dict[str, Any] = {}
    enum_decl_by_const: Dict[str, Any] = {}
    current_file = str(real_path)
    for decl in ast.get("inner", []):
        loc = decl.get("loc", {})
        if "file" in loc:
            current_file = str(Path(loc["file"]).resolve())
        elif "expansionLoc" in loc and "file" in loc["expansionLoc"]:
            current_file = str(Path(loc["expansionLoc"]["file"]).resolve())
        kind = decl.get("kind")
        if kind == "EnumDecl":
            canon_enum = _canonicalize_ast_node(decl)
            for child in decl.get("inner", []):
                if child.get("kind") == "EnumConstantDecl" and child.get("name"):
                    enum_decl_by_const[child["name"]] = canon_enum
        elif kind == "FunctionDecl" and current_file == str(real_path):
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
    catching implicit enum value shifts and cross-enum constant initializers.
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
        if v_decl != d_decl:
            return False
        if v_decl is not None:
            nested: Set[str] = set()
            _collect_referenced_enum_consts(v_decl, nested)
            pending.update(nested - visited)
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
) -> Dict[str, Any]:
    real_path = src_path.resolve()
    src_bytes = real_path.read_bytes()
    src_sha = sha256_file(real_path)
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
    tool_fp = get_tool_fingerprint()

    # Preprocess WITHOUT C2PULSE (exact compiled TU) first
    pp_build_bytes = preprocess_tu_bytes(
        real_path, extra_flags, with_c2pulse=False, target_flags=t_flags, isysroot=isysroot
    )
    tu_sha = compute_tu_sha256(target_triple, rec_abi_flags, pp_build_bytes)
    pp_build = strip_linemarkers_for_analysis(pp_build_bytes.decode("utf-8", errors="replace"))
    pp_build_structs = extract_pp_struct_defs(pp_build)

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
        # Confirm the TU is valid C without -DC2PULSE; if not, propagate the real syntax error.
        run_clang_ast(
            real_path, extra_flags, with_c2pulse=False, target_flags=t_flags, isysroot=isysroot
        )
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
            "abi_flags": rec_abi_flags,
            "functions": {},
        }

    pp_verify_sha = hashlib.sha256(pp_verify_bytes).hexdigest()
    pal_cache_tu_key = f"{tu_sha}:{pp_verify_sha}"
    pp_verify = strip_pal_from_preprocessed(
        strip_linemarkers_for_analysis(pp_verify_bytes.decode("utf-8", errors="replace"))
    )
    pp_verify_structs = extract_pp_struct_defs(pp_verify)

    # PAL does not accept -std=...; when a language standard flag is active, also preprocess
    # and dump the Clang AST with the default standard (matching what PAL parses) so any
    # __STRICT_ANSI__ / __STDC_VERSION__ divergence in function bodies, signatures, typedefs,
    # enum constants, or struct layouts fails closed.
    has_explicit_std = extract_effective_std(rec_pp_flags) is not None
    pal_default_failed = False
    pp_pal_default_text: Optional[str] = None
    pp_pal_default_structs: Dict[str, str] = {}
    pal_default_fn_asts: Dict[str, Any] = {}
    pal_default_enum_asts: Dict[str, Any] = {}
    verify_fn_asts, verify_enum_asts = _collect_ast_func_decls_and_enums(ast, real_path)
    if has_explicit_std:
        pal_default_flags = strip_std_flags(extra_flags)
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
            pal_default_fn_asts, pal_default_enum_asts = _collect_ast_func_decls_and_enums(
                pal_default_ast, real_path
            )
        except RuntimeError:
            pal_default_failed = True

    record_layouts = dump_record_layouts(
        real_path, extra_flags, target_flags=t_flags, isysroot=isysroot
    )

    # Collect all defined function names and check for separate forward declarations with AnnotateAttr
    defined_names: Set[str] = set()
    fwd_annotated_names: Set[str] = set()
    current_file = str(real_path)
    for decl in ast.get("inner", []):
        loc = decl.get("loc", {})
        if "file" in loc:
            current_file = str(Path(loc["file"]).resolve())
        elif "expansionLoc" in loc and "file" in loc["expansionLoc"]:
            current_file = str(Path(loc["expansionLoc"]["file"]).resolve())
        if decl.get("kind") != "FunctionDecl":
            continue
        if current_file != str(real_path):
            continue
        inner = decl.get("inner", [])
        fn_name = decl.get("name", "")
        if not fn_name or fn_name.startswith("__"):
            continue
        has_body = any(c.get("kind") == "CompoundStmt" for c in inner)
        if has_body:
            defined_names.add(fn_name)
        else:
            if any(c.get("kind") == "AnnotateAttr" for c in inner):
                fwd_annotated_names.add(fn_name)

    pp_build_bodies = extract_pp_function_bodies(pp_build, defined_names)
    pp_verify_bodies = extract_pp_function_bodies(pp_verify, defined_names)
    pp_pal_default_bodies = (
        extract_pp_function_bodies(pp_pal_default_text, defined_names)
        if pp_pal_default_text is not None
        else {}
    )

    # First pass: analyze every FunctionDecl defined in this file
    candidates: Dict[str, Dict[str, Any]] = {}
    results: Dict[str, Dict[str, Any]] = {}
    needs_pulse_equiv: Set[str] = set()

    current_file = str(real_path)
    for decl in ast.get("inner", []):
        loc = decl.get("loc", {})
        if "file" in loc:
            current_file = str(Path(loc["file"]).resolve())
        elif "expansionLoc" in loc and "file" in loc["expansionLoc"]:
            current_file = str(Path(loc["expansionLoc"]["file"]).resolve())
        if decl.get("kind") != "FunctionDecl":
            continue
        if current_file != str(real_path):
            continue
        # Only definitions (must have a CompoundStmt body)
        inner = decl.get("inner", [])
        has_body = any(c.get("kind") == "CompoundStmt" for c in inner)
        if not has_body:
            continue

        fn_name = decl.get("name", "")
        if not fn_name or fn_name.startswith("__"):
            continue

        fn_text = extract_function_span_text(src_bytes, decl)
        sig_text = strip_c_comments(extract_signature_text(fn_text))
        body_text = strip_c_comments(fn_text)

        def mark_unverified(reason: str) -> None:
            results[fn_name] = {"status": "unverified", "reason": reason}
            if verbose:
                print(f"  [UNVERIFIED] {fn_name}: {reason}", file=sys.stderr)

        if decl.get("variadic", False):
            mark_unverified("variadic_function")
            continue

        if re.search(r"\b(_pal_admit|_pal_ignore|_pal_overread)\b", body_text):
            mark_unverified("contains_pal_admit_or_ignore")
            continue

        c2p_div = check_c2pulse_divergence(fn_text)
        body_mismatch = (
            fn_name not in pp_build_bodies
            or fn_name not in pp_verify_bodies
            or pp_build_bodies[fn_name] != pp_verify_bodies[fn_name]
        )
        if c2p_div or body_mismatch:
            if not use_pulse_equiv:
                mark_unverified(
                    "c2pulse_preprocessor_divergence" if c2p_div else "c2pulse_preprocessed_body_mismatch"
                )
                continue
            needs_pulse_equiv.add(fn_name)

        if has_explicit_std:
            if pal_default_failed:
                mark_unverified("std_default_preprocess_failed")
                continue
            if (
                fn_name not in pp_pal_default_bodies
                or pp_verify_bodies.get(fn_name) != pp_pal_default_bodies[fn_name]
                or fn_name not in pal_default_fn_asts
                or verify_fn_asts.get(fn_name) != pal_default_fn_asts[fn_name]
            ):
                mark_unverified("std_preprocessor_divergence")
                continue
            # Compare transitive closure of enclosing EnumDecls referenced by this function
            if not _enum_closure_matches(verify_fn_asts[fn_name], verify_enum_asts, pal_default_enum_asts):
                mark_unverified("std_preprocessor_divergence")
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

        # Check if function has any PAL annotations
        has_pal_ann = bool(
            re.search(
                r"\b(_requires|_ensures|_array|_arrayptr|_invariant|_pure|_total|_out|_nullable)\b",
                fn_text,
            )
        )
        if not has_pal_ann:
            mark_unverified("no_pal_annotations")
            continue

        # Extract parameters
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

            # Check param-level PAL annotations in signature around parameter name
            p_is_array = bool(
                re.search(r"\b(_array|_arrayptr)\b[^,)]*\b" + re.escape(pname) + r"\b", sig_text)
            )
            p_is_nullable = bool(
                re.search(r"\b_nullable\b[^,)]*\b" + re.escape(pname) + r"\b", sig_text)
            )
            p_is_mutable = bool(
                re.search(r"\b_mutable\b[^,)]*\b" + re.escape(pname) + r"\b", sig_text)
            )

            p_entry: Dict[str, Any] = {
                "index": idx,
                "name": pname,
                "qual_type": qt,
                "desugared": dt,
                "is_pointer": ptr_info is not None,
                "is_array": p_is_array,
                "is_nullable": p_is_nullable,
            }
            if ptr_info is not None:
                is_const, elem_size, elem_align, struct_name = ptr_info
                if struct_name is not None:
                    if pp_build_structs.get(struct_name) != pp_verify_structs.get(struct_name):
                        param_err = f"c2pulse_struct_layout_divergence:{struct_name}"
                        break
                    if has_explicit_std and pp_verify_structs.get(struct_name) != pp_pal_default_structs.get(struct_name):
                        param_err = f"std_struct_layout_divergence:{struct_name}"
                        break
                p_entry["is_write"] = (not is_const) or p_is_mutable
                p_entry["elem_size"] = elem_size
                p_entry["align"] = elem_align
                p_entry["struct_name"] = struct_name
            elif "*" in qt or "*" in dt:
                param_err = f"unsupported_pointer_type:{pname}:{qt}"
                break
            else:
                bounds = int_type_bounds(qt, dt)
                if bounds is None:
                    param_err = f"unsupported_param_type:{pname}:{qt}"
                    break
                p_entry["min_val"] = bounds[0]
                p_entry["max_val"] = bounds[1]
                p_entry["is_signed"] = bounds[2]

            params.append(p_entry)
            param_by_name[pname] = p_entry

        if param_err:
            mark_unverified(param_err)
            continue

        # Fail-closed check: count AnnotateAttr on the FunctionDecl vs extracted _requires/_ensures
        # so macro-hidden _requires cannot silently disappear!
        req_exprs = extract_balanced_macro_calls(sig_text, "_requires")
        ens_exprs = extract_balanced_macro_calls(sig_text, "_ensures")
        fn_annotate_count = sum(1 for c in inner if c.get("kind") == "AnnotateAttr")
        if fn_annotate_count > len(req_exprs) + len(ens_exprs) + len(
            re.findall(r"\b(_pure|_total|_rec|_decreases|_refine\w*)\b", sig_text)
        ):
            mark_unverified("macro_hidden_function_annotations")
            continue

        # Support MULTIPLE length constraints per array parameter (never overwrite!)
        # Each entry is (kind, val, scale_multiplier)
        array_len_map: Dict[str, List[Tuple[str, int, int]]] = {}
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
                    cval = parse_int_const(rhs_tok)
                    if cval is not None and cval >= 0:
                        mc["len_kind"] = "const"
                        mc["len_const"] = cval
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
                        lbounds = int_type_bounds(lf_info["type"], lf_info["type"])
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
                    elif rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                        mc["len_kind"] = "param"
                        mc["len_param"] = param_by_name[rhs_tok]["index"]
                    else:
                        req_err = f"unsupported_member_len_rhs:{conj}"
                        break
                    member_regions.append(mc)
                    continue

                # Pattern 1a: linear scaled length: p._length >= K * N  or  p._length >= N * K
                m_lin = re.match(
                    r"^([A-Za-z_]\w*)\._length\s*(>=|==)\s*(?:(\d+)\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*(\d+))$",
                    conj,
                )
                if m_lin:
                    arr_name = m_lin.group(1)
                    k_str = m_lin.group(3) or m_lin.group(6)
                    v_name = m_lin.group(4) or m_lin.group(5)
                    k_val = int(k_str, 10)
                    if arr_name not in param_by_name or not param_by_name[arr_name]["is_pointer"]:
                        req_err = f"unknown_array_in_requires:{conj}"
                        break
                    if k_val <= 0 or v_name not in param_by_name or param_by_name[v_name]["is_pointer"]:
                        req_err = f"unsupported_linear_length:{conj}"
                        break
                    array_len_map.setdefault(arr_name, []).append(
                        ("param", param_by_name[v_name]["index"], k_val)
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
                    cval = parse_int_const(rhs_tok)
                    if cval is not None and cval >= 0:
                        array_len_map.setdefault(arr_name, []).append(("const", cval, 1))
                    elif rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"]:
                        array_len_map.setdefault(arr_name, []).append(
                            ("param", param_by_name[rhs_tok]["index"], 1)
                        )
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
                    lhs_c = parse_int_const(lhs_tok)
                    rhs_c = parse_int_const(rhs_tok)
                    if lhs_tok in param_by_name and not param_by_name[lhs_tok]["is_pointer"]:
                        lp = param_by_name[lhs_tok]
                        if rhs_c is not None:
                            if not (lp["min_val"] <= rhs_c <= lp["max_val"]):
                                req_err = f"const_out_of_type_range:{conj}"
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
                    elif rhs_tok in param_by_name and not param_by_name[rhs_tok]["is_pointer"] and lhs_c is not None:
                        rp = param_by_name[rhs_tok]
                        if not (rp["min_val"] <= lhs_c <= rp["max_val"]):
                            req_err = f"const_out_of_type_range:{conj}"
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
                for lkind, lval, lscale in array_len_map[pname]:
                    regions.append(
                        {
                            "ptr_param": p["index"],
                            "param_name": pname,
                            "len_kind": lkind,
                            "len_param": lval if lkind == "param" else 0,
                            "len_const": lval if lkind == "const" else 0,
                            "elem_size": p["elem_size"] * lscale,
                            "align": p["align"],
                            "is_write": p["is_write"],
                            "allow_null_when_empty": True,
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
    # If a candidate calls a non-candidate external function, PAL will emit an assume,
    # which run_pal_and_fstar explicitly rejects (fail-closed!).
    for fn_name, meta in candidates.items():
        closure: Set[str] = set()
        stack = [fn_name]
        while stack:
            cur = stack.pop()
            if cur in closure:
                continue
            closure.add(cur)
            if cur in candidates:
                for callee in candidates[cur]["direct_callees"]:
                    if callee in candidates and callee not in closure:
                        stack.append(callee)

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
            use_cache=use_cache,
            target_triple=target_triple,
            default_triple=default_triple,
            isysroot=isysroot,
            default_sdk=default_sdk,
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

    return {
        "sha256": src_sha,
        "tu_sha256": tu_sha,
        "target_triple": target_triple,
        "isysroot": effective_sdk,
        "pp_flags": rec_pp_flags,
        "abi_flags": rec_abi_flags,
        "tool_fingerprint": tool_fp,
        "functions": results,
    }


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

    extra_flags: List[str] = [*pp_flags, *abi_flags]

    key_bytes: Optional[bytes] = None
    if args.key_file:
        key_bytes = Path(args.key_file).read_bytes().strip()
        if not key_bytes:
            print("pgs-verify error: --key-file is empty", file=sys.stderr)
            return 1

    cache_root = Path(args.cache_dir).resolve()
    cert: Dict[str, Any] = {
        "schema_version": 3,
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
