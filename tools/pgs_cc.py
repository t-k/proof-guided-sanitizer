#!/usr/bin/env python3
"""
pgs-cc / pgs-cxx: Drop-in Clang driver for Proof-Guided Sanitizer (ASan + UBSan replacement).

Binds each certified .c translation unit to an immutable preprocessed (.i) snapshot
and its SHA-256 (including target triple, ABI/layout flags, headers, and -D defines)
to prevent TOCTOU and macro/header drift between pgs-verify and compilation.
Preserves Clang -E preprocessing, -MMD/-MD/-MF dependency files, separated -I/-D/-U
flags, and multi-TU --pgs-stats aggregation.
"""

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pgs_cli import (  # noqa: E402
    ALL_VALUE_FLAGS,
    effective_sanitizer_pp_flags,
    pal_include_flags,
    compute_tu_sha256,
    extract_target_and_sysroot_flags,
    extract_warning_flags,
    format_tu_mismatch_hint,
    split_clang_flags,
    strip_lang_flags,
    strip_link_only_flags,
    strip_pp_only_flags,
)

IS_DARWIN = sys.platform == "darwin"


def _find_default_llvm_bin() -> str:
    if IS_DARWIN:
        for cand in ("/opt/homebrew/opt/llvm@22/bin", "/opt/homebrew/opt/llvm/bin"):
            if Path(cand, "clang").exists():
                return cand
    return ""


DEFAULT_LLVM_BIN = _find_default_llvm_bin()
LLVM_CLANG = os.environ.get(
    "PGS_CLANG",
    f"{DEFAULT_LLVM_BIN}/clang" if DEFAULT_LLVM_BIN else (shutil.which("clang") or "clang"),
)
LLVM_CLANGXX = os.environ.get(
    "PGS_CLANGXX",
    f"{DEFAULT_LLVM_BIN}/clang++" if DEFAULT_LLVM_BIN else (shutil.which("clang++") or "clang++"),
)
PLUGIN_EXT = "dylib" if IS_DARWIN else "so"
PASS_PLUGIN = os.environ.get(
    "PGS_PASS_PLUGIN", str(REPO_ROOT / "build" / f"libPgsPass.{PLUGIN_EXT}")
)
RT_LIB = os.environ.get("PGS_RT_LIB", str(REPO_ROOT / "build" / "libpgs_rt.a"))
PAL_ROOT = os.environ.get("PAL_ROOT", os.path.expanduser("~/.local/share/toolchains/pal"))


def get_macos_sdk() -> Optional[str]:
    if not IS_DARWIN:
        return None
    try:
        out = subprocess.check_output(
            ["xcrun", "--show-sdk-path"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        return out if out else None
    except Exception:
        return None


def get_target_triple(target_flags: List[str]) -> str:
    cmd = [LLVM_CLANG, "-dumpmachine", *target_flags]
    return subprocess.check_output(cmd, text=True).strip()


def load_cert_files(cert_path: Optional[str]) -> Dict[str, dict]:
    if not cert_path or not Path(cert_path).exists():
        return {}
    try:
        data = json.loads(Path(cert_path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        files = data.get("files", {})
        if not isinstance(files, dict):
            return {}
        out: Dict[str, dict] = {}
        for k, v in files.items():
            try:
                out[str(Path(k).resolve())] = v
            except Exception:
                out[k] = v
        return out
    except Exception:
        return {}


def validate_cert_strict(cert_path: Optional[str], key_file: Optional[str]) -> Optional[str]:
    """
    Validate certificate existence, optional HMAC-SHA256 signature, JSON structure,
    and schema_version == 3 upfront in --pgs-strict mode.
    Returns None if valid, or a diagnostic error string on failure.
    """
    if not cert_path:
        return "missing certificate (--pgs-cert / PGS_CERT or --pgs-auto-verify is required in --pgs-strict mode)"
    cert_p = Path(cert_path)
    if not cert_p.is_file():
        return f"certificate file not found: {cert_path}"
    try:
        cert_bytes = cert_p.read_bytes()
    except OSError as e:
        return f"cannot read certificate {cert_path}: {e}"
    if key_file:
        sig_p = Path(cert_path + ".sig")
        key_p = Path(key_file)
        if not sig_p.is_file() or not key_p.is_file():
            return "missing .sig or key file for HMAC verification"
        try:
            kbytes = key_p.read_bytes().strip()
            expected = sig_p.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as e:
            return f"cannot read .sig or key file: {e}"
        actual = hmac.new(kbytes, cert_bytes, hashlib.sha256).hexdigest()
        if not kbytes or not hmac.compare_digest(expected, actual):
            return f"HMAC-SHA256 signature mismatch for certificate: {cert_path}"
    try:
        data = json.loads(cert_bytes.decode("utf-8"))
    except Exception as e:
        return f"invalid JSON in certificate {cert_path}: {e}"
    if not isinstance(data, dict):
        return f"certificate root is not a JSON object: {cert_path}"
    sv = data.get("schema_version")
    if sv in (1, 2, 3):
        return (
            f"outdated certificate schema_version {sv} "
            f"(schema_version 4 with hardened soundness checks and tu_sha256 is required); "
            f"regenerate with pgs-verify"
        )
    if sv != 4:
        return f"unsupported certificate schema_version: {sv}"
    files = data.get("files")
    if not isinstance(files, dict):
        return f"certificate missing 'files' object: {cert_path}"
    return None


def build_dep_flags_for_snapshot(
    dep_flags: List[str], src_path: Path, out_file: Optional[str]
) -> List[str]:
    """
    Prepare dependency-file flags for clang -E snapshot so Make/Ninja .d files
    are generated with the exact same target and output path as plain clang.
    """
    if not dep_flags:
        return []
    out_flags = list(dep_flags)
    has_mf = any(f == "-MF" or f.startswith("-MF") for f in out_flags)
    has_mt = any(f in ("-MT", "-MQ") or f.startswith(("-MT", "-MQ")) for f in out_flags)
    if any(f in ("-MD", "-MMD") for f in out_flags):
        target_name = out_file if out_file else (src_path.stem + ".o")
        if not has_mf:
            d_path = str(Path(target_name).with_suffix(".d"))
            out_flags += ["-MF", d_path]
        if not has_mt:
            out_flags += ["-MT", target_name]
    return out_flags


def preprocess_snapshot(
    src_path: Path,
    pp_flags: List[str],
    abi_flags: List[str],
    warn_flags: List[str],
    dep_flags: List[str],
    sdk: Optional[str],
    out_i: Path,
    target_triple: str,
    out_file: Optional[str],
    target_flags: Optional[List[str]] = None,
) -> Tuple[int, str, str]:
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    if target_flags:
        cmd += target_flags
    snap_deps = build_dep_flags_for_snapshot(dep_flags, src_path, out_file)
    pal_inc = pal_include_flags(PAL_ROOT, pp_flags, [src_path])
    cmd += [
        "-E",
        *pp_flags,
        *pal_inc,
        *abi_flags,
        *warn_flags,
        *snap_deps,
        str(src_path),
        "-o",
        str(out_i),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return res.returncode, "", res.stderr
    if res.stderr:
        sys.stderr.write(res.stderr)
    tu_sha = compute_tu_sha256(target_triple, abi_flags, out_i.read_bytes())
    return 0, tu_sha, ""


def compute_tu_mismatch_hint(
    cert_files: Dict[str, dict],
    src_real: Path,
    actual_tu_sha: str,
    target_triple: str,
    pp_flags: List[str],
    abi_flags: List[str],
    actual_isysroot: Optional[str] = None,
    actual_san_flags: Optional[List[str]] = None,
) -> Optional[str]:
    cert_entry = cert_files.get(str(src_real))
    if not isinstance(cert_entry, dict):
        return None
    expected_tu = cert_entry.get("tu_sha256")
    if isinstance(expected_tu, str) and expected_tu and expected_tu != actual_tu_sha:
        try:
            return format_tu_mismatch_hint(
                cert_entry, target_triple, pp_flags, abi_flags, actual_isysroot=actual_isysroot, actual_san_flags=actual_san_flags
            )
        except Exception:
            return (
                "check compiler flags (-std=..., -D..., -I..., ABI flags) or header/source changes; "
                "pass matching flags to pgs-verify (e.g. pgs-verify ... -- <cflags>)"
            )
    return None


def build_pass_env(
    cert: Optional[str] = None,
    source_file: Optional[str] = None,
    tu_sha: Optional[str] = None,
    key_file: Optional[str] = None,
    stats_file: Optional[str] = None,
    strict: bool = False,
    tu_mismatch_hint: Optional[str] = None,
) -> Dict[str, str]:
    """
    Pass plugin configuration via environment variables rather than -mllvm so
    libPgsPass works across LLVM 18, 19, 20, 21, 22, and 23+.
    """
    env = dict(os.environ)
    for k in (
        "PGS_CERT",
        "PGS_SOURCE_FILE",
        "PGS_TU_SHA256",
        "PGS_KEY_FILE",
        "PGS_STATS",
        "PGS_STRICT",
        "PGS_TU_MISMATCH_HINT",
    ):
        env.pop(k, None)
    if cert:
        env["PGS_CERT"] = cert
    if source_file:
        env["PGS_SOURCE_FILE"] = source_file
    if tu_sha:
        env["PGS_TU_SHA256"] = tu_sha
    if key_file:
        env["PGS_KEY_FILE"] = key_file
    if stats_file:
        env["PGS_STATS"] = stats_file
    if strict:
        env["PGS_STRICT"] = "1"
    if tu_mismatch_hint:
        env["PGS_TU_MISMATCH_HINT"] = tu_mismatch_hint
    return env


STATS_COUNTER_KEYS: Tuple[str, ...] = (
    "verified_functions",
    "unverified_functions",
    "asan_elided_functions",
    "ubsan_checks_removed",
    "ubsan_checks_kept",
    "boundary_region_checks",
    "boundary_disjoint_checks",
    "boundary_scalar_checks",
    "internal_direct_calls",
)


def aggregate_stats(
    per_tu_paths: List[Path],
    out_path: str,
    strict: bool = False,
    expected_tus_override: Optional[int] = None,
    extra_reasons: Optional[List[str]] = None,
) -> bool:
    """
    Aggregate per-TU JSON stats written by libPgsPass into a single summary JSON.

    Always overwrites out_path (even when all per-TU files are missing/unreadable
    or compilation failed) so stale reports from previous runs can never be
    mistaken for the current run. Validates all required fields and non-negative
    integer types, records expected_tus/reported_tus/complete, emits a stderr
    diagnostic whenever complete is False, and returns True iff complete.
    """
    expected_tus = expected_tus_override if expected_tus_override is not None else len(per_tu_paths)
    entries: List[dict] = []
    missing_reasons: List[str] = list(extra_reasons) if extra_reasons else []
    totals: Dict[str, int] = {k: 0 for k in STATS_COUNTER_KEYS}
    for p in per_tu_paths:
        if not p.exists():
            missing_reasons.append(f"{p.name}: missing")
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            missing_reasons.append(f"{p.name}: unreadable JSON ({e.__class__.__name__})")
            continue
        if not isinstance(d, dict):
            missing_reasons.append(f"{p.name}: expected JSON object")
            continue
        src_val = d.get("source_file")
        if not isinstance(src_val, str) or not src_val:
            missing_reasons.append(f"{p.name}: missing or invalid 'source_file'")
            continue
        parsed_counts: Dict[str, int] = {}
        bad_field = None
        for k in STATS_COUNTER_KEYS:
            if k not in d:
                bad_field = f"{k} (missing)"
                break
            raw_v = d[k]
            if type(raw_v) is not int or raw_v < 0:
                bad_field = f"{k} (expected non-negative int)"
                break
            parsed_counts[k] = raw_v
        if bad_field is not None:
            missing_reasons.append(f"{p.name}: invalid field {bad_field}")
            continue
        entries.append(d)
        for k in STATS_COUNTER_KEYS:
            totals[k] += parsed_counts[k]

    reported_tus = len(entries)
    complete = (reported_tus == expected_tus) and (not missing_reasons)

    if len(entries) == 1 and complete:
        merged = dict(entries[0])
        merged["files"] = entries
    else:
        merged = dict(totals)
        merged["files"] = entries

    merged["expected_tus"] = expected_tus
    merged["reported_tus"] = reported_tus
    merged["complete"] = complete

    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(merged, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".pgs_stats_", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    if not complete:
        level = "PGS strict error" if strict else "PGS warning"
        detail = "; ".join(missing_reasons) if missing_reasons else "missing per-TU stats"
        print(
            f"{level}: incomplete stats report for {out_path} "
            f"(reported {reported_tus}/{expected_tus} TUs; {detail})",
            file=sys.stderr,
        )
    return complete


def _parse_pgs_path_arg(flag: str, raw_args: List[str], idx: int) -> Tuple[Optional[str], int, Optional[str]]:
    a = raw_args[idx]
    if a.startswith(flag + "="):
        val = a.split("=", 1)[1]
        if not val:
            return None, idx, f"pgs-cc error: {flag}= requires a non-empty path argument"
        return val, idx, None
    if idx + 1 >= len(raw_args):
        return None, idx, f"pgs-cc error: {flag} requires a path argument"
    val = raw_args[idx + 1]
    if not val or val.startswith("-"):
        return None, idx, f"pgs-cc error: {flag} requires a path argument (got '{val}')"
    return val, idx + 1, None


def main() -> int:
    raw_args = sys.argv[1:]
    is_cxx = Path(sys.argv[0]).name in ("pgs-cxx", "pgs-c++")
    pgs_cert: Optional[str] = os.environ.get("PGS_CERT")
    pgs_key_file: Optional[str] = os.environ.get("PGS_KEY_FILE")
    pgs_stats: Optional[str] = os.environ.get("PGS_STATS")
    pgs_strict = False
    pgs_auto_verify = False
    pgs_verbose = False
    pgs_verify_headers: List[str] = []

    clang_args: List[str] = []
    c_sources: List[str] = []
    cxx_sources: List[str] = []
    other_sources: List[str] = []
    sanitize_values: List[str] = []
    has_isysroot = False
    preprocess_only = False
    compile_only = False
    emit_asm_or_ir = False
    out_file: Optional[str] = None

    i = 0
    arg_error: Optional[str] = None
    while i < len(raw_args):
        a = raw_args[i]
        if a == "--pgs-cert" or a.startswith("--pgs-cert="):
            val, i, err = _parse_pgs_path_arg("--pgs-cert", raw_args, i)
            if err:
                if arg_error is None:
                    arg_error = err
            else:
                pgs_cert = val
        elif a == "--pgs-key-file" or a.startswith("--pgs-key-file="):
            val, i, err = _parse_pgs_path_arg("--pgs-key-file", raw_args, i)
            if err:
                if arg_error is None:
                    arg_error = err
            else:
                pgs_key_file = val
        elif a == "--pgs-stats" or a.startswith("--pgs-stats="):
            val, i, err = _parse_pgs_path_arg("--pgs-stats", raw_args, i)
            if err:
                if arg_error is None:
                    arg_error = err
            else:
                pgs_stats = val
        elif a == "--pgs-verify-headers" or a.startswith("--pgs-verify-headers="):
            val, i, err = _parse_pgs_path_arg("--pgs-verify-headers", raw_args, i)
            if err:
                if arg_error is None:
                    arg_error = err
            else:
                pgs_verify_headers.append(val)
        elif a == "--pgs-strict":
            pgs_strict = True
        elif a == "--pgs-auto-verify":
            pgs_auto_verify = True
        elif a == "--pgs-verbose":
            pgs_verbose = True
        else:
            if a.startswith("-fsanitize="):
                sanitize_values.extend(a.split("=", 1)[1].split(","))
            if a == "-isysroot" or (a.startswith("-isysroot") and len(a) > len("-isysroot")):
                has_isysroot = True
            if a in ("-E", "-M", "-MM", "-fsyntax-only"):
                preprocess_only = True
                compile_only = True
            if a in ("-c", "-S"):
                compile_only = True
            if a == "-S":
                emit_asm_or_ir = True
            if a == "-o" and i + 1 < len(raw_args):
                out_file = raw_args[i + 1]
            if a in ALL_VALUE_FLAGS and i + 1 < len(raw_args):
                clang_args.extend([a, raw_args[i + 1]])
                i += 2
                continue
            if a == "-":
                other_sources.append(a)
            elif not a.startswith("-") and Path(a).exists():
                if a.endswith(".c"):
                    c_sources.append(a)
                elif a.endswith((".cpp", ".cc", ".cxx", ".C")):
                    is_cxx = True
                    cxx_sources.append(a)
                elif a.endswith((".i", ".ii", ".m", ".mm", ".s", ".S")):
                    other_sources.append(a)
            clang_args.append(a)
        i += 1

    if arg_error is None and pgs_verify_headers and not pgs_auto_verify:
        arg_error = "pgs-cc error: --pgs-verify-headers requires --pgs-auto-verify (or pass --verify-headers to pgs-verify)"

    if arg_error is not None:
        if pgs_stats:
            aggregate_stats(
                [],
                pgs_stats,
                strict=False,
                expected_tus_override=max(len(c_sources), 1 if (cxx_sources or other_sources) else 0),
                extra_reasons=[arg_error],
            )
        print(arg_error, file=sys.stderr)
        return 1

    compiler_bin = LLVM_CLANGXX if is_cxx else LLVM_CLANG
    sdk = None if has_isysroot else get_macos_sdk()

    # Early pass-through for compiler probe queries (--version, -dumpmachine, -dumpversion, -print-*, --help, -###)
    probe_only = any(
        a in ("--version", "-dumpversion", "-dumpmachine", "-###", "--help")
        or a.startswith("-print-")
        for a in clang_args
    ) or (clang_args == ["-v"])
    if probe_only:
        return subprocess.run([compiler_bin, *clang_args]).returncode

    stats_finalized = False

    def _finalize_stats(
        per_tu: List[Path],
        strict_flag: bool = False,
        expected_override: Optional[int] = None,
        reasons: Optional[List[str]] = None,
    ) -> bool:
        nonlocal stats_finalized
        if not pgs_stats:
            return True
        stats_finalized = True
        return aggregate_stats(
            per_tu,
            pgs_stats,
            strict=strict_flag,
            expected_tus_override=expected_override,
            extra_reasons=reasons,
        )

    rc_out = 1
    try:
        rc_out = _run_compile(
            compiler_bin=compiler_bin,
            sdk=sdk,
            is_cxx=is_cxx,
            pgs_cert=pgs_cert,
            pgs_key_file=pgs_key_file,
            pgs_stats=pgs_stats,
            pgs_strict=pgs_strict,
            pgs_auto_verify=pgs_auto_verify,
            pgs_verbose=pgs_verbose,
            pgs_verify_headers=pgs_verify_headers,
            clang_args=clang_args,
            c_sources=c_sources,
            cxx_sources=cxx_sources,
            other_sources=other_sources,
            sanitize_values=sanitize_values,
            preprocess_only=preprocess_only,
            compile_only=compile_only,
            emit_asm_or_ir=emit_asm_or_ir,
            out_file=out_file,
            finalize_stats=_finalize_stats,
        )
        return rc_out
    finally:
        if pgs_stats and not stats_finalized:
            if rc_out != 0:
                _finalize_stats(
                    [],
                    strict_flag=False,
                    expected_override=max(len(c_sources), 1 if (cxx_sources or other_sources) else 0),
                    reasons=[f"pgs-cc exited early with status {rc_out}"],
                )
            else:
                _finalize_stats([], strict_flag=False, expected_override=0)


def _run_compile(
    *,
    compiler_bin: str,
    sdk: Optional[str],
    is_cxx: bool,
    pgs_cert: Optional[str],
    pgs_key_file: Optional[str],
    pgs_stats: Optional[str],
    pgs_strict: bool,
    pgs_auto_verify: bool,
    pgs_verbose: bool,
    pgs_verify_headers: List[str],
    clang_args: List[str],
    c_sources: List[str],
    cxx_sources: List[str],
    other_sources: List[str],
    sanitize_values: List[str],
    preprocess_only: bool,
    compile_only: bool,
    emit_asm_or_ir: bool,
    out_file: Optional[str],
    finalize_stats,
) -> int:

    def with_pal_includes():
        inc = pal_include_flags(PAL_ROOT, clang_args, [Path(x) for x in c_sources + cxx_sources + other_sources])
        pos = clang_args.index("--") if "--" in clang_args else len(clang_args)
        return clang_args[:pos] + inc + clang_args[pos:]

    # Dedicated path for -E / -M / -MM / -fsyntax-only: invoke Clang directly without
    # PGS pass or .i snapshotting so stdout/depfiles match plain Clang identically!
    if preprocess_only:
        cmd = [compiler_bin]
        if sdk:
            cmd += ["-isysroot", sdk]
        cmd += with_pal_includes()
        if pgs_verbose:
            print("[pgs-cc:preprocess]", " ".join(cmd), file=sys.stderr)
        return subprocess.run(cmd).returncode

    pp_flags, dep_flags, abi_flags, clang_no_dep = split_clang_flags(clang_args)
    warn_flags = extract_warning_flags(clang_no_dep)
    try:
        target_flags, user_isysroot = extract_target_and_sysroot_flags(clang_args)
    except ValueError as e:
        print(f"pgs-cc error: {e}", file=sys.stderr)
        return 1
    if user_isysroot is not None:
        sdk = None
    snap_sdk = user_isysroot if user_isysroot is not None else sdk

    # Strict validation: plugin & runtime MUST exist if --pgs-strict is requested.
    plugin_ok = Path(PASS_PLUGIN).exists()
    rt_ok = Path(RT_LIB).exists()
    if pgs_strict and (not plugin_ok or (not compile_only and not rt_ok)):
        print(
            f"PGS strict error: missing plugin ({PASS_PLUGIN}) or runtime ({RT_LIB})",
            file=sys.stderr,
        )
        return 1

    # Ensure ASan is enabled whenever PGS pass is active (fail-closed if user omitted address).
    has_sanitize = len(sanitize_values) > 0
    san_pp_flags = effective_sanitizer_pp_flags(clang_args)
    asan_enabled = False
    for flag in san_pp_flags:
        kinds = flag.split("=", 1)[1].split(",")
        if "address" in kinds or "all" in kinds:
            asan_enabled = flag.startswith("-fsanitize=")
    if not asan_enabled:
        if pgs_strict:
            print(
                "PGS strict error: -fsanitize= without 'address' is incompatible with ASan elision",
                file=sys.stderr,
            )
            return 1
        plugin_ok = False

    target_triple = get_target_triple(target_flags)

    tmp_dir = tempfile.TemporaryDirectory(prefix="pgs_cc_")
    try:
        td = Path(tmp_dir.name)
        if pgs_auto_verify and c_sources:
            pgs_cert = str(td / "pgs-cert.json")
            vcmd = [
                sys.executable,
                str(REPO_ROOT / "tools" / "pgs_verify.py"),
                "-o",
                pgs_cert,
            ]
            if pgs_key_file:
                vcmd += ["--key-file", pgs_key_file]
            for hdir in pgs_verify_headers:
                vcmd += ["--verify-headers", hdir]
            if pgs_verbose:
                vcmd.append("-v")
            vcmd += [*c_sources, "--", *pp_flags, *san_pp_flags, *abi_flags, *target_flags]
            if user_isysroot is not None:
                vcmd += ["-isysroot", user_isysroot]
            vres = subprocess.run(vcmd)
            if vres.returncode != 0:
                return vres.returncode

        is_object_only_link = (
            (not compile_only)
            and (not emit_asm_or_ir)
            and (not c_sources)
            and (not cxx_sources)
            and (not other_sources)
        )
        # In strict mode, validate certificate existence, HMAC signature (when key_file is set),
        # JSON syntax, and schema_version == 4 BEFORE any compilation or fallback path!
        # For object-only link (e.g. `pgs-cc --pgs-auto-verify --pgs-strict a.o b.o -o app`),
        # only validate when a certificate path was explicitly provided.
        if pgs_strict and (pgs_cert or not is_object_only_link):
            cert_err = validate_cert_strict(pgs_cert, pgs_key_file)
            if cert_err is not None:
                print(f"PGS strict error: {cert_err}", file=sys.stderr)
                return 1

        cert_files = load_cert_files(pgs_cert)
        if pgs_strict and not is_object_only_link:
            certified_c_count = sum(1 for src in c_sources if str(Path(src).resolve()) in cert_files)
            if certified_c_count == 0:
                print(
                    f"PGS strict error: no input source files matched certificate {pgs_cert}",
                    file=sys.stderr,
                )
                return 1

        base_san_flags = (
            []
            if has_sanitize
            else ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
        )

        # Case 1: Compile-only (-c / -S) with one or more .c sources ->
        # preprocess each to an immutable .i snapshot (emitting .d depfiles if requested!)
        # and compile directly with its own exact TU SHA-256 and per-TU stats file.
        if compile_only and len(c_sources) >= 1 and not cxx_sources and not other_sources and plugin_ok and pgs_cert:
            if len(c_sources) == 1:
                src_real = Path(c_sources[0]).resolve()
                snap_i = td / (src_real.stem + ".i")
                rc, tu_sha, err = preprocess_snapshot(
                    src_real,
                    [*pp_flags, *san_pp_flags],
                    abi_flags,
                    warn_flags,
                    dep_flags,
                    snap_sdk,
                    snap_i,
                    target_triple,
                    out_file,
                    target_flags=target_flags,
                )
                if rc != 0:
                    finalize_stats([], strict_flag=False, expected_override=1, reasons=["preprocessing failed"])
                    sys.stderr.write(err)
                    return rc
                mismatch_hint = compute_tu_mismatch_hint(
                    cert_files, src_real, tu_sha, target_triple, pp_flags, abi_flags, actual_isysroot=snap_sdk, actual_san_flags=san_pp_flags
                )
                compile_i_args = strip_lang_flags(strip_pp_only_flags(clang_no_dep), all_lang=True)
                replaced_args = [
                    str(snap_i) if a == c_sources[0] else a for a in compile_i_args
                ]
                cmd = [LLVM_CLANG]
                if sdk:
                    cmd += ["-isysroot", sdk]
                cmd += base_san_flags + [f"-fpass-plugin={PASS_PLUGIN}"] + replaced_args
                single_st_path = td / "stats_single.json" if pgs_stats else None
                cenv = build_pass_env(
                    cert=pgs_cert,
                    source_file=str(src_real),
                    tu_sha=tu_sha,
                    key_file=pgs_key_file,
                    stats_file=str(single_st_path) if single_st_path else None,
                    strict=pgs_strict,
                    tu_mismatch_hint=mismatch_hint,
                )
                if pgs_verbose:
                    print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
                cres = subprocess.run(cmd, env=cenv)
                if cres.returncode != 0:
                    finalize_stats([], strict_flag=False, expected_override=1, reasons=[f"compilation failed (exit {cres.returncode})"])
                    return cres.returncode
                if pgs_stats and single_st_path is not None:
                    ok = finalize_stats([single_st_path], strict_flag=pgs_strict)
                    if pgs_strict and not ok:
                        return 1
                return 0
            else:
                # Multi-file compile-only (-c a.c b.c): compile each .c independently with its own stats file
                if out_file is not None:
                    print("pgs-cc error: cannot specify -o with -c/-S and multiple input files", file=sys.stderr)
                    return 1
                raw_non_src_c: List[str] = []
                idx_c = 0
                while idx_c < len(clang_no_dep):
                    a = clang_no_dep[idx_c]
                    if a in ALL_VALUE_FLAGS and idx_c + 1 < len(clang_no_dep):
                        raw_non_src_c.extend([a, clang_no_dep[idx_c + 1]])
                        idx_c += 2
                        continue
                    if a in c_sources:
                        idx_c += 1
                        continue
                    raw_non_src_c.append(a)
                    idx_c += 1
                compile_i_base = strip_lang_flags(strip_pp_only_flags(raw_non_src_c), all_lang=True)
                per_tu_c_stats: List[Path] = []
                emit_llvm = "-emit-llvm" in clang_args
                if emit_llvm:
                    out_ext = ".ll" if emit_asm_or_ir else ".bc"
                else:
                    out_ext = ".s" if emit_asm_or_ir else ".o"
                for idx, src in enumerate(c_sources):
                    src_real = Path(src).resolve()
                    snap_i = td / f"tu_{idx}_{src_real.stem}.i"
                    tu_out = src_real.stem + out_ext
                    rc, tu_sha, err = preprocess_snapshot(
                        src_real,
                        [*pp_flags, *san_pp_flags],
                        abi_flags,
                        warn_flags,
                        dep_flags,
                        snap_sdk,
                        snap_i,
                        target_triple,
                        tu_out,
                        target_flags=target_flags,
                    )
                    if rc != 0:
                        finalize_stats(
                            per_tu_c_stats,
                            strict_flag=False,
                            expected_override=len(c_sources),
                            reasons=[f"preprocessing failed for {src_real.name}"],
                        )
                        sys.stderr.write(err)
                        return rc
                    mismatch_hint = compute_tu_mismatch_hint(
                        cert_files, src_real, tu_sha, target_triple, pp_flags, abi_flags, actual_isysroot=snap_sdk, actual_san_flags=san_pp_flags
                    )
                    st_file_c: Optional[str] = None
                    if pgs_stats:
                        st_path_c = td / f"stats_c_{idx}.json"
                        per_tu_c_stats.append(st_path_c)
                        st_file_c = str(st_path_c)
                    ccmd = [LLVM_CLANG]
                    if sdk:
                        ccmd += ["-isysroot", sdk]
                    ccmd += base_san_flags + [f"-fpass-plugin={PASS_PLUGIN}"] + compile_i_base + [str(snap_i), "-o", tu_out]
                    cenv = build_pass_env(
                        cert=pgs_cert,
                        source_file=str(src_real),
                        tu_sha=tu_sha,
                        key_file=pgs_key_file,
                        stats_file=st_file_c,
                        strict=pgs_strict,
                        tu_mismatch_hint=mismatch_hint,
                    )
                    if pgs_verbose:
                        print("[pgs-cc:compile]", " ".join(ccmd), file=sys.stderr)
                    cres = subprocess.run(ccmd, env=cenv)
                    if cres.returncode != 0:
                        finalize_stats(
                            per_tu_c_stats,
                            strict_flag=False,
                            expected_override=len(c_sources),
                            reasons=[f"compilation failed for {src_real.name} (exit {cres.returncode})"],
                        )
                        return cres.returncode
                if pgs_stats:
                    ok = finalize_stats(per_tu_c_stats, strict_flag=pgs_strict)
                    if pgs_strict and not ok:
                        return 1
                return 0

        # Case 2: Multi-file compile+link -> compile each certified .c via immutable .i -> .o
        # with its own exact TU SHA-256 and per-TU stats file, then aggregate stats & link!
        if (not compile_only) and (not emit_asm_or_ir) and plugin_ok and pgs_cert and c_sources:
            raw_non_source: List[str] = []
            idx_a = 0
            while idx_a < len(clang_no_dep):
                a = clang_no_dep[idx_a]
                if a == "-o" and idx_a + 1 < len(clang_no_dep):
                    idx_a += 2
                    continue
                if a in ALL_VALUE_FLAGS and idx_a + 1 < len(clang_no_dep):
                    raw_non_source.extend([a, clang_no_dep[idx_a + 1]])
                    idx_a += 2
                    continue
                if a in c_sources or a in cxx_sources:
                    idx_a += 1
                    continue
                raw_non_source.append(a)
                idx_a += 1
            non_source_flags = strip_link_only_flags(raw_non_source)

            non_source_i_flags = strip_lang_flags(strip_pp_only_flags(non_source_flags), all_lang=True)
            obj_map: Dict[str, str] = {}
            per_tu_stats: List[Path] = []
            expected_cert_tus = sum(1 for src in c_sources if str(Path(src).resolve()) in cert_files)
            for idx, src in enumerate(c_sources):
                src_real = Path(src).resolve()
                is_in_cert = str(src_real) in cert_files
                obj_out = td / f"tu_{idx}_{src_real.stem}.o"

                if is_in_cert:
                    snap_i = td / f"tu_{idx}_{src_real.stem}.i"
                    rc, tu_sha, err = preprocess_snapshot(
                        src_real,
                        [*pp_flags, *san_pp_flags],
                        abi_flags,
                        warn_flags,
                        dep_flags if len(c_sources) == 1 else [],
                        snap_sdk,
                        snap_i,
                        target_triple,
                        out_file,
                        target_flags=target_flags,
                    )
                    if rc != 0:
                        finalize_stats(
                            per_tu_stats,
                            strict_flag=False,
                            expected_override=expected_cert_tus,
                            reasons=[f"preprocessing failed for {src_real.name}"],
                        )
                        sys.stderr.write(err)
                        return rc
                    mismatch_hint = compute_tu_mismatch_hint(
                        cert_files, src_real, tu_sha, target_triple, pp_flags, abi_flags, actual_isysroot=snap_sdk, actual_san_flags=san_pp_flags
                    )
                    st_file: Optional[str] = None
                    if pgs_stats and is_in_cert:
                        st_path = td / f"stats_{idx}.json"
                        per_tu_stats.append(st_path)
                        st_file = str(st_path)
                    ccmd = [LLVM_CLANG]
                    if sdk:
                        ccmd += ["-isysroot", sdk]
                    ccmd += base_san_flags + [f"-fpass-plugin={PASS_PLUGIN}"]
                    ccmd += non_source_i_flags + ["-c", str(snap_i), "-o", str(obj_out)]
                    cenv = build_pass_env(
                        cert=pgs_cert,
                        source_file=str(src_real),
                        tu_sha=tu_sha,
                        key_file=pgs_key_file,
                        stats_file=st_file,
                        strict=pgs_strict and is_in_cert,
                        tu_mismatch_hint=mismatch_hint,
                    )
                else:
                    ccmd = [LLVM_CLANG]
                    if sdk:
                        ccmd += ["-isysroot", sdk]
                    ccmd += base_san_flags
                    ccmd += non_source_flags + pal_include_flags(PAL_ROOT, non_source_flags, [Path(src)]) + ["-c", src, "-o", str(obj_out)]
                    cenv = build_pass_env()

                if pgs_verbose:
                    print("[pgs-cc:compile]", " ".join(ccmd), file=sys.stderr)
                cres = subprocess.run(ccmd, env=cenv)
                if cres.returncode != 0:
                    finalize_stats(
                        per_tu_stats,
                        strict_flag=False,
                        expected_override=expected_cert_tus,
                        reasons=[f"compilation failed for {src_real.name} (exit {cres.returncode})"],
                    )
                    return cres.returncode
                obj_map[src] = str(obj_out)

            # Link step (use clang++ when linking C++ objects!)
            if cxx_sources:
                link_base = strip_lang_flags(clang_no_dep, all_lang=False)
            else:
                link_base = strip_lang_flags(
                    strip_pp_only_flags(clang_no_dep, keep_framework=True), all_lang=True
                )
            link_args: List[str] = []
            idx_l = 0
            while idx_l < len(link_base):
                a = link_base[idx_l]
                if a in ALL_VALUE_FLAGS and idx_l + 1 < len(link_base):
                    link_args.extend([a, link_base[idx_l + 1]])
                    idx_l += 2
                    continue
                if a in obj_map:
                    if cxx_sources:
                        link_args.extend(["-x", "none", obj_map[a]])
                    else:
                        link_args.append(obj_map[a])
                else:
                    link_args.append(a)
                idx_l += 1
            lcmd = [compiler_bin]
            if sdk:
                lcmd += ["-isysroot", sdk]
            lcmd += base_san_flags + link_args
            if rt_ok:
                lcmd.append(RT_LIB)
            if pgs_verbose:
                print("[pgs-cc:link]", " ".join(lcmd), file=sys.stderr)
            lres = subprocess.run(lcmd)
            if lres.returncode != 0:
                finalize_stats(
                    per_tu_stats,
                    strict_flag=False,
                    expected_override=expected_cert_tus,
                    reasons=[f"link failed (exit {lres.returncode})"],
                )
                return lres.returncode
            if pgs_stats:
                ok = finalize_stats(per_tu_stats, strict_flag=pgs_strict)
                if pgs_strict and not ok:
                    return 1
            return 0

        # Fallback / plain pass-through: preserve C language mode for .c files in mixed C/C++ builds!
        if (not compile_only) and (not emit_asm_or_ir) and is_cxx and c_sources and cxx_sources:
            raw_non_src: List[str] = []
            idx_f = 0
            while idx_f < len(clang_no_dep):
                a = clang_no_dep[idx_f]
                if a == "-o" and idx_f + 1 < len(clang_no_dep):
                    idx_f += 2
                    continue
                if a in ALL_VALUE_FLAGS and idx_f + 1 < len(clang_no_dep):
                    raw_non_src.extend([a, clang_no_dep[idx_f + 1]])
                    idx_f += 2
                    continue
                if a in c_sources or a in cxx_sources:
                    idx_f += 1
                    continue
                raw_non_src.append(a)
                idx_f += 1
            non_src_flags = strip_link_only_flags(raw_non_src)
            obj_map = {}
            for idx, src in enumerate(c_sources):
                obj_out = td / f"fb_c_{idx}.o"
                ccmd = (
                    [LLVM_CLANG]
                    + (["-isysroot", sdk] if sdk else [])
                    + base_san_flags
                    + non_src_flags
                    + pal_include_flags(PAL_ROOT, non_src_flags, [Path(src)])
                    + ["-c", src, "-o", str(obj_out)]
                )
                cres = subprocess.run(ccmd)
                if cres.returncode != 0:
                    finalize_stats([], strict_flag=False, expected_override=0, reasons=[f"compilation failed (exit {cres.returncode})"])
                    return cres.returncode
                obj_map[src] = str(obj_out)
            fb_link_base = strip_lang_flags(clang_args, all_lang=False)
            link_args = []
            idx_fl = 0
            while idx_fl < len(fb_link_base):
                a = fb_link_base[idx_fl]
                if a in ALL_VALUE_FLAGS and idx_fl + 1 < len(fb_link_base):
                    link_args.extend([a, fb_link_base[idx_fl + 1]])
                    idx_fl += 2
                    continue
                if a in obj_map:
                    link_args.extend(["-x", "none", obj_map[a]])
                else:
                    link_args.append(a)
                idx_fl += 1
            lcmd = [LLVM_CLANGXX] + (["-isysroot", sdk] if sdk else []) + base_san_flags + link_args
            if rt_ok:
                lcmd.append(RT_LIB)
            lres = subprocess.run(lcmd)
            finalize_stats(
                [],
                strict_flag=False,
                expected_override=0,
                reasons=[f"link failed (exit {lres.returncode})"] if lres.returncode != 0 else None,
            )
            return lres.returncode

        cmd = [compiler_bin]
        if sdk:
            cmd += ["-isysroot", sdk]
        cmd += base_san_flags
        cenv = build_pass_env()
        fb_st_path: Optional[Path] = None
        if plugin_ok and pgs_cert and not is_object_only_link:
            cmd += [f"-fpass-plugin={PASS_PLUGIN}"]
            if pgs_stats:
                fb_st_path = td / "stats_fallback.json"
            cenv = build_pass_env(
                cert=pgs_cert,
                key_file=pgs_key_file,
                stats_file=str(fb_st_path) if fb_st_path else None,
                strict=pgs_strict,
            )
        cmd += with_pal_includes()
        if not compile_only and rt_ok:
            cmd.append(RT_LIB)
        if pgs_verbose:
            print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
        fres = subprocess.run(cmd, env=cenv)
        if fres.returncode != 0:
            exp = 1 if fb_st_path is not None else 0
            finalize_stats(
                [],
                strict_flag=False,
                expected_override=exp,
                reasons=[f"compilation failed (exit {fres.returncode})"],
            )
            return fres.returncode
        if pgs_stats:
            if fb_st_path is not None:
                ok = finalize_stats([fb_st_path], strict_flag=pgs_strict)
                if pgs_strict and not ok:
                    return 1
            else:
                finalize_stats([], strict_flag=pgs_strict)
        return 0
    finally:
        tmp_dir.cleanup()


if __name__ == "__main__":
    sys.exit(main())
