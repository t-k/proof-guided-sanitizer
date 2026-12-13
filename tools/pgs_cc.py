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
        files = data.get("files", {})
        out: Dict[str, dict] = {}
        for k, v in files.items():
            try:
                out[str(Path(k).resolve())] = v
            except Exception:
                out[k] = v
        return out
    except Exception:
        return {}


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
    pal_inc = [f"-I{PAL_ROOT}/examples"] if Path(PAL_ROOT, "examples").exists() else []
    cmd += [
        "-E",
        *pal_inc,
        *pp_flags,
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
) -> Optional[str]:
    cert_entry = cert_files.get(str(src_real))
    if not isinstance(cert_entry, dict):
        return None
    expected_tu = cert_entry.get("tu_sha256")
    if isinstance(expected_tu, str) and expected_tu and expected_tu != actual_tu_sha:
        try:
            return format_tu_mismatch_hint(
                cert_entry, target_triple, pp_flags, abi_flags, actual_isysroot=actual_isysroot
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


def aggregate_stats(per_tu_paths: List[Path], out_path: str) -> None:
    """Aggregate per-TU JSON stats written by libPgsPass into a single summary JSON."""
    entries = []
    totals: Dict[str, int] = {
        "verified_functions": 0,
        "unverified_functions": 0,
        "asan_elided_functions": 0,
        "ubsan_checks_removed": 0,
        "ubsan_checks_kept": 0,
        "boundary_region_checks": 0,
        "boundary_disjoint_checks": 0,
        "boundary_scalar_checks": 0,
        "internal_direct_calls": 0,
    }
    for p in per_tu_paths:
        if not p.exists():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        entries.append(d)
        for k in totals:
            totals[k] += int(d.get(k, 0))

    if not entries:
        return
    if len(entries) == 1:
        merged = dict(entries[0])
        merged["files"] = entries
    else:
        merged = dict(totals)
        merged["files"] = entries

    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    raw_args = sys.argv[1:]
    is_cxx = Path(sys.argv[0]).name in ("pgs-cxx", "pgs-c++")
    pgs_cert: Optional[str] = os.environ.get("PGS_CERT")
    pgs_key_file: Optional[str] = os.environ.get("PGS_KEY_FILE")
    pgs_stats: Optional[str] = os.environ.get("PGS_STATS")
    pgs_strict = False
    pgs_auto_verify = False
    pgs_verbose = False

    clang_args: List[str] = []
    c_sources: List[str] = []
    cxx_sources: List[str] = []
    sanitize_values: List[str] = []
    has_isysroot = False
    preprocess_only = False
    compile_only = False
    emit_asm_or_ir = False
    out_file: Optional[str] = None

    i = 0
    while i < len(raw_args):
        a = raw_args[i]
        if a.startswith("--pgs-cert="):
            pgs_cert = a.split("=", 1)[1]
        elif a == "--pgs-cert" and i + 1 < len(raw_args):
            pgs_cert = raw_args[i + 1]
            i += 1
        elif a.startswith("--pgs-key-file="):
            pgs_key_file = a.split("=", 1)[1]
        elif a == "--pgs-key-file" and i + 1 < len(raw_args):
            pgs_key_file = raw_args[i + 1]
            i += 1
        elif a.startswith("--pgs-stats="):
            pgs_stats = a.split("=", 1)[1]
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
            if not a.startswith("-") and Path(a).exists():
                if a.endswith(".c"):
                    c_sources.append(a)
                elif a.endswith((".cpp", ".cc", ".cxx", ".C")):
                    is_cxx = True
                    cxx_sources.append(a)
            clang_args.append(a)
        i += 1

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

    # Dedicated path for -E / -M / -MM / -fsyntax-only: invoke Clang directly without
    # PGS pass or .i snapshotting so stdout/depfiles match plain Clang identically!
    if preprocess_only:
        cmd = [compiler_bin]
        if sdk:
            cmd += ["-isysroot", sdk]
        if Path(PAL_ROOT, "examples").exists():
            cmd += [f"-I{PAL_ROOT}/examples"]
        cmd += clang_args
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
    asan_enabled = (not has_sanitize) or ("address" in sanitize_values)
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
            if pgs_verbose:
                vcmd.append("-v")
            vcmd += [*c_sources, "--", *pp_flags, *abi_flags, *target_flags]
            if user_isysroot is not None:
                vcmd += ["-isysroot", user_isysroot]
            vres = subprocess.run(vcmd)
            if vres.returncode != 0:
                return vres.returncode

        # In strict mode with a key file, verify HMAC BEFORE consulting untrusted JSON!
        if pgs_strict and pgs_key_file and pgs_cert:
            cert_p = Path(pgs_cert)
            sig_p = Path(pgs_cert + ".sig")
            key_p = Path(pgs_key_file)
            if not cert_p.exists() or not sig_p.exists() or not key_p.exists():
                print("PGS strict error: missing cert, .sig, or key file", file=sys.stderr)
                return 1
            kbytes = key_p.read_bytes().strip()
            expected = sig_p.read_text(encoding="utf-8").strip()
            actual = hmac.new(kbytes, cert_p.read_bytes(), hashlib.sha256).hexdigest()
            if not kbytes or not hmac.compare_digest(expected, actual):
                print(
                    f"PGS strict error: HMAC-SHA256 signature mismatch for certificate: {pgs_cert}",
                    file=sys.stderr,
                )
                return 1

        cert_files = load_cert_files(pgs_cert)
        base_san_flags = (
            []
            if has_sanitize
            else ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
        )

        # Case 1: Single-file compile-only (-c / -S) with a certified .c source ->
        # preprocess to immutable .i snapshot (emitting .d depfiles if requested!)
        # and compile directly with -pgs-tu-sha256.
        if compile_only and len(c_sources) == 1 and plugin_ok and pgs_cert:
            src_real = Path(c_sources[0]).resolve()
            snap_i = td / (src_real.stem + ".i")
            rc, tu_sha, err = preprocess_snapshot(
                src_real,
                pp_flags,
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
                sys.stderr.write(err)
                return rc
            mismatch_hint = compute_tu_mismatch_hint(
                cert_files, src_real, tu_sha, target_triple, pp_flags, abi_flags, actual_isysroot=snap_sdk
            )
            compile_i_args = strip_lang_flags(strip_pp_only_flags(clang_no_dep), all_lang=True)
            replaced_args = [
                str(snap_i) if a == c_sources[0] else a for a in compile_i_args
            ]
            cmd = [LLVM_CLANG]
            if sdk:
                cmd += ["-isysroot", sdk]
            cmd += base_san_flags + [f"-fpass-plugin={PASS_PLUGIN}"] + replaced_args
            cenv = build_pass_env(
                cert=pgs_cert,
                source_file=str(src_real),
                tu_sha=tu_sha,
                key_file=pgs_key_file,
                stats_file=pgs_stats,
                strict=pgs_strict,
                tu_mismatch_hint=mismatch_hint,
            )
            if pgs_verbose:
                print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
            return subprocess.run(cmd, env=cenv).returncode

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
            for idx, src in enumerate(c_sources):
                src_real = Path(src).resolve()
                is_in_cert = str(src_real) in cert_files
                obj_out = td / f"tu_{idx}_{src_real.stem}.o"

                if is_in_cert or pgs_strict:
                    snap_i = td / f"tu_{idx}_{src_real.stem}.i"
                    rc, tu_sha, err = preprocess_snapshot(
                        src_real,
                        pp_flags,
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
                        sys.stderr.write(err)
                        return rc
                    mismatch_hint = compute_tu_mismatch_hint(
                        cert_files, src_real, tu_sha, target_triple, pp_flags, abi_flags, actual_isysroot=snap_sdk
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
                    if Path(PAL_ROOT, "examples").exists():
                        ccmd += [f"-I{PAL_ROOT}/examples"]
                    ccmd += non_source_flags + ["-c", src, "-o", str(obj_out)]
                    cenv = build_pass_env()

                if pgs_verbose:
                    print("[pgs-cc:compile]", " ".join(ccmd), file=sys.stderr)
                cres = subprocess.run(ccmd, env=cenv)
                if cres.returncode != 0:
                    return cres.returncode
                obj_map[src] = str(obj_out)

            if pgs_stats and per_tu_stats:
                aggregate_stats(per_tu_stats, pgs_stats)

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
            return subprocess.run(lcmd).returncode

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
                    + [f"-I{PAL_ROOT}/examples"]
                    + non_src_flags
                    + ["-c", src, "-o", str(obj_out)]
                )
                cres = subprocess.run(ccmd)
                if cres.returncode != 0:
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
            return subprocess.run(lcmd).returncode

        cmd = [compiler_bin]
        if sdk:
            cmd += ["-isysroot", sdk]
        cmd += base_san_flags
        if Path(PAL_ROOT, "examples").exists():
            cmd += [f"-I{PAL_ROOT}/examples"]
        cenv = build_pass_env()
        if plugin_ok and pgs_cert:
            cmd += [f"-fpass-plugin={PASS_PLUGIN}"]
            cenv = build_pass_env(
                cert=pgs_cert,
                key_file=pgs_key_file,
                stats_file=pgs_stats,
                strict=pgs_strict,
            )
        cmd += clang_args
        if not compile_only and rt_ok:
            cmd.append(RT_LIB)
        if pgs_verbose:
            print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
        return subprocess.run(cmd, env=cenv).returncode
    finally:
        tmp_dir.cleanup()


if __name__ == "__main__":
    sys.exit(main())
