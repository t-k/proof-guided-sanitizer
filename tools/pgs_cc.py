#!/usr/bin/env python3
"""
pgs-cc: Drop-in Clang driver for Proof-Guided Sanitizer (ASan + UBSan replacement).

Binds each certified .c translation unit to an immutable preprocessed (.i) snapshot
and its SHA-256 (including target triple, headers, and -D defines) to prevent TOCTOU
and macro/header drift between pgs-verify and compilation.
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
IS_DARWIN = sys.platform == "darwin"
DEFAULT_LLVM_BIN = "/opt/homebrew/opt/llvm@22/bin" if IS_DARWIN and Path("/opt/homebrew/opt/llvm@22/bin/clang").exists() else ""
LLVM_CLANG = os.environ.get(
    "PGS_CLANG",
    f"{DEFAULT_LLVM_BIN}/clang" if DEFAULT_LLVM_BIN else (shutil.which("clang") or "clang"),
)
LLVM_CLANGXX = os.environ.get(
    "PGS_CLANGXX",
    f"{DEFAULT_LLVM_BIN}/clang++" if DEFAULT_LLVM_BIN else (shutil.which("clang++") or "clang++"),
)
PLUGIN_EXT = "dylib" if IS_DARWIN else "so"
PASS_PLUGIN = os.environ.get("PGS_PASS_PLUGIN", str(REPO_ROOT / "build" / f"libPgsPass.{PLUGIN_EXT}"))
RT_LIB = os.environ.get("PGS_RT_LIB", str(REPO_ROOT / "build" / "libpgs_rt.a"))
PAL_ROOT = os.environ.get("PAL_ROOT", os.path.expanduser("~/.local/share/toolchains/pal"))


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


def get_target_triple(clang_args: List[str]) -> str:
    cmd = [LLVM_CLANG, "-dumpmachine"]
    for i, fl in enumerate(clang_args):
        if fl.startswith("--target="):
            cmd.append(fl)
        elif fl == "-target" and i + 1 < len(clang_args):
            cmd += [fl, clang_args[i + 1]]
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


ABI_FLAG_PREFIXES = (
    "-fpack-struct",
    "-fshort-enums",
    "-funsigned-char",
    "-fsigned-char",
    "-fstrict-aliasing",
    "-fno-strict-aliasing",
    "-m32",
    "-m64",
)


def extract_abi_flags(flags: List[str]) -> List[str]:
    return sorted(f for f in flags if f.startswith(ABI_FLAG_PREFIXES))


def preprocess_snapshot(
    src_path: Path,
    pp_flags: List[str],
    abi_flags: List[str],
    sdk: Optional[str],
    out_i: Path,
    target_triple: str,
) -> Tuple[int, str, str]:
    cmd = [LLVM_CLANG]
    if sdk:
        cmd += ["-isysroot", sdk]
    cmd += ["-E", "-P", f"-I{PAL_ROOT}/examples", *pp_flags, str(src_path), "-o", str(out_i)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return res.returncode, "", res.stderr
    pp_text = out_i.read_text(encoding="utf-8", errors="replace")
    tu_header = target_triple + "\n" + (" ".join(abi_flags) + "\n" if abi_flags else "")
    tu_sha = hashlib.sha256((tu_header + pp_text).encode("utf-8")).hexdigest()
    return 0, tu_sha, ""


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
    pp_flags: List[str] = []
    sanitize_values: List[str] = []
    has_isysroot = False
    compile_only = False
    emit_asm_or_ir = False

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
            if a == "-isysroot":
                has_isysroot = True
            if a in ("-c", "-S", "-E", "-fsyntax-only"):
                compile_only = True
            if a in ("-S", "-E", "-fsyntax-only"):
                emit_asm_or_ir = True
            if a.startswith("-I") or a.startswith("-D") or a.startswith("-U") or a.startswith("-std="):
                pp_flags.append(a)
            elif a in ("-I", "-D", "-U", "-include") and i + 1 < len(raw_args):
                pp_flags += [a, raw_args[i + 1]]
            if not a.startswith("-") and Path(a).exists():
                if a.endswith(".c"):
                    c_sources.append(a)
                elif a.endswith((".cpp", ".cc", ".cxx", ".C")):
                    is_cxx = True
                    cxx_sources.append(a)
            clang_args.append(a)
        i += 1

    compiler_bin = LLVM_CLANGXX if is_cxx else LLVM_CLANG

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
        # Do not load PGS pass if ASan is not enabled.
        plugin_ok = False

    sdk = None if has_isysroot else get_macos_sdk()
    target_triple = get_target_triple(clang_args)
    abi_flags = extract_abi_flags(clang_args)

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
                *pp_flags,
                *c_sources,
            ]
            if pgs_key_file:
                vcmd += ["--key-file", pgs_key_file]
            if pgs_verbose:
                vcmd.append("-v")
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
        # preprocess to immutable .i snapshot and compile directly with -pgs-tu-sha256.
        if compile_only and len(c_sources) == 1 and plugin_ok and pgs_cert:
            src_real = Path(c_sources[0]).resolve()
            snap_i = td / (src_real.stem + ".i")
            rc, tu_sha, err = preprocess_snapshot(
                src_real, pp_flags, abi_flags, sdk, snap_i, target_triple
            )
            if rc != 0:
                sys.stderr.write(err)
                return rc
            replaced_args = [
                str(snap_i) if a == c_sources[0] else a for a in clang_args
            ]
            cmd = [LLVM_CLANG]
            if sdk:
                cmd += ["-isysroot", sdk]
            cmd += base_san_flags
            cmd += [
                f"-fpass-plugin={PASS_PLUGIN}",
                "-mllvm",
                f"-pgs-cert={pgs_cert}",
                "-mllvm",
                f"-pgs-source-file={src_real}",
                "-mllvm",
                f"-pgs-tu-sha256={tu_sha}",
            ]
            if pgs_key_file:
                cmd += ["-mllvm", f"-pgs-key-file={pgs_key_file}"]
            if pgs_stats:
                cmd += ["-mllvm", f"-pgs-stats={pgs_stats}"]
            if pgs_strict:
                cmd += ["-mllvm", "-pgs-strict"]
            cmd += replaced_args
            if pgs_verbose:
                print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
            return subprocess.run(cmd).returncode

        # Case 2: Multi-file compile+link -> compile each certified .c via immutable .i -> .o
        # with its own exact TU SHA-256, then link all objects together!
        if (not compile_only) and (not emit_asm_or_ir) and plugin_ok and pgs_cert and c_sources:
            non_source_flags: List[str] = []
            skip_next = False
            for idx, a in enumerate(clang_args):
                if skip_next:
                    skip_next = False
                    continue
                if a == "-o":
                    skip_next = True
                    continue
                if a in c_sources or a in cxx_sources:
                    continue
                if a.endswith(".o") or a.endswith(".a") or a.startswith("-l") or a.startswith("-Wl,"):
                    continue
                non_source_flags.append(a)

            obj_map: Dict[str, str] = {}
            for idx, src in enumerate(c_sources):
                src_real = Path(src).resolve()
                is_in_cert = str(src_real) in cert_files
                obj_out = td / f"tu_{idx}_{src_real.stem}.o"

                if is_in_cert or pgs_strict:
                    snap_i = td / f"tu_{idx}_{src_real.stem}.i"
                    rc, tu_sha, err = preprocess_snapshot(
                        src_real, pp_flags, abi_flags, sdk, snap_i, target_triple
                    )
                    if rc != 0:
                        sys.stderr.write(err)
                        return rc
                    ccmd = [LLVM_CLANG]
                    if sdk:
                        ccmd += ["-isysroot", sdk]
                    ccmd += base_san_flags
                    ccmd += [
                        f"-fpass-plugin={PASS_PLUGIN}",
                        "-mllvm",
                        f"-pgs-cert={pgs_cert}",
                        "-mllvm",
                        f"-pgs-source-file={src_real}",
                        "-mllvm",
                        f"-pgs-tu-sha256={tu_sha}",
                    ]
                    if pgs_key_file:
                        ccmd += ["-mllvm", f"-pgs-key-file={pgs_key_file}"]
                    if pgs_stats and is_in_cert:
                        ccmd += ["-mllvm", f"-pgs-stats={pgs_stats}"]
                    if pgs_strict and is_in_cert:
                        ccmd += ["-mllvm", "-pgs-strict"]
                    ccmd += non_source_flags + ["-c", str(snap_i), "-o", str(obj_out)]
                else:
                    ccmd = [LLVM_CLANG]
                    if sdk:
                        ccmd += ["-isysroot", sdk]
                    ccmd += base_san_flags + [f"-I{PAL_ROOT}/examples"]
                    ccmd += non_source_flags + ["-c", src, "-o", str(obj_out)]

                if pgs_verbose:
                    print("[pgs-cc:compile]", " ".join(ccmd), file=sys.stderr)
                cres = subprocess.run(ccmd)
                if cres.returncode != 0:
                    return cres.returncode
                obj_map[src] = str(obj_out)

            # Link step (use clang++ when linking C++ objects!)
            link_args = [obj_map.get(a, a) for a in clang_args]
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
            non_src_flags: List[str] = []
            skip_next = False
            for a in clang_args:
                if skip_next:
                    skip_next = False
                    continue
                if a == "-o":
                    skip_next = True
                    continue
                if a in c_sources or a in cxx_sources:
                    continue
                if a.endswith(".o") or a.endswith(".a") or a.startswith("-l") or a.startswith("-Wl,"):
                    continue
                non_src_flags.append(a)
            obj_map: Dict[str, str] = {}
            for idx, src in enumerate(c_sources):
                obj_out = td / f"fb_c_{idx}.o"
                ccmd = [LLVM_CLANG] + (["-isysroot", sdk] if sdk else []) + base_san_flags + [f"-I{PAL_ROOT}/examples"] + non_src_flags + ["-c", src, "-o", str(obj_out)]
                cres = subprocess.run(ccmd)
                if cres.returncode != 0:
                    return cres.returncode
                obj_map[src] = str(obj_out)
            link_args = [obj_map.get(a, a) for a in clang_args]
            lcmd = [LLVM_CLANGXX] + (["-isysroot", sdk] if sdk else []) + base_san_flags + link_args
            if rt_ok:
                lcmd.append(RT_LIB)
            return subprocess.run(lcmd).returncode

        cmd = [compiler_bin]
        if sdk:
            cmd += ["-isysroot", sdk]
        cmd += base_san_flags + [f"-I{PAL_ROOT}/examples"]
        if plugin_ok and pgs_cert:
            cmd += [f"-fpass-plugin={PASS_PLUGIN}", "-mllvm", f"-pgs-cert={pgs_cert}"]
            if pgs_key_file:
                cmd += ["-mllvm", f"-pgs-key-file={pgs_key_file}"]
            if pgs_stats:
                cmd += ["-mllvm", f"-pgs-stats={pgs_stats}"]
            if pgs_strict:
                cmd += ["-mllvm", "-pgs-strict"]
        cmd += clang_args
        if not compile_only and rt_ok:
            cmd.append(RT_LIB)
        if pgs_verbose:
            print("[pgs-cc]", " ".join(cmd), file=sys.stderr)
        return subprocess.run(cmd).returncode
    finally:
        tmp_dir.cleanup()


if __name__ == "__main__":
    sys.exit(main())
