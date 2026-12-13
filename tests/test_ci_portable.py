#!/usr/bin/env python3
"""
Portable CI end-to-end test suite for Proof-Guided Sanitizer.
Runs on both Linux (libPgsPass.so) and macOS (libPgsPass.dylib) without requiring PAL/F*.
Verifies PassPlugin elision, O(1) boundary guards, HMAC-SHA256, TU SHA-256 + ABI flags,
-MMD -MF depfiles, -E mode, --version probes, pgs-cxx mixed C/C++, and multi-TU stats.
"""

import hashlib
import hmac
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PGS_CC = str(REPO / "bin" / "pgs-cc")
PGS_CXX = str(REPO / "bin" / "pgs-cxx")
sys.path.insert(0, str(REPO / "tools"))
from pgs_cli import (  # noqa: E402
    compute_tu_sha256 as cli_compute_tu_sha256,
    extract_warning_flags,
    split_clang_flags,
    strip_linemarkers_for_analysis,
    strip_link_only_flags,
    strip_pp_only_flags,
)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def compute_tu_sha256(src_path: Path, abi_flags=None, pp_flags=None) -> str:
    triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
    pp = subprocess.run(
        [PGS_CC, "-E", *(pp_flags or []), *(abi_flags or []), str(src_path.resolve())],
        capture_output=True,
    )
    assert pp.returncode == 0, f"-E failed:\n{pp.stderr.decode('utf-8', errors='replace')}"
    return cli_compute_tu_sha256(triple, abi_flags or [], pp.stdout)


def main() -> int:
    # 1. Probe flags (--version, -dumpmachine)
    r_ver = run([PGS_CC, "--version"])
    assert r_ver.returncode == 0 and "clang" in r_ver.stdout.lower(), r_ver.stderr
    r_mac = run([PGS_CC, "-dumpmachine"])
    assert r_mac.returncode == 0 and len(r_mac.stdout.strip()) > 0
    print("[PASS] compiler probe flags (--version, -dumpmachine)")

    with tempfile.TemporaryDirectory(prefix="pgs_ci_") as td:
        td_path = Path(td)
        kern_c = td_path / "ci_kernels.c"
        kern_c.write_text(
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "void add_one_u16(int32_t *dst, const uint16_t *src, size_t len) {\n"
            "    for (size_t i = 0; i < len; i++) dst[i] = (int32_t)src[i] + 1;\n"
            "}\n"
            "void xor_bytes(uint8_t *dst, const uint8_t *src, size_t len, uint8_t k) {\n"
            "    for (size_t i = 0; i < len; i++) dst[i] = src[i] ^ k;\n"
            "}\n"
            "int float_to_int(double d) { return (int)d; }\n"
            "int32_t unverified_add(int32_t a, int32_t b) { return a + b; }\n"
            "void unverified_write(int32_t *p, size_t i, int32_t v) { p[i] = v; }\n",
            encoding="utf-8",
        )

        drv_c = td_path / "ci_driver.c"
        drv_c.write_text(
            "#include <assert.h>\n#include <limits.h>\n#include <stddef.h>\n"
            "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
            "extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);\n"
            "extern void xor_bytes(uint8_t *dst, const uint8_t *src, size_t len, uint8_t k);\n"
            "extern int float_to_int(double d);\n"
            "extern int32_t unverified_add(int32_t a, int32_t b);\n"
            "extern void unverified_write(int32_t *p, size_t i, int32_t v);\n"
            "int main(int argc, char **argv) {\n"
            "    if (argc < 2) return 2;\n"
            "    const char *c = argv[1];\n"
            "    if (strcmp(c, \"ok\") == 0) {\n"
            "        uint16_t s[16]; int32_t d[16];\n"
            "        for (int i = 0; i < 16; i++) s[i] = (uint16_t)i;\n"
            "        add_one_u16(d, s, 16);\n"
            "        for (int i = 0; i < 16; i++) assert(d[i] == i + 1);\n"
            "        add_one_u16(NULL, NULL, 0);\n"
            "        return 0;\n"
            "    }\n"
            "    if (strcmp(c, \"oob\") == 0) {\n"
            "        uint16_t *s = calloc(16, 2); int32_t *d = calloc(15, 4);\n"
            "        add_one_u16(d, s, 16); free(s); free(d); return 0;\n"
            "    }\n"
            "    if (strcmp(c, \"uaf\") == 0) {\n"
            "        uint16_t *s = calloc(16, 2); int32_t *d = calloc(16, 4);\n"
            "        free(s); add_one_u16(d, s, 16); free(d); return 0;\n"
            "    }\n"
            "    if (strcmp(c, \"overlap\") == 0) {\n"
            "        uint8_t b[32] = {0}; xor_bytes(b + 1, b, 16, 0xFF); return 0;\n"
            "    }\n"
            "    if (strcmp(c, \"float_ub\") == 0) {\n"
            "        volatile double big = 1e30; return float_to_int(big);\n"
            "    }\n"
            "    if (strcmp(c, \"unv_ub\") == 0) {\n"
            "        volatile int32_t a = INT32_MAX, b = 1; return unverified_add(a, b);\n"
            "    }\n"
            "    if (strcmp(c, \"unv_oob\") == 0) {\n"
            "        int32_t *p = calloc(4, 4); unverified_write(p, 4, 1); free(p); return 0;\n"
            "    }\n"
            "    return 2;\n"
            "}\n",
            encoding="utf-8",
        )

        src_sha = hashlib.sha256(kern_c.read_bytes()).hexdigest()
        tu_sha = compute_tu_sha256(kern_c)
        cert_obj = {
            "schema_version": 3,
            "verifier": "ci-portable",
            "files": {
                str(kern_c.resolve()): {
                    "sha256": src_sha,
                    "tu_sha256": tu_sha,
                    "functions": {
                        "add_one_u16": {
                            "status": "verified",
                            "param_count": 3,
                            "proven_classes": [
                                "memory_safety", "arithmetic_ub", "bounds_ub",
                                "null_alignment_ub", "pointer_overflow_ub",
                            ],
                            "regions": [
                                {"ptr_param": 0, "param_name": "dst", "len_kind": "param", "len_param": 2, "len_const": 0, "elem_size": 4, "align": 4, "is_write": True, "allow_null_when_empty": True},
                                {"ptr_param": 1, "param_name": "src", "len_kind": "param", "len_param": 2, "len_const": 0, "elem_size": 2, "align": 2, "is_write": False, "allow_null_when_empty": True},
                            ],
                            "member_regions": [],
                            "disjoint_pairs": [{"a_region": 0, "b_region": 1}],
                            "scalar_preconds": [],
                        },
                        "xor_bytes": {
                            "status": "verified",
                            "param_count": 4,
                            "proven_classes": [
                                "memory_safety", "arithmetic_ub", "bounds_ub",
                                "null_alignment_ub", "pointer_overflow_ub",
                            ],
                            "regions": [
                                {"ptr_param": 0, "param_name": "dst", "len_kind": "param", "len_param": 2, "len_const": 0, "elem_size": 1, "align": 1, "is_write": True, "allow_null_when_empty": True},
                                {"ptr_param": 1, "param_name": "src", "len_kind": "param", "len_param": 2, "len_const": 0, "elem_size": 1, "align": 1, "is_write": False, "allow_null_when_empty": True},
                            ],
                            "member_regions": [],
                            "disjoint_pairs": [{"a_region": 0, "b_region": 1}],
                            "scalar_preconds": [],
                        },
                        "float_to_int": {
                            "status": "verified",
                            "param_count": 1,
                            "proven_classes": ["memory_safety", "arithmetic_ub"],
                            "regions": [],
                            "member_regions": [],
                            "disjoint_pairs": [],
                            "scalar_preconds": [],
                        },
                    },
                }
            },
        }
        cert_path = td_path / "ci.cert.json"
        cert_txt = json.dumps(cert_obj, indent=2, sort_keys=True) + "\n"
        cert_path.write_text(cert_txt, encoding="utf-8")

        key_path = td_path / "ci.key"
        key_bytes = b"portable-ci-hmac-key"
        key_path.write_bytes(key_bytes + b"\n")
        sig_hex = hmac.new(key_bytes, cert_txt.encode("utf-8"), hashlib.sha256).hexdigest()
        Path(str(cert_path) + ".sig").write_text(sig_hex + "\n", encoding="utf-8")

        # 2. Build with HMAC + --pgs-strict + --pgs-stats
        stats_path = td_path / "stats.json"
        bin_path = str(td_path / "ci_app")
        res = run([
            PGS_CC,
            f"--pgs-cert={cert_path}",
            f"--pgs-key-file={key_path}",
            f"--pgs-stats={stats_path}",
            "--pgs-strict",
            "-O3",
            str(kern_c),
            str(drv_c),
            "-o",
            bin_path,
        ])
        assert res.returncode == 0, f"CI strict build failed:\n{res.stderr}"
        st = json.loads(stats_path.read_text(encoding="utf-8"))
        assert st["asan_elided_functions"] == 3 and st["ubsan_checks_kept"] >= 1, st
        print("[PASS] LLVM PassPlugin elision + HMAC-SHA256 + stats verified")

        # 3. Execute valid + bug cases
        assert run([bin_path, "ok"]).returncode == 0
        for case, substr in (
            ("oob", "region-poisoned"),
            ("uaf", "region-poisoned"),
            ("overlap", "overlapping-buffers"),
            ("float_ub", "outside the range of representable values"),
            ("unv_ub", "signed integer overflow"),
            ("unv_oob", "heap-buffer-overflow"),
        ):
            r = run([bin_path, case])
            assert r.returncode != 0 and substr in (r.stderr + r.stdout), (
                f"Case {case} failed (rc={r.returncode}):\n{r.stderr}{r.stdout}"
            )
        print("[PASS] boundary OOB/UAF/overlap + float_cast_overflow + unverified ASan/UBSan caught")

        # 4. -MMD -MF depfile + -E preprocessing
        dep_d = td_path / "ci.d"
        r_dep = run([PGS_CC, f"--pgs-cert={cert_path}", "-MMD", "-MF", str(dep_d), "-c", str(kern_c), "-o", str(td_path / "ci.o")])
        assert r_dep.returncode == 0 and dep_d.exists() and "ci_kernels.c" in dep_d.read_text()
        r_e1 = run([PGS_CC, "-E", str(kern_c)])
        r_e2 = run([PGS_CC, f"--pgs-cert={cert_path}", "-E", str(kern_c)])
        assert r_e1.returncode == 0 and r_e1.stdout == r_e2.stdout and len(r_e2.stdout) > 500
        print("[PASS] -MMD -MF depfile and -E preprocessing verified")

        # 5. ABI flag invalidation + HMAC tamper rejection
        r_abi = run([PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict", "-fpack-struct=1", "-c", str(kern_c), "-o", str(td_path / "p.o")])
        assert r_abi.returncode != 0 and "TU SHA-256 mismatch" in r_abi.stderr
        cert_path.write_text(cert_txt.replace("ci-portable", "ci-forged"), encoding="utf-8")
        r_hmac = run([PGS_CC, f"--pgs-cert={cert_path}", f"--pgs-key-file={key_path}", "--pgs-strict", "-c", str(kern_c), "-o", str(td_path / "t.o")])
        assert r_hmac.returncode != 0 and "HMAC-SHA256 signature mismatch" in r_hmac.stderr
        print("[PASS] ABI flag invalidation and HMAC tamper rejection verified")

        # 6. Mixed C/C++ via pgs-cxx
        cert_path.write_text(cert_txt, encoding="utf-8")
        cpp_c = td_path / "caller.cpp"
        cpp_c.write_text(
            '#include <cstdint>\n#include <vector>\n'
            'extern "C" void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);\n'
            'int main() {\n'
            '    std::vector<uint16_t> s(8, 10); std::vector<int32_t> d(8, 0);\n'
            '    add_one_u16(d.data(), s.data(), 8);\n'
            '    return d[7] == 11 ? 0 : 1;\n'
            '}\n',
            encoding="utf-8",
        )
        cpp_bin = str(td_path / "cpp_ci")
        r_cpp = run([PGS_CXX, f"--pgs-cert={cert_path}", "-O2", str(kern_c), str(cpp_c), "-o", cpp_bin])
        assert r_cpp.returncode == 0, f"pgs-cxx failed:\n{r_cpp.stderr}"
        assert run([cpp_bin]).returncode == 0
        print("[PASS] pgs-cxx mixed C/C++ verified")

        # 7. pgs_cli unit checks (strip_pp_only_flags, strip_link_only_flags, extract_warning_flags, strip_linemarkers)
        sample_flags = [
            "-std=c11", "--std=c11", "-O2", "-Wall", "-Werror",
            "-I", "dir1", "-Idir2", "-D", "A=1", "-DB=2", "-U", "C", "-UD",
            "-isystem", "sys1", "-isystemsys2", "-isystem-after", "sys3",
            "-iquote", "q1", "-idirafter", "id1", "-include", "inc.h",
            "-include-pch", "p.pch", "-imacros", "m.h",
            "-iframework", "fw1", "-iframeworkwithsysroot", "fw2",
            "-iprefix", "pre", "-iwithprefix", "wp", "-iwithprefixbefore", "wpb",
            "-F", "fwdir", "-Ffwdir2", "-Xpreprocessor", "-DFOO", "-Wp,-DBAR",
            "-nostdinc", "-nostdinc++", "-undef", "-c", "foo.c", "-o", "foo.o",
        ]
        stripped_compile = strip_pp_only_flags(sample_flags)
        assert stripped_compile == ["-std=c11", "--std=c11", "-O2", "-Wall", "-Werror", "-c", "foo.c", "-o", "foo.o"], stripped_compile
        stripped_link = strip_pp_only_flags(sample_flags, keep_framework=True)
        assert stripped_link == ["-std=c11", "--std=c11", "-O2", "-Wall", "-Werror", "-F", "fwdir", "-Ffwdir2", "-c", "foo.c", "-o", "foo.o"], stripped_link
        # Paired operands must not be misclassified across PP/link stripping or split_clang_flags
        assert strip_pp_only_flags(["-Xlinker", "-I", "-Xlinker", "/custom/ld", "-Idir", "a.o"]) == [
            "-Xlinker", "-I", "-Xlinker", "/custom/ld", "a.o"
        ]
        assert strip_link_only_flags(["-include", "config.a", "-isystem", "headers.dylib", "-L", "/lib", "extra.o"]) == [
            "-include", "config.a", "-isystem", "headers.dylib"
        ]
        pp_xl, _, _, cnd_xl = split_clang_flags(["-Xlinker", "-I", "-DOK=1", "a.c"])
        assert pp_xl == ["-DOK=1"] and cnd_xl == ["-Xlinker", "-I", "-DOK=1", "a.c"], (pp_xl, cnd_xl)
        # normalize_c_tokens must preserve whitespace/punctuation inside C string/char literals AND operator boundaries
        from pgs_verify import extract_pp_function_bodies, normalize_c_tokens
        assert normalize_c_tokens('sizeof("a b")') != normalize_c_tokens('sizeof("a  b")')
        assert normalize_c_tokens('const char *s = "a + b";') != normalize_c_tokens('const char *s = "a+b";')
        assert normalize_c_tokens("a + ++b") != normalize_c_tokens("a++ + b")
        bodies_brace = extract_pp_function_bodies('int f(void) { const char *s = "}"; return __builtin_LINE(); }', {"f"})
        assert "__builtin_LINE" in bodies_brace["f"], bodies_brace
        # ABI flag order must be preserved (last flag wins in Clang)
        assert split_clang_flags(["-funsigned-char", "-fsigned-char"])[2] == ["-funsigned-char", "-fsigned-char"]
        assert split_clang_flags(["-fsigned-char", "-funsigned-char"])[2] == ["-fsigned-char", "-funsigned-char"]
        link_sample = [
            "-O2", "-Wall", "-L", "/tmp/lib", "-L/tmp/lib2", "-l", "m", "-lz",
            "-framework", "CoreFoundation", "-Xlinker", "-dead_strip", "-Wl,-rpath,/tmp",
            "-rdynamic", "extra.o", "libfoo.a",
        ]
        assert strip_link_only_flags(link_sample) == ["-O2", "-Wall"], strip_link_only_flags(link_sample)
        assert extract_warning_flags(["-Wall", "-Werror", "-Wl,-z,relro", "-Wp,-DX", "-w", "-o", "-Wno-error"]) == ["-Wall", "-Werror", "-w"]
        pp_with_lm = (
            '# 1 "/path/to/foo.c"\n'
            '# 1 "<built-in>" 1\n'
            '# 42 "/usr/include/stdint.h" 1 3 4\n'
            "#pragma clang diagnostic push\n"
            'const char *u = "\u2028";\n'
            '# 99 "/path/with \\"quote\\"/h.h" 2\n'
            "#pragma clang diagnostic pop\n"
        )
        assert strip_linemarkers_for_analysis(pp_with_lm) == (
            '#pragma clang diagnostic push\nconst char *u = "\u2028";\n#pragma clang diagnostic pop\n'
        )
        # Raw .i byte hashing must distinguish U+2028 vs U+2029 and linemarker changes
        h_2028 = cli_compute_tu_sha256("arm64-apple-darwin", [], b'const char *s = "\xe2\x80\xa8";\n')
        h_2029 = cli_compute_tu_sha256("arm64-apple-darwin", [], b'const char *s = "\xe2\x80\xa9";\n')
        assert h_2028 != h_2029, "TU SHA-256 must distinguish U+2028 and U+2029"
        h_lm1 = cli_compute_tu_sha256("arm64-apple-darwin", [], b'# 1 "a.c"\nint x;\n')
        h_lm2 = cli_compute_tu_sha256("arm64-apple-darwin", [], b'# 2 "a.c"\nint x;\n')
        assert h_lm1 != h_lm2, "TU SHA-256 must bind linemarkers (affecting __builtin_LINE/__builtin_FILE)"
        print("[PASS] pgs_cli flag stripping, linemarker preservation, and raw TU SHA-256 checks verified")

        # 8. -Wall -Wextra -Werror with preprocessor flags and header static inline (O13, O14, O15)
        werr_dir = td_path / "werr"
        inc_dir = werr_dir / "inc"
        sys_dir = werr_dir / "sysinc"
        inc_dir.mkdir(parents=True)
        sys_dir.mkdir(parents=True)
        (inc_dir / "user_hdr.h").write_text(
            "static inline int user_unused_inline(int x) { return x + 1; }\n"
            "static inline int user_used_inline(int x) { return x + 2; }\n",
            encoding="utf-8",
        )
        (inc_dir / "forced_inc.h").write_text(
            "#define FORCED_INC_VAL 3\n",
            encoding="utf-8",
        )
        (sys_dir / "sys_hdr.h").write_text(
            "static int sys_unused_static(int x) { return x + 10; }\n"
            "static inline int sys_unused_inline(int x) { return x + 11; }\n",
            encoding="utf-8",
        )

        # PICT 2-way matrix (19 rows from models/pgs_cc_werror.pict + models/pgs_cc_werror.seed.tsv)
        pict_rows = [
            ("CompileOnlyC", "Default", "None", "Plain", "Certified"),
            ("CompileOnlyC", "WallWextraWerror", "JoinedI_D_U", "UserStaticInline", "Certified"),
            ("CompileOnlyC", "WallWextraWerror", "JoinedI_D_U", "SystemHeaderInline", "Certified"),
            ("CompileOnlyC", "WallWextraWerror", "SeparatedI_Isystem_Include", "SystemHeaderInline", "Certified"),
            ("CompileOnlyC", "WallWextraWerror", "StdAndQuote_Wp", "UserStaticInline", "Certified"),
            ("CompileAndLinkC", "WallWextraWerror", "JoinedI_D_U", "UserStaticInline", "Certified"),
            ("CompileAndLinkC", "WallWextraWerror", "SeparatedI_Isystem_Include", "SystemHeaderInline", "Certified"),
            ("CompileAndLinkC", "WallWextraWerror", "JoinedI_D_U", "UserStaticInline", "Uncertified"),
            ("MixedCxxLink", "WallWextraWerror", "JoinedI_D_U", "UserStaticInline", "Certified"),
            ("CompileOnlyC", "WallWextraWerror", "XpreprocessorAndUndef", "Plain", "Certified"),
            ("MixedCxxLink", "Default", "JoinedI_D_U", "Plain", "Uncertified"),
            ("CompileAndLinkC", "Default", "StdAndQuote_Wp", "SystemHeaderInline", "Uncertified"),
            ("CompileAndLinkC", "Default", "StdAndQuote_Wp", "Plain", "Uncertified"),
            ("MixedCxxLink", "WallWextraWerror", "None", "UserStaticInline", "Uncertified"),
            ("CompileOnlyC", "Default", "SeparatedI_Isystem_Include", "Plain", "Uncertified"),
            ("MixedCxxLink", "Default", "SeparatedI_Isystem_Include", "UserStaticInline", "Uncertified"),
            ("MixedCxxLink", "WallWextraWerror", "None", "SystemHeaderInline", "Uncertified"),
            ("CompileOnlyC", "Default", "XpreprocessorAndUndef", "Plain", "Uncertified"),
            ("CompileAndLinkC", "Default", "None", "UserStaticInline", "Uncertified"),
        ]
        pict_tsv = REPO / "build" / "pict" / "pgs_cc_werror.tsv"
        if pict_tsv.exists():
            lines = [tuple(ln.strip().split("\t")) for ln in pict_tsv.read_text(encoding="utf-8").splitlines()[1:] if ln.strip()]
            assert lines == pict_rows, "Embedded PICT rows drifted from build/pict/pgs_cc_werror.tsv"

        is_arm64 = platform.machine().lower() in ("arm64", "aarch64")
        for idx, (mode, warn, pp_kind, hdr_kind, cert_st) in enumerate(pict_rows):
            case_dir = werr_dir / f"case_{idx}"
            case_dir.mkdir()
            src_lines = []
            if hdr_kind == "UserStaticInline":
                src_lines.append('#include "user_hdr.h"')
            elif hdr_kind == "SystemHeaderInline":
                src_lines.append("#include <sys_hdr.h>")
                if is_arm64 and sys.platform == "darwin":
                    src_lines.append("#include <arm_neon.h>")
            # Verify preprocessor flags actually reached preprocessing
            if pp_kind == "JoinedI_D_U":
                src_lines.append("#if FOO != 1\n#error FOO missing\n#endif")
                src_lines.append("#ifdef BAR\n#error BAR not undefined\n#endif")
            elif pp_kind == "SeparatedI_Isystem_Include":
                src_lines.append("#if FORCED_INC_VAL != 3\n#error forced_inc missing\n#endif")
            elif pp_kind in ("StdAndQuote_Wp", "XpreprocessorAndUndef"):
                src_lines.append("#if BAZ != 1\n#error BAZ missing\n#endif")
            body_expr = "user_used_inline(x)" if hdr_kind == "UserStaticInline" else "(x + 2)"
            src_lines.append(f"int werr_fn(int x) {{ return {body_expr}; }}")
            src_c = case_dir / "unit.c"
            src_c.write_text("\n".join(src_lines) + "\n", encoding="utf-8")

            flags = []
            if warn == "WallWextraWerror":
                flags += ["-Wall", "-Wextra", "-Werror"]
            if pp_kind == "JoinedI_D_U":
                flags += [f"-I{inc_dir}", "-DFOO=1", "-DBAR=9", "-UBAR"]
            elif pp_kind == "SeparatedI_Isystem_Include":
                flags += ["-I", str(inc_dir), "-isystem", str(sys_dir), "-include", str(inc_dir / "forced_inc.h")]
            elif pp_kind == "StdAndQuote_Wp":
                flags += ["-std=c11", "-iquote", str(inc_dir), "-Wp,-DBAZ=1"]
            elif pp_kind == "XpreprocessorAndUndef":
                flags += ["-Xpreprocessor", "-DBAZ=1", "-undef"]

            # Ensure headers can be resolved when HeaderContent needs them
            if hdr_kind == "UserStaticInline" and pp_kind == "None":
                flags += [f"-I{inc_dir}"]
            if hdr_kind == "SystemHeaderInline" and pp_kind != "SeparatedI_Isystem_Include":
                flags += ["-isystem", str(sys_dir)]

            cert_flags = []
            if cert_st == "Certified":
                # Build a valid certificate matching the exact flags for this case
                pp_only, _, abi_only, _ = split_clang_flags(flags)
                w_sha = hashlib.sha256(src_c.read_bytes()).hexdigest()
                w_tu = compute_tu_sha256(src_c, abi_flags=abi_only, pp_flags=pp_only)
                w_cert = {
                    "schema_version": 3,
                    "verifier": "ci-portable",
                    "files": {
                        str(src_c.resolve()): {
                            "sha256": w_sha,
                            "tu_sha256": w_tu,
                            "functions": {
                                "werr_fn": {
                                    "status": "verified",
                                    "param_count": 1,
                                    "proven_classes": ["memory_safety"],
                                    "regions": [],
                                    "member_regions": [],
                                    "disjoint_pairs": [],
                                    "scalar_preconds": [],
                                }
                            },
                        }
                    },
                }
                w_cert_path = case_dir / "w.cert.json"
                w_cert_path.write_text(json.dumps(w_cert, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                cert_flags = [f"--pgs-cert={w_cert_path}", "--pgs-strict"]

            if mode == "CompileOnlyC":
                out_o = case_dir / "unit.o"
                r = run([PGS_CC, *cert_flags, "-O1", "-g", *flags, "-c", str(src_c), "-o", str(out_o)])
                assert r.returncode == 0 and out_o.exists(), (
                    f"PICT row {idx} {(mode, warn, pp_kind, hdr_kind, cert_st)} failed:\n{r.stderr}"
                )
            elif mode == "CompileAndLinkC":
                main_c = case_dir / "main.c"
                main_c.write_text("extern int werr_fn(int x); int main(void) { return werr_fn(1) == 3 ? 0 : 1; }\n", encoding="utf-8")
                out_bin = str(case_dir / "app")
                r = run([PGS_CC, *cert_flags, "-O1", *flags, str(src_c), str(main_c), "-o", out_bin])
                assert r.returncode == 0, (
                    f"PICT row {idx} {(mode, warn, pp_kind, hdr_kind, cert_st)} failed:\n{r.stderr}"
                )
                assert run([out_bin]).returncode == 0
            elif mode == "MixedCxxLink":
                main_cpp = case_dir / "main.cpp"
                main_cpp.write_text('extern "C" int werr_fn(int x); int main() { return werr_fn(1) == 3 ? 0 : 1; }\n', encoding="utf-8")
                out_bin = str(case_dir / "cpp_app")
                r = run([PGS_CXX, *cert_flags, "-O1", *flags, str(src_c), str(main_cpp), "-o", out_bin])
                assert r.returncode == 0, (
                    f"PICT row {idx} {(mode, warn, pp_kind, hdr_kind, cert_st)} failed:\n{r.stderr}"
                )
                assert run([out_bin]).returncode == 0

        # Ensure genuine unused static function in the main .c file is STILL caught under -Wall -Werror!
        bad_c = werr_dir / "bad_unused.c"
        bad_c.write_text(
            "static int truly_unused_in_main_c(void) { return 42; }\n"
            "int exported_fn(int x) { return x + 1; }\n",
            encoding="utf-8",
        )
        bad_cert = werr_dir / "bad.cert.json"
        bad_cert.write_text(
            json.dumps({
                "schema_version": 3,
                "verifier": "ci-portable",
                "files": {
                    str(bad_c.resolve()): {
                        "sha256": hashlib.sha256(bad_c.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(bad_c),
                        "functions": {
                            "exported_fn": {
                                "status": "verified",
                                "param_count": 1,
                                "proven_classes": ["memory_safety"],
                                "regions": [],
                                "member_regions": [],
                                "disjoint_pairs": [],
                                "scalar_preconds": [],
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        r_bad = run([PGS_CC, f"--pgs-cert={bad_cert}", "-Wall", "-Wextra", "-Werror", "-c", str(bad_c), "-o", str(werr_dir / "bad.o")])
        assert r_bad.returncode != 0 and "unused-function" in r_bad.stderr, (
            f"Expected -Wunused-function for main .c static fn, got rc={r_bad.returncode}:\n{r_bad.stderr}"
        )

        # Ensure linker-only flags (-L, -F, -framework) work in certified compile+link under -Wall -Wextra -Werror
        link_c = werr_dir / "link_unit.c"
        link_c.write_text('#include "user_hdr.h"\nint link_fn(int x) { return user_used_inline(x); }\n', encoding="utf-8")
        link_main = werr_dir / "link_main.c"
        link_main.write_text("extern int link_fn(int x); int main(void) { return link_fn(1) == 3 ? 0 : 1; }\n", encoding="utf-8")
        link_cert = werr_dir / "link.cert.json"
        link_cert.write_text(
            json.dumps({
                "schema_version": 3,
                "verifier": "ci-portable",
                "files": {
                    str(link_c.resolve()): {
                        "sha256": hashlib.sha256(link_c.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(link_c, pp_flags=[f"-I{inc_dir}"]),
                        "functions": {
                            "link_fn": {
                                "status": "verified",
                                "param_count": 1,
                                "proven_classes": ["memory_safety"],
                                "regions": [],
                                "member_regions": [],
                                "disjoint_pairs": [],
                                "scalar_preconds": [],
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        link_extra = ["-L", str(werr_dir)]
        if sys.platform == "darwin":
            link_extra += ["-F", "/System/Library/Frameworks", "-framework", "CoreFoundation"]
        r_link = run([
            PGS_CC, f"--pgs-cert={link_cert}", "--pgs-strict",
            "-Wall", "-Wextra", "-Werror", f"-I{inc_dir}", *link_extra,
            str(link_c), str(link_main), "-o", str(werr_dir / "link_app"),
        ])
        assert r_link.returncode == 0, f"Certified compile+link with -L/-framework failed:\n{r_link.stderr}"
        assert run([str(werr_dir / "link_app")]).returncode == 0

        # Ensure preprocessor #warning fails under -Werror
        warn_c = werr_dir / "pp_warn.c"
        warn_c.write_text("#warning pgs_test_warning\nint warn_fn(int x) { return x; }\n", encoding="utf-8")
        r_warn = run([PGS_CC, f"--pgs-cert={link_cert}", "-Wall", "-Wextra", "-Werror", "-c", str(warn_c), "-o", str(werr_dir / "warn.o")])
        assert r_warn.returncode != 0 and "pgs_test_warning" in r_warn.stderr, (
            f"Expected #warning to fail under -Werror, got rc={r_warn.returncode}:\n{r_warn.stderr}"
        )

        # Ensure outdated schema_version 2 certificate is rejected with a clear regeneration diagnostic
        old_cert = werr_dir / "old_v2.cert.json"
        old_cert.write_text(cert_txt.replace('"schema_version": 3', '"schema_version": 2'), encoding="utf-8")
        r_v2 = run([PGS_CC, f"--pgs-cert={old_cert}", "--pgs-strict", "-c", str(kern_c), "-o", str(werr_dir / "v2.o")])
        assert r_v2.returncode != 0 and "outdated certificate schema_version 2" in r_v2.stderr and "regenerate with pgs-verify" in r_v2.stderr, (
            f"Expected clear v2 regeneration error, got rc={r_v2.returncode}:\n{r_v2.stderr}"
        )

        # Ensure schema_version 3 rejects missing, null, non-string, or non-hex tu_sha256
        for bad_label, bad_val in (("missing", None), ("null", "null"), ("int", "12345"), ("nonhex", "z" * 64)):
            v3_bad_obj = json.loads(cert_txt)
            fentry = v3_bad_obj["files"][str(kern_c.resolve())]
            if bad_label == "missing":
                fentry.pop("tu_sha256", None)
            elif bad_label == "null":
                fentry["tu_sha256"] = None
            elif bad_label == "int":
                fentry["tu_sha256"] = 12345
            else:
                fentry["tu_sha256"] = bad_val
            bad_v3_path = werr_dir / f"bad_v3_{bad_label}.cert.json"
            bad_v3_path.write_text(json.dumps(v3_bad_obj), encoding="utf-8")
            r_v3_bad = run([PGS_CC, f"--pgs-cert={bad_v3_path}", "--pgs-strict", "-c", str(kern_c), "-o", str(werr_dir / f"v3_{bad_label}.o")])
            assert r_v3_bad.returncode != 0 and "requires a valid 64-hex tu_sha256" in r_v3_bad.stderr, (
                f"Expected v3 missing/invalid tu_sha256 error ({bad_label}), got rc={r_v3_bad.returncode}:\n{r_v3_bad.stderr}"
            )

        # Ensure `-include config.c` is not miscounted as an extra C translation unit
        inc_c = werr_dir / "config.c"
        inc_c.write_text("#define INC_C_MACRO 7\n", encoding="utf-8")
        use_inc_c = werr_dir / "use_inc.c"
        use_inc_c.write_text("int use_inc_fn(void) { return INC_C_MACRO; }\n", encoding="utf-8")
        use_inc_cert = werr_dir / "use_inc.cert.json"
        use_inc_cert.write_text(
            json.dumps({
                "schema_version": 3,
                "verifier": "ci-portable",
                "files": {
                    str(use_inc_c.resolve()): {
                        "sha256": hashlib.sha256(use_inc_c.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(use_inc_c, pp_flags=["-include", str(inc_c)]),
                        "functions": {
                            "use_inc_fn": {
                                "status": "verified",
                                "param_count": 0,
                                "proven_classes": ["memory_safety"],
                                "regions": [],
                                "member_regions": [],
                                "disjoint_pairs": [],
                                "scalar_preconds": [],
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        r_inc_c = run([
            PGS_CC, f"--pgs-cert={use_inc_cert}", "--pgs-strict",
            "-Wall", "-Wextra", "-Werror", "-include", str(inc_c),
            "-c", str(use_inc_c), "-o", str(werr_dir / "use_inc.o"),
        ])
        assert r_inc_c.returncode == 0, f"-include config.c failed:\n{r_inc_c.stderr}"

        # Ensure conflicting ABI flag order (-funsigned-char -fsigned-char vs reverse) cannot reuse cert
        abi_c = werr_dir / "abi_order.c"
        abi_c.write_text("int is_char_signed(void) { return ((char)-1) < 0; }\n", encoding="utf-8")
        abi_cert = werr_dir / "abi_order.cert.json"
        abi_cert.write_text(
            json.dumps({
                "schema_version": 3,
                "verifier": "ci-portable",
                "files": {
                    str(abi_c.resolve()): {
                        "sha256": hashlib.sha256(abi_c.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(abi_c, abi_flags=["-funsigned-char", "-fsigned-char"]),
                        "functions": {
                            "is_char_signed": {
                                "status": "verified",
                                "param_count": 0,
                                "proven_classes": ["memory_safety"],
                                "regions": [],
                                "member_regions": [],
                                "disjoint_pairs": [],
                                "scalar_preconds": [],
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        r_abi_ok = run([PGS_CC, f"--pgs-cert={abi_cert}", "--pgs-strict", "-funsigned-char", "-fsigned-char", "-c", str(abi_c), "-o", str(werr_dir / "abi_ok.o")])
        assert r_abi_ok.returncode == 0, f"Matching ABI flag order failed:\n{r_abi_ok.stderr}"
        r_abi_rev = run([PGS_CC, f"--pgs-cert={abi_cert}", "--pgs-strict", "-fsigned-char", "-funsigned-char", "-c", str(abi_c), "-o", str(werr_dir / "abi_rev.o")])
        assert r_abi_rev.returncode != 0 and "TU SHA-256 mismatch" in r_abi_rev.stderr, (
            f"Expected TU SHA-256 mismatch on reversed ABI flag order, got rc={r_abi_rev.returncode}:\n{r_abi_rev.stderr}"
        )

        # Ensure U+2028 vs U+2029 header string literal change is caught by TU SHA-256
        uni_hdr = werr_dir / "uni.h"
        uni_hdr.write_bytes(b'static const char *UNI_STR = "\xe2\x80\xa8";\n')
        uni_c = werr_dir / "uni.c"
        uni_c.write_text('#include "uni.h"\nchar first_byte(void) { return UNI_STR[0]; }\n', encoding="utf-8")
        uni_cert = werr_dir / "uni.cert.json"
        uni_cert.write_text(
            json.dumps({
                "schema_version": 3,
                "verifier": "ci-portable",
                "files": {
                    str(uni_c.resolve()): {
                        "sha256": hashlib.sha256(uni_c.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(uni_c, pp_flags=[f"-I{werr_dir}"]),
                        "functions": {
                            "first_byte": {
                                "status": "verified",
                                "param_count": 0,
                                "proven_classes": ["memory_safety"],
                                "regions": [],
                                "member_regions": [],
                                "disjoint_pairs": [],
                                "scalar_preconds": [],
                            }
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        uni_hdr.write_bytes(b'static const char *UNI_STR = "\xe2\x80\xa9";\n')
        r_uni = run([PGS_CC, f"--pgs-cert={uni_cert}", "--pgs-strict", f"-I{werr_dir}", "-c", str(uni_c), "-o", str(werr_dir / "uni.o")])
        assert r_uni.returncode != 0 and "TU SHA-256 mismatch" in r_uni.stderr, (
            f"Expected TU SHA-256 mismatch on U+2028->U+2029 header change, got rc={r_uni.returncode}:\n{r_uni.stderr}"
        )

        print(f"[PASS] -Wall -Wextra -Werror PICT matrix ({len(pict_rows)} cases), linker flags, #warning, schema v2 rejection, and U+2028/U+2029 checks verified")

        # 9. --pgs-auto-verify on TUs calling #ifndef C2PULSE helpers (must fail-closed, not crash)
        c2p_dir = td_path / "ifndef_c2pulse"
        c2p_dir.mkdir()
        (c2p_dir / "helpers.h").write_text(
            "#ifndef C2PULSE\n"
            "static inline int runtime_only_helper(int x) { return x + 10; }\n"
            "#endif\n",
            encoding="utf-8",
        )
        c2p_c = c2p_dir / "caller.c"
        c2p_c.write_text(
            '#include "helpers.h"\n'
            "#include <stdint.h>\n"
            "int call_helper(int x) { return runtime_only_helper(x); }\n"
            "int32_t unverified_ovf(int32_t a, int32_t b) { return a + b; }\n",
            encoding="utf-8",
        )
        c2p_main = c2p_dir / "main.c"
        c2p_main.write_text(
            "#include <limits.h>\n#include <stdint.h>\n"
            "extern int call_helper(int x);\n"
            "extern int32_t unverified_ovf(int32_t a, int32_t b);\n"
            "int main(int argc, char **argv) {\n"
            "    (void)argv;\n"
            "    if (argc > 1) { volatile int32_t a = INT32_MAX, b = 1; return unverified_ovf(a, b); }\n"
            "    return call_helper(5) == 15 ? 0 : 1;\n"
            "}\n",
            encoding="utf-8",
        )
        c2p_o = c2p_dir / "caller.o"
        r_c2p_o = run([
            PGS_CC, "--pgs-auto-verify", "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
            f"-I{c2p_dir}", "-c", str(c2p_c), "-o", str(c2p_o),
        ])
        assert r_c2p_o.returncode == 0 and c2p_o.exists(), (
            f"--pgs-auto-verify on #ifndef C2PULSE caller failed:\n{r_c2p_o.stderr}"
        )
        c2p_bin = str(c2p_dir / "c2p_app")
        r_c2p_bin = run([
            PGS_CC, "--pgs-auto-verify", "-std=c11", "-O1",
            "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            f"-I{c2p_dir}", str(c2p_c), str(c2p_main), "-o", c2p_bin,
        ])
        assert r_c2p_bin.returncode == 0, f"--pgs-auto-verify link failed:\n{r_c2p_bin.stderr}"
        assert run([c2p_bin]).returncode == 0
        r_c2p_ub = run([c2p_bin, "ovf"])
        assert r_c2p_ub.returncode != 0 and "signed integer overflow" in (r_c2p_ub.stderr + r_c2p_ub.stdout)

        # Real syntax error (broken even without -DC2PULSE) must still fail
        broken_c = c2p_dir / "broken.c"
        broken_c.write_text("int broken(void) { return undeclared_xyz(); }\n", encoding="utf-8")
        r_broken = run([PGS_CC, "--pgs-auto-verify", "-c", str(broken_c), "-o", str(c2p_dir / "broken.o")])
        assert r_broken.returncode != 0, "Expected broken C syntax to fail under --pgs-auto-verify"
        print("[PASS] --pgs-auto-verify fail-closed on #ifndef C2PULSE callers + real syntax error rejection verified")

        # 10. -x c must not leak into .i compilation or temporary .o link step
        r_xc_link = run([
            PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict",
            "-O2", "-Wall", "-Wextra", "-Werror",
            "-x", "c", str(kern_c), str(drv_c), "-o", str(td_path / "xc_app"),
        ])
        assert r_xc_link.returncode == 0, f"-x c compile+link failed:\n{r_xc_link.stderr}"
        assert run([str(td_path / "xc_app"), "ok"]).returncode == 0
        r_xc_obj = run([
            PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict",
            "-O2", "-Wall", "-Wextra", "-Werror",
            "-x", "c", "-c", str(kern_c), "-o", str(td_path / "xc_kern.o"),
        ])
        assert r_xc_obj.returncode == 0, f"-x c compile-only failed:\n{r_xc_obj.stderr}"
        print("[PASS] -x c stripped cleanly from .i compilation and link steps")

    print("\nALL PORTABLE CI TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
