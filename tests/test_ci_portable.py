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
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PGS_CC = str(REPO / "bin" / "pgs-cc")
PGS_CXX = str(REPO / "bin" / "pgs-cxx")


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def compute_tu_sha256(src_path: Path, abi_flags=None) -> str:
    triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
    pp = run([PGS_CC, "-E", "-P", str(src_path)])
    assert pp.returncode == 0, f"-E -P failed:\n{pp.stderr}"
    abi = sorted(abi_flags or [])
    header = triple + "\n" + (" ".join(abi) + "\n" if abi else "")
    return hashlib.sha256((header + pp.stdout).encode("utf-8")).hexdigest()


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
            "schema_version": 2,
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

    print("\nALL PORTABLE CI TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
