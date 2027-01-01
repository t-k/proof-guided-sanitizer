#!/usr/bin/env python3
"""
End-to-end soundness, fail-closed, allowlist, and PICT test suite for Proof-Guided Sanitizer.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PGS_CC = str(REPO / "bin" / "pgs-cc")
PGS_VERIFY = str(REPO / "bin" / "pgs-verify")
CERT = str(REPO / "build" / "kernels.cert.json")
KERNELS_C = str(REPO / "examples" / "kernels.c")
DRIVER_C = str(REPO / "tests" / "soundness_driver.c")


def run(cmd, check=False):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def check_contract_matrix(root):
    import csv

    inc = root / "include"
    inc.mkdir()
    pal = Path(os.environ.get("PAL_ROOT", Path.home() / ".local/share/toolchains/pal"))
    shutil.copyfile(pal / "examples/pal.h", inc / "pal.h")
    kernel = root / "bounds.c"
    kernel.write_text("""
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
void WrapLt(unsigned i, unsigned lo, unsigned cap, int n) _requires(i - lo < 8) {}
void WrapLe(unsigned i, unsigned lo, unsigned cap, int n) _requires(i - lo <= 8) {}
void WrapNe(unsigned i, unsigned lo, unsigned cap, int n) _requires(i - lo != 8) {}
void TypedOffset(unsigned i, unsigned lo, unsigned cap, int n) _requires(i - 1u < cap) {}
void TypedScalar(unsigned i, unsigned lo, unsigned cap, int n) _requires(n < 8u) {}
void sub_const_lt_reject(unsigned i, unsigned n) _requires(i - 8 < n) {}
void add_const_ge_reject(unsigned i, unsigned n) _requires(i + 8 >= n) {}
void signed_hex_unsigned_const_reject(int i, int n) _requires(i - n < 0x80000000) {}
void write_out(uint64_t * _out p, const uint64_t *src) { *p = *src; }
void length(_array uint8_t *p, size_t n) _requires(p._length - n >= 2) { p[n] = 1; }
void fused(_array uint8_t *p, size_t n, const uint8_t *src)
    _requires(p._length >= n + 2) { p[n] = *src; }
size_t scalar(size_t off, size_t cap) _requires(off <= cap - 8) { return off; }
int64_t signed_bound(int64_t off, int64_t cap) _requires(cap - off >= 8) { return off; }
#if __has_feature(address_sanitizer) || defined(__SANITIZE_ADDRESS__)
extern void __asan_poison_memory_region(void const volatile *, size_t);
void poison(void *p) { __asan_poison_memory_region(p, 8); }
#else
void poison(void *p) { (void)p; }
#endif
int has_ubsan(void) { return __has_feature(undefined_behavior_sanitizer); }
""")
    driver = root / "bounds_main.c"
    driver.write_text("""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
void write_out(uint64_t *, const uint64_t *);
void length(uint8_t *, size_t);
void fused(uint8_t *, size_t, const uint8_t *);
size_t scalar(size_t, size_t);
int64_t signed_bound(int64_t, int64_t);
void poison(void *);
int has_ubsan(void);
int main(int argc, char **argv) {
    if (argc != 4 || has_ubsan() != atoi(argv[3])) return 2;
    int state = atoi(argv[2]);
    uint64_t out = 0, src = 42;
    uint8_t buf[4], byte = 1;
    size_t n = state == 0 ? 2 : state == 1 ? 3 : SIZE_MAX;
    if (!strcmp(argv[1], "Out")) {
        if (state == 4) poison(&out);
        write_out(state == 1 ? NULL : state == 2 ? &src : state == 3 ? &out + 1 : &out, &src);
        return out != 42;
    }
    if (!strcmp(argv[1], "Length")) length(buf, n);
    else if (!strcmp(argv[1], "Fused")) fused(buf, n, &byte);
    else if (!strcmp(argv[1], "Scalar")) return scalar(state == 1, state == 2 ? 0 : 8) != 0;
    else return signed_bound(state ? INT64_MIN : INT64_MAX - 8,
                             state == 2 ? INT64_MIN : state ? INT64_MIN + 7 : INT64_MAX) != INT64_MAX - 8;
    return buf[2] != 1;
}
""")
    with (REPO / "build/pict/pgs_contracts_v08.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    rejected = {}
    apps = {}
    for row in rows:
        kind, state, mode, san = (row[k] for k in ("ContractKind", "BoundaryState", "IncludeMode", "SanitizerMacro"))
        if (mode, san) not in apps:
            app = root / (mode + san)
            cert = app.with_suffix(".json")
            flags = ["-I" if mode == "Project" else "-iquote", str(inc)]
            if san == "Address":
                flags += ["-fsanitize=address"]
            proof = run([PGS_VERIFY, "-o", str(cert), str(kernel), "--", *flags])
            assert proof.returncode == 0, proof.stderr
            entry = json.loads(cert.read_text())["files"][str(kernel.resolve())]
            for name in ("write_out", "length", "fused", "scalar", "signed_bound"):
                assert entry["functions"][name]["status"] == "verified", (name, entry["functions"][name])
            rejected[mode, san] = entry["functions"]
            cc = [PGS_CC, "--pgs-strict", f"--pgs-cert={cert}", *flags, "-O2", str(kernel)]
            obj = app.with_suffix(".o")
            result = run([*cc, "-c", "-o", str(obj)])
            assert result.returncode == 0, result.stderr
            assert "__asan_poison_memory_region" in run(["nm", "-u", str(obj)]).stdout
            result = run([*cc, str(driver), "-o", str(app)])
            assert result.returncode == 0, result.stderr
            apps[mode, san] = str(app)
        failure = rejected[mode, san][row["Rejected"]]
        assert failure["status"] == "unverified" and failure["reason"].startswith("untranslatable_requires:"), failure
        index = ("Valid", "Invalid", "Extreme").index(state)
        result = run([apps[mode, san], kind, str(index), str(int(san == "Default"))])
        if not index:
            assert result.returncode == 0, (row, result.stderr)
        else:
            message = "precondition-violation"
            if kind == "Out":
                message = "null-pointer" if index == 1 else "overlapping-buffers"
            elif kind in ("Length", "Fused"):
                message = "region-poisoned" if index == 1 else "offset overflow"
            assert result.returncode and message in result.stderr, (row, result.stderr)
    for index in ("3", "4"):
        result = run([apps["Project", "Default"], "Out", index, "1"])
        assert result.returncode and "region-poisoned" in result.stderr, result.stderr
    print(f"[PASS] {len(rows)} contract combinations and poisoned output checks")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pgs_soundness_") as td:
        td_path = Path(td)
        check_contract_matrix(td_path)
        driver_bin = str(td_path / "soundness_driver")
        stats_json = str(td_path / "stats.json")

        # 1. Build soundness_driver with pgs-cc using verified cert
        res = run([
            PGS_CC,
            f"--pgs-cert={CERT}",
            f"--pgs-stats={stats_json}",
            "-O3",
            KERNELS_C,
            DRIVER_C,
            "-o",
            driver_bin,
        ])
        assert res.returncode == 0, f"pgs-cc build failed:\n{res.stderr}"

        # 2. Verify valid execution
        res = run([driver_bin, "valid_all"])
        assert res.returncode == 0, f"valid_all failed:\n{res.stderr}"
        print("[PASS] valid_all")

        # 3. Verify EVERY bug class is caught (non-zero exit + expected diagnostic)
        bug_cases = [
            ("heap_oob_write", "region-poisoned"),
            ("heap_oob_read", "region-poisoned"),
            ("stack_oob", "region-poisoned"),
            ("heap_uaf", "region-poisoned"),
            ("null_nonzero", "null-pointer"),
            ("misaligned", "misaligned-pointer"),
            ("size_overflow", "size-overflow"),
            ("overlapping", "overlapping-buffers"),
            ("scalar_precond", "precondition-violation"),
            ("unverified_ubsan", "signed integer overflow"),
            ("unverified_asan", "heap-buffer-overflow"),
            ("rejected_c2pulse", "signed integer overflow"),
            ("rejected_complex", "signed integer overflow"),
        ]
        for case, expected_substr in bug_cases:
            res = run([driver_bin, case])
            assert res.returncode != 0, f"BUG MISSED in {case}!"
            combined = res.stderr + res.stdout
            assert expected_substr in combined, (
                f"Expected '{expected_substr}' in {case} output, got:\n{combined}"
            )
            print(f"[PASS] caught {case} ({expected_substr})")

        # 4. Tampered source SHA-256 test (fail-closed fallback + strict mode)
        tampered_c = td_path / "tampered_kernels.c"
        shutil.copy2(KERNELS_C, tampered_c)
        # Create cert for original copy, then modify 1 byte!
        tamper_cert = str(td_path / "tamper.cert.json")
        res = run([PGS_VERIFY, str(tampered_c), "-o", tamper_cert])
        assert res.returncode == 0, f"pgs-verify failed:\n{res.stderr}"

        # Now tamper the source file after certification with actual C code!
        with open(tampered_c, "a", encoding="utf-8") as f:
            f.write("\nint _pgs_tampered_after_verify(void) { return 42; }\n")

        # 4a. Strict mode MUST fail compilation
        strict_bin = str(td_path / "strict_out")
        res = run([
            PGS_CC,
            f"--pgs-cert={tamper_cert}",
            "--pgs-strict",
            "-O2",
            str(tampered_c),
            DRIVER_C,
            "-o",
            strict_bin,
        ])
        assert res.returncode != 0, "strict mode did NOT fail on tampered source!"
        assert "SHA-256 mismatch" in res.stderr
        print("[PASS] tampered source rejected in --pgs-strict mode")

        # 4b. Fallback mode MUST warn, keep full ASan+UBSan, and still catch heap_oob_write
        fallback_bin = str(td_path / "fallback_out")
        res = run([
            PGS_CC,
            f"--pgs-cert={tamper_cert}",
            "-O2",
            str(tampered_c),
            DRIVER_C,
            "-o",
            fallback_bin,
        ])
        assert res.returncode == 0, f"fallback build failed:\n{res.stderr}"
        assert "SHA-256 mismatch" in res.stderr
        res_run = run([fallback_bin, "heap_oob_write"])
        assert res_run.returncode != 0, "fallback mode missed heap_oob_write!"
        assert "heap-buffer-overflow" in (res_run.stderr + res_run.stdout)
        print("[PASS] tampered source fell back to full ASan+UBSan and caught heap_oob_write")

        # 4c. Review regression: -D macro change invalidates TU SHA-256!
        res = run([
            PGS_CC,
            f"--pgs-cert={CERT}",
            "--pgs-strict",
            "-DEXTRA_MACRO=1",
            "-O2",
            KERNELS_C,
            DRIVER_C,
            "-o",
            str(td_path / "macro_strict_out"),
        ])
        # Note: -DEXTRA_MACRO=1 doesn't change preprocessed output if unused, so test a header/macro that DOES change code!
        hdr = td_path / "hdr.h"
        hdr.write_text("#define DELTA 1\n", encoding="utf-8")
        hdr_c = td_path / "hdr_test.c"
        hdr_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n#include "hdr.h"\n'
            'int32_t f_hdr(uint16_t x) _ensures(return == (_specint)x + 1) {\n'
            '    return (int32_t)x + DELTA;\n'
            '}\n'
            'int main(void) { return f_hdr(5) == 6 ? 0 : 1; }\n',
            encoding="utf-8",
        )
        hdr_cert = str(td_path / "hdr.cert.json")
        assert run([PGS_VERIFY, f"-I{td_path}", str(hdr_c), "-o", hdr_cert]).returncode == 0
        # Now tamper ONLY the header (hdr.h), leaving hdr_test.c untouched!
        hdr.write_text("#define DELTA 2147483647\n", encoding="utf-8")
        res = run([
            PGS_CC,
            f"--pgs-cert={hdr_cert}",
            "--pgs-strict",
            f"-I{td_path}",
            "-O2",
            str(hdr_c),
            "-o",
            str(td_path / "hdr_bin"),
        ])
        assert res.returncode != 0, "Header tampering was NOT caught by TU SHA-256!"
        assert "TU SHA-256 mismatch" in res.stderr
        print("[PASS] header tampering caught by preprocessed TU SHA-256")

        # 4d. Review regression: file-scope #ifdef C2PULSE macro cheat MUST be rejected!
        cheat_c = td_path / "file_scope_cheat.c"
        cheat_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            '#ifdef C2PULSE\n#define ADD_BODY(x) ((int32_t)(x) + 1)\n'
            '#else\n#define ADD_BODY(x) ((int32_t)(x) + 2147483647)\n#endif\n'
            'int32_t sneaky(uint16_t x) _ensures(return == (_specint)x + 1) {\n'
            '    return ADD_BODY(x);\n'
            '}\n',
            encoding="utf-8",
        )
        cheat_cert = td_path / "cheat.cert.json"
        assert run([PGS_VERIFY, str(cheat_c), "-o", str(cheat_cert)]).returncode == 0
        cheat_data = json.loads(cheat_cert.read_text())
        sneaky_entry = cheat_data["files"][str(cheat_c.resolve())]["functions"]["sneaky"]
        assert sneaky_entry["status"] == "unverified", f"File-scope C2PULSE cheat was NOT rejected: {sneaky_entry}"
        print("[PASS] file-scope #ifdef C2PULSE macro cheat rejected")

        # 4e. Review regression: out-of-range scalar constant (_requires(x > 256) on uint8_t) rejected!
        narrow_c = td_path / "narrow.c"
        narrow_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            'uint8_t bad_narrow(uint8_t x) _requires(x > 256) { return x; }\n',
            encoding="utf-8",
        )
        narrow_cert = td_path / "narrow.cert.json"
        assert run([PGS_VERIFY, str(narrow_c), "-o", str(narrow_cert)]).returncode == 0
        narrow_entry = json.loads(narrow_cert.read_text())["files"][str(narrow_c.resolve())]["functions"]["bad_narrow"]
        assert narrow_entry["status"] == "unverified" and "const_out_of_type_range" in narrow_entry["reason"]
        print("[PASS] out-of-range scalar constant rejected (no silent truncation)")

        # 4f. Review regression: static verified function preserves internal linkage across 2 TUs!
        s1_c = td_path / "static1.c"
        s2_c = td_path / "static2.c"
        s1_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            'static int32_t helper(uint16_t x) _ensures(return == (_specint)x + 1) { return (int32_t)x + 1; }\n'
            'int32_t call1(uint16_t x) { return helper(x); }\n',
            encoding="utf-8",
        )
        s2_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            'static int32_t helper(uint16_t x) _ensures(return == (_specint)x + 2) { return (int32_t)x + 2; }\n'
            'extern int32_t call1(uint16_t x);\n'
            'int main(void) { return (call1(10) == 11 && helper(10) == 12) ? 0 : 1; }\n',
            encoding="utf-8",
        )
        s_cert = str(td_path / "static.cert.json")
        assert run([PGS_VERIFY, str(s1_c), str(s2_c), "-o", s_cert]).returncode == 0
        s_bin = str(td_path / "static_bin")
        res = run([PGS_CC, f"--pgs-cert={s_cert}", "--pgs-strict", "-O2", str(s1_c), str(s2_c), "-o", s_bin])
        assert res.returncode == 0, f"static linkage test failed to build:\n{res.stderr}"
        assert run([s_bin]).returncode == 0
        print("[PASS] static verified functions preserve internal linkage across TUs")

        # 4g. Review regression: multiple length bounds on same array BOTH checked!
        multi_c = td_path / "multi_len.c"
        multi_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include "pal.h"\n'
            'void fill_multi(_array uint8_t *dst, size_t n)\n'
            '    _requires(dst._length >= n && dst._length >= 1)\n'
            '{\n'
            '    size_t i = 0;\n'
            '    while (i < n)\n'
            '        _invariant(_live(i) && i <= n && dst._length >= n && dst._length >= 1)\n'
            '        _decreases(n - i)\n'
            '    {\n'
            '        dst[i] = 7;\n'
            '        i = i + 1;\n'
            '    }\n'
            '}\n'
            'int main(void) {\n'
            '    uint8_t *b = (uint8_t *)malloc(4);\n'
            '    fill_multi(b, 8);\n'
            '    free(b);\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        multi_cert = str(td_path / "multi.cert.json")
        assert run([PGS_VERIFY, str(multi_c), "-o", multi_cert]).returncode == 0
        multi_bin = str(td_path / "multi_bin")
        assert run([PGS_CC, f"--pgs-cert={multi_cert}", "--pgs-strict", "-O2", str(multi_c), "-o", multi_bin]).returncode == 0
        res = run([multi_bin])
        assert res.returncode != 0 and "region-poisoned" in res.stderr
        print("[PASS] multiple length bounds on same array both enforced")

        # 4h. Review regression: --pgs-strict fails if -fsanitize=undefined omits address
        res = run([
            PGS_CC,
            f"--pgs-cert={CERT}",
            "--pgs-strict",
            "-fsanitize=undefined",
            "-O2",
            KERNELS_C,
            DRIVER_C,
            "-o",
            str(td_path / "noasan_out"),
        ])
        assert res.returncode != 0
        print("[PASS] --pgs-strict rejects -fsanitize= without address")

        # 4i. Pillar 2: HMAC-SHA256 certificate signing & tamper detection
        key_file = td_path / "pgs.key"
        key_file.write_text("super-secret-pgs-test-key-2026\n", encoding="utf-8")
        signed_cert = td_path / "signed.cert.json"
        res = run([PGS_VERIFY, f"--key-file={key_file}", KERNELS_C, "-o", str(signed_cert)])
        assert res.returncode == 0 and Path(str(signed_cert) + ".sig").exists()
        signed_bin = str(td_path / "signed_bin")
        res = run([
            PGS_CC,
            f"--pgs-cert={signed_cert}",
            f"--pgs-key-file={key_file}",
            "--pgs-strict",
            "-O2",
            KERNELS_C,
            DRIVER_C,
            "-o",
            signed_bin,
        ])
        assert res.returncode == 0, f"HMAC-signed build failed:\n{res.stderr}"
        assert run([signed_bin, "valid_all"]).returncode == 0
        # Tamper 1 byte in signed_cert -> MUST be rejected by HMAC check!
        orig_cert_txt = signed_cert.read_text(encoding="utf-8")
        signed_cert.write_text(orig_cert_txt.replace('"pgs-verify"', '"pgs-forged"'), encoding="utf-8")
        res = run([
            PGS_CC,
            f"--pgs-cert={signed_cert}",
            f"--pgs-key-file={key_file}",
            "--pgs-strict",
            "-O2",
            KERNELS_C,
            DRIVER_C,
            "-o",
            str(td_path / "tampered_sig_bin"),
        ])
        assert res.returncode != 0 and "HMAC-SHA256 signature mismatch" in res.stderr
        print("[PASS] HMAC-SHA256 certificate signing & tamper detection")

        # 4j. Pillar 1: Struct pointer & struct-member array length contract (s->buf._length >= s->len)
        struct_c = td_path / "struct_slice.c"
        struct_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n#include "pal.h"\n'
            'typedef struct ByteSlice {\n'
            '    _array uint8_t *buf;\n'
            '    size_t len;\n'
            '} ByteSlice;\n'
            'void xor_slice(ByteSlice *s, uint8_t key)\n'
            '    _requires(s->buf._length >= s->len)\n'
            '{\n'
            '    size_t i = 0;\n'
            '    while (i < s->len)\n'
            '        _invariant(_live(i) && i <= s->len && s->buf._length >= s->len)\n'
            '        _decreases(s->len - i)\n'
            '    {\n'
            '        s->buf[i] = s->buf[i] ^ key;\n'
            '        i = i + 1;\n'
            '    }\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '    if (argc < 2) return 2;\n'
            '    if (strcmp(argv[1], "ok") == 0) {\n'
            '        uint8_t *b = (uint8_t *)calloc(16, 1);\n'
            '        ByteSlice s = { b, 16 };\n'
            '        xor_slice(&s, 0xAA);\n'
            '        int ok = (b[0] == 0xAA && b[15] == 0xAA);\n'
            '        free(b);\n'
            '        return ok ? 0 : 1;\n'
            '    }\n'
            '    if (strcmp(argv[1], "null_struct") == 0) {\n'
            '        xor_slice(NULL, 0xAA);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(argv[1], "oob_member") == 0) {\n'
            '        uint8_t *b = (uint8_t *)calloc(8, 1);\n'
            '        ByteSlice s = { b, 16 };\n'
            '        xor_slice(&s, 0xAA);\n'
            '        free(b);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(argv[1], "uaf_member") == 0) {\n'
            '        uint8_t *b = (uint8_t *)calloc(16, 1);\n'
            '        free(b);\n'
            '        ByteSlice s = { b, 16 };\n'
            '        xor_slice(&s, 0xAA);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(argv[1], "overlap_self") == 0) {\n'
            '        ByteSlice s;\n'
            '        s.buf = (uint8_t *)&s;\n'
            '        s.len = sizeof(s);\n'
            '        xor_slice(&s, 0xAA);\n'
            '        return 0;\n'
            '    }\n'
            '    return 2;\n'
            '}\n',
            encoding="utf-8",
        )
        struct_cert = td_path / "struct.cert.json"
        res = run([PGS_VERIFY, str(struct_c), "-o", str(struct_cert)])
        assert res.returncode == 0, f"struct pgs-verify failed:\n{res.stderr}"
        sc_data = json.loads(struct_cert.read_text())
        xs_entry = sc_data["files"][str(struct_c.resolve())]["functions"]["xor_slice"]
        assert xs_entry["status"] == "verified", f"xor_slice not verified: {xs_entry}"
        assert len(xs_entry["member_regions"]) == 1, f"missing member_regions: {xs_entry}"
        struct_bin = str(td_path / "struct_bin")
        res = run([PGS_CC, f"--pgs-cert={struct_cert}", "--pgs-strict", "-O3", str(struct_c), "-o", struct_bin])
        assert res.returncode == 0, f"struct build failed:\n{res.stderr}"
        assert run([struct_bin, "ok"]).returncode == 0
        r_null = run([struct_bin, "null_struct"])
        assert r_null.returncode != 0 and "null-pointer" in r_null.stderr
        r_oob = run([struct_bin, "oob_member"])
        assert r_oob.returncode != 0 and "region-poisoned" in r_oob.stderr
        r_uaf = run([struct_bin, "uaf_member"])
        assert r_uaf.returncode != 0 and "region-poisoned" in r_uaf.stderr
        r_ovl = run([struct_bin, "overlap_self"])
        assert r_ovl.returncode != 0 and "overlapping-buffers" in r_ovl.stderr
        print("[PASS] struct pointer & member-length contract (ok, null, member OOB, member UAF, self-overlap)")

        # 4k. Pillar 2: C++ integration via bin/pgs-cxx
        pgs_cxx = str(REPO / "bin" / "pgs-cxx")
        cpp_main = td_path / "caller.cpp"
        cpp_main.write_text(
            '#include <cstdint>\n#include <cstring>\n#include <vector>\n'
            'extern "C" void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);\n'
            'int main(int argc, char **argv) {\n'
            '    std::vector<uint16_t> src(16, 41);\n'
            '    std::vector<int32_t> dst(16, 0);\n'
            '    if (argc > 1 && std::strcmp(argv[1], "oob") == 0) {\n'
            '        add_one_u16(dst.data(), src.data(), 17);\n'
            '        return 0;\n'
            '    }\n'
            '    add_one_u16(dst.data(), src.data(), 16);\n'
            '    return dst[15] == 42 ? 0 : 1;\n'
            '}\n',
            encoding="utf-8",
        )
        cpp_bin = str(td_path / "cpp_bin")
        res = run([pgs_cxx, f"--pgs-cert={CERT}", "-O3", KERNELS_C, str(cpp_main), "-o", cpp_bin])
        assert res.returncode == 0, f"pgs-cxx build failed:\n{res.stderr}"
        assert run([cpp_bin]).returncode == 0
        r_cpp_oob = run([cpp_bin, "oob"])
        assert r_cpp_oob.returncode != 0 and "region-poisoned" in r_cpp_oob.stderr
        print("[PASS] C++ integration via bin/pgs-cxx (valid & boundary OOB caught)")

        # 4l. Pillar 3: libFuzzer integration crash reproduction
        fuzz_bin = str(td_path / "fuzz_bug")
        res = run([
            PGS_CC,
            f"--pgs-cert={CERT}",
            "-O3",
            "-DPGS_FUZZ_INJECT_OOB",
            "-fsanitize=address,undefined,fuzzer",
            "-fno-sanitize-recover=all",
            KERNELS_C,
            str(REPO / "benchmarks" / "fuzz_target.c"),
            "-o",
            fuzz_bin,
        ])
        assert res.returncode == 0, f"fuzz build failed:\n{res.stderr}"
        fuzz_in = td_path / "trigger"
        fuzz_in.write_bytes(b"PGS!12345678")
        r_fuzz = run([fuzz_bin, str(fuzz_in)])
        assert r_fuzz.returncode != 0 and "region-poisoned" in (r_fuzz.stderr + r_fuzz.stdout)
        print("[PASS] libFuzzer + PGS crash detection equivalence verified")

        # 4m. v3: codec_kernels (ct_memeq, hex_encode with 2*len linear bound, mask_packet)
        codec_c = str(REPO / "examples" / "codec_kernels.c")
        codec_cert = str(td_path / "codec.cert.json")
        assert run([PGS_VERIFY, codec_c, "-o", codec_cert]).returncode == 0
        codec_drv = td_path / "codec_driver.c"
        codec_drv.write_text(
            '#include <assert.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n'
            'extern uint8_t ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);\n'
            'extern void hex_encode(uint8_t *dst, const uint8_t *src, size_t len);\n'
            'int main(int argc, char **argv) {\n'
            '    uint8_t a[4] = {0xde, 0xad, 0xbe, 0xef};\n'
            '    uint8_t b[4] = {0xde, 0xad, 0xbe, 0xef};\n'
            '    assert(ct_memeq(a, b, 4) == 1);\n'
            '    b[3] = 0x00;\n'
            '    assert(ct_memeq(a, b, 4) == 0);\n'
            '    if (argc > 1 && strcmp(argv[1], "hex_oob") == 0) {\n'
            '        uint8_t *short_dst = (uint8_t *)malloc(7); /* needs 2*4=8 bytes! */\n'
            '        hex_encode(short_dst, a, 4);\n'
            '        free(short_dst);\n'
            '        return 0;\n'
            '    }\n'
            '    uint8_t out[8] = {0};\n'
            '    hex_encode(out, a, 4);\n'
            '    assert(memcmp(out, "deadbeef", 8) == 0);\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        codec_bin = str(td_path / "codec_bin")
        res = run([PGS_CC, f"--pgs-cert={codec_cert}", "--pgs-strict", "-O3", codec_c, str(codec_drv), "-o", codec_bin])
        assert res.returncode == 0, f"codec build failed:\n{res.stderr}"
        assert run([codec_bin]).returncode == 0
        r_hex_oob = run([codec_bin, "hex_oob"])
        assert r_hex_oob.returncode != 0 and "region-poisoned" in r_hex_oob.stderr
        print("[PASS] codec_kernels (ct_memeq + hex_encode 2*len linear bound & OOB caught)")

        # 4n. v3: Layout-changing ABI flag (-fpack-struct=1) invalidates TU SHA-256!
        res = run([
            PGS_CC,
            f"--pgs-cert={codec_cert}",
            "--pgs-strict",
            "-fpack-struct=1",
            "-O2",
            codec_c,
            str(codec_drv),
            "-o",
            str(td_path / "packed_out"),
        ])
        assert res.returncode != 0 and "TU SHA-256 mismatch" in res.stderr
        print("[PASS] layout-changing ABI flag (-fpack-struct=1) rejected by TU SHA-256")

        # 4o. v3: #ifdef C2PULSE struct layout divergence rejected!
        sdiv_c = td_path / "struct_div.c"
        sdiv_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n#include "pal.h"\n'
            'typedef struct BadView {\n'
            '#ifdef C2PULSE\n'
            '    _array uint8_t *data; size_t len;\n'
            '#else\n'
            '    size_t len; uint8_t *data;\n'
            '#endif\n'
            '} BadView;\n'
            'void touch(BadView *v) _requires(v->data._length >= v->len) {\n'
            '    if (v->len > 0) v->data[0] = 1;\n'
            '}\n',
            encoding="utf-8",
        )
        sdiv_cert = td_path / "sdiv.cert.json"
        assert run([PGS_VERIFY, str(sdiv_c), "-o", str(sdiv_cert)]).returncode == 0
        sdiv_entry = json.loads(sdiv_cert.read_text())["files"][str(sdiv_c.resolve())]["functions"]["touch"]
        assert sdiv_entry["status"] == "unverified" and sdiv_entry["reason"] == "c2pulse_decl_divergence"
        print("[PASS] #ifdef C2PULSE struct layout divergence rejected")

        # 4p. Review regression #1 (P1): -MMD -MF generates dependency file with --pgs-cert!
        dep_o = str(td_path / "dep_kernels.o")
        dep_d = td_path / "dep_kernels.d"
        res = run([
            PGS_CC,
            f"--pgs-cert={CERT}",
            "-O2",
            "-MMD",
            "-MF",
            str(dep_d),
            "-c",
            KERNELS_C,
            "-o",
            dep_o,
        ])
        assert res.returncode == 0, f"-MMD -MF build failed:\n{res.stderr}"
        assert dep_d.exists(), "-MMD -MF did NOT generate .d dependency file!"
        dep_txt = dep_d.read_text(encoding="utf-8")
        assert "kernels.c" in dep_txt and "pal.h" in dep_txt, f"Unexpected .d content:\n{dep_txt}"
        print("[PASS] -MMD -MF dependency file generated with --pgs-cert")

        # 4q. Review regression #3 (P1) & #4 (P2): --pgs-auto-verify with -std=c11 and separated -I / -D!
        sep_dir = td_path / "sep_inc"
        sep_dir.mkdir()
        (sep_dir / "sep_val.h").write_text("#define SEP_ADD 1\n", encoding="utf-8")
        sep_c = td_path / "sep_test.c"
        sep_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n#include "sep_val.h"\n'
            'int32_t sep_fn(uint16_t x) _ensures(return == (_specint)x + 1) {\n'
            '    return (int32_t)x + SEP_ADD + EXTRA_ZERO;\n'
            '}\n',
            encoding="utf-8",
        )
        sep_o = str(td_path / "sep_test.o")
        res = run([
            PGS_CC,
            "--pgs-auto-verify",
            "-std=c11",
            "-I",
            str(sep_dir),
            "-D",
            "EXTRA_ZERO=0",
            "-O2",
            "-c",
            str(sep_c),
            "-o",
            sep_o,
        ])
        assert res.returncode == 0, f"--pgs-auto-verify -std=c11 -I dir -D failed:\n{res.stderr}"
        assert Path(sep_o).exists()
        print("[PASS] --pgs-auto-verify with -std=c11 and separated -I / -D flags")

        # 4r. Review regression #5 (P2): -E preprocessing with --pgs-cert produces full output!
        res_e_plain = run([PGS_CC, "-E", KERNELS_C])
        res_e_cert = run([PGS_CC, f"--pgs-cert={CERT}", "-E", KERNELS_C])
        assert res_e_plain.returncode == 0 and res_e_cert.returncode == 0
        assert len(res_e_cert.stdout) > 1000, f"-E with --pgs-cert produced empty output ({len(res_e_cert.stdout)} bytes)"
        assert res_e_plain.stdout == res_e_cert.stdout, "-E output differed with --pgs-cert!"
        print(f"[PASS] -E with --pgs-cert outputs full preprocessed C ({len(res_e_cert.stdout)} bytes)")

        # 4s. Review regression #6 (P2): Multi-TU --pgs-stats aggregates all TUs instead of overwriting!
        multi_stats_cert = str(td_path / "multi_tu.cert.json")
        assert run([PGS_VERIFY, KERNELS_C, codec_c, "-o", multi_stats_cert]).returncode == 0
        multi_stats_json = td_path / "multi_tu.stats.json"
        multi_tu_bin = str(td_path / "multi_tu_bin")
        res = run([
            PGS_CC,
            f"--pgs-cert={multi_stats_cert}",
            f"--pgs-stats={multi_stats_json}",
            "-O2",
            KERNELS_C,
            codec_c,
            DRIVER_C,
            "-o",
            multi_tu_bin,
        ])
        assert res.returncode == 0, f"multi-TU build failed:\n{res.stderr}"
        mstats = json.loads(multi_stats_json.read_text(encoding="utf-8"))
        assert len(mstats.get("files", [])) == 2, f"Expected 2 TU entries in stats, got: {mstats}"
        assert mstats["verified_functions"] == 9, f"Expected 5+4=9 verified functions, got: {mstats}"
        print("[PASS] multi-TU --pgs-stats aggregated both TUs cleanly (5 + 4 = 9 verified)")

        # 5. Missing certificate -> fallback keeps full ASan+UBSan
        missing_bin = str(td_path / "missing_out")
        res = run([
            PGS_CC,
            f"--pgs-cert={td_path / 'does_not_exist.json'}",
            "-O2",
            KERNELS_C,
            DRIVER_C,
            "-o",
            missing_bin,
        ])
        assert res.returncode == 0
        res_run = run([missing_bin, "heap_oob_write"])
        assert res_run.returncode != 0
        assert "heap-buffer-overflow" in (res_run.stderr + res_run.stdout)
        print("[PASS] missing cert fell back to full ASan+UBSan")

        # 6. Allowlist enforcement: non-proven UBSan (float_cast_overflow) MUST be kept
        # even if a function were certified with arithmetic_ub!
        float_c = td_path / "float_test.c"
        float_c.write_text(
            "#include <stdio.h>\n"
            "int float_to_int(double d) { return (int)d; }\n"
            "int main(void) {\n"
            "    volatile double big = 1e30;\n"
            "    return float_to_int(big);\n"
            "}\n",
            encoding="utf-8",
        )
        import hashlib
        sys.path.insert(0, str(REPO / "tools"))
        from pgs_cli import compute_tu_sha256
        f_sha = hashlib.sha256(float_c.read_bytes()).hexdigest()
        triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
        pp_f = subprocess.run([PGS_CC, "-E", "-fsanitize=address,undefined", str(float_c.resolve())], capture_output=True)
        assert pp_f.returncode == 0, pp_f.stderr
        f_tu_sha = compute_tu_sha256(triple, [], pp_f.stdout)
        float_cert = td_path / "float.cert.json"
        float_cert.write_text(json.dumps({
            "schema_version": 4,
            "verifier": "test",
            "files": {
                str(float_c.resolve()): {
                    "sha256": f_sha,
                    "tu_sha256": f_tu_sha,
                    "functions": {
                        "float_to_int": {
                            "status": "verified",
                            "param_count": 1,
                            "proven_classes": ["memory_safety", "arithmetic_ub"],
                            "regions": [],
                            "disjoint_pairs": [],
                            "scalar_preconds": [],
                        }
                    },
                }
            },
        }))
        float_stats = td_path / "float_stats.json"
        float_bin = str(td_path / "float_bin")
        res = run([
            PGS_CC,
            f"--pgs-cert={float_cert}",
            f"--pgs-stats={float_stats}",
            "--pgs-strict",
            "-O2",
            str(float_c),
            "-o",
            float_bin,
        ])
        assert res.returncode == 0, f"float build failed:\n{res.stderr}"
        st = json.loads(float_stats.read_text())
        assert st["ubsan_checks_kept"] >= 1, f"float_cast_overflow was NOT kept: {st}"
        res_run = run([float_bin])
        assert res_run.returncode != 0, "float_cast_overflow was NOT caught!"
        assert "outside the range of representable values" in (res_run.stderr + res_run.stdout)
        print("[PASS] allowlist preserved non-proven float_cast_overflow UBSan check")

        # 7. Verify ALL PICT rows from build/pict/pgs.tsv by executing each row's exact 5-factor combination!
        pict_path = REPO / "build" / "pict" / "pgs.tsv"
        rows = [
            line.split("\t")
            for line in pict_path.read_text().splitlines()[1:]
            if line.strip()
        ]
        assert len(rows) >= 14, f"Expected at least 14 PICT rows, got {len(rows)}"
        for idx, (cert_state, caller_kind, region_state, aliasing, precond) in enumerate(rows, 1):
            target_bin = {
                "Valid": driver_bin,
                "TamperedHash": fallback_bin,
                "Missing": missing_bin,
                "UnprovenFunc": driver_bin,
            }[cert_state]
            subcmd = "pict_unproven" if cert_state == "UnprovenFunc" else "pict"
            res = run([target_bin, subcmd, caller_kind, region_state, aliasing, precond])
            out = res.stderr + res.stdout

            region_is_bug = region_state in (
                "HeapOOB", "StackOOB", "HeapUAF", "NullNonZero", "Misaligned", "SizeOverflow"
            )
            if cert_state == "Valid":
                expect_abort = region_is_bug or (aliasing == "Overlapping") or (precond == "Violated")
            elif cert_state == "UnprovenFunc":
                expect_abort = region_is_bug or (precond == "Violated")
            else:
                # TamperedHash / Missing fallback to standard ASan+UBSan:
                # catches all ASan/UBSan memory/null/misaligned/overflow bugs (not PGS-only aliasing/scalar contracts).
                expect_abort = region_is_bug

            if expect_abort:
                assert res.returncode != 0, (
                    f"PICT row #{idx} ({cert_state},{caller_kind},{region_state},{aliasing},{precond}) "
                    f"should have aborted but exited 0!"
                )
                assert any(
                    tok in out
                    for tok in (
                        "ProofGuidedSanitizer",
                        "AddressSanitizer",
                        "UndefinedBehaviorSanitizer",
                        "runtime error:",
                    )
                ), f"PICT row #{idx} aborted without sanitizer diagnostic:\n{out}"
            else:
                assert res.returncode == 0, (
                    f"PICT row #{idx} ({cert_state},{caller_kind},{region_state},{aliasing},{precond}) "
                    f"unexpectedly failed (rc={res.returncode}):\n{out}"
                )
        print(f"[PASS] all {len(rows)} PICT factor-combination rows executed and asserted")

        # 5. PulseEquiv 2-stage certification of #ifdef C2PULSE optimized kernels (when pulse-equiv is available)
        pequiv_root = Path(os.environ.get("PULSE_EQUIV_ROOT", os.path.expanduser("~/work/pulse-equiv")))
        if (pequiv_root / "tools" / "pequiv-compare.py").exists():
            simd_src = str(REPO / "examples" / "simd_kernels.c")
            simd_no_eq = td_path / "simd_no_eq.cert.json"
            r_no_eq = run([sys.executable, str(REPO / "tools" / "pgs_verify.py"), simd_src, "-o", str(simd_no_eq)])
            assert r_no_eq.returncode == 0, r_no_eq.stderr
            d_no_eq = json.loads(simd_no_eq.read_text(encoding="utf-8"))["files"][str(Path(simd_src).resolve())]["functions"]
            assert all(d_no_eq[f]["status"] == "unverified" for f in ("bit_parity_u32", "is_ascii_block16", "buggy_c2pulse_parity")), d_no_eq

            simd_eq = td_path / "simd_eq.cert.json"
            r_eq = run([
                sys.executable, str(REPO / "tools" / "pgs_verify.py"),
                "--pulse-equiv", "--pulse-equiv-root", str(pequiv_root),
                simd_src, "-o", str(simd_eq),
            ])
            assert r_eq.returncode == 0, r_eq.stderr
            d_eq = json.loads(simd_eq.read_text(encoding="utf-8"))["files"][str(Path(simd_src).resolve())]["functions"]
            assert d_eq["bit_parity_u32"]["status"] == "verified" and d_eq["bit_parity_u32"]["equiv_proved"] == "pulse-equiv-checked", d_eq
            assert d_eq["is_ascii_block16"]["status"] == "verified" and d_eq["is_ascii_block16"]["equiv_proved"] == "pulse-equiv-checked", d_eq
            assert d_eq["is_ascii_block16"]["regions"][0]["align"] >= 16, d_eq["is_ascii_block16"]
            assert d_eq["buggy_c2pulse_parity"]["status"] == "unverified" and "NotEqual" in d_eq["buggy_c2pulse_parity"]["reason"], d_eq

            simd_drv = td_path / "simd_drv.c"
            simd_drv.write_text(
                "#include <assert.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
                "extern uint32_t bit_parity_u32(uint32_t x);\n"
                "extern uint32_t is_ascii_block16(const uint8_t *buf);\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 2) return 2;\n"
                "    if (strcmp(argv[1], \"ok\") == 0) {\n"
                "        _Alignas(16) uint8_t buf[16] = {'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p'};\n"
                "        assert(bit_parity_u32(0x12345678u) == 1u);\n"
                "        assert(is_ascii_block16(buf) == 1u);\n"
                "        buf[15] = 0x80u;\n"
                "        assert(is_ascii_block16(buf) == 0u);\n"
                "        return 0;\n"
                "    }\n"
                "    if (strcmp(argv[1], \"oob\") == 0) {\n"
                "        uint8_t *p = malloc(15);\n"
                "        memset(p, 'a', 15);\n"
                "        uint32_t r = is_ascii_block16(p);\n"
                "        free(p);\n"
                "        return (int)r;\n"
                "    }\n"
                "    return 2;\n"
                "}\n",
                encoding="utf-8",
            )
            simd_bin = str(td_path / "simd_app")
            simd_stats = td_path / "simd_stats.json"
            r_sb = run([
                PGS_CC, f"--pgs-cert={simd_eq}", f"--pgs-stats={simd_stats}", "--pgs-strict",
                "-O3", "-Wall", "-Wextra", "-Werror", simd_src, str(simd_drv), "-o", simd_bin,
            ])
            assert r_sb.returncode == 0, f"simd_kernels build failed:\n{r_sb.stderr}"
            st = json.loads(simd_stats.read_text(encoding="utf-8"))
            assert st["asan_elided_functions"] == 2, st
            assert run([simd_bin, "ok"]).returncode == 0
            r_soob = run([simd_bin, "oob"])
            assert r_soob.returncode != 0 and ("region-poisoned" in r_soob.stderr or "misaligned-pointer" in r_soob.stderr), r_soob.stderr
            print("[PASS] PulseEquiv 2-stage certification of #ifdef C2PULSE kernels (verified + buggy rejected + OOB caught)")

        # 9. PAL-annotated kernels with `-- -std=c11` match pgs-cc, while custom -isysroot / non-default -target fail closed
        c11_cert = td_path / "kernels_c11.cert.json"
        r_vc11 = run([PGS_VERIFY, "-o", str(c11_cert), KERNELS_C, "--", "-std=c11", "-O2", "-Wall", "-Werror"])
        assert r_vc11.returncode == 0, f"pgs-verify -- -std=c11 failed:\n{r_vc11.stderr}"
        c11_fns = json.loads(c11_cert.read_text(encoding="utf-8"))["files"][str(Path(KERNELS_C).resolve())]["functions"]
        assert c11_fns["add_one_u16"]["status"] == "verified", c11_fns["add_one_u16"]
        r_cc11 = run([
            PGS_CC, f"--pgs-cert={c11_cert}", "--pgs-strict", "-std=c11", "-O2",
            "-c", KERNELS_C, "-o", str(td_path / "kernels_c11.o"),
        ])
        assert r_cc11.returncode == 0, f"pgs-cc -std=c11 strict failed:\n{r_cc11.stderr}"

        # Non-default -target and -arch must fail closed in PAL verification and reject cross-arch cert reuse
        if sys.platform == "darwin":
            cur_triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
            alt_arch = "x86_64" if cur_triple.startswith(("arm64", "aarch64")) else "arm64"
            alt_target = f"{alt_arch}-apple-darwin"
            t_cert = td_path / "kernels_alt_target.cert.json"
            r_vt = run([PGS_VERIFY, "-o", str(t_cert), KERNELS_C, "--", "-target", alt_target])
            assert r_vt.returncode == 0, f"pgs-verify -target {alt_target} failed:\n{r_vt.stderr}"
            t_fns = json.loads(t_cert.read_text(encoding="utf-8"))["files"][str(Path(KERNELS_C).resolve())]["functions"]
            assert t_fns["add_one_u16"]["status"] == "unverified", t_fns["add_one_u16"]
            assert "non-default target triple" in t_fns["add_one_u16"]["reason"], t_fns["add_one_u16"]

            # -arch <alt_arch> must NOT accept a default-arch certificate in strict mode
            r_arch_rej = run([
                PGS_CC, f"--pgs-cert={c11_cert}", "--pgs-strict", "-std=c11", "-arch", alt_arch,
                "-c", KERNELS_C, "-o", str(td_path / "kernels_alt_arch.o"),
            ])
            assert r_arch_rej.returncode != 0 and "TU SHA-256 mismatch" in r_arch_rej.stderr and "target triple differs" in r_arch_rej.stderr, (
                f"Expected -arch {alt_arch} to reject host cert with target triple hint:\n{r_arch_rej.stderr}"
            )

            # Custom -isysroot (distinct path from default SDK) must fail closed in PAL verification
            sdk_path = run(["xcrun", "--show-sdk-path"]).stdout.strip()
            if sdk_path:
                sdk_link = td_path / "custom_sdk"
                sdk_link.symlink_to(sdk_path)
                s_cert = td_path / "kernels_custom_sdk.cert.json"
                r_vs = run([PGS_VERIFY, "-o", str(s_cert), KERNELS_C, "--", f"-isysroot{sdk_link}"])
                assert r_vs.returncode == 0, f"pgs-verify custom -isysroot failed:\n{r_vs.stderr}"
                s_fns = json.loads(s_cert.read_text(encoding="utf-8"))["files"][str(Path(KERNELS_C).resolve())]["functions"]
                assert s_fns["add_one_u16"]["status"] == "unverified", s_fns["add_one_u16"]
                assert "custom -isysroot" in s_fns["add_one_u16"]["reason"], s_fns["add_one_u16"]

        # PAL-annotated functions diverging under __STRICT_ANSI__ (body, typedef width,
        # implicit enum value, or indirect cross-enum initializer) must all fail closed under -std=c11 / --std c11
        std_div_c = td_path / "std_div_pal.c"
        std_div_c.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            "#ifdef __STRICT_ANSI__\n"
            "typedef uint32_t std_val_t;\n"
            "enum { STD_BASE = 10, STD_IMPLICIT };\n"
            "#else\n"
            "typedef uint64_t std_val_t;\n"
            "enum { STD_BASE = 20, STD_IMPLICIT };\n"
            "#endif\n"
            "enum { STD_INDIRECT = STD_BASE + 1 };\n"
            "uint32_t _requires(n <= 100) strict_div_fn(uint32_t n) {\n"
            "#ifdef __STRICT_ANSI__\n"
            "    return n + 1;\n"
            "#else\n"
            "    return n + 2;\n"
            "#endif\n"
            "}\n"
            "std_val_t _requires(n <= 100) strict_typedef_fn(std_val_t n) {\n"
            "    return n + 1;\n"
            "}\n"
            "uint32_t _requires(n <= 100) strict_implicit_enum_fn(uint32_t n) {\n"
            "    return n + (uint32_t)STD_IMPLICIT;\n"
            "}\n"
            "uint32_t _requires(n <= 100) strict_indirect_enum_fn(uint32_t n) {\n"
            "    return n + (uint32_t)STD_INDIRECT;\n"
            "}\n",
            encoding="utf-8",
        )
        for std_args in (["-std=c11"], ["--std", "c11"]):
            sd_cert = td_path / f"sd_{std_args[-1]}.json"
            r_sd = run([PGS_VERIFY, "-o", str(sd_cert), str(std_div_c), "--", *std_args])
            assert r_sd.returncode == 0, f"pgs-verify std_div failed:\n{r_sd.stderr}"
            sd_fns = json.loads(sd_cert.read_text(encoding="utf-8"))["files"][str(std_div_c.resolve())]["functions"]
            for fn_k in ("strict_div_fn", "strict_typedef_fn", "strict_implicit_enum_fn", "strict_indirect_enum_fn"):
                assert sd_fns[fn_k]["status"] == "unverified" and sd_fns[fn_k]["reason"] == "std_preprocessor_divergence", (
                    f"{fn_k}: {sd_fns[fn_k]}"
                )

        # Ambient compile_commands.json in source directory must fail closed (never silently hijack PAL)
        cdb_dir = td_path / "ambient_cdb"
        cdb_dir.mkdir()
        cdb_src = cdb_dir / "clean.c"
        cdb_src.write_text(
            '#include <stdint.h>\n#include "pal.h"\n'
            "uint32_t _requires(n <= 100) clean_inc(uint32_t n) { return n + 1; }\n",
            encoding="utf-8",
        )
        (cdb_dir / "compile_commands.json").write_text(
            json.dumps([{
                "directory": str(cdb_dir),
                "command": f"clang -DBROKEN_FROM_CDB=1 -c {cdb_src}",
                "file": str(cdb_src),
            }]),
            encoding="utf-8",
        )
        cdb_cert = cdb_dir / "cdb.cert.json"
        r_cdb = run([PGS_VERIFY, "-o", str(cdb_cert), str(cdb_src)])
        assert r_cdb.returncode == 0, f"pgs-verify with ambient compile_commands.json failed:\n{r_cdb.stderr}"
        cdb_fn = json.loads(cdb_cert.read_text(encoding="utf-8"))["files"][str(cdb_src.resolve())]["functions"]["clean_inc"]
        assert cdb_fn["status"] == "unverified" and "ambient compilation database" in cdb_fn["reason"], cdb_fn

        print("[PASS] PAL+F* verified with `-- -std=c11`, failed closed on compile_commands.json / -target / -arch / -isysroot / __STRICT_ANSI__")

        # ------------------------------------------------------------------
        # Real PAL + F* end-to-end test for #include-ed static inline header kernels
        # ------------------------------------------------------------------
        hdr_e2e = td_path / "hdr_e2e"
        hdr_inc = hdr_e2e / "inc"
        hdr_inc.mkdir(parents=True)
        (hdr_inc / "pal_hdr_kernels.h").write_text(
            '#pragma once\n#include <stddef.h>\n#include <stdint.h>\n#include "pal.h"\n'
            "static inline uint32_t dead_hdr_leaf(uint32_t x) _requires(x < 100U) { return x + 1U; }\n"
            "static inline uint32_t dead_hdr_caller(uint32_t x) _requires(x < 50U) { return dead_hdr_leaf(x); }\n"
            "static inline uint32_t hdr_inc_u32(uint32_t x) _requires(x < 1000U) _ensures(return == x + 1U) { return x + 1U; }\n"
            "static inline uint32_t hdr_inc_twice(uint32_t x) _requires(x < 500U) { return hdr_inc_u32(hdr_inc_u32(x)); }\n"
            "static inline __attribute__((always_inline)) uint32_t hdr_always_sum(_array const uint32_t *a, size_t n)\n"
            "    _requires(a._length >= n)\n"
            "{\n"
            "    uint32_t s = 0;\n"
            "    size_t i = 0;\n"
            "    while (i < n)\n"
            "        _invariant(i <= n)\n"
            "    {\n"
            "        s += a[i];\n"
            "        i++;\n"
            "    }\n"
            "    return s;\n"
            "}\n",
            encoding="utf-8",
        )
        hdr_src = hdr_e2e / "use_hdr.c"
        hdr_src.write_text(
            '#include <stdio.h>\n#include <stdlib.h>\n#include "pal_hdr_kernels.h"\n'
            "__attribute__((noinline))\n"
            "uint32_t run_hdr(const uint32_t *a, size_t n) {\n"
            "    return hdr_always_sum(a, n) + hdr_inc_twice(10U);\n"
            "}\n"
            "int main(int argc, char **argv) {\n"
            "    uint32_t *buf = (uint32_t *)malloc(4 * sizeof(uint32_t));\n"
            "    for (size_t i = 0; i < 4; i++) buf[i] = (uint32_t)(i + 1);\n"
            "    size_t n = (argc > 1) ? (size_t)atoi(argv[1]) : 4;\n"
            "    printf(\"%u\\n\", run_hdr(buf, n));\n"
            "    free(buf);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        hdr_auto_exe = hdr_e2e / "use_hdr_auto"
        hdr_auto_stats = hdr_e2e / "use_hdr_auto.stats.json"
        r_hauto = run([
            PGS_CC,
            "--pgs-auto-verify",
            f"--pgs-verify-headers={hdr_inc}",
            f"--pgs-stats={hdr_auto_stats}",
            "--pgs-strict",
            f"-I{hdr_inc}",
            "-std=c11",
            "-O3",
            str(hdr_src),
            "-o",
            str(hdr_auto_exe),
        ])
        assert r_hauto.returncode == 0, f"pgs-cc --pgs-auto-verify --pgs-verify-headers failed:\n{r_hauto.stderr}"
        hauto_st = json.loads(hdr_auto_stats.read_text(encoding="utf-8"))
        assert hauto_st["complete"] is True and hauto_st["verified_functions"] == 3, hauto_st
        assert hauto_st["asan_elided_functions"] == 3 and hauto_st["internal_direct_calls"] >= 2, hauto_st
        r_hok = run([str(hdr_auto_exe), "4"])
        assert r_hok.returncode == 0 and r_hok.stdout.strip() == "22", (r_hok.returncode, r_hok.stdout, r_hok.stderr)
        r_hoob = run([str(hdr_auto_exe), "5"])
        assert r_hoob.returncode != 0 and "region-poisoned" in (r_hoob.stderr + r_hoob.stdout), (
            r_hoob.returncode, r_hoob.stderr
        )
        print("[PASS] real PAL+F* header static inline + always_inline + --pgs-auto-verify --pgs-verify-headers verified")

    print("\nALL SOUNDNESS & PICT TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
