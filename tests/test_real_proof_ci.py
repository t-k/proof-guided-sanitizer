#!/usr/bin/env python3
"""
Real PAL + F* end-to-end proof smoke test for CI / release verification.

Verifies one representative PAL-annotated kernel from real proof generation
(`pgs-verify` invoking `pal` + `fstar.exe --report_assumes error` with HMAC signing),
through `pgs-cc --pgs-strict --pgs-stats`, audit JSON completeness checking,
and runtime execution of valid + boundary-violation (OOB / overlap) cases.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PGS_VERIFY = str(REPO / "bin" / "pgs-verify")
PGS_CC = str(REPO / "bin" / "pgs-cc")


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def main() -> int:
    for tool in ("pal", "fstar.exe"):
        if not shutil.which(tool):
            print(f"ERROR: required tool '{tool}' not found in PATH", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="pgs_real_proof_") as td:
        td_path = Path(td)
        project = td_path / "project"
        project.mkdir()
        shutil.copyfile(Path(os.environ.get("PAL_ROOT", Path.home() / ".local/share/toolchains/pal")) / "examples/pal.h", project / "pal.h")
        (project / "local.h").write_text('#include "pal.h"\n')
        contracts = td_path / "contracts.c"
        contracts.write_text("""
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "local.h"
typedef enum { RESULT_OK = 0 } result_t;
typedef uint32_t word_t;
result_t put_result(uint32_t * _out p) { *p = 1; return RESULT_OK; }
word_t identity(word_t n) _ensures(return == n) { return n; }
size_t bound(size_t off, size_t cap) _requires(off <= cap - 8) { return off; }
size_t diff(size_t off, size_t cap) _requires(cap - off >= 8) { return off; }
size_t unsafe_diff(size_t i, size_t lo) _requires(i - lo < 8) { return i; }
void sub_const_lt_reject(unsigned i, unsigned n) _requires(i - 8 < n) {}
void add_const_ge_reject(unsigned i, unsigned n) _requires(i + 8 >= n) {}
void signed_hex_unsigned_const_reject(int i, int n) _requires(i - n < 0x80000000) {}
void put_at(_array uint8_t *dst, size_t at, size_t cap)
    _requires(dst._length - at >= 2 && at <= cap - 8)
{ dst[at] = 1; }
""")
        for mode in ("-I", "-iquote"):
            cert = td_path / "contract.json"
            flags = [mode, str(project)]
            proof = run([PGS_VERIFY, "-v", "-o", str(cert), str(contracts), "--", *flags])
            assert proof.returncode == 0, proof.stderr
            functions = json.loads(cert.read_text())["files"][str(contracts.resolve())]["functions"]
            for name in ('sub_const_lt_reject', 'add_const_ge_reject', 'signed_hex_unsigned_const_reject'):
                assert functions[name]["reason"].startswith("untranslatable_requires:"), functions[name]
            assert functions["unsafe_diff"]["reason"].startswith("untranslatable_requires:"), functions
            for name in ("put_result", "identity", "put_at", "bound", "diff"):
                assert functions[name]["status"] == "verified", (mode, name, functions[name], proof.stderr)
            obj = run([PGS_CC, "--pgs-strict", f"--pgs-cert={cert}", *flags, "-c", str(contracts),
                       "-o", str(td_path / "contract.o")])
            assert obj.returncode == 0, obj.stderr
        (project / "value.h").write_text("#define ANSWER 2\n")
        (td_path / "value.h").write_text("#define ANSWER 1\n")
        shadow = td_path / "shadow.c"
        shadow.write_text("""
#include "pal.h"
#include <value.h>
int choice(void) _ensures(return == 1) { return ANSWER; }
""")
        result = run([PGS_VERIFY, "-o", str(cert), str(shadow), "--", "-std=c11",
                      "-I", str(td_path), "-iquote" + str(project)])
        assert result.returncode == 0, result.stderr
        choice = json.loads(cert.read_text())["files"][str(shadow.resolve())]["functions"]["choice"]
        assert choice["status"] == "unverified" and choice["reason"] == "iquote_preprocessor_divergence", choice
        print("[PASS] project pal.h, -iquote, enum, typedef, _out and offset contracts")

        kernel_c = td_path / "rep_kernel.c"
        kernel_c.write_text(
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include "pal.h"\n'
            '\n'
            'void add_one_u16(_array int32_t *dst, _array const uint16_t *src, size_t len)\n'
            '    _requires(dst._length >= len && src._length >= len)\n'
            '{\n'
            '    size_t i = 0;\n'
            '    while (i < len)\n'
            '        _invariant(_live(i) && i <= len && dst._length >= len && src._length >= len)\n'
            '        _decreases(len - i)\n'
            '    {\n'
            '        dst[i] = (int32_t)src[i] + 1;\n'
            '        i = i + 1;\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )

        driver_c = td_path / "rep_driver.c"
        driver_c.write_text(
            '#include <assert.h>\n'
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            '\n'
            'extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);\n'
            '\n'
            'int main(int argc, char **argv) {\n'
            '    if (argc < 2) return 2;\n'
            '    if (strcmp(argv[1], "ok") == 0) {\n'
            '        uint16_t src[16];\n'
            '        int32_t dst[16];\n'
            '        for (size_t i = 0; i < 16; i++) src[i] = (uint16_t)(i * 3);\n'
            '        add_one_u16(dst, src, 16);\n'
            '        for (size_t i = 0; i < 16; i++) assert(dst[i] == (int32_t)(i * 3 + 1));\n'
            '        add_one_u16(NULL, NULL, 0);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(argv[1], "oob") == 0) {\n'
            '        uint16_t *src = (uint16_t *)calloc(16, sizeof(uint16_t));\n'
            '        int32_t *dst = (int32_t *)calloc(15, sizeof(int32_t));\n'
            '        add_one_u16(dst, src, 16);\n'
            '        free(src);\n'
            '        free(dst);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(argv[1], "overlap") == 0) {\n'
            '        int32_t buf[32] = {0};\n'
            '        add_one_u16(buf, (const uint16_t *)buf, 16);\n'
            '        return 0;\n'
            '    }\n'
            '    return 2;\n'
            '}\n',
            encoding="utf-8",
        )

        key_path = td_path / "real_proof.key"
        key_path.write_text("pgs-real-proof-ci-hmac-key\n", encoding="utf-8")
        cert_path = td_path / "rep_kernel.cert.json"
        stats_path = td_path / "rep_kernel.stats.json"
        bin_path = td_path / "rep_app"

        # 1. Generate a real PAL + F* proof certificate (no cache, HMAC-signed)
        r_ver = run([
            PGS_VERIFY,
            "-v",
            "--key-file",
            str(key_path),
            "-o",
            str(cert_path),
            str(kernel_c),
            "--",
            "-std=c11",
        ])
        assert r_ver.returncode == 0, f"pgs-verify failed:\n{r_ver.stdout}\n{r_ver.stderr}"
        assert cert_path.exists() and Path(str(cert_path) + ".sig").exists()

        cert = json.loads(cert_path.read_text(encoding="utf-8"))
        assert cert["schema_version"] == 4, cert
        f_entry = cert["files"][str(kernel_c.resolve())]
        fn_entry = f_entry["functions"]["add_one_u16"]
        assert fn_entry["status"] == "verified", fn_entry
        assert len(fn_entry["regions"]) == 2 and len(fn_entry["disjoint_pairs"]) == 1, fn_entry
        print("[PASS] real PAL + F* proof certificate generated and HMAC-signed")

        # 2. Compile & link with pgs-cc --pgs-strict --pgs-stats
        r_cc = run([
            PGS_CC,
            f"--pgs-cert={cert_path}",
            f"--pgs-key-file={key_path}",
            f"--pgs-stats={stats_path}",
            "--pgs-strict",
            "-std=c11",
            "-O3",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(kernel_c),
            str(driver_c),
            "-o",
            str(bin_path),
        ])
        assert r_cc.returncode == 0, f"pgs-cc strict build failed:\n{r_cc.stdout}\n{r_cc.stderr}"

        # 3. Verify audit report completeness and elision counts
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        assert stats["expected_tus"] == 1, stats
        assert stats["reported_tus"] == 1, stats
        assert stats["complete"] is True, stats
        assert stats["verified_functions"] == 1, stats
        assert stats["asan_elided_functions"] == 1, stats
        assert stats["boundary_region_checks"] >= 2, stats
        print(
            "[PASS] audit report complete: "
            f"verified_functions={stats['verified_functions']}, "
            f"asan_elided_functions={stats['asan_elided_functions']}, "
            f"boundary_region_checks={stats['boundary_region_checks']}, "
            f"reported_tus={stats['reported_tus']}/{stats['expected_tus']}"
        )

        # 4. Execute valid + boundary violation cases
        r_ok = run([str(bin_path), "ok"])
        assert r_ok.returncode == 0, f"valid case failed:\n{r_ok.stdout}\n{r_ok.stderr}"

        r_oob = run([str(bin_path), "oob"])
        assert r_oob.returncode != 0 and "region-poisoned" in (r_oob.stderr + r_oob.stdout), (
            f"OOB case failed (rc={r_oob.returncode}):\n{r_oob.stderr}{r_oob.stdout}"
        )

        r_ovl = run([str(bin_path), "overlap"])
        assert r_ovl.returncode != 0 and "overlapping-buffers" in (r_ovl.stderr + r_ovl.stdout), (
            f"Overlap case failed (rc={r_ovl.returncode}):\n{r_ovl.stderr}{r_ovl.stdout}"
        )
        print("[PASS] runtime execution: valid OK, boundary OOB (region-poisoned) and overlap caught")

        # 5. Also verify an #include-ed static inline header PAL kernel end-to-end
        td_path = Path(td)
        hdr_dir = td_path / "hdr_inc"
        hdr_dir.mkdir()
        (hdr_dir / "hdr_kernel.h").write_text(
            '#pragma once\n'
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include "pal.h"\n\n'
            "static inline uint32_t hdr_sum_u16(_array const uint16_t *src, size_t len)\n"
            "    _requires(src._length >= len)\n"
            "{\n"
            "    uint32_t acc = 0;\n"
            "    size_t i = 0;\n"
            "    while (i < len)\n"
            "        _invariant(i <= len)\n"
            "    {\n"
            "        acc += (uint32_t)src[i];\n"
            "        i++;\n"
            "    }\n"
            "    return acc;\n"
            "}\n",
            encoding="utf-8",
        )
        hdr_driver = td_path / "hdr_driver.c"
        hdr_driver.write_text(
            '#include <stdio.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            '#include "hdr_kernel.h"\n\n'
            "int main(int argc, char **argv) {\n"
            "    uint16_t *src = (uint16_t *)malloc(8 * sizeof(uint16_t));\n"
            "    if (!src) return 2;\n"
            "    for (size_t i = 0; i < 8; i++) src[i] = (uint16_t)(i + 1);\n"
            "    size_t n = (argc > 1 && strcmp(argv[1], \"oob\") == 0) ? 9 : 8;\n"
            "    uint32_t s = hdr_sum_u16(src, n);\n"
            "    free(src);\n"
            "    return s == 36U ? 0 : 3;\n"
            "}\n",
            encoding="utf-8",
        )
        hdr_cert = td_path / "hdr.cert.json"
        hdr_stats = td_path / "hdr.stats.json"
        hdr_bin = td_path / "hdr_smoke"
        r_hv = run([
            PGS_VERIFY, "-v",
            f"--key-file={key_path}",
            f"--verify-headers={hdr_dir}",
            f"-I{hdr_dir}",
            "-o", str(hdr_cert),
            str(hdr_driver),
            "--", "-std=c11",
        ])
        assert r_hv.returncode == 0, f"header pgs-verify failed:\n{r_hv.stdout}\n{r_hv.stderr}"
        hdr_f = json.loads(hdr_cert.read_text(encoding="utf-8"))["files"][str(hdr_driver.resolve())]
        assert hdr_f["functions"]["hdr_sum_u16"]["status"] == "verified", hdr_f["functions"]
        r_hc = run([
            PGS_CC,
            f"--pgs-cert={hdr_cert}",
            f"--pgs-key-file={key_path}",
            f"--pgs-stats={hdr_stats}",
            "--pgs-strict",
            f"-I{hdr_dir}",
            "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror",
            str(hdr_driver), "-o", str(hdr_bin),
        ])
        assert r_hc.returncode == 0, f"header pgs-cc failed:\n{r_hc.stdout}\n{r_hc.stderr}"
        hst = json.loads(hdr_stats.read_text(encoding="utf-8"))
        assert hst["complete"] is True and hst["verified_functions"] == 1 and hst["asan_elided_functions"] == 1, hst
        assert run([str(hdr_bin), "ok"]).returncode == 0
        r_hoob = run([str(hdr_bin), "oob"])
        assert r_hoob.returncode != 0 and "region-poisoned" in (r_hoob.stderr + r_hoob.stdout), r_hoob.stderr
        print("[PASS] header static inline PAL kernel verified, elided, and boundary-checked")

        # 6. Soundness regressions (v0.6.0 review Must Fix 1-3) with real PAL + F*:
        #    - unchecked pointer field in struct (direct & nested)
        #    - _refine on param, typedef, and struct field
        #    - undefined external function calls (with and without contracts)
        snd_c = td_path / "soundness_repro.c"
        snd_c.write_text(
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include "pal.h"\n\n'
            "typedef struct Box { int32_t *p; size_t len; } Box;\n"
            "void set_box(Box *b) _ensures(b->len == _old(b->len)) { *b->p = 7; }\n\n"
            "typedef struct InnerPtr { int32_t *q; } InnerPtr;\n"
            "typedef struct OuterBox { InnerPtr inner; size_t len; } OuterBox;\n"
            "void set_outer(OuterBox *o) _ensures(o->len == _old(o->len)) { *o->inner.q = 7; }\n\n"
            "int32_t inc_refine(_refine(this >= 0 && this <= 100) int32_t x) _ensures(return > 0) { return x + 1; }\n\n"
            "typedef _refine(this <= 3) size_t idx4;\n"
            "uint8_t at_typedef(_array const uint8_t *a, idx4 i) _requires(a._length >= 4) { return a[i]; }\n\n"
            "typedef struct RefField { _refine(this > 0) size_t n; } RefField;\n"
            "size_t get_ref_field(const RefField *r) _ensures(return > 0) { return r->n; }\n\n"
            "int32_t ext_with_contract(int32_t x) _requires(x >= 0) _ensures(return >= 0 && return < 4);\n"
            "uint8_t use_ext(_array const uint8_t *a, int32_t x) _requires(a._length >= 4 && x >= 0)\n"
            "{ int32_t i = ext_with_contract(x); return a[i]; }\n\n"
            "void ext_no_contract(int32_t *p);\n"
            "void call_ext_no_contract(int32_t *p) _ensures(1) { ext_no_contract(p); }\n",
            encoding="utf-8",
        )
        snd_cert = td_path / "soundness_repro.cert.json"
        r_snd = run([PGS_VERIFY, "-v", "-o", str(snd_cert), str(snd_c), "--", "-std=c11"])
        assert r_snd.returncode == 0, f"soundness repro pgs-verify failed:\n{r_snd.stderr}"
        snd_fns = json.loads(snd_cert.read_text(encoding="utf-8"))["files"][str(snd_c.resolve())]["functions"]
        for fn_name, expected_prefix in (
            ("set_box", "unchecked_struct_pointer_field:"),
            ("set_outer", "unchecked_struct_pointer_field:"),
            ("inc_refine", "unsupported_param_annotation:"),
            ("at_typedef", "unsupported_typedef_annotation:"),
            ("get_ref_field", "unsupported_field_annotation:"),
            ("use_ext", "calls_undefined_external_callee:"),
            ("call_ext_no_contract", "calls_undefined_external_callee:"),
        ):
            fe = snd_fns[fn_name]
            assert fe["status"] == "unverified", (fn_name, fe)
            assert fe["reason"].startswith(expected_prefix), (fn_name, fe)
        print("[PASS] real PAL + F* soundness regressions rejected (ptr fields, _refine, undefined externs)")

        # 7. _nullable pointer end-to-end with real PAL + F*: NULL passes, valid passes, UAF caught
        null_c = td_path / "nullable_kernel.c"
        null_c.write_text(
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include "pal.h"\n\n'
            "int32_t get_or(_nullable const int32_t *p) _ensures(1)\n"
            "{ if (p == NULL) { return 0; } return *p; }\n",
            encoding="utf-8",
        )
        null_drv = td_path / "nullable_drv.c"
        null_drv.write_text(
            "#include <assert.h>\n"
            "#include <stdint.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "extern int32_t get_or(const int32_t *p);\n"
            "int main(int argc, char **argv) {\n"
            "    if (argc > 1 && strcmp(argv[1], \"uaf\") == 0) {\n"
            "        int32_t *p = (int32_t *)malloc(sizeof(int32_t));\n"
            "        *p = 42;\n"
            "        free(p);\n"
            "        return get_or(p);\n"
            "    }\n"
            "    assert(get_or(NULL) == 0);\n"
            "    int32_t v = 99;\n"
            "    assert(get_or(&v) == 99);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        null_cert = td_path / "nullable.cert.json"
        null_bin = td_path / "nullable_app"
        r_nv = run([PGS_VERIFY, "-v", "-o", str(null_cert), str(null_c), "--", "-std=c11"])
        assert r_nv.returncode == 0, f"nullable pgs-verify failed:\n{r_nv.stderr}"
        null_fn = json.loads(null_cert.read_text(encoding="utf-8"))["files"][str(null_c.resolve())]["functions"]["get_or"]
        assert null_fn["status"] == "verified" and null_fn["regions"][0].get("allow_null") is True, null_fn
        r_nc = run([
            PGS_CC, f"--pgs-cert={null_cert}", "--pgs-strict", "-std=c11", "-O3",
            str(null_c), str(null_drv), "-o", str(null_bin),
        ])
        assert r_nc.returncode == 0, f"nullable pgs-cc failed:\n{r_nc.stderr}"
        r_nok = run([str(null_bin)])
        assert r_nok.returncode == 0, f"nullable valid/NULL call failed:\n{r_nok.stderr}"
        r_nuaf = run([str(null_bin), "uaf"])
        assert r_nuaf.returncode != 0 and "region-poisoned" in (r_nuaf.stderr + r_nuaf.stdout), r_nuaf.stderr
        print("[PASS] _nullable pointer verified: NULL accepted, valid accepted, UAF caught")

    print("\nREAL PAL + F* PROOF SMOKE TEST PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
