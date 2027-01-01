#!/usr/bin/env python3
"""
Portable CI end-to-end test suite for Proof-Guided Sanitizer.
Runs on both Linux (libPgsPass.so) and macOS (libPgsPass.dylib) without requiring PAL/F*.
Verifies PassPlugin elision, single-entry boundary guards, HMAC-SHA256, TU SHA-256 + ABI flags,
-MMD -MF depfiles, -E mode, --version probes, pgs-cxx mixed C/C++, and multi-TU stats completeness.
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
PGS_VERIFY = str(REPO / "bin" / "pgs-verify")
sys.path.insert(0, str(REPO / "tools"))
from pgs_cli import (  # noqa: E402
    canonicalize_pp_flags,
    compute_tu_sha256 as cli_compute_tu_sha256,
    extract_abi_flags,
    extract_effective_std,
    extract_target_and_sysroot_flags,
    extract_verify_files_and_flags,
    extract_warning_flags,
    format_tu_mismatch_hint,
    sanitize_diagnostic_text,
    split_clang_flags,
    split_verify_argv,
    split_verify_cli_args,
    strip_linemarkers_for_analysis,
    strip_link_only_flags,
    strip_pp_only_flags,
)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def compute_tu_sha256(src_path: Path, abi_flags=None, pp_flags=None) -> str:
    triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
    pp = subprocess.run(
        [PGS_CC, "-E", "-fsanitize=address,undefined", *(pp_flags or []), *(abi_flags or []), str(src_path.resolve())],
        capture_output=True,
    )
    assert pp.returncode == 0, f"-E failed:\n{pp.stderr.decode('utf-8', errors='replace')}"
    return cli_compute_tu_sha256(triple, abi_flags or [], pp.stdout)


def check_v08(root):
    import copy
    import operator
    import pgs_cli as cli
    import pgs_verify as pv
    from unittest.mock import patch

    flags = ["-D", "-fsanitize=ignored", "-fsanitize=address", "-fno-sanitize=undefined"]
    assert cli.extract_sanitizer_pp_flags(flags) == flags[2:]
    assert cli.rewrite_iquote_for_pal(["-Ia", "-iquoteb", "-D", "-iquotec", "-iquote", "d"]) == (
        ["-I", "b", "-I", "d", "-Ia", "-D", "-iquotec"], True)
    params = {"x": {"is_signed": True}, "y": {"is_signed": True}}
    unsigned = {k: {"is_signed": False, "max_val": 255} for k in params}
    for op in ("<", "<=", "!=", ">", ">=", "=="):
        for expr in (f"x - y {op} 8", f"8 {pv.invert_op(op)} x - y"):
            assert (pv._offset_comparison(expr, unsigned) is None) == (op in ("<", "<=", "!="))
    for suffix in ("u", "U", "l", "L", "ULL"):
        assert pv._offset_comparison(f"x + 8{suffix} >= y", unsigned) is None
    operators = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
                 "==": operator.eq, "!=": operator.ne}
    mixed = {**unsigned, "y": {"is_signed": False, "max_val": 65535}}
    for expr in ("x + 8 == y", "y == x + 8", "8 + x == y"):
        assert pv._offset_comparison(expr, mixed) is None, expr
    for expr in ("y + 8 == x", "x == y + 8"):
        lhs, norm, rhs, delta = pv._offset_comparison(expr, mixed)
        for y in range(65536):
            # Equality determines the only possible 8-bit operand.
            x = y + delta if lhs == "x" else y - delta
            if 0 <= x <= 255:
                assert norm == "==" and (y + 8) % 65536 == x
    for op, compare in operators.items():
        for sign, arithmetic in (("+", operator.add), ("-", operator.sub)):
            for param in (False, True):
                binary, scalar = (f"x {sign} y", "8") if param else (f"x {sign} 8", "y")
                for swap in (False, True):
                    expr = f"{scalar} {op} {binary}" if swap else f"{binary} {op} {scalar}"
                    pred = pv._offset_comparison(expr, unsigned)
                    direction = pv.invert_op(op) if swap else op
                    allowed = ("<", "<=", "==") if sign == "+" else (">", ">=", "==")
                    assert bool(pred) == (direction in allowed and not (param and sign == "+")), expr
                    if not pred:
                        continue
                    lhs, norm, rhs, delta = pred
                    for x in range(256):
                        for y in range(256):
                            a, b = (x, y) if lhs == "x" else (y, x)
                            if operators[norm](a, b + delta):
                                wrapped = arithmetic(x, y if param else 8) % 256
                                assert operators[direction](wrapped, 8 if param else y), (expr, x, y)
        for x, y in ((0, 0), (8, 0), (-1, 7), (7, 1), (2**64 - 1, 2**64 - 1)):
            values = {"x": x, "y": y}
            for left, right, a, b in (("x", "y - 8", x, y - 8), ("x", "y + 8", x, y + 8),
                                       ("x - y", "8", x - y, 8), ("8 + x", "y", 8 + x, y)):
                for l, r, expect in ((left, right, compare(a, b)), (right, left, compare(b, a))):
                    lhs, norm, rhs, offset = pv._offset_comparison(f"{l} {op} {r}", params)
                    assert operators[norm](values[lhs], values[rhs] + offset) == expect
    assert pv._offset_comparison("i - 8 < n", {"i": unsigned["x"], "n": unsigned["y"]}) is None
    assert pv._offset_comparison("x + 8 >= y", unsigned) is None
    for literal in ("0x80000000", "UINT32_MAX", "UINT8_MAX", "020000000000", "0b1" + "0"*31):
        assert pv._offset_comparison(f"x - y < {literal}", params) is None
    assert not pv._is_supported_return_type("loop", {"loop": [{"type": {"qualType": "loop"}}]})
    assert not pv._is_supported_return_type("T", {"T": [{"type": {"qualType": x}} for x in ("int", "char")]})
    assert not pv._is_supported_return_type("int (*)(void)", {})
    inc = root / "project"
    inc.mkdir()
    (root / "examples").mkdir()
    (inc / "pal.h").write_text("""
#ifdef C2PULSE
#define __capture_args(...) __COUNTER__
#define _requires(x) __attribute__((annotate("pal-requires")))
#define _pure __attribute__((annotate("pal-pure")))
#define _out __attribute__((annotate("pal-out")))
#define _nullable __attribute__((annotate("pal-nullable")))
#define _array __attribute__((annotate("pal-array")))
#else
#define _requires(x)
#define _pure
#define _out
#define _nullable
#define _array
#endif
""")
    for prefix in ("-I", "-isystem", "-isystem-after", "-idirafter"):
        assert not cli.pal_include_flags(str(root), [prefix, str(inc)])
        assert not cli.pal_include_flags(str(root), [prefix + str(inc)])
    (root / "examples/pal.h").write_text("#define FALLBACK 1\n")
    other = root / "other"
    other.mkdir()
    for sources, flags in (([inc / "angle.c"], []), ([other / "angle.c"], ["-iquote", str(inc)]),
                           ([inc / "x.c", other / "y.c"], [])):
        for path in sources:
            path.write_text('#include "pal.h"\n' if path.name == "x.c" else
                            ('#include "pal.h"\n' if path.name == "y.c" else '#include <pal.h>\n') +
                            '#ifndef FALLBACK\n#error missing fallback\n#endif\n')
        check = run([pv.LLVM_CLANG, "-fsyntax-only", *flags, *cli.pal_include_flags(str(root), flags, sources),
                     *map(str, sources)])
        assert check.returncode == 0, check.stderr
    assert cli.pal_include_flags(str(root), ["-D", "-I" + str(inc)])
    (inc / "choice.h").write_text("#define VALUE 2\nenum Choice { PICK = 2 }; struct Layout { long x; };\n")
    (root / "choice.h").write_text("#define VALUE 1\nenum Choice { PICK = 1 }; struct Layout { int x; };\n")
    probe = root / "probe.c"
    def inspect(flags=()):
        with patch.object(pv, "run_pal_and_fstar", return_value=(True, "mock")):
            return pv.verify_file(probe, [*flags, "-I", str(inc)], root, False, use_cache=False)["functions"]

    probe.write_text("""#include "pal.h"
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
void narrow(uint32_t n, uint64_t m) _requires(n + 8 == m) {}
void reverse(uint32_t n, uint64_t m) _requires(m == n + 8) {}
void wide(uint64_t n, uint32_t m) _requires(n + 8 == m) {}
void same(size_t n, size_t m) _requires(n + 8 == m) {}
void limits(int n, unsigned u, int64_t i, ptrdiff_t p)
_requires(n >= INT_MIN && n <= INT_MAX && u <= UINT_MAX && i >= INT64_MIN && p >= PTRDIFF_MIN) {}
void sizes(size_t n) _requires(n <= SIZE_MAX) {}
#undef INT_MAX
#define ALIAS 2147483647
#define INT_MAX ALIAS
#undef ALIAS
#define ALIAS 5
void alias_limit(int n) _requires(n < INT_MAX) {}
#undef ALIAS
#define ALIAS 2147483647
""")
    checked = inspect()
    for name in ("narrow", "reverse"):
        assert checked[name]["status"] == "unverified" and checked[name]["reason"].startswith("untranslatable_requires:"), checked[name]
    for name in ("wide", "same", "limits"):
        assert checked[name]["status"] == "verified", checked[name]
    assert checked["sizes"]["status"] == "verified", checked["sizes"]
    assert pv._limit_matches({"UINT_MAX": "(__INT_MAX__ * 2U + 1U)", "__INT_MAX__": "2147483647"}, "UINT_MAX")
    for value in (None, "INT_MAX", "UNKNOWN", "2147483647 / 1", "2147483647 | 0"):
        assert not pv._limit_matches({"INT_MAX": "ALIAS", "ALIAS": value}, "INT_MAX")
    assert checked["alias_limit"]["reason"] == "redefined_std_int_limit:INT_MAX", checked["alias_limit"]

    tagged = "struct foo { char buf[32]; };"
    anonymous = "typedef struct { int x; } foo;"
    for first, second in ((tagged, anonymous), (anonymous, tagged)):
        probe.write_text(f'#include "pal.h"\n{first}\n{second}\nstruct foo big; foo small;\nvoid tagged(struct foo * _out p) {{}}\n')
        entry = inspect()["tagged"]
        assert entry["status"] == "verified" and entry["regions"][0]["elem_size"] == 32, entry

    probe.write_text("""#include "pal.h"
#if MODE
#define VALUE 1
#else
#define VALUE 2
#endif
int mode(int n) _requires(n > 0) { return VALUE; }
""")
    entry = inspect(["-DMODE=PALOW"])["mode"]
    assert entry["status"] == "unverified" and entry["reason"] == "palow_preprocessor_divergence", entry
    helper = "static inline int __pgs_helper(void) { return 1; }"
    target = "int target(int n) _requires(n > 0) { return n; }"
    expected = pv.extract_pp_function_bodies(target, {"target"}, True)
    for prefix in (helper, "extern int unrelated;", helper + "extern int unrelated;"):
        assert pv.extract_pp_function_bodies(prefix + target, {"target"}, True) == expected
    probe.write_text('#include "pal.h"\n#ifdef PALOW\n' + helper + '\n#else\n' +
                     helper.replace("1", "2") + '\n#endif\n' + target)
    assert inspect()["target"]["status"] == "verified"

    probe.write_text("""
#include "pal.h"
enum { FIRST, SECOND } direct(void) _pure { return FIRST; }
struct Buf { int *buf; };
void out_buf(struct Buf * _out s, unsigned n) _requires(s->buf._length >= n) { s->buf = 0; }
void chars(char n, char cap) _requires(n + 1 <= cap) {}
""" + "".join(f"void reject{i}(unsigned i, unsigned lo, unsigned cap, int n) _requires({expr}) {{}}\n"
              for i, expr in enumerate(("i - lo < 8", "i - lo <= 8", "i - lo != 8", "i - 1u < cap",
                                        "n < 8u", "8U > n", "i + 8u >= cap", "n < UINT8_MAX", "0x80000000 > n"))))
    assert inspect(["-funsigned-char"])["chars"]["scalar_preconds"][0]["signed"] is False
    checked = inspect(["-fno-signed-char"])
    assert checked["direct"]["status"] == "verified", checked
    assert checked["out_buf"]["reason"] == "out_struct_with_member_region:s", checked
    pred = checked["chars"]["scalar_preconds"][0]
    assert pred["op"] == "ule" and pred["signed"] is False
    for i in range(9):
        assert checked[f"reject{i}"]["reason"].startswith("untranslatable_requires:"), checked

    probe.write_text('#include "pal.h"\n#line 1 "generated.y"\nint generated(int n) _requires(n > 0) { return n; }\n')
    assert inspect()["generated"]["status"] == "verified"
    with patch.dict(os.environ, {"PAL_ROOT": str(root)}):
        result = run([PGS_CC, "-E", "--", str(inc / "angle.c")])
        assert result.returncode == 0, result.stderr
    probe.write_text('#include "pal.h"\n#include <stdbool.h>\nbool truth(int n) _requires(n > 0) { return n > 0; }\n')
    assert inspect(["-std=c23"])["truth"]["status"] == "verified"
    probe.write_text("""#include "pal.h"
#ifdef PALOW
#define ANSWER 2
#else
#define ANSWER 1
#endif
int branch(int n) _requires(n > 0) { return ANSWER; }
#undef INT_MAX
#define INT_MAX 5
int limited(int n) _requires(n < INT_MAX) { return n; }
""")
    checked = inspect()
    assert checked["branch"]["reason"] == "palow_preprocessor_divergence", checked
    assert checked["limited"]["reason"] == "redefined_std_int_limit:INT_MAX", checked
    for folder, threshold in ((inc, 1), (root, 8)):
        (folder / "threshold.h").write_text(
            f"static inline int threshold(int n) _requires(n >= {threshold}) {{ return n; }}\n")
    probe.write_text('#include "pal.h"\n#include <threshold.h>\nint call(int n) { return threshold(n); }\n')
    with patch.object(pv, "run_pal_and_fstar", return_value=(True, "mock")):
        entry = pv.verify_file(probe, ["-I", str(root), "-iquote", str(inc)], root, False,
                               verify_headers=[root], use_cache=False)
    assert entry["functions"]["threshold"]["reason"] == "iquote_preprocessor_divergence", entry

    for quote in (False, True):
        (inc / "size.h").write_text("#define RZ 8\n#define ATTR _nullable\n")
        (root / "size.h").write_text("#define RZ 1\n#define ATTR _out\n")
        probe.write_text('#include "pal.h"\n' + ('#include <size.h>\n' if quote else """
#if __has_feature(address_sanitizer)
#define RZ 8
#else
#define RZ 1
#endif
#define ATTR _out
""") + """
static const unsigned IDX = RZ;
struct S { char rz[RZ]; };
typedef char Bytes[RZ];
typedef struct { char buf[7]; char rz[RZ]; } T;
#if RZ == 8
enum __attribute__((packed)) E { SIZE_VALUE = 1 };
#else
enum E { SIZE_VALUE = 1 };
#endif
int anon(int *p) _requires(p._length >= 1) { return p[sizeof(T) - 1]; }
int tagged(int *p) _requires(p._length >= 1) { return p[sizeof(enum E)]; }
int idx(int *p) _requires(p._length >= 1) { return p[IDX]; }
int size(int *p) _requires(p._length >= 1) { return p[sizeof(struct S) - 1]; }
int alias(int *p) _requires(p._length >= 1) { return p[sizeof(Bytes) - 1]; }
void attr(int * ATTR p) { *p = 1; }
""")
        checked = inspect(["-I", str(root), "-iquote", str(inc)] if quote else [])
        for name in ("anon", "tagged", "idx", "size", "alias", "attr") if quote else ("anon", "tagged", "idx", "size", "alias"):
            assert checked[name]["status"] == "unverified", checked
            if quote:
                assert checked[name]["reason"] == "iquote_preprocessor_divergence", checked
            elif name != "alias":
                assert checked[name]["reason"] == "c2pulse_decl_divergence", checked
    header = inc / "pal.h"
    original = header.read_text()
    header.write_text(original.replace('"pal-requires"', '"pal-requires", __capture_args((x) && 0)'))
    probe.write_text('#include "pal.h"\nunsigned cached(unsigned n) _requires(n >= 8) { return n; }\n')
    assert inspect()["cached"]["reason"] == "tampered_pal_requires_macro"
    header.write_text(original.replace("__COUNTER__", "7"))
    assert inspect()["cached"]["reason"] == "tampered_pal_requires_macro"
    header.write_text(original)
    real_run = subprocess.run
    def fake_tools(cmd, **kwargs):
        if cmd[0] == pv.PAL_BIN and "--portable" in cmd:
            (Path(cmd[-1]) / "Func_cached.fst").write_text("module Func_cached")
        elif cmd[0] != pv.FSTAR_BIN or "--report_assumes" not in cmd:
            return real_run(cmd, **kwargs)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch.object(subprocess, "run", side_effect=fake_tools):
        for bound, detail in ((8, "verified"), (8, "cached"), (0, "verified")):
            probe.write_text(probe.read_text().replace(">= 8", f">= {bound}"))
            result = pv.verify_file(probe, ["-I", str(inc)], root, False, use_cache=True)
            assert result["functions"]["cached"]["verification_detail"] == detail, result
        header.write_text(original + "// changed header\n")
        result = pv.verify_file(probe, ["-I", str(inc)], root, False, use_cache=True)
        assert result["functions"]["cached"]["verification_detail"] == "verified", result

    def change_header(*args, **kwargs):
        header.write_text(original + "// another comment\n")
        return True, "mock"

    with patch.object(pv, "run_pal_and_fstar", side_effect=change_header):
        result = pv.verify_file(probe, ["-I", str(inc)], root, False, use_cache=False)
        assert result["functions"]["cached"]["reason"] == "tu_toctou_drift", result
    header.write_text(original)

    probe.write_text("int san(void) { return __has_feature(address_sanitizer); }\n")
    cert_path = root / "san.json"
    san = ["-I", str(inc), "-fno-sanitize=undefined"]
    result = run([PGS_VERIFY, "-o", str(cert_path), str(probe), "--", *san])
    assert result.returncode == 0, result.stderr
    snapshot = json.loads(cert_path.read_text())["files"][str(probe.resolve())]
    assert snapshot["san_flags"] == ["-fsanitize=address,undefined", "-fno-sanitize=undefined"]
    assert snapshot["tu_sha256"] == compute_tu_sha256(probe, pp_flags=san)
    result = run([PGS_CC, "--pgs-strict", f"--pgs-cert={cert_path}", *san, "-c", str(probe),
                  "-o", str(root / "san.o")])
    assert result.returncode == 0, result.stderr

    src = root / "contract.c"
    lengths = ["p._length - n >= 2", "2 <= p._length - n", "p._length - 2 >= n",
               "n < p._length - 1", "p._length == n + 2", "2 + n <= p._length",
               "p._length > 1 + n", "n + 2 <= p._length"]
    scalars = ["n <= cap - 8", "cap - n >= 8", "8 <= cap - n", "n + 8 <= cap",
               "8 + n <= cap", "cap - 8 >= n", "cap >= n + 8"]
    src.write_text("""
#include "pal.h"
#if __has_feature(address_sanitizer) || defined(__SANITIZE_ADDRESS__)
extern void __asan_poison_memory_region(const volatile void *, __SIZE_TYPE__);
void poison_block(void *p) { __asan_poison_memory_region(p, 8); }
#endif
#include <choice.h>
enum E { E0 };
typedef enum { A0 } Anon;
typedef unsigned Word;
typedef struct S { int x; } S;
typedef union U { int x; } U;
enum E named(unsigned n) _requires(n > 0) { return E0; }
Anon anon(unsigned n) _requires(n > 0) { return A0; }
Word word(unsigned n) _requires(n > 0) { return n; }
S bad_s(unsigned n) _requires(n > 0) { return (S){0}; }
U bad_u(unsigned n) _requires(n > 0) { return (U){0}; }
void output(int * _out p) { *p = 1; }
void optional(int * _out _nullable p) { if (p) *p = 1; }
void record(struct S * _out p) { p->x = 1; }
void unsupported(int *p __attribute__((annotate("pal-consumes")))) _requires(p._length >= 1) {}
void bad_const(const int * _out p) {}
void bad_scalar(int _out p) {}
void bad_signed(int *p, int n) _requires(p._length - n >= 2) {}
void bad_mix(int n, unsigned cap) _requires(n + 8 <= cap) {}
void bad_limit(int *p, unsigned n) _requires(p._length - n > 9223372036854775807) {}
int shadow_enum(unsigned n) _requires(n > 0) { return PICK; }
void shadow_layout(struct Layout * _out p) { p->x = 1; }
void zero(int *p, unsigned n) _requires(p._length - n >= 0) {}
int shadow(unsigned n) _requires(n > 0) { return VALUE; }
int feature(unsigned n) _requires(n > 0) {
#if __has_feature(address_sanitizer) || defined(__SANITIZE_ADDRESS__)
return 1;
#else
return 2;
#endif
}
""" + "".join(f"void len{i}(int * _out _array p, unsigned n) _requires({expr}) {{}}\n"
              for i, expr in enumerate(lengths)) +
        "".join(f"void cmp{i}(unsigned n, unsigned cap) _requires({expr}) {{}}\n"
                for i, expr in enumerate(scalars)))
    with patch.object(pv, "run_pal_and_fstar", return_value=(True, "mock")):
        entry = pv.verify_file(src, ["-I", str(root), "-iquote", str(inc)], root, False, use_cache=False)
    funcs = entry["functions"]
    for name in ("named", "anon", "word", "output"):
        assert funcs[name]["status"] == "verified", (name, funcs[name])
    assert funcs["output"]["regions"][0]["is_write"]
    assert funcs["optional"]["regions"][0]["allow_null"]
    assert funcs["record"]["regions"][0]["is_write"]
    assert funcs["unsupported"]["status"] == "unverified", funcs["unsupported"]
    guarded = root / "guarded.c"
    guarded.write_text("""
#include "pal.h"
#if 1
_requires(n > 0)
#endif
unsigned guarded(unsigned n) { return n; }
""")
    with patch.object(pv, "run_pal_and_fstar", return_value=(True, "mock")):
        rejected = pv.verify_file(guarded, ["-I", str(inc)], root, False, use_cache=False,
                                  use_pulse_equiv=True)["functions"]["guarded"]
    assert rejected["reason"] == "signature_preprocessor_conditional", rejected
    for name in ("bad_s", "bad_u", "bad_const", "bad_scalar", "bad_signed", "bad_mix", "bad_limit", "feature", "shadow"):
        assert funcs[name]["status"] == "unverified", (name, funcs[name])
    assert "iquote_preprocessor_divergence" in str(funcs["shadow"])
    assert "iquote_preprocessor_divergence" in str(funcs["shadow_enum"]), funcs["shadow_enum"]
    assert funcs["shadow_layout"]["status"] == "unverified", funcs["shadow_layout"]
    assert funcs["zero"]["regions"][0]["len_kind"] == "param"
    assert "out_annotation_on_const_ptr" in str(funcs["bad_const"])
    for i in range(len(lengths)):
        region = funcs[f"len{i}"]["regions"][0]
        assert (region["len_kind"], region["len_param"], region["len_const"]) == ("param_plus_const", 1, 2)
    for i in range(len(scalars)):
        pred = funcs[f"cmp{i}"]["scalar_preconds"][0]
        assert pred["rhs_kind"] == "param_offset" and not pred["signed"]
        for n, cap in ((0, 0), (0, 8), (3, 10), (3, 12)):
            args = (n, cap)
            a, b = args[pred["lhs_param"]], args[pred["rhs_param"]] + pred["rhs_offset"]
            assert {"ule": a <= b, "uge": a >= b}[pred["op"]] == (n <= cap - 8)

    cert = root / "offset.json"
    obj = root / "offset.o"
    cc = [PGS_CC, "--pgs-strict", f"--pgs-cert={cert}", "-I", str(root), "-iquote", str(inc),
          "-c", str(src), "-o", str(obj)]

    def compile_entry(file_entry):
        cert.write_text(json.dumps({"schema_version": 4, "files": {str(src.resolve()): file_entry}}))
        return run(cc)

    result = compile_entry(entry)
    assert result.returncode == 0, result.stderr
    assert "__asan_poison_memory_region" in run(["nm", "-u", str(obj)]).stdout
    assert entry["tu_sha256"] == compute_tu_sha256(src, pp_flags=entry["pp_flags"])
    for key, values in {
        "len_param": [None, -1, 2**32 + 1, 0, 2],
        "len_const": [None, -1, "2"],
        "rhs_param": [None, -1, 2**32, 2],
        "rhs_offset": [None, "8", -(2**63)],
        "signed": [None, 0, True],
        "lhs_param": [2**32],
        "op": ["unknown"],
    }.items():
        for value in values:
            changed = copy.deepcopy(entry)
            functions = changed["functions"]
            descriptor = (functions["len0"]["regions"] if key.startswith("len_")
                          else functions["cmp0"]["scalar_preconds"])[0]
            if value is None:
                descriptor.pop(key)
            else:
                descriptor[key] = value
            result = compile_entry(changed)
            assert result.returncode and ("malformed function certificate" in result.stderr
                                          or "certificate validation failed" in result.stderr), (key, value, result.stderr)
    auto = root / "auto.c"
    auto.write_text("""
#if __has_feature(address_sanitizer) || defined(__SANITIZE_ADDRESS__)
extern void __asan_unpoison_memory_region(const volatile void *, __SIZE_TYPE__);
void restore(void *p) { __asan_unpoison_memory_region(p, 8); }
#endif
int ubsan(void) { return __has_feature(undefined_behavior_sanitizer); }
""")
    result = run([PGS_CC, "--pgs-auto-verify", "--pgs-strict", "-fsanitize=address,undefined",
                  "-fno-sanitize=undefined", "-c", str(auto), "-o", str(obj)])
    assert result.returncode == 0, result.stderr
    assert "__asan_unpoison_memory_region" in run(["nm", "-u", str(obj)]).stdout
    print("[PASS] sanitizer snapshot, shadowing, offset normalization and malformed certificates")


def main() -> int:
    # 1. Probe flags (--version, -dumpmachine)
    r_ver = run([PGS_CC, "--version"])
    assert r_ver.returncode == 0 and "clang" in r_ver.stdout.lower(), r_ver.stderr
    r_mac = run([PGS_CC, "-dumpmachine"])
    assert r_mac.returncode == 0 and len(r_mac.stdout.strip()) > 0
    print("[PASS] compiler probe flags (--version, -dumpmachine)")

    with tempfile.TemporaryDirectory(prefix="pgs_ci_") as td:
        td_path = Path(td)
        check_v08(td_path)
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
            "schema_version": 4,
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
        assert st["expected_tus"] == 1 and st["reported_tus"] == 1 and st["complete"] is True, st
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
                    "schema_version": 4,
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
                "schema_version": 4,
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
                "schema_version": 4,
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
        old_cert.write_text(cert_txt.replace('"schema_version": 4', '"schema_version": 2'), encoding="utf-8")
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
                "schema_version": 4,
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
                "schema_version": 4,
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
        assert split_clang_flags(["-fno-signed-char"])[2] == ["-fno-signed-char"]
        assert compute_tu_sha256(abi_c, ["-fno-signed-char"]) != compute_tu_sha256(abi_c)
        assert run([PGS_CC, f"--pgs-cert={abi_cert}", "--pgs-strict", "-fno-signed-char",
                    "-c", str(abi_c), "-o", str(werr_dir / "abi_no.o")]).returncode != 0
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
                "schema_version": 4,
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

        # 11. pgs-verify compiler flag passthrough (-- <cc-flags>, -std=..., --std <val>, -target)
        #     and TU SHA-256 mismatch diagnostic hints (O21, O22)
        vf_dir = td_path / "verify_flags"
        vf_inc = vf_dir / "inc"
        vf_inc.mkdir(parents=True)
        (vf_inc / "probe.h").write_text("#define PROBE_HDR_VAL 7\n", encoding="utf-8")
        vf_c = vf_dir / "std_probe.c"
        vf_c.write_text(
            '#include "probe.h"\n'
            "int std_probe_fn(int x) {\n"
            "#ifdef __STRICT_ANSI__\n"
            "    int base = 100;\n"
            "#else\n"
            "    int base = 200;\n"
            "#endif\n"
            "#ifdef PGS_EXTRA_FLAG\n"
            "    base += 1;\n"
            "#endif\n"
            "    return x + base + PROBE_HDR_VAL;\n"
            "}\n",
            encoding="utf-8",
        )

        # 11a. -- <cc-flags> passthrough with value-taking flags (-o, -target, -Xclang, -L) and --std c11
        triple = run([PGS_CC, "-dumpmachine"]).stdout.strip()
        cert_dd = vf_dir / "cert_dd.json"
        r_vdd = run([
            PGS_VERIFY, "-o", str(cert_dd), str(vf_c), "--",
            "--std", "c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-o", "ignored_out.o",
            "-target", triple, "-I", str(vf_inc),
        ])
        assert r_vdd.returncode == 0, f"pgs-verify -- passthrough failed:\n{r_vdd.stderr}"
        dd_data = json.loads(cert_dd.read_text(encoding="utf-8"))
        dd_entry = dd_data["files"][str(vf_c.resolve())]
        assert "pp_flags" in dd_entry and "abi_flags" in dd_entry, (
            f"Expected pp_flags and abi_flags recorded in cert entry: {dd_entry}"
        )
        r_cdd = run([
            PGS_CC, f"--pgs-cert={cert_dd}", "--pgs-strict",
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{vf_inc}", "-c", str(vf_c), "-o", str(vf_dir / "std_probe_dd.o"),
        ])
        assert r_cdd.returncode == 0 and "TU SHA-256 mismatch" not in r_cdd.stderr, (
            f"pgs-cc strict compile failed after pgs-verify -- passthrough:\n{r_cdd.stderr}"
        )

        # 11b. PICT 2-way matrix (16 rows from models/pgs_verify_flags.pict + seed)
        vf_pict_rows = [
            ("None", "Default", "None", "Warn"),
            ("None", "C11", "None", "Warn"),
            ("None", "C11", "None", "Strict"),
            ("DirectStd", "C11", "IncludeFormOnly", "Strict"),
            ("PassthroughCflags", "C11", "IncludeFormOnly", "Strict"),
            ("DirectStd", "Default", "None", "Warn"),
            ("PassthroughCflags", "C11", "DefineDiff", "Strict"),
            ("PassthroughCflags", "C11", "AbiDiff", "Strict"),
            ("None", "Gnu11", "DefineDiff", "Warn"),
            ("DirectStd", "Default", "DefineDiff", "Strict"),
            ("PassthroughCflags", "Default", "AbiDiff", "Warn"),
            ("None", "Gnu11", "AbiDiff", "Strict"),
            ("None", "Default", "IncludeFormOnly", "Warn"),
            ("DirectStd", "Gnu11", "AbiDiff", "Warn"),
            ("PassthroughCflags", "Gnu11", "IncludeFormOnly", "Warn"),
            ("PassthroughCflags", "Gnu11", "None", "Strict"),
        ]
        vf_pict_tsv = REPO / "build" / "pict" / "pgs_verify_flags.tsv"
        if vf_pict_tsv.exists():
            vf_lines = [
                tuple(ln.strip().split("\t"))
                for ln in vf_pict_tsv.read_text(encoding="utf-8").splitlines()[1:]
                if ln.strip()
            ]
            assert vf_lines == vf_pict_rows, "Embedded PICT rows drifted from build/pict/pgs_verify_flags.tsv"

        std_map = {"Default": [], "C11": ["-std=c11"], "Gnu11": ["-std=gnu11"]}
        for idx, (vmode, cstd, ediff, smode) in enumerate(vf_pict_rows):
            cert_i = vf_dir / f"vf_pict_{idx}.json"
            v_cmd = [PGS_VERIFY, "-o", str(cert_i)]
            v_inc = ["-I", str(vf_inc)] if ediff == "IncludeFormOnly" else [f"-I{vf_inc}"]
            if vmode == "None":
                v_cmd += [*v_inc, str(vf_c)]
                cert_std_effective = "Default"
            elif vmode == "DirectStd":
                # For CompileStd=Default, intentionally verify with -std=c11 to exercise cert=-std=c11 vs compile=<default>
                v_std = ["-std=c11"] if cstd == "Default" else std_map[cstd]
                v_cmd += [*v_std, *v_inc, str(vf_c)]
                cert_std_effective = "C11" if cstd == "Default" else cstd
            else:
                v_std = std_map[cstd]
                v_cmd += [str(vf_c), "--", *v_std, "-O2", "-Wall", "-Wextra", "-Werror", *v_inc]
                cert_std_effective = cstd

            rv = run(v_cmd)
            assert rv.returncode == 0, f"vf PICT case {idx} pgs-verify failed:\n{rv.stderr}"

            c_cmd = [PGS_CC, f"--pgs-cert={cert_i}"]
            if smode == "Strict":
                c_cmd.append("--pgs-strict")
            c_cmd += [*std_map[cstd], "-O2", "-Wall", "-Wextra", "-Werror", f"-I{vf_inc}"]
            if ediff == "DefineDiff":
                c_cmd.append("-DPGS_EXTRA_FLAG=1")
            elif ediff == "AbiDiff":
                c_cmd.append("-funsigned-char")
            c_cmd += ["-c", str(vf_c), "-o", str(vf_dir / f"vf_pict_{idx}.o")]
            rc = run(c_cmd)

            std_differs = (cert_std_effective == "C11") != (cstd == "C11")
            expect_mismatch = std_differs or ediff in ("DefineDiff", "AbiDiff")
            if not expect_mismatch:
                assert rc.returncode == 0 and "TU SHA-256 mismatch" not in rc.stderr, (
                    f"vf PICT case {idx} ({vmode},{cstd},{ediff},{smode}) unexpected mismatch:\n{rc.stderr}"
                )
            else:
                if smode == "Strict":
                    assert rc.returncode != 0, (
                        f"vf PICT case {idx} ({vmode},{cstd},{ediff},{smode}) expected strict failure"
                    )
                else:
                    assert rc.returncode == 0 and "PGS warning" in rc.stderr, (
                        f"vf PICT case {idx} ({vmode},{cstd},{ediff},{smode}) expected warning:\n{rc.stderr}"
                    )
                assert "TU SHA-256 mismatch" in rc.stderr and "hint:" in rc.stderr, (
                    f"vf PICT case {idx} missing hint in stderr:\n{rc.stderr}"
                )
                if std_differs:
                    assert "language standard differs" in rc.stderr, (
                        f"vf PICT case {idx} missing language standard hint:\n{rc.stderr}"
                    )
                if ediff == "DefineDiff":
                    assert "preprocessor flags differ" in rc.stderr and "-DPGS_EXTRA_FLAG=1" in rc.stderr, (
                        f"vf PICT case {idx} missing preprocessor flag hint:\n{rc.stderr}"
                    )
                if ediff == "AbiDiff":
                    assert "ABI flags differ" in rc.stderr and "-funsigned-char" in rc.stderr, (
                        f"vf PICT case {idx} missing ABI flag hint:\n{rc.stderr}"
                    )

        # 11c. Matching flags but modified header -> hint reports recorded flags match + source/header change
        (vf_inc / "probe.h").write_text("#define PROBE_HDR_VAL 8\n", encoding="utf-8")
        r_hdr_diff = run([
            PGS_CC, f"--pgs-cert={cert_dd}", "--pgs-strict",
            "-std=c11", "-O2", f"-I{vf_inc}", "-c", str(vf_c), "-o", str(vf_dir / "hdr_diff.o"),
        ])
        assert r_hdr_diff.returncode != 0 and "TU SHA-256 mismatch" in r_hdr_diff.stderr
        assert "recorded flags match" in r_hdr_diff.stderr and "source/header" in r_hdr_diff.stderr, (
            f"Expected source/header change hint, got:\n{r_hdr_diff.stderr}"
        )
        (vf_inc / "probe.h").write_text("#define PROBE_HDR_VAL 7\n", encoding="utf-8")

        # 11d. Legacy v3 cert without pp_flags/abi_flags still emits actionable -std=c11 hint
        legacy_cert = vf_dir / "legacy_v3.json"
        legacy_data = json.loads(cert_dd.read_text(encoding="utf-8"))
        legacy_entry = legacy_data["files"][str(vf_c.resolve())]
        legacy_entry.pop("pp_flags", None)
        legacy_entry.pop("abi_flags", None)
        legacy_entry["tu_sha256"] = "0" * 64
        legacy_cert.write_text(json.dumps(legacy_data), encoding="utf-8")
        r_legacy = run([
            PGS_CC, f"--pgs-cert={legacy_cert}", "--pgs-strict",
            "-std=c11", f"-I{vf_inc}", "-c", str(vf_c), "-o", str(vf_dir / "legacy.o"),
        ])
        assert r_legacy.returncode != 0 and "hint:" in r_legacy.stderr and "-std=c11" in r_legacy.stderr, (
            f"Expected legacy fallback -std=c11 hint, got:\n{r_legacy.stderr}"
        )

        # 11e. Unit edge-case checks for pgs_cli helpers & diagnostic sanitization
        assert split_verify_argv(["-o", "c.json", "a.c", "--", "-std=c11", "-o", "x.o"]) == (
            ["-o", "c.json", "a.c"],
            ["-std=c11", "-o", "x.o"],
        )
        assert split_verify_argv(["-o", "c.json", "a.c"]) == (["-o", "c.json", "a.c"], [])
        v_opts, v_files, v_flags = split_verify_cli_args(
            ["-o", "c.json", "-Xlinker", "-v", str(vf_c)]
        )
        assert v_opts == ["-o", "c.json"] and v_files == [str(vf_c)] and v_flags == ["-Xlinker", "-v"]
        assert extract_abi_flags(["-I", "-m32", "-funsigned-char"]) == ["-funsigned-char"]
        ef_files, ef_flags = extract_verify_files_and_flags(
            ["-I", "inc", "-target", "x86_64-linux-gnu", "a.c", "-isysroot", "/sdk"],
            ["-std=c11", "-o", "ignored.o", "not_a_file_token"],
        )
        assert ef_files == ["a.c"]
        assert "-target" in ef_flags and "-std=c11" in ef_flags
        t_fl, sysr = extract_target_and_sysroot_flags(
            ["-I", "-target", "-I", "--target=bogus", "-target", "arm64-apple-darwin", "-arch", "x86_64", "-isysroot/sdk/joined", "--target=x86_64-linux-gnu"]
        )
        assert t_fl == ["-target", "arm64-apple-darwin", "-arch", "x86_64", "--target=x86_64-linux-gnu"]
        assert sysr == "/sdk/joined"
        for missing_flag in (["-target"], ["-arch"], ["-isysroot"]):
            try:
                extract_target_and_sysroot_flags(missing_flag)
                raise AssertionError(f"Expected ValueError for {missing_flag}")
            except ValueError:
                pass
        # Missing operand before `--` must NOT steal flag after `--`
        try:
            split_verify_cli_args(["-o", "c.json", "a.c", "-isysroot", "--", "-Werror"])
            raise AssertionError("Expected ValueError for missing -isysroot operand before --")
        except ValueError:
            pass
        assert extract_effective_std(["-std=c99", "--std", "c11"]) == "-std=c11"
        assert extract_effective_std(["--std=gnu17"]) == "-std=gnu17"
        assert extract_effective_std(["-I", "--std"]) is None
        assert canonicalize_pp_flags(["-I", "dir", "-D", "X=1", "--std", "c11"]) == ["-Idir", "-DX=1", "-std=c11"]
        assert canonicalize_pp_flags(["-I", "dir", "-std=c11"], exclude_std=True) == ["-Idir"]
        assert strip_pp_only_flags(["--std", "c11", "-I", "inc", "-O2"]) == ["--std", "c11", "-O2"]
        assert "\n" not in sanitize_diagnostic_text("line1\n\x1b[31mred\r\tline2")
        assert sanitize_diagnostic_text("bad\ud800surrogate").encode("utf-8") == b"bad surrogate"
        assert len(sanitize_diagnostic_text("a" * 500, max_len=40)) == 40
        hint_triple = format_tu_mismatch_hint(
            {"target_triple": "x86_64-unknown-linux-gnu", "pp_flags": [], "abi_flags": []},
            "arm64-apple-darwin",
            [],
            [],
        )
        assert "target triple differs" in hint_triple
        hint_sdk = format_tu_mismatch_hint(
            {"target_triple": "arm64-apple-darwin", "isysroot": "/sdk/a", "pp_flags": [], "abi_flags": []},
            "arm64-apple-darwin",
            [],
            [],
            actual_isysroot="/sdk/b",
        )
        assert "SDK/isysroot differs" in hint_sdk

        # 11f. Legacy `pgs-verify -o cert.json -- source.c`, `-ocert.json`, `--key-f=key`,
        #      `pgs-cc --std c11`, missing-value errors, std_preprocessor_divergence, and lone-surrogate resilience
        cert_leg_dd = vf_dir / "cert_legacy_dd.json"
        r_leg_dd = run([PGS_VERIFY, "-o", str(cert_leg_dd), f"-I{vf_inc}", "--", str(vf_c)])
        assert r_leg_dd.returncode == 0, f"Legacy `-- source.c` failed:\n{r_leg_dd.stderr}"
        # Joined -o<path> and argparse prefix abbreviation --key-f=<key> must sign the certificate
        vf_key = vf_dir / "vf.key"
        vf_key.write_text("pgs-test-hmac-secret\n", encoding="utf-8")
        cert_joined_o = vf_dir / "cert_joined_o.json"
        r_jo = run([PGS_VERIFY, f"-o{cert_joined_o}", f"--key-f={vf_key}", f"-I{vf_inc}", str(vf_c)])
        assert r_jo.returncode == 0 and cert_joined_o.exists() and Path(str(cert_joined_o) + ".sig").exists(), (
            f"Joined -o / --key-f= failed:\n{r_jo.stderr}"
        )
        # __STRICT_ANSI__ divergence under -std=c11 must be flagged as std_preprocessor_divergence
        assert dd_entry["functions"]["std_probe_fn"]["status"] == "unverified"
        assert dd_entry["functions"]["std_probe_fn"]["reason"] == "std_preprocessor_divergence", (
            f"Expected std_preprocessor_divergence, got: {dd_entry['functions']['std_probe_fn']}"
        )
        r_std_sep = run([
            PGS_CC, f"--pgs-cert={cert_dd}", "--pgs-strict",
            "--std", "c11", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{vf_inc}", "-c", str(vf_c), "-o", str(vf_dir / "std_sep.o"),
        ])
        assert r_std_sep.returncode == 0 and "TU SHA-256 mismatch" not in r_std_sep.stderr, (
            f"pgs-cc --std c11 failed:\n{r_std_sep.stderr}"
        )
        assert run([PGS_VERIFY, "-o", str(vf_dir / "bad_t.json"), str(vf_c), "--", "-target"]).returncode != 0
        assert run([PGS_VERIFY, "-o", str(vf_dir / "bad_s.json"), str(vf_c), "-isysroot", "--", "-Werror"]).returncode != 0
        for missing_after_dd in ("-I", "--std", "-include", "-o"):
            assert run([PGS_VERIFY, "-o", str(vf_dir / "bad_dd.json"), str(vf_c), "--", missing_after_dd]).returncode != 0, (
                f"Expected missing argument error for -- {missing_after_dd}"
            )
        assert run([PGS_CC, "-isysroot"]).returncode != 0
        assert run([PGS_CC, "-arch"]).returncode != 0

        # Short combined flags `-vv` and `-vo<path>` remain compatible with argparse
        cert_vo = vf_dir / "cert_vo.json"
        r_vo = run([PGS_VERIFY, "-vv", f"-vo{cert_vo}", f"-I{vf_inc}", str(vf_c)])
        assert r_vo.returncode == 0 and cert_vo.exists() and "[pgs-verify]" in r_vo.stderr, (
            f"-vv -vo<path> failed:\n{r_vo.stderr}"
        )

        # UTF-8 multi-byte boundary truncation in PgsPass sanitizeDiagnosticHint
        plugin_ext = "dylib" if sys.platform == "darwin" else "so"
        plugin_path = str(REPO / "build" / f"libPgsPass.{plugin_ext}")
        utf8_hint = "あ" * 200  # 600 bytes > 512 byte cap
        utf8_env = dict(os.environ)
        utf8_env["PGS_CERT"] = str(cert_dd)
        utf8_env["PGS_SOURCE_FILE"] = str(vf_c.resolve())
        utf8_env["PGS_TU_SHA256"] = "0" * 64
        utf8_env["PGS_TU_MISMATCH_HINT"] = utf8_hint
        r_utf8 = subprocess.run(
            [os.environ.get("PGS_CLANG", "clang"), *( ["-isysroot", run(["xcrun", "--show-sdk-path"]).stdout.strip()] if sys.platform == "darwin" else [] ),
             "-fsanitize=address,undefined", f"-fpass-plugin={plugin_path}", f"-I{vf_inc}",
             "-c", str(vf_c), "-o", str(vf_dir / "utf8_hint.o")],
            capture_output=True,
            env=utf8_env,
        )
        decoded_err = r_utf8.stderr.decode("utf-8", errors="strict")
        assert "TU SHA-256 mismatch" in decoded_err and "..." in decoded_err, decoded_err

        surr_cert = vf_dir / "surrogate_cert.json"
        surr_cert.write_text(
            '{"schema_version": 4, "verifier": "test", "files": {'
            f'"{vf_c.resolve()}": {{"sha256": "{hashlib.sha256(vf_c.read_bytes()).hexdigest()}", '
            '"tu_sha256": "' + ("0" * 64) + '", '
            '"pp_flags": ["-DBAD=\\ud800"], "abi_flags": [], "functions": {}}}}',
            encoding="utf-8",
        )
        r_surr = run([
            PGS_CC, f"--pgs-cert={surr_cert}", "-std=c11", f"-I{vf_inc}",
            "-c", str(vf_c), "-o", str(vf_dir / "surr.o"),
        ])
        assert r_surr.returncode == 0 and "PGS warning" in r_surr.stderr and "TU SHA-256 mismatch" in r_surr.stderr, (
            f"Warning mode must survive lone surrogate in cert metadata:\n{r_surr.stderr}"
        )

        print(f"[PASS] pgs-verify flag passthrough, PICT matrix ({len(vf_pict_rows)} cases), and TU SHA-256 mismatch hints verified")

        # 12. P1 regression (O23): aggregate_stats completeness, stale-output overwrite, and stderr diagnostics
        import contextlib
        import io
        from pgs_cc import aggregate_stats

        st_pict_rows = [
            ("Two", "AllOk", "Absent", "Warn"),
            ("Two", "PartialMissing", "Absent", "Warn"),
            ("Two", "AllMissing", "Stale", "Warn"),
            ("Two", "PartialMissing", "Stale", "Strict"),
            ("Two", "AllCorrupt", "Stale", "Strict"),
            ("One", "AllOk", "Stale", "Strict"),
            ("One", "AllMissing", "Stale", "Warn"),
            ("Two", "PartialCorrupt", "Stale", "Warn"),
            ("One", "AllMissing", "Absent", "Strict"),
            ("One", "AllCorrupt", "Absent", "Warn"),
            ("Two", "PartialCorrupt", "Absent", "Strict"),
        ]
        st_pict_tsv = REPO / "build" / "pict" / "pgs_stats_agg.tsv"
        if st_pict_tsv.exists():
            st_lines = [
                tuple(ln.strip().split("\t"))
                for ln in st_pict_tsv.read_text(encoding="utf-8").splitlines()[1:]
                if ln.strip()
            ]
            assert st_lines == st_pict_rows, "Embedded PICT rows drifted from build/pict/pgs_stats_agg.tsv"

        def _make_tu_stats(source_file: str, verified_functions: int) -> dict:
            return {
                "source_file": source_file,
                "verified_functions": verified_functions,
                "unverified_functions": 0,
                "asan_elided_functions": verified_functions,
                "ubsan_checks_removed": 0,
                "ubsan_checks_kept": 0,
                "boundary_region_checks": 0,
                "boundary_disjoint_checks": 0,
                "boundary_scalar_checks": 0,
                "internal_direct_calls": 0,
            }

        st_dir = td_path / "stats_agg"
        st_dir.mkdir()
        for idx, (tu_cnt, rep_state, prior_out, smode) in enumerate(st_pict_rows):
            cdir = st_dir / f"case_{idx}"
            cdir.mkdir()
            out_file = cdir / "audit.json"
            if prior_out == "Stale":
                out_file.write_text(
                    json.dumps({"verified_functions": 91, "complete": True, "expected_tus": 1, "reported_tus": 1}) + "\n",
                    encoding="utf-8",
                )
            p1 = cdir / "tu0.json"
            p2 = cdir / "tu1.json"
            paths = [p1] if tu_cnt == "One" else [p1, p2]
            if rep_state == "AllOk":
                p1.write_text(json.dumps(_make_tu_stats("a.c", 5)), encoding="utf-8")
                if tu_cnt == "Two":
                    p2.write_text(json.dumps(_make_tu_stats("b.c", 4)), encoding="utf-8")
            elif rep_state == "PartialMissing":
                p1.write_text(json.dumps(_make_tu_stats("a.c", 5)), encoding="utf-8")
            elif rep_state == "PartialCorrupt":
                p1.write_text(json.dumps(_make_tu_stats("a.c", 5)), encoding="utf-8")
                p2.write_text("{not-valid-json", encoding="utf-8")
            elif rep_state == "AllCorrupt":
                p1.write_text("[1, 2, 3]", encoding="utf-8")
                if tu_cnt == "Two":
                    bad_bool = _make_tu_stats("b.c", 4)
                    bad_bool["verified_functions"] = True
                    p2.write_text(json.dumps(bad_bool), encoding="utf-8")

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                ok = aggregate_stats(paths, str(out_file), strict=(smode == "Strict"))
            err_txt = err_buf.getvalue()
            assert out_file.exists(), f"stats PICT row {idx} did not write output file"
            data = json.loads(out_file.read_text(encoding="utf-8"))

            exp_tus = 1 if tu_cnt == "One" else 2
            assert data["expected_tus"] == exp_tus, (idx, data)
            if rep_state == "AllOk":
                assert ok is True and data["complete"] is True and data["reported_tus"] == exp_tus
                assert data["verified_functions"] == (5 if tu_cnt == "One" else 9)
                assert err_txt == "", f"Unexpected stderr on AllOk: {err_txt}"
            elif rep_state in ("PartialMissing", "PartialCorrupt"):
                assert ok is False and data["complete"] is False and data["reported_tus"] == 1
                assert data["verified_functions"] == 5
                expected_prefix = "PGS strict error:" if smode == "Strict" else "PGS warning:"
                assert expected_prefix in err_txt and "reported 1/2 TUs" in err_txt, err_txt
            else:
                assert ok is False and data["complete"] is False and data["reported_tus"] == 0
                assert data["verified_functions"] == 0, f"Stale value leaked on {rep_state}: {data}"
                assert data["files"] == []
                expected_prefix = "PGS strict error:" if smode == "Strict" else "PGS warning:"
                assert expected_prefix in err_txt and f"reported 0/{exp_tus} TUs" in err_txt, err_txt

        # Malformed per-TU objects ({}, missing counter, negative, float, string, 1e999) must be rejected
        malformed_payloads = [
            ("empty_obj", "{}"),
            ("missing_counter", json.dumps({"source_file": "a.c", "verified_functions": 5})),
            ("negative", json.dumps({**_make_tu_stats("a.c", 5), "verified_functions": -1})),
            ("float", json.dumps({**_make_tu_stats("a.c", 5), "verified_functions": 1.5})),
            ("num_string", json.dumps({**_make_tu_stats("a.c", 5), "verified_functions": "5"})),
            ("overflow_float", '{"source_file":"a.c","verified_functions":1e999,"unverified_functions":0,"asan_elided_functions":0,"ubsan_checks_removed":0,"ubsan_checks_kept":0,"boundary_region_checks":0,"boundary_disjoint_checks":0,"boundary_scalar_checks":0,"internal_direct_calls":0}'),
        ]
        for label, payload in malformed_payloads:
            mp = st_dir / f"mal_{label}.json"
            mo = st_dir / f"mal_{label}_out.json"
            mp.write_text(payload, encoding="utf-8")
            mo.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
            eb = io.StringIO()
            with contextlib.redirect_stderr(eb):
                mok = aggregate_stats([mp], str(mo), strict=True)
            md = json.loads(mo.read_text(encoding="utf-8"))
            assert mok is False and md["complete"] is False and md["reported_tus"] == 0 and md["verified_functions"] == 0, (label, md)
            assert "PGS strict error:" in eb.getvalue(), (label, eb.getvalue())

        # End-to-end: single-TU compile-only (-c) with --pgs-stats <path> and 0-certified-TU overwrite of stale file
        single_stats = st_dir / "single_compile.json"
        single_stats.write_text(json.dumps({"verified_functions": 91}) + "\n", encoding="utf-8")
        r_sc = run([
            PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict",
            "--pgs-stats", str(single_stats), "-O2", "-c", str(kern_c), "-o", str(st_dir / "k.o"),
        ])
        assert r_sc.returncode == 0, f"single-TU --pgs-stats failed:\n{r_sc.stderr}"
        sc_data = json.loads(single_stats.read_text(encoding="utf-8"))
        assert sc_data["expected_tus"] == 1 and sc_data["reported_tus"] == 1 and sc_data["complete"] is True
        assert sc_data["verified_functions"] == 3, sc_data

        zero_tu_stats = st_dir / "zero_tu.json"
        zero_tu_stats.write_text(json.dumps({"verified_functions": 91}) + "\n", encoding="utf-8")
        r_zt = run([
            PGS_CC, f"--pgs-cert={cert_path}", f"--pgs-stats={zero_tu_stats}",
            "-O2", str(drv_c), str(st_dir / "k.o"), "-o", str(st_dir / "zero_tu_app"),
        ])
        assert r_zt.returncode == 0, f"0-certified-TU compile+link failed:\n{r_zt.stderr}"
        zt_data = json.loads(zero_tu_stats.read_text(encoding="utf-8"))
        assert zt_data["expected_tus"] == 0 and zt_data["reported_tus"] == 0 and zt_data["complete"] is True
        assert zt_data["verified_functions"] == 0, zt_data

        # Object-only link with --pgs-strict and --pgs-stats must succeed with expected_tus=0 and overwrite stale file
        r_drv_o = run([PGS_CC, "-O2", "-c", str(drv_c), "-o", str(st_dir / "drv.o")])
        assert r_drv_o.returncode == 0, r_drv_o.stderr
        obj_link_stats = st_dir / "obj_link.json"
        obj_link_stats.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
        r_ol = run([
            PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict", f"--pgs-stats={obj_link_stats}",
            str(st_dir / "k.o"), str(st_dir / "drv.o"), "-o", str(st_dir / "obj_link_app"),
        ])
        assert r_ol.returncode == 0, f"object-only strict link failed:\n{r_ol.stderr}"
        ol_data = json.loads(obj_link_stats.read_text(encoding="utf-8"))
        assert ol_data["expected_tus"] == 0 and ol_data["reported_tus"] == 0 and ol_data["complete"] is True and ol_data["verified_functions"] == 0, ol_data

        # Compile without cert must overwrite stale stats file
        nocert_stats = st_dir / "nocert.json"
        nocert_stats.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
        r_nc = run([PGS_CC, f"--pgs-stats={nocert_stats}", "-O2", "-c", str(kern_c), "-o", str(st_dir / "nc.o")])
        assert r_nc.returncode == 0, r_nc.stderr
        nc_data = json.loads(nocert_stats.read_text(encoding="utf-8"))
        assert nc_data["expected_tus"] == 0 and nc_data["reported_tus"] == 0 and nc_data["complete"] is True and nc_data["verified_functions"] == 0, nc_data

        # Compile failure must overwrite stale stats file with complete=False
        fail_c = st_dir / "syntax_fail.c"
        fail_c.write_text("int broken_fn(void) { return undeclared_sym(); }\n", encoding="utf-8")
        fail_stats = st_dir / "fail_stats.json"
        fail_stats.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
        r_fl = run([PGS_CC, f"--pgs-cert={cert_path}", f"--pgs-stats={fail_stats}", "-c", str(fail_c), "-o", str(st_dir / "fail.o")])
        assert r_fl.returncode != 0
        fl_data = json.loads(fail_stats.read_text(encoding="utf-8"))
        assert fl_data["complete"] is False and fl_data["verified_functions"] == 0, fl_data

        # Missing argument for --pgs-stats before another flag (-c, -o, --pgs-strict) or empty --pgs-stats= must error
        for bad_args in (
            ["--pgs-stats", "--pgs-strict", "-c", str(kern_c)],
            ["--pgs-stats", "-c", str(kern_c)],
            ["--pgs-stats", "-o", str(st_dir / "ms.o"), "-c", str(kern_c)],
            ["--pgs-stats=", "-c", str(kern_c)],
        ):
            r_ms = run([PGS_CC, *bad_args])
            assert r_ms.returncode != 0 and "--pgs-stats" in r_ms.stderr, (bad_args, r_ms.stderr)

        # Early failure (HMAC mismatch in strict mode) must overwrite stale stats with complete=False
        hmac_fail_stats = st_dir / "hmac_fail.json"
        hmac_fail_stats.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
        bad_key = st_dir / "wrong.key"
        bad_key.write_text("wrong-key\n", encoding="utf-8")
        r_hf = run([
            PGS_CC, f"--pgs-cert={cert_path}", f"--pgs-key-file={bad_key}",
            "--pgs-strict", f"--pgs-stats={hmac_fail_stats}", "-c", str(kern_c), "-o", str(st_dir / "hf.o"),
        ])
        assert r_hf.returncode != 0
        hf_data = json.loads(hmac_fail_stats.read_text(encoding="utf-8"))
        assert hf_data["complete"] is False and hf_data["verified_functions"] == 0, hf_data

        # Link failure after successful TU compilation must record complete=False (not leave complete=True)
        link_fail_c = st_dir / "undef_caller.c"
        link_fail_c.write_text("extern void nonexistent_symbol_xyz(void); int main(void) { nonexistent_symbol_xyz(); return 0; }\n", encoding="utf-8")
        link_fail_stats = st_dir / "link_fail.json"
        link_fail_stats.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
        r_lf = run([
            PGS_CC, f"--pgs-cert={cert_path}", f"--pgs-stats={link_fail_stats}",
            "-O2", str(kern_c), str(link_fail_c), "-o", str(st_dir / "lf_app"),
        ])
        assert r_lf.returncode != 0
        lf_data = json.loads(link_fail_stats.read_text(encoding="utf-8"))
        assert lf_data["complete"] is False, lf_data

        # Multi-file compile-only (-c a.c b.c) aggregates both TUs instead of overwriting one stats file
        mc_dir = st_dir / "multi_c_only"
        mc_dir.mkdir()
        mc_a = mc_dir / "a.c"
        mc_b = mc_dir / "b.c"
        mc_a.write_text("int fn_a(int x) { return x + 1; }\n", encoding="utf-8")
        mc_b.write_text("int fn_b1(int x) { return x + 2; }\nint fn_b2(int x) { return x + 3; }\n", encoding="utf-8")
        mc_cert = mc_dir / "mc.cert.json"
        mc_cert.write_text(
            json.dumps({
                "schema_version": 4,
                "verifier": "ci-portable",
                "files": {
                    str(mc_a.resolve()): {
                        "sha256": hashlib.sha256(mc_a.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(mc_a),
                        "functions": {
                            "fn_a": {"status": "verified", "param_count": 1, "proven_classes": ["memory_safety"], "regions": [], "member_regions": [], "disjoint_pairs": [], "scalar_preconds": []}
                        },
                    },
                    str(mc_b.resolve()): {
                        "sha256": hashlib.sha256(mc_b.read_bytes()).hexdigest(),
                        "tu_sha256": compute_tu_sha256(mc_b),
                        "functions": {
                            "fn_b1": {"status": "verified", "param_count": 1, "proven_classes": ["memory_safety"], "regions": [], "member_regions": [], "disjoint_pairs": [], "scalar_preconds": []},
                            "fn_b2": {"status": "verified", "param_count": 1, "proven_classes": ["memory_safety"], "regions": [], "member_regions": [], "disjoint_pairs": [], "scalar_preconds": []},
                        },
                    },
                },
            }),
            encoding="utf-8",
        )
        mc_stats = mc_dir / "mc_stats.json"
        r_mc = subprocess.run(
            [PGS_CC, f"--pgs-cert={mc_cert}", "--pgs-strict", f"--pgs-stats={mc_stats}", "-O2", "-c", str(mc_a), str(mc_b)],
            cwd=str(mc_dir),
            capture_output=True,
            text=True,
        )
        assert r_mc.returncode == 0, f"multi-file -c failed:\n{r_mc.stderr}"
        mc_data = json.loads(mc_stats.read_text(encoding="utf-8"))
        assert mc_data["expected_tus"] == 2 and mc_data["reported_tus"] == 2 and mc_data["complete"] is True and mc_data["verified_functions"] == 3, mc_data

        # Invalid --pgs-* argument (before or after --pgs-stats) must overwrite stale stats with complete=False
        for label_ae, ae_args in (
            ("stats_before_bad_cert", [f"--pgs-stats={st_dir / 'ae1.json'}", "--pgs-cert=", "-c", str(kern_c)]),
            ("bad_cert_before_stats", ["--pgs-cert=", f"--pgs-stats={st_dir / 'ae2.json'}", "-c", str(kern_c)]),
        ):
            ae_out = st_dir / ("ae1.json" if label_ae.startswith("stats_") else "ae2.json")
            ae_out.write_text(json.dumps({"verified_functions": 91, "complete": True}) + "\n", encoding="utf-8")
            r_ae = run([PGS_CC, *ae_args])
            assert r_ae.returncode != 0, (label_ae, r_ae.stderr)
            ae_data = json.loads(ae_out.read_text(encoding="utf-8"))
            assert ae_data["complete"] is False and ae_data["verified_functions"] == 0, (label_ae, ae_data)

        # Multi-file -c -emit-llvm and -S -emit-llvm preserve .bc and .ll outputs and aggregate 2/2 stats
        for ir_flag, ir_ext in (("-c", ".bc"), ("-S", ".ll")):
            ir_dir = mc_dir / f"ir_{ir_ext[1:]}"
            ir_dir.mkdir()
            ir_stats = ir_dir / "ir_stats.json"
            r_ir = subprocess.run(
                [PGS_CC, f"--pgs-cert={mc_cert}", "--pgs-strict", f"--pgs-stats={ir_stats}", "-O2", ir_flag, "-emit-llvm", str(mc_a), str(mc_b)],
                cwd=str(ir_dir),
                capture_output=True,
                text=True,
            )
            assert r_ir.returncode == 0, f"multi-file {ir_flag} -emit-llvm failed:\n{r_ir.stderr}"
            assert (ir_dir / f"a{ir_ext}").exists() and (ir_dir / f"b{ir_ext}").exists(), list(ir_dir.iterdir())
            ir_data = json.loads(ir_stats.read_text(encoding="utf-8"))
            assert ir_data["expected_tus"] == 2 and ir_data["reported_tus"] == 2 and ir_data["complete"] is True and ir_data["verified_functions"] == 3, ir_data

        print(f"[PASS] aggregate_stats PICT matrix ({len(st_pict_rows)} cases), malformed JSON, multi-file -c/-emit-llvm, early/link failure, and stale-output checks verified")

        # ------------------------------------------------------------------
        # Header static inline PAL kernel verification & AlwaysInline elision
        # ------------------------------------------------------------------
        sys.path.insert(0, str(REPO / "tools"))
        import pgs_verify as pv

        hdr_base = td_path / "hdr_test"
        hdr_a = hdr_base / "inc_a"
        hdr_b = hdr_base / "inc_b"
        hdr_other = hdr_base / "other"
        hdr_sys = hdr_base / "sys_inc"
        for d in (hdr_a, hdr_b, hdr_other, hdr_sys):
            d.mkdir(parents=True)

        # CLI validation: --verify-headers / --pgs-verify-headers reject empty/missing/non-dir
        for bad_vargs in (
            [PGS_VERIFY, "-o", str(hdr_base / "c.json"), "--verify-headers=", str(kern_c)],
            [PGS_VERIFY, "-o", str(hdr_base / "c.json"), "--verify-headers", str(hdr_base / "does_not_exist"), str(kern_c)],
            [PGS_VERIFY, "-o", str(hdr_base / "c.json"), "--verify-headers", str(kern_c), str(kern_c)],
        ):
            r_bad = run(bad_vargs)
            assert r_bad.returncode != 0, f"expected error for {bad_vargs}"

        for bad_cargs in (
            [PGS_CC, "--pgs-verify-headers=", "-c", str(kern_c)],
            [PGS_CC, "--pgs-verify-headers", "-c", str(kern_c)],
            [PGS_CC, f"--pgs-verify-headers={hdr_a}", "-c", str(kern_c)],
        ):
            r_badc = run(bad_cargs)
            assert r_badc.returncode != 0, f"expected error for {bad_cargs}"

        # Unit check: _extract_isystem_dirs skips operands of other value flags & handles -isystem-after<dir>
        isys_parsed = pv._extract_isystem_dirs([
            "-I", "-isystem", str(hdr_a),
            "-Xpreprocessor", "-isystem", "-Xpreprocessor", str(hdr_other),
            f"-isystem-after{hdr_sys}",
        ])
        assert hdr_sys.resolve() in isys_parsed, isys_parsed
        assert hdr_a.resolve() not in isys_parsed, isys_parsed
        assert hdr_other.resolve() not in isys_parsed, isys_parsed

        # Unit check: _is_header_in_scope excludes -isystem/SDK/PAL_ROOT unless explicitly targeted
        f_a = (hdr_a / "k.h").resolve()
        f_sys = (hdr_sys / "s.h").resolve()
        assert pv._is_header_in_scope(f_a, [hdr_a.resolve()], [hdr_sys.resolve()]) is True
        assert pv._is_header_in_scope(f_a, [hdr_other.resolve()], [hdr_sys.resolve()]) is False
        assert pv._is_header_in_scope(f_sys, [hdr_base.resolve()], [hdr_sys.resolve()]) is False
        assert pv._is_header_in_scope(f_sys, [hdr_sys.resolve()], [hdr_sys.resolve()]) is True

        # Unit check: extract_function_span_text_checked fails closed on cross-file macro expansion
        fake_node = {
            "range": {
                "begin": {"offset": 0, "spellingLoc": {"file": str(f_sys)}},
                "end": {"offset": 5, "tokLen": 1},
            }
        }
        assert pv.extract_function_span_text_checked(b"int f(){}", fake_node, str(f_a)) is None

        # PICT 2-way matrix for header static inline verification (27 rows / 12 required cases)
        hdr_pict_path = REPO / "build" / "pict" / "pgs_verify_headers.tsv"
        hdr_seed_path = REPO / "models" / "pgs_verify_headers.seed.tsv"
        hdr_tsv_src = hdr_pict_path if hdr_pict_path.exists() else hdr_seed_path
        hdr_tsv_lines = [ln.split("\t") for ln in hdr_tsv_src.read_text(encoding="utf-8").splitlines() if ln.strip()]
        hdr_keys = hdr_tsv_lines[0]
        hdr_pict_rows = [dict(zip(hdr_keys, vals)) for vals in hdr_tsv_lines[1:]]
        assert len(hdr_pict_rows) >= 12, len(hdr_pict_rows)

        # Build a portable test fixture with minimal PAL stub macros (no PAL/F* toolchain needed)
        (hdr_base / "pal_stub.h").write_text(
            "#pragma once\n"
            "#ifdef C2PULSE\n"
            "#define _requires(x) __attribute__((annotate(\"pal-requires\")))\n"
            "#define _array\n"
            "#else\n"
            "#define _requires(x)\n"
            "#define _array\n"
            "#endif\n",
            encoding="utf-8",
        )
        (hdr_b / "leaf_b.h").write_text(
            '#pragma once\n#include <stdint.h>\n#include "pal_stub.h"\n'
            "static inline uint32_t hdr_leaf_b(uint32_t x) _requires(x < 100U) { return x + 1U; }\n"
            "static inline uint32_t hdr_dead_leaf(uint32_t x) _requires(x < 100U) { return x + 2U; }\n"
            "static inline uint32_t hdr_dead_caller(uint32_t x) _requires(x < 50U) { return hdr_dead_leaf(x); }\n",
            encoding="utf-8",
        )
        (hdr_a / "kern_a.h").write_text(
            '#pragma once\n#include <stddef.h>\n#include <stdint.h>\n#include "pal_stub.h"\n#include "leaf_b.h"\n'
            "#ifdef C2PULSE\n#define C2P_FWD_DELTA 1U\nenum HdrC2PEnum { HDR_C2P_K = 1 };\ntypedef uint8_t hdr_elem_t;\nstruct HdrNestedEnumHolder { enum { HDR_NESTED_K = 1 } tag; };\nstruct HdrInner { uint8_t v; };\n"
            "#else\n#define C2P_FWD_DELTA 9U\nenum HdrC2PEnum { HDR_C2P_K = 9 };\ntypedef uint64_t hdr_elem_t;\nstruct HdrNestedEnumHolder { enum { HDR_NESTED_K = 99 } tag; };\nstruct HdrInner { uint64_t v; };\n#endif\n"
            "struct HdrOuter { struct HdrInner inner; uint32_t *buf; size_t len; };\n"
            "static inline uint32_t hdr_fwd_c2p(uint32_t x);\n"
            "static inline uint32_t hdr_if_before_def(uint32_t x) { if (hdr_fwd_c2p(x)) { return 1U; } return 0U; }\n"
            "static inline uint32_t hdr_fwd_c2p(uint32_t x) _requires(x < 50U) { return x + C2P_FWD_DELTA; }\n"
            "static inline uint32_t hdr_enum_c2p(uint32_t x) _requires(x < 50U) { return x + (uint32_t)HDR_C2P_K; }\n"
            "static inline uint32_t hdr_nested_enum_c2p(uint32_t x) _requires(x < 50U) { return x + (uint32_t)HDR_NESTED_K; }\n"
            "static inline uint32_t hdr_typedef_c2p(_array const hdr_elem_t *a, size_t n) _requires(a._length >= n) { return n > 0 ? (uint32_t)a[0] : 0U; }\n"
            "static inline uint32_t hdr_nested_struct_c2p(const struct HdrOuter *o) _requires(o->buf._length >= o->len) { return (uint32_t)o->len; }\n"
            "static inline uint32_t hdr_via_table(uint32_t x) _requires(x < 50U) { return x + 5U; }\n"
            "typedef uint32_t (*hdr_u32_fn)(uint32_t);\n"
            "static const hdr_u32_fn hdr_fn_table[1] = { hdr_via_table };\n"
            "static inline uint32_t hdr_used_sum(_array const uint32_t *a, size_t n) _requires(a._length >= n) {\n"
            "    uint32_t s = 0; for (size_t i = 0; i < n; i++) s += a[i]; return s;\n"
            "}\n"
            "static inline __attribute__((always_inline)) uint32_t hdr_always_sum(_array const uint32_t *a, size_t n) _requires(a._length >= n) {\n"
            "    uint32_t s = 0; for (size_t i = 0; i < n; i++) s += a[i]; return s;\n"
            "}\n"
            "static inline uint32_t hdr_trans_caller(uint32_t x) _requires(x < 50U) { return hdr_leaf_b(x); }\n"
            "static inline uint32_t hdr_no_pal(uint32_t x) { return x * 3U; }\n"
            "static inline uint32_t hdr_c2p_div(uint32_t x) _requires(x < 50U) {\n"
            "#ifdef C2PULSE\n    return x + 1U;\n#else\n    return x + 2U;\n#endif\n}\n"
            "inline uint32_t hdr_non_static(uint32_t x) _requires(x < 50U) { return x + 1U; }\n",
            encoding="utf-8",
        )
        (hdr_sys / "sys_hdr.h").write_text(
            '#pragma once\n#include <stdint.h>\n#include "pal_stub.h"\n'
            "static inline uint32_t sys_hdr_fn(uint32_t x) _requires(x < 100U) { return x + 7U; }\n",
            encoding="utf-8",
        )
        hdr_main_c = hdr_base / "hdr_main.c"
        hdr_main_c.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\n#include "kern_a.h"\n#include "sys_hdr.h"\n'
            "extern inline uint32_t hdr_non_static(uint32_t x);\n"
            "__attribute__((noinline))\n"
            "uint32_t call_hdr_kernels(const uint32_t *a, size_t n) {\n"
            "    hdr_elem_t tmp_e[1] = {0};\n"
            "    struct HdrOuter tmp_o = { {0}, (uint32_t *)a, 0 };\n"
            "    return hdr_used_sum(a, n) + hdr_always_sum(a, n) + hdr_trans_caller(4U) + hdr_no_pal(2U) + hdr_c2p_div(1U) + hdr_non_static(1U) + sys_hdr_fn(1U) + hdr_if_before_def(1U) + hdr_enum_c2p(1U) + hdr_nested_enum_c2p(1U) + hdr_typedef_c2p(tmp_e, 1) + hdr_nested_struct_c2p(&tmp_o) + hdr_fn_table[0](1U);\n"
            "}\n"
            "int main(int argc, char **argv) {\n"
            "    uint32_t *buf = (uint32_t *)malloc(4 * sizeof(uint32_t));\n"
            "    for (size_t i = 0; i < 4; i++) buf[i] = (uint32_t)(i + 1);\n"
            "    size_t n = (argc > 1) ? (size_t)atoi(argv[1]) : 4;\n"
            "    uint32_t r = call_hdr_kernels(buf, n);\n"
            "    free(buf);\n"
            "    return r == 0 ? 1 : 0;\n"
            "}\n",
            encoding="utf-8",
        )

        # Verify PICT rows for AST reachability & header scope classification (mocking run_pal_and_fstar)
        orig_pal = pv.run_pal_and_fstar
        try:
            pv.run_pal_and_fstar = lambda *a, **kw: (True, "mock_verified")
            ast_cache_dir = hdr_base / "cache"
            for row in hdr_pict_rows:
                hopt = row["HeaderOpt"]
                fkind = row["FuncKind"]
                pstate = row["PalState"]
                cstd = row["CompileStd"]
                vdirs = (
                    []
                    if hopt == "None"
                    else [hdr_a]
                    if hopt == "MatchingDir"
                    else [hdr_other]
                    if hopt == "OtherDir"
                    else [hdr_a, hdr_b]
                )
                cflags = [f"-I{hdr_base}", f"-I{hdr_a}", f"-I{hdr_b}", "-isystem", str(hdr_sys)]
                if cstd == "StdC11":
                    cflags.append("-std=c11")
                res = pv.verify_file(
                    hdr_main_c,
                    cflags,
                    ast_cache_dir,
                    verbose=False,
                    use_cache=False,
                    verify_headers=vdirs,
                )
                fns = res["functions"]
                # Unused dead_caller -> dead_leaf must NEVER be included in any mode
                assert "hdr_dead_caller" not in fns and "hdr_dead_leaf" not in fns, (row, fns)
                # Plain non-PAL helper & PAL-annotated -isystem header must NEVER pollute results
                assert "hdr_no_pal" not in fns and "sys_hdr_fn" not in fns, (row, fns)
                if hopt in ("None", "OtherDir"):
                    assert "hdr_used_sum" not in fns and "hdr_always_sum" not in fns and "hdr_leaf_b" not in fns, (row, fns)
                elif hopt == "MatchingDir":
                    assert fns["hdr_used_sum"]["status"] == "verified", (row, fns["hdr_used_sum"])
                    assert fns["hdr_always_sum"]["status"] == "verified", (row, fns["hdr_always_sum"])
                    assert fns["hdr_via_table"]["status"] == "verified", (row, fns["hdr_via_table"])
                    assert fns["hdr_c2p_div"]["status"] == "unverified" and fns["hdr_c2p_div"]["reason"] in (
                        "c2pulse_preprocessor_divergence",
                        "c2pulse_preprocessed_body_mismatch",
                    ), (row, fns["hdr_c2p_div"])
                    assert fns["hdr_fwd_c2p"]["status"] == "unverified" and fns["hdr_fwd_c2p"]["reason"] == "c2pulse_preprocessed_body_mismatch", (
                        row,
                        fns["hdr_fwd_c2p"],
                    )
                    assert fns["hdr_enum_c2p"]["status"] == "unverified" and fns["hdr_enum_c2p"]["reason"] == "c2pulse_enum_divergence", (
                        row,
                        fns["hdr_enum_c2p"],
                    )
                    assert fns["hdr_nested_enum_c2p"]["status"] == "unverified" and fns["hdr_nested_enum_c2p"]["reason"] == "c2pulse_enum_divergence", (
                        row,
                        fns["hdr_nested_enum_c2p"],
                    )
                    assert fns["hdr_typedef_c2p"]["status"] == "unverified" and fns["hdr_typedef_c2p"]["reason"] == "c2pulse_ast_divergence", (
                        row,
                        fns["hdr_typedef_c2p"],
                    )
                    assert fns["hdr_nested_struct_c2p"]["status"] == "unverified" and fns["hdr_nested_struct_c2p"]["reason"] in (
                        "c2pulse_decl_divergence",
                        "c2pulse_struct_layout_divergence:HdrOuter",
                        "c2pulse_ast_divergence",
                    ), (
                        row,
                        fns["hdr_nested_struct_c2p"],
                    )
                    assert fns["hdr_non_static"]["status"] == "unverified" and fns["hdr_non_static"]["reason"] == "non_static_header_function", (
                        row,
                        fns["hdr_non_static"],
                    )
                    # hdr_leaf_b is in hdr_b (not in MatchingDir=[hdr_a]), so hdr_trans_caller MUST fail-closed
                    assert "hdr_leaf_b" not in fns, (row, fns)
                    assert fns["hdr_trans_caller"]["status"] == "unverified" and "calls_unverified_callee:hdr_leaf_b" in fns["hdr_trans_caller"]["reason"], (
                        row,
                        fns["hdr_trans_caller"],
                    )
                elif hopt == "MultiDir":
                    assert fns["hdr_used_sum"]["status"] == "verified", (row, fns["hdr_used_sum"])
                    assert fns["hdr_always_sum"]["status"] == "verified", (row, fns["hdr_always_sum"])
                    assert fns["hdr_leaf_b"]["status"] == "verified", (row, fns["hdr_leaf_b"])
                    assert fns["hdr_trans_caller"]["status"] == "verified", (row, fns["hdr_trans_caller"])
                    assert fns["hdr_via_table"]["status"] == "verified", (row, fns["hdr_via_table"])

                # Explicitly assert the PICT row's (FuncKind, PalState) expectation
                if fkind == "SystemHeaderInline":
                    assert "sys_hdr_fn" not in fns, (row, fns)
                elif fkind == "StaticInlineUnused":
                    assert "hdr_dead_caller" not in fns and "hdr_dead_leaf" not in fns, (row, fns)
                elif fkind == "NonStaticInline" and hopt in ("MatchingDir", "MultiDir") and pstate == "ValidPal":
                    assert fns["hdr_non_static"]["status"] == "unverified", (row, fns["hdr_non_static"])
                elif pstate == "NoPal":
                    assert "hdr_no_pal" not in fns, (row, fns)
                elif pstate == "C2PulseDivergence" and hopt in ("MatchingDir", "MultiDir"):
                    assert fns["hdr_c2p_div"]["status"] == "unverified", (row, fns["hdr_c2p_div"])
                elif fkind == "StaticInlineAlwaysInline" and hopt in ("MatchingDir", "MultiDir") and pstate == "ValidPal":
                    assert fns["hdr_always_sum"]["status"] == "verified", (row, fns["hdr_always_sum"])
        finally:
            pv.run_pal_and_fstar = orig_pal

        # Verify PgsPass AlwaysInline demotion: both hdr_used_sum and hdr_always_sum must have
        # zero __asan_report_load4 in optimized -O3 IR and catch boundary OOB at runtime!
        hdr_cflags = [f"-I{hdr_base}", f"-I{hdr_a}", f"-I{hdr_b}", "-isystem", str(hdr_sys), "-std=c11"]
        hdr_tu_sha = compute_tu_sha256(hdr_main_c, pp_flags=hdr_cflags)
        hdr_cert_path = hdr_base / "hdr.cert.json"
        sum_cert = {
            "status": "verified",
            "param_count": 2,
            "proven_classes": ["memory_safety", "arithmetic_ub", "bounds_ub", "null_alignment_ub", "pointer_overflow_ub"],
            "regions": [{
                "ptr_param": 0, "param_name": "a", "len_kind": "param", "len_param": 1,
                "elem_size": 4, "align": 4, "is_write": False, "allow_null_when_empty": True,
            }],
            "member_regions": [],
            "disjoint_pairs": [],
            "scalar_preconds": [],
        }
        hdr_cert_path.write_text(
            json.dumps({
                "schema_version": 4,
                "verifier": "ci-portable",
                "files": {
                    str(hdr_main_c.resolve()): {
                        "sha256": hashlib.sha256(hdr_main_c.read_bytes()).hexdigest(),
                        "tu_sha256": hdr_tu_sha,
                        "functions": {
                            "hdr_used_sum": sum_cert,
                            "hdr_always_sum": sum_cert,
                        },
                    }
                },
            }),
            encoding="utf-8",
        )
        hdr_ll = hdr_base / "hdr_main.ll"
        hdr_stats = hdr_base / "hdr_stats.json"
        r_hdr_ir = run([
            PGS_CC, f"--pgs-cert={hdr_cert_path}", f"--pgs-stats={hdr_stats}", "--pgs-strict",
            *hdr_cflags, "-O3", "-S", "-emit-llvm", str(hdr_main_c), "-o", str(hdr_ll),
        ])
        assert r_hdr_ir.returncode == 0, f"hdr -S -emit-llvm failed:\n{r_hdr_ir.stderr}"
        hdr_st = json.loads(hdr_stats.read_text(encoding="utf-8"))
        assert hdr_st["complete"] is True and hdr_st["verified_functions"] == 2 and hdr_st["asan_elided_functions"] == 2, hdr_st
        hdr_ir_text = hdr_ll.read_text(encoding="utf-8")
        assert "__asan_report_load4" not in hdr_ir_text, (
            "expected AlwaysInline demotion to prevent ASan re-instrumentation in hdr_always_sum"
        )
        hdr_exe = hdr_base / "hdr_app"
        r_hdr_exe = run([
            PGS_CC, f"--pgs-cert={hdr_cert_path}", "--pgs-strict",
            *hdr_cflags, "-O3", str(hdr_main_c), "-o", str(hdr_exe),
        ])
        assert r_hdr_exe.returncode == 0, f"hdr exe build failed:\n{r_hdr_exe.stderr}"
        r_hdr_ok = run([str(hdr_exe), "4"])
        assert r_hdr_ok.returncode == 0, r_hdr_ok.stderr
        r_hdr_oob = run([str(hdr_exe), "5"])
        assert r_hdr_oob.returncode != 0 and "region-poisoned" in (r_hdr_oob.stderr + r_hdr_oob.stdout), (
            r_hdr_oob.returncode, r_hdr_oob.stderr
        )

        # Regression (Helium F3): always_inline certified WITHOUT memory_safety must retain ASan
        no_ms_cert = hdr_base / "hdr_no_ms.cert.json"
        no_ms_cert.write_text(
            json.dumps({
                "schema_version": 4,
                "verifier": "ci-portable",
                "files": {
                    str(hdr_main_c.resolve()): {
                        "sha256": hashlib.sha256(hdr_main_c.read_bytes()).hexdigest(),
                        "tu_sha256": hdr_tu_sha,
                        "functions": {
                            "hdr_always_sum": {
                                "status": "verified",
                                "param_count": 2,
                                "proven_classes": ["arithmetic_ub"],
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
        no_ms_exe = hdr_base / "hdr_no_ms_app"
        r_noms = run([
            PGS_CC, f"--pgs-cert={no_ms_cert}", "--pgs-strict",
            *hdr_cflags, "-O3", str(hdr_main_c), "-o", str(no_ms_exe),
        ])
        assert r_noms.returncode == 0, f"no-ms build failed:\n{r_noms.stderr}"
        r_noms_oob = run([str(no_ms_exe), "5"])
        assert r_noms_oob.returncode != 0 and "AddressSanitizer" in (r_noms_oob.stderr + r_noms_oob.stdout), (
            f"expected ASan to catch OOB when memory_safety is not proven: {r_noms_oob.returncode}\n{r_noms_oob.stderr}"
        )
        print(f"[PASS] header static inline PAL PICT matrix ({len(hdr_pict_rows)} cases), CLI validation, AlwaysInline ASan elision, and non-memory_safety ASan preservation verified")

        # 14. parse_int_const octal / binary / hex / invalid octal unit tests
        assert pv.parse_int_const("010") == 8
        assert pv.parse_int_const("-010") == -8
        assert pv.parse_int_const("0") == 0
        assert pv.parse_int_const("00") == 0
        assert pv.parse_int_const("08") is None
        assert pv.parse_int_const("09") is None
        assert pv.parse_int_const("0b1010") == 10
        assert pv.parse_int_const("0x20U") == 32
        assert pv.parse_int_const("10uLu") is None
        assert pv.parse_int_const("SIZE_MAX") == (1 << 64) - 1
        print("[PASS] parse_int_const octal/binary/hex/invalid-octal/suffix checks verified")

        # 15. schema_version 1/3 rejection & strict per-function / malformed cert checks
        for old_v in (1, 3):
            old_v_cert = td_path / f"v{old_v}.cert.json"
            old_v_cert.write_text(cert_txt.replace('"schema_version": 4', f'"schema_version": {old_v}'), encoding="utf-8")
            r_ov = run([PGS_CC, f"--pgs-cert={old_v_cert}", "--pgs-strict", "-c", str(kern_c), "-o", str(td_path / f"v{old_v}.o")])
            assert r_ov.returncode != 0 and f"outdated certificate schema_version {old_v}" in r_ov.stderr, r_ov.stderr

        # Malformed status / >UINT32_MAX param_count must fail closed in strict mode
        for label_mf, mutator in (
            ("missing_status", lambda f: f.pop("status", None)),
            ("unknown_status", lambda f: f.__setitem__("status", "maybe")),
            ("huge_param_count", lambda f: f.__setitem__("param_count", 4294967299)),
        ):
            mf_data = json.loads(cert_txt)
            mutator(mf_data["files"][str(kern_c.resolve())]["functions"]["add_one_u16"])
            mf_cert = td_path / f"mf_{label_mf}.cert.json"
            mf_cert.write_text(json.dumps(mf_data), encoding="utf-8")
            r_mf = run([PGS_CC, f"--pgs-cert={mf_cert}", "--pgs-strict", "-O2", "-c", str(kern_c), "-o", str(td_path / f"mf_{label_mf}.o")])
            assert r_mf.returncode != 0, f"expected strict failure for {label_mf}"

        bad_shape_cert_data = json.loads(cert_txt)
        bad_shape_cert_data["files"][str(kern_c.resolve())]["functions"]["add_one_u16"]["param_count"] = 99
        bad_shape_cert = td_path / "bad_shape.cert.json"
        bad_shape_cert.write_text(json.dumps(bad_shape_cert_data), encoding="utf-8")
        r_bs_strict = run([
            PGS_CC, f"--pgs-cert={bad_shape_cert}", "--pgs-strict", "-O2",
            "-c", str(kern_c), "-o", str(td_path / "bs_s.o"),
        ])
        assert r_bs_strict.returncode != 0 and "certificate validation failed" in r_bs_strict.stderr, r_bs_strict.stderr
        r_bs_fb = run([
            PGS_CC, f"--pgs-cert={bad_shape_cert}", "-O2",
            "-c", str(kern_c), "-o", str(td_path / "bs_fb.o"),
        ])
        assert r_bs_fb.returncode == 0 and "PGS warning: certificate validation failed" in r_bs_fb.stderr, r_bs_fb.stderr
        print("[PASS] schema_version 1 rejection and strict per-function validateWrapperInputs enforcement verified")

        # 16. PICT 2-way matrix for --pgs-strict x CertState x BuildMode x StatsMode (24 rows)
        sm_dir = td_path / "strict_matrix"
        sm_dir.mkdir()
        sm_pict_path = REPO / "build" / "pict" / "pgs_strict_matrix.tsv"
        sm_seed_path = REPO / "models" / "pgs_strict_matrix.seed.tsv"
        sm_src = sm_pict_path if sm_pict_path.exists() else sm_seed_path
        sm_lines = [ln.split("\t") for ln in sm_src.read_text(encoding="utf-8").splitlines() if ln.strip()]
        sm_keys = sm_lines[0]
        sm_rows = [dict(zip(sm_keys, vals)) for vals in sm_lines[1:]]
        assert len(sm_rows) >= 11, len(sm_rows)

        sm_kern_c = sm_dir / "sm_kern.c"
        sm_kern_c.write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int32_t sm_id(int32_t x) { return x; }\n",
            encoding="utf-8",
        )
        sm_main_c = sm_dir / "sm_main.c"
        sm_main_c.write_text(
            "#include <stdint.h>\nextern int32_t sm_id(int32_t x);\nint main(void) { return sm_id(0); }\n",
            encoding="utf-8",
        )
        sm_other_c = sm_dir / "sm_other.c"
        sm_other_c.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        sm_cpp = sm_dir / "sm_main.cpp"
        sm_cpp.write_text(
            '#include <stdint.h>\nextern "C" int32_t sm_id(int32_t x);\nint main() { return sm_id(0); }\n',
            encoding="utf-8",
        )
        sm_kern_o = sm_dir / "sm_kern_pre.o"
        sm_main_o = sm_dir / "sm_main_pre.o"
        assert run([PGS_CC, "-O2", "-c", str(sm_kern_c), "-o", str(sm_kern_o)]).returncode == 0
        assert run([PGS_CC, "-O2", "-c", str(sm_main_c), "-o", str(sm_main_o)]).returncode == 0

        sm_tu_sha = compute_tu_sha256(sm_kern_c, [])
        sm_valid_cert = sm_dir / "valid.cert.json"
        sm_valid_cert.write_text(json.dumps({
            "schema_version": 4,
            "verifier": "ci-portable",
            "files": {
                str(sm_kern_c.resolve()): {
                    "sha256": hashlib.sha256(sm_kern_c.read_bytes()).hexdigest(),
                    "tu_sha256": sm_tu_sha,
                    "functions": {
                        "sm_id": {
                            "status": "verified",
                            "param_count": 1,
                            "proven_classes": ["memory_safety", "arithmetic_ub"],
                            "regions": [],
                            "member_regions": [],
                            "disjoint_pairs": [],
                            "scalar_preconds": [],
                        }
                    },
                }
            },
        }), encoding="utf-8")
        sm_corrupt_cert = sm_dir / "corrupt.cert.json"
        sm_corrupt_cert.write_text("{not valid json", encoding="utf-8")
        sm_v1_cert = sm_dir / "v1.cert.json"
        sm_v1_cert.write_text(sm_valid_cert.read_text().replace('"schema_version": 4', '"schema_version": 1'), encoding="utf-8")
        sm_missing_cert = sm_dir / "does_not_exist.cert.json"

        for ridx, row in enumerate(sm_rows):
            cstate = row["CertState"]
            bmode = row["BuildMode"]
            smode = row["StrictMode"]
            stmode = row["StatsMode"]

            tool = PGS_CXX if bmode == "MixedCxx" else PGS_CC
            cmd = [tool]
            if cstate == "Valid":
                cmd.append(f"--pgs-cert={sm_valid_cert}")
            elif cstate == "MissingFile":
                cmd.append(f"--pgs-cert={sm_missing_cert}")
            elif cstate == "CorruptJson":
                cmd.append(f"--pgs-cert={sm_corrupt_cert}")
            elif cstate == "SchemaV1":
                cmd.append(f"--pgs-cert={sm_v1_cert}")
            elif cstate == "NotInCert":
                cmd.append(f"--pgs-cert={sm_valid_cert}")

            if smode == "Strict":
                cmd.append("--pgs-strict")
            st_out = sm_dir / f"sm_stats_{ridx}.json"
            if stmode == "WithStats":
                st_out.write_text(json.dumps({"verified_functions": 77, "complete": True}), encoding="utf-8")
                cmd.append(f"--pgs-stats={st_out}")

            out_target = sm_dir / f"sm_out_{ridx}"
            if bmode == "CompileOnly":
                src = sm_other_c if cstate == "NotInCert" else sm_kern_c
                cmd += ["-O2", "-c", str(src), "-o", str(out_target) + ".o"]
            elif bmode == "CompileLink":
                if cstate == "NotInCert":
                    cmd += ["-O2", str(sm_other_c), "-o", str(out_target)]
                else:
                    cmd += ["-O2", str(sm_kern_c), str(sm_main_c), "-o", str(out_target)]
            elif bmode == "MixedCxx":
                if cstate == "NotInCert":
                    cmd += ["-O2", str(sm_other_c), "-o", str(out_target)]
                else:
                    cmd += ["-O2", str(sm_kern_c), str(sm_cpp), "-o", str(out_target)]
            else:  # ObjectLink
                cmd += [str(sm_kern_o), str(sm_main_o), "-o", str(out_target)]

            res_sm = run(cmd)
            expect_ok = (smode == "Fallback") or (cstate == "Valid") or (bmode == "ObjectLink" and cstate == "None")
            if expect_ok:
                assert res_sm.returncode == 0, f"strict_matrix row {ridx} {row} failed:\n{res_sm.stderr}"
                if stmode == "WithStats":
                    sd = json.loads(st_out.read_text(encoding="utf-8"))
                    if cstate == "Valid":
                        assert sd["complete"] is True, (row, sd)
                    else:
                        assert sd["verified_functions"] == 0, (row, sd)
            else:
                assert res_sm.returncode != 0, f"strict_matrix row {ridx} {row} unexpectedly succeeded!"
                if stmode == "WithStats":
                    sd = json.loads(st_out.read_text(encoding="utf-8"))
                    assert sd["complete"] is False, (row, sd)
        print(f"[PASS] --pgs-strict PICT matrix ({len(sm_rows)} cases) verified across CertState x BuildMode x StrictMode x StatsMode")

        # Regression (Opus M3): `pgs-cc --pgs-auto-verify --pgs-strict a.o b.o -o app` must succeed
        r_av_obj = run([
            PGS_CC, "--pgs-auto-verify", "--pgs-strict",
            str(sm_kern_o), str(sm_main_o), "-o", str(sm_dir / "av_obj_app"),
        ])
        assert r_av_obj.returncode == 0, f"--pgs-auto-verify --pgs-strict object-only link failed:\n{r_av_obj.stderr}"

        # Regression (Astra MF-2/MF-4/MF-5, Opus M1/M2/M4/S1/S2/S3, Helium R1/R2):
        # typedef arrays, anonymous structs/members, struct shadowing, nullable len_base_param,
        # octal linear scale, SIZE_MAX > INT64_MAX isolation, large struct return (sret), comment in annotate
        adv_dir = td_path / "adv_soundness"
        adv_dir.mkdir()
        (adv_dir / "pal_adv.h").write_text(
            "#pragma once\n#ifdef C2PULSE\n"
            '#define _requires(p) __attribute__((annotate("pal-requires")))\n'
            '#define _ensures(p) __attribute__((annotate("pal-ensures")))\n'
            '#define _array __attribute__((annotate("pal-array")))\n'
            '#define _nullable __attribute__((annotate("pal-nullable")))\n'
            '#define _refine(p) __attribute__((annotate("pal-refine")))\n'
            "#else\n"
            "#define _requires(p)\n#define _ensures(p)\n#define _array\n#define _nullable\n#define _refine(p)\n"
            "#endif\n",
            encoding="utf-8",
        )
        adv_c = adv_dir / "adv.c"
        adv_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n#include "pal_adv.h"\n'
            "typedef int32_t *iptr;\n"
            "typedef struct ArrPtr { iptr ps[2]; size_t len; } ArrPtr;\n"
            "size_t fn_arr_ptr(ArrPtr *b) _ensures(1) { return b->len; }\n"
            "typedef struct InnerN { int32_t *q; } InnerN;\n"
            "typedef struct ArrIn { InnerN inner[2]; size_t len; } ArrIn;\n"
            "size_t fn_arr_in(ArrIn *b) _ensures(1) { return b->len; }\n"
            "typedef struct AnonPtr { struct { int32_t *q; }; size_t len; } AnonPtr;\n"
            "size_t fn_anon_ptr(AnonPtr *b) _ensures(1) { return b->len; }\n"
            "typedef struct AnonRef { struct { _refine(this > 0) size_t n; }; size_t k; } AnonRef;\n"
            "size_t fn_anon_ref(AnonRef *b) _ensures(1) { return b->k; }\n"
            "typedef struct ShadowBox { int32_t *p; size_t len; } ShadowBox;\n"
            "size_t fn_shadow(ShadowBox *b) _ensures(1) { return b->len; }\n"
            "void shadow_helper(void) { struct ShadowBox { int32_t x; }; (void)sizeof(struct ShadowBox); }\n"
            "typedef struct Meta { size_t len; } Meta;\n"
            "typedef struct BufS { uint8_t *buf; } BufS;\n"
            "void fn_null_meta(BufS *s, _nullable const Meta *m) _requires(s->buf._length >= m->len) _ensures(1) { (void)s; (void)m; }\n"
            "void fn_oct_lin(_array uint8_t *dst, size_t n) _requires(dst._length >= 010 * n) _ensures(1) { (void)dst; (void)n; }\n"
            "void fn_bad_oct(_array uint8_t *dst, size_t n) _requires(dst._length >= 08 * n) _ensures(1) { (void)dst; (void)n; }\n"
            "size_t fn_size_max(size_t n) _requires(n < SIZE_MAX) _ensures(1) { return n; }\n"
            "typedef struct BigRet { uint64_t a, b, c, d; } BigRet;\n"
            "BigRet fn_big_ret(uint64_t x) _ensures(1) { BigRet r = {x, x, x, x}; return r; }\n"
            'int32_t fn_comment_ann(int32_t x __attribute__((annotate(/* "pal-nullable" */ "pal-refine")))) _ensures(1) { return x; }\n',
            encoding="utf-8",
        )
        orig_pal_adv = pv.run_pal_and_fstar
        pv.run_pal_and_fstar = lambda *a, **kw: (True, "mock-verified")
        try:
            adv_res = pv.verify_file(adv_c, [f"-I{adv_dir}"], adv_dir / "cache", False, use_cache=False)["functions"]
        finally:
            pv.run_pal_and_fstar = orig_pal_adv

        for rej_fn in (
            "fn_arr_ptr", "fn_arr_in", "fn_anon_ptr", "fn_anon_ref", "fn_shadow",
            "fn_null_meta", "fn_bad_oct", "fn_size_max", "fn_big_ret", "fn_comment_ann",
        ):
            assert adv_res[rej_fn]["status"] == "unverified", (rej_fn, adv_res[rej_fn])
        assert adv_res["fn_oct_lin"]["status"] == "verified" and adv_res["fn_oct_lin"]["regions"][0]["elem_size"] == 8, adv_res["fn_oct_lin"]
        print("[PASS] advanced soundness regressions (typedef arrays, anon structs, shadowing, nullable len_base, octal 010*n, SIZE_MAX, sret, comment-in-annotate) verified")

        # 17. PICT 2-way matrix for PAL annotation allowlist x placement (87 rows)
        ann_dir = td_path / "pal_ann_matrix"
        ann_dir.mkdir()
        (ann_dir / "pal_full_stub.h").write_text(
            "#pragma once\n"
            "#ifdef C2PULSE\n"
            '#define _requires(p) __attribute__((annotate("pal-requires")))\n'
            '#define _ensures(p) __attribute__((annotate("pal-ensures")))\n'
            '#define _pure __attribute__((annotate("pal-pure")))\n'
            '#define _total __attribute__((annotate("pal-total")))\n'
            '#define _array __attribute__((annotate("pal-array")))\n'
            '#define _nullable __attribute__((annotate("pal-nullable")))\n'
            '#define _mutable __attribute__((annotate("pal-mutable")))\n'
            '#define _refine(p) __attribute__((annotate("pal-refine")))\n'
            '#define _refines(p) __attribute__((annotate("pal-refines")))\n'
            '#define _refine_always(p) __attribute__((annotate("pal-refine-always")))\n'
            '#define _refine_uninit(p) __attribute__((annotate("pal-refine-uninit")))\n'
            '#define _refine_value(b, p) __attribute__((annotate("pal-refine-value")))\n'
            '#define _out __attribute__((annotate("pal-out")))\n'
            '#define _consumes __attribute__((annotate("pal-consumes")))\n'
            '#define _cursor __attribute__((annotate("pal-cursor")))\n'
            '#define _plain __attribute__((annotate("pal-plain")))\n'
            '#define _core_ref __attribute__((annotate("pal-core-ref")))\n'
            '#define _ghost_arg(p) __attribute__((annotate("pal-ghost-arg")))\n'
            '#define _overlay __attribute__((annotate("pal-overlay")))\n'
            '#define _owning __attribute__((annotate("pal-owning")))\n'
            '#define _pal_admit __attribute__((annotate("pal-admit")))\n'
            '#define _pal_ignore __attribute__((annotate("pal-ignore")))\n'
            '#define _pal_overread __attribute__((annotate("pal-overread")))\n'
            '#define _block_storage __attribute__((annotate("pal-block-storage")))\n'
            '#define _pulse_opaque_to_smt __attribute__((annotate("pal-opaque-to-smt")))\n'
            '#define _memset_zero __attribute__((annotate("pal-memset-zero")))\n'
            '#define _pointer_view __attribute__((annotate("pal-pointer-view")))\n'
            "#else\n"
            "#define _requires(p)\n#define _ensures(p)\n#define _pure\n#define _total\n"
            "#define _array\n#define _nullable\n#define _mutable\n#define _refine(p)\n"
            "#define _refines(p)\n#define _refine_always(p)\n#define _refine_uninit(p)\n"
            "#define _refine_value(b, p)\n#define _out\n#define _consumes\n#define _cursor\n"
            "#define _plain\n#define _core_ref\n#define _ghost_arg(p)\n#define _overlay\n"
            "#define _owning\n#define _pal_admit\n#define _pal_ignore\n#define _pal_overread\n"
            "#define _block_storage\n#define _pulse_opaque_to_smt\n#define _memset_zero\n"
            "#define _pointer_view\n"
            "#endif\n",
            encoding="utf-8",
        )
        ann_macro_map = {
            "requires": "_requires(x >= 0)",
            "ensures": "_ensures(1)",
            "pure": "_pure",
            "total": "_total",
            "array": "_array",
            "nullable": "_nullable",
            "mutable": "_mutable",
            "refine": "_refine(this >= 0)",
            "refines": "_refines(this >= 0)",
            "refine_always": "_refine_always(this >= 0)",
            "refine_uninit": "_refine_uninit(this >= 0)",
            "refine_value": "_refine_value(v, v >= 0)",
            "out": "_out",
            "consumes": "_consumes",
            "cursor": "_cursor",
            "plain": "_plain",
            "core_ref": "_core_ref",
            "ghost_arg": "_ghost_arg(0)",
            "overlay": "_overlay",
            "owning": "_owning",
            "pal_admit": "_pal_admit",
            "pal_ignore": "_pal_ignore",
            "pal_overread": "_pal_overread",
            "block_storage": "_block_storage",
            "opaque_to_smt": "_pulse_opaque_to_smt",
            "memset_zero": "_memset_zero",
            "pointer_view": "_pointer_view",
        }
        ann_pict_path = REPO / "build" / "pict" / "pgs_pal_annotations.tsv"
        ann_seed_path = REPO / "models" / "pgs_pal_annotations.seed.tsv"
        ann_src = ann_pict_path if ann_pict_path.exists() else ann_seed_path
        ann_lines = [ln.split("\t") for ln in ann_src.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ann_keys = ann_lines[0]
        ann_rows = [dict(zip(ann_keys, vals)) for vals in ann_lines[1:]]
        assert len(ann_rows) >= 12, len(ann_rows)

        # Build one TU with one function per PICT row and run verify_file with mocked PAL+F*
        tu_lines = ['#include <stddef.h>\n#include <stdint.h>\n#include "pal_full_stub.h"\n']
        expected_verified_rows = set()
        for ridx, row in enumerate(ann_rows):
            ann_k = row["Annotation"]
            loc = row["Location"]
            tshape = row["TypeShape"]
            macro = ann_macro_map[ann_k]
            fn = f"pict_ann_{ridx}"
            if loc == "Function":
                if tshape == "Scalar":
                    tu_lines.append(f"int32_t {fn}(int32_t x) {macro} _ensures(1) {{ return x; }}\n")
                    if ann_k in ("requires", "ensures", "pure", "total"):
                        expected_verified_rows.add(fn)
                elif tshape == "Pointer":
                    m_req = "_requires(p._length >= 1)" if ann_k == "requires" else macro
                    tu_lines.append(f"int32_t {fn}(const int32_t *p) {m_req} _ensures(1) {{ return *p; }}\n")
                    if ann_k in ("requires", "ensures", "pure", "total"):
                        expected_verified_rows.add(fn)
                else:  # StructWithPtr (no member_regions -> must be rejected!)
                    m_req = "_requires(x >= 0)" if ann_k == "requires" else macro
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ int32_t *p; int32_t v; }} S_{ridx};\n"
                        f"int32_t {fn}(S_{ridx} *s, int32_t x) {m_req} _ensures(1) {{ (void)x; return s->v; }}\n"
                    )
            elif loc == "Param":
                if tshape == "Scalar":
                    tu_lines.append(f"int32_t {fn}({macro} int32_t x) _ensures(1) {{ return x; }}\n")
                elif tshape == "Pointer":
                    extra_req = "_requires(p._length >= 1)" if ann_k == "array" else ""
                    if ann_k == "out":
                        tu_lines.append(f"int32_t {fn}(_out int32_t *p) {{ *p = 1; return 1; }}\n")
                        expected_verified_rows.add(fn)
                        continue
                    tu_lines.append(f"int32_t {fn}({macro} const int32_t *p) {extra_req} _ensures(1) {{ return p ? *p : 0; }}\n")
                    if ann_k in ("array", "nullable", "mutable"):
                        expected_verified_rows.add(fn)
                else:  # StructWithPtr
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ int32_t *p; int32_t v; }} S_{ridx};\n"
                        f"int32_t {fn}({macro} S_{ridx} *s) _ensures(1) {{ return s ? s->v : 0; }}\n"
                    )
            elif loc == "Typedef":
                if tshape == "Scalar":
                    tu_lines.append(
                        f"typedef {macro} int32_t td_{ridx};\n"
                        f"int32_t {fn}(td_{ridx} x) _ensures(1) {{ return x; }}\n"
                    )
                elif tshape == "Pointer":
                    tu_lines.append(
                        f"typedef {macro} const int32_t *td_{ridx};\n"
                        f"int32_t {fn}(td_{ridx} p) _ensures(1) {{ return p ? *p : 0; }}\n"
                    )
                else:
                    tu_lines.append(
                        f"typedef {macro} int32_t *td_{ridx};\n"
                        f"typedef struct S_{ridx} {{ td_{ridx} p; int32_t v; }} S_{ridx};\n"
                        f"int32_t {fn}(S_{ridx} *s) _ensures(1) {{ return s->v; }}\n"
                    )
            elif loc == "StructField":
                if tshape == "Scalar":
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ {macro} int32_t v; }} S_{ridx};\n"
                        f"int32_t {fn}(const S_{ridx} *s) _ensures(1) {{ return s->v; }}\n"
                    )
                elif tshape == "Pointer":
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ {macro} const int32_t *p; size_t n; }} S_{ridx};\n"
                        f"int32_t {fn}(const S_{ridx} *s) _requires(s->p._length >= s->n) _ensures(1) {{ return (int32_t)s->n; }}\n"
                    )
                    if ann_k == "array":
                        expected_verified_rows.add(fn)
                else:
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ {macro} int32_t *p; int32_t *q; }} S_{ridx};\n"
                        f"int32_t {fn}(const S_{ridx} *s) _ensures(1) {{ (void)s; return 0; }}\n"
                    )
            else:  # Body
                if tshape == "StructWithPtr":
                    tu_lines.append(
                        f"typedef struct S_{ridx} {{ int32_t *p; int32_t v; }} S_{ridx};\n"
                        f"int32_t {fn}(S_{ridx} *s) _ensures(1) {{ {macro} int32_t t = s->v; return t; }}\n"
                    )
                else:
                    tu_lines.append(
                        f"int32_t {fn}(int32_t x) _ensures(1) {{ {macro} int32_t t = x; return t; }}\n"
                    )

        ann_tu_c = ann_dir / "pal_ann_matrix.c"
        ann_tu_c.write_text("".join(tu_lines), encoding="utf-8")
        orig_pal_fn2 = pv.run_pal_and_fstar
        pv.run_pal_and_fstar = lambda *a, **kw: (True, "mock-verified")
        try:
            ann_res = pv.verify_file(
                ann_tu_c, [f"-I{ann_dir}"], ann_dir / "cache", False, use_cache=False
            )["functions"]
        finally:
            pv.run_pal_and_fstar = orig_pal_fn2

        for ridx, row in enumerate(ann_rows):
            fn = f"pict_ann_{ridx}"
            fe = ann_res[fn]
            if fn in expected_verified_rows:
                assert fe["status"] == "verified", f"ann_matrix row {ridx} {row} expected verified: {fe}"
            else:
                assert fe["status"] == "unverified", f"ann_matrix row {ridx} {row} MUST be rejected: {fe}"
        print(f"[PASS] PAL annotation allowlist PICT matrix ({len(ann_rows)} cases) verified")

        # 18. libFuzzer crash-* artifact preservation & stack trace test
        fuzz_dir = td_path / "fuzz_crash"
        fuzz_dir.mkdir()
        fuzz_c = fuzz_dir / "fuzz_oob.c"
        fuzz_c.write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n"
            "extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
            "    if (size >= 1) {\n"
            "        uint16_t *src = (uint16_t *)calloc(8, sizeof(uint16_t));\n"
            "        int32_t *dst = (int32_t *)calloc(4, sizeof(int32_t));\n"
            "        add_one_u16(dst, src, 8);\n"
            "        free(src); free(dst);\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        fuzz_bin = fuzz_dir / "fuzz_oob_bin"
        # Probe plain clang libFuzzer support first so PGS build failures are never masked as SKIP
        probe_c = fuzz_dir / "fuzz_probe.c"
        probe_c.write_text("#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t s){(void)d;(void)s;return 0;}\n", encoding="utf-8")
        r_probe = run([PGS_CC, "-O1", "-fsanitize=fuzzer", str(probe_c), "-o", str(fuzz_dir / "probe_bin")])
        if r_probe.returncode == 0:
            r_fb = run([
                PGS_CC, f"--pgs-cert={cert_path}", "--pgs-strict", "-O2",
                "-fsanitize=address,undefined,fuzzer", "-fno-sanitize-recover=all",
                str(kern_c), str(fuzz_c), "-o", str(fuzz_bin),
            ])
            assert r_fb.returncode == 0, f"libFuzzer PGS build failed:\n{r_fb.stderr}"
            art_dir = fuzz_dir / "artifacts"
            art_dir.mkdir()
            r_fr = run([str(fuzz_bin), f"-artifact_prefix={art_dir}/", "-runs=10"])
            assert r_fr.returncode != 0, "expected libFuzzer boundary crash"
            crashes = list(art_dir.glob("crash-*"))
            assert len(crashes) >= 1, f"expected crash-* artifact in {art_dir}, stderr:\n{r_fr.stderr}"
            assert "ProofGuidedSanitizer: region-poisoned" in r_fr.stderr, r_fr.stderr
            assert "#0 " in r_fr.stderr, f"expected stack trace in stderr:\n{r_fr.stderr}"
            print(f"[PASS] libFuzzer saved crash artifact ({crashes[0].name}) and printed stack trace")
        else:
            print("[SKIP] libFuzzer runtime unavailable in this compiler environment")

        # 19. C2PULSE preprocessor equivalence, built-in _Bool/bool normalization, & diagnostics PICT matrix
        assert pv.extract_cli_defines(
            ["-DFOO", "-DBAR=2", "-D", "BAZ=3", "-DFN(x)=((x)+1)", "-UBAR", "-UFN", "-U", "NONEXIST"]
        ) == [
            "FOO=1",
            "BAZ=3",
        ]
        multiline_fn = (
            "static inline int f(int x) {\n"
            "#if !defined(C2PULSE) && \\\n"
            "    !defined(SCALAR_ONLY) && __has_builtin(__builtin_bswap32) && __has_include(<stdbool.h>)\n"
            "    return x + 1;\n"
            "#else\n"
            "    return x + 2;\n"
            "#endif\n"
            "}\n"
        )
        ml_dirs = pv.find_c2pulse_directives(multiline_fn, base_line=10)
        assert len(ml_dirs) == 1 and ml_dirs[0]["line"] == 11, ml_dirs
        assert ml_dirs[0]["macros"] == ["SCALAR_ONLY"], ml_dirs

        elif_fn = (
            "static inline int g(int x) {\n"
            "#ifdef C2PULSE\n"
            "    return x + 1;\n"
            "#elif defined(FALLBACK_GUARD)\n"
            "    return x + 2;\n"
            "#else\n"
            "    return x + 3;\n"
            "#endif\n"
            "}\n"
        )
        elif_dirs = pv.find_c2pulse_directives(elif_fn, base_line=20)
        assert len(elif_dirs) == 2 and elif_dirs[1]["line"] == 23 and elif_dirs[1]["macros"] == ["FALLBACK_GUARD"], elif_dirs

        # Compound #if ... C2PULSE followed by sibling #elif and char literal exclusion
        comp_elif_fn = (
            "static inline int h(int x) {\n"
            "#if !defined(C2PULSE) && (FLAG_A == 'A')\n"
            "    return x + 1;\n"
            "#elif defined(FLAG_B)\n"
            "    return x + 2;\n"
            "#else\n"
            "    return x + 3;\n"
            "#endif\n"
            "}\n"
        )
        comp_dirs = pv.find_c2pulse_directives(comp_elif_fn, base_line=30)
        assert len(comp_dirs) == 2, comp_dirs
        assert comp_dirs[0]["macros"] == ["FLAG_A"] and comp_dirs[1]["macros"] == ["FLAG_B"], comp_dirs

        # Line-splice without space (#ifd\nef), leading/inner comment, and %: digraph detection
        obf_fn = (
            "int obf(int x) {\n"
            "/**/ #ifdef C2PULSE\n"
            "    return x;\n"
            "#else\n"
            "    return x + 1;\n"
            "#endif\n"
            "# /**/ ifd\\\n"
            "ef C2PULSE\n"
            "    return x;\n"
            "#else\n"
            "    return x + 2;\n"
            "#endif\n"
            "%:ifndef C2PULSE\n"
            "    return x + 3;\n"
            "#endif\n"
            "}\n"
        )
        obf_dirs = pv.find_c2pulse_directives(obf_fn, base_line=1)
        assert len(obf_dirs) == 3, obf_dirs

        # Direct unit test of _has_user_bool_type_decl and _Bool/bool AST normalization (both type and argType)
        ast_u = {
            "kind": "FunctionDecl",
            "name": "f",
            "type": {"qualType": "_Bool (const uint8_t *)"},
            "inner": [{"kind": "UnaryExprOrTypeTraitExpr", "argType": {"qualType": "_Bool"}}],
        }
        ast_b = {
            "kind": "FunctionDecl",
            "name": "f",
            "type": {"qualType": "bool (const uint8_t *)"},
            "inner": [{"kind": "UnaryExprOrTypeTraitExpr", "argType": {"qualType": "bool"}}],
        }
        assert pv._canonicalize_ast_strip_pal(ast_u, normalize_builtin_bool=False) != pv._canonicalize_ast_strip_pal(
            ast_b, normalize_builtin_bool=False
        )
        assert pv._canonicalize_ast_strip_pal(ast_u, normalize_builtin_bool=True) == pv._canonicalize_ast_strip_pal(
            ast_b, normalize_builtin_bool=True
        )
        assert not pv._has_user_bool_type_decl(ast_b)
        assert pv._has_user_bool_type_decl({"kind": "TranslationUnitDecl", "inner": [{"kind": "TypedefDecl", "name": "bool"}]})

        c2p_pict_path = REPO / "build" / "pict" / "pgs_c2pulse_equiv.tsv"
        c2p_seed_path = REPO / "models" / "pgs_c2pulse_equiv.seed.tsv"
        c2p_src = c2p_pict_path if c2p_pict_path.exists() else c2p_seed_path
        c2p_lines = [ln.split("\t") for ln in c2p_src.read_text(encoding="utf-8").splitlines() if ln.strip()]
        c2p_keys = c2p_lines[0]
        c2p_rows = [dict(zip(c2p_keys, vals)) for vals in c2p_lines[1:]]
        assert len(c2p_rows) >= 12, f"expected >= 12 c2pulse_equiv PICT rows, got {len(c2p_rows)}"

        c2p_dir = td_path / "c2p_equiv"
        c2p_hdr_dir = c2p_dir / "hdrs"
        c2p_hdr_dir.mkdir(parents=True)
        (c2p_hdr_dir / "pal.h").write_text(
            "#pragma once\n"
            "#ifdef C2PULSE\n"
            "#define _requires(p) __attribute__((annotate(\"pal-requires\")))\n"
            "#define _ensures(p) __attribute__((annotate(\"pal-ensures\")))\n"
            "#define _array __attribute__((annotate(\"pal-array\")))\n"
            "#define _invariant(p) __attribute__((annotate(\"pal-invariant\")))\n"
            "#else\n"
            "#define _requires(p)\n"
            "#define _ensures(p)\n"
            "#define _array\n"
            "#define _invariant(p)\n"
            "#endif\n",
            encoding="utf-8",
        )

        orig_pal_fn3 = pv.run_pal_and_fstar
        pv.run_pal_and_fstar = lambda *a, **kw: (True, "mock-verified")
        try:
            import io as _io
            import contextlib as _ctxlib

            for ridx, row in enumerate(c2p_rows):
                bshape = row["BranchShape"]
                gmacro = row["GuardMacro"]
                bkind = row["BoolKind"]
                hmode = row["HeaderMode"]

                case_dir = c2p_dir / f"case_{ridx}"
                case_hdr_dir = case_dir / "inc"
                case_hdr_dir.mkdir(parents=True)

                preamble_lines = [
                    "#include <stddef.h>\n",
                    "#include <stdint.h>\n",
                    "#include \"pal.h\"\n",
                ]
                if bkind == "StdboolC11":
                    preamble_lines.insert(0, "#include <stdbool.h>\n")
                elif bkind == "TypedefBoolDiv":
                    preamble_lines.insert(
                        0,
                        "#ifdef C2PULSE\n"
                        "typedef int bool;\n"
                        "#else\n"
                        "#include <stdbool.h>\n"
                        "#endif\n",
                    )
                if bshape == "HeaderMacroDiv":
                    preamble_lines.append(
                        "#ifdef C2PULSE\n"
                        "#define HDR_DELTA 1\n"
                        "#else\n"
                        "#define HDR_DELTA 2\n"
                        "#endif\n"
                    )

                ret_type = "bool" if bkind in ("StdboolC11", "TypedefBoolDiv") else "uint32_t"
                ret_true = "1"
                ret_false = "0"
                fn_name = f"c2p_kern_{ridx}"
                qual = "static inline " if hmode == "VerifiedHeader" else ""

                body_lines: list[str] = []
                if bshape == "None":
                    body_lines.append(f"    return (n > 0U && s[0] == 47U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                elif bshape == "GuardAndNotC2P":
                    body_lines.append("#if !defined(C2PULSE) && !defined(GUARD_SCALAR)\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 48U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#else\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 47U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#endif\n")
                elif bshape == "GuardOrC2P":
                    body_lines.append("#if defined(C2PULSE) || defined(GUARD_SCALAR)\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 47U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#else\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 48U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#endif\n")
                elif bshape == "DirectIfndef":
                    body_lines.append("#ifndef C2PULSE\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 48U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#else\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 47U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                    body_lines.append("#endif\n")
                elif bshape == "HeaderMacroDiv":
                    body_lines.append(f"    return (n > 0U && s[0] == (uint8_t)(46U + HDR_DELTA)) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")
                elif bshape == "PurePalGuard":
                    body_lines.append("#ifdef C2PULSE\n")
                    body_lines.append("    _invariant(n <= s._length)\n")
                    body_lines.append("#endif\n")
                    body_lines.append(f"    return (n > 0U && s[0] == 47U) ? ({ret_type}){ret_true} : ({ret_type}){ret_false};\n")

                fn_src = (
                    f"{qual}{ret_type} {fn_name}(_array const uint8_t *s, size_t n)\n"
                    "    _requires(n <= s._length)\n"
                    "{\n"
                    + "".join(body_lines)
                    + "}\n"
                )

                tu_c = case_dir / "tu.c"
                if hmode == "VerifiedHeader":
                    hdr_h = case_hdr_dir / "kern.h"
                    hdr_h.write_text("".join(preamble_lines) + fn_src, encoding="utf-8")
                    tu_c.write_text(
                        f'#include "kern.h"\n'
                        f"{ret_type} call_{fn_name}(const uint8_t *s, size_t n) {{ return {fn_name}(s, n); }}\n",
                        encoding="utf-8",
                    )
                    vdirs = [case_hdr_dir]
                    expected_loc_file = str(hdr_h.resolve())
                else:
                    tu_c.write_text("".join(preamble_lines) + fn_src, encoding="utf-8")
                    vdirs = []
                    expected_loc_file = str(tu_c.resolve())

                cflags = [f"-I{c2p_hdr_dir}", f"-I{case_hdr_dir}"]
                if bkind in ("StdboolC11", "TypedefBoolDiv"):
                    cflags.append("-std=c11")
                if gmacro == "Defined":
                    cflags.append("-DGUARD_SCALAR")

                stderr_buf = _io.StringIO()
                with _ctxlib.redirect_stderr(stderr_buf):
                    res = pv.verify_file(
                        tu_c,
                        cflags,
                        case_dir / "cache",
                        verbose=True,
                        use_cache=False,
                        verify_headers=vdirs,
                    )
                fe = res["functions"][fn_name]
                stderr_txt = stderr_buf.getvalue()

                if bkind == "TypedefBoolDiv":
                    assert fe["status"] == "unverified", f"TypedefBoolDiv MUST fail-closed: row={row} fe={fe}"
                    assert fe["reason"] in (
                        "c2pulse_ast_divergence",
                        "c2pulse_preprocessed_body_mismatch",
                    ), (row, fe)
                    assert "diagnostic" in fe and expected_loc_file in fe["diagnostic"]["location"], (row, fe)
                elif bshape in ("None", "PurePalGuard"):
                    assert fe["status"] == "verified", f"expected verified: row={row} fe={fe}"
                elif bshape in ("GuardAndNotC2P", "GuardOrC2P"):
                    if gmacro == "Defined":
                        assert fe["status"] == "verified", f"expected scalar/guarded verified: row={row} fe={fe}"
                    else:
                        assert fe["status"] == "unverified" and fe["reason"] == "c2pulse_preprocessor_divergence", (row, fe)
                        diag = fe.get("diagnostic", {})
                        assert diag.get("location", "").startswith(expected_loc_file + ":"), (row, diag)
                        assert "GUARD_SCALAR" in diag.get("directive", ""), (row, diag)
                        assert diag.get("macros", {}).get("GUARD_SCALAR") == "undefined", (row, diag)
                        assert "GUARD_SCALAR=undefined" in stderr_txt and expected_loc_file in stderr_txt, (row, stderr_txt)
                elif bshape == "DirectIfndef":
                    assert fe["status"] == "unverified" and fe["reason"] == "c2pulse_preprocessor_divergence", (row, fe)
                    diag = fe.get("diagnostic", {})
                    assert diag.get("location", "").startswith(expected_loc_file + ":"), (row, diag)
                    assert "#ifndef C2PULSE" in diag.get("directive", ""), (row, diag)
                    if gmacro == "Defined":
                        assert "GUARD_SCALAR=1" in diag.get("active_defines", []), (row, diag)
                        assert "GUARD_SCALAR=1" in stderr_txt, (row, stderr_txt)
                elif bshape == "HeaderMacroDiv":
                    assert fe["status"] == "unverified" and fe["reason"] == "c2pulse_preprocessed_body_mismatch", (row, fe)
                    diag = fe.get("diagnostic", {})
                    assert diag.get("location", "").startswith(expected_loc_file + ":"), (row, diag)
        finally:
            pv.run_pal_and_fstar = orig_pal_fn3

        # Review-driven soundness & point-in-time macro diagnostic regressions (M1, M2, M3, S1, -dD undef/redef)
        sig_dir = td_path / "sig_soundness"
        sig_dir.mkdir()
        sig_c = sig_dir / "sig_cases.c"
        sig_c.write_text(
            '#include <stddef.h>\n'
            '#include <stdint.h>\n'
            '#include "pal.h"\n'
            '#define REQ_STRONG _requires(n <= s._length && n == 0)\n'
            'int m1_weak_req(_array const uint8_t *s, size_t n)\n'
            '#ifdef C2PULSE\n'
            '    REQ_STRONG\n'
            '#else\n'
            '    _requires(n <= s._length)\n'
            '#endif\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            'int m2_static_bound(\n'
            '#ifdef C2PULSE\n'
            '    _array const uint8_t s[static 1],\n'
            '#else\n'
            '    _array const uint8_t s[static 4096],\n'
            '#endif\n'
            '    size_t n) _requires(n <= s._length)\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            'int m3_nonnull_sig(_array const uint8_t *s, size_t n, const uint8_t *p)\n'
            '#ifdef C2PULSE\n'
            '    __attribute__((nonnull(1)))\n'
            '#else\n'
            '    __attribute__((nonnull(1, 3)))\n'
            '#endif\n'
            '    _requires(n <= s._length)\n'
            '{ (void)p; return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            'int s1_if1_req(_array const uint8_t *s, size_t n)\n'
            '#if 1\n'
            '    REQ_STRONG\n'
            '#else\n'
            '    _requires(n <= s._length)\n'
            '#endif\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            '#define POINT_G 1\n'
            'int diag_point_1(_array const uint8_t *s, size_t n) _requires(n <= s._length) {\n'
            '#if !defined(C2PULSE) && (POINT_G == 1)\n'
            '    return n > 0U ? (int)s[0] + 1 : 1;\n'
            '#else\n'
            '    return n > 0U ? (int)s[0] : 0;\n'
            '#endif\n'
            '}\n'
            '#undef POINT_G\n'
            '#define POINT_G 2\n'
            'int diag_point_2(_array const uint8_t *s, size_t n) _requires(n <= s._length) {\n'
            '#if !defined(C2PULSE) && (POINT_G == 2)\n'
            '    return n > 0U ? (int)s[0] + 2 : 2;\n'
            '#else\n'
            '    return n > 0U ? (int)s[0] : 0;\n'
            '#endif\n'
            '}\n'
            '#undef POINT_G\n'
            '\n'
            '/* R2 regressions: comment-brace M1, split-head M2, digraph/comment M3, macro-sig S1, pop_macro */\n'
            'int r2_m1_comment_brace(_array const uint8_t *s, size_t n, const uint8_t *p)\n'
            '    _requires(n <= s._length) /* { */\n'
            '#ifdef C2PULSE\n'
            '    __attribute__((nonnull(1)))\n'
            '#else\n'
            '    __attribute__((nonnull(1, 3)))\n'
            '#endif\n'
            '{ (void)p; return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            '#if 1\n'
            'int r2_m2_head_if1(_array const uint8_t *s, size_t n) REQ_STRONG\n'
            '#else\n'
            'int r2_m2_head_if1(_array const uint8_t *s, size_t n) _requires(n <= s._length)\n'
            '#endif\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            '#ifdef C2PULSE\n'
            'int r2_m2_head_static(_array const uint8_t s[static 1], size_t n) _requires(n <= s._length)\n'
            '#else\n'
            'int r2_m2_head_static(_array const uint8_t s[static 4096], size_t n) _requires(n <= s._length)\n'
            '#endif\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            'int r2_m3_digraph_sig(_array const uint8_t *s, size_t n, const uint8_t *p)\n'
            '    _requires(n <= s._length)\n'
            '%:ifdef C2PULSE\n'
            '    __attribute__((nonnull(1)))\n'
            '%:else\n'
            '    __attribute__((nonnull(1, 3)))\n'
            '%:endif\n'
            '{ (void)p; return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            '#ifdef C2PULSE\n'
            '#define EXT_BND 1\n'
            '#else\n'
            '#define EXT_BND 4096\n'
            '#endif\n'
            'int r2_s1_macro_static(_array const uint8_t s[static EXT_BND], size_t n) _requires(n <= s._length)\n'
            '{ return n > 0U ? (int)s[0] : 0; }\n'
            '\n'
            '#define POP_G 1\n'
            '#pragma push_macro("POP_G")\n'
            '#undef POP_G\n'
            '#define POP_G 2\n'
            '#pragma pop_macro("POP_G")\n'
            'int r2_pop_macro(_array const uint8_t *s, size_t n) _requires(n <= s._length) {\n'
            '#if !defined(C2PULSE) && (POP_G == 1)\n'
            '    return n > 0U ? (int)s[0] + 1 : 1;\n'
            '#else\n'
            '    return n > 0U ? (int)s[0] : 0;\n'
            '#endif\n'
            '}\n',
            encoding="utf-8",
        )
        orig_pal_fn4 = pv.run_pal_and_fstar
        pv.run_pal_and_fstar = lambda *a, **kw: (True, "mock-verified")
        try:
            sig_res = pv.verify_file(
                sig_c, [f"-I{c2p_hdr_dir}"], sig_dir / "cache", verbose=False, use_cache=False
            )["functions"]
        finally:
            pv.run_pal_and_fstar = orig_pal_fn4
        assert sig_res["m1_weak_req"]["status"] == "unverified" and sig_res["m1_weak_req"]["reason"] == "c2pulse_preprocessor_divergence", sig_res["m1_weak_req"]
        assert sig_res["m2_static_bound"]["status"] == "unverified" and sig_res["m2_static_bound"]["reason"] == "c2pulse_preprocessor_divergence", sig_res["m2_static_bound"]
        assert sig_res["m3_nonnull_sig"]["status"] == "unverified" and sig_res["m3_nonnull_sig"]["reason"] == "c2pulse_preprocessor_divergence", sig_res["m3_nonnull_sig"]
        assert sig_res["s1_if1_req"]["status"] == "unverified" and sig_res["s1_if1_req"]["reason"] == "signature_preprocessor_conditional", sig_res["s1_if1_req"]
        assert sig_res["diag_point_1"]["status"] == "unverified" and sig_res["diag_point_1"]["diagnostic"]["macros"]["POINT_G"] == "defined(1)", sig_res["diag_point_1"]
        assert sig_res["diag_point_2"]["status"] == "unverified" and sig_res["diag_point_2"]["diagnostic"]["macros"]["POINT_G"] == "defined(2)", sig_res["diag_point_2"]
        assert sig_res["r2_m1_comment_brace"]["status"] == "unverified" and sig_res["r2_m1_comment_brace"]["reason"] == "c2pulse_preprocessor_divergence", sig_res["r2_m1_comment_brace"]
        assert sig_res["r2_m2_head_if1"]["status"] == "unverified" and sig_res["r2_m2_head_if1"]["reason"] == "signature_preprocessor_conditional", sig_res["r2_m2_head_if1"]
        assert sig_res["r2_m2_head_static"]["status"] == "unverified", sig_res["r2_m2_head_static"]
        assert sig_res["r2_m3_digraph_sig"]["status"] == "unverified" and sig_res["r2_m3_digraph_sig"]["reason"] == "c2pulse_preprocessor_divergence", sig_res["r2_m3_digraph_sig"]
        assert sig_res["r2_s1_macro_static"]["status"] == "unverified" and sig_res["r2_s1_macro_static"]["reason"] == "c2pulse_preprocessed_body_mismatch", sig_res["r2_s1_macro_static"]
        assert sig_res["r2_pop_macro"]["status"] == "unverified" and sig_res["r2_pop_macro"]["diagnostic"]["macros"]["POP_G"] == "unknown", sig_res["r2_pop_macro"]
        print(f"[PASS] C2PULSE preprocessor equivalence, signature soundness (M1-M3/S1/R2), & point-in-time macro diagnostics ({len(c2p_rows)} PICT + 12 regressions) verified")

    print("\nALL PORTABLE CI TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
