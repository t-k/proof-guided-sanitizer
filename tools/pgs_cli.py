#!/usr/bin/env python3
"""
Shared CLI flag parsing utilities for pgs-cc and pgs-verify.
Ensures both the compiler driver and the verifier handle joined (-Ifoo, -DFOO)
and separated (-I foo, -D FOO, -U FOO, -isystem dir, -include file, -std=...)
preprocessor/ABI/dependency flags identically.
"""

from typing import List, Tuple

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

DEP_VALUE_FLAGS = ("-MF", "-MT", "-MQ")
DEP_BOOL_FLAGS = ("-M", "-MM", "-MD", "-MMD", "-MP", "-MG")
PP_VALUE_FLAGS = ("-I", "-D", "-U", "-isystem", "-include", "-iquote")


def extract_abi_flags(flags: List[str]) -> List[str]:
    return sorted(f for f in flags if f.startswith(ABI_FLAG_PREFIXES))


def split_clang_flags(
    args: List[str],
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """
    Classify Clang arguments into:
      - pp_flags: preprocessor & language flags (-I, -D, -U, -isystem, -include, -std=...)
      - dep_flags: dependency generation flags (-MMD, -MD, -MF, -MT, -MQ, -MP, ...)
      - abi_flags: layout/ABI-affecting flags (-fpack-struct*, -fshort-enums, ...)
      - compile_only_args: args with dep_flags stripped (safe to pass when compiling .i -> .o)
    """
    pp_flags: List[str] = []
    dep_flags: List[str] = []
    abi_flags: List[str] = []
    compile_no_dep: List[str] = []

    i = 0
    n = len(args)
    while i < n:
        a = args[i]

        # 1. Dependency flags with a separate value (-MF foo.d, -MT target, -MQ target)
        if a in DEP_VALUE_FLAGS and i + 1 < n:
            dep_flags.extend([a, args[i + 1]])
            i += 2
            continue
        if any(a.startswith(f) and len(a) > len(f) for f in DEP_VALUE_FLAGS):
            dep_flags.append(a)
            i += 1
            continue
        if a in DEP_BOOL_FLAGS:
            dep_flags.append(a)
            i += 1
            continue

        # 2. Preprocessor flags: check exact separated form BEFORE prefix joined form!
        if a in PP_VALUE_FLAGS and i + 1 < n:
            pp_flags.extend([a, args[i + 1]])
            compile_no_dep.extend([a, args[i + 1]])
            i += 2
            continue
        if (
            (a.startswith("-I") and len(a) > 2)
            or (a.startswith("-D") and len(a) > 2)
            or (a.startswith("-U") and len(a) > 2)
            or a.startswith("-std=")
            or a.startswith("--std=")
        ):
            pp_flags.append(a)
            compile_no_dep.append(a)
            i += 1
            continue

        # 3. ABI / layout-affecting flags
        if a.startswith(ABI_FLAG_PREFIXES):
            abi_flags.append(a)
            compile_no_dep.append(a)
            i += 1
            continue

        compile_no_dep.append(a)
        i += 1

    return pp_flags, dep_flags, sorted(abi_flags), compile_no_dep
