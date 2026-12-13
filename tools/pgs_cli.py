#!/usr/bin/env python3
"""
Shared CLI flag parsing and TU SHA-256 utilities for pgs-cc and pgs-verify.
Ensures both the compiler driver and the verifier handle joined (-Ifoo, -DFOO)
and separated (-I foo, -D FOO, -U FOO, -isystem dir, -include file, -std=...)
preprocessor/ABI/dependency/linker flags and raw .i TU SHA-256 hashing identically.
"""

import hashlib
import re
from typing import List, Tuple

ABI_FLAG_PREFIXES = (
    "-fpack-struct",
    "-fshort-enums",
    "-fshort-wchar",
    "-funsigned-char",
    "-fsigned-char",
    "-fstrict-aliasing",
    "-fno-strict-aliasing",
    "-m32",
    "-m64",
)

DEP_VALUE_FLAGS = ("-MF", "-MT", "-MQ")
DEP_BOOL_FLAGS = ("-M", "-MM", "-MD", "-MMD", "-MP", "-MG")

# Preprocessor flags taking a separate value argument (checked before joined forms).
PP_VALUE_FLAGS = (
    "-I",
    "-D",
    "-U",
    "-isystem",
    "-isystem-after",
    "-include",
    "-include-pch",
    "-iquote",
    "-idirafter",
    "-imacros",
    "-iframework",
    "-iframeworkwithsysroot",
    "-iprefix",
    "-iwithprefix",
    "-iwithprefixbefore",
    "-F",
    "-Xpreprocessor",
)

# Preprocessor value flags that also accept a joined form (e.g. -Ifoo, -DFOO, -isystemdir).
PP_JOINED_PREFIXES = (
    "-I",
    "-D",
    "-U",
    "-isystem",
    "-include",
    "-iquote",
    "-idirafter",
    "-imacros",
    "-iframework",
    "-iprefix",
    "-iwithprefixbefore",
    "-iwithprefix",
    "-F",
)

PP_BOOL_FLAGS = ("-nostdinc", "-nostdinc++", "-undef")

# Linker-only flags that must not be passed to intermediate -c compilation steps.
LINK_VALUE_FLAGS = (
    "-L",
    "-l",
    "-framework",
    "-weak_framework",
    "-Xlinker",
    "-rpath",
    "-install_name",
    "-exported_symbols_list",
    "-u",
)

LINK_JOINED_PREFIXES = ("-L", "-l", "-Wl,")

LINK_BOOL_FLAGS = (
    "-rdynamic",
    "-pie",
    "-no-pie",
    "-static",
    "-shared",
    "-dynamiclib",
    "-dead_strip",
)

# Non-PP / non-link flags that consume the following argument as their operand.
OTHER_VALUE_FLAGS = (
    "-o",
    "-target",
    "-isysroot",
    "-arch",
    "-x",
    "-mllvm",
    "-Xclang",
    "-Xassembler",
    "-MF",
    "-MT",
    "-MQ",
)

ALL_VALUE_FLAGS = tuple(dict.fromkeys((*PP_VALUE_FLAGS, *DEP_VALUE_FLAGS, *LINK_VALUE_FLAGS, *OTHER_VALUE_FLAGS)))

# Clang/GCC preprocessor linemarker: `# <line> "<file>" [flags...]`
_LINEMARKER_RE = re.compile(r'^# \d+ "(?:[^"\\]|\\.)*"(?: [1-4])*$')


def extract_abi_flags(flags: List[str]) -> List[str]:
    """Return layout/ABI-affecting flags in original command-line order (last flag wins)."""
    return [f for f in flags if f.startswith(ABI_FLAG_PREFIXES)]


def extract_warning_flags(flags: List[str]) -> List[str]:
    """Extract compiler warning flags (-W*, -w) excluding passthroughs and option operands."""
    out: List[str] = []
    i = 0
    n = len(flags)
    while i < n:
        a = flags[i]
        if a in ALL_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        if a == "-w" or (a.startswith("-W") and not a.startswith(("-Wl,", "-Wp,", "-Wa,"))):
            out.append(a)
        i += 1
    return out


def strip_linemarkers_for_analysis(pp_text: str) -> str:
    """
    Strip Clang/GCC preprocessor linemarkers ONLY for text-based AST/body comparison in pgs-verify.
    Uses explicit LF splitting (never str.splitlines()) so Unicode separators such as U+2028/U+2029
    inside C string literals are never altered. Never use this for TU SHA-256 hashing.
    """
    return "\n".join(
        line
        for line in pp_text.split("\n")
        if not _LINEMARKER_RE.match(line)
    )


def compute_tu_sha256(target_triple: str, abi_flags: List[str], pp_bytes: bytes) -> str:
    """
    Compute the deterministic TU SHA-256 binding target triple, ordered ABI flags, and the exact
    raw bytes of the linemarker-preserving preprocessed (.i) snapshot compiled by Clang.
    """
    tu_header = (target_triple + "\n" + (" ".join(abi_flags) + "\n" if abi_flags else "")).encode("utf-8")
    return hashlib.sha256(tu_header + pp_bytes).hexdigest()


def _is_pp_joined_flag(arg: str) -> bool:
    return any(arg.startswith(p) and len(arg) > len(p) for p in PP_JOINED_PREFIXES)


def strip_pp_only_flags(args: List[str], *, keep_framework: bool = False) -> List[str]:
    """
    Remove preprocessor-only flags from an argument list when compiling an already-preprocessed
    `.i` file (or linking `.o`-only inputs), preventing `-Werror,-Wunused-command-line-argument`.
    Preserves `-std=` / `--std=`, paired operands of non-PP options (e.g. `-Xlinker -I`),
    and optionally `-F` for linking.
    """
    out: List[str] = []
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        if (a in LINK_VALUE_FLAGS or a in OTHER_VALUE_FLAGS) and i + 1 < n:
            out.extend([a, args[i + 1]])
            i += 2
            continue
        if a == "-F" and i + 1 < n:
            if keep_framework:
                out.extend([a, args[i + 1]])
            i += 2
            continue
        if a.startswith("-F") and len(a) > 2:
            if keep_framework:
                out.append(a)
            i += 1
            continue
        if a in PP_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        if a in PP_BOOL_FLAGS or a.startswith("-Wp,") or _is_pp_joined_flag(a):
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def strip_lang_flags(args: List[str], *, all_lang: bool = False) -> List[str]:
    """
    Remove `-x <lang>` / `-x<lang>` language-override flags so already-preprocessed `.i`
    snapshots or rewritten temporary `.o` objects are not misparsed as raw C source.
    When `all_lang` is False, removes only `-x c` / `-xc` (preserving e.g. `-x c++`).
    """
    out: List[str] = []
    i = 0
    n = len(args)
    non_x_value_flags = tuple(f for f in ALL_VALUE_FLAGS if f != "-x")
    while i < n:
        a = args[i]
        if a in non_x_value_flags and i + 1 < n:
            out.extend([a, args[i + 1]])
            i += 2
            continue
        if a == "-x" and i + 1 < n:
            lang = args[i + 1]
            if all_lang or lang == "c":
                i += 2
                continue
            out.extend([a, lang])
            i += 2
            continue
        if a.startswith("-x") and len(a) > 2:
            lang = a[2:]
            if all_lang or lang == "c":
                i += 1
                continue
        out.append(a)
        i += 1
    return out


def strip_link_only_flags(args: List[str]) -> List[str]:
    """
    Remove linker-only flags (and their separate operands) plus object/archive inputs
    when constructing intermediate `-c` compilation commands in compile+link mode,
    while preserving paired operands of non-link flags (e.g. `-include config.a`, `-isystem d.dylib`).
    """
    out: List[str] = []
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        if (a in PP_VALUE_FLAGS or a in OTHER_VALUE_FLAGS) and i + 1 < n:
            out.extend([a, args[i + 1]])
            i += 2
            continue
        if a in LINK_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        if (
            a in LINK_BOOL_FLAGS
            or any(a.startswith(p) and len(a) > len(p) for p in LINK_JOINED_PREFIXES)
            or a.endswith((".o", ".a", ".so", ".dylib"))
        ):
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def split_clang_flags(
    args: List[str],
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """
    Classify Clang arguments into:
      - pp_flags: preprocessor & language flags (-I, -D, -U, -isystem, -include, -std=..., etc.)
      - dep_flags: dependency generation flags (-MMD, -MD, -MF, -MT, -MQ, -MP, ...)
      - abi_flags: layout/ABI-affecting flags (-fpack-struct*, -fshort-enums, ...)
      - compile_no_dep: args with dep_flags stripped (for raw .c/.cpp compilation or linking)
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

        # 1.5. Non-PP flags that consume a separate operand (e.g. -Xlinker -I, -o out.o)
        if (a in LINK_VALUE_FLAGS or a in OTHER_VALUE_FLAGS) and i + 1 < n:
            compile_no_dep.extend([a, args[i + 1]])
            i += 2
            continue

        # 2. Preprocessor flags: check exact separated form BEFORE prefix joined form!
        if a in PP_VALUE_FLAGS and i + 1 < n:
            pp_flags.extend([a, args[i + 1]])
            compile_no_dep.extend([a, args[i + 1]])
            i += 2
            continue
        if (
            a in PP_BOOL_FLAGS
            or a.startswith("-Wp,")
            or _is_pp_joined_flag(a)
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

    return pp_flags, dep_flags, abi_flags, compile_no_dep
