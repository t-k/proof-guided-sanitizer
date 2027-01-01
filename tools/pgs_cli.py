#!/usr/bin/env python3
"""
Shared CLI flag parsing and TU SHA-256 utilities for pgs-cc and pgs-verify.
Ensures both the compiler driver and the verifier handle joined (-Ifoo, -DFOO)
and separated (-I foo, -D FOO, -U FOO, -isystem dir, -include file, -std=...)
preprocessor/ABI/dependency/linker flags and raw .i TU SHA-256 hashing identically.
"""

from pathlib import Path
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

ABI_FLAG_PREFIXES = (
    "-fpack-struct",
    "-fshort-enums",
    "-fshort-wchar",
    "-funsigned-char",
    "-fsigned-char",
    "-fno-signed-char",
    "-fno-unsigned-char",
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
    "--std",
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


def _flag_groups(flags: List[str]):
    i = 0
    while i < len(flags):
        end = i + (2 if flags[i] in ALL_VALUE_FLAGS else 1)
        yield flags[i:end]
        i = end


def extract_sanitizer_pp_flags(flags: List[str]) -> List[str]:
    return [g[0] for g in _flag_groups(flags) if g[0].startswith(("-fsanitize=", "-fno-sanitize="))]


def effective_sanitizer_pp_flags(flags: List[str]) -> List[str]:
    result = extract_sanitizer_pp_flags(flags)
    if not any(flag.startswith("-fsanitize=") for flag in result):
        result.insert(0, "-fsanitize=address,undefined")
    return result


def _include_dir(group, prefixes):
    flag = group[0]
    if flag in ALL_VALUE_FLAGS:
        return group[1] if flag in prefixes and len(group) == 2 else None
    return next((flag[len(p):] for p in prefixes if flag.startswith(p)), None)


def pal_include_flags(pal_root: str, user_flags: List[str], src_paths: Optional[List[Path]] = None) -> List[str]:
    if not Path(pal_root, "examples").exists():
        return []
    dirs = []  # Quote-only paths cannot supply <pal.h> for every translation unit.
    for group in _flag_groups(user_flags):
        directory = _include_dir(group, ("-I", "-isystem-after", "-isystem", "-idirafter"))
        if directory is not None:
            dirs.append(Path(directory))
    return [] if any((d / "pal.h").is_file() for d in dirs) else [f"-I{pal_root}/examples"]


def rewrite_iquote_for_pal(flags: List[str]) -> Tuple[List[str], bool]:
    quotes, other = [], []
    for group in _flag_groups(flags):
        directory = _include_dir(group, ("-iquote",))
        if directory is None:
            other.extend(group)
        else:
            quotes.extend(["-I", directory])
    return quotes + other, bool(quotes)


def extract_abi_flags(flags: List[str]) -> List[str]:
    """Return layout/ABI-affecting flags in original command-line order (skipping option operands)."""
    return split_clang_flags(flags)[2]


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
        if a == "--std" and i + 1 < n:
            out.extend([a, args[i + 1]])
            i += 2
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


_VERIFY_VALUE_OPTS = ("-o", "--out", "--cache-dir", "--key-file", "--pulse-equiv-root", "--verify-headers")
_VERIFY_BOOL_OPTS = ("-v", "--verbose", "--pulse-equiv", "-h", "--help")
_VERIFY_LONG_VALUE_OPTS = ("--out", "--cache-dir", "--key-file", "--pulse-equiv-root", "--verify-headers")
_VERIFY_LONG_BOOL_OPTS = ("--verbose", "--pulse-equiv", "--help")
_VERIFY_ALL_LONG_OPTS = (*_VERIFY_LONG_VALUE_OPTS, *_VERIFY_LONG_BOOL_OPTS)


def _match_verify_long_opt(arg: str) -> Optional[str]:
    """
    Match a `--...` argument against pgs-verify's long options (including unambiguous
    argparse prefix abbreviations such as `--key-f=key`).
    Returns:
      - "value_eq" / "value_sep" / "bool" / "ambiguous" if it targets a pgs-verify option
      - None if it is not a pgs-verify long option
    """
    if not arg.startswith("--") or len(arg) <= 2:
        return None
    has_eq = "=" in arg
    opt_name = arg.split("=", 1)[0]
    matches = [opt for opt in _VERIFY_ALL_LONG_OPTS if opt.startswith(opt_name)]
    if not matches:
        return None
    if len(matches) > 1:
        return "ambiguous"
    matched = matches[0]
    if matched in _VERIFY_LONG_VALUE_OPTS:
        return "value_eq" if has_eq else "value_sep"
    return "bool"


def split_verify_argv(raw_argv: List[str]) -> Tuple[List[str], List[str]]:
    """
    Split pgs-verify argv on the first `--` separator into:
      - pgs_argv: arguments parsed by pgs-verify (options, source files, direct clang flags)
      - passthrough_flags: compiler flags after `--` (never treated as source files when
        source files are already given before `--`)
    """
    if "--" in raw_argv:
        idx = raw_argv.index("--")
        return raw_argv[:idx], raw_argv[idx + 1 :]
    return list(raw_argv), []


def split_verify_cli_args(raw_argv: List[str]) -> Tuple[List[str], List[str], List[str]]:
    """
    Single-pass CLI splitter for pgs-verify returning (verify_opts, files, all_clang_flags):
      - Recognizes pgs-verify's own options before `--` (including `-ocert.json` and
        unambiguous argparse prefix abbreviations like `--key-f=key`) without stealing
        operands of value-taking Clang flags (e.g. `-Xlinker -v a.c`).
      - Validates value-taking flags on each side of `--` independently so a missing
        operand before `--` (e.g. `-isysroot -- -Werror`) is never silently filled from
        after `--`.
      - Supports both the new `pgs-verify -o cert.json a.c -- <cc-flags>` syntax and the
        legacy `pgs-verify -o cert.json -- a.c` syntax when no files appear before `--`.
    """
    pgs_argv, passthrough_flags = split_verify_argv(raw_argv)
    verify_opts: List[str] = []
    files: List[str] = []
    pre_flags: List[str] = []

    i = 0
    n = len(pgs_argv)
    while i < n:
        a = pgs_argv[i]
        if a == "-o":
            if i + 1 < n:
                verify_opts.extend([a, pgs_argv[i + 1]])
                i += 2
            else:
                verify_opts.append(a)
                i += 1
            continue
        if a.startswith("-o") and len(a) > 2:
            verify_opts.append(a)
            i += 1
            continue
        if a in ("-v", "-h"):
            verify_opts.append(a)
            i += 1
            continue
        if a.startswith("-v") and len(a) > 2:
            rest = a[1:]
            if all(ch == "v" for ch in rest):
                verify_opts.append(a)
                i += 1
                continue
            if rest.lstrip("v").startswith("o"):
                after_o = rest.lstrip("v")[1:]
                if after_o:
                    verify_opts.append(a)
                    i += 1
                elif i + 1 < n:
                    verify_opts.extend([a, pgs_argv[i + 1]])
                    i += 2
                else:
                    verify_opts.append(a)
                    i += 1
                continue
        long_kind = _match_verify_long_opt(a)
        if long_kind in ("value_eq", "bool", "ambiguous"):
            verify_opts.append(a)
            i += 1
            continue
        if long_kind == "value_sep":
            if i + 1 < n:
                verify_opts.extend([a, pgs_argv[i + 1]])
                i += 2
            else:
                verify_opts.append(a)
                i += 1
            continue
        if a in ALL_VALUE_FLAGS:
            if i + 1 >= n:
                raise ValueError(f"missing argument after {a}")
            pre_flags.extend([a, pgs_argv[i + 1]])
            i += 2
            continue
        if a.startswith("-"):
            pre_flags.append(a)
            i += 1
            continue
        files.append(a)
        i += 1

    pass_flags: List[str] = []
    if not files and passthrough_flags:
        # Legacy compatibility: `pgs-verify -o cert.json -- source.c`
        j = 0
        m = len(passthrough_flags)
        while j < m:
            a = passthrough_flags[j]
            if a in ALL_VALUE_FLAGS:
                if j + 1 >= m:
                    raise ValueError(f"missing argument after {a}")
                pass_flags.extend([a, passthrough_flags[j + 1]])
                j += 2
                continue
            if a.startswith("-"):
                pass_flags.append(a)
                j += 1
                continue
            files.append(a)
            j += 1
    else:
        # Validate ALL value-taking flags within passthrough_flags independently.
        j = 0
        m = len(passthrough_flags)
        while j < m:
            a = passthrough_flags[j]
            if a in ALL_VALUE_FLAGS:
                if j + 1 >= m:
                    raise ValueError(f"missing argument after {a}")
                j += 2
                continue
            j += 1
        pass_flags = list(passthrough_flags)

    return verify_opts, files, [*pre_flags, *pass_flags]


def extract_verify_files_and_flags(
    pre_remainder: List[str], passthrough_flags: List[str]
) -> Tuple[List[str], List[str]]:
    """
    Separate positional source files from compiler flags in pgs-verify's remainder,
    skipping operands of all value-taking Clang flags so flag values (e.g. `-target <triple>`,
    `-isysroot <sdk>`, `--std c11`, `-o <file>`) are never misclassified as C source files.
    Supports both `files -- <cc-flags>` and legacy `-- files` when no files appear before `--`.
    """
    _, files, all_flags = split_verify_cli_args(
        [*pre_remainder, "--", *passthrough_flags] if passthrough_flags else list(pre_remainder)
    )
    return files, all_flags


def extract_target_and_sysroot_flags(flags: List[str]) -> Tuple[List[str], Optional[str]]:
    """
    Extract `-target <triple>`, `--target=<triple>`, `-arch <arch>` flags and the effective
    `-isysroot <path>` (or joined `-isysroot<path>`) from a Clang argument list without
    misinterpreting operands of other value-taking options. Raises ValueError if `-target`,
    `-arch`, or `-isysroot` lacks its operand.
    """
    target_flags: List[str] = []
    isysroot: Optional[str] = None
    i = 0
    n = len(flags)
    while i < n:
        a = flags[i]
        if a in ("-target", "-arch"):
            if i + 1 >= n:
                raise ValueError(f"missing argument after {a}")
            target_flags.extend([a, flags[i + 1]])
            i += 2
            continue
        if a.startswith("--target="):
            target_flags.append(a)
            i += 1
            continue
        if a == "-isysroot":
            if i + 1 >= n:
                raise ValueError("missing argument after -isysroot")
            isysroot = flags[i + 1]
            i += 2
            continue
        if a.startswith("-isysroot") and len(a) > len("-isysroot"):
            isysroot = a[len("-isysroot") :]
            i += 1
            continue
        if a in ALL_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        i += 1
    return target_flags, isysroot


def strip_std_flags(flags: List[str]) -> List[str]:
    """Remove `-std=...`, `--std=...`, and `--std <val>` while preserving all other flags/operands."""
    out: List[str] = []
    i = 0
    n = len(flags)
    while i < n:
        a = flags[i]
        if a == "--std" and i + 1 < n:
            i += 2
            continue
        if a.startswith(("-std=", "--std=")):
            i += 1
            continue
        if a in ALL_VALUE_FLAGS and i + 1 < n:
            out.extend([a, flags[i + 1]])
            i += 2
            continue
        out.append(a)
        i += 1
    return out


def extract_effective_std(pp_flags: List[str]) -> Optional[str]:
    """Return the last effective C/C++ standard flag normalized as `-std=<val>`, or None."""
    std_val: Optional[str] = None
    i = 0
    n = len(pp_flags)
    while i < n:
        a = pp_flags[i]
        if a == "--std" and i + 1 < n:
            std_val = f"-std={pp_flags[i + 1]}"
            i += 2
            continue
        if a.startswith("--std="):
            std_val = f"-std={a.split('=', 1)[1]}"
            i += 1
            continue
        if a.startswith("-std="):
            std_val = a
            i += 1
            continue
        if a in PP_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        i += 1
    return std_val


def canonicalize_pp_flags(pp_flags: List[str], *, exclude_std: bool = False) -> List[str]:
    """
    Normalize equivalent preprocessor flag spellings (e.g. `-I dir` vs `-Idir`,
    `-D FOO` vs `-DFOO`, `--std c11` vs `-std=c11`) for diagnostic diffing.
    """
    out: List[str] = []
    i = 0
    n = len(pp_flags)
    while i < n:
        a = pp_flags[i]
        if a == "--std" and i + 1 < n:
            if not exclude_std:
                out.append(f"-std={pp_flags[i + 1]}")
            i += 2
            continue
        if a.startswith(("-std=", "--std=")):
            if not exclude_std:
                out.append(f"-std={a.split('=', 1)[1]}")
            i += 1
            continue
        if a in ("-I", "-D", "-U", "-F") and i + 1 < n:
            out.append(f"{a}{pp_flags[i + 1]}")
            i += 2
            continue
        if a in PP_VALUE_FLAGS and i + 1 < n:
            out.append(f"{a} {pp_flags[i + 1]}")
            i += 2
            continue
        out.append(a)
        i += 1
    return out


def sanitize_diagnostic_text(text: str, max_len: int = 400) -> str:
    """Strip control/surrogate characters and bound length for safe UTF-8 single-line diagnostics."""
    cleaned = "".join(
        " " if (ord(ch) < 0x20 or ord(ch) == 0x7F or 0xD800 <= ord(ch) <= 0xDFFF) else ch
        for ch in text
    )
    cleaned = cleaned.encode("utf-8", errors="ignore").decode("utf-8")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def format_tu_mismatch_hint(
    cert_entry: Dict[str, Any],
    actual_triple: str,
    actual_pp_flags: List[str],
    actual_abi_flags: List[str],
    actual_isysroot: Optional[str] = None,
    actual_san_flags: Optional[List[str]] = None,
) -> str:
    """
    Build an actionable diagnostic hint explaining likely causes of a TU SHA-256 mismatch
    between `pgs-verify` and `pgs-cc`. Used purely for diagnostics (never affects fail-closed).
    """
    hints: List[str] = []

    if actual_san_flags is not None and cert_entry.get("san_flags", actual_san_flags) != actual_san_flags:
        hints.append("sanitizer flags differ")
    cert_triple = cert_entry.get("target_triple")
    if isinstance(cert_triple, str) and cert_triple and cert_triple != actual_triple:
        hints.append(f"target triple differs (cert={cert_triple}, compile={actual_triple})")

    if "isysroot" in cert_entry:
        cert_sdk = cert_entry.get("isysroot")
        if (cert_sdk is None or isinstance(cert_sdk, str)) and cert_sdk != actual_isysroot:
            hints.append(
                f"SDK/isysroot differs (cert={cert_sdk or '<default>'}, compile={actual_isysroot or '<default>'})"
            )

    raw_cert_pp = cert_entry.get("pp_flags")
    raw_cert_abi = cert_entry.get("abi_flags")
    has_cert_pp = isinstance(raw_cert_pp, list) and all(isinstance(x, str) for x in raw_cert_pp)
    has_cert_abi = isinstance(raw_cert_abi, list) and all(isinstance(x, str) for x in raw_cert_abi)

    actual_std = extract_effective_std(actual_pp_flags)

    if has_cert_pp:
        cert_std = extract_effective_std(raw_cert_pp)
        if cert_std != actual_std:
            cert_s = cert_std or "<default>"
            act_s = actual_std or "<default>"
            if actual_std:
                advice = f"pass {actual_std} to pgs-verify (e.g. pgs-verify ... -- {actual_std})"
            else:
                advice = f"remove {cert_std} from pgs-verify or pass {cert_std} to pgs-cc"
            hints.append(f"language standard differs (cert={cert_s}, compile={act_s}; {advice})")

        cert_non_std = canonicalize_pp_flags(raw_cert_pp, exclude_std=True)
        act_non_std = canonicalize_pp_flags(actual_pp_flags, exclude_std=True)
        if cert_non_std != act_non_std:
            cert_set = set(cert_non_std)
            act_set = set(act_non_std)
            only_compile = [f for f in act_non_std if f not in cert_set]
            only_cert = [f for f in cert_non_std if f not in act_set]
            parts: List[str] = []
            if only_compile:
                parts.append("only in compile: " + " ".join(only_compile[:6]))
            if only_cert:
                parts.append("only in cert: " + " ".join(only_cert[:6]))
            if not parts:
                parts.append("flag order differs")
            hints.append("preprocessor flags differ (" + "; ".join(parts) + ")")
    else:
        if actual_std:
            hints.append(
                f"compile uses {actual_std} (certificate has no recorded flags; "
                f"re-run pgs-verify with matching flags such as -- {actual_std})"
            )

    if has_cert_abi:
        if raw_cert_abi != actual_abi_flags:
            cert_a = " ".join(raw_cert_abi) if raw_cert_abi else "<none>"
            act_a = " ".join(actual_abi_flags) if actual_abi_flags else "<none>"
            hints.append(f"ABI flags differ (cert={cert_a}, compile={act_a})")
    elif actual_abi_flags:
        hints.append(
            f"compile uses ABI flags ({' '.join(actual_abi_flags)}); "
            "pass the same ABI flags to pgs-verify"
        )

    if not hints:
        if has_cert_pp and has_cert_abi:
            std_desc = actual_std or "<default>"
            hints.append(
                f"recorded flags match (std={std_desc}); source/header contents, "
                "macro expansion, or compiler/SDK version changed since pgs-verify"
            )
        else:
            hints.append(
                "check compiler flags (-std=..., -D..., -I..., ABI flags) or source/header changes; "
                "pass matching flags to pgs-verify (e.g. pgs-verify ... -- <cflags>)"
            )

    return sanitize_diagnostic_text("; ".join(hints))
