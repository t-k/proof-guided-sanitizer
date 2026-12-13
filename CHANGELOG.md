# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-13

### Added
- **`targeted-fuzzing` (`libtf_fuzzer` / `tf-cc`) integration**:
  - Added `make bench-fuzz-tf` (seeded 1M-run comparison between standard ASan+UBSan and PGS with `libtf_fuzzer`: 1.39M vs 869k exec/s, **1.61x speedup**), `make test-fuzz-tf` (deterministic boundary OOB crash check), and `make fuzz-rt` (`benchmarks/fuzz_rt_math.c` fuzzing `runtime/pgs_rt.c` boundary arithmetic at ~1.7M–2.1M exec/s).
- **`pulse-equiv` (F*-verified LRAT checker) integration**:
  - Extracted production `pgs_validate_2regions_disjoint_math` in `runtime/pgs_rt.c` and added `verification/pequiv.json` + `verification/rt_equiv_harness.c` (`make equiv-rt`) proving observational equivalence (status, `failed_region`, and byte lengths) on both `arm64` and `x86_64` plus mutation detection against `runtime/pgs_rt.c`.
  - Added `pgs-verify --pulse-equiv` (with `examples/simd_kernels.c`) for 2-stage certification of `#ifdef C2PULSE` optimized kernels (Stage 1: PAL+F* safety on scalar reference; Stage 2: `pequiv-compare.py --mode checked` LRAT equivalence against the exact preprocessed shipped TU, enforcing required alignment, keeping all UBSan checks, and requiring `-O2+` in `PgsPass`).

### Fixed
- **`pgs-cc --pgs-auto-verify` on TUs calling `#ifndef C2PULSE` helpers**: `pgs-verify` now falls back fail-closed to an empty unverified v3 certificate (preserving 100% standard ASan+UBSan) when `-DC2PULSE` AST parsing fails on a valid C translation unit, while still failing on genuine C syntax errors.
- **`pgs-cc` `-x c` leak into `.i` compilation and link steps**: `strip_lang_flags` now removes `-x c`/`-xc` from `.i` compilation and rewritten temporary `.o` link steps (inserting `-x none` before rewritten `.o` inputs in mixed C/C++ builds) so temporary `.o` objects are never misparsed as C source.

## [0.2.0] - 2026-12-13

### Changed
- **Certificate `schema_version` bumped to `3`**: `tu_sha256` now binds the exact raw bytes of the linemarker-preserving `.i` snapshot (`clang -E` without `-P`) along with ordered ABI flags, and `PgsPass` requires a valid 64-hex `tu_sha256` on v3 certificates. Existing `v0.1.0` (`schema_version: 2`) certificates are rejected with an explicit regeneration diagnostic — re-run `pgs-verify` to regenerate certificates.

### Fixed
- **`pgs-cc` / `pgs-cxx` compatibility with `-Wall -Wextra -Werror`**:
  - Strip preprocessor-only flags (`-I`, `-D`, `-U`, `-isystem`, `-iquote`, `-idirafter`, `-include`, `-imacros`, `-iframework`, `-iprefix`, `-iwithprefix*`, `-F` on compile steps, `-Wp,*`, `-Xpreprocessor`, `-nostdinc*`, `-undef`) and linker-only flags (`-L`, `-l`, `-framework`, `-Xlinker`, `-Wl,*`, etc.) from intermediate `.i` compilation steps while preserving `-std=`/`--std=` and paired option operands, eliminating `-Werror,-Wunused-command-line-argument`.
  - Preserve Clang preprocessor linemarkers (`# <line> "<file>" <flags>`, including system-header flag `3`) in `.i` snapshots instead of passing `-P`, eliminating spurious `-Werror,-Wunused-function` errors on `static inline` functions in user headers and system headers (such as `<arm_neon.h>`) while still catching genuine unused `static` functions in the main `.c` file.
  - Forward warning flags (`-W*`, `-w`) to the `.i` preprocessing snapshot step so preprocessor diagnostics such as `#warning` under `-Werror` are preserved.
- **`pgs-verify` soundness hardening**: Preserve C string/char literals and operator token boundaries during `C2PULSE` body comparison, reject functions referencing `__builtin_LINE`/`__builtin_FILE`/`__builtin_COLUMN` (including via macros), and fail closed when unsupported preprocessor or ABI flags (including `-fshort-wchar`) cannot be forwarded to PAL.

### Added
- **PICT 2-way combinatorial matrix (`models/pgs_cc_werror.pict`, `models/pgs_cc_werror.seed.tsv`)** covering `-Wall -Wextra -Werror`, preprocessor flag forms, user/system headers, and build modes, verified in `make pict` and `tests/test_ci_portable.py`.

## [0.1.0] - 2026-12-13

### Added
- **LLVM New Pass Manager PassPlugin (`pass/PgsPass.cpp` -> `build/libPgsPass.{dylib,so}`)** that elides ASan shadow checks and allowlisted UBSan checks inside formally verified functions while preserving 100% standard ASan + UBSan on unverified functions and FFI boundaries.
- **O(1) Boundary Guard Runtime (`runtime/pgs_rt.c` -> `build/libpgs_rt.a`)** checking element-count overflow, NULL pointers, power-of-2 alignment, address wraparound, ASan shadow poisoning (`__asan_region_is_poisoned`), pairwise buffer disjointness (Pulse separation logic), scalar preconditions, and fused 2-region+disjoint fast paths (`__pgs_check_2regions_disjoint`).
- **PAL + F* Verification & Certificate Engine (`bin/pgs-verify`)** supporting scalar arrays, linear `k * len` bounds, struct pointers, struct-member length contracts (`s->buf._length >= s->len`), whole-TU preprocessed SHA-256 binding (including headers, `-D` macros, target triple, and layout/ABI flags), `#ifdef C2PULSE` divergence rejection, and optional HMAC-SHA256 detached certificate signing (`--key-file`).
- **Drop-in Compiler Drivers (`bin/pgs-cc`, `bin/pgs-cxx`)** with immutable `.i` snapshot compilation (eliminating TOCTOU), Make/Ninja dependency file generation (`-MMD -MF`), `-E` preprocessing compatibility, separated `-I`/`-D`/`-U` and `-std=...` flag support, multi-TU `--pgs-stats` aggregation, C/C++ mixed builds, and `libFuzzer` (`-fsanitize=address,undefined,fuzzer`) integration.
- **Per-site UBSan `type_mismatch_v1` discrimination** inspecting Clang's `TypeMismatchData.TypeCheckKind` so C++ downcast/vptr/constructor checks and non-proven checks (`float_cast_overflow`) are always preserved.
- **Formal verification & test suite**: TLA+/TLC pipeline model (`models/PgsPipeline.tla`), PICT 2-way combinatorial matrix (`models/pgs.pict`), CBMC verification of runtime arithmetic (`tests/cbmc_rt_harness.c`), TMT-C mutation testing (`make mutation-rt`, 100% kill score), soundness suite (`tests/test_soundness.py`), portable CI suite (`tests/test_ci_portable.py`), and 3-way + libFuzzer benchmarks.
