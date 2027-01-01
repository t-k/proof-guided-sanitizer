# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.0] - 2027-01-01

### Fixed
- **Preserve ASan/UBSan feature macros during `.i` snapshotting (`tools/pgs_cli.py`, `tools/pgs_cc.py`, `tools/pgs_verify.py`)**:
  - `pgs-cc` and `pgs-verify` now share `effective_sanitizer_pp_flags` (defaulting to `-fsanitize=address,undefined` when no `-fsanitize=` is supplied, including when `-fno-sanitize=...` is passed alone) and pass those flags to build-side `clang -E` preprocessing.
  - `__has_feature(address_sanitizer)` and `__SANITIZE_ADDRESS__` now match standard ASan builds so manual ASan region poisoning (`__asan_poison_memory_region` / `__asan_unpoison_memory_region`) is preserved in non-PAL functions while `tu_sha256` stays consistent.
  - PAL-verified functions that themselves diverge under ASan macros (including via referenced `static const` `VarDecl`s, named/anonymous `RecordDecl`s, `TypedefDecl`s, or `EnumDecl`s) fail closed as `unverified`.
- **Project-bundled `pal.h` precedence & safe `-iquote` PAL verification (`tools/pgs_cli.py`, `tools/pgs_cc.py`, `tools/pgs_verify.py`)**:
  - `$PAL_ROOT/examples` is now placed after user include paths (and before `--` when present) and omitted when a user `-I` / `-isystem` / `-idirafter` directory already provides `pal.h`, preventing `__pal_c_assert` double-include conflicts while preserving `#include <pal.h>` and multi-TU fallback.
  - `pgs-verify` now accepts `-iquote` flags for PAL verification by forwarding them as prioritized `-I` paths to `pal` while cross-checking `decl_file`, raw `_requires(...)` expressions, unstripped tokens, PAL-stripped ASTs, and declaration closures (plus `-DPALOW`) to fail closed on any `<...>` shadowing or divergence.
- **Verification cache, ABI, and macro-integrity hardening (`tools/pgs_cli.py`, `tools/pgs_verify.py`)**:
  - Bound `run_pal_and_fstar` cache keys and post-verification TOCTOU checks to the SHA-256 of the real opened source and included files (via Clang dependency probing, immune to `#line` logical names), so contract edits on the same line always invalidate stale cache entries.
  - Added `-fno-signed-char` and `-fno-unsigned-char` to `ABI_FLAG_PREFIXES` and resolved plain `char` signedness from the target/ABI (`__CHAR_UNSIGNED__`) instead of assuming signed `char`.
  - Validated `_requires` and `__capture_args` macros under `-DC2PULSE`, evaluated `STD_INT_LIMITS` macros at function use-site via point-in-time macro expansion, isolated tagged `struct` vs anonymous `typedef struct` record layouts, and preserved `-std=c23` `bool` normalization.

### Added
- **Expanded PAL contract support (`tools/pgs_verify.py`, `pass/PgsPass.cpp`)**:
  - **C `enum` and scalar `typedef` return types**: Named enums, anonymous `typedef enum`, direct anonymous enums, and scalar typedefs are now accepted as return types (struct/union value returns remain fail-closed).
  - **`_out` (`pal-out`) pointer parameters**: Accepted as writable (`is_write=True`) output pointers with full boundary, alignment, and pairwise disjointness checks; rejected on non-pointer scalars, `const` pointees without `_mutable`, and struct parameters referenced in `member_regions`.
  - **Subtraction/addition length constraints (`len_kind: "param_plus_const"`)**: Supports `p._length - at >= c`, `p._length - c >= at`, `p._length >= at + c`, and symmetric forms for unsigned `at`; `PgsPass` checks `uadd.with.overflow` and traps via `__pgs_report_precond_violation` on overflow (both fused and non-fused paths).
  - **Subtraction/addition scalar preconditions (`rhs_kind: "param_offset"`)**: Supports linear 2-parameter + untyped-constant comparisons (e.g., `off <= cap - 8`, `cap - off >= 8`, `off + 8 <= cap`) evaluated in signed 128-bit integer arithmetic in `PgsPass`. Enforces PAL's unsigned modular-arithmetic safety rules (rejecting wrapping-unsafe unsigned `<`/`<=`/`!=` subtraction, `>`/`>=`/`!=` addition, narrower-width unsigned addition `==`, typed literal suffixes, and unsigned-typed hex/octal/limit constants compared against signed parameters).
  - Bumped `VERIFIER_RULES_VERSION` to `pgs-verify-v4.2` and `PassPlugin` version to `0.8.0` (`schema_version: 4` remains backward-compatible; older `PgsPass` builds fail closed on new `len_kind`/`rhs_kind`).
- **PICT & regression coverage**:
  - Added PICT 2-way model `models/pgs_contracts_v08.pict` / `models/pgs_contracts_v08.seed.tsv` (40 rows, 147 pairs, 8 required cases) registered in `Makefile`, plus portable, soundness, and real PAL+F* tests in `tests/test_ci_portable.py`, `tests/test_soundness.py`, and `tests/test_real_proof_ci.py`.

## [0.7.1] - 2026-12-25

### Fixed
- **Body-only `C2PULSE` preprocessor equivalence (`tools/pgs_verify.py`)**:
  - Functions containing body-level `C2PULSE` conditionals such as `#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)` are no longer falsely rejected as `c2pulse_preprocessor_divergence` when the active build macros fold both build (without `-DC2PULSE`) and verification (`-DC2PULSE`) builds to identical preprocessed signature+body tokens, PAL-stripped Clang ASTs, and referenced enum closures. Non-equivalent configurations (such as libc fast paths without the scalar macro) remain fail-closed `unverified`.
  - Normalized built-in `_Bool` vs `bool` type spelling drift in Clang AST JSON (`type` and `argType`) when `-std=c11` + `<stdbool.h>` is combined with `-DC2PULSE`, strictly gated on the absence of any user-defined `bool` `TypedefDecl`/`RecordDecl`/`EnumDecl` in both ASTs.
- **Signature-level preprocessor & macro soundness hardening (`tools/pgs_verify.py`)**:
  - Extracted function signature spans from Clang AST `CompoundStmt` byte offsets (immune to `{` inside comments/strings), normalized C translation phases 2-3 (line-splicing without extra spaces, comment stripping, and `%:` digraphs) when scanning directives, rejected non-PAL preprocessor conditionals and unmatched `#else`/`#endif` fragments in function signatures (preventing macro-hidden `_requires`, `[static N]`, or `nonnull` divergence), and extended `extract_pp_function_bodies` to compare preprocessed parameter lists and trailing attributes alongside function bodies.
  - Bumped `VERIFIER_RULES_VERSION` to `pgs-verify-v4.1` to isolate verification caches (`schema_version: 4` remains backward-compatible).

### Added
- **Divergence location & point-in-time macro diagnostics (`tools/pgs_verify.py`)**:
  - `c2pulse_*` and `signature_preprocessor_conditional` rejections now attach a structured `diagnostic` object (and print a summary under `-v`) reporting the exact `<file>:<line>`, preprocessor directive(s) (including sibling `#elif` branches), point-in-time macro states replayed from `clang -E -dD` (marking `#pragma pop_macro`-restored macros as `unknown` and ignoring `__has_*` queries / char literals), and effective `-D` command-line defines.
- **PICT & regression coverage**:
  - Added PICT 2-way model `models/pgs_c2pulse_equiv.pict` / `models/pgs_c2pulse_equiv.seed.tsv` (18 rows, 12 required cases) registered in `Makefile` and verified with signature-soundness and `-dD` point-in-time macro regressions in `tests/test_ci_portable.py`.

## [0.7.0] - 2026-12-22

### Changed
- **Certificate Schema `v4` (`schema_version: 4`)**:
  - `pgs-verify` now emits `schema_version: 4` certificates and versions its verification cache key (`pgs-verify-v4`), isolating `--key-file` live runs from persistent F* `.checked` caches.
  - `PgsPass` and `pgs-cc --pgs-strict` now reject `schema_version: 1`, `2`, and `3` certificates with an explicit regeneration diagnostic; re-run `pgs-verify` after upgrading.
- **Strict mode fail-closed enforcement (`--pgs-strict`)**:
  - `pgs-cc --pgs-strict` now upfront validates certificate existence, HMAC signature (when `--pgs-key-file` is set), JSON syntax, `schema_version == 4`, and that at least one input source file matches the certificate across `-c`, compile+link, and mixed C/C++ builds (while keeping object-only links like `pgs-cc --pgs-auto-verify --pgs-strict a.o b.o -o app` working).
  - `PgsPass` now treats per-function `validateWrapperInputs` failures as fatal errors under `--pgs-strict` (instead of warning and continuing), rejects missing/unknown `status` values, rejects out-of-range integer indices (`> UINT32_MAX`), and uses target `DataLayout` pointer size.
- **libFuzzer-compatible crash reporting (`runtime/pgs_rt.c`)**:
  - `pgs_abort_now()` now flushes `stderr`, invokes `__sanitizer_print_stack_trace()` (when linked), and terminates with `abort()` instead of `_exit(1)` so `libFuzzer` saves `crash-*` artifacts and prints stack traces. Note: boundary violations now exit via `SIGABRT` rather than exit code `1`.

### Fixed
- **Fail-closed soundness hardening in `pgs-verify` (closing `v0.6.0` review findings)**:
  - **Struct pointer fields (`audit_struct_fields_for_params`)**: Allowlist-based recursive audit of struct parameters (including nested structs, anonymous structs/members, typedef chains, and fixed-size arrays of structs/pointers) now rejects any unchecked pointer field, union, bitfield, flexible array member, ambiguous/shadowed struct tag, or `_nullable` `base_param` / `len_base_param` used in `member_regions`.
  - **PAL annotation allowlist (`audit_function_pal_annotations`)**: Audits all Clang AST `AnnotateAttr` nodes across `FunctionDecl`, `ParmVarDecl`, function body (`CompoundStmt`), referenced `TypedefDecl`, and recursive `RecordDecl` / `FieldDecl` nodes (stripping comments and rejecting cross-file spans). Rejects `_refine*`, `_out`, `_consumes`, `_cursor`, `_overlay`, `_owning`, `_pal_admit`, `_pal_ignore`, `_pal_overread`, and all other unsupported annotations at any location.
  - **Undefined external callees & transitive F* `assume` audit (`audit_direct_callees` / `run_pal_and_fstar`)**: Rejects calls to functions without in-TU definitions outside a minimal built-in allowlist, and scans all transitively referenced `.fst` / `.fsti` modules (`Func_*`, `FuncImpl_*`, `FuncSpec_*`, `Struct_*`, `Global_*`, `Let_*`, `Type_*`) for `assume` / `admit` / `admitP` / `magic` / `unsafe_coerce`.
  - **`_nullable` pointer boundary checks (`runtime/pgs_rt.{h,c}`, `pass/PgsPass.cpp`, `tools/pgs_verify.py`)**: Added `PGS_NULL_ALWAYS` (`allow_null: true`) so verified `_nullable` pointer parameters accept `NULL` cleanly while still checking alignment, bounds, and ASan shadow state for non-NULL pointers. Out-of-range null policy values return `PGS_ERR_INVALID_META`.
  - **Integer constant parsing & return-type guards (`tools/pgs_verify.py`)**: Fixed `parse_int_const` for octal (`010`), binary (`0b...`), invalid octal (`08` -> fail-closed), strict C integer suffixes, and octal linear scale factors (`010 * n`); corrected 64-bit unsigned max constants (`(1 << 64) - 1`); checked `param_by_name` before `STD_INT_LIMITS`; isolated constants exceeding `INT64_MAX` per-function; and rejected non-scalar/non-pointer value returns (e.g., large structs adding LLVM `sret`).
  - **PAL repository URL**: Aligned `README.md` with CI (`https://github.com/FStarLang/pal`).

### Added
- **Verification & CI gates**:
  - Enabled `.github/workflows/real-proof.yml` on `pull_request` (when `Makefile`, `tools/**`, `pass/**`, `runtime/**`, `examples/**`, `tests/test_real_proof_ci.py`, or the workflow change) and `push` to `main`.
  - Strengthened `models/PgsPipeline.tla` with independent `NoUnsoundExecution` / `StrictBlocksInvalid` invariants and 4 negative `.cfg` variants verified in `make tla` to trigger real invariant violations.
  - Added PICT 2-way models `models/pgs_pal_annotations.pict` (87 rows) and `models/pgs_strict_matrix.pict` (24 rows), real PAL+F* soundness regression and `_nullable` E2E tests in `tests/test_real_proof_ci.py`, and libFuzzer `crash-*` artifact tests in `tests/test_ci_portable.py`.
  - Expanded `tests/test_rt_math.c`, `tests/cbmc_rt_harness.c` (full equivalence to single-region validators), and `make mutation-rt` (`runtime/pgs_rt.c:1-155`, 172/172 mutants killed) to cover `pgs_validate_2regions_disjoint_math` and `PGS_NULL_ALWAYS`.

## [0.6.0] - 2026-12-21

### Added
- **Opt-in verification of `#include`-ed header `static inline` PAL kernels (`--verify-headers` / `--pgs-verify-headers`)**:
  - Added repeatable `--verify-headers <dir>` (`--verify-headers=<dir>`) to `pgs-verify` to certify reachable `static` / `static inline` PAL kernels defined in project headers under `<dir>`, keeping certificates bound to each `.c` translation unit's preprocessed `tu_sha256` (`schema_version: 3` backward-compatible).
  - System, `-isystem`, `-isystem-after`, SDK, and `PAL_ROOT` headers are excluded by default; unused header functions (including unreachable `dead_caller -> dead_leaf` chains) are skipped via Clang AST reachability across both function calls and global `VarDecl` initializers; ordinary non-PAL `static inline` helpers are skipped without polluting certificate output.
  - Added repeatable `--pgs-verify-headers=<dir>` to `pgs-cc` / `pgs-cxx` (forwarding to `pgs-verify` under `--pgs-auto-verify` and failing explicitly if used without `--pgs-auto-verify` or with empty/missing operands).
  - Added PICT 2-way combinatorial matrix (`models/pgs_verify_headers.pict`, `models/pgs_verify_headers.seed.tsv`, 27 rows / 12 required cases) and real PAL+F* header kernel end-to-end tests in `tests/test_ci_portable.py`, `tests/test_soundness.py`, and `tests/test_real_proof_ci.py`.

### Fixed
- **ASan elision for `always_inline` verified functions & preservation when `memory_safety` is unproven (`pass/PgsPass.cpp`)**:
  - Demoted `Attribute::AlwaysInline` to `Attribute::InlineHint` on `memory_safety`-verified clones/wrappers (and on ASan-instrumented functions in modules with elided functions) so LLVM's `AlwaysInliner` cannot force-inline a verified body into an unverified `sanitize_address` caller (re-inserting ASan) or force-inline an ASan-instrumented callee into an ASan-elided caller (dropping ASan).
  - Gated `emitBoundaryWrapper`'s `SanitizeAddress` removal and Phase 2 verified-to-verified direct-call rewriting on matching `memory_safety` elision status.
- **Soundness hardening in `pgs-verify` for header & `#ifdef C2PULSE` analysis**:
  - Tracked Clang JSON AST `LastLocFilename` in full preorder across all source locations, nested nodes, `spellingLoc`, and `expansionLoc` to prevent cross-file span misattribution on macro-expanded declarations.
  - Replaced regex-based preprocessed body matching with brace-depth-0 balanced-parenthesis scanning so control-flow calls (e.g., `if (kernel(x)) { ... }`) before a forward-declared definition can never mask body divergence.
  - Added PAL-stripped canonical AST comparison between build (no `-DC2PULSE`) and verify (`-DC2PULSE`) compilations, recursive `EnumDecl` indexing (including `RecordDecl`-nested enums with fail-closed unresolved checks), transitive nested-struct layout closure comparison via `-fdump-record-layouts`, fail-closed rejection of callers invoking unverified in-TU callees, and post-verification TOCTOU re-hashing of both build and `-DC2PULSE` snapshots before committing cache markers.

## [0.5.0] - 2026-12-17

### Changed
- **Audit stats JSON schema & fail-closed completeness (`--pgs-stats`)**:
  - `pgs-cc` / `pgs-cxx` now always include `expected_tus`, `reported_tus`, and `complete` in `--pgs-stats` JSON output, and always atomically overwrite the destination file across all compilation/link/error paths so stale results from previous runs can never be mistaken for the current run.
  - Missing, unreadable, or malformed per-TU stats (including missing required counters, non-integer/boolean/float/negative values, or compile/link/argument failures) now emit a diagnostic to `stderr`, record `complete: false`, and exit non-zero under `--pgs-strict`.
  - `--pgs-cert`, `--pgs-key-file`, and `--pgs-stats` now reject empty values (`--pgs-stats=`) and missing path operands before another flag (e.g., `--pgs-stats -c`).
  - Benchmark targets in `Makefile` (`bench-fuzz` / `bench-fuzz-tf`) now default to `FUZZ_RUNS=4000000` and `FUZZ_SEED=1`, and measure wall-clock throughput via `benchmarks/run_fuzz_bench.py`.

### Added
- **Real PAL + F* end-to-end proof CI path**:
  - Added `tests/test_real_proof_ci.py` (`make test-real-proof`), which runs real `pgs-verify` (PAL + F* + HMAC signing) on a representative kernel (`add_one_u16`), compiles with `pgs-cc --pgs-strict --pgs-stats`, verifies audit report completeness (`1/1`), and executes valid + boundary OOB (`region-poisoned`) + overlap (`overlapping-buffers`) checks.
  - Added `.github/workflows/real-proof.yml` (triggered on `v*` tags, weekly schedule, and `workflow_dispatch`) to run `make test-real-proof` on a clean Linux runner with cached PAL + F* toolchains.
- **Reproducible benchmark metadata (`benchmarks/run_fuzz_bench.py`)**:
  - Records resolved compiler path & version, high-resolution wall-clock elapsed time and throughput, required execution-count validation, and PGS audit stats (`verified_functions`, `asan_elided_functions`, `complete`) for each benchmark run.
- **PICT 2-way combinatorial matrix (`models/pgs_stats_agg.pict`, `models/pgs_stats_agg.seed.tsv`)** covering TU counts, report states, stale prior outputs, and warn/strict modes (11 rows verified in `make pict` and `tests/test_ci_portable.py`).

### Fixed
- **Multi-file `-c` / `-S` (`-emit-llvm`) stats aggregation**: `pgs-cc -c a.c b.c` now compiles each C translation unit with its own immutable `.i` snapshot and per-TU stats file (preserving `.bc` / `.ll` extensions under `-emit-llvm`) instead of overwriting a single fallback stats file.
- **Object-only strict links**: Linking precompiled `.o` files with `--pgs-cert --pgs-strict --pgs-stats` now succeeds with `expected_tus: 0, reported_tus: 0, complete: true` while still running the plugin on `.i` and stdin (`-`) inputs.
- **`LLVM_CLANG` propagation in `Makefile` benchmarks**: `bench-pgs`, `bench-fuzz`, `bench-fuzz-tf`, and `test-fuzz-tf` now explicitly pass `PGS_CLANG=$(LLVM_CLANG)` to `pgs-cc`.
- **Accurate boundary-check complexity documentation**: Updated `README.md` and code comments to describe PGS boundary guards as single-entry bulk checks (constant check count per fixed contract, with bulk `__asan_region_is_poisoned` shadow scanning linear in `bytes / 8`) rather than `O(1)`, and aligned headline speedup figures (`9.4x–52.7x`) with the reproduced benchmark table.

## [0.4.0] - 2026-12-14

### Added
- **`pgs-verify` compiler-flag passthrough (`-- <cc-flags...>`)**:
  - `pgs-verify` now accepts full Clang flag lists after `--` (e.g., `pgs-verify -o cert.json a.c -- -std=c11 -O2 -Wall -Werror -Iinc`) as well as direct flags (`-std=c11`, `--std=c11`, `--std c11`, `-I`, `-D`, `-U`, `-target`, `-arch`, `-isysroot`, ABI flags) so certificate `tu_sha256` matches `pgs-cc` without misclassifying option operands as source files. Legacy `pgs-verify -o cert.json -- a.c` syntax remains supported.
- **Actionable TU SHA-256 mismatch diagnostic hints**:
  - `pgs-verify` now records `pp_flags`, `abi_flags`, and `isysroot` in each `schema_version: 3` file entry (fully backward-compatible with existing v3 certificates).
  - When `tu_sha256` mismatches at compile time, `pgs-cc` and `PgsPass` emit a sanitized `; hint: ...` diagnostic pinpointing language-standard differences (e.g., `cert=<default>, compile=-std=c11`), preprocessor flag differences (normalizing `-I dir` vs `-Idir`), ABI flag differences, target-triple / SDK differences, or source/header modifications while preserving fail-closed behavior.
- **PICT 2-way combinatorial matrix (`models/pgs_verify_flags.pict`, `models/pgs_verify_flags.seed.tsv`)** covering `pgs-verify` flag modes, `-std=`, flag diffs, and warn/strict modes (16 rows verified in `make pict` and `tests/test_ci_portable.py`).

### Fixed
- **Soundness hardening for PAL verification under non-default compiler flags**:
  - Fail closed (`unverified`) when `-std=` / `--std` causes Clang's preprocessed body, AST signature/typedef, struct layout, or transitive referenced `enum` declarations (including implicit and cross-enum constants) to diverge from PAL's default standard.
  - Fail closed when a non-default `-target` / `-arch`, a custom `-isysroot`, or an ambient `compile_commands.json` / `compile_flags.txt` in ancestor directories could cause PAL to parse a different translation unit than Clang.
  - Unified `-target` / `-arch` / `-isysroot` (including joined `-isysroot<path>`) and ABI flag extraction across `pgs-verify` and `pgs-cc` so option operands (e.g., `-I -m32`, `-I --target=...`, `-Xlinker -v`) are never misclassified and missing operands on either side of `--` fail explicitly.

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
