# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-13

### Added
- **LLVM New Pass Manager PassPlugin (`pass/PgsPass.cpp` -> `build/libPgsPass.{dylib,so}`)** that elides ASan shadow checks and allowlisted UBSan checks inside formally verified functions while preserving 100% standard ASan + UBSan on unverified functions and FFI boundaries.
- **O(1) Boundary Guard Runtime (`runtime/pgs_rt.c` -> `build/libpgs_rt.a`)** checking element-count overflow, NULL pointers, power-of-2 alignment, address wraparound, ASan shadow poisoning (`__asan_region_is_poisoned`), pairwise buffer disjointness (Pulse separation logic), scalar preconditions, and fused 2-region+disjoint fast paths (`__pgs_check_2regions_disjoint`).
- **PAL + F* Verification & Certificate Engine (`bin/pgs-verify`)** supporting scalar arrays, linear `k * len` bounds, struct pointers, struct-member length contracts (`s->buf._length >= s->len`), whole-TU preprocessed SHA-256 binding (including headers, `-D` macros, target triple, and layout/ABI flags), `#ifdef C2PULSE` divergence rejection, and optional HMAC-SHA256 detached certificate signing (`--key-file`).
- **Drop-in Compiler Drivers (`bin/pgs-cc`, `bin/pgs-cxx`)** with immutable `.i` snapshot compilation (eliminating TOCTOU), Make/Ninja dependency file generation (`-MMD -MF`), `-E` preprocessing compatibility, separated `-I`/`-D`/`-U` and `-std=...` flag support, multi-TU `--pgs-stats` aggregation, C/C++ mixed builds, and `libFuzzer` (`-fsanitize=address,undefined,fuzzer`) integration.
- **Per-site UBSan `type_mismatch_v1` discrimination** inspecting Clang's `TypeMismatchData.TypeCheckKind` so C++ downcast/vptr/constructor checks and non-proven checks (`float_cast_overflow`) are always preserved.
- **Formal verification & test suite**: TLA+/TLC pipeline model (`models/PgsPipeline.tla`), PICT 2-way combinatorial matrix (`models/pgs.pict`), CBMC verification of runtime arithmetic (`tests/cbmc_rt_harness.c`), TMT-C mutation testing (`make mutation-rt`, 100% kill score), soundness suite (`tests/test_soundness.py`), portable CI suite (`tests/test_ci_portable.py`), and 3-way + libFuzzer benchmarks.
