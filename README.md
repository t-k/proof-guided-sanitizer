# Proof-Guided Sanitizer (PGS)

**Proof-Guided Sanitizer** is a drop-in compiler toolchain (`pgs-cc` / `pgs-cxx`) that replaces `-fsanitize=address,undefined` by coupling **PAL / Pulse / F*** formal proofs with an **LLVM New Pass Manager PassPlugin**.

Unverified C/C++ code and FFI boundaries keep **100% standard ASan + UBSan protection**. Inside formally verified functions, PGS consolidates per-element checks into a **single bulk check at the entry boundary** and eliminates redundant per-access ASan shadow checks and proven UBSan checks before LLVM optimization — unlocking full `-O3` SIMD auto-vectorization and **9.4x–52.7x speedups** on verified kernels (and **1.23x `libFuzzer` / 1.41x `libtf_fuzzer` end-to-end wall-clock throughput**).

## How It Works

```text
  Unverified C/C++ caller (100% ASan + UBSan)
          │
          ▼
  Public entry `foo(...)`  ──►  Single-Entry Boundary Guard (libpgs_rt.a)
                                 • size_t mul overflow & address wraparound
                                 • NULL & power-of-2 alignment
                                 • bulk __asan_region_is_poisoned(ptr, bytes) shadow scan
                                 • pairwise disjointness (separation logic)
                                 • struct-member regions (s->buf, s->len)
                                 • scalar _requires(...) preconditions
          │ (pass)
          ▼
  Internal `__pgs_verified_foo(...)`
   • Per-access ASan shadow checks elided
   • Allowlisted proven UBSan checks elided (non-proven checks kept!)
   • Full -O3 NEON / AVX auto-vectorization restored
   • Verified-to-verified calls dispatch directly with zero boundary overhead
```

Note: for a fixed contract, the entry guard performs a constant number of checks per call, while `__asan_region_is_poisoned(ptr, bytes)` scans the corresponding ASan shadow range in bulk (linear in `bytes / 8`). Hoisting per-element checks out of inner loops removes sanitizer branches and restores `-O3` SIMD auto-vectorization.

**Fail-Closed by Construction**: If a function has no PAL proof, fails F* verification (`--report_assumes error`), uses `_pal_admit`/`assume`, diverges under `#ifdef C2PULSE` (including any non-PAL preprocessor conditional in the function signature; body-only conditionals that fold to identical preprocessed tokens, PAL-stripped AST, and referenced enums under the active flags are accepted), has untranslatable preconditions, or if any source/header/macro/ABI flag/HMAC signature mismatches at compile time, PGS automatically keeps **full standard ASan + UBSan** (or aborts compilation under `--pgs-strict`).

## Benchmarks (macOS arm64, Homebrew `clang` 22.1.8, `-O3`, median of 7 runs)

Reproduced with `make bench-pgs` (`verified_functions=5`, `asan_elided_functions=5`, `reported_tus=1/1`, `complete=true`):

| Workload | Native `-O3` | Standard ASan+UBSan `-O3` | **PGS `-O3`** | **Speedup vs ASan+UBSan** | vs Native |
|---|---:|---:|---:|---:|---:|
| `add_one_u16` (65,536 × 2,000) | 3.981 ms | 87.648 ms | **6.396 ms** | **13.70x** | 1.61x |
| `xor_cipher` (65,536 × 4,000) | 2.016 ms | 130.764 ms | **2.482 ms** | **52.68x** | 1.23x |
| `weight_map` (65,536 × 2,000, V→V call) | 8.122 ms | 87.394 ms | **8.435 ms** | **10.36x** | 1.04x |
| `bounded_sum_u16` (65,535 × 4,000) | 7.566 ms | 124.713 ms | **8.061 ms** | **15.47x** | 1.07x |
| `fuzz_small_256` (256 × 200,000 calls) | 1.795 ms | 35.990 ms | **3.831 ms** | **9.40x** | 2.13x |

### `libFuzzer` & `targeted-fuzzing` (`libtf_fuzzer`) Throughput (`benchmarks/fuzz_target.c`)

Reproduced with `make bench-fuzz` and `make bench-fuzz-tf` (`-seed=1 -runs=4000000 -max_len=1024`, Homebrew `clang` 22.1.8, `verified_functions=5`, `asan_elided_functions=5`, `complete=true`). Elapsed time and throughput are measured via high-resolution wall clock (`benchmarks/run_fuzz_bench.py`) rather than `libFuzzer`'s integer-second rounding:

| Configuration | Executions | Wall Time | Wall Throughput | Peak RSS | Boundary OOB |
|---|---:|---:|---:|---:|---|
| Standard ASan+UBSan + `libFuzzer` | 4,000,000 | 4.26s | 938,038 exec/s | 487 MB | Caught |
| **PGS + `libFuzzer`** | **4,000,000** | **3.45s** | **1,157,779 exec/s (1.23x)** | **470 MB** | **Caught (`region-poisoned`)** |
| Standard ASan+UBSan + `libtf_fuzzer` (`tf-cc`) | 4,000,001 | 4.73s | 845,263 exec/s | 458 MB | Caught |
| **PGS + `libtf_fuzzer` (`tf-cc`)** | **4,000,001** | **3.36s** | **1,189,161 exec/s (1.41x)** | **461 MB** | **Caught (`region-poisoned`)** |

## Quick Start

### Prerequisites
- **Required for building & compiling**: LLVM/Clang (tested on LLVM 22 on macOS arm64 and Linux x86_64/arm64), Python 3.9+, `make`
- **Required for generating new proof certificates (`pgs-verify`)**: [PAL](https://github.com/FStarLang/pal) (`pal` in `PATH`, `PAL_ROOT` pointing to PAL checkout) and F* (`fstar.exe` in `PATH`)
- **Optional for full self-verification (`make all`)**: `cbmc`, `cadical`, `pict`, `pict-check`, `tla2tools`, `tmtc`
- **Optional for fast fuzzing & LRAT equivalence verification**: [targeted-fuzzing](https://github.com/t-k/targeted-fuzzing) (`TF_ROOT`), [pulse-equiv](https://github.com/t-k/pulse-equiv) (`PULSE_EQUIV_ROOT`)

### 1. Build the LLVM PassPlugin and Runtime Library

```sh
make build-pgs
```

This builds `build/libPgsPass.dylib` (macOS) or `build/libPgsPass.so` (Linux) and `build/libpgs_rt.a`.

### 2. Verify Annotated C Kernels & Issue a Certificate

```sh
./bin/pgs-verify -v examples/kernels.c -o build/kernels.cert.json

# Pass matching compiler flags (e.g. -std=c11, -I, -D, or full $CFLAGS after `--`)
./bin/pgs-verify -o build/kernels.cert.json examples/kernels.c -- -std=c11 -O2 -Wall -Werror -Iinclude

# Verify reachable static/static-inline PAL kernels defined in project headers under include/
./bin/pgs-verify --verify-headers=include -Iinclude -o build/app.cert.json app.c -- -std=c11

# Optional: sign the certificate with HMAC-SHA256 (writes build/kernels.cert.json.sig)
./bin/pgs-verify --key-file=pgs.key examples/kernels.c -o build/kernels.cert.json
```

> **Certificate Schema (`v4`)**: Certificates use `schema_version: 4` and bind the raw linemarker-preserving `.i` snapshot bytes via `tu_sha256` together with the hardened `v0.7.0` soundness rules (allowlisted PAL annotations, recursive struct pointer-field auditing, and external callee rejection). Older `schema_version: 1`, `2`, and `3` certificates are rejected with a regeneration message; re-run `pgs-verify` after upgrading.

### 3. Drop-In Compilation (`pgs-cc` / `pgs-cxx`)

```sh
# Replace clang -fsanitize=address,undefined with bin/pgs-cc
./bin/pgs-cc --pgs-cert=build/kernels.cert.json -O3 examples/kernels.c main.c -o app

# Strict mode + HMAC verification + JSON audit report
./bin/pgs-cc --pgs-cert=build/kernels.cert.json --pgs-key-file=pgs.key \
  --pgs-strict --pgs-stats=stats.json -O3 examples/kernels.c main.c -o app

# On-the-fly verification (Make / CMake friendly)
./bin/pgs-cc --pgs-auto-verify -std=c11 -MMD -MF app.d -O3 -c examples/kernels.c -o kernels.o

# Mixed C/C++ builds
./bin/pgs-cxx --pgs-cert=build/kernels.cert.json -O3 examples/kernels.c caller.cpp -o cpp_app

# libFuzzer integration
./bin/pgs-cc --pgs-cert=build/kernels.cert.json -O3 \
  -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all \
  examples/kernels.c benchmarks/fuzz_target.c -o fuzz_pgs
```

## Supported PAL Contracts

- **Scalar & struct array bounds**: `_requires(dst._length >= len && src._length >= len)` (including multiple bounds on the same array)
- **Linear scaled & offset bounds**: `_requires(dst._length >= 2 * len)` and subtraction/addition forms such as `_requires(dst._length - at >= 2)` or `_requires(dst._length >= at + 2)` (unsigned offset parameter; checked overflow-safely via `uadd.with.overflow`)
- **Output pointer parameters (`_out`)**: `size_t * _out out` (checked as writable with alignment, bounds, shadow, and pairwise disjointness; rejected on `const` pointees without `_mutable` and on struct bases in `member_regions`)
- **Enum & scalar `typedef` return types**: Named/anonymous C `enum` and scalar `typedef` returns (struct/union value returns remain fail-closed)
- **Struct pointers & member-length contracts**: `_requires(pkt->data._length >= pkt->len)` (verifies base struct first, loads fields with `Align(1)` for `packed`-struct safety, checks member region and disjointness against the base struct and all other writable buffers)
- **Scalar range & offset comparison preconditions**: `_requires(len <= 65535)` and linear offset forms such as `_requires(off <= cap - 8)` / `_requires(cap - off >= 8)` / `_requires(off + 8 <= cap)` (checked in 128-bit integer arithmetic with strict unsigned wrap-safety rules; mixed signed/unsigned, wrapping-unsafe unsigned forms, and out-of-range constants fail closed)
- **Verified-to-verified internal calls**: Direct calls between certified functions in the same verified closure dispatch to `__pgs_verified_*` without repeating boundary guards

## CLI Reference

### `bin/pgs-cc` / `bin/pgs-cxx`
Accepts all standard Clang/Clang++ flags (`-O*`, `-std=*`, `-I`, `-D`, `-U`, `-MMD -MF`, `-E`, `-c`, `-S`, `-fsanitize=*`, `--version`, etc.) plus:

| Option | Env Variable | Description |
|---|---|---|
| `--pgs-cert=<path>` | `PGS_CERT` | Proof certificate JSON generated by `pgs-verify` |
| `--pgs-key-file=<path>` | `PGS_KEY_FILE` | HMAC-SHA256 key file to verify `<cert>.sig` |
| `--pgs-stats=<path>` | `PGS_STATS` | Write aggregated elision audit JSON (`expected_tus`, `reported_tus`, `complete`, per-TU counts); always overwrites prior output and fails under `--pgs-strict` if any TU report is missing or unreadable |
| `--pgs-strict` | — | Fail compilation on missing/tampered cert, TU hash mismatch, missing ASan, or missing plugin |
| `--pgs-auto-verify` | — | Run `pgs-verify` automatically on `.c` inputs before compiling |
| `--pgs-verify-headers=<dir>` | — | Forward `--verify-headers=<dir>` to `pgs-verify` during `--pgs-auto-verify` (repeatable; requires `--pgs-auto-verify`) |
| `--pgs-verbose` | — | Print underlying Clang/verifier invocations |

### `bin/pgs-verify`
```sh
./bin/pgs-verify [-v] [-o <cert.json>] [--key-file <key>] [--cache-dir <dir>] [--verify-headers <dir>] [--pulse-equiv] [--pulse-equiv-root <dir>] [clang -I/-D/-U/-std=/ABI flags] <files...> [-- <cc-flags...>]
```

Use `--verify-headers <dir>` (repeatable) to also verify reachable `static` / `static inline` PAL kernels defined in `#include`-ed headers under `<dir>` (system, `-isystem`, SDK, and `PAL_ROOT` headers are excluded by default; unused header functions are skipped via AST reachability; certificates remain bound to the full preprocessed `.c` translation unit `tu_sha256`).

Compiler flags (`-std=c11`, `--std c11`, `-I`, `-iquote`, `-D`, `-U`, `-isystem`, `-include`, `-target`, `-arch`, `-isysroot`, `-fsanitize=...`, ABI flags, or full `$CFLAGS` after `--`) are forwarded to preprocessing so the certificate's `tu_sha256` matches `pgs-cc` (including `__has_feature(address_sanitizer)` / `__SANITIZE_ADDRESS__` and project-bundled `pal.h`). When a `tu_sha256` mismatch occurs, `pgs-cc` and `PgsPass` emit a diagnostic hint identifying language-standard, preprocessor-flag, sanitizer-flag, ABI-flag, target/SDK, or source/header differences while staying fail-closed.

## Security & Threat Model

- **TOCTOU & Header/Macro/ABI Integrity**: `pgs-cc` preprocesses each certified `.c` file once into an immutable linemarker-preserving `.i` snapshot, hashes `(target_triple, ordered_abi_flags, raw_i_bytes)` as `tu_sha256` (`schema_version: 4`), strips preprocessor-only and linker-only flags from intermediate `.i` compilation so `-Wall -Wextra -Werror` builds cleanly, and compiles that exact `.i` file. Modifying any header, `-D` macro, linemarker/location, or layout flag (`-fpack-struct`, `-fshort-enums`, `-fshort-wchar`, `-funsigned-char`, `-fno-signed-char`, etc.) invalidates the certificate. `pgs-verify` also fails closed when `-std=`, `-iquote`, or `-DPALOW` diverges from PAL's effective view (body, raw `_requires`, typedef/AST, struct layout, or referenced declarations/enums), or when non-default `-target`/`-arch`, custom `-isysroot`, or ambient `compile_commands.json` could cause PAL and Clang to analyze different translation units.
- **Certificate Integrity**: With `--key-file`, `pgs-verify` bypasses the cache and signs the exact certificate bytes with HMAC-SHA256 (`<cert>.sig`); `PgsPass` copies the certificate into an owned buffer before verifying the HMAC and parsing JSON.
- **Per-Site UBSan Allowlist**: Only proven check classes are elided. `__ubsan_handle_type_mismatch_v1` is inspected per call site via `TypeMismatchData.TypeCheckKind` (only load/store/member-access kinds `0, 1, 3` may be elided; C++ downcast/vptr/constructor checks `4..10` and `float_cast_overflow` are always preserved).
- **Explicit Out-of-Scope Assumption**: Memory-safety elision follows PAL/Pulse's sequential separation logic (`pts_to` exclusive ownership). Concurrent use-after-free caused by another thread freeing a buffer mid-call is a data race and remains ThreadSanitizer's domain.

## Testing & Verification

```sh
# Portable CI suite (no PAL/F* required: builds PassPlugin + runtime + tests)
make test-ci

# Real PAL + F* end-to-end proof smoke test (representative kernel -> cert -> audit -> OOB check)
make test-real-proof

# Full formal verification & soundness suite (requires PAL, F*, CBMC, PICT, TLA+)
make all

# Runtime boundary-math mutation testing (TMT-C, covering single-region, disjoint, and 2-region fused math)
make mutation-rt

# Benchmarks (libFuzzer & targeted-fuzzing)
make bench-pgs
make bench-fuzz
make bench-fuzz-tf
make test-fuzz-tf
make fuzz-rt

# PulseEquiv F*-verified LRAT runtime equivalence suite
make equiv-rt
```

## License

MIT License — see [LICENSE](LICENSE).
