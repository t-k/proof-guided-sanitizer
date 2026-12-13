# Proof-Guided Sanitizer (PGS)

**Proof-Guided Sanitizer** is a drop-in compiler toolchain (`pgs-cc` / `pgs-cxx`) that replaces `-fsanitize=address,undefined` by coupling **PAL / Pulse / F*** formal proofs with an **LLVM New Pass Manager PassPlugin**.

Unverified C/C++ code and FFI boundaries keep **100% standard ASan + UBSan protection**. Inside formally verified functions, PGS validates all preconditions **once in O(1)** at the entry boundary and eliminates redundant per-access ASan shadow checks and proven UBSan checks before LLVM optimization — unlocking full `-O3` SIMD auto-vectorization and **9x–56x speedups** on verified kernels (and **1.33x end-to-end `libFuzzer` throughput**).

## How It Works

```text
  Unverified C/C++ caller (100% ASan + UBSan)
          │
          ▼
  Public entry `foo(...)`  ──►  O(1) Boundary Guard (libpgs_rt.a)
                                 • size_t mul overflow & address wraparound
                                 • NULL & power-of-2 alignment
                                 • __asan_region_is_poisoned(ptr, bytes)
                                 • pairwise disjointness (separation logic)
                                 • struct-member regions (s->buf, s->len)
                                 • scalar _requires(...) preconditions
          │ (pass)
          ▼
  Internal `__pgs_verified_foo(...)`
   • ASan shadow checks elided
   • Allowlisted proven UBSan checks elided (non-proven checks kept!)
   • Full -O3 NEON / AVX auto-vectorization restored
   • Verified-to-verified calls dispatch directly with zero boundary overhead
```

**Fail-Closed by Construction**: If a function has no PAL proof, fails F* verification (`--report_assumes error`), uses `_pal_admit`/`assume`, diverges under `#ifdef C2PULSE`, has untranslatable preconditions, or if any source/header/macro/ABI flag/HMAC signature mismatches at compile time, PGS automatically keeps **full standard ASan + UBSan** (or aborts compilation under `--pgs-strict`).

## Benchmarks (macOS arm64, LLVM 22, `-O3`, median of 7 runs)

| Workload | Native `-O3` | Standard ASan+UBSan `-O3` | **PGS `-O3`** | **Speedup vs ASan+UBSan** | vs Native |
|---|---:|---:|---:|---:|---:|
| `add_one_u16` (65,536 × 2,000) | 4.075 ms | 88.992 ms | **6.864 ms** | **12.96x** | 1.68x |
| `xor_cipher` (65,536 × 4,000) | 2.024 ms | 139.089 ms | **2.673 ms** | **52.03x** | 1.32x |
| `weight_map` (65,536 × 2,000, V→V call) | 8.249 ms | 92.993 ms | **8.970 ms** | **10.37x** | 1.09x |
| `bounded_sum_u16` (65,535 × 4,000) | 7.921 ms | 126.824 ms | **8.361 ms** | **15.17x** | 1.06x |
| `fuzz_small_256` (256 × 200,000 calls) | 1.862 ms | 35.776 ms | **4.070 ms** | **8.79x** | 2.19x |

### `libFuzzer` Throughput (3-second run, identical seed corpus, `benchmarks/fuzz_target.c`)

| Configuration | Executions (3s) | Throughput | Peak RSS | Boundary OOB |
|---|---:|---:|---:|---|
| Standard ASan+UBSan + `libFuzzer` | 3,462,640 | 865,660 exec/s | 525 MB | Caught |
| **PGS + `libFuzzer`** | **4,609,189** | **1,152,297 exec/s (1.33x)** | **441 MB** | **Caught (`region-poisoned`)** |

## Quick Start

### Prerequisites
- **Required for building & compiling**: LLVM/Clang (tested on LLVM 22 on macOS arm64 and Linux x86_64/arm64), Python 3.9+, `make`
- **Required for generating new proof certificates (`pgs-verify`)**: [PAL](https://github.com/project-everest/pal) (`pal` in `PATH`, `PAL_ROOT` pointing to PAL checkout) and F* (`fstar.exe` in `PATH`)
- **Optional for full self-verification (`make all`)**: `cbmc`, `cadical`, `pict`, `pict-check`, `tla2tools`, `tmtc`

### 1. Build the LLVM PassPlugin and Runtime Library

```sh
make build-pgs
```

This builds `build/libPgsPass.dylib` (macOS) or `build/libPgsPass.so` (Linux) and `build/libpgs_rt.a`.

### 2. Verify Annotated C Kernels & Issue a Certificate

```sh
./bin/pgs-verify -v examples/kernels.c -o build/kernels.cert.json

# Optional: sign the certificate with HMAC-SHA256 (writes build/kernels.cert.json.sig)
./bin/pgs-verify --key-file=pgs.key examples/kernels.c -o build/kernels.cert.json
```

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
- **Linear scaled bounds**: `_requires(dst._length >= 2 * len)` (e.g., hex encoding, stride buffers; checked overflow-safely)
- **Struct pointers & member-length contracts**: `_requires(pkt->data._length >= pkt->len)` (verifies base struct first, loads fields with `Align(1)` for `packed`-struct safety, checks member region and disjointness against the base struct and all other writable buffers)
- **Scalar range & comparison preconditions**: `_requires(len <= 65535)` (strictly range-checked against the exact C integer type; mixed signed/unsigned and out-of-range constants fail closed)
- **Verified-to-verified internal calls**: Direct calls between certified functions in the same verified closure dispatch to `__pgs_verified_*` without repeating boundary guards

## CLI Reference

### `bin/pgs-cc` / `bin/pgs-cxx`
Accepts all standard Clang/Clang++ flags (`-O*`, `-std=*`, `-I`, `-D`, `-U`, `-MMD -MF`, `-E`, `-c`, `-S`, `-fsanitize=*`, `--version`, etc.) plus:

| Option | Env Variable | Description |
|---|---|---|
| `--pgs-cert=<path>` | `PGS_CERT` | Proof certificate JSON generated by `pgs-verify` |
| `--pgs-key-file=<path>` | `PGS_KEY_FILE` | HMAC-SHA256 key file to verify `<cert>.sig` |
| `--pgs-stats=<path>` | `PGS_STATS` | Write per-TU and aggregated elision statistics JSON |
| `--pgs-strict` | — | Fail compilation on missing/tampered cert, TU hash mismatch, missing ASan, or missing plugin |
| `--pgs-auto-verify` | — | Run `pgs-verify` automatically on `.c` inputs before compiling |
| `--pgs-verbose` | — | Print underlying Clang/verifier invocations |

### `bin/pgs-verify`
```sh
./bin/pgs-verify [-v] [-o <cert.json>] [--key-file <key>] [--cache-dir <dir>] [clang -I/-D/-U/-std=/ABI flags] <files...>
```

## Security & Threat Model

- **TOCTOU & Header/Macro/ABI Integrity**: `pgs-cc` preprocesses each certified `.c` file once into an immutable `.i` snapshot, hashes `(target_triple, abi_flags, preprocessed_tu)` as `tu_sha256`, and compiles that exact `.i` file. Modifying any header, `-D` macro, or layout flag (`-fpack-struct`, `-fshort-enums`, etc.) invalidates the certificate.
- **Certificate Integrity**: With `--key-file`, `pgs-verify` bypasses the cache and signs the exact certificate bytes with HMAC-SHA256 (`<cert>.sig`); `PgsPass` copies the certificate into an owned buffer before verifying the HMAC and parsing JSON.
- **Per-Site UBSan Allowlist**: Only proven check classes are elided. `__ubsan_handle_type_mismatch_v1` is inspected per call site via `TypeMismatchData.TypeCheckKind` (only load/store/member-access kinds `0, 1, 3` may be elided; C++ downcast/vptr/constructor checks `4..10` and `float_cast_overflow` are always preserved).
- **Explicit Out-of-Scope Assumption**: Memory-safety elision follows PAL/Pulse's sequential separation logic (`pts_to` exclusive ownership). Concurrent use-after-free caused by another thread freeing a buffer mid-call is a data race and remains ThreadSanitizer's domain.

## Testing & Verification

```sh
# Portable CI suite (no PAL/F* required: builds PassPlugin + runtime + tests)
make test-ci

# Full formal verification & soundness suite (requires PAL, F*, CBMC, PICT, TLA+)
make all

# Runtime boundary-math mutation testing (TMT-C, 98/98 mutants killed)
make mutation-rt

# Benchmarks
make bench-pgs
make bench-fuzz
```

## License

MIT License — see [LICENSE](LICENSE).
