UNAME_S := $(shell uname -s)
CLANG ?= /usr/bin/clang
ifeq ($(UNAME_S),Darwin)
LLVM_ROOT ?= /opt/homebrew/opt/llvm@22
LLVM_CLANG ?= $(LLVM_ROOT)/bin/clang
LLVM_CLANGXX ?= $(LLVM_ROOT)/bin/clang++
LLVM_CONFIG ?= $(LLVM_ROOT)/bin/llvm-config
MACOS_SDK := $(shell xcrun --show-sdk-path 2>/dev/null)
SYSROOT_FLAG := $(if $(MACOS_SDK),-isysroot $(MACOS_SDK),)
PLUGIN_EXT := dylib
PLUGIN_LDFLAGS := -Wl,-undefined,dynamic_lookup
CXX_STDLIB := -stdlib=libc++
else
LLVM_CLANG ?= clang
LLVM_CLANGXX ?= clang++
LLVM_CONFIG ?= llvm-config
SYSROOT_FLAG :=
PLUGIN_EXT := so
PLUGIN_LDFLAGS :=
CXX_STDLIB :=
endif
PAL_ROOT ?= $(HOME)/.local/share/toolchains/pal
PASS_PLUGIN := build/libPgsPass.$(PLUGIN_EXT)
CADICAL ?= $(shell command -v cadical 2>/dev/null || echo cadical)

export CLANG

.PHONY: all build-pgs verify-pgs test-pgs bench-pgs bench-fuzz cbmc-rt tla pict mutation-rt check auto bench mutation mutation-array clean

all: build-pgs tla pict cbmc-rt verify-pgs test-pgs

build/libpgs_rt.a: runtime/pgs_rt.c runtime/pgs_rt.h
	mkdir -p build
	$(LLVM_CLANG) $(SYSROOT_FLAG) -std=c11 -O3 -Wall -Wextra -Werror -Iruntime -c runtime/pgs_rt.c -o build/pgs_rt.o
	ar rcs $@ build/pgs_rt.o

$(PASS_PLUGIN): pass/PgsPass.cpp
	mkdir -p build
	$(LLVM_CLANGXX) $(SYSROOT_FLAG) -std=c++17 $(CXX_STDLIB) -fno-exceptions \
		-isystem "$$($(LLVM_CONFIG) --includedir)" -shared -fPIC -O2 -Wall -Wextra -Werror \
		pass/PgsPass.cpp \
		$$($(LLVM_CONFIG) --ldflags) $(PLUGIN_LDFLAGS) \
		-o $@

build-pgs: build/libpgs_rt.a $(PASS_PLUGIN)

tla:
	mkdir -p build/tla
	JAVA_TOOL_OPTIONS=-Xmx512m tla2tools -workers 1 -metadir build/tla models/PgsPipeline.tla

pict:
	mkdir -p build/pict
	pict models/pgs.pict /e:models/pgs.seed.tsv > build/pict/pgs.tsv
	pict-check models/pgs.pict models/pgs.seed.tsv build/pict/pgs.tsv

cbmc-rt:
	PATH=/usr/bin:$$PATH cbmc -DPGS_NO_ASAN_LINK -Iruntime tests/cbmc_rt_harness.c runtime/pgs_rt.c \
		--function cbmc_check_rt --unsigned-overflow-check --signed-overflow-check \
		--pointer-check --bounds-check --external-sat-solver "$(CADICAL)"

verify-pgs: build-pgs
	PGS_CLANG=$(LLVM_CLANG) ./bin/pgs-verify -v examples/kernels.c -o build/kernels.cert.json

test-pgs: build-pgs pict verify-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -std=c11 -O2 -Wall -Wextra -Werror -DPGS_NO_ASAN_LINK -Iruntime tests/test_rt_math.c runtime/pgs_rt.c -o build/test_rt_math
	./build/test_rt_math
	python3 tests/test_soundness.py

bench-pgs: build-pgs verify-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 examples/kernels.c benchmarks/bench_suite.c -o build/bench_native
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 -fsanitize=address,undefined -fno-sanitize-recover=all examples/kernels.c benchmarks/bench_suite.c -o build/bench_asan
	./bin/pgs-cc --pgs-cert=build/kernels.cert.json -O3 examples/kernels.c benchmarks/bench_suite.c -o build/bench_pgs
	@echo "=== NATIVE -O3 ===" && ./build/bench_native
	@echo "=== ASAN+UBSAN -O3 ===" && ./build/bench_asan
	@echo "=== PGS (Proof-Guided Sanitizer) -O3 ===" && ./build/bench_pgs

bench-fuzz: build-pgs verify-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_asan
	./bin/pgs-cc --pgs-cert=build/kernels.cert.json -O3 -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_pgs
	@echo "=== libFuzzer + Standard ASan+UBSan (1,000,000 runs) ==="
	./build/fuzz_asan -runs=1000000 -max_len=1024 -print_final_stats=1 > build/fuzz_asan.log 2>&1
	grep -E "DONE|exec/s|stat::" build/fuzz_asan.log
	@echo "=== libFuzzer + Proof-Guided Sanitizer (1,000,000 runs) ==="
	./build/fuzz_pgs -runs=1000000 -max_len=1024 -print_final_stats=1 > build/fuzz_pgs.log 2>&1
	grep -E "DONE|exec/s|stat::" build/fuzz_pgs.log

mutation-rt:
	mkdir -p build
	tmtc --source-only --lines runtime/pgs_rt.c:1-94 \
		--build-cmd 'mkdir -p build && $(LLVM_CLANG) $(SYSROOT_FLAG) -std=c11 -O2 -DPGS_NO_ASAN_LINK -Iruntime tests/test_rt_math.c runtime/pgs_rt.c -o build/trial_rt' \
		--test-cmd './build/trial_rt' --jobs 4 runtime/pgs_rt.c

# --- Legacy prototype targets (preserved for backwards compatibility) ---
check:
	sh verify.sh
auto:
	sh verify.sh auto
FLAGS = -std=c11 -O3 -fsanitize=address,undefined -fno-sanitize-recover=all
REF = -Dpgs=reference -Dpgs_map=reference_map
NOVEC = -fno-vectorize -fno-slp-vectorize
bench: check
	$(CLANG) $(FLAGS) $(REF) -c array.c -o build/ref.o
	$(CLANG) $(FLAGS) bench.c build/ref.o build/pgs.o -o build/bench
	build/bench
	$(CLANG) $(FLAGS) $(NOVEC) $(REF) -c array.c -o build/ref_scalar.o
	$(CLANG) $(FLAGS) $(NOVEC) -DPGS_GUIDED -c array.c -o build/guided_scalar.o
	$(CLANG) $(FLAGS) bench.c build/ref_scalar.o build/guided_scalar.o -o build/bench_scalar
	build/bench_scalar
mutation:
	mkdir -p build
	tmtc --source-only --build-cmd 'mkdir -p build && $$CC -O2 test.c baseline.c kernel.c -o build/trial' --test-cmd './build/trial' --jobs 2 kernel.c
mutation-array:
	tmtc --source-only --build-cmd 'mkdir -p build && pict array.pict /e:array.seed.tsv > build/array.tsv && pict-check array.pict array.seed.tsv build/array.tsv && $$CC $(FLAGS) -DPGS_GUIDED -DPGS_TEST array_test.c array.c -o build/trial_array' --test-cmd './build/trial_array < build/array.tsv' --jobs 2 array.c

clean:
	rm -rf build .pgs-cache
