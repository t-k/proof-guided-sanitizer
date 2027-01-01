UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
LLVM_ROOT ?= $(shell if [ -x /opt/homebrew/opt/llvm@22/bin/clang ]; then echo /opt/homebrew/opt/llvm@22; elif [ -x /opt/homebrew/opt/llvm/bin/clang ]; then echo /opt/homebrew/opt/llvm; fi)
LLVM_CLANG ?= $(if $(LLVM_ROOT),$(LLVM_ROOT)/bin/clang,clang)
LLVM_CLANGXX ?= $(if $(LLVM_ROOT),$(LLVM_ROOT)/bin/clang++,clang++)
LLVM_CONFIG ?= $(if $(LLVM_ROOT),$(LLVM_ROOT)/bin/llvm-config,llvm-config)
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
TF_ROOT ?= $(HOME)/work/targeted-fuzzing
PULSE_EQUIV_ROOT ?= $(HOME)/work/pulse-equiv
PASS_PLUGIN := build/libPgsPass.$(PLUGIN_EXT)
CADICAL ?= $(shell command -v cadical 2>/dev/null || echo cadical)
FUZZ_RUNS ?= 4000000
FUZZ_SEED ?= 1
FUZZ_MAX_LEN ?= 1024

.PHONY: all build-pgs verify-pgs test-pgs test-ci test-real-proof bench-pgs bench-fuzz bench-fuzz-tf test-fuzz-tf fuzz-rt equiv-rt cbmc-rt tla pict mutation-rt clean

all: build-pgs tla pict cbmc-rt verify-pgs test-pgs test-ci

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
	JAVA_TOOL_OPTIONS=-Xmx512m tla2tools -workers 1 -metadir build/tla -config models/PgsPipeline.cfg models/PgsPipeline.tla
	@for neg in models/PgsPipeline_neg_*.cfg; do \
		echo "=== Negative TLC: $$neg ==="; \
		log="build/tla/$$(basename "$$neg" .cfg).log"; \
		if JAVA_TOOL_OPTIONS=-Xmx512m tla2tools -workers 1 -metadir build/tla -config "$$neg" models/PgsPipeline.tla >"$$log" 2>&1; then \
			echo "ERROR: negative TLA+ variant $$neg unexpectedly passed!"; exit 1; \
		fi; \
		if ! grep -Eq "Invariant .+ is violated\." "$$log"; then \
			echo "ERROR: negative TLA+ variant $$neg failed without an invariant violation (check $$log):"; \
			cat "$$log"; exit 1; \
		fi; \
		echo "[PASS] $$neg violated invariant as expected"; \
	done

pict:
	mkdir -p build/pict
	pict models/pgs.pict /e:models/pgs.seed.tsv > build/pict/pgs.tsv
	pict-check models/pgs.pict models/pgs.seed.tsv build/pict/pgs.tsv
	pict models/pgs_cc_werror.pict /e:models/pgs_cc_werror.seed.tsv > build/pict/pgs_cc_werror.tsv
	pict-check models/pgs_cc_werror.pict models/pgs_cc_werror.seed.tsv build/pict/pgs_cc_werror.tsv
	pict models/pgs_verify_flags.pict /e:models/pgs_verify_flags.seed.tsv > build/pict/pgs_verify_flags.tsv
	pict-check models/pgs_verify_flags.pict models/pgs_verify_flags.seed.tsv build/pict/pgs_verify_flags.tsv
	pict models/pgs_stats_agg.pict /e:models/pgs_stats_agg.seed.tsv > build/pict/pgs_stats_agg.tsv
	pict-check models/pgs_stats_agg.pict models/pgs_stats_agg.seed.tsv build/pict/pgs_stats_agg.tsv
	pict models/pgs_verify_headers.pict /e:models/pgs_verify_headers.seed.tsv > build/pict/pgs_verify_headers.tsv
	pict-check models/pgs_verify_headers.pict models/pgs_verify_headers.seed.tsv build/pict/pgs_verify_headers.tsv
	pict models/pgs_pal_annotations.pict /e:models/pgs_pal_annotations.seed.tsv > build/pict/pgs_pal_annotations.tsv
	pict-check models/pgs_pal_annotations.pict models/pgs_pal_annotations.seed.tsv build/pict/pgs_pal_annotations.tsv
	pict models/pgs_strict_matrix.pict /e:models/pgs_strict_matrix.seed.tsv > build/pict/pgs_strict_matrix.tsv
	pict-check models/pgs_strict_matrix.pict models/pgs_strict_matrix.seed.tsv build/pict/pgs_strict_matrix.tsv
	pict models/pgs_c2pulse_equiv.pict /e:models/pgs_c2pulse_equiv.seed.tsv > build/pict/pgs_c2pulse_equiv.tsv
	pict-check models/pgs_c2pulse_equiv.pict models/pgs_c2pulse_equiv.seed.tsv build/pict/pgs_c2pulse_equiv.tsv
	pict models/pgs_contracts_v08.pict /e:models/pgs_contracts_v08.seed.tsv > build/pict/pgs_contracts_v08.tsv
	pict-check models/pgs_contracts_v08.pict models/pgs_contracts_v08.seed.tsv build/pict/pgs_contracts_v08.tsv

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

test-ci: build-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -std=c11 -O2 -Wall -Wextra -Werror -DPGS_NO_ASAN_LINK -Iruntime tests/test_rt_math.c runtime/pgs_rt.c -o build/test_rt_math
	./build/test_rt_math
	PGS_CLANG=$(LLVM_CLANG) PGS_CLANGXX=$(LLVM_CLANGXX) python3 tests/test_ci_portable.py

test-real-proof: build-pgs
	PGS_CLANG=$(LLVM_CLANG) PGS_CLANGXX=$(LLVM_CLANGXX) PAL_ROOT=$(PAL_ROOT) python3 tests/test_real_proof_ci.py

bench-pgs: build-pgs verify-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 examples/kernels.c benchmarks/bench_suite.c -o build/bench_native
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 -fsanitize=address,undefined -fno-sanitize-recover=all examples/kernels.c benchmarks/bench_suite.c -o build/bench_asan
	PGS_CLANG=$(LLVM_CLANG) ./bin/pgs-cc --pgs-cert=build/kernels.cert.json --pgs-strict --pgs-stats=build/bench_pgs.stats.json -O3 examples/kernels.c benchmarks/bench_suite.c -o build/bench_pgs
	@echo "=== BENCHMARK METADATA ==="
	@echo "compiler: $(LLVM_CLANG) ($$($(LLVM_CLANG) --version | head -n 1))"
	@python3 -c 'import json, sys; st=json.load(open("build/bench_pgs.stats.json")); ok=(st.get("complete") is True and st.get("verified_functions", 0) >= 5 and st.get("asan_elided_functions", 0) >= 5); print("pgs_stats: verified_functions=%s, asan_elided_functions=%s, reported_tus=%s/%s, complete=%s" % (st["verified_functions"], st["asan_elided_functions"], st["reported_tus"], st["expected_tus"], st["complete"])); sys.exit(0 if ok else 1)'
	@echo "=== NATIVE -O3 ===" && ./build/bench_native
	@echo "=== ASAN+UBSAN -O3 ===" && ./build/bench_asan
	@echo "=== PGS (Proof-Guided Sanitizer) -O3 ===" && ./build/bench_pgs

bench-fuzz: build-pgs verify-pgs
	$(LLVM_CLANG) $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_asan
	PGS_CLANG=$(LLVM_CLANG) ./bin/pgs-cc --pgs-cert=build/kernels.cert.json --pgs-strict --pgs-stats=build/fuzz_pgs.stats.json -O3 -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_pgs
	python3 benchmarks/run_fuzz_bench.py \
		--label "libFuzzer + Standard ASan+UBSan ($(FUZZ_RUNS) runs, seed=$(FUZZ_SEED))" \
		--compiler "$(LLVM_CLANG)" --bin ./build/fuzz_asan --log build/fuzz_asan.log \
		--runs "$(FUZZ_RUNS)" --seed "$(FUZZ_SEED)" --max-len "$(FUZZ_MAX_LEN)"
	python3 benchmarks/run_fuzz_bench.py \
		--label "libFuzzer + Proof-Guided Sanitizer ($(FUZZ_RUNS) runs, seed=$(FUZZ_SEED))" \
		--compiler "$(LLVM_CLANG)" --bin ./build/fuzz_pgs --log build/fuzz_pgs.log \
		--runs "$(FUZZ_RUNS)" --seed "$(FUZZ_SEED)" --max-len "$(FUZZ_MAX_LEN)" \
		--stats build/fuzz_pgs.stats.json --min-verified 5

bench-fuzz-tf: build-pgs verify-pgs
	@test -x "$(TF_ROOT)/bin/tf-cc" || { echo "targeted-fuzzing not found at $(TF_ROOT) (set TF_ROOT=...)"; exit 1; }
	TF_REAL_CC=$(LLVM_CLANG) "$(TF_ROOT)/bin/tf-cc" $(SYSROOT_FLAG) -I$(PAL_ROOT)/examples -O3 -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_asan_tf
	PGS_CLANG=$(LLVM_CLANG) TF_REAL_CC=./bin/pgs-cc "$(TF_ROOT)/bin/tf-cc" --pgs-cert=build/kernels.cert.json --pgs-strict --pgs-stats=build/fuzz_pgs_tf.stats.json -O3 -Wall -Wextra -Werror -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_pgs_tf
	python3 benchmarks/run_fuzz_bench.py \
		--label "targeted-fuzzing (libtf_fuzzer) + Standard ASan+UBSan ($(FUZZ_RUNS) runs, seed=$(FUZZ_SEED))" \
		--compiler "$(LLVM_CLANG)" --bin ./build/fuzz_asan_tf --log build/fuzz_asan_tf.log \
		--runs "$(FUZZ_RUNS)" --seed "$(FUZZ_SEED)" --max-len "$(FUZZ_MAX_LEN)"
	python3 benchmarks/run_fuzz_bench.py \
		--label "targeted-fuzzing (libtf_fuzzer) + Proof-Guided Sanitizer ($(FUZZ_RUNS) runs, seed=$(FUZZ_SEED))" \
		--compiler "$(LLVM_CLANG)" --bin ./build/fuzz_pgs_tf --log build/fuzz_pgs_tf.log \
		--runs "$(FUZZ_RUNS)" --seed "$(FUZZ_SEED)" --max-len "$(FUZZ_MAX_LEN)" \
		--stats build/fuzz_pgs_tf.stats.json --min-verified 5

test-fuzz-tf: build-pgs verify-pgs
	@test -x "$(TF_ROOT)/bin/tf-cc" || { echo "targeted-fuzzing not found at $(TF_ROOT) (set TF_ROOT=...)"; exit 1; }
	PGS_CLANG=$(LLVM_CLANG) TF_REAL_CC=./bin/pgs-cc "$(TF_ROOT)/bin/tf-cc" --pgs-cert=build/kernels.cert.json --pgs-strict -O2 -Wall -Wextra -Werror -DPGS_FUZZ_INJECT_OOB -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all examples/kernels.c benchmarks/fuzz_target.c -o build/fuzz_pgs_tf_oob
	@printf 'PGS!A' > build/tf_oob_seed.bin
	@if ./build/fuzz_pgs_tf_oob build/tf_oob_seed.bin > build/fuzz_pgs_tf_oob.log 2>&1; then \
		echo "ERROR: expected targeted-fuzzing to trigger boundary OOB"; exit 1; \
	fi
	@grep -q "region-poisoned" build/fuzz_pgs_tf_oob.log
	@echo "[PASS] targeted-fuzzing + PGS caught injected boundary OOB (region-poisoned)"

fuzz-rt:
	@test -x "$(TF_ROOT)/bin/tf-cc" || { echo "targeted-fuzzing not found at $(TF_ROOT) (set TF_ROOT=...)"; exit 1; }
	mkdir -p build
	TF_REAL_CC=$(LLVM_CLANG) "$(TF_ROOT)/bin/tf-cc" $(SYSROOT_FLAG) -std=c11 -O2 -Wall -Wextra -Werror -DPGS_NO_ASAN_LINK -Iruntime -fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all benchmarks/fuzz_rt_math.c runtime/pgs_rt.c -o build/fuzz_rt_math
	./build/fuzz_rt_math -runs=500000 -max_len=128 -print_final_stats=1

equiv-rt:
	@test -f "$(PULSE_EQUIV_ROOT)/tools/pequiv-suite.py" || { echo "pulse-equiv not found at $(PULSE_EQUIV_ROOT) (set PULSE_EQUIV_ROOT=...)"; exit 1; }
	mkdir -p build/pequiv-cache
	python3 "$(PULSE_EQUIV_ROOT)/tools/pequiv-suite.py" verification/pequiv.json \
		--cache-dir build/pequiv-cache \
		--report build/pequiv-report.json \
		--markdown build/pequiv-summary.md

mutation-rt:
	mkdir -p build
	tmtc --source-only --lines runtime/pgs_rt.c:1-155 \
		--build-cmd 'mkdir -p build && $(LLVM_CLANG) $(SYSROOT_FLAG) -std=c11 -O2 -DPGS_NO_ASAN_LINK -Iruntime tests/test_rt_math.c runtime/pgs_rt.c -o build/trial_rt' \
		--test-cmd './build/trial_rt' --jobs 4 runtime/pgs_rt.c

clean:
	rm -rf build .pgs-cache
