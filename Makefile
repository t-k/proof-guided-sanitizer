CLANG ?= /usr/bin/clang
export CLANG
.PHONY: check auto bench mutation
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

.PHONY: mutation-array
mutation-array:
	tmtc --source-only --build-cmd 'mkdir -p build && pict array.pict /e:array.seed.tsv > build/array.tsv && pict-check array.pict array.seed.tsv build/array.tsv && $$CC $(FLAGS) -DPGS_GUIDED -DPGS_TEST array_test.c array.c -o build/trial_array' --test-cmd './build/trial_array < build/array.tsv' --jobs 2 array.c
