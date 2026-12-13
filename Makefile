CLANG ?= /usr/bin/clang
export CLANG
.PHONY: check auto bench mutation
check:
	sh verify.sh
auto:
	sh verify.sh auto
bench: check
	$(CLANG) -std=c11 -O3 -fsanitize=address,undefined -fno-sanitize-recover=all bench.c -o build/bench
	build/bench
mutation:
	mkdir -p build
	tmtc --source-only --build-cmd 'mkdir -p build && $$CC -O2 test.c baseline.c kernel.c -o build/trial' --test-cmd './build/trial' --jobs 2 kernel.c
