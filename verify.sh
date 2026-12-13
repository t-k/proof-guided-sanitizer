#!/bin/sh
set -eu
root=${PAL_ROOT:-$HOME/.local/share/toolchains/pal}
cc=${CLANG:-/usr/bin/clang}
mkdir -p build
tmp=$(mktemp -d build/run.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp Bounds.fst kernel.c baseline.c test.c array.c array_test.c pgs.h array.pict array.seed.tsv Array.tla Array.cfg "$tmp"
cat > "$tmp/check.sh" <<'CHECK'
set -eu
mkdir pulse cache
JAVA_TOOL_OPTIONS=-Xmx512m tla2tools -workers 1 -metadir states Array.tla
pict array.pict /e:array.seed.tsv > cases.tsv
pict-check array.pict array.seed.tsv cases.tsv
fstar.exe --report_assumes error Bounds.fst
pal -q --portable -I "$root/examples" -DC2PULSE --only-function guided kernel.c -o pulse
fstar.exe --report_assumes error --include "$root/pulse" --include pulse --cache_checked_modules --cache_dir cache pulse/Func_guided.fst
solver=$(command -v cadical)
PATH=/usr/bin:$PATH cbmc test.c baseline.c kernel.c --function check --conversion-check --signed-overflow-check --unwinding-assertions --external-sat-solver "$solver"
for impl in baseline kernel; do
    "$cc" $flags -S -emit-llvm "$impl.c" -o "$impl.ll"
done
grep -q 'call .*__ubsan_handle_mul_overflow' baseline.ll
grep -q 'define .*@guided(' kernel.ll
if grep -q '__ubsan_handle_mul_overflow' kernel.ll; then exit 1; fi
"$cc" $flags test.c baseline.c kernel.c -o test
./test
for mode in baseline guided; do
    define=
    if [ "$mode" = guided ]; then define=-DPGS_GUIDED; fi
    "$cc" $flags $define -c array.c -o "$mode.o"
    "$cc" $flags array_test.c "$mode.o" -o array_test
    ./array_test < cases.tsv
done
CHECK
flags='-std=c11 -O3 -fsanitize=address,undefined -fno-sanitize-recover=all'
export root cc flags
if (cd "$tmp" && sh check.sh); then
    fn=guided
elif [ "${1:-}" = auto ]; then
    echo '検証未完了。通常版を選択します。' >&2
    "$cc" $flags -c "$tmp/array.c" -o "$tmp/baseline.o"
    "$cc" $flags "$tmp/array_test.c" "$tmp/baseline.o" -o "$tmp/fallback_test"
    "$tmp/fallback_test" < "$tmp/array.seed.tsv"
    fn=baseline
else
    exit 1
fi
mv "$tmp/$fn.o" build/pgs.o
echo "build/pgs.o ($fn)"
