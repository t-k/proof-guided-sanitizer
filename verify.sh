#!/bin/sh
set -eu
root=${PAL_ROOT:-$HOME/.local/share/toolchains/pal}
cc=${CLANG:-/usr/bin/clang}
mkdir -p build
tmp=$(mktemp -d build/run.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp Bounds.fst kernel.c baseline.c test.c "$tmp"
cat > "$tmp/check.sh" <<'CHECK'
set -eu
mkdir pulse cache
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
CHECK
flags='-std=c11 -O3 -fsanitize=address,undefined -fno-sanitize-recover=all'
export root cc flags
if (cd "$tmp" && sh check.sh); then
    src=kernel
    fn=guided
elif [ "${1:-}" = auto ]; then
    echo '検証未完了。通常版を選択します。' >&2
    src=baseline
    fn=baseline
else
    exit 1
fi
"$cc" $flags -D"$fn=pgs" -c "$tmp/$src.c" -o "$tmp/pgs.o"
mv "$tmp/pgs.o" build/pgs.o
echo "build/pgs.o ($fn)"
