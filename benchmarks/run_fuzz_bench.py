#!/usr/bin/env python3
"""
Run a libFuzzer / libtf_fuzzer benchmark with reproducible metadata:
compiler path & version, high-resolution wall-clock elapsed time,
libFuzzer/libtf_fuzzer stats, and optional PGS audit stats summary.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path


def get_compiler_version(compiler: str) -> str:
    try:
        out = subprocess.check_output([compiler, "--version"], text=True, stderr=subprocess.STDOUT)
        first = out.splitlines()[0].strip() if out else ""
        return first or "<unknown>"
    except Exception as e:
        return f"<error: {e}>"


def parse_stat(log_text: str, key: str) -> str:
    m = re.search(rf"^stat::{re.escape(key)}:\s*(\S+)", log_text, re.MULTILINE)
    return m.group(1) if m else ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--compiler", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--runs", type=int, default=1000000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--stats", default="")
    ap.add_argument("--min-verified", type=int, default=0)
    args = ap.parse_args()

    resolved_bin = shutil.which(args.compiler) or args.compiler
    compiler_real = str(Path(resolved_bin).resolve()) if Path(resolved_bin).exists() else resolved_bin
    compiler_ver = get_compiler_version(args.compiler)

    cmd = [
        args.bin,
        f"-seed={args.seed}",
        f"-runs={args.runs}",
        f"-max_len={args.max_len}",
        "-print_final_stats=1",
    ]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    elapsed = time.perf_counter() - t0

    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(res.stdout, encoding="utf-8")

    if res.returncode != 0:
        sys.stderr.write(f"ERROR: {args.label} exited with code {res.returncode} (see {log_path})\n")
        return res.returncode

    units_s = parse_stat(res.stdout, "number_of_executed_units")
    rss_s = parse_stat(res.stdout, "peak_rss_mb")
    reported_eps_s = parse_stat(res.stdout, "average_exec_per_sec")
    if not units_s.isdigit() or int(units_s) < args.runs:
        sys.stderr.write(
            f"ERROR: unexpected stat::number_of_executed_units from {log_path} "
            f"(expected >= {args.runs}, got {units_s!r})\n"
        )
        return 1
    units = int(units_s)
    wall_eps = int(round(units / elapsed)) if elapsed > 0 else 0

    print(f"=== {args.label} ===")
    print(f"compiler: {compiler_real} ({compiler_ver})")
    print(f"command:  {' '.join(cmd)}")
    if args.stats:
        sp = Path(args.stats)
        if not sp.exists():
            sys.stderr.write(f"ERROR: expected PGS stats file not found: {sp}\n")
            return 1
        st = json.loads(sp.read_text(encoding="utf-8"))
        print(
            "pgs_stats: "
            f"verified_functions={st.get('verified_functions', 0)}, "
            f"asan_elided_functions={st.get('asan_elided_functions', 0)}, "
            f"reported_tus={st.get('reported_tus', '?')}/{st.get('expected_tus', '?')}, "
            f"complete={st.get('complete', False)}"
        )
        if args.min_verified > 0:
            if (
                st.get("complete") is not True
                or st.get("verified_functions", 0) < args.min_verified
                or st.get("asan_elided_functions", 0) < args.min_verified
            ):
                sys.stderr.write(
                    f"ERROR: PGS benchmark audit check failed (expected complete=True and "
                    f">= {args.min_verified} verified/elided functions, got {st})\n"
                )
                return 1
    print(
        f"result:   executions={units:,}, wall_time={elapsed:.2f}s, "
        f"wall_exec_per_s={wall_eps:,}, fuzzer_reported_exec_per_s={reported_eps_s or 'n/a'}, "
        f"peak_rss_mb={rss_s or 'n/a'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
