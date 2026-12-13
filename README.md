# Proof-Guided Sanitizer (PGS)

PAL・Pulse・F*による形式検証の証明結果とLLVM 22のPassPluginを直接連携させ、証明済みの一般CコードからASan・UBSanの冗長な実行時検査を健全に削減しつつ、未検証コード・FFI境界・未証明の安全性については完全なASan+UBSan保護を維持するドロップイン置換ツールチェーン。

## アーキテクチャ

1. **`bin/pgs-verify`（証明検証・証明書生成エンジン：`tools/pgs_verify.py`）**
   - 任意のCソースをClang ASTで解析し、PAL注釈（`_array`・`_requires`・`_ensures`・`_invariant`等）を持つ関数候補を抽出する。
   - `#ifndef C2PULSE`による検証時とビルド時のコード乖離、`_pal_admit`/`_pal_ignore`/`_pal_overread`、可変長引数、インラインアセンブリ、間接呼び出し、O(1)境界検査へ翻訳不能な`_requires`（量化子や配列要素参照等）を検出した場合はFail-Closedで未認定とする。
   - `pal --portable`と`fstar.exe --report_assumes error`を実行し、生成された`.fst`の推移閉包に`assume`/`admit`が1件もないことを確認する。
   - ソースファイルのSHA-256ハッシュとO(1)境界事前条件（領域長・要素サイズ・アライメント・可変ポインタ間の非重複性・スカラー事前条件）を`pgs-cert.json`として発行する。
2. **`build/libPgsPass.dylib`（LLVM 22 New Pass Manager PassPlugin：`pass/PgsPass.cpp`）**
   - 最適化パイプラインの先頭（`InstCombine`・`LoopVectorize`・`AddressSanitizerPass`の前）で動作する。
   - ソースファイルのSHA-256と証明書を照合し、不一致・不在・形式不正時はFail-Closedで標準ASan+UBSanを完全維持する（`--pgs-strict`時はコンパイルを中止）。
   - 認定済み関数`F`を内部関数`__pgs_verified_<F>`へクローンし、`sanitize_address`と許可リスト内の証明済みUBSanハンドラ（算術オーバーフロー・シフト・除算・配列境界・NULL/アライメント・ポインタ演算）のみを除去する。未証明のUBSan（`float_cast_overflow`等）は必ず残す。
   - 公開入口`F`をO(1)境界検査ラッパへ差し替え、外部・未検証コードからの呼び出し時に領域有効性（`__asan_region_is_poisoned`）・サイズ乗算オーバーフロー・NULL・アライメント・アドレス折り返し・非重複性・スカラー事前条件を1回だけ検証してから`__pgs_verified_<F>`を末尾呼び出しする。
   - 検証済み関数から別の検証済み関数への直接呼び出しは`__pgs_verified_*`へ書き換え、二重の境界検査を省く。
   - 未認定関数は一切改変せず、標準ASan+UBSanをそのまま適用する。
3. **`build/libpgs_rt.a`（境界検査ランタイム：`runtime/pgs_rt.c`）**
   - O(1)境界検査（`__pgs_check_region`・`__pgs_check_disjoint`・`__pgs_report_precond_violation`）を提供する。
   - 純粋算術判定（`pgs_validate_range_math`・`pgs_validate_disjoint_math`）はCBMC（89条件全件成功）およびTMT-Cミューテーションテスト（98/98変異撃破、100%）で検証済み。
4. **`bin/pgs-cc`（ドロップイン置換コンパイラドライバ：`tools/pgs_cc.py`）**
   - `clang -fsanitize=address,undefined`のドロップイン置換として、`CC=bin/pgs-cc`等でそのまま利用できる。

## 使い方

前提環境：macOS arm64、Homebrew LLVM 22（`/opt/homebrew/opt/llvm@22`）、PAL、F*、CBMC、CaDiCaL、PICT、pict-check、tla2tools。

```sh
# ツールチェーンのビルド・全検証（TLA+ / PICT / CBMC / PAL+F* / 健全性テスト）
make all

# 任意のCファイルの証明検証と証明書生成
./bin/pgs-verify -v examples/kernels.c -o build/kernels.cert.json

# ドロップインコンパイル（証明書指定）
./bin/pgs-cc --pgs-cert=build/kernels.cert.json -O3 examples/kernels.c main.c -o app

# オンザフライ検証付きコンパイル
./bin/pgs-cc --pgs-auto-verify -O3 examples/kernels.c main.c -o app

# 3方式ベンチマーク（Native -O3 vs 標準ASan+UBSan -O3 vs PGS -O3）
make bench-pgs

# ランタイム境界算術のミューテーションテスト（TMT-C）
make mutation-rt
```

## 健全性・形式検証の結果

- **TLA+/TLC（`models/PgsPipeline.tla`）**: 証明書検証・ハッシュ照合・Fail-Closedフォールバック・境界検査・内部呼び出しの状態遷移36状態を全探索し、`NoUnsoundExecution`・`FailClosedCompile`・`ViolationAlwaysAborts`の成立を確認。
- **CBMC + CaDiCaL / Z3（`tests/cbmc_rt_harness.c`）**: `pgs_validate_range_math`・`pgs_validate_disjoint_math`の89プロパティ全件成功。
- **TMT-C（`make mutation-rt`）**: `runtime/pgs_rt.c`の算術検証部98変異中98撃破（100.0%）。
- **健全性・PICTテスト（`tests/test_soundness.py`）**: Heap OOB（読/書）・Stack OOB・Heap UAF・NULL・アライメント違反・サイズ乗算オーバーフロー・重複バッファ・スカラー事前条件違反・同一TU内の未検証コードのASan/UBSanバグ・`#ifndef C2PULSE`偽装（関数内・ファイルスコープ両方）・ヘッダ改ざん・範囲外スカラー定数・複数配列長条件・`static`関数リンケージ保持・ASan欠落strict拒否・翻訳不能`_requires`・証明書改ざん（strict拒否/fallback保護）・許可リスト外の`float_cast_overflow`保持、およびPICT 38ケース全件通過。
- **証明対象外の前提（脅威モデル）**: ASan除去はPAL/Pulseの逐次分離論理（`pts_to`による排他所有権）に基づくため、検証済み関数実行中に別スレッドが同一領域を並行解放するデータ競合は対象外（TSanの領域）。また、証明書生成時の前処理済み翻訳単位（全ヘッダ・`-D`マクロ・ターゲットトリプルを含む`.i`スナップショット）のSHA-256で検証とコンパイルを原子的に拘束し、TOCTOUやヘッダ改ざんを防ぐ。

## 測定結果（macOS arm64 / LLVM 22 / `-O3`、7回中央値）

| ワークロード | Native `-O3` | 標準ASan+UBSan `-O3` | PGS `-O3` | ASan+UBSan比 | Native比 |
|---|---:|---:|---:|---:|---:|
| `add_one_u16`（65,536要素×2,000回） | 5.341ms | 120.524ms | 7.475ms | 16.12倍 | 1.40倍 |
| `xor_cipher`（65,536バイト×4,000回） | 2.743ms | 188.658ms | 3.360ms | 56.15倍 | 1.22倍 |
| `weight_map`（65,536要素×2,000回・検証済間呼出） | 11.023ms | 125.900ms | 11.918ms | 10.56倍 | 1.08倍 |
| `bounded_sum_u16`（65,535要素×4,000回・スカラー事前条件） | 10.797ms | 175.684ms | 11.357ms | 15.47倍 | 1.05倍 |
| `fuzz_small_256`（256要素×200,000回・ファジング想定） | 2.436ms | 48.108ms | 5.353ms | 8.99倍 | 2.20倍 |
