# Proof-Guided Sanitizer (PGS)

PAL・Pulse・F*による形式検証の証明結果とLLVM 22のPassPluginを直接連携させ、証明済みの一般CコードからASan・UBSanの冗長な実行時検査を健全に削減しつつ、未検証コード・FFI境界・未証明の安全性については完全なASan+UBSan保護を維持するドロップイン置換ツールチェーン。

## アーキテクチャ

1. **`bin/pgs-verify`（証明検証・証明書生成エンジン：`tools/pgs_verify.py`）**
   - 任意のCソースをClang ASTおよび`-fdump-record-layouts`で解析し、スカラー配列だけでなく構造体ポインタ（`struct Foo *`）および構造体メンバ長契約（`s->buf._length >= s->len`）を含むPAL注釈関数を抽出する。
   - 全TU前処理比較で関数内・関数外・ヘッダ経由の`#ifdef C2PULSE`乖離を検出し、`_pal_admit`/`_pal_ignore`/`_pal_overread`、可変長引数、インラインasm、間接呼び出し、翻訳不能な`_requires`（量化子・配列要素参照・範囲外定数・異符号比較）をFail-Closedで未認定とする。
   - `pal --portable`と`fstar.exe --report_assumes error`を実行し、生成`.fst`の推移閉包に`assume`/`admit`が0件であることを確認する。
   - 前処理済みTU（全ヘッダ・`-D`マクロ・ターゲットトリプルを含む）のSHA-256（`tu_sha256`）とO(1)境界事前条件を`pgs-cert.json`として発行し、`--key-file`指定時はHMAC-SHA256署名（`<cert>.sig`）を付与する。
2. **`build/libPgsPass.{dylib,so}`（LLVM 22 New Pass Manager PassPlugin：`pass/PgsPass.cpp`）**
   - 最適化パイプラインの先頭（`InstCombine`・`LoopVectorize`・`AddressSanitizerPass`の前）で動作する。
   - 証明書のHMAC-SHA256署名（鍵指定時）・`tu_sha256`・スキーマを事前一括検証し、不一致・不在・形式不正・C++例外ハンドリング（`invoke`/`landingpad`）を含む関数はFail-Closedで標準ASan+UBSanを完全維持する（`--pgs-strict`時はコンパイルを中止）。
   - 認定済み関数`F`を内部関数`__pgs_verified_<F>`へクローンし、`sanitize_address`と許可リスト内の証明済みUBSanハンドラのみを除去する。`type_mismatch_v1`は`TypeMismatchData`の`TypeCheckKind`（0=load, 1=store, 3=member access）をサイト単位で検証し、C++のdowncast/vptr/constructor等や`float_cast_overflow`は絶対に除去しない。PHIノード更新後に`llvm::verifyFunction`でIR整合性を検査する。
   - 公開入口`F`は元のリンケージ・ABI（`static`関数含む）を保持したままO(1)境界検査ラッパへ差し替え、領域有効性・構造体メンバ領域（ベース構造体検査後に安全に読出し）・非重複性・スカラー事前条件を1回だけ検証してから`__pgs_verified_<F>`を末尾呼び出しする。
3. **`build/libpgs_rt.a`（境界検査ランタイム：`runtime/pgs_rt.c`）**
   - O(1)境界検査を提供し、ASanランタイム欠落時はFail-Closedで停止する。純粋算術判定はCBMC（89条件全件成功）およびTMT-C（98/98変異撃破、100%）で検証済み。
4. **`bin/pgs-cc` / `bin/pgs-cxx`（ドロップイン置換コンパイラドライバ：`tools/pgs_cc.py`）**
   - C/C++混在ビルド・libFuzzer（`-fsanitize=address,undefined,fuzzer`）・macOS/Linux自動判別に対応し、不変`.i`スナップショット経由のコンパイルでTOCTOUを排除する。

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
- **健全性・PICTテスト（`tests/test_soundness.py`）**: 全32シナリオ（Heap/Stack OOB・Heap UAF・NULL・アライメント・サイズ乗算オーバーフロー・重複バッファ・スカラー事前条件・同一TU未検証コードのASan/UBSanバグ・関数内/ファイルスコープ/構造体定義の`#ifdef C2PULSE`偽装・ヘッダ改ざん・`-fpack-struct`等のレイアウト変更ABIフラグ・範囲外スカラー定数・複数配列長・`2 * len`線形境界・`static`関数リンケージ・HMAC-SHA256署名改ざん・構造体メンバOOB/UAF/自己重複・`pgs-cxx` C++統合・libFuzzer境界OOB・許可リスト外`float_cast_overflow`保持）＋PICT 38ケース全件通過。
- **証明対象外の前提（脅威モデル）**: ASan除去はPAL/Pulseの逐次分離論理（`pts_to`による排他所有権）に基づくため、検証済み関数実行中に別スレッドが同一領域を並行解放するデータ競合は対象外（TSanの領域）。また、証明書生成時の前処理済み翻訳単位（全ヘッダ・`-D`マクロ・ターゲットトリプルを含む`.i`スナップショット）のSHA-256で検証とコンパイルを原子的に拘束し、TOCTOUやヘッダ改ざんを防ぐ。

## 測定結果（macOS arm64 / LLVM 22 / `-O3`、7回中央値）

| ワークロード | Native `-O3` | 標準ASan+UBSan `-O3` | PGS `-O3` | ASan+UBSan比 | Native比 |
|---|---:|---:|---:|---:|---:|
| `add_one_u16`（65,536要素×2,000回） | 5.341ms | 120.524ms | 7.475ms | 16.12倍 | 1.40倍 |
| `xor_cipher`（65,536バイト×4,000回） | 2.743ms | 188.658ms | 3.360ms | 56.15倍 | 1.22倍 |
| `weight_map`（65,536要素×2,000回・検証済間呼出） | 11.023ms | 125.900ms | 11.918ms | 10.56倍 | 1.08倍 |
| `bounded_sum_u16`（65,535要素×4,000回・スカラー事前条件） | 10.797ms | 175.684ms | 11.357ms | 15.47倍 | 1.05倍 |
| `fuzz_small_256`（256要素×200,000回・ファジング想定） | 2.436ms | 48.108ms | 5.353ms | 8.99倍 | 2.20倍 |

### libFuzzer実戦スループット測定（3秒固定コーパス・`benchmarks/fuzz_target.c`）

| 構成 | 総実行回数（3秒） | スループット | Peak RSS | 境界OOB検出 |
|---|---:|---:|---:|---|
| 標準ASan+UBSan + libFuzzer | 3,462,640回 | 865,660 exec/s | 525MB | 検出 |
| **PGS + libFuzzer** | **4,609,189回** | **1,152,297 exec/s（1.33倍）** | **441MB** | **検出（`region-poisoned`）** |
