# Apostille by IFF

[English](README.md) · [日本語](README.ja.md) · [繁體中文](README.zh-hant.md) · [简体中文](README.zh-hans.md)

[網站](https://ifandonlyif.io/zh-hant/apostille) · [下載與安裝](https://ifandonlyif.io/zh-hant/apostille/downloads) · [Alpha 發佈](https://github.com/ifandonlyif-io/iff-apostille/releases/tag/v0.4.0-alpha.1)

為檔案與 agent 產物提供後量子的來源簽章：可攜、與 issuer 無關，可離線查驗。Agent 簽署檔案 manifest，管理員授權其金鑰，issuer 記錄已執行的檢查。收件者可在本機查驗 bundle，不需要 IFF 帳號或網際網路連線。你可以使用 SDK，也可以依公開規格與相容性向量自行實作。

## 一分鐘試用

```sh
go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1
git clone https://github.com/ifandonlyif-io/iff-apostille
cd iff-apostille
sh examples/quickstart/run.sh
```

此腳本會在暫存目錄建立用完即棄的金鑰，以 ML-DSA-65（Core 0.3）簽署範例檔案並離線查驗，再示範被更動的檔案副本會遭到拒絕（結束碼 4）。需要 Go 1.27 與 git；安裝後不會發出任何網路請求。

## 選擇你的路徑

- **評估後量子簽章：** [docs/apostille/EVALUATING.md](docs/apostille/EVALUATING.md)（英文）
- **在 CI 中簽署發佈檔案：** [examples/ci/](examples/ci/README.md)（英文）
- **受監管的算力租賃證據：** [examples/compute-leasing/](examples/compute-leasing/README.md)（英文）
- **查驗收到的 bundle：** 見[誰該使用哪一種工具](#誰該使用哪一種工具)。

## 發佈狀態

**目前為 Alpha。** Core protocol `0.1`、Go 模組版本 `v0.4.0-alpha.1` 與 SDK 套件版本 `0.1.0-alpha.1` 是不同的版本命名空間。Go root 模組（`apostille`、`apostille/client`、`util`）已發佈 `v0.4.0-alpha.1`；CLI 與 ZK 模組的標籤分別為 `cmd/apostille/v0.4.0-alpha.1`、`apostille/zkbudget/v0.4.0-alpha.1`。使用這些模組需要 Go 1.27。尚未發佈 npm 套件或預編譯 CLI 執行檔。Core 0.2 與 Core 0.3 已在 `v0.4.0-alpha.1` 中發佈，該版本包含 Core 0.1、0.2 與 0.3；詳見[路線圖](#roadmap)。

此版本按 Core 版本各附相容性案例檔（0.1 有 215 個、0.2 有 647 個、0.3 有 676 個），並包含在 0.2 與 0.3 上無差異的 Go/JavaScript differential 測試與 fuzz 測試。IFF 託管服務使用固定版本的公開 Go 模組。

## 誰該使用哪一種工具

- **收到 bundle 的收件者**：使用託管服務或本 repo 提供的瀏覽器查驗器，也可使用本機 CLI。兩者的查驗都不需要 IFF 帳號、金鑰查詢或網路連線。若已有 Go 工具鏈：

  ```sh
  go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1
  ```

  將 `GOBIN`（未設定時為 `GOPATH/bin`）加入 `PATH`。依[CLI 查驗指引](docs/apostille/CLI.md)指定你獨立選定的 issuer/key pin；若信任條件不符時必須讓指令失敗，請加上 `--require-trusted`。
- **Go 開發者**：加入已發佈的模組。

  ```sh
  go get github.com/ifandonlyif-io/iff-apostille@v0.4.0-alpha.1
  ```

  API 參考：[pkg.go.dev](https://pkg.go.dev/github.com/ifandonlyif-io/iff-apostille@v0.4.0-alpha.1/apostille)。整合指引：[docs/apostille/SDK.md](docs/apostille/SDK.md)。
- **JavaScript 開發者**：依下方步驟，從這份 checkout 打包 SDK；registry 發佈另行規劃。
- **審查者與獨立實作者**：從規格、schema、相容性案例及 GitHub 標籤原始碼開始。

| 元件 | 原始碼 | 提供內容 |
| --- | --- | --- |
| Core 0.1 | [規格](docs/apostille/spec/core-0.1.md)、[schema](web/apostille-0.1.schema.json)、[vectors](testdata/apostille/core-0.1.json)、[cases](testdata/apostille/core-0.1-cases.json) | 確切位元組，以及接受／拒絕查驗案例 |
| Core 0.2 | [規格](docs/apostille/spec/core-0.2.md)、[schema](web/apostille-0.2.schema.json)、[vectors](testdata/apostille/core-0.2.json)、[cases](testdata/apostille/core-0.2-cases.json) | 明確的識別字文法與嚴格 Ed25519；已在 `v0.3.0-alpha.1` 發佈 |
| Core 0.3 | [規格](docs/apostille/spec/core-0.3.md)、[schema](web/apostille-0.3.schema.json)、[vectors](testdata/apostille/core-0.3.json)、[cases](testdata/apostille/core-0.3-cases.json) | ML-DSA-65（FIPS 204）簽章；已在 `v0.3.0-alpha.1` 發佈 |
| Go | [core](apostille/)、[API client](apostille/client/) | 離線簽署與查驗；明確呼叫才會使用託管 API |
| JavaScript / TypeScript | [SDK](sdk/apostille-js/) | 預設 import 離線運作，另有獨立 `/client` 入口 |
| 本機 CLI | [指令](docs/apostille/CLI.md) | 金鑰產生、簽署、本機簽發與查驗 |
| 瀏覽器查驗器 | [原始碼](web/)、`make verifier` | 四語系本機查驗；不查詢金鑰、不使用 RPC 或遙測 |
| ERC-8004 profile | [0.1](docs/apostille/spec/erc8004-binding-0.1.md)、[0.3](docs/apostille/spec/erc8004-binding-0.3.md)、[0.3 vector](testdata/apostille/erc8004-binding-0.3.json) | 由 issuer 檢查的獨立歷史所有權證據；0.3 以 ML-DSA-65 簽署 Core 0.3 註冊 |
| 實驗性 ZK | [指引](docs/apostille/ZK.md)、[模組](apostille/zkbudget/) | 本機查驗已承諾預算的條件，僅支援 Go/CLI |

## 從原始碼試用

需要 Go 工具鏈 `go1.27.2`（各模組的最低語言版本見 `go.mod`）、Node.js 22 以上、npm、Python 3 與 make。首次建置會下載公開依賴；簽署與離線查驗不需要網路。

```sh
make check
make apostille-build
make verifier
python3 -m http.server 8080 --bind 127.0.0.1 --directory dist/verifier
```

開啟 `http://127.0.0.1:8080/`。瀏覽器 ES modules 需要 HTTP origin，因此不支援 `file://`。頁面只使用本機資產，並套用 `connect-src 'none'`。匯入 bundle（Core 0.1、0.2 或 0.3），以及由獨立來源取得的 issuer/key pin。瀏覽器不產生或查驗 ZK proof；請使用獨立的 CLI/Go 模組。

打包 JS SDK，但不發佈：

```sh
make sdk
mkdir -p dist
npm pack ./sdk/apostille-js --pack-destination ./dist
```

詳見 [SDK 範例](sdk/apostille-js/README.md)、[Go 整合](docs/apostille/SDK.md)及[發佈指引](docs/apostille/RELEASE.md)。CLI 與 ZK 模組釘選已發佈的 root 模組，而非目前 checkout；root 的修改要等下一個 root tag 才會傳入。RELEASE.md 提供本機開發時的替代作法。

<a id="roadmap"></a>

## 路線圖

Core 0.2（[規格](docs/apostille/spec/core-0.2.md)、[schema](web/apostille-0.2.schema.json)）加入明確的識別字文法、嚴格 Ed25519 查驗與版本命名空間。Core 0.3（[規格](docs/apostille/spec/core-0.3.md)、[schema](web/apostille-0.3.schema.json)）沿用該文法，並以 ML-DSA-65（FIPS 204）簽署。Go 與 JavaScript 參考實作、向量與相容性案例都在此原始碼樹中，並已在 `v0.4.0-alpha.1` 發佈；瀏覽器查驗器可查驗三個版本，CLI 也已支援（`--protocol 0.1|0.2|0.3`、`keygen --algorithm ml-dsa-65`、`verify --accept-protocol`）。自 `v0.4.0-alpha.1`（合併後打標籤）起，新金鑰預設為 ML-DSA-65（Core 0.3）：`keygen`、Go 的不帶版本簽署輔助函式、JavaScript SDK 與瀏覽器頁面都依所持金鑰自身的版本簽署（Ed25519 金鑰仍簽 Core 0.1，位元組完全一致）。Ed25519 與 Core 0.1 仍支援現有金鑰、查驗與明確選擇；Core 0.2 為明確選項。託管服務簽發 Core 0.1 與 0.3（不簽發 0.2），詳見 [API.md](docs/apostille/API.md)。進度由 [0.2](docs/apostille/proposals/core-0.2-implementation-plan.md) 與 [0.3](docs/apostille/proposals/core-0.3-implementation-plan.md) 實作計畫追蹤。JS SDK 的 npm 發佈與預編譯 CLI 執行檔也在規劃中，均不屬於 `v0.4.0-alpha.1`。

## 查驗結果代表什麼

有效簽章證明完整性與金鑰持有。接受 issuer 需要你自行指定、完全相符的 issuer/key pin。它不證明內容真實性、完整 bot 歷史、組織身分、目前未撤銷狀態、付款安全或法律效力。本專案不是海牙 Apostille 或政府認證。雜湊仍可用來識別或串聯紀錄；雜湊不等於匿名化。Core 0.3 使簽章成為後量子簽章，但不代表整個系統具備量子安全。SHA-256 摘要對需要碰撞的攻擊，仍只提供 NIST category 2 的強度；信任、隱私與其他部分均不變（見[規格的安全等級](docs/apostille/spec/core-0.3.md#security-level-receiver-policy-and-versioning)）。

ERC-8004 binding 回報 `issuer_checked` 的歷史觀測，目前所有權仍未知。ZK 證明的是已承諾輸入向量的某項條件，不證明上游資料完整或真實。單方開發用 setup 屬於實驗性質，尚無外部稽核，也不是正式環境的信任建立儀式。Coinbase verification、LEI/vLEI 與 Cloudflare Wallets 仍為規劃中的整合。

託管 API 實作、租戶資料庫、issuer 憑證與正式部署設定不包含在這次原始碼發佈中。[API 契約](docs/apostille/API.md)說明 client 整合介面，並非自行託管套件。這些 producer 紀錄不會匯入 IFF 的 x402 monitor、transparency log 或 reputation。

## 相關 IFF 專案

[iff-x402-transparency](https://github.com/ifandonlyif-io/iff-x402-transparency) 提供 x402 觀測、透明日誌與 Service Receipt 的公開查驗實作。[IFF Monitor](https://ifandonlyif.io/zh-hant/monitor) 是託管的端點監測服務。Apostille 簽署 producer 產物，各產品的聲明與信任政策維持分離。

## 參與專案

[貢獻指引](CONTRIBUTING.md) · [治理](GOVERNANCE.md) · [安全](SECURITY.md) · [相容性](docs/apostille/CONFORMANCE.md)

原創程式碼、規格、schema 與 vectors 採 MIT 授權；請保留既有著作權及[第三方 notices](docs/apostille/NOTICES.md)。合成 fixture 金鑰是公開測試資料，不可部署或信任。公開原始碼不證明託管伺服器實際執行哪個執行檔。
