# Benchmarks

本頁提供目前可重跑的 host/JVM 與 Android benchmark 步驟。所有命令都從 repository 根目錄執行。歷史數據見 [Android 基準紀錄](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/android-benchmarks.md)；每次結果應和當次輸入、裝置及環境一起閱讀。

## 共通準備

微基準 runner 將 JSON 寫到 `build/`，VPN tunnel 端到端報告寫到 `captures/vpn-tunnel/`。這些數字不作為跨裝置的通過門檻。

Windows 請使用 Android Studio JBR。Android runner 另需 Android SDK build tools 與 adb。

未指定 `-Serial` 時，[裝置選擇與結果檢查](../tools/android-device.ps1)要求恰好一台可用裝置。多台裝置時請明確指定 adb serial。腳本會核對 AndroidJUnitRunner 的完成狀態、通過數與摘要。跳過測試、結果不完整或失敗都會中止。

[共用的 Android 微基準腳本](../tools/benchmark-android-common.ps1)會安裝 Debug 與 androidTest APK。Gradle 可重用未變動的編譯產物，每輪都會在裝置執行指定測試。腳本先把新報告下載到暫存檔，確認 JSON 可解析、有裝置型號且 API 等級相符後，才替換本機報告。若腳本失敗，請勿把上次的報告當成本次結果。

這些 runner 使用一般 Debug applicationId（不是 IPv6 pass-through／VPN network recovery／Upstream DNS 等隔離套件）；請在專用測試裝置執行，避免覆蓋同簽章的既有安裝。

## 正式 APK 的 DNS A/B 對照

修改本機 TCP、快取或上游傳輸後，可用兩份可信的本機 APK 跑 [DnsAB](../tools/dns_ab/run.py)。兩份 APK 都要使用正式套件名稱和相容的解析器資料表。工具記錄 SHA-256 供核對，請先自行確認檔案來源。這個模式不重新建置 APK。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope DnsAB -BaselineApk ./baseline.apk -CandidateApk ./candidate.apk
~~~

- 使用 Windows 或 Linux x86_64，將 SDK 的 platform-tools 加入 PATH，安裝專案指定的 NDK、Emulator 與 `system-images;android-35;default;x86_64`。5037、5588、5589 必須空閒。已有 ADB 伺服器時會停止測試，不會關閉其他工作階段。
- [模擬器管理程式](../tools/emulator_lab.py)以暫時的 AOSP 映像啟動 adb root。只在新建的 AVD 安裝 APK，將測試副本的解析器改為 127.0.0.1，確認 VPN 路由，結束時回收。這會測到正式版的 DNS 資料處理，但不涵蓋預設解析器、公網 RTT 或實機續航。
- 依 A、B、B、A 順序全新安裝。後兩輪反轉負載順序。每輪先量啟動後 60 秒閒置，再暖機、執行各組查詢，結束後立即量 60 秒閒置。請預留約 20 分鐘，期間避免同機建置。混合架構 CPU 上，請將測試用模擬器固定在同一組同類型的實體核心，並記錄核心編號。不要直接沿用其他電腦的核心編號。
- [測試程式](../tools/dns_ab/probe.c)獨立於 App 程序。直接送至 VPN 的查詢包含 30% 攔截、60% 快取命中與 10% 本機上游未命中。分測 UDP、1% 與 5% 新建 TCP、重用 TCP，以及每 500 毫秒新建 TCP。混合組的新連線可以重疊，應同時看發送排程延遲。
- 系統組透過 `android_getaddrinfofornetwork` 指定該 VPN，逐筆查詢新名稱。每次上游回覆前等待 20 毫秒。一般回覆提供 1 個位址，大型回覆先以 UDP 設 TC，再透過 TCP 提供 40 個位址。0%、1%、5% 為指定的大型回應比例，無法推算個人使用占比。
- 原來的八組查詢及閒置量測結束後，另跑 `split-tcp`，沿用一條 TCP 連線，把兩位元組長度和 DNS 訊息分兩次寫入。這能測到小封包是否因延遲 ACK 而停頓。和歷史結果比較總 CPU 時，請分開計算這組額外負載。

每次結果在 `build/dns-ab/<run>/`。先核對 `apk.sha256`，再看 `summary.csv` 的 `round=all`。延遲合併各筆樣本，CPU 與時間則跨輪加總。分組列如 `android-large`、`mix1-tcp` 已包含於整體數字，沒有獨立 CPU 計數。大型回應占 1% 時，整體 P99 可能看不到它們，請一起核對分組和 `over_100ms`。

原始 CSV 的 S 列依序為經過時間（ns）、App CPU（ms）、上游 UDP 與 TCP 次數、測試程序 CPU（ns）、模擬上游實際等待總時間（ns）、TUN 傳送與接收增量、重用 TCP 連線收到的總區段數與帶資料的區段數。系統解析組的每次 UDP 或 TCP 回覆都會等待至少 20 ms。Q 列為序號、種類（攔截、命中、未命中、一般、大型，從 0 起算）、傳輸（UDP、新 TCP、重用 TCP、Android，從 0 起算）、耗時、排程延遲、送出至上游備妥回覆的時間（ns，僅循序未命中有值）。查詢期間的 App CPU 取自 `/proc/PID/stat`。

閒置期間改讀 VPN 程序的 CPU 時鐘（`clock_getcpuclockid`）。`I_NS` 列每 10 秒記錄序號、經過時間（ns）、App CPU（ns）及 TUN 傳送、接收封包增量。報表統一換算成 ms。舊版 `I` 列的 CPU 已是 ms，在 API 35 測試機上以 10 ms 為單位，零值可能只是尚未跨過下一個刻度。兩種計時都涵蓋 App 內所有執行緒，排除測試端、上游和系統解析程序。

用 `controls.csv` 逐輪核對相同工作量。暖機也會留下對照值，不會併入主要報表。

- `probe_cpu_ms`、`mean_wait_ms` 和 `send_lag_median_ms` 分別記錄測試程序 CPU、模擬上游每次等待的平均時間與送出前的排程延遲中位數。這些欄位不從 App CPU 或延遲扣除。若兩版的對照值也相差很大，先用同一份 APK 核對主機排程。
- `tcp_in_no_payload` 和 `tcp_in_payload` 從測試連線本身的 TCP_INFO 取得，可搭配 TUN 計數區分無資料封包與 DNS 回應。無資料封包不一定全是 ACK。
- `udp`、`reuse` 和 `split-tcp` 一次只等一筆回覆。快取未命中時，以本機上游備妥回覆、尚未送出的時刻為界，`miss_to_reply_ms` 與 `miss_from_reply_ms` 分別是前後兩段的中位數。各段都包含排程與系統處理，不能相加推算端到端中位數。重疊的查詢不套用這個分段。

用 `idle.csv` 區分啟動後（`clean-idle`）、負載結束後前 10 秒（`tail`）和後 50 秒（`idle`）。每段依 TUN 是否有封包分成 `traffic` 和 `quiet`，僅後者按實際時長換算每分鐘 CPU。某輪整段沒有靜默樣本時，不推算該輪 CPU。比較小幅差異時，請核對兩版同階段、同序號且都沒有封包的區間。TUN 靜默期間仍可能有記憶體回收或先前連線的收尾工作。這項測試量不到手機的無線電與整機耗電。

## 自動效能回歸與本機名單

`comparison.csv` 配對第 1、2 輪及第 4、3 輪。相同情境和指標在兩對中都同時達到下列倍數與絕對增量才判為退化，避免一次排程延誤或接近零的基準放大結果。

| 指標 | 候選版相對於基準版 | 最小增量 |
|---|---:|---:|
| 延遲中位數 | 1.5 倍 | 0.25 ms |
| P99（每輪至少 100 筆） | 2 倍 | 2 ms |
| 單組 App CPU | 1.5 倍 | 100 ms |
| 每分鐘靜默 App CPU（四輪都有樣本） | 1.5 倍 | 100 ms |

[VPN 裝置回歸](../tools/test-vpn-regressions.ps1)沿用 32 條連線的容量測試，量每條新連線從 connect 到收到首筆本機 NXDOMAIN 的時間。舊的循序 SOCKS 握手會多等兩次約 200 毫秒。以中位數低於 200 毫秒檢查這類退化，容許個別排程延誤。DnsAB 也對候選 APK 的新 TCP 組套用相同上限，基準 APK 允許保留舊行為。這個上限不適用於公網查詢。

同一套回歸會以本機 HTTP/1.1 TLS 伺服器核對 DoH。首筆加後續 21 筆循序請求須共用一條 TLS 連線，再核對 24 筆並行回應。報告的 `DNS_SHIELD_DOH_LOOPBACK` 包含首次、重用及整批併發時間。跨裝置比較以行為和次數為準，不用固定毫秒值判斷 TLS 效能。

要評估名單上限，請在已安裝 `vpnTunnelTest` 與測試 APK、已授權 VPN、沒有本機名單且 VPN 已停止的專用模擬器執行下列命令。此案例會新增並在結束時刪除自己的 5 萬筆測試名單。

~~~powershell
adb -s emulator-5584 shell am instrument -w -r -e class io.github.xiangwang2000.dnsshield.service.LocalBlocklistStartupInstrumentedBenchmarkTest io.github.xiangwang2000.dnsshield.vpntunneltest.test/androidx.test.runner.AndroidJUnitRunner
~~~

`DNS_SHIELD_LOCAL_START` 模擬 VPN 啟動後連續兩次修改規則。每次都向 Room 查詢啟用的名單 ID。A 每次重新讀取網域並建立索引，B 沿用啟動時的索引。`index_us` 只量這兩次取得索引的合計時間，沒有包含完整政策組裝。`start_to_block_us` 只量當前程式從啟動服務到取得第一個攔截回覆的時間。

## Host JVM：Public Suffix resolver

工具：tools/benchmark-public-suffix.ps1。

適用於比較 JVM 上 resolver 載入、快取、查詢與近似 retained heap 的變化。

執行前需有通過 production contract 的 build/public-suffix.normalized.dat 與 build/public-suffix.bin；可依 [Public Suffix rebuild 步驟](public-suffix.md)產生。

此 runner 先驗證 production manifest，再執行 opt-in 的 ProductionPublicSuffixBenchmarkTest。它不使用 adb，也不代表 Android 執行結果。

結果檔為 build/public-suffix.validation.json 和 build/public-suffix.benchmark.json。

## Host JVM：DNS 熱路徑

這三項測試在主機 JVM 執行，涵蓋封包處理、DNS 回應驗證與快取、UDP 回覆準備及日誌格式化。執行時不需要 adb。

| 測試類別 | 量測內容 | 結果標記 |
| --- | --- | --- |
| DnsHotPathBenchmarkTest | 查詢／回應封包處理 | DNS_HOTPATH_BENCHMARK |
| DnsResponseParseBenchmarkTest | DoH 回應驗證、快取與 UDP 送達 | DNS_RESPONSE_PARSE_BENCHMARK |
| DnsLogFormattingBenchmarkTest | txid 與時間戳格式化 | DNS_LOG_FORMAT_BENCHMARK |

`tools/benchmark_dns_hotpath.ps1` 會用 `--rerun-tasks` 執行第一個測試並印出結果標記；其餘兩個可直接指定測試類別：

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/benchmark_dns_hotpath.ps1
.\gradlew.bat :app:testDebugUnitTest --tests "*DnsResponseParseBenchmarkTest" --rerun-tasks
.\gradlew.bat :app:testDebugUnitTest --tests "*DnsLogFormattingBenchmarkTest" --rerun-tasks
~~~

輸出位於 app/build/test-results/testDebugUnitTest/TEST-*.xml 的 `<system-out>`；沒有時間門檻，請比較相同機器、相同 JVM、相鄰回合的相對倍率，不要跨裝置推論。

`DnsResponseParseBenchmarkTest` 使用相同的 A、AAAA、NXDOMAIN/SOA、RRSIG 和 60 筆 AAAA 回應比較兩條路徑。兩者先一起暖機，再逐輪交換測量順序。

- `legacy` 保留舊測試的重複驗證、從原始回應建立快取，以及每次傳送前都呼叫 `truncateResponseForClient` 的行為。
- `validated_metadata` 使用正式程式的 `readValidatedResponse`，沿用驗證時取得的快取資訊，僅在回應超過 UDP 上限時才進行截斷處理。

測試另涵蓋快取命中及五個用戶端共用同一筆上游回應。快取命中的名稱包含路徑和實際送達方式，區分符合 UDP 上限（`fits_udp`）、快取預切（`cached_prefix`）及完整驗證後截斷（`validate_and_truncate`）。後者分別量測大型 CNAME 鏈、含 SOA 的負向回應及未壓縮的 owner 名稱。計時前會逐位元組比對兩條路徑的結果，核對各用戶端的交易 ID，並檢查 IPv4／IPv6 大型回應的大小及 TC 旗標。

`structural_*` 欄位依各情境的函式呼叫推算。截斷位置在完整驗證時記下，`structural_udp_truncated_deliveries_per_batch` 計算送出前需要截斷的次數。能直接從快取產生前綴時，這個次數為零。時間與記憶體配置量來自主機 JVM，未涵蓋 OkHttp、網路或 TUN，無法據此推算 Android 實機耗電或完整查詢延遲。

時間戳的數字以單次格式化計算。`timestamp_speedup` 的對照組每次都會新建 `SimpleDateFormat`；要評估快取實作之間的差異，請在同一環境配對量測改動前後版本，不要直接使用這個倍率。

## Android 背景決策事件與 UDP 快取命中

[裝置基準](../app/src/androidTest/java/io/github/xiangwang2000/dnsshield/service/DnsBackgroundCostInstrumentedBenchmarkTest.kt) 使用[背景成本腳本](../tools/benchmark-dns-background-android.ps1)和共用 Android runner。請在專用測試裝置上執行，並替換裝置序號。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\benchmark-dns-background-android.ps1 -Serial emulator-5584
~~~

預設報告為 `build/dns-background-cost.android-benchmark.json`，可用 `-BenchmarkReport` 指定其他路徑。腳本會安裝測試 APK、執行測試並核對結果。每個情境取 5 輪中位數。比較不同版本時請在同一裝置交錯執行，使用相同輸入及暖機設定。

背景事件測試重複寫入同一網域及輪替 64 個網域，暖機 30 輪，再核對前景快照的筆數與累計次數。快取測試暖機 10 輪，核對送出的完整位元組、交易 ID、記錄數及 TC 旗標。`cache_hit_udp_delivery` 依情境分列，`delivery_path` 表示實際走過的路徑。

| delivery_path | 測試情境 | 送達處理 |
| --- | --- | --- |
| `fits_udp` | 1 筆 AAAA | 完整回覆符合 UDP 上限。 |
| `cached_prefix` | 60 或 570 筆 AAAA，owner 指向問題名稱 | 快取直接產生截斷回覆。 |
| `validate_and_truncate` | 60 筆答案，分別含 CNAME、另附 SOA 或第一筆 owner 以完整名稱編碼 | 讀取完整快取內容，重新驗證所有記錄後截斷。 |

在同一裝置上可用 60 筆 AAAA 作為三種完整驗證情境的對照。各情境的記錄型別、編碼及回應大小不同，請分別解讀。小型回應即使含 CNAME 或 SOA，只要符合 UDP 上限便不需截斷。

`median_thread_cpu_ns_per_operation` 是量測執行緒的 CPU 時間。`median_allocated_bytes_per_operation` 取自整個程序的 ART 計數器，整數為零可能受計數解析度影響。快取計時從已建立的項目讀取資料，包含 UDP 回覆準備，未包含查找鍵、TUN 寫入或上游網路。請另外量測端到端延遲與實機耗電。

## Android：Public Suffix resolver

[Public Suffix Android runner](../tools/benchmark-public-suffix-android.ps1) 比較裝置上的首次載入、暖機後載入、快取載入、查詢與近似 heap。它需要通過 production contract 的 normalized source、artifact、JBR、adb 及裝置，並以 androidTest-only asset 執行測試。這組結果不涵蓋 main APK 封裝或 runtime policy 接線。

報告寫入 `build/public-suffix.android-validation.json` 和 `build/public-suffix.android-benchmark.json`。

## Android：production blocklist

[production blocklist Android runner](../tools/benchmark-production-blocklist-android.ps1) 在同一個 instrumentation process 比較 builtin-only policy 和 APK 內 `active.bin` 的 policy。執行前需有通過驗證的 `app/src/main/assets/active.bin`、JBR、adb 及裝置。測試會暫時移開 app-private `blocklists/active.bin`，結束後還原原有一般檔案，不會下載或更新 blocklist。

報告寫入 `build/production-blocklist.android-benchmark.json`。

## Android：runtime domain policy

[runtime domain policy Android runner](../tools/benchmark-runtime-domain-policy-android.ps1) 測量 RuntimeDomainPolicy 使用 APK Public Suffix asset 的組裝與查詢路徑。執行前需確認 `app/src/main/assets/public_suffix.bin` 已封裝並通過 gate，並準備 JBR、adb 及裝置。測試以四筆 fixture 建立暫存的 app-private `active.bin`，結束後會清除。報告區分缺少清單、首次及快取組裝、exact／parent lookup 與近似 heap。四筆 fixture 不代表 production blocklist，也不能用來估算正式清單的掃描時間或記憶體。

報告寫入 `build/runtime-domain-policy.android-benchmark.json`。

## Android 使用者規則比對與查詢解析

[UserRuleLookupInstrumentedBenchmarkTest](../app/src/androidTest/java/io/github/xiangwang2000/dnsshield/blocking/UserRuleLookupInstrumentedBenchmarkTest.kt) 分別量測名稱正規化（normalize）、含正規化的使用者規則比對（lookup）及 DNS A 查詢封包解析（parse）。三者獨立計時，不應相加。測試建立 512 條規則，重用 1,024 個小寫 ASCII 查詢名稱，等量涵蓋精確放行、父網域封鎖、含底線的服務名稱及未命中。每個階段先暖機 3 批，再記錄 9 批，每批 8,192 次，每次都核對結果。

在專用測試裝置用 Upstream DNS 隔離套件執行。這組命令直接讀取測試輸出，無須啟動 VPN。

~~~powershell
$serial = '<adb-serial>'
.\gradlew.bat -PandroidTestBuildType=upstreamDnsTest :app:assembleUpstreamDnsTest :app:assembleUpstreamDnsTestAndroidTest
adb -s $serial install -r -t app/build/outputs/apk/upstreamDnsTest/app-upstreamDnsTest.apk
adb -s $serial install -r -t app/build/outputs/apk/androidTest/upstreamDnsTest/app-upstreamDnsTest-androidTest.apk
adb -s $serial shell am instrument -w -r -e class io.github.xiangwang2000.dnsshield.blocking.UserRuleLookupInstrumentedBenchmarkTest io.github.xiangwang2000.dnsshield.upstreamdnstest.test/androidx.test.runner.AndroidJUnitRunner
adb -s $serial logcat -d -s System.out:I | Select-String 'RULE_LOOKUP stage=' | Select-Object -Last 27
~~~

確認本輪通過、27 筆輸出的 PID 與時間相符，每個階段各 9 筆。各批的 wallNs、cpuNs 和 processBytes 除以 n 後，分階段取中位數。cpuNs 只計測試執行緒，processBytes 是整個程序的 ART 估計值。配置增量為零時，仍可能有計數精度以下的配置。前兩項重用已解碼的名稱，解析則使用事先編碼好的封包並核對解析出的名稱。計時不含規則建置、封包產生、上游網路或完整 VPN 處理時間。端到端延遲請另跑 VPN tunnel。

## Android 正式清單與使用者規則

[DomainPolicyCostInstrumentedTest](../app/src/androidTest/java/io/github/xiangwang2000/dnsshield/blocking/DomainPolicyCostInstrumentedTest.kt) 使用 APK 隨附的兩份正式資產和 512 條使用者規則。沿用上一節的 Upstream DNS 建置與安裝步驟，在專用裝置執行下列命令。

~~~powershell
adb -s $serial shell am instrument -w -r -e class io.github.xiangwang2000.dnsshield.blocking.DomainPolicyCostInstrumentedTest io.github.xiangwang2000.dnsshield.upstreamdnstest.test/androidx.test.runner.AndroidJUnitRunner
adb -s $serial logcat -d -s System.out:I | Select-String 'POLICY_(COST|LOAD) ' | Select-Object -Last 19
~~~

核對測試成功、時間及 PID。每輪 1 筆 POLICY_LOAD 包含首次讀取、驗證和建立公用尾碼解析器的耗時。POLICY_COST 的 psl 階段含一般、私人、例外及預設尾碼，policy 階段等量涵蓋正式清單精確封鎖、父網域封鎖、兩類放行、使用者父網域封鎖和精確放行。精確封鎖使用重複的已知命中名稱。兩階段都先暖機 3 批，再量測 9 批，每批分別 4,096 及 6,144 次，逐筆核對答案。

採用上一節的每筆中位數算法。相同裝置上交錯執行兩個版本，分開報告各階段的結果。policy 直接呼叫組合規則比對器，沒有服務層的判定快取和 DNS 回應快取。完整 TUN 延遲由 VPN tunnel 另測，兩者的倍率不能相乘。

回應快取命中時可直接回覆。即使未命中，同一網域仍可能沿用判定快取，省去規則比對。假設某一步原占整筆延遲的 10%，該步加速 11 倍，其他耗時不變，整筆加速約為 `1 / (0.90 + 0.10 / 11) ≈ 1.10` 倍。此比例僅供示範。測試程序的 CPU 時間也包含用戶端與模擬上游，無法據此推算手機耗電。

## VPN tunnel 端到端延遲的固定基準

累積比較固定使用 v1.9.1 的提交 `022883240e2f25fa2445c5dc103efeef1caed1a4`。這是開始這系列效能改善前可從 Git 重建的版本，當時的未提交狀態無法從提交還原。保留完整提交和子模組版本，勿把上次量到的最快數字當作新基準。每次更換裝置、系統或建置條件，都要在相同環境重新量測這份固定程式碼。

在獨立目錄建置固定提交、本輪修改前和本輪修改後的版本。三者使用相同的 [VPN tunnel 量測程式](../app/src/androidTest/device/vpn-tunnel/test/java/io/github/xiangwang2000/dnsshield/service/VpnTunnelEndToEndInstrumentedBenchmarkTest.kt) 與本機測試上游。在專用測試裝置上從各版本根目錄安裝配對的 App 及測試 APK。測試要求 VPN 權限時，請核准隔離套件。請把範例序號和標籤換成實際裝置及輪次。以下使用目前的腳本名稱。若在 v1.9.1 固定提交執行，請改用該提交原有的舊版隧道測試腳本。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\test-vpn-tunnel.ps1 -Action Install -Serial emulator-5580
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\test-vpn-tunnel.ps1 -Action Run -Serial emulator-5580 -BenchmarkLabel fixed-o1
~~~

從 `captures/vpn-tunnel/` 讀取各輪 JSON。確認測試成功、無逾時、無過載、無未結案查詢。命中網域包含初次填入只應有一次上游查詢。未命中含 200 筆預熱共 1,200 次上游請求，答案快取命中增量應為零。故障情境刻意產生一次失敗。每種情境各取 1,000 筆正式樣本。

2026-12-13 在 API 35 唯讀模擬器上，將三版的六種排列各跑一次。下表為各版本六輪分位數的中位數。累積倍率用固定版本的延遲除以修改後延遲，本輪倍率用修改前延遲除以修改後延遲。最後一欄逐組比較修改前後。

|VPN tunnel 指標|固定提交|本輪修改前|本輪修改後|累積倍率|本輪倍率|本輪降低組數|
|---|---:|---:|---:|---:|---:|---:|
|命中 P50 ms|0.1874|0.1851|0.1845|1.02×|1.00×|3/6|
|命中 P95 ms|0.3482|0.3470|0.3230|1.08×|1.07×|4/6|
|命中 P99 ms|0.5048|0.5773|0.4636|1.09×|1.25×|5/6|
|未命中 P50 ms|2.7904|2.2736|1.6129|1.73×|1.41×|6/6|
|未命中 P95 ms|5.2692|3.4938|3.1769|1.66×|1.10×|4/6|
|未命中 P99 ms|6.3691|4.1566|4.8223|1.32×|0.86×|4/6|

未命中 P99 在六組中有四組下降，但六輪中位數上升 16.0%。把每版的 6,000 筆未命中樣本合併計算，修改前後 P99 分別為 4.963 和 5.109 ms。兩種統計量的樣本單位不同。

同一台模擬器另做六組前後交錯複驗，未命中 P50 為 2.349 → 1.849 ms（5/6 組下降），P99 為 4.312 → 4.149 ms（4/6 組下降）。兩次比較共 12 組，合併每版 12,000 筆未命中樣本後 P99 為 4.996 → 5.315 ms。合併樣本中超過 5 ms 的筆數從 119 增至 195。整輪程序 CPU 時間中位數從 3,235 增至 3,435.5 ms。應在實機複驗尾端延遲與電量消耗。

以這次固定版本的 P50 計算，若要達到 100 倍，命中需降到 1.874 µs，未命中需降到 27.904 µs。兩條路徑分別比較。這組數據只代表實際 TUN 與本機 UDP 上游的逐筆查詢，不推估實網、併發吞吐量或耗電。

在同一測試程序中，將用戶端和 TUN 讀取執行緒限制在同一個虛擬 CPU，兩次測試的快取命中 P50 分別為 0.055、0.040 ms。分開放在不同虛擬 CPU 時，分別為 0.400、0.147 ms。這項隔離實驗能重現快慢差異，無法證明先前單一輪次的 CPU 位置。應保留所有輪次，並比較各組方向。正式程式沒有固定 CPU 親和性。

另以相同的 VPN tunnel 測試 APK、實際 TUN 與回環 UDP 上游，比較獨立讀取執行緒修改前（A）和修改後（B）。兩個時段分別按 ABBA、BAAB 執行，每輪測試 1、8、20 路並行的快取命中及唯一未命中，各 1,200 筆。57,600 筆的交易 ID、成功回應與上游請求次數都符合預期。兩時段絕對延遲差異大，以下分開比較，每個時段合併同版的兩輪。

|指標|第一時段 A → B|第二時段 A → B|
|---|---:|---:|
|單路命中 P99（ms）|0.734 → 0.939|3.304 → 3.422|
|8 路命中（每秒查詢數）|8,671 → 8,034|1,811 → 1,960|
|20 路命中 P99（ms）|4.044 → 3.010|19.381 → 15.315|
|單路未命中（每秒查詢數）|369 → 460|104 → 111|
|8 路未命中（每秒查詢數）|1,128 → 1,238|262 → 289|
|20 路未命中（每秒查詢數）|1,151 → 1,307|294 → 303|

未命中吞吐量在這六組比較中都提高，快取命中則隨負載而異。相同查詢筆數下，負載階段的程序 CPU 時間分別降低 8.8% 和 5.9%。這包含測試用戶端和本機上游，不能推估實機耗電，也不能直接和前段整輪逐筆測量相加。

### 本機傳輸對照的限制

同一台 API 35 模擬器上，另用隔離的 Upstream DNS 測試副本比較傳輸層。每種模式預熱 20 筆後量 300 筆，四輪輪換執行順序。各輪 P50 的中位數分別為每次新建 UDP socket 0.800 ms、循序重用 UDP socket 0.651 ms、重用 DoH 連線 1.010 ms、重用 DoT 連線 0.432 ms。用戶端和本機伺服器的實作不同，這組數字不能直接套用到 VPN tunnel 或真實網路。

DoH 使用專案的 OkHttp 查詢並限制為 HTTP/1.1。DoT 僅為循序查詢的測試原型。兩者皆核對測試憑證、驗證答案並確認每輪只用一條 TLS 連線。此處不含首次握手、VPN 保護、TUN 或實網。未驗證 HTTP/2、DoT 併發與切網。正式版保留現行解析器和備援設定。

另在桌面回環環境比較 HTTP/2 DoH、每工作者一條 DoT 連線及單條 DoT 連線的管線化查詢。並行數為 1、8、24，額外伺服器延遲為 0、10、30 ms。兩輪交換順序，共 6,480 筆均驗證交易 ID 和答案。零延遲時 DoT 在測試環境中較快，加入延遲後沒有一致的吞吐量優勢。兩種伺服器的實作不同，且未經 Android VPN 或真實行動網路。這些結果不足以支持更換預設協定。

## 執行命令

Host runner 先完成，或獨立產生 Public Suffix production build outputs。三個 Android runner 依上列條件使用現有 packaged assets 或測試輸入。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/benchmark-public-suffix.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/benchmark-public-suffix-android.ps1 -Serial <adb-serial>
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/benchmark-production-blocklist-android.ps1 -Serial <adb-serial>
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/benchmark-runtime-domain-policy-android.ps1 -Serial <adb-serial>
~~~

若只有一台裝置，Android 命令可省略 -Serial。PSL runners 另支援指定 Normalized、Artifact 與 report paths；其他 runner 可用 BenchmarkReport 改變輸出檔路徑。

## v1.5.0 實機解析器比較

在同一支 ASUS Zenfone 5Z（Android 10）連上同一個 Wi-Fi，使用相同合併清單，開啟 Chrome、YouTube 和 Google Play 進行比較。測試時 Android 私人 DNS 關閉。每輪收滿 128 筆查詢後，系統 DNS 兩輪的 P95 峰值分別是 60 ms、86 ms，Cloudflare DoH 那輪是 133 ms。

「連線診斷」統計最近 128 筆查詢，包含本機封鎖、快取命中和失敗。要比較自己的網路，可在同一個 Wi-Fi 打開相同的 App 和頁面，再比對 P95 與失敗數。測試條件及其他結果詳見 [v1.5.0 發布說明](https://github.com/XiangWang2000/dns-shield/releases/tag/v1.5.0)。

## 結果解讀與證據界線

先看 JSON 的輸入識別、裝置/API/ABI 或 JBR 資訊，再比較相同 runner 的同環境重跑結果。更換 artifact、runtime、OS、電源或熱狀態時，建立新的比較基準。

Host JVM 數據只代表 host JVM。Android instrumentation 只涵蓋明列的測量步驟。一般微基準不含 App 冷啟動、VPN 授權、TUN 建立、Room 初始化或上游 DNS；VPN tunnel 延遲則涵蓋已建立的 TUN，未命中時也包含本機上游收發。

first load、warm load、cached load 與 policy assembly 是不同路徑，不要合併成一個啟動時間。Runtime policy 的缺少 active.bin 結果也不同於有效 production blocklist 首次載入。

GC-assisted heap 是近似值，會受 GC 時機、ART/JVM 版本與測試配置影響。它不是完整 object graph 大小；單次零差異或一次大值都不足以證明沒有記憶體成本或已發生 regression。

Public Suffix Android runner 測量 androidTest-only generated asset。要確認 main APK 內的資產，使用 repo verification 或 runtime policy runner；建置 APK 本身不表示 instrumentation 已執行。

微基準不能推估 8–10 小時耗電。續航驗收需在同一裝置另做 A/B 測試。

舊版同裝置數字與當時條件見 [production blocklist](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/android-benchmarks.md#production-blocklist)、[Public Suffix](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/android-benchmarks.md#public-suffix) 與 [runtime domain policy](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/android-benchmarks.md#runtime-domain-policy)。這些報告保留歷史上下文，不是目前 runner 的通用門檻。
