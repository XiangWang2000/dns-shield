# 技術與開發指南

本頁記錄目前可用的開發、驗證、資產維護與正式簽章流程。產品功能與使用者說明見 [README](../README.md)；完整資料處理方式見 [PRIVACY.md](../PRIVACY.md)。

所有命令都從 repository 根目錄執行。

## 開發環境與建置

使用 JDK 21；Windows 優先採用 Android Studio 內附 JBR。專案另需 Android SDK Platform 37、NDK 27.2.12479018、Python 3 與 Git。Gradle Wrapper 和 Android／Python 依賴版本由 repository 固定。

新 checkout 請初始化遞迴子模組：

~~~powershell
git submodule update --init --recursive
~~~

設定 Android SDK 路徑於環境變數或本機的 local.properties。此檔含機器路徑，不要提交。Windows PowerShell 可明確選用 JBR：

~~~powershell
$env:JAVA_HOME = 'C:\Program Files\Android\Android Studio\jbr'
~~~

完整本機驗證使用唯一入口：

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1
~~~

verify.ps1 會檢查 PowerShell 腳本語法、Python 工具、production blocklist 與 Public Suffix assets，執行 Android lint、JVM 測試及 Kotlin 編譯，並建置 Debug 與隔離 instrumentation variants。建置 androidTest APK 不等於執行裝置測試；此入口不會自動執行 adb instrumentation，consent-free 的裝置案例改由 CI 的 emulator job 執行。

## 程式結構

| 路徑 | 責任 |
| --- | --- |
| [MainActivity.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/MainActivity.kt)、[ManagementTabs.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/ManagementTabs.kt)、[DnsServerDialogs.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/DnsServerDialogs.kt)、[ExemptAppsTab.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/ExemptAppsTab.kt) 與 ui/theme | Compose 控制中心、設定與狀態呈現。 |
| [viewmodel/DnsVpnViewModel.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/viewmodel/DnsVpnViewModel.kt) | UI state、Room 資料、App 排除名單與 VPN 操作。 |
| [data/](../app/src/main/java/io/github/xiangwang2000/dnsshield/data) | DNS 設定、網域規則與排除 App 的 Room 資料。 |
| [blocking/](../app/src/main/java/io/github/xiangwang2000/dnsshield/blocking) | 規則比對、compiled blocklist、Public Suffix 載入及政策組裝。 |
| [service/DnsVpnService.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsVpnService.kt) | VPN／TUN 生命週期、查詢排程、網路切換、規則更新與回覆前的狀態檢查。 |
| [VpnNetworkRegistration.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnNetworkRegistration.kt) | 註冊及解除 Android 網路回呼，收集網路資訊並檢查 VPN 位址衝突。 |
| [VpnDnsPacketHandler.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDnsPacketHandler.kt) | 解析 IPv4／IPv6 UDP 封包與 TCP DNS 訊息，將查詢交給服務並組裝用戶端回覆。 |
| [DnsAnswerCache.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsAnswerCache.kt) | DNS 查詢鍵與答案快取的讀取、寫入及清除。服務負責判定答案是否仍可寫入。 |
| [VpnNotifications.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnNotifications.kt) | 建立 VPN 通知頻道、狀態文字與通知操作。由服務決定何時進入前景與更新通知。 |
| [VpnDomainPolicyLoader.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDomainPolicyLoader.kt) | 讀取一致的 Room 規則快照，驗證規則並組裝封鎖政策。由 VPN 服務依序發布。 |
| [DnsUpstreamResolver.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsUpstreamResolver.kt) | 單筆 DNS 查詢的 DoH、UDP／TCP 備援與系統 DNS 分派。使用服務擷取的解析器與網路狀態。 |
| [DnsLogRuntime.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsLogRuntime.kt) | DNS 日誌、決策事件和診斷快照的保留與發布。資料隨 App 程序存續，可跨 VPN 服務重啟。 |
| [DnsVpnServiceTestHooks.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsVpnServiceTestHooks.kt) | 隔離建置的測試設定與觀測入口。D07 的即時規則重載由 VPN tunnel 裝置測試覆蓋。 |
| [app/src/main/cpp/](../app/src/main/cpp) 與 NativeDnsTcpRuntime、SocksDnsServer | 用於轉送用戶端 TCP/53 DNS 的 JNI／Hev 與 SOCKS 橋接。 |
| [app/src/main/assets/](../app/src/main/assets) | 隨 APK 發布並由工具驗證的 production 資產。 |
| [tools/](../tools)、[app/src/test/](../app/src/test)、[app/src/androidTest/](../app/src/androidTest) | 離線資產工具、CI、JVM 與裝置測試。 |

DNS Shield 是 DNS 層工具：VPN 只攔截送往本機虛擬 IPv4／IPv6 DNS 位址的 UDP／TCP 53 查詢，其餘 IPv4／IPv6 流量仍轉送至底層網路。App 直接送往其他外部 DNS 位址的查詢、App 自行使用的 DoH／DoT 與直接 IP 連線不會被攔截。App 例外清單只用於使用者選擇略過 VPN 的 App；套件可見性只查詢 MAIN／LAUNCHER 活動，不要求 `QUERY_ALL_PACKAGES`，資料邊界見 [隱私說明](../PRIVACY.md)。規則順序與 Public Suffix 邊界見 [blocking policy](blocking-policy.md)。

## 驗證範圍與 CI

[verify.ps1](../verify.ps1) 統一管理檢查項目。只有 Selected 與 Isolated 需要且接受 `-Variants`，可用 `ipv6-pass-through`、`vpn-network-recovery`、`upstream-dns`、`vpn-tunnel`、`vpn-lifecycle`。從 PowerShell 直接呼叫可傳陣列，透過 `powershell -File` 則使用半形逗號分隔。

| Scope | 執行內容 |
| --- | --- |
| Tools | 共用前置檢查。掃描 tools/ 內的 PowerShell 腳本語法，執行 Python 工具測試，驗證 active.bin 與 public_suffix.bin。 |
| Full | 預設範圍。一般驗證加上全部隔離變體的 APK 建置。 |
| Core | 執行共用前置檢查、Debug 建置、Lint 與 JVM 測試。 |
| Selected | 執行 Core，再建置指定隔離變體的 APK。 |
| Isolated | 執行共用前置檢查，只建置指定隔離變體的 APK。 |

只檢查工具與資料時，可以從 Android Studio 的 Gradle verification 群組執行 [verifyTools](../build.gradle.kts)，或直接執行 `./verify.ps1 -Scope Tools`。後者不需要啟動 Gradle。兩種入口都需要 Python 3 和 PowerShell。Windows 使用 Windows PowerShell，其他平台使用 pwsh。開發時可以一起指定 JVM 測試。

~~~powershell
.\gradlew.bat verifyTools
.\gradlew.bat verifyTools :app:testDebugUnitTest
powershell -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Core
powershell -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Selected -Variants vpn-network-recovery,vpn-tunnel
powershell -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Isolated -Variants vpn-lifecycle
~~~

[Android 建置設定](../app/build.gradle.kts) 每次只選擇一個 instrumentation build type。Full 先建置 Debug，再分五次建置各隔離變體。Gradle 的 verifyTools 只呼叫 Tools 範圍，避免在 Gradle 任務內重啟同一專案的 Gradle。完整驗證和正式發版仍使用 verify.ps1。

CI 依[變更分類](../tools/ci.py)分派同一個 verify.ps1，Full 時，Core 組負責 Debug、lint、JVM 測試和 IPv6 pass-through、VPN network recovery，Isolated 組負責 Upstream DNS、VPN tunnel、VPN lifecycle。Selected 時，Core 組只跑基本檢查，Isolated 組建置受影響的變體。兩組都保留共用前置檢查，可獨立執行。一般建置已包含分派測試，只有純文件變更才在 Linux Core 單獨跑分派測試。合併後，main 會對合併提交執行對應範圍的驗證，CI 工作流程變更會跑 Full。更動 `DnsVpnServiceTestHooks.kt` 時，也會建置使用該介面的 Upstream DNS 與 VPN tunnel。Windows tooling job 另檢查工具與 dispatcher；[ci.yml](../.github/workflows/ci.yml) 另在 API 24 和 API 34 模擬器上執行指定的裝置測試。CI 會執行文件檢查：

~~~powershell
python tools/ci.py verify-docs
~~~

文件變更可先跑文件檢查；程式、依賴、build 設定或 packaged data 變更則依 repository 要求執行完整 verify.ps1。遇到失敗時，先定位並修正第一個失敗步驟，再選足以驗證修正的範圍；只有完整入口仍是本次必需檢查，或仍有未解風險時，才重跑 Full。保留 Gradle、Python 與 JVM 原始錯誤；舊報告的測試數字不能代替本次結果。

API 24 的清單定義在 `API24_TEST_CLASSES`，涵蓋目前最低支援版本上的 DAO 與資料庫遷移。API 34 的 `DEVICE_TEST_CLASSES` 涵蓋 DAO／migration、使用者網域規則、本機封鎖清單匯入與管理、production blocklist 與 Public Suffix 資產載入、IPv6 resolver 設定、native TCP runtime、App 清單載入、VPN 授權回呼、App 更新下載與 APK 簽章讀取。CI 會核對 Debug 裝置測試清單所列的類別有唯一的宣告。

API 34 將 Debug、VPN 和 Release 分到三台模擬器並行執行，分別上傳報告。VPN 組共用 Gradle daemon，先執行 VPN lifecycle 的未同意啟動案例，再授權 VPN tunnel 並測試本機封鎖清單熱更新。任一組失敗都會讓彙總檢查 `Windows verification` 失敗，其他組仍會跑完。

Debug 和 VPN 分別讀取 Core 與 Isolated 的 Gradle 快取，只有 Release 組會寫入 API 34 的裝置快取。缺少對應快取時，這些工作會嘗試使用相同作業系統、架構與 Gradle wrapper 的其他快取。手動執行時勾選 `cold_cache` 可停用 JDK 和 Gradle 快取還原。

手動執行 VPN network recovery 的 `VpnLifecycleInstrumentedTest` 請用 [test-vpn-network-recovery.ps1](../tools/test-vpn-network-recovery.ps1)。VPN tunnel 的隧道測試請用 [test-vpn-tunnel.ps1](../tools/test-vpn-tunnel.ps1)。兩者共用 [VPN 測試套件管理](../tools/vpn-device.ps1)，安裝前會先比對 App 和測試 APK 的識別碼及變體。VPN network recovery 會重新安裝隔離套件以重設 VPN 授權，VPN tunnel 使用覆蓋安裝保留既有授權。腳本、測試輔助檔、建置變體與測試套件 ID 皆依用途命名；封存文件保留當時的工作編號。

[Release Logcat 檢查](../tools/verify-release-logcat.sh) 會在 API 34 專用模擬器安裝以臨時金鑰簽署的縮減版 Release APK。CI 只建置一次這份 APK，並用同一份檔案驗證封裝資產、Logcat 隱私和簽章。測試確認本機 DoH 上游接到連線、DNS 查詢回傳 `SERVFAIL`，並檢查 App UID 的 Logcat 是否留下測試網域、解析器主機名、端點路徑或未安裝的排除 App 套件名稱。僅變更文件時，CI 會略過裝置測試。

裝置測試類別以驗證的行為命名，使用 `InstrumentedTest` 結尾，裝置基準測試使用 `InstrumentedBenchmarkTest` 結尾。

共用裝置測試位於 `app/src/androidTest/java/`。隔離測試集中在 `app/src/androidTest/device/`，依用途分為 `ipv6-pass-through`、`vpn-network-recovery`、`upstream-dns`、`vpn-tunnel` 和 `vpn-lifecycle`。各目錄的 `test/` 存放測試程式及資產。有額外 manifest 或輔助程式的變體會放在 `app/`。CI 依這些目錄選擇對應的隔離建置。`vpn-tunnel` 使用 `vpnTunnelTest` 建置變體。

`VpnTunnelRegressionInstrumentedTest` 涵蓋網域規則及本機清單即時重載、暫停到期後恢復封鎖且維持同一條 VPN 隧道、查詢過載及停止時清空待處理查詢、停止後收到延遲的規則重載命令時正常結束服務、失敗後還原測試設定，以及 VPN 啟動後發生 IPv4 衝突時停止防護。IPv4 案例在隔離測試包模擬位址重疊，使用模擬器實際的預設底層網路資訊判定。其中實際經過 TUN 的案例需要系統 VPN 同意。連接多台裝置時，請在兩個指令都加上 `-Serial` 指定裝置。

過載案例會逐筆確認前 24 筆都抵達假上游並保留為待處理，再送第 25 筆，確認收到 `SERVFAIL` 且沒有轉送。停用防護後，測試也會確認待處理查詢歸零。

~~~powershell
.\tools\test-vpn-tunnel.ps1 -Action Install
.\tools\test-vpn-tunnel.ps1 -Action Run -RegressionTests
~~~

### 虛擬 DNS 位址與 IPv6 驗證限制

VPN 只為本機虛擬 DNS 位址 198.19.0.1/32 與 fd29:1a5d:7c0d::1/128 加入路由。一般流量仍轉送至底層網路。IPv4 在啟動前檢查非 VPN 的預設網路，啟動後檢查目前選用的底層網路。回呼尚未提供底層網路時，App 會向 Android 查詢預設網路。API 24–30 若只回報 VPN，會依系統提供的實體預設網路類型找唯一相符的已連線網路。IPv6 檢查涵蓋可見的非 VPN 網路。啟動前遇到衝突會顯示提示並結束啟動，執行中偵測到衝突則停止防護。

封包解析器不重組 IPv6 分片，因此拒絕需要重組的非 atomic 分片；接受 atomic fragment 與數量、長度受限的延伸標頭。IPv6 MTU 1500 時，UDP DNS 回應負載上限為 1,452 bytes；超過上限會以 TC 標記，讓客戶端改用 DNS-over-TCP。DNS-over-TCP 支援完整 DNS 訊息，不受 UDP 負載上限限制。

同一個底層網路的位址、路由、DNS 伺服器或 NAT64 前綴變更，也會清除舊 DNS 快取與重建上游連線。API 30 起可監看 Android 回報的 NAT64 前綴；API 24–29 只能依公開的位址、路由與 DNS 變更判斷，無法直接偵測僅 NAT64 前綴改變的情況。

API 35 模擬器已在受控雙棧及 IPv6-only 網路（有、無 464XLAT）驗證 IPv6 DNS 主備、DNS64／NAT64、嚴格 DoH 備援與一般 IPv6 流量。公開 DoH 在這個環境經 NAT64 連線。API 26 已測虛擬 IPv4／IPv6 DNS，未以同一套受控底層網路驗收。App 不提供 DNS64 合成或 NAT64 閘道；這些結果不涵蓋所有 Android 版本、實機廠牌與電信商網路。

### System DNS 與 EDNS

UDP DNS 查詢上限為 4 KiB，DNS-over-TCP 可接受最多 65,535 bytes 的查詢。App 設定的解析器若需使用未加密備援，超過 UDP 上限的查詢會以 TCP 送到上游。

一般明文查詢會以獨立的交易 ID 向上游查詢。收到符合該交易的 SIG(0) 回應時，如需保留原始查詢內容，服務會在同一查詢期限內使用新連線向同一上游重試一次。簽章回應須完整且符合原查詢才會交付，簽章驗證由客戶端執行。

「系統 DNS」是 Android 10 以上可選用的解析器，使用目前底層網路的 Android `DnsResolver`；DNS 加密沿用 Android「私人 DNS」設定。此選項預設不會啟用，也不會替使用者變更系統設定。其他解析器則依 DNS Shield 儲存的 DoH、UDP 或 TCP 設定傳送。

DNS Shield 保留客戶端 EDNS UDP payload size，並將上游值限制在 512 至 4,096 bytes；沒有 EDNS 的查詢以 512 bytes 為上限。送回客戶端的 UDP 回應還會受 TUN MTU 限制，超出上限時以截短回應和 TC 標記處理。系統 DNS 對符合條件的單一問題查詢遇到特定 Android resolver 系統錯誤或無效回應時，會以 4,096 bytes 的 EDNS payload 重試；若原始查詢沒有 EDNS，回傳前會移除重試用的合成 OPT 記錄。

## 資產維護

Active blocklist 的兩份固定來源、合併後來源及 production contract 分別記錄在 [active_blocklist_source.json](../tools/active_blocklist_source.json) 和 [active_blocklist_production.json](../tools/active_blocklist_production.json)。更新或重建時使用：

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/prepare-active-blocklist-production.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tools/install-active-blocklist-asset.ps1
~~~

Installer 會在安裝前驗證候選資產；不要手動覆寫 app/src/main/assets/active.bin。App 執行時不下載 blocklist；更新只隨已驗證的 APK 發布。格式與 runtime fallback 見 [blocklist-format.md](blocklist-format.md)。

Public Suffix source、格式、production gate、APK staging gate 和目前 runtime 接線見 [public-suffix.md](public-suffix.md)。歷史驗收只作該次測試證據：[共同驗收](archive/r09-common-validation.md)、[行動網路切換](archive/r10-cellular-handoff-validation.md)、[R17–R19 背景工作](archive/r17-r19-background-work-validation.md)。這些報告不是當前驗收狀態。

## 正式簽章與發版

App 內更新讀取 GitHub 公開的最新正式 Release。正式標籤使用 vX.Y.Z 並對應 APK 的 versionName，附件名稱使用 app-release.apk。App 會依 GitHub 提供的 SHA-256 摘要核對檔案，並在交給 Android 前檢查升級版號、套件名稱及簽章。

新版本需在 app/build.gradle.kts 更新 versionName 並遞增 versionCode，沿用原有 applicationId 與簽章金鑰。腳本不會自動調整版本或發布 GitHub Release；發版時需一併提供 APK、SHA-256 sidecar 與 `blocklist-source.zip`。來源壓縮檔需包含兩份固定的原始清單、合併後的網域文字、重建工具、manifest 及授權告知。

Release 建置已啟用 R8 程式碼縮減與資源縮減（`isMinifyEnabled`、`isShrinkResources`）。新增 JNI、反射，或只由 AndroidManifest／資源名稱參照的類別時，需同步確認 `proguard-rules.pro` 與依賴的 consumer rules；本次建置的對應檔在 `app/build/outputs/mapping/release/mapping.txt`，屬本機產物，不進版本控制。

首次建立上傳金鑰時執行：

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/setup-release-signing.ps1
~~~

腳本會產生 release/dns-shield-upload.p12 與根目錄 keystore.properties；repository 的 .gitignore 排除 *.p12 和 keystore.properties。兩者都是簽章機密：安全備份，不要提交、放入 captures、貼入日誌或傳送到公開位置。不要將密碼寫進文件或指令歷史。正式升級必須沿用相同簽章金鑰，遺失會使既有安裝無法由新 APK 直接升級。

完成本次程式與資產驗證後，從根目錄執行：

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/release.ps1 -BaselineApk "C:\release\dns-shield-v1.4.0.apk"
~~~

`BaselineApk` 必須指向可信任的既有正式 APK，建議使用目前最新公開版本。腳本會先驗證基準 APK 簽章與中繼資料，再執行 Full verify.ps1、建置 Release APK，並要求新版的 applicationId 相同、versionCode 較高且簽章憑證相同。相容性檢查前會清除上次產生的 SHA-256 sidecar。寫入新版 sidecar 前，還會透過 [APK 資產檢查](../tools/verify_release_apk_assets.py) 對照 APK 內的 `active.bin` 與 `public_suffix.bin` 和各自的 production manifest。CI 另用短期測試金鑰建置並驗證 Release APK，該金鑰只用於建置檢查，不能用來發布或升級正式安裝。

根目錄的 `.codex-attachments/`、`.codex-remote-attachments/` 和 `state.md` 存放本機附件與工作進度，已加入 `.gitignore`。
