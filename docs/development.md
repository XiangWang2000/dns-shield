# 技術與開發指南

本頁說明開發、驗證、資產維護與發版流程。產品使用方式見 [README](../README.md)，資料處理方式見 [PRIVACY.md](../PRIVACY.md)。以下命令皆由 repository 根目錄執行。

## 開發環境與建置

使用 JDK 21；Windows 優先採用 Android Studio 內附 JBR。專案另需 Android SDK Platform 37.1、NDK 27.2.12479018、Python 3、PowerShell 7 與 Git。Gradle Wrapper 和 Android／Python 依賴版本由 repository 固定。

KSP 的版本由 `gradle/libs.versions.toml` 指定。[Gradle 設定](../settings.gradle.kts) 直接解析同版本的 `com.google.devtools.ksp:symbol-processing-gradle-plugin`，省去外掛標記檔的請求。KSP 的外掛與專案依賴都略過 Google Maven，避免這個未提供 KSP 的來源暫時出錯時，Gradle 還沒查詢 Maven Central 就停止。若日後 KSP 更換實作座標，升級時需對照新版本的標記 POM 更新對應。

新 checkout 請初始化遞迴子模組：

~~~powershell
git submodule update --init --recursive
~~~

設定 Android SDK 路徑於環境變數或本機的 local.properties。此檔含機器路徑，不要提交。在 Windows 上可用 PowerShell 7 指定 JBR。

~~~powershell
$env:JAVA_HOME = 'C:\Program Files\Android\Android Studio\jbr'
~~~

Windows 內建的 `powershell.exe` 是 5.1。安裝 PowerShell 7 後，請重新開啟終端機和 Android Studio，確認兩者的 PATH 都找得到 `pwsh` 和 `python`。在專案根目錄執行下列指令即可完整驗證。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1
~~~

verify.ps1 會檢查 PowerShell 腳本語法、Python 工具、production blocklist 與 Public Suffix assets，執行 Android lint、JVM 測試及 Kotlin 編譯，並建置 Debug 與隔離 instrumentation variants。建置 androidTest APK 不等於執行裝置測試；此入口不會自動執行 adb instrumentation，consent-free 的裝置案例改由 CI 的 emulator job 執行。

## 程式結構

| 路徑 | 責任 |
| --- | --- |
| [MainActivity.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/MainActivity.kt)、[VpnLaunchActions.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/VpnLaunchActions.kt) | Activity 生命週期、畫面與 ViewModel 的連接，以及通知和 VPN 授權。 |
| [DashboardScreen.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/DashboardScreen.kt)、[ControlCenterUi.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ControlCenterUi.kt)、[ProtectionStatusUi.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ProtectionStatusUi.kt)、[DnsDashboardCards.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/DnsDashboardCards.kt) | 儀表板分頁、控制中心、防護狀態與 DNS 設定及診斷卡片。 |
| [DomainRulesTab.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/DomainRulesTab.kt)、[LogsTab.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/LogsTab.kt)、[ExemptAppsTab.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/ui/ExemptAppsTab.kt) | 管理網域規則、查詢紀錄與 App 排除名單。編輯對話框與清單項目位於同一個 ui 套件。 |
| [DnsVpnViewModel.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/viewmodel/DnsVpnViewModel.kt) | 持有畫面生命週期內的狀態，整合服務與各功能的資料流，協調 VPN 操作。 |
| [DnsResolverSettingsController.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/viewmodel/DnsResolverSettingsController.kt)、[DomainRulesController.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/viewmodel/DomainRulesController.kt)、[InstalledAppsController.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/viewmodel/InstalledAppsController.kt) | 分別處理解析器命令與交易、網域規則與復原、App 載入及排除設定。 |
| [data/](../app/src/main/java/io/github/xiangwang2000/dnsshield/data) | DNS 設定、網域規則與排除 App 的 Room 資料。 |
| [DnsBackup.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/data/DnsBackup.kt)、[DnsBackupCodec.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/data/DnsBackupCodec.kt)、[DnsBackupMergePlanner.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/data/DnsBackupMergePlanner.kt) | 備份匯入與匯出、JSON 格式驗證及衝突判定。預覽與實際套用共用合併規則。 |
| [blocking/](../app/src/main/java/io/github/xiangwang2000/dnsshield/blocking) | 規則比對、compiled blocklist、Public Suffix 載入及政策組裝。 |
| [service/DnsVpnService.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsVpnService.kt) | 協調 Android 服務生命週期、前景通知與通道啟停。對外僅提供唯讀的狀態串流。 |
| [VpnLifecycleDispatcher.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnLifecycleDispatcher.kt) | 接收與排序 Android 啟停命令、追蹤 startId 和使用者意圖寫入。 |
| [VpnDnsSession.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDnsSession.kt) | 在同一把鎖下管理解析器、網路、規則、暫停與工作階段的版本，避免舊查詢回寫。 |
| [VpnResolverSettings.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnResolverSettings.kt) | 載入啟動設定並依序套用最新的解析器版本。 |
| [VpnDomainPolicyController.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDomainPolicyController.kt) | 監聽本機清單變更，依序載入並發布封鎖政策。 |
| [VpnNetworkMonitor.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnNetworkMonitor.kt) | 管理底層網路回呼與延遲更新，切換網路時撤銷舊查詢。 |
| [VpnTunnelConfiguration.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnTunnelConfiguration.kt) | 設定 TUN 路由、DNS 和 App 例外。 |
| [VpnTunnelSession.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnTunnelSession.kt) | 每條通道各自持有描述元、工作、讀取器與原生 TCP 執行環境，所有子工作結束後才關閉描述元。 |
| [VpnDnsQueryProcessor.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDnsQueryProcessor.kt) | 查詢排程、合併相同請求、規則判斷，以及回覆與寫入快取前的狀態檢查。 |
| [VpnDnsQueryLogger.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDnsQueryLogger.kt) | 格式化查詢日誌，限制背景錯誤訊息的頻率並彙整成功紀錄。 |
| [DnsWireReader.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsWireReader.kt)、[DnsMessageValidator.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsMessageValidator.kt)、[DnsDohResponseValidator.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsDohResponseValidator.kt) | 解析 DNS 名稱與資源紀錄、驗證查詢與回應，以及限制 DoH 回應格式和長度。 |
| [VpnRuntimeState.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnRuntimeState.kt) | 跨服務實例的 UI 狀態，以及限制明文備援的政策。規則比對器與決策快取由各服務實例持有。 |
| [VpnLifecycleCommands.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnLifecycleCommands.kt) | 生命週期命令與佇列滿載時的合併規則。服務命令和使用者設定寫入各有 64 個待處理位置。 |
| [DnsDohClients.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsDohClients.kt) | 管理 DoH 用戶端和共用連線池。更換網路或停止 VPN 時清除閒置連線。 |
| [DnsPlaintextSocketPool.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsPlaintextSocketPool.kt) | 在相同 VPN 工作階段、網路、解析器和端點內重用已排除於 VPN 的 socket。 |
| [VpnNetworkRegistration.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnNetworkRegistration.kt) | 註冊及解除 Android 網路回呼，收集網路資訊並檢查 VPN 位址衝突。 |
| [VpnDnsPacketHandler.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDnsPacketHandler.kt) | 解析 IPv4／IPv6 UDP 封包與 TCP DNS 訊息，將查詢交給服務並組裝用戶端回覆。 |
| [DnsAnswerCache.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsAnswerCache.kt) | DNS 查詢鍵與答案快取的讀取、寫入及清除。服務負責判定答案是否仍可寫入。 |
| [VpnNotifications.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnNotifications.kt) | 建立 VPN 通知頻道、狀態文字與通知操作。由服務決定何時進入前景與更新通知。 |
| [VpnDomainPolicyLoader.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/VpnDomainPolicyLoader.kt) | 讀取一致的 Room 規則快照，驗證規則並組裝封鎖政策。由 VPN 服務依序發布。 |
| [DnsUpstreamResolver.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsUpstreamResolver.kt) | 單筆 DNS 查詢的 DoH、UDP／TCP 備援與系統 DNS 分派。使用服務擷取的解析器與網路狀態。 |
| [DnsLogRuntime.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/DnsLogRuntime.kt) | DNS 日誌、決策事件和診斷快照的保留與發布。資料隨 App 程序存續，可跨 VPN 服務重啟。 |
| `DnsVpnServiceTestHooks.kt` | VPN tunnel 與 Upstream DNS 隔離建置的測試設定與觀測入口，來源位置見下方建置說明。 |
| [app/src/main/cpp/](../app/src/main/cpp)、[SocksDnsServer.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/SocksDnsServer.kt)、[SocksDnsHandshake.kt](../app/src/main/java/io/github/xiangwang2000/dnsshield/service/SocksDnsHandshake.kt) | NativeDnsTcpRuntime 透過 JNI／Hev 橋接 TCP DNS。伺服器管理連線與逾時，握手程序驗證帳密與虛擬 DNS 目的位址。 |
| [app/src/main/assets/](../app/src/main/assets) | 隨 APK 發布並由工具驗證的 production 資產。 |
| [tools/](../tools)、[app/src/test/](../app/src/test)、[app/src/androidTest/](../app/src/androidTest) | 離線資產工具、CI、JVM 與裝置測試。 |

DNS Shield 是 DNS 層工具：VPN 只攔截送往本機虛擬 IPv4／IPv6 DNS 位址的 UDP／TCP 53 查詢，其餘 IPv4／IPv6 流量仍轉送至底層網路。App 直接送往其他外部 DNS 位址的查詢、App 自行使用的 DoH／DoT 與直接 IP 連線不會被攔截。App 例外清單只用於使用者選擇略過 VPN 的 App；套件可見性只查詢 MAIN／LAUNCHER 活動，不要求 `QUERY_ALL_PACKAGES`，資料邊界見 [隱私說明](../PRIVACY.md)。規則順序與 Public Suffix 邊界見 [blocking policy](blocking-policy.md)。

## 驗證範圍與 CI

[verify.ps1](../verify.ps1) 統一管理檢查項目。只有 Selected 與 Isolated 需要且接受 `-Variants`，可用 `ipv6-pass-through`、`vpn-network-recovery`、`upstream-dns`、`vpn-tunnel`、`vpn-lifecycle`。從 PowerShell 直接呼叫可傳陣列，透過 `pwsh -File` 則使用半形逗號分隔。

| Scope | 執行內容 |
| --- | --- |
| Tools | 共用前置檢查。掃描 tools/ 內的 PowerShell 腳本語法，執行 Python 工具測試，驗證 active.bin 與 public_suffix.bin。 |
| Full | 預設範圍。一般驗證加上全部隔離變體的 APK 建置。 |
| Core | 執行共用前置檢查、Debug 建置、Lint 與 JVM 測試。 |
| Selected | 執行 Core，再建置指定隔離變體的 APK。 |
| Isolated | 執行共用前置檢查，只建置指定隔離變體的 APK。 |
| DnsAB | 執行共用前置檢查，再用 `-BaselineApk` 與 `-CandidateApk` 指定的本機 APK 跑[正式 APK 的 DNS A/B 對照](benchmarks.md)。只使用新建的模擬器。 |
| DohHandoff | 建置 upstream-dns 隔離 APK，在暫時的 API 35 模擬器上測試嚴格 DoH 雙向切換。 |
| IPv6Lab | 執行共用前置檢查，建置 IPv6 隔離 APK，在暫時的 API 35 模擬器上執行[受控網路測試](ipv6-pass-through.md)並核對閘道紀錄。 |

執行 `./verify.ps1 -Scope DohHandoff` 前，請安裝 `system-images;android-35;default;x86_64`，將同一份 SDK 的 `platform-tools` 加入 PATH，並確認 5037、5588、5589 連接埠未使用。測試只控制新建的 AVD。Android 須能上網驗證 Wi-Fi 與行動網路，嚴格 DoH 查詢使用本機 TLS 測試伺服器。

[切換工具](../tools/doh_handoff.py) 會等到 Wi-Fi 是預設網路且行動網路已驗證，才啟動 VPN。收到本次查詢的切換訊號後關閉 Wi-Fi，驗證通過且行動網路成為預設網路後，再反向測試。任一階段失敗即停止。紀錄位於 `build/doh-handoff/`。這個流程驗證模擬器雙向切換，無法涵蓋真實電信網路的斷線與重連。

只檢查工具與資料時，可以從 Android Studio 的 Gradle verification 群組執行 [verifyTools](../build.gradle.kts)，或直接執行 `./verify.ps1 -Scope Tools`。後者不需要啟動 Gradle。開發時可以一起指定 JVM 測試。

~~~powershell
.\gradlew.bat verifyTools
.\gradlew.bat verifyTools :app:testDebugUnitTest
pwsh -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Core
pwsh -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Selected -Variants vpn-network-recovery,vpn-tunnel
pwsh -NoProfile -ExecutionPolicy Bypass -File ./verify.ps1 -Scope Isolated -Variants vpn-lifecycle
~~~

[Android 建置設定](../app/build.gradle.kts) 每次只選擇一個 instrumentation build type，預設為 `debug`。直接執行隔離或 Release 裝置測試時須指定 `-PandroidTestBuildType=變體名稱`，例如 `-PandroidTestBuildType=vpnTunnelTest`。Gradle 不從任務名稱推測變體。Full 先建置 Debug，再分五次建置各隔離變體。Gradle 的 verifyTools 只呼叫 Tools 範圍，避免在 Gradle 任務內重啟同一專案的 Gradle。完整驗證和正式發版仍使用 verify.ps1。

CI 依[變更分類](../tools/ci.py)分派同一個 verify.ps1。修改 `app/src/main/` 會跑 Full，涵蓋五種隔離建置。僅修改 `app/src/test/` 時可跑 Core。

Full 時，Core 組負責 Debug、lint、JVM 測試和 IPv6 pass-through、VPN network recovery，Isolated 組負責 Upstream DNS、VPN tunnel、VPN lifecycle。Selected 時，Core 組只跑基本檢查，Isolated 組建置受影響的變體。兩組都保留共用前置檢查，可獨立執行。一般建置已包含分派測試，只有純文件變更才在 Linux Core 單獨跑分派測試。合併後，main 會對合併提交執行對應範圍的驗證，CI 工作流程變更會跑 Full。測試控制項的實作只編入 Upstream DNS 和 VPN tunnel，放在 `app/src/androidTest/device/shared/app/kotlin/`。其餘變體使用 `app/src/standard/kotlin/` 的空實作。Windows tooling job 另檢查工具與 dispatcher；[ci.yml](../.github/workflows/ci.yml) 另在 API 24、34、35 模擬器上執行指定的裝置測試。CI 會執行文件檢查：

~~~powershell
python tools/ci.py verify-docs
~~~

文件修改可執行文件檢查。程式、依賴、build 設定或 packaged data 修改需執行完整 verify.ps1；發版前也使用完整驗證。

API 24 的清單定義在 `API24_TEST_CLASSES`，涵蓋目前最低支援版本上的 DAO、資料庫遷移與國際化網域轉換。API 34 的 `DEVICE_TEST_CLASSES` 涵蓋防護頁操作、國際化網域轉換、DAO 與資料庫遷移、使用者網域規則、本機封鎖清單匯入與管理、production blocklist 與 Public Suffix 資產載入、IPv6 resolver 設定、native TCP runtime、App 清單載入、VPN 授權回呼、App 更新下載與 APK 簽章讀取。CI 會核對 Debug 裝置測試清單所列的類別有唯一的宣告。

Debug、VPN 和 Release 各用一台 API 34 模擬器。Debug 使用 AOSP 映像和 540 × 1200、210 dpi 的畫面，保留 Pixel 6 的邏輯尺寸，避免 Google 桌面程式無回應的對話框擋住介面測試。VPN 組先撤銷生命週期測試套件的 VPN 授權並執行 7 項測試，再授權執行 6 項，最後切換到隧道測試套件執行 7 項。生命週期測試包含前一個 TCP 實例延遲關閉、等待時取消，以及逾時後重試。背景診斷案例會核對 Android 15 的行為，因此 Upstream DNS 和 VPN 網路復原另用一台 API 35 AOSP 模擬器。四組並行執行，各自上傳報告。範圍包含 DoH 失敗與退避、UDP 備援、TCP 轉送、快取清除及重複啟停。任一組失敗都會讓彙總檢查 `Windows verification` 失敗，其他組仍會跑完。

Debug 讀取 Core 快取，VPN 和 Upstream 讀取 Isolated 快取，只有 Release 組會寫入 API 34 的裝置快取。缺少對應快取時，這些工作會嘗試使用相同作業系統、架構與 Gradle wrapper 的其他快取。手動執行時勾選 `cold_cache` 可停用 JDK 和 Gradle 快取還原。

完成 Full 建置後，可在專用的 API 35 模擬器分兩次重跑生命週期、隧道、上游 DNS 與網路復原測試。將序號換成 `adb devices` 列出的目標。腳本會安裝隔離 APK，授予這些測試套件 VPN 與通知權限，核對通過數量，並將原始結果存到 `app/build/outputs/androidTest-results/connected/`。

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ./tools/test-vpn-regressions.ps1 -Serial emulator-5584 -LifecycleOnly
pwsh -NoProfile -ExecutionPolicy Bypass -File ./tools/test-vpn-regressions.ps1 -Serial emulator-5584 -IncludeTunnel
~~~

Windows 執行上述回歸測試或指定 `-DeviceSerial` 的發版前驗證時會暫時防止主機自動睡眠，不會讓螢幕保持常亮。如果主機曾在測試中休眠，喚醒後連單一 TCP 連線都無法完成握手，請先保留失敗紀錄，再重啟專用模擬器，用同一份 APK 重測。

CI 在啟動 Gradle 或模擬器前，會依 [app/build.gradle.kts](../app/build.gradle.kts) 的版本[檢查 NDK](../tools/android_ndk.py)。版本、`ndk-build` 和 `clang` 都符合時直接使用。需要安裝時會呼叫 `sdkmanager`，最多嘗試三次，每次限時 4 分鐘。安裝後仍會核對版本與工具，失敗時中止該工作。

CI 的 upstream 工作會先建好兩組 APK 並停止 Gradle daemon，再啟動 API 35 模擬器。網路復原測試前，只有唯一焦點為 Launcher3 無回應視窗時才會重啟桌面一次。若桌面未恢復或有其他無回應視窗，請查看 CI 的 `mCurrentFocus` 紀錄。測試失敗不會自動重跑。

手動執行 VPN network recovery 的 `VpnLifecycleInstrumentedTest` 請用 [test-vpn-network-recovery.ps1](../tools/test-vpn-network-recovery.ps1)。VPN tunnel 的隧道測試請用 [test-vpn-tunnel.ps1](../tools/test-vpn-tunnel.ps1)。兩者共用 [VPN 測試套件管理](../tools/vpn-device.ps1)，安裝前會先比對 App 和測試 APK 的識別碼及變體。VPN network recovery 會重新安裝隔離套件以重設 VPN 授權，VPN tunnel 使用覆蓋安裝保留既有授權。測試套件與建置變體依用途命名。歷次結果見[歷史報告](README.md#歷史驗證)。

[Release Logcat 檢查](../tools/verify-release-logcat.sh) 會在 API 34 專用模擬器安裝以臨時金鑰簽署的縮減版 Release APK。CI 只建置一次這份 APK，並用同一份檔案驗證封裝資產、Logcat 隱私和簽章。測試會等到 Android 回報 VPN 已連線，且連往虛擬 DNS 時選用 VPN 來源位址，再建立 TCP 連線。送出查詢前會再核對 TCP 來源位址。測試確認本機 DoH 上游接到連線、DNS 查詢回傳 `SERVFAIL`，並檢查 App UID 的 Logcat 是否留下測試網域、解析器主機名、端點路徑或未安裝的排除 App 套件名稱。僅變更文件時，CI 會略過裝置測試。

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

以 `./verify.ps1 -Scope IPv6Lab` 測試雙棧、IPv6-only 及 464XLAT。執行前請查看[環境需求與公網測試方法](ipv6-pass-through.md)。一般 CI 不會啟動受控網路。

API 35 模擬器已在受控雙棧及 IPv6-only 網路（有、無 464XLAT）驗證 IPv6 DNS 主備、DNS64／NAT64、嚴格 DoH 備援與一般 IPv6 流量。公開 DoH 在這個環境經 NAT64 連線。API 26 已測虛擬 IPv4／IPv6 DNS，未以同一套受控底層網路驗收。App 不提供 DNS64 合成或 NAT64 閘道；這些結果不涵蓋所有 Android 版本、實機廠牌與電信商網路。

### System DNS 與 EDNS

UDP DNS 查詢上限為 4 KiB，DNS-over-TCP 可接受最多 65,535 bytes 的查詢。App 設定的解析器若需使用未加密備援，超過 UDP 上限的查詢會以 TCP 送到上游。

明文 UDP 與 TCP 各保留最多 4 個閒置 socket，每個 socket 同時只處理一筆查詢。借出時檢查建立時間，滿 2 秒或已傳送 8 次就不再重用。每次借用都會重新檢查明文政策，並避免在同一 socket 上重複使用交易 ID。SIG(0) 查詢及原文重試會建立新 socket。TCP 遇到已關閉的閒置連線時，可在原有期限內重連一次。

Android.mk 直接編譯固定版本的 HEV 子模組與相依套件。升級時請從乾淨的遞迴子模組建置四種 ABI，確認啟停、半開連線、TIME_WAIT 和 32 條連線上限。JNI 只在通道初始化到釋放之間送出停止訊號，連線清理由上游 `lwip_fini()` 負責。

HEV 只對 App 自己的本機 SOCKS 伺服器啟用 `pipeline`。HEV 會連續送出認證方式、帳密與 CONNECT，避免前兩段因 `MSG_MORE` 等待送出。伺服器仍會依序檢查認證與虛擬 DNS 目的地。

原生 TCP 封包緩衝區只在同步寫入 TUN 期間借用。上游 TCP 和 SOCKS 回覆透過 `SocketChannel` 分段寫入長度前綴與原始 DNS 內容，持續寫到所有片段送完。上游若需改寫交易 ID 或 EDNS 長度，會用小型片段替換對應欄位。原始查詢保持不變，SIG(0) 仍保留完整原文。這省去應用層組框時的整包複製，跨回呼保留的封包、快取副本及底層系統 I/O 仍可能複製資料。

一般明文查詢會以獨立的交易 ID 向上游查詢。收到符合該交易的 SIG(0) 回應時，如需保留原始查詢內容，服務會在同一查詢期限內使用新連線向同一上游重試一次。簽章回應須完整且符合原查詢才會交付，簽章驗證由客戶端執行。

「系統 DNS」是 Android 10 以上可選用的解析器，使用目前底層網路的 Android `DnsResolver`；DNS 加密沿用 Android「私人 DNS」設定。此選項預設不會啟用，也不會替使用者變更系統設定。其他解析器則依 DNS Shield 儲存的 DoH、UDP 或 TCP 設定傳送。

DNS Shield 保留客戶端 EDNS UDP payload size，並將上游值限制在 512 至 4,096 bytes；沒有 EDNS 的查詢以 512 bytes 為上限。送回客戶端的 UDP 回應還會受 TUN MTU 限制，超出上限時以截短回應和 TC 標記處理。系統 DNS 對符合條件的單一問題查詢遇到特定 Android resolver 系統錯誤或無效回應時，會以 4,096 bytes 的 EDNS payload 重試；若原始查詢沒有 EDNS，回傳前會移除重試用的合成 OPT 記錄。

## 資產維護

Active blocklist 的兩份固定來源、合併後來源及 production contract 分別記錄在 [active_blocklist_source.json](../tools/active_blocklist_source.json) 和 [active_blocklist_production.json](../tools/active_blocklist_production.json)。更新或重建時使用：

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/prepare-active-blocklist-production.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/install-active-blocklist-asset.ps1
~~~

Installer 會在安裝前驗證候選資產；不要手動覆寫 app/src/main/assets/active.bin。App 執行時不下載 blocklist；更新只隨已驗證的 APK 發布。格式與 runtime fallback 見 [blocklist-format.md](blocklist-format.md)。

Public Suffix source、格式、production gate、APK staging gate 和目前 runtime 接線見 [public-suffix.md](public-suffix.md)。歷史驗收只作該次測試證據：[共同驗收](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r09-common-validation.md)、[行動網路切換](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r10-cellular-handoff-validation.md)、[R17–R19 背景工作](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r17-r19-background-work-validation.md)。這些報告不是當前驗收狀態。

## 正式簽章與發版

App 內更新只檢查 GitHub 發行清單的前 100 筆，略過草稿與預覽版，依主版號、次版號、修訂版號比較，從高於已安裝版本且含指定 APK 的正式版中選出最高版本。正式標籤使用 vX.Y.Z 並對應 APK 的 versionName，附件名稱使用 app-release.apk。App 會依 GitHub 提供的 SHA-256 摘要核對檔案，並在交給 Android 前檢查升級版號、套件名稱及簽章。

新版本需在 app/build.gradle.kts 更新 versionName 並遞增 versionCode，沿用原有 applicationId 與簽章金鑰。腳本不會自動調整版本或發布 GitHub Release；發版時需一併提供 APK、SHA-256 sidecar 與 `blocklist-source.zip`。來源壓縮檔需包含兩份固定的原始清單、合併後的網域文字、重建工具、manifest 及授權告知。

Release 建置已啟用 R8 程式碼縮減與資源縮減（`isMinifyEnabled`、`isShrinkResources`）。新增 JNI、反射，或只由 AndroidManifest／資源名稱參照的類別時，需同步確認 `proguard-rules.pro` 與依賴的 consumer rules；本次建置的對應檔在 `app/build/outputs/mapping/release/mapping.txt`，屬本機產物，不進版本控制。

若改動了 VPN 啟停、上游傳輸或快取，建議先以候選版進行兩到三天的日常使用觀察，涵蓋網路切換、待機與恢復。記錄測試裝置、版本、異常及尚未覆蓋的情境。緊急修補可視風險縮短觀察期。發版腳本加上 `-DeviceSerial emulator-5584` 即可在完整建置檢查後執行上述三組回歸測試。未指定序號時腳本會警告，建置通過不代表裝置回歸通過。

首次建立上傳金鑰時執行：

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/setup-release-signing.ps1
~~~

腳本會產生 release/dns-shield-upload.p12 與根目錄 keystore.properties；repository 的 .gitignore 排除 *.p12 和 keystore.properties。兩者都是簽章機密：安全備份，不要提交、放入 captures、貼入日誌或傳送到公開位置。不要將密碼寫進文件或指令歷史。正式升級必須沿用相同簽章金鑰，遺失會使既有安裝無法由新 APK 直接升級。

完成本次程式與資產驗證後，從根目錄執行：

~~~powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools/release.ps1 -BaselineApk "C:\release\previous\app-release.apk"
~~~

發版腳本和 CI 共用 [Get-ApkSignerDigests](../tools/release-guards.ps1)。在 PowerShell 手動驗證簽章時也可載入這份腳本，呼叫 `Get-ApkSignerDigests -ApkSignerPath $apksigner -ApkPath $apk`。原生存取權只授予該次 `apksigner` 的 JVM，不需調整全域 Java 設定。

`BaselineApk` 必須指向可信任的既有正式 APK，建議使用目前最新公開版本。腳本會先驗證基準 APK 簽章與中繼資料，再執行 Full verify.ps1、建置 Release APK，並要求新版的 applicationId 相同、versionCode 較高且簽章憑證相同。相容性檢查前會清除上次產生的 SHA-256 sidecar。寫入新版 sidecar 前，還會透過 [APK 資產檢查](../tools/verify_release_apk_assets.py) 對照 APK 內的 `active.bin` 與 `public_suffix.bin` 和各自的 production manifest。CI 另用短期測試金鑰建置並驗證 Release APK，該金鑰只用於建置檢查，不能用來發布或升級正式安裝。

根目錄的 `.codex-attachments/`、`.codex-remote-attachments/` 和 `state.md` 存放本機附件與工作進度，已加入 `.gitignore`。

### 發行說明與變更紀錄

每次發版都要同步更新 GitHub Release 和 [CHANGELOG.md](../CHANGELOG.md)，詳略可參考 [v1.9.4 發行說明](https://github.com/XiangWang2000/dns-shield/releases/tag/v1.9.4) 與 [同版變更紀錄](../CHANGELOG.md#194)。依實際變更選擇段落，避免為了湊項目而重複描述同一項修正。

- **GitHub Release** 先摘要這次更新對使用者最重要的影響，再按使用情境說明何時會遇到問題、更新後有何差異。交代最低支援版本、可從哪一版升級、是否需要調整設定，以及一般使用者應下載的附件。
- **CHANGELOG.md** 說明觸發條件、修正方式和影響範圍。若有快取、備援或相容性調整，列出何時適用、例外如何處理，以及維持不變的行為。
- **驗證與限制** 摘要與改動直接相關的回歸測試，區分模擬器、實機和正式 APK 的驗證結果。引用效能數字時說明比較基準、環境和量測範圍，避免將元件測試推論為整機續航或網路速度。
- **發布前後核對** 發布前對照版本差異與測試紀錄。發布後讀回公開頁面，核對版號、說明和附件。若只補充已發布版本的文字，保留原本的標籤和附件。
