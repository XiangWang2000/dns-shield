# Changelog

## Unreleased

## 1.9.6

### Fixed

- 快速停止再啟動防護時，若前一次的 TCP 轉送仍在收尾，會在建立 VPN 介面前等候最多 3 秒。期間可取消啟動，逾時會提示稍後重試，避免同時執行兩個原生 TCP 轉送程序。
- TCP 轉送啟動成功後才顯示防護中。若載入原生程式庫或開啟通道失敗，會保留原始例外供診斷，關閉未完成的連線並移除啟動通知。無法啟動 TCP 時不會切換成僅支援 UDP 的模式。
- 隱私權政策生效日期改為 2026-12-29，對應 v1.9.5 的 DoH 直連與更新檢查變更。

### Tests

- CI 依 VPN 是否已取得授權分組執行 13 項生命週期測試。另補上原生 TCP 啟動失敗、舊執行緒延遲退出及等待期間取消啟動的回歸測試。
- 新增[受控 IPv6 驗證](docs/ipv6-pass-through.md)，可在暫時建立的 Android 15 模擬器上重現雙棧、IPv6-only 有無 CLAT、DNS64/NAT64 與 DoH 備援。工具會檢查虛擬 DNS 的 53、853 埠封包有無外流。公網 IPv6 測試仍須另外執行。
- 新增 GitHub 發行清單的 2 MiB 邊界測試，涵蓋 UTF-8 和 gzip 解壓後的回應。

## 1.9.5

### Fixed

- 修正 VPN 已停止後，Android 銷毀服務時短暫再次顯示「停止中」的問題。只有正在啟動或運作中的服務會進入停止流程，啟動失敗的狀態仍會保留。
- 刪除使用中的自訂解析器前，必須先選用其他解析器。即使確認視窗開啟後選取狀態改變，Room 交易也會拒絕刪除使用中的解析器，避免自動改用內建 DNS。
- 使用 Android ICU 的 UTS #46 非轉換模式正規化國際化網域，儲存規則採用 STD3。輸入 `straße.de` 會得到 `xn--strae-oqa.de`，可與 DNS 查詢中的名稱比對。查詢仍支援底線開頭的服務標籤。
- 明文 UDP 與 TCP 連線池在網路、解析器或 VPN 工作階段變動時，先隔離已退役的連線，再交給背景工作關閉。舊連線歸還時無法回到新連線池。原生 TCP 停止逾時後，仍須等待兩條舊執行緒完全結束才允許重啟。
- DoH 明確停用系統 HTTP Proxy，依既有 bootstrap 位址直接連線，保留 HTTPS 憑證及主機名稱驗證。強制要求 Proxy 的網路可能無法使用 DoH，未加密備援仍由原設定控制。
- 設定備份匯出直接序列化資料庫快照，保留網域語法、動作、衝突與容量檢查。匯入含子網域的規則仍須通過目的裝置的公用尾碼清單（PSL）驗證。無法載入清單時會單獨說明，整份備份不會寫入。
- 檢查更新會比較 GitHub 發行清單前 100 筆中的三段式正式版號，略過缺少指定 APK 的候選版本。網址或摘要不符仍會拒絕。安裝工作階段接受提交後才刪除來源檔，重新下載前會依版本及摘要查找快取，核對檔案大小和 SHA-256。
- 內建規則補上六個主網域，修正只攔截其子網域的落差。保留現有封裝清單及其固定來源的去重方式。

### Changed

- 內建清單更新至 AdGuard DNS Filter 2026-12-28 快照，沿用 1Hosts Lite 2026-09-03。合併後新增 35,155 筆、移除 9,791 筆，共 272,919 筆。來源版本及授權見[第三方聲明](THIRD_PARTY_NOTICES.md)。
- VPN 啟動失敗、權限及中斷訊息改用中英文資源，開啟 VPN 失敗時不再顯示原始例外。自訂 DoH 的 bootstrap 錯誤會顯示在對應的位址欄位。開啟鍵盤時，畫面底部不再重複預留導覽列的空間。
- 排除 App 清單成功載入後，30 秒內重返分頁會沿用結果。載入失敗仍可重試。啟動圖示改用無損 WebP，768 × 768 像素逐一比對一致，資源檔從 667,936 降至 356,914 bytes。
- TCP 查詢直接使用該訊框獨佔的位元組陣列，省去一次複製。測試用的上游覆寫與觀測狀態只編入 VPN tunnel 和 Upstream DNS 隔離套件。
- 修改主程式時 CI 會建置所有隔離變體，並擴大模擬器測試範圍。發版腳本可指定專用模擬器執行 32 項 VPN 回歸。簽章工具透過環境變數讀取密碼，正式建置會在 Gradle 解析任務後檢查簽章設定。

### Tests

- 加入網域規則與清單的 Unicode 正規化、主要解析器刪除保護、更新選版與下載快取測試。備份案例涵蓋 PSL 不可用時的匯出、匯入拒絕與資料不變，以及恢復驗證後的還原。
- 在 API 26 與 35 模擬器執行資料庫、網域、備份及更新器測試。API 35 另驗證 VPN 啟停、明文備援、上游 DNS、Wi-Fi 和飛航模式復原，並以臨時簽章縮減版檢查 Logcat 隱私。未執行實機長時間待機耗電測試。

### Compatibility

- 最低支援 Android 7.0（API 24），沿用原有資料庫和備份格式。升級不會改寫已儲存的 ASCII 規則。若舊版把 `straße.de` 存成 `strasse.de`，請確認是否需要為含 ß 的網域新增規則，以及是否保留原規則。

## 1.9.4

### Fixed

- 修正使用 DNS over HTTPS（DoH）時，停止 VPN 或銷毀服務可能因主執行緒關閉 TLS 連線而崩潰的問題。服務會先卸下舊連線池，再由獨立的 I/O 工作關閉其中的閒置連線，避免清理作業影響重新啟動後的新連線池。
- 查詢取得 DoH 用戶端後，會再次確認連線池是否仍有效。如果等候期間因切換網路或重設而更換了連線池，就取消該次查詢，避免沿用舊連線。
- 修正本機關閉 UDP socket 時可能誤報上游逾時的問題。接收逾時及捨棄無效封包後超過期限的兩條路徑都會檢查 socket 狀態，避免讓本機取消影響主要伺服器的退避判斷。真正的逾時只回報一次。

### Changed

- 部分 Android 裝置在關閉 socket 後仍會繼續等待 UDP 回覆。現在每次接收最多等待 1 秒，若原本的嘗試期限尚未到，就繼續等待同一筆回覆。預設單次嘗試仍為 3 秒，分段等待不會重送查詢或提前切換備援。
- 驗證大型 DNS 回應時，若所有紀錄的類型（A、AAAA、TXT、OPT）與名稱編碼都符合條件，會一併記下 IPv4 和 IPv6 的 UDP 截斷位置。快取命中且大小上限相符時，只複製能容納的完整紀錄，並更新交易 ID 和剩餘 TTL。
- 含 CNAME、SOA 或不符合預先截斷條件的名稱編碼時，超出 UDP 上限的回應仍會走完整驗證與截斷流程。TCP 查詢保留完整回應。
- 「網域判斷」會直接更新同一網域的累計次數、最新判斷、原因與時間。畫面更新時沿用未變更的紀錄，減少背景處理時的物件配置，維持原有的前景批次更新間隔。

### Tests

- 新增 DoH 閒置連線關閉、服務停止與銷毀，以及連線池更換期間的回歸測試。UDP 測試涵蓋跨等待區間只送出一次查詢、本機關閉與真正逾時的區別。
- JVM 與 Android 基準都會分開量測三種 UDP 快取命中情境，涵蓋可直接送出、可按預存位置截斷，以及需完整驗證後截斷的回應。另加入 Android 網域判斷紀錄的背景處理基準。
- 在 API 35 模擬器驗證 Wi-Fi 與飛航模式恢復、UDP 備援，以及正式 APK 從 v1.9.3 覆蓋升級後的啟動和日誌隱私。未量測實機長時間待機耗電。

### Compatibility

- 最低支援 Android 7.0（API 24）。v1.9.3 正式版可直接覆蓋升級，無須重新設定 DNS 或封鎖規則。本版沿用原有內建封鎖清單。

## 1.9.3

### Fixed

- 停止 VPN 防護時清除 DNS 回應與封鎖判斷快取，避免重新啟動後沿用上一次連線的結果。
- 修正快速停止或重啟 VPN 時，TCP DNS 轉送程序可能無法正常結束的問題。
- 正式版記錄例外時只保留錯誤類型，降低查詢網域或解析器位址出現在 Android 系統日誌的風險。

### Changed

- DoH 回應驗證與快取共用解析結果，減少重複處理。TCP DNS 改為分段寫入，減少封包複製。
- 使用明文 DNS 時，在同一個 VPN 工作階段與網路內短暫重用連線。切換網路或停止防護時清除閒置連線。
- 更新 AndroidX Core 與 Activity，最低支援版本維持 Android 7.0（API 24）。

## 1.9.2

### Fixed

- 同時新增自訂 DNS 解析器時，在同一筆資料庫交易中檢查與寫入，避免同名或主要 IP 位址相同的設定重複儲存。同一個 IPv6 位址的不同寫法也會視為重複。
- 修正部分 DoH 請求失敗時重複計次的問題，避免過早暫停使用該端點。
- 儲存網域規則後隨即關閉防護時，延遲送達的規則重載請求不再讓 VPN 服務保持啟動狀態。
- 重新載入「排除 App」清單時，立即清除上次載入失敗的訊息。
- 套用 VPN 排除名單時，Android 系統日誌只記錄失敗數量，不再寫入 App 套件名稱。個別項目套用失敗時，仍會繼續處理其餘項目。

### Changed

- 含底線的 DNS 服務名稱（例如 `_sip._tcp.example.com`）會套用上層網域的「包含子網域」規則。「運作記錄 → 網域判斷」會顯示這類名稱的封鎖或自訂允許結果，並隱藏無法儲存精確規則的「一鍵允許」按鈕。
- 新增解析器和處理設定備份時，共用名稱與 IP 位址索引。匯入時若名稱與主要 IP 分別符合不同的現有設定，仍按原本順序以第一筆相符的設定判斷衝突。
- DNS 回覆驗證和快取共用解析結果。快取命中時，在回傳給用戶端的同一份副本上更新交易 ID 和剩餘 TTL，不改寫快取原本的內容。
- 內建封鎖清單比對 ASCII 網域時，直接從查詢名稱計算上層網域的雜湊值，減少字串複製。自訂規則與公用尾碼索引命中時，仍會逐字核對名稱。
- VPN 虛擬網路介面（TUN）改用獨立執行緒讀取封包，避免等待封包時占用啟動 DNS 查詢的工作執行緒。
- 將封包處理、規則載入、網路狀態監聽和前景通知從 VPN 主服務拆開，集中處理啟動失敗或取消時的資源釋放。
- CI 將 Android 14 裝置測試分組並行執行，並用同一份 Release APK 檢查封裝資產、日誌隱私與簽章。

### Verification

- [升級驗證（#120）](https://github.com/XiangWang2000/dns-shield/pull/120)：在 Android 7.0 和 15 模擬器上，以相同簽章的正式 APK 從 v1.9.1 原地升級，確認設定保留與 VPN 啟停。DNS 封鎖、放行和本機封鎖清單則另在 Android 15 驗證。
- [VPN tunnel 效能量測](docs/benchmarks.md#vpn-tunnel-端到端延遲的固定基準)：開發期間以 Android 15 模擬器搭配本機 UDP 上游，六輪測試的快取未命中延遲 P50 中位數從固定基準的 2.79 ms 降至 1.61 ms。部分尾端延遲和 CPU 指標未同步改善，不能據此推算實網速度或手機耗電。

## 1.9.1

### Fixed

- VPN 使用新的虛擬 IPv4 位址，避開常見的 `10.x` 區網衝突。Android 7.0 等舊版系統在可確認實際底層網路時，也會檢查防護啟動後出現的衝突。
- 匯入本機封鎖清單時會略過 Adblock 顯示規則與例外規則，避免把整個網域誤封。

### Changed

- 本機清單的匯入畫面會說明支援的 hosts 格式和略過原因。清單管理與設定備份畫面都會提醒保留來源檔，以便日後重新匯入。
- Kotlin 資料模型與服務內部的明文備援預設為關閉。既有解析器的選項會從原設定讀取。
- CI 新增 Android 7.0 的資料庫測試，並在 API 34 驗證本機清單匯入與運行中的清單更新。

## 1.9.0

### Added

- 可在「網域規則」匯入本機 TXT 或 hosts 封鎖清單。預覽會顯示可用容量，讀取時可取消。匯入、停用與移除會套用到執行中的 VPN。

### Fixed

- 偵測 VPN 的虛擬 IPv4 位址與目前網路衝突，並提示切換網路。

### Changed

- 主分支推送會依改動範圍獨立執行 CI 驗證，CI 也會核對指定的裝置測試類別。

## 1.8.1 - 2026-12-04

### Changed

- 更新 Compose BOM 至 2026.12.00、Kotlin Compose 外掛至 2.5.0、Android Gradle Plugin 至 9.5.3，以及 AndroidX Lifecycle 至 2.11.1。

### Fixed

- 解析器錯誤提示改為固定顯示在主畫面上方，捲動內容時仍可查看並關閉。
- 修正內建封鎖清單的合併與去重，封鎖網域由 247,497 筆增加至 247,555 筆。

## 1.8.0 - 2026-12-02

### Added

- 可在「防護」頁匯出和匯入網域規則、自訂解析器及排除 App。匯入前會預覽新增與略過的項目數，與現有設定衝突時會保留原設定。

### Fixed

- Release 的 DoH 失敗日誌保留錯誤類型或 HTTP 狀態，移除解析器主機名稱。

## 1.7.0 - 2026-12-01

### Added

- 可從 App 或 Android 快速設定暫停攔截 5 分鐘。暫停時 VPN 維持連線，仍使用選定的解析器，也可立即恢復攔截。
- 新增英文介面，依 Android 語系顯示英文或繁中。
- 進階連線診斷可查看最近一次上游回報的 DNSSEC AD 位元和傳輸方式。DNSSEC 驗證取決於所選解析器。

### Changed

- 主畫面預設收起解析器清單，並簡化連線狀態的用語。遇到查詢失敗時，可直接開啟連線診斷。畫面也說明統計數字保存到 App 程序結束為止。
- README 提供英文、繁中、畫面截圖及疑難排解指南。

### Fixed

- 切換 Android 語系時，已顯示的 App 更新提示會跟著切換語言。

## 1.6.2 - 2026-11-30

### Fixed

- 縮短 Wi-Fi 重連後系統 DNS 的等候時間，並避免同一個網路補上 IPv6 時中斷已開始的 DNS 查詢。

## 1.6.1 - 2026-11-27

### Changed

- 全新安裝的內建 DoH 解析器與新增的自訂解析器預設關閉未加密備援。升級會沿用已儲存的設定。

### Fixed

- 修正封鎖規則的網域比對，避免合法網域因含有相同片段而被誤擋。
- 支援較大的 TCP DNS 查詢，保留 SIG(0) 簽章回應的完整內容，並將查詢大小納入 DNS 快取容量。
- 防護啟用且系統確認未開啟「永久連線的 VPN」時，會顯示設定提醒。
- 等待 Android 確認安裝更新時若程序中斷，重開 App 後可重新檢查更新。

## 1.6.0 - 2026-11-26

### Added

- 右上角新增「App 更新」，可手動檢查及下載 GitHub 正式版，並由 Android 確認安裝。可選擇開啟回到 App 時的自動檢查，預設關閉。

### Changed

- 正式版啟用 R8 程式碼與資源縮減。相較於 v1.5.0 的 17.62 MB，v1.6.0 APK 為 5.72 MB，下載大小減少 67.6%。
- 上游傳輸狀態改為結構化狀態，畫面文字與顏色不再依字串內容判斷。
- App 例外清單改用 MAIN／LAUNCHER 套件可見性查詢，移除 `QUERY_ALL_PACKAGES`；同時封鎖明文 HTTP 連線。
- 連線診斷只顯示成功率、延遲與快取摘要，其餘統計改為展開顯示；App 圖示改用 Compose painter，減少清單內 View interop。

### Fixed

- 精簡 DNS 日誌格式化。在 ASUS Android 10 的 ART 元件微基準中，與 v1.5.0 比較，單次交易 ID 格式化耗時中位數由 13.61 µs 降至 0.245 µs（減少 98.2%），時間戳記則由 18.39 µs 降至 1.64 µs（減少 91.1%）。每個版本各量測三個程序、共 21 批。日誌時間也會跟著手機語系和時區更新。量測範圍見 [微基準說明](docs/benchmarks.md)。
- Release 版不再把查詢網域寫入 Logcat。
- Android 13 以上開啟防護前會請求通知權限；拒絕時仍會啟動 VPN，並在畫面提示可前往設定。
- 系統 VPN 授權結果較晚回來時，不會關閉已在運作的防護。
- 多筆 `isActive` 解析器時，改以固定順序選取第一筆。
- 移除未被 UI 使用、以網域字串推測的「節省流量」統計。

## 1.5.0 - 2026-11-11

### Added

- 支援送往本機虛擬 IPv4／IPv6 DNS 位址的 UDP／TCP 53 查詢，主要／備援解析器與 DoH bootstrap 支援 IPv4、IPv6 位址。
- 新增可選的「系統 DNS」解析器（Android 10 以上），跟隨目前網路的 Android 系統解析器；DNS 加密由 Android「私人 DNS」設定管理。
- 支援客戶端 EDNS UDP payload size，回應上限依 EDNS 宣告與 VPN MTU 計算；符合條件的系統 DNS 查詢遇到特定 Android resolver 錯誤或無效回應時，會以 4,096 bytes 的 EDNS payload 重試。

### Changed

- 合併 1Hosts Lite 與 AdGuard DNS Filter 的簡單網域規則，隨 APK 提供 247,497 筆封鎖規則。發行版附清單來源、授權及重建工具。
- 更新 Public Suffix List，辨識新增或調整的共享網域邊界。
- 手動新增網域規則若會覆蓋相同範圍的允許或封鎖規則，會先顯示原規則並要求確認。

### Fixed

- 系統 DNS 在開機或底層網路尚未選定時，讓未送出的查詢在原本的逾時預算內等待可用網路。
- 重新進入排除 App 頁面會刷新清單。排除設定仍待套用時，重啟失敗會保留提示。
- DoH 錯誤診斷只記錄主機名稱、HTTP 狀態或例外類型，避免把完整自訂網址寫入 Logcat。

### Known limits

- 一般外部 DNS、App 自行使用的 DoH／DoT 與直接 IP 連線仍不在攔截範圍。在沒有 464XLAT 的 IPv6-only 網路，所選解析器須可經 IPv6 連線；App 不提供 DNS64 合成或 NAT64 閘道。
- 「系統 DNS」僅能在 Android 10 以上選用，且是否加密由 Android「私人 DNS」設定決定；DNS Shield 不會變更該系統設定。

## 1.4.0 - 2026-10-30

### Changed

- 重新整理控制中心、DNS 設定、App 例外、網域規則與運作記錄的版面、操作狀態及繁體中文說明。
- 同一個正規化網域合併為一筆記錄，更新最新時間、最新判斷與累計記錄次數；最多保留 100 個不同網域。
- 運作記錄可搜尋、依允許／封鎖結果篩選並複製完整網域，保留一鍵允許、目前規則提示與復原操作。
- 內建 1Hosts Lite 更新為 2026-09-03 來源，共 102,241 筆；固定來源 revision 與資產 SHA-256，名單仍隨 APK 更新。
- 分開顯示 VPN 防護與底層網路狀態，涵蓋確認中、等待網路、確認連線、需要登入與連線正常；未連網時不將 VPN 運作狀態混稱為連線成功。
- 區分已選 DNS 與服務實際套用的設定，相同的主要／備援 DoH 端點合併顯示；名單來源日期於摘要直接可見。
- 維護腳本集中至 tools/，保留根目錄 verify.ps1；技術文件合併並將歷史驗收移至 docs/archive/。
- 更新 Android 建置工具與依賴，使用 AGP 9.5.0 與 Gradle 9.6.0。

### Fixed

- App 例外清單載入失敗時提供重新載入，並避免重複啟動載入工作。
- 改善長網域、小螢幕與大字體下的操作版面，避免允許通知遮住記錄，並保留可見的復原按鈕。
- 「包含子網域」可由整列切換，無障礙節點一併提供標籤與開關狀態；儲存期間停用重複操作。

### Known limits

- 防護仍限於 IPv4 UDP／TCP 53；IPv6 DNS、App 自帶的 DoH／DoT 與直接 IP 連線不會被攔截。
- 實機網路恢復與模擬器 UI 驗證分別記錄；真正 captive portal、完整 API／廠牌矩陣及 TalkBack 語音朗讀尚未完成驗收。

## 1.3.0 - 2026-10-13

### Added

- APK 內建固定 commit、SHA-256 驗證的 1Hosts Lite `active.bin`，提供 102,972 筆廣告、追蹤與惡意網域規則。
- 加入來源下載、deterministic compilation、production artifact 驗證及 Android 實機 benchmark 流程；App 執行期間不會下載規則。
- 使用者可新增允許／封鎖網域規則、選擇是否包含子網域，並即時套用；日誌中的精確允許操作可短時間復原。
- 每組解析器可選「加密優先，允許 UDP/53 降級」或「僅加密」，並設定主要／備援 DoH 與 bootstrap IPv4。
- 支援用戶端 IPv4 TCP/53；明文模式收到截短的上游 UDP 回應時，可在原請求期限內改用 TCP/53。
- 顯示規則來源、驗證狀態及 DNS 傳輸診斷。

### Changed

- 背景成功明文查詢改為首次即時記錄、後續限流摘要；封鎖事件在背景只保留最新 100 筆，回到前景再發布並批次更新。
- 單次 UDP 主備查詢恢復共用接收緩衝；並行查詢仍各自持有緩衝，保留取消、期限與回應驗證。
- 切網等待改由狀態通知喚醒，移除 25 ms 輪詢並保留原查詢期限；背景受抑制成功日誌不再建立訊息 closure。

- 純 Markdown 文件變更改用文件與連結檢查；程式變更保留完整 CI，並加入 Upstream DNS／VPN lifecycle 隔離 App 與測試 APK 編譯。
- production blocklist 與 Public Suffix resolver 在同一個 VPN Service lifecycle 內只載入一次；已驗證排序狀態會供後續 policy reload 重用。
- 網路、解析器與規則變更時失效舊 DNS 狀態，防止舊回應寫入新快取或跨狀態送出；DoH client 可重用，並在設定／底層網路變更時重建。
- 限制進行中的不同查詢與合併等候數，超額回覆 SERVFAIL；回應快取採估算容量預算。
- 一般 IPv6 流量允許直接走底層網路；IPv6 DNS 封包仍不攔截。
- 用戶端查詢上限為 4,096 bytes，上游 TCP／DoH 完整回應上限為 65,535 bytes；用戶端 UDP 回應仍受 EDNS／MTU 限制。

### Fixed

- 後續解析器選取會同步已儲存的明文降級政策，即使資料列相同也能恢復一致；較新「僅加密」不被舊設定覆蓋。
- 政策提交不再等待 UDP／TCP 寫入；傳送與 TCP 清理依版本判定，保留立即「僅加密」及進行中寫入的安全邊界。

- DoH 故障冷卻依端點設定與解析器／網路 generation 隔離，避免備援互相影響或舊請求污染新狀態。
- 單次 DoH 嘗試保留主備及允許的明文降級時間，避免慢速回應耗盡總期限。
- DNS 設定操作失敗會顯示可恢復的提示，區分尚未儲存與已儲存但尚未同步；僅加密防護維持關閉明文。
- 修正 API 26 反覆 START／STOP 時，關閉 TUN 後 reader 仍可能阻塞的問題。
- 啟用／停用意圖以序列化 IO 保存；已驗證 STOP／撤銷完成後立即終止程序仍維持停用，系統背景政策限制仍適用。

### Validation and known limits

- 完整驗證與 Android 10 實機、API 26／35 模擬器的代表性回歸已通過，詳見 [共同驗收](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r09-common-validation.md)、[傳輸上限](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r08-transport-size-validation.md) 及 [API 26 STOP](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/api26-tun-stop-validation.md)。
- Android 15 實機完成三輪 Wi-Fi／LTE 雙向切換、舊回應防護、strict 切換前後防護與行動網路雙棧驗證，詳見 [R10 驗收](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r10-cellular-handoff-validation.md)。
- IPv6-only／NAT64、真正 captive portal、完整 API／廠牌矩陣及真正低記憶體回收、長時間耗電仍未完成，追蹤於 [#73](https://github.com/XiangWang2000/dns-shield/issues/73)。已測 ASUS Android 10 的背景恢復需電池豁免，DNS-only lockdown 不宣稱支援。
- 正式簽章 APK、API35 模擬器與 Android 10／15 實機原地升級及代表性功能驗收已完成。Android 15 三輪 Wi-Fi／行動數據雙向切換與 UI 啟停通過，範圍及限制詳見 [候選優化與實機驗收](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/release-1.3.0-optimization-validation.md)；首次審查及容量 SERVFAIL 原始證據見 [發版前審查](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/release-1.3.0-preflight.md)。

## 1.2.2 - 2026-08-21

### Changed

- 將 VPN TUN 介面改為阻塞讀取，避免閒置時持續輪詢；實機約 60 秒測試的 App CPU time 由 70.86 秒降至 0.09 秒。
- DoH 連續失敗時加入短暫退避與單一恢復探測，降低斷網期間重複 HTTPS 嘗試。
- 背景模式減少逐筆封鎖與傳輸錯誤日誌，並限制最終失敗紀錄頻率；5 個並行斷網 hostname 的失敗紀錄由 20 筆降至 3 筆。
- UDP primary／secondary fallback 共用單一查詢的 4 KiB 接收緩衝，將雙伺服器失敗路徑的該項配置減半。

### Validation

- 於 Android 10 實機、Private DNS 關閉條件下量測閒置、正常並行 DNS、DoH 故障、UDP fallback 與網路恢復。
- 完整 repository verification、signed release APK 建置、簽名驗證與實機升級測試均通過。

## 1.2.1 - 2026-08-13

### Changed

- 快取 DNS query key 的 hash，避免同一查詢在快取與 in-flight 去重流程中重複掃描 payload。
- DNS 回應封包改在單次 payload 複製時寫入 client transaction ID，移除 cache hit 與共用上游回應的中間複本。
- 內建網域比對改用無 `split` 的 label 掃描，並避免 service 與 matcher 重複正規化。
- DoH client 的同主機並行上限與 service 的 24-query throttle 對齊，並使用固定 bootstrap 位址避免 DoH hostname 解析遞迴回 VPN。

### Validation

- 新增 JVM 與 Android 實機配對 benchmark、DNS response packet 等價測試、query key 穩定性測試及 DoH bootstrap wiring 測試。
- 256 筆實機 TUN burst 測試驗證直接阻塞 reader 的 64-slot 限制器會使完成時間增加約 11%，因此該原型未納入正式版本。

## 1.1.0 - 2026-07-24

### Changed

- VPN DNS 熱路徑改由可單元測試的 `BuiltInDomainMatcher` 處理阻擋判斷，保留原有的決策快取、DNS 快取、in-flight 去重與上游解析流程。

### Added

- 本機離線 blocklist 編譯器、版本化 64-bit FNV-1a 二進位格式文件、fixture 與 Python 單元測試。

### Notes

- 離線 blocklist 產物尚未載入 App，不會改變目前 APK 的攔截範圍。
