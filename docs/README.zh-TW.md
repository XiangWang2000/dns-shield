# DNS Shield

[English](../README.md) · 繁體中文 · [貢獻指南](../CONTRIBUTING.md)

DNS Shield 透過 Android 的本機 VPN 攔截已知廣告、追蹤與惡意網域的 DNS 查詢。你可以選擇解析器並自訂規則，其他流量仍走原本的網路。

[**下載 APK**](https://github.com/XiangWang2000/dns-shield/releases/latest/download/app-release.apk) · [最新版說明](https://github.com/XiangWang2000/dns-shield/releases/latest) · Android 7.0 以上 · 免 Root

## 安裝與開啟防護

1. 從 [GitHub Releases](https://github.com/XiangWang2000/dns-shield/releases/latest) 下載並安裝 `app-release.apk`。
2. 初次安裝預設使用 Google DNS。想換成其他 DNS，請在「防護」頁點「更換解析器」。
3. 點「開啟防護」。Android 13 以上可能先詢問通知權限，即使拒絕通知，防護仍可運作。
4. 若 Android 詢問是否允許 VPN 連線，請同意。連上網際網路後，確認畫面顯示「DNS 防護中」。

Android 的每個使用者或工作設定檔同一時間只能啟用一個 VPN。開啟 DNS Shield 可能會中斷其他 VPN。

<p>
  <a href="screenshots/v1.6.2/protection.png"><img src="screenshots/v1.6.2/protection.png" width="224" alt="防護已開啟的主畫面"></a>
  <a href="screenshots/v1.6.2/domain-rules.png"><img src="screenshots/v1.6.2/domain-rules.png" width="224" alt="網域規則畫面顯示範例封鎖規則"></a>
  <a href="screenshots/v1.6.2/activity-log.png"><img src="screenshots/v1.6.2/activity-log.png" width="224" alt="運作記錄顯示被封鎖的測試查詢與原因"></a>
</p>

**防護** · **網域規則** · **運作記錄**。截圖來自 Android 15 上的 v1.6.2，與目前介面可能略有不同。App 支援繁體中文和英文。

## 設定過濾範圍

- **網域規則**：APK 內附 1Hosts Lite 和 AdGuard DNS Filter 的合併清單，隨 APK 更新。自訂允許與封鎖規則優先，可只比對指定網域，也可勾選「包含子網域」。同時符合多條規則時，以範圍最精確的為準。
- **排除 App**：選擇哪些 App 略過本機 VPN。防護運作中若變更排除名單，請點「重啟套用」讓變更生效。
- **運作記錄 → 網域判斷**：只列出遭封鎖或符合自訂允許規則的查詢，可搜尋、篩選與複製網域。相同網域合併顯示最新結果、時間與累計次數。記憶體最多保留 100 個網域，App 程序結束後清除。

> **從舊版升級時，請檢查國際化網域規則。** 舊版可能把 `straße.de` 存成 `strasse.de`。從 v1.9.5 起，這兩個網域會分開比對。若你原本要允許或封鎖 `straße.de`，請為這個網域新增規則，再確認是否要保留 `strasse.de`。升級不會自動改寫原有規則。

## 選擇解析器

在「防護」頁點「更換解析器」，可選 Google、Cloudflare、AdGuard、Quad9 或自訂解析器。DNS Shield 會先套用本機規則。若選擇「AdGuard (AdBlock)」，解析器本身也會過濾查詢。

- **系統 DNS**：Android 10 以上可選，跟隨目前的網路和 Android「私人 DNS」設定。
- **自訂解析器**：支援 DNS over HTTPS（DoH）端點，DNS 與 DoH bootstrap 位址都可使用 IPv4 或 IPv6。名稱與主要 IP 位址各自不能重複。同一個 IPv6 位址即使寫法不同，也視為相同。若要刪除使用中的自訂解析器，請先選擇其他解析器。
- **允許未加密備援**：開啟後，DoH 失敗時可改用未加密的 UDP 或 TCP 查詢。初次安裝時，內建第三方解析器預設關閉此選項。新增自訂解析器時也一樣。升級會沿用已儲存的設定。

## 本機封鎖清單

到「網域規則 → 管理本機封鎖清單」，選擇 UTF-8 純網域清單或使用 `0.0.0.0`、`127.0.0.1` 的 hosts 檔，確認預覽後再匯入。清單只封鎖檔案列出的完整網域。停用或移除清單時，不必重啟防護。

每份檔案最多 4 MiB，所有已匯入清單合計最多 50,000 筆，停用的清單也計入。**設定備份不包含本機封鎖清單。** 請保留來源檔，換機或重裝後再匯入。

## 更新與備份

- **App 更新 → 檢查更新**：從右上角開啟更新選單。有新版時，點「下載並安裝」，再到 Android 安裝畫面確認。Android 8 以上若詢問安裝來源，請允許 DNS Shield 安裝應用程式。更新時，APK 的簽章必須與已安裝的版本相同。
- **自動檢查更新**：預設關閉。開啟後，在進入或回到 App 時每 24 小時最多檢查一次。
- **防護 → 設定備份**：可將網域規則、自訂解析器和排除 App 匯出成 JSON 檔。匯入前會顯示新增與略過的項目數，有衝突時保留現有設定。備份檔可能含私人解析器位址，請妥善保管。

## 疑難排解

如果某個 App 無法連線，可點「暫停攔截 5 分鐘」再試一次。暫停時 VPN 維持連線，仍使用所選的解析器。測試後點「立即恢復攔截」。也可以從 Android 快速設定中的 DNS Shield 圖塊暫停或恢復攔截。

網域誤擋、DNS 解析失敗、公共 Wi-Fi 登入和重開機後防護未恢復的處理方式，請看[疑難排解指南](troubleshooting.zh-TW.md)。

## 防護範圍與限制

- 本機 VPN 只過濾送往虛擬 IPv4／IPv6 DNS 位址的 UDP／TCP 53 查詢。App 直接使用其他 DNS 伺服器、自帶 DoH／DoT 或直接連線到 IP 位址時，可以略過這層過濾。廣告和正常內容若共用同一網域，會一起被放行或封鎖。
- 偵測到目前網路與防護使用的虛擬 IPv4 或 IPv6 位址衝突時，防護會停止或無法啟動。請切換網路後再開啟防護。
- 在沒有 464XLAT 的 IPv6-only 網路，解析器須可經 IPv6 連線。需要 DNS64／NAT64 時，DNS64 由解析器提供，NAT64 由網路提供。
- 若要在重開機後恢復防護，請為 DNS Shield 開啟「永久連線的 VPN」，並保持「封鎖未經 VPN 的連線」關閉。部分手機的電池管理會影響防護恢復。

## 隱私

DNS Shield 在裝置上執行，沒有帳號、分析服務、廣告 SDK 或開發者後端。除非自行匯出，設定、規則與排除名單都留在裝置上。送往上游的查詢適用所選解析器的資料政策。DNS Shield 不在本機驗證 DNSSEC。展開「連線診斷」的進階資訊，可查看最近一次上游回報的 AD 位元與傳輸方式。查詢計數與最近的運作記錄保存在記憶體。詳見[隱私權說明](../PRIVACY.md)。

## 開發

[開發指南](development.md) · [文件索引](README.md) · [效能量測](benchmarks.md) · [變更紀錄](../CHANGELOG.md) · [第三方聲明](../THIRD_PARTY_NOTICES.md)

## 授權

Copyright 2026 XiangWang2000

DNS Shield 採用 [Apache License 2.0](../LICENSE)。
