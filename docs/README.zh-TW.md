# DNS Shield

[English](../README.md) · 繁體中文

DNS Shield 在 Android 上透過 DNS 攔截常見的廣告、追蹤和惡意網域，你可以自訂規則與解析器。

[**下載 APK**](https://github.com/XiangWang2000/dns-shield/releases/latest/download/app-release.apk) · Android 7.0 以上 · 免 Root

<p>
  <a href="screenshots/v1.6.2/protection.png"><img src="screenshots/v1.6.2/protection.png" width="224" alt="防護已開啟的主畫面"></a>
  <a href="screenshots/v1.6.2/domain-rules.png"><img src="screenshots/v1.6.2/domain-rules.png" width="224" alt="網域規則畫面顯示範例封鎖規則"></a>
  <a href="screenshots/v1.6.2/activity-log.png"><img src="screenshots/v1.6.2/activity-log.png" width="224" alt="運作記錄顯示被封鎖的測試查詢與原因"></a>
</p>

**防護** · **網域規則** · **運作記錄**。畫面擷取自 Android 15 上的 [v1.6.2](https://github.com/XiangWang2000/dns-shield/releases/tag/v1.6.2)。v1.7.0 加入英文介面，會依 Android 語系顯示英文或繁中。

## 你可以決定

- **擋哪些網域。** APK 內附 1Hosts Lite 和 AdGuard DNS Filter 合併清單。你可以新增允許或封鎖規則，設定只比對指定網域或包含子網域。自訂規則留在裝置上，內建名單隨 APK 更新。
- **交給誰解析。** 可選 Google、Cloudflare、AdGuard、Quad9，或自訂解析器。自訂解析器可設定 DoH 端點，DNS 與 DoH bootstrap 位址都支援 IPv4 和 IPv6。Android 10 以上可選「系統 DNS」，跟著目前的網路和 Android 的「私人 DNS」設定。DNS Shield 會先套用本機規則，再把放行的查詢送給解析器。選擇「AdGuard (AdBlock)」也會使用 AdGuard 本身的過濾。
- **加密失敗怎麼辦。** 全新安裝的內建第三方解析器和新增的自訂解析器預設只用加密 DNS。若需要在加密查詢失敗時改用未加密 DNS，可開啟「允許未加密備援」。升級會沿用已儲存的設定。
- **App 例外與記錄。** 可排除指定 App。運作記錄可搜尋、篩選與複製完整網域，同一網域的查詢會合併顯示最近一次結果和累計次數。

## 安裝與更新

1. 從 [GitHub Releases](https://github.com/XiangWang2000/dns-shield/releases/latest) 下載並安裝 `app-release.apk`。
2. 開啟 DNS Shield，選擇解析器，再點「開啟防護」。
3. 同意 Android 的 VPN 連線要求，在 App 確認防護狀態。Android 13 以上會另外詢問通知權限。即使拒絕通知，防護仍可運作。

要在 App 內更新，從右上角開啟「App 更新」，再點「檢查更新」。有新版時，可選擇下載並在 Android 安裝畫面確認。Android 8 以上若詢問安裝來源，請允許 DNS Shield 安裝應用程式。「自動檢查更新」預設關閉，開啟後在進入或回到 App 時每 24 小時最多檢查一次。原地升級需使用相同簽名的 APK。

## 本機封鎖清單

到「網域規則」開啟「管理本機封鎖清單」，選擇 UTF-8 純網域清單或使用 0.0.0.0、127.0.0.1 的 hosts 檔。確認預覽後即可匯入，也能整份停用或移除。清單只比對檔案列出的完整名稱，手動允許規則仍然優先。每份檔案最多 4 MiB，所有已匯入清單合計最多 50,000 筆，停用的清單也計入。設定備份不包含本機封鎖清單。請保留來源檔，換機或重裝後再匯入。

## 設定備份

在「防護」頁開啟「設定備份」，可將網域規則、自訂解析器和排除 App 匯出成 JSON 檔，也可匯入備份。匯入前會顯示新增與略過的項目數，有衝突時保留現有設定。新增的解析器可在清單中選用。備份檔可能含私人解析器位址，請妥善保管。

## 疑難排解

從 v1.7.0 開始，可在 App 或快速設定暫停攔截 5 分鐘。暫停時，VPN 會維持連線。

如果開啟防護後某個 App 連不上、公共 Wi-Fi 需要登入、DNS 解析失敗，或重開機後防護沒有恢復，請看[疑難排解指南](troubleshooting.zh-TW.md)。

## 防護範圍與限制

- 本機 VPN 只過濾送往虛擬 IPv4／IPv6 DNS 位址的 UDP／TCP 53 查詢。App 直接使用其他 DNS 伺服器、自帶 DoH／DoT 或直接連線到 IP 位址時，可以略過這層過濾。廣告和正常內容若共用同一網域，會一起被放行或封鎖。
- 目前網路與 VPN 的虛擬 IPv4 位址衝突時，防護會停止或暫時無法啟動。請切換網路後再開啟防護。
- 在沒有 464XLAT 的 IPv6-only 網路，解析器須可經 IPv6 連線。需要 DNS64／NAT64 時，DNS64 由解析器提供，NAT64 由網路提供。
- 若要在重開機後恢復防護，請為 DNS Shield 開啟「永久連線的 VPN」，並保持「封鎖未經 VPN 的連線」關閉。部分手機的電池管理會影響防護恢復。

## 隱私

DNS Shield 在裝置上執行，沒有帳號、分析服務、廣告 SDK 或開發者後端。DNS 設定、網域規則與 App 排除名單留在裝置上。放行的查詢交給你選擇的 DNS 解析器，資料處理方式依該解析器的政策。DoH 使用 HTTPS。UDP／TCP 備援採未加密傳輸，DNSSEC 驗證取決於選用的解析器。從 v1.7.0 開始，可在進階連線診斷查看最近一次上游回報的 AD 位元與傳輸方式。查詢計數與最近的運作記錄保存在記憶體。詳見[隱私權說明](../PRIVACY.md)。

## 開發

開發環境、架構與指令見[開發指南](development.md)。規格、效能與歷史驗證見[文件索引](README.md)及[效能文件](benchmarks.md)。版本異動與第三方授權見[變更紀錄](../CHANGELOG.md)和[第三方聲明](../THIRD_PARTY_NOTICES.md)。

## 授權

Copyright 2026 XiangWang2000

DNS Shield 採用 [Apache License 2.0](../LICENSE)。
