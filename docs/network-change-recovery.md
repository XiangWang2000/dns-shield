# 底層網路狀態與恢復

DNS Shield 被動觀察 Android 網路 callback，不使用 `requestNetwork` 要求或維持額外網路。候選網路可用，不等於系統已選它作為 VPN 底層路徑。

## 現行行為

- `UnderlyingNetworkStateReducer` 區分候選網路與選用路徑。已知選用路徑未變時，其他候選網路的變動不會觸發 DNS 狀態失效。
- 選用路徑或能力改變時，以 network generation 保護快取、等待中的查詢與 DoH 狀態；尚未提交的舊回應不得沿用新狀態。
- 無法唯一辨識底層路徑時回報 `UNKNOWN`，不把「尚未確認」當作已離線或已連線。實際候選網路改變仍保守處理 DNS 狀態失效。
- callback 註冊 token 與 generation 限制舊 callback／debounce 工作；延後工作讀取最新 snapshot。
- 系統 DNS 模式明確觀察到新的已驗證選用路徑時，可略過固定防抖等待以提早恢復查詢；仍先清理舊 generation 的 DNS 狀態。
- 已驗證的選用網路若在現有 IPv4 路徑上補齊 IPv6，且 IPv4 DNS 與私人 DNS 設定未變，系統 DNS 保留已開始的查詢。位址或路由被移除，或解析與加密設定改變時，仍依 generation 隔離舊查詢。
- 網路變化保留使用者的解析器與加密模式設定。VPN 生命週期與底層網路狀態分開；網路恢復後繼續處理 DNS。

## 畫面狀態

服務透過唯讀 `underlyingNetworkConnectivityFlow` 發布 reducer 狀態，ViewModel 將它接入畫面。防護為 `RUNNING` 時使用下列標籤；啟動、停止或關閉狀態仍以 VPN 生命週期為準。

| 網路狀態 | 畫面標籤 |
| --- | --- |
| `UNKNOWN` | 確認網路中 |
| `OFFLINE` | 等待網路 |
| `CONNECTING` | 確認網路連線中 |
| `CAPTIVE_PORTAL` | 網路需要登入 |
| `ONLINE` | DNS 防護中 |

較舊 Android 的 VPN callback 可能只提供 transport，無法唯一關聯底層 `Network`；多個相同 transport 的候選網路也會造成歧義。因此關閉 Wi-Fi 不一定能由服務證明 `OFFLINE`，也可能是 `UNKNOWN`。

## 驗證方式與界線

日常建置／回歸使用根目錄的 `verify.ps1`，各 scope 見[開發指南](development.md)。它不會切換實機網路。

`WifiAndAirplaneRecoveryInstrumentedTest` 的 Wi-Fi 測試先等待初始 callback，確認沒有其他非 VPN 底層網路，再驗證：

1. 已為 `ONLINE` 的防護在關閉 Wi-Fi 後產生新的 unavailable 紀錄，服務與 ViewModel 都離開 `ONLINE`，VPN 維持 `RUNNING`。
2. Wi-Fi 恢復後回到 `ONLINE`。等最後一次連線屬性變更滿一秒，再經實際 TUN 發出單次查詢，驗證成功回應與原查詢相符。
3. 先離線啟動防護，再開 Wi-Fi 時，同樣能恢復 DNS。

VPN network recovery 的回環測試伺服器使用連接埠 15353，對外的 Wi-Fi 恢復測試則走一般 DNS 連接埠 53。Android 可能先回報連線驗證成功，才補上位址與路由。這段期間服務仍會隔離舊網路世代的回應。恢復測試檢查的是連線穩定後的解析能力，切換中的查詢仍可能失敗。VPN tunnel 的延遲回應案例另行檢查舊答案不會送到用戶端或寫入新世代快取。

Upstream DNS 的本機上游測試在 API 24／25 會先確認預設網路是 VPN，再等一秒讓啟動回呼完成。這些版本可能只回報 VPN，底層網路維持 `UNKNOWN`。API 26 以上仍要求 `ONLINE`。這項差異只適用於回環測試，不改變正式版的連線判定。

這些案例不代表已完成所有 Android／廠牌、行動數據交接、真實 captive portal、IPv6-only／NAT64 或長時間耗電驗證。畫面注入狀態的測試，也不等同於實際特殊網路測試。

歷次環境、量測、失敗原因與當時待驗項目保存在[網路恢復歷史紀錄](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/network-change-recovery.md)；整體驗收證據由[文件索引](README.md)連入。
