# IPv6 直通與 DNS64／NAT64 驗證

## 一次驗證三種受控網路

在 Windows 或 Linux x86_64 的專案根目錄執行。這個流程需要可上網的 IPv4 連線，不要求主機有公網 IPv6。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify.ps1 -Scope IPv6Lab
```

Linux 使用 `pwsh -NoProfile -File ./verify.ps1 -Scope IPv6Lab`。先確認下列條件。

- `adb` 在 PATH 內，且同一份 Android SDK 已安裝 Emulator、[專案指定的 NDK](../app/build.gradle.kts) 和 `system-images;android-35;default;x86_64`。使用支援 `adb root` 的 AOSP 映像並啟用硬體加速。
- 本機連接埠 5037、5588、5589 未占用。若已有 ADB 伺服器或模擬器使用這些連接埠，工具會停止，避免中斷其他裝置工作。
- 網路允許 Android 連線驗證、向 8.8.8.8 查詢 DNS，並以 HTTPS 連到 dns.google。測試閘道會送出模擬器的系統 DNS 查詢。請勿在限制外部 DNS 的網路執行。

[執行器](../tools/ipv6lab/run.py) 建置測試閘道，從 SDK 映像建立暫時的唯讀 AVD。它只對這台 AVD 使用 root 及授予隔離套件 VPN 權限。[網路腳本](../tools/ipv6lab/network.sh) 在模擬器內建立獨立的 Linux 網路命名空間，依序設定雙棧、IPv6-only 不含 464XLAT、IPv6-only 含 464XLAT。每組都執行 DNS64 備援和嚴格 DoH 備援兩項測試。一般的 Full、Tools 及 CI 會測試工具邏輯，只有指定 IPv6Lab 才會建立這個網路。

各次報告放在 `build/ipv6lab/<執行識別碼>/`。[證據檢查](../tools/ipv6lab/check_evidence.py) 會比對 Android 網路狀態、主要 DNS 與 DoH 端點拒絕連線、備援回應、原生 IPv6 和 NAT64 流量。缺少紀錄、跳過案例或 Android 未啟動預期的 CLAT 都會讓驗證失敗。若需複查，可用 `python tools/ipv6lab/check_evidence.py <報告目錄>`。報告含模擬器位址與路由，分享前請檢查。

Android 15 的「私人 DNS」預設會嘗試連線到虛擬 DNS 的 853 埠。工具會列出閘道觀察到的空 SYN 數量，逐一比對兩份紀錄的來源位址、來源埠及封包數。只有單向、沒有負載的 SYN 可通過。收到回應、送出其他 853 流量、缺少對應旗標或送往虛擬 DNS 的 53 埠封包抵達閘道時，驗證都會失敗。先前只記錄封包長度的 853 紀錄不足以判定，需重新執行。

這六個情境用來驗證受控網路的行為。原生公網雙棧、電信商和實機驗證需另行執行。

## 指定裝置與網路

[測試腳本](../tools/test-ipv6-pass-through.ps1) 在指定裝置上安裝隔離套件 `io.github.xiangwang2000.dnsshield.ipv6passthroughtest` 及其測試 APK。測試會啟停系統 VPN，可能取代正在運作的 VPN，請使用專用裝置。

從專案根目錄執行。若已完成 Full 驗證，可省略第一行。將序號換成 `adb devices` 列出的目標。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify.ps1 -Scope Isolated -Variants ipv6-pass-through
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\test-ipv6-pass-through.ps1 -Serial emulator-5588 -Profile PublicIPv4 -GrantVpn
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\test-ipv6-pass-through.ps1 -Serial emulator-5588 -Profile PublicDualStack -GrantVpn
```

`-GrantVpn` 僅限專用模擬器。實機請省略，先安裝隔離 APK，手動啟用防護並同意 VPN，再停止防護。確認系統將底層網路判為可上網，且隔離 App 設定的上游解析器可用。

### 公網測試

兩個模式各跑一項。測試在 VPN 關閉、啟用、再次關閉時檢查 TCP 443 與 UDP 53，並在啟用時透過虛擬 IPv4 DNS 查詢 example.com 的 AAAA 記錄。只接受問題相符、封包完整且答案區含該名稱直接 IN AAAA 記錄的回應。若上游僅回傳別名或將位址放在別名下，這項固定網域探測不算通過。

| 模式 | 公網目標 | 驗證範圍 |
| --- | --- | --- |
| PublicIPv4 | 1.1.1.1 | IPv4 對照組，不檢查裝置是否也有 IPv6 |
| PublicDualStack | 1.1.1.1 和 2606:4700:4700::1111 | IPv4、IPv6 都必須可達 |

若網路禁止直連公網 DNS，這些探測會失敗。請檢查 VPN 啟用前的連線結果，勿據此宣稱 VPN 直通成功或失敗。

### 自備受控網路

另兩項測試檢查 IPv6 備援 DNS 與嚴格 DoH，使用同一組參數。一般模擬器 NAT 無法提供完整條件。依實際網路選擇一個模式，每個模式的結論只適用於該網路。

- LabIPv6Only 需要 IPv6 預設路由，所有可上網的底層網路都不得有 IPv4 位址，允許 464XLAT。
- LabIPv6OnlyNoClat 另要求沒有運作中的非回送 IPv4 介面，且無法直連 192.0.2.80 的 TCP 18080。
- LabDualStack 要求同一底層網路有 IPv4 和 IPv6，且可以直連該 IPv4 測試服務。

主解析器位址須與備援 DNS 和 DoH 連線位址都不同。測試前請在實驗網路確認主解析器無法透過 UDP／TCP 53 及 HTTPS 443 回應，並用閘道或伺服器紀錄核對實際連往備援位址的流量。測試會檢查 DNS 回應、網路連通性及嚴格模式的傳輸協定，無法單靠這些結果證明主解析器失效或已切換至指定備援。缺少外部證據時，請將備援切換列為未驗證。

設定下列四個環境變數為實驗網路實際的 IPv6 位址，不含方括號或介面名稱。

| 環境變數 | 實驗網路要求 |
| --- | --- |
| LAB_DNS_V6 | 備援 DNS64 解析器，為 ipv4-only.dns-shield.test 提供 A 記錄 192.0.2.80 和合成的 AAAA。該 IPv6 位址的 HTTP 18081 須回傳 DNS_SHIELD_NATIVE_IPV6_OK。 |
| LAB_UNAVAILABLE_V6 | 無法提供 DNS 及 DoH 的主要解析器，用來觸發備援。 |
| LAB_DOH_BOOTSTRAP_V6 | 可經實驗網路連到 dns.google 的 IPv6 位址，須通過 HTTPS 主機名稱與憑證驗證。 |
| LAB_SYNTHESIZED_V6 | 上述 AAAA 的預期值。透過 NAT64 連到的 IPv4 HTTP 18080 須回傳 DNS_SHIELD_NAT64_IPV4_OK。 |

```powershell
.\tools\test-ipv6-pass-through.ps1 -Serial emulator-5588 -Profile LabIPv6Only -GrantVpn `
    -DnsV6 $env:LAB_DNS_V6 -UnavailableV6 $env:LAB_UNAVAILABLE_V6 `
    -DohBootstrapV6 $env:LAB_DOH_BOOTSTRAP_V6 -SynthesizedV6 $env:LAB_SYNTHESIZED_V6
```

各模式會覆寫 `app/build/outputs/androidTest-results/connected/ipv6PassThroughTest/` 下的同名文字報告。腳本會檢查本次執行的回傳碼、完成筆數及結尾，跳過、缺少結果或測試失敗都不算通過。若缺少網路條件，請記為未驗證，勿沿用舊報告。受控網路報告可能含本機位址和路由，分享前請先檢查。
