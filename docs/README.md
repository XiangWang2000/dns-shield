# 文件索引

功能與安裝見 [繁體中文 README](README.zh-TW.md)或 [English README](../README.md)。版本異動見 [CHANGELOG](../CHANGELOG.md)，資料處理與授權見[隱私說明](../PRIVACY.md)和[第三方聲明](../THIRD_PARTY_NOTICES.md)。

## 目前維護的文件

| 要做的事 | 入口 |
| --- | --- |
| 依症狀處理連線問題 | [疑難排解](troubleshooting.zh-TW.md) · [Troubleshooting](troubleshooting.md) |
| 建置、驗證、程式結構與簽章 | [開發指南](development.md) |
| 查封鎖／允許順序、規則與降級策略 | [Blocking policy](blocking-policy.md) |
| 更新或重建 APK 防護清單 | [Blocklist 格式與來源](blocklist-format.md) |
| 維護 Public Suffix 來源、格式與 APK 資產 | [Public Suffix](public-suffix.md) |
| 了解網路狀態與斷網恢復 | [網路恢復](network-change-recovery.md) |
| 重跑效能量測及解讀結果 | [Benchmarks](benchmarks.md) |

## 歷史驗證

[歷史報告原文](https://github.com/XiangWang2000/dns-shield/tree/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive)固定連到 v1.9.3 保存的版本。每份報告只涵蓋當時的程式、裝置與測試條件。現行指令請查上方的開發指南及效能量測文件。

| 主題 | 歷史報告 |
| --- | --- |
| VPN 生命週期 | [隧道停止](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/api26-tun-stop-validation.md) · [故障復原](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d04-fault-validation.md) · [通道回歸](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d14-device-validation.md) · [Always-on 與程序重建](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d15-device-acceptance.md) |
| 網路與相容性 | [雙棧](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d03-dualstack-validation.md) · [網路復原](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/network-change-recovery.md) · [行動網路切換](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r10-cellular-handoff-validation.md) · [入口登入與重開機](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/issue-73-controlled-validation.md) |
| DNS 傳輸 | [上游測試隔離](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d08-device-acceptance.md) · [TCP 與大型回覆](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d10-device-acceptance.md) · [TCP 取消](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r01-tcp-session-validation.md) · [DoH](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r03-r06-doh-validation.md) · [傳輸上限](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r08-transport-size-validation.md) |
| 規則與解析器 | [使用者規則](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r02-user-rule-validation.md) · [指令順序](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r04-resolver-command-validation.md) · [解析器修正](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r11-r14-resolver-validation.md) · [政策同步](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r15-r16-policy-convergence-validation.md) |
| 效能 | [Android 基準](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/android-benchmarks.md) · [DNS 回應解析](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/issue98-r20-response-parse-evaluation.md) · [負載測試](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d05-admission-android-load.md) · [背景工作](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r17-r19-background-work-validation.md) · [CI 快取](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/ci-cache-validation.md) |
| 測試與診斷 | [診斷](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d06-device-acceptance.md) · [執行環境](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d11-runtime-validation.md) · [共同驗收](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/r09-common-validation.md) · [已退役的 D07](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d07-device-acceptance.md) · [已退役的 D12](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/d12-device-acceptance.md) |
| 舊版發行 | [1.2 驗證](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/release-1.2-validation.md) · [1.3.0 最佳化](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/release-1.3.0-optimization-validation.md) · [1.3.0 發版前審查](https://github.com/XiangWang2000/dns-shield/blob/e62659985cecde1ad55913ecfdc7b68fee916dd9/docs/archive/release-1.3.0-preflight.md) |

解讀舊數據時請留意三項限制。

- 入口登入與重開機分別在 API 35、26 模擬器驗證。當時的 ASUS 實機只確認能連到測試服務，沒有完成入口登入。
- 行動網路切換有 Android 15 實機紀錄，涵蓋指定的 Wi-Fi 和 LTE 環境。其他廠牌、電信商及網路環境仍需個別驗證。
- JVM 元件量測無法推算手機續航。實機待機耗電仍需同機、同條件的長時間對照。

本機 Git 有 v1.9.3 標籤時，可用 `git ls-tree --name-only v1.9.3:docs/archive` 列出檔名。例如，用 `git show v1.9.3:docs/archive/android-benchmarks.md` 讀取 Android 量測紀錄。報告中提到的本機擷取檔未納入版本控制。
