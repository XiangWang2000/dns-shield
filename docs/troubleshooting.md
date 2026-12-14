# Troubleshooting

[繁體中文](troubleshooting.zh-TW.md) · [README](../README.md)

First check whether the problem affects one app, every app, or only one Wi-Fi network. Traditional Chinese labels appear in parentheses.

## One app or site will not connect

1. On **Protection** (防護), tap **Pause blocking for 5 minutes** (暫停攔截 5 分鐘). Retry the same action, then tap **Resume blocking now** (立即恢復攔截). The VPN and selected resolver stay active, but DNS Shield temporarily allows domains it would normally block.
2. If pausing helped, reproduce the problem with blocking on. Open **Activity log → Domain decisions** (運作記錄 → 網域判斷) and filter for **Blocked** (已封鎖). Look for a domain the app needs and check why it was blocked.
3. For **Your rule** (使用者規則), check the rule in **Domain rules** (網域規則). If the scope is too broad, replace it with a narrower rule. To allow just one confirmed hostname, tap **Allow domain** (一鍵允許) where available and test again.
4. **No Allow domain button?** Service names containing underscores, such as `_sip._tcp.example.com`, cannot be saved as exact rules. Check whether a parent rule for `example.com` has **Include subdomains** (包含子網域) enabled. Allowing the whole parent can affect unrelated apps and sites.
5. **No matching event?** The log shows only blocked queries and matches for your own allow rules. It keeps the latest decision per domain for up to 100 domains, until the app process ends. An app can use its own encrypted DNS, connect directly to an IP address, or encounter an unrelated error.
6. If a narrow rule does not help, use **Excluded apps** (排除 App) as a last resort. An excluded app bypasses the VPN for all its traffic. If protection is running, tap **Restart now** (重啟套用) after adding or removing the exclusion. Remove temporary exclusions after testing.

## DNS lookups fail in every app

1. On the **Protection** (防護) tab, check the protection and network status. **Network sign-in required** (網路需要登入) means the Wi-Fi or network needs sign-in. If protection is off or failed, open **Activity log** (運作記錄) and select **Technical logs** (技術記錄) for recent errors.
2. If the app reports a virtual IPv4 or IPv6 address conflict, switch networks and turn protection on again. Changing the resolver alone does not change the VPN’s virtual addresses.
3. Open **Connection diagnostics** (連線診斷) and check the latest resolver status and failed-query count. Select another resolver and try again. On Android 10 or newer, **System DNS** (系統 DNS) follows the connected network's DNS. Android's **Private DNS** (私人 DNS) setting controls its encryption.
4. If a third-party or custom resolver is configured for encrypted DNS only, the network may be blocking its secure DNS connection. Check **Technical logs** (技術記錄) and try another resolver. The **Allow unencrypted fallback** (允許未加密備援) option sends DNS over unencrypted UDP or TCP when the secure connection fails. Enable it only if you accept that privacy trade-off and trust the network.

## Public Wi-Fi is not working

1. Connect to the Wi-Fi network and complete its sign-in or terms page using Android's network sign-in notification or Wi-Fi settings.
2. Return to DNS Shield and check that **Network sign-in required** (網路需要登入) has cleared. Then try the affected app again.
3. If the sign-in page does not open, use Android settings to reopen the connected Wi-Fi network's sign-in page. A Wi-Fi sign-in requirement can prevent the selected resolver from reaching the internet.

## Another VPN, parental controls, or a managed network may conflict

Android allows one active VPN service per user or profile. Starting another VPN can disconnect DNS Shield, and starting DNS Shield can disconnect the other VPN. Check whether another VPN or filtering app is active, then test one approved VPN at a time. Router or family filtering, Android's **Private DNS** (私人 DNS), and a work or school DNS policy may also change DNS answers or prevent a resolver connection. [Android VPN documentation](https://developer.android.com/develop/connectivity/vpn#vpn-service)

On a work-managed or parental-control device, ask its administrator or guardian before changing VPN, DNS, filtering, or device-management settings. Follow the rules that apply to the device.

## Protection does not return after a reboot

Open Android **Settings** (設定), search for **VPN**, select DNS Shield's settings, and turn on **Always-on VPN** (永久連線的 VPN). After rebooting, unlock the phone and check the protection status. If the setting is managed or unavailable, contact the device administrator. Device battery restrictions may also affect background startup.

Keep **Block connections without VPN** off for DNS Shield. That setting can block network access while the VPN is unavailable.

## Reporting a problem

Include the DNS Shield version, Android version and device model, network type, selected resolver and encryption mode, whether one app or all apps are affected, and the protection and network status shown in the app. Add the latest relevant error from **Technical logs** (技術記錄). Domain logs can reveal the services you use, so remove private hostnames, addresses, and app identifiers before sharing screenshots or logs.
