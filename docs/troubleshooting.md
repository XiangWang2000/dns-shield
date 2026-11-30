# Troubleshooting

[繁體中文](troubleshooting.zh-TW.md) · [README](../README.md)

First check whether the problem affects one app, every app, or only one Wi-Fi network. English labels match builds with English localization. Version v1.6.2 uses a Traditional Chinese interface. The labels in parentheses help locate the corresponding controls.

## One app or site will not connect

1. First compare behavior with DNS Shield filtering active and briefly inactive. If your installed version has **Pause blocking for 5 minutes** (暫停攔截 5 分鐘), tap it, retry the same action in the app, then tap **Resume blocking now** (立即恢復攔截). On v1.6.2, use **Turn off protection** (關閉防護), retry the same action promptly, then tap **Turn on protection** (開啟防護). DNS Shield may allow domains it normally blocks during this comparison. If the app works only while filtering is paused or off, continue with the domain-log steps below.
2. While the problem is happening with protection active, open **Activity log** (運作記錄), select **Domain decisions** (網域判斷), filter for **Blocked** (已封鎖), and look for a hostname related to the affected app. Reopen the affected app if needed to produce a recent event.
3. If you confirm the app needs the blocked hostname, use **Allow domain** (一鍵允許) where available to add an allow rule for that exact hostname. Follow the on-screen prompt and test the app again. Allow only the hostnames the affected app needs. A shared CDN or parent domain can also serve other apps and sites.
4. If the hostname was blocked by a **Your rule** (使用者規則), open **Domain rules** (網域規則) and find the rule. Check its domain and whether it includes subdomains. Delete the rule if it is too broad and add a narrower one if needed.
5. If there is no matching blocked event, the app may use its own encrypted DNS, connect directly to an IP address, or have a problem outside DNS Shield's DNS filtering. The domain log lists blocked queries and matches for your allow rules. The log lasts until the app process ends.
6. Use **Excluded apps** (排除 App) only as a broader fallback when the DNS exception does not help. Find the app under **Excluded apps** (排除 App) and enable its exclusion. The excluded app uses the regular network path for all its traffic. In v1.6.2, when the app says the exclusion is saved and needs a restart (**排除名單已儲存，重啟防護後生效。**), tap **Restart now** (重啟套用). Remove the exclusion and tap **Restart now** again when finished if you do not want the app to keep bypassing the VPN.

## DNS lookups fail in every app

1. On the **Protection** (防護) tab, check the protection and network status. **Network sign-in required** (網路需要登入) means the Wi-Fi or network needs sign-in. If protection is off or failed, open **Activity log** (運作記錄) and select **Technical logs** (技術記錄) for recent errors.
2. Open **Connection diagnostics** (連線診斷) and check the latest resolver status and failed-query count. Select another resolver and try again. On Android 10 or newer, **System DNS** (系統 DNS) follows the connected network's DNS. Android's **Private DNS** (私人 DNS) setting controls its encryption.
3. If a third-party or custom resolver is configured for encrypted DNS only, the network may be blocking its secure DNS connection. Check **Technical logs** (技術記錄) and try another resolver. The **Allow unencrypted fallback** (允許未加密備援) option sends DNS over unencrypted UDP or TCP when the secure connection fails. Enable it only if you accept that privacy trade-off and trust the network.

## Public Wi-Fi is not working

1. Connect to the Wi-Fi network and complete its sign-in or terms page using Android's network sign-in notification or Wi-Fi settings.
2. Return to DNS Shield and check that **Network sign-in required** (網路需要登入) has cleared. Then try the affected app again.
3. If the sign-in page does not open, use Android settings to reopen the connected Wi-Fi network's sign-in page. A Wi-Fi sign-in requirement can prevent the selected resolver from reaching the internet.

## Another VPN, parental controls, or a managed network may conflict

Android allows one active VPN service per user or profile. Starting another VPN can disconnect DNS Shield, and starting DNS Shield can disconnect the other VPN. Check whether another VPN or filtering app is active, then test one approved VPN at a time. Router or family filtering, Android's **Private DNS** (私人 DNS), and a work or school DNS policy may also change DNS answers or prevent a resolver connection. [Android VPN documentation](https://developer.android.com/develop/connectivity/vpn#vpn-service)

On a work-managed or parental-control device, ask its administrator or guardian before changing VPN, DNS, filtering, or device-management settings. Follow the rules that apply to the device.

## Protection does not return after a reboot

Enable **Always-on VPN** (永久連線的 VPN) in Android's VPN settings for DNS Shield. Open Android **設定**, search for **VPN**, select DNS Shield's settings, and turn on **Always-on VPN** (永久連線的 VPN). After rebooting, unlock the phone and check the protection status. If the setting is managed or unavailable, contact the device administrator. Device battery restrictions may also affect background startup.

Keep **Block connections without VPN** off for DNS Shield. That setting can block network access while the VPN is unavailable.

## Reporting a problem

Include the DNS Shield version, Android version and device model, network type, selected resolver and encryption mode, whether one app or all apps are affected, and the protection and network status shown in the app. Add the latest relevant error from **Technical logs** (技術記錄). Domain logs can reveal the services you use, so remove private hostnames and addresses before sharing screenshots or logs.
