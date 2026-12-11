# DNS Shield

English · [繁體中文](docs/README.zh-TW.md)

DNS Shield filters DNS on Android to block common ad, tracking, and malicious domains, with your choice of resolver and your own domain rules.

[**Download the APK**](https://github.com/XiangWang2000/dns-shield/releases/latest/download/app-release.apk) · Android 7.0 or later · No root required

<p>
  <a href="docs/screenshots/v1.6.2/protection.png"><img src="docs/screenshots/v1.6.2/protection.png" width="224" alt="Protection screen with DNS filtering enabled"></a>
  <a href="docs/screenshots/v1.6.2/domain-rules.png"><img src="docs/screenshots/v1.6.2/domain-rules.png" width="224" alt="Domain rules screen showing an example block rule"></a>
  <a href="docs/screenshots/v1.6.2/activity-log.png"><img src="docs/screenshots/v1.6.2/activity-log.png" width="224" alt="Activity log showing a blocked test lookup and its cause"></a>
</p>

Protection · Domain rules · Activity log. Screenshots show the Traditional Chinese interface in [v1.6.2](https://github.com/XiangWang2000/dns-shield/releases/tag/v1.6.2) on Android 15. Version 1.7.0 adds an English interface on English-language Android devices.

## What you can choose

- **Which domains to block.** The APK bundles a combined list from 1Hosts Lite and AdGuard DNS Filter. Add your own allow or block rules for a domain and choose whether to include its subdomains. Your rules stay on the device. The bundled list updates with the APK.
- **Which DNS resolver handles your queries.** Choose Google, Cloudflare, AdGuard, Quad9, or a custom resolver. Custom resolvers support DNS over HTTPS (DoH) endpoints and IPv4 or IPv6 addresses for DNS and DoH bootstrap. On Android 10 and later, **System DNS** (系統 DNS) follows the current network and Android's Private DNS setting. DNS Shield applies local rules before sending allowed queries to the resolver. **AdGuard (AdBlock)** also filters at the resolver.
- **What happens if encrypted DNS fails.** Built-in third-party resolvers on a fresh install and newly added custom resolvers default to encrypted DNS only. Enable **Allow unencrypted fallback** (允許未加密備援) if you want queries to fall back to unencrypted DNS. Upgrades keep saved preferences.
- **App exclusions and logs.** Exclude specific apps from the VPN. Search and filter the activity log, copy a full domain name, and see the latest result and count for repeated queries to the same domain.

## Install and update

1. Download `app-release.apk` from [GitHub Releases](https://github.com/XiangWang2000/dns-shield/releases/latest) and install it.
2. Open DNS Shield, choose a resolver, and tap **Turn on protection** (開啟防護).
3. Approve Android's VPN request and check the protection status in the app. Android 13 and later also ask for notification permission. If you decline notifications, DNS protection can still run.

To update from within the app, open **App update** (App 更新) in the top-right corner and tap **Check for updates** (檢查更新). Choose whether to download and confirm installation in Android. On Android 8 and later, allow DNS Shield to install apps if Android asks. **Check for updates automatically** (自動檢查更新) is off by default. When enabled, the app checks at most once every 24 hours when you open or return to it. An in-place upgrade requires an APK signed with the same certificate.

## Local blocklists

Open **Domain rules** and choose **Manage local blocklists** to preview a UTF-8 domain list or a hosts file with 0.0.0.0 and 127.0.0.1 entries. You can turn off or remove each imported list. A list blocks the exact names it contains, and your allow rules still take priority. Each file can be up to 4 MiB. All saved lists together can contain up to 50,000 entries, including disabled lists. Settings backup excludes local blocklists. Keep the source files to import the lists again after reinstalling or switching devices.

## Settings backup

Open **Settings backup** on the Protection tab to export your domain rules, custom resolvers, and excluded apps as JSON. Before importing, the app shows how many entries it will add or skip. It keeps your existing settings when there is a conflict. A backup can include private resolver addresses.

## Troubleshooting

Starting in v1.7.0, you can pause blocking for five minutes from the app or Quick Settings while keeping the VPN connected.

See the [troubleshooting guide](docs/troubleshooting.md) if an app stops connecting, public Wi-Fi needs sign-in, DNS lookups fail, or protection does not resume after a reboot.

## Scope and limitations

- The local VPN filters IPv4 and IPv6 DNS queries sent to its virtual DNS addresses over UDP or TCP port 53. Apps can bypass this filtering by contacting another DNS server directly, using their own DoH or DoT connection, or connecting to an IP address. Ads and regular content served from the same domain are handled together.
- When the underlying network overlaps a virtual IPv4 address, protection stops or stays off. Switch networks before turning protection back on.
- IPv6-only networks without 464XLAT need a resolver reachable over IPv6. When DNS64 and NAT64 are needed, the resolver supplies DNS64 and the network supplies NAT64.
- For protection to resume after reboot, enable **Always-on VPN** for DNS Shield with **Block connections without VPN** turned off. Some devices' battery settings affect whether protection resumes.

## Privacy

DNS Shield runs on your device without accounts, analytics, ad SDKs, or a developer backend. Settings, domain rules, and app exclusions stay on the device. Allowed queries go to your selected DNS resolver and follow its data policy. DoH uses HTTPS. UDP and TCP fallback sends queries unencrypted, and DNSSEC validation depends on the selected resolver. Starting in v1.7.0, you can see the latest upstream AD flag and its transport in advanced connection diagnostics. Query counts and recent logs are kept in memory. See the [privacy policy](PRIVACY.md) for details.

## Development

See the [development guide](docs/development.md), [documentation index](docs/README.md), and [benchmarks](docs/benchmarks.md) for technical details. See the [changelog](CHANGELOG.md) and [third-party notices](THIRD_PARTY_NOTICES.md) for version changes and third-party licenses.

## License

Copyright 2026 XiangWang2000

DNS Shield is licensed under the [Apache License 2.0](LICENSE).
