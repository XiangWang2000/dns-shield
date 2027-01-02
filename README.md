# DNS Shield

English · [繁體中文](docs/README.zh-TW.md) · [Contributing](CONTRIBUTING.md)

DNS Shield uses a local VPN on Android to block DNS queries for known ad, tracking, and malicious domains. You choose the DNS resolver and can add your own rules. Other traffic stays on its usual network path.

[**Download the APK**](https://github.com/XiangWang2000/dns-shield/releases/latest/download/app-release.apk) · [Release notes](https://github.com/XiangWang2000/dns-shield/releases/latest) · Android 7.0 or later · No root required

## Install and turn on protection

1. Download and install `app-release.apk` from [GitHub Releases](https://github.com/XiangWang2000/dns-shield/releases/latest).
2. Open **Protection**. A fresh install uses Google DNS. To use a different resolver, tap **Change resolver** and select one.
3. Tap **Turn on protection**. Android 13 and later may ask for notification permission first. Protection can still run if you decline.
4. Approve Android’s VPN request if prompted. Once connected to the internet, look for **DNS protection on** in the app.

Android allows one active VPN per user or profile. Starting DNS Shield can disconnect another VPN.

<p>
  <a href="docs/screenshots/v1.6.2/protection.png"><img src="docs/screenshots/v1.6.2/protection.png" width="224" alt="Protection screen with DNS filtering enabled"></a>
  <a href="docs/screenshots/v1.6.2/domain-rules.png"><img src="docs/screenshots/v1.6.2/domain-rules.png" width="224" alt="Domain rules screen showing an example block rule"></a>
  <a href="docs/screenshots/v1.6.2/activity-log.png"><img src="docs/screenshots/v1.6.2/activity-log.png" width="224" alt="Activity log showing a blocked test lookup and its cause"></a>
</p>

Protection · Domain rules · Activity log. These screenshots show the Traditional Chinese interface in v1.6.2 on Android 15. The current layout may differ. DNS Shield supports English and Traditional Chinese.

## Choose what to filter

- **Domain rules.** The APK includes a combined list from 1Hosts Lite and AdGuard DNS Filter. It updates with the APK. Your own allow and block rules take priority. Match a single domain or select **Include subdomains**. If several rules match, the most specific one wins.
- **Excluded apps.** Choose which apps bypass the local VPN. You can also remove saved exclusions for apps that no longer appear in the launcher. If protection is running when you change the list, tap **Restart now** to apply the change.
- **Activity log → Domain decisions.** Only blocked queries and matches for your own allow rules appear here. Search, filter, or copy a domain. The log groups the latest result, time, and count for up to 100 domains in memory. It clears when the app process ends.

> **Upgrading with internationalized domain rules?** Older versions may have saved `straße.de` as `strasse.de`. Starting with v1.9.5, these are separate domains. If you meant to allow or block `straße.de`, add it again and check whether you still want the rule for `strasse.de`. Existing rules are preserved.

## Choose a resolver

On **Protection**, tap **Change resolver** to select Google, Cloudflare, AdGuard, Quad9, or a custom resolver. DNS Shield applies local rules first. **AdGuard (AdBlock)** can also filter queries at the resolver.

- **System DNS** is available on Android 10 and later. It follows the current network and Android’s Private DNS setting.
- **Custom resolvers** support DNS over HTTPS (DoH) endpoints and IPv4 or IPv6 addresses for DNS and DoH bootstrap. Use a unique name and primary IP address. Different spellings of the same IPv6 address count as one address. To delete the active custom resolver, select another resolver first.
- **Allow unencrypted fallback** lets DNS queries use unencrypted UDP or TCP if DoH fails. This is off by default for built-in third-party resolvers on fresh installs and for new custom resolvers. Upgrades keep your saved preferences.

## Local blocklists

Open **Domain rules → Manage local blocklists**. Choose a UTF-8 domain list or a hosts file with `0.0.0.0` or `127.0.0.1` entries. Review the preview before importing. The list blocks only the exact names it contains. You can disable or remove each list without restarting protection.

Each file can be up to 4 MiB. All saved lists together can contain up to 50,000 entries, including disabled lists. **Settings backups exclude local blocklists.** Keep the source files to reimport after reinstalling or switching devices.

## Updates and backups

- **App update → Check for updates.** Open the update menu in the top-right corner. If a new version is available, tap **Download and install** and confirm in Android. On Android 8 and later, allow DNS Shield to install apps if prompted. In-place updates require an APK signed with the same certificate.
- **Check for updates automatically** is off by default. When enabled, the app checks at most once every 24 hours when you open or return to it.
- **Protection → Settings backup.** Export domain rules, custom resolvers, and excluded apps as JSON. The import preview shows how many entries will be added or skipped. Existing settings win conflicts. Both the imported file and the merged backup must fit within 4 MiB and 10,000 items. Keep the backup private: it can contain resolver addresses.

## Troubleshooting

If an app stops working, tap **Pause blocking for 5 minutes** and retry the same action. The VPN stays connected and keeps using your resolver. Tap **Resume blocking now** when done. You can also pause and resume from the DNS Shield Quick Settings tile.

See the [troubleshooting guide](docs/troubleshooting.md) for blocked domains, DNS failures, public Wi-Fi sign-in, and protection after reboot.

## Scope and limitations

- The local VPN filters IPv4 and IPv6 DNS queries sent to its virtual DNS addresses over UDP or TCP port 53. Apps can bypass this filtering by contacting another DNS server directly, using their own DoH or DoT connection, or connecting to an IP address. Ads and regular content served from the same domain are handled together.
- If DNS Shield detects a conflict between the current network and a virtual IPv4 or IPv6 address it uses, protection stops or cannot start. Switch networks before turning protection on again.
- IPv6-only networks without 464XLAT need a resolver reachable over IPv6. When DNS64 and NAT64 are needed, the resolver supplies DNS64 and the network supplies NAT64.
- For protection to resume after reboot, enable **Always-on VPN** for DNS Shield with **Block connections without VPN** turned off. Some devices’ battery settings affect whether protection resumes.

## Privacy

DNS Shield runs on your device without accounts, analytics, ad SDKs, or a developer backend. Your settings, rules, and app exclusions stay on the device unless you export them. Allowed queries sent upstream are subject to your resolver’s data policy. DNS Shield does not validate DNSSEC locally. Advanced connection diagnostics show the latest upstream AD flag and transport. Query counts and recent logs stay in memory. See the [privacy policy](PRIVACY.md) for details.

## Development

[Development guide](docs/development.md) · [Documentation index](docs/README.md) · [Benchmarks](docs/benchmarks.md) · [Changelog](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

## License

Copyright 2026 XiangWang2000

DNS Shield is licensed under the [Apache License 2.0](LICENSE).
