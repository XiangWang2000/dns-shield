# Third-party data notices

DNS Shield packages a compiled domain blocklist derived from 1Hosts Lite and AdGuard DNS Filter. The application source is licensed separately under [Apache License 2.0](LICENSE).

## 1Hosts Lite

- Project: `badmojr/1Hosts`
- Source revision: `7a4588e87bcf7e86e0b8169d391b8422bd3c5d36`
- Source date: `2026-09-03`
- Source file: `Lite/domains.wildcards`
- Source URL: <https://raw.githubusercontent.com/badmojr/1Hosts/7a4588e87bcf7e86e0b8169d391b8422bd3c5d36/Lite/domains.wildcards>
- Source SHA-256: `6d6e4a087e501696b2996b888fd220590335b6bfc2ee375046abe74b95b45d9f`
- License: Mozilla Public License 2.0
- License text: [1Hosts MPL 2.0](third_party/licenses/1Hosts-MPL-2.0.txt)

## AdGuard DNS Filter

- Project: `AdguardTeam/AdGuardSDNSFilter`
- Source revision: `9cd909f373d186e19ad40ee0928a7cf4044c16e3`
- Source date: `2026-12-28`
- Source file: `Filters/filter.txt`
- Source URL: <https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/9cd909f373d186e19ad40ee0928a7cf4044c16e3/Filters/filter.txt>
- Source SHA-256: `290a130d35c4137d78fa1dc66fbbee85530f58990d78267b25bad4cc8b9c626d`
- License: GNU General Public License version 3
- License text: [AdGuard DNS Filter GPL 3.0](third_party/licenses/AdGuard-DNS-Filter-GPL-3.0.txt)

## Combined blocklist and source

On 2026-12-29, DNS Shield combined these snapshots by taking simple AdGuard domain block rules and applying simple AdGuard exceptions to the added domains. The merge excludes AdGuard additions already covered by the 1Hosts Lite input or the pinned v1 built-in rule table. Advanced AdGuard rules are outside the merge. The packaged `active.bin` stores 272,919 sorted FNV-1a 64-bit domain hashes.

The combined blocklist data is distributed under GNU GPL version 3. The original 1Hosts Lite input is available under MPL 2.0 and is additionally provided under GPL version 3 for use in the combined blocklist under MPL 2.0 section 3.3.

Download `blocklist-source.zip` next to the APK on the matching [GitHub release](https://github.com/XiangWang2000/dns-shield/releases). It contains the unmodified pinned inputs, the canonical merged domain text, build tools, manifests, and license texts. The source and artifact contracts are [active_blocklist_source.json](tools/active_blocklist_source.json) and [active_blocklist_production.json](tools/active_blocklist_production.json).

## Native DNS TCP stack

The APK bundles Hev (`74a76b9eca60f34b72f333f8664d353a0c9adf20`) and its recursively pinned submodules to forward client TCP/53 DNS queries. Their license texts ship inside the APK as [native-tcp-NOTICES.txt](app/src/main/assets/native-tcp-NOTICES.txt).
