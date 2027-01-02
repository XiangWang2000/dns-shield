# Domain blocking policy

DNS Shield keeps domain policy separate from the VPN lifecycle so precedence and matcher behavior can be tested without opening a tunnel.

## Decision order

`CompositeDomainMatcher` applies this order:

1. Normalize the queried domain with `lowercase().trim()`.
2. Allow blank and `unknown` values without invoking policy components.
3. Check the Room-backed user rules; the most-specific match returns ALLOW or BLOCK before any protection list.
4. Ask each `DomainMatcher` in order and stop at the first blocking result.
5. Allow the domain when no blocker matches.

The service-level `blockDecisionCache` keys each decision by the normalized domain and the exact published policy assembly. It retains the source of the decision (user rule, protection list, or default) so logging can reuse the result. A DNS answer cache hit skips the full policy evaluation and checks the captured user rules once to identify an explicit allow.

## Room-backed user rules

The `user_domain_rules` Room table stores ALLOW or BLOCK rules with an exact-domain or include-subdomains scope. Rules are retained across app restarts. The unique key is `(domain, includeSubdomains)`, so a domain can have one rule for each scope. The UI asks for confirmation before changing the action of an existing rule with the same domain and scope; revision checks prevent a stale edit from replacing a newer rule.

Unicode rule names are converted to lowercase ASCII using Android ICU’s nontransitional UTS #46 processing with STD3 rules. For example, `straße.de` becomes `xn--strae-oqa.de`. Existing ASCII rules are preserved. If a previous version saved `strasse.de`, check the intended spelling and add `straße.de` separately if needed. Export checks the saved domain syntax and actions without loading the Public Suffix List (PSL). Import checks include-subdomains rules against the destination’s PSL before offering a preview. If the PSL is unavailable or rejects a rule, the entire import stops without writing any settings. Exact-only backups do not need the PSL.

The editor and import validator reject underscores in stored rule names. DNS queries with service labels such as `_sip._tcp.example.com` still inherit include-subdomains rules for `example.com`. The decision log retains these service queries and omits the exact allow action for names containing underscores. An exact rule for `example.com` applies only to the apex. A rule that includes subdomains must pass the Public Suffix List check, so a public suffix cannot be selected as a parent rule. The most-specific matching domain wins; for the same domain, an exact rule takes precedence over its include-subdomains rule for the apex. A matching ALLOW bypasses every blocker, while a matching BLOCK overrides the protection lists.

`UserDomainRuleMatcher` checks the complete name first. For parent rules it computes suffix hashes at label boundaries without copying each suffix. A hash match only identifies candidates. The matcher checks the length and full suffix text and keeps the most specific match.

## Bounded parent-domain matching

The Public Suffix resolver builds one index from the validated exact, wildcard and exception rules. It scans each query from right to left, checks only label boundaries and compares the full suffix text before accepting a hash candidate. An exception takes precedence over a wildcard. The compiled blocklist hashes normalized ASCII parents directly from the query string and uses UTF-8 for non-ASCII names.

`ParentDomainMatcher` extends an exact matcher without blindly walking to the top-level domain. It checks the queried name first, then asks a required `RegistrableDomainResolver` for the effective TLD plus one boundary and checks parents only through that boundary.

For `ads.api.example.co.uk`, a resolver result of `example.co.uk` permits these candidates:

```text
ads.api.example.co.uk
api.example.co.uk
example.co.uk
```

It never asks the exact matcher about `co.uk` or `uk`. The resolver contract applies both the ICANN and PRIVATE sections of the Public Suffix List so private suffixes such as `github.io` also remain protected.

A missing, blank, malformed, or unrelated resolver result keeps matching exact-only. `ParentDomainMatcher` has no unsafe fallback that assumes the last two labels are registrable.

`CompiledPublicSuffixList` implements the resolver contract from the deterministic production artifact packaged as `app/src/main/assets/public_suffix.bin`. The artifact identity is verified during routine repository verification and by a real-main-asset Android instrumentation test.

`DomainPolicyAssembler` applies bounded parent traversal only to a validated `CompiledBlocklistMatcher`. `BuiltInDomainMatcher` is not wrapped because it uses explicit exact-domain and suffix rules plus exact blocked-label matches; it does not block arbitrary substrings. The `adservice.google.com` rule covers that domain and its subdomains, and the `amazon-adsystem.com` rule covers its domain and descendants. User rules are evaluated before blockers and retain their configured exact or include-subdomains scope.

The registrable-domain resolver is supplied lazily. The provider is not invoked when no compiled blocklist is configured and is not invoked until a configured blocklist has loaded and passed sorted-artifact validation. If the resolver is unavailable or its provider throws a recoverable `Exception`, the validated compiled matcher remains active in exact-only mode.

## Policy assembly and fallback

`DomainPolicyAssembler` always includes `BuiltInDomainMatcher`. RuntimeDomainPolicy supplies a lazy provider for the private override or bundled APK asset, which the assembler validates before adding its matcher.

The assembly result exposes one of three compiled-blocklist states:

- `NotConfigured`: no compiled blocklist was requested; built-in rules remain active.
- `Loaded(entryCount)`: the compiled blocklist was validated and joined to the policy, either exact-only or parent-aware depending on resolver availability.
- `Rejected(reason)`: loading or validation failed; the optional compiled matcher is omitted and built-in rules remain active.

Compiled-blocklist loading catches recoverable `Exception` failures only. Fatal JVM errors are not converted into fallback states. Resolver-provider failures are isolated after blocklist validation, so they do not convert a valid compiled blocklist into `Rejected`.

## Local blocklists

The app stores imported lists separately from user rules in Room. Policy assembly snapshots the union of enabled lists as exact ASCII DNS names. A manual allow or block rule still takes precedence, and each list can be enabled, disabled, or removed on its own. While the VPN runs, the service observes Room and reloads when the set of enabled lists changes. The reload uses the same cache invalidation as a manual rule edit.

Imported lists are immutable. The service reuses the exact-name index while the ordered set of enabled list IDs stays the same. Editing a user rule still rebuilds the policy. If the Room observer fails, it retries after 250 ms, 500 ms and 1 s. After that, the dashboard offers a retry that reads the current snapshot and resumes observation.

## Runtime blocklist source

`RuntimeDomainPolicy` reserves one app-private candidate path:

```text
<filesDir>/blocklists/active.bin
```

In production, an absent or rejected private file falls back to the verified `active.bin` packaged in the APK when that asset is available and valid. After a bundled blocklist validates, the bundled Public Suffix artifact can be loaded to enable bounded parent matching. If the private override and bundled asset are both unavailable or invalid, built-in rules remain active. Direct callers without a bundled loader still receive `NotConfigured` when no private file exists.

The runtime source does not create directories, download a blocklist, or replace files. Production blocklist updates occur only through a reviewed APK release.

## Atomic policy publication

`ReloadableDomainPolicy` stores one complete `DomainPolicyAssembly` in an atomic reference. DNS readers therefore observe either the previous matcher and status or the replacement matcher and status; they never observe a partially updated policy.

`DnsVpnService` assembles and installs runtime policy on each tunnel start, including starts reached through `ACTION_RESTART`. It includes the current Room rule snapshot; saving or deleting a rule while the VPN is running requests a policy reload. One lazy `ProductionBlocklistAssetLoader` and one lazy `PublicSuffixResolverOwner` belong to the service instance. The production blocklist bytes and resolver are verified once and reused by later policy reloads in the same service lifecycle. The resolver is also needed to validate stored subdomain rules, even when no compiled blocklist loads.

The installation callback clears cached DNS responses and block decisions before the replacement assembly is published. In-flight requests keep their original assembly identity. Missing or rejected blocklists still publish a built-in-only fallback assembly. A Public Suffix load rejection keeps a valid compiled blocklist exact-only.

Every DNS query snapshots the same `DomainPolicyAssembly` used for its block decision. DNS cache keys, in-flight keys, block-decision keys, and current-state checks use assembly identity, so a query that started under an old policy cannot populate or satisfy cache entries for a newer publication. Upstream resolver changes remain separated by their resolver generation.

Installers are serialized, while domain lookups remain lock-free and delegate through the snapshot matcher.

## Current scope

The production APK packages a pinned, verified 272,919-entry compiled blocklist derived from 1Hosts Lite and simple AdGuard DNS Filter rules, plus the reviewed Public Suffix artifact used for bounded parent matching. Users can manage exact and include-subdomains ALLOW/BLOCK rules in the app. The packaged list is active by default; an app-private `active.bin` can override it.
