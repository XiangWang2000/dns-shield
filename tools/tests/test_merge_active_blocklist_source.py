from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))

from merge_active_blocklist_source import (  # noqa: E402
    BUILTIN_BLOCKED_LABELS,
    BUILTIN_EXACT_BLOCKS,
    BUILTIN_SUFFIX_BLOCKS,
    derive_source,
    validate_production_manifest,
    validate_source_manifest,
)


class MergeActiveBlocklistSourceTest(unittest.TestCase):
    def test_derives_canonical_domains_with_the_pinned_rule_order(self) -> None:
        base = (
            "0.0.0.0 base.example\n"
            "127.0.0.1 existing.example # base source\n"
        ).encode("ascii")
        adguard = (
            "||EXISTING.example^\n"
            "||child.base.example^\n"
            "||keep.example^\n"
            "||child.safe.example^\n"
            "||adsystem.test^\n"
            "||api.adservice.google.com^\n"
            "@@||safe.example^\n"
            "||bad.example/path^\n"
            "! comment\n"
        ).encode("ascii")

        canonical, counts = derive_source(base, adguard)

        self.assertEqual(
            b"adsystem.test\nbase.example\nexisting.example\nkeep.example\n",
            canonical,
        )
        self.assertEqual(
            {
                "base_parsed_domains": 2,
                "base_domains": 2,
                "simple_block_rule_lines": 6,
                "simple_block_domains": 6,
                "simple_exception_rule_lines": 1,
                "simple_exception_domains": 1,
                "ignored_noncomment_rule_lines": 1,
                "excluded_by_base": 2,
                "excluded_by_builtin_matcher": 1,
                "excluded_by_simple_exceptions": 1,
                "extra_domains": 2,
                "merged_domains": 4,
                "merged_hashes": 4,
            },
            counts,
        )

    def test_v1_merge_keeps_hotjar_apex_in_the_pinned_source(self) -> None:
        canonical, _ = derive_source(b"base.example\n", b"||hotjar.com^\n||child.hotjar.com^\n")
        self.assertEqual(b"base.example\nhotjar.com\n", canonical)

    def test_builtin_deduplication_uses_android_rule_tables(self) -> None:
        matcher_path = (
            TOOLS_DIR.parent
            / "app/src/main/java/io/github/xiangwang2000/dnsshield/blocking/DomainMatcher.kt"
        )
        matcher = matcher_path.read_text(encoding="utf-8")
        for name, expected in (
            # The v1 input snapshot predates the runtime fallback apex fix. Changing
            # the deduplication table would change the published source and asset hashes.
            ("exactBlocks", BUILTIN_EXACT_BLOCKS | {
                "adnxs.com", "adcolony.com", "scorecardresearch.com",
                "hotjar.com", "adjust.com", "appsflyer.com",
            }),
            ("suffixBlocks", BUILTIN_SUFFIX_BLOCKS),
            ("exactBlockedLabels", BUILTIN_BLOCKED_LABELS),
        ):
            with self.subTest(rule_table=name):
                declaration = re.search(
                    rf"private val {name}\s*=\s*(?:setOf|listOf)\(([^)]*)\)", matcher
                )
                self.assertIsNotNone(declaration, f"Missing Android rule table {name}")
                self.assertEqual(set(re.findall(r'"([^"]+)"', declaration[1])), set(expected))

    def test_schema2_manifests_pin_both_sources_and_artifact_offline(self) -> None:
        source = json.loads(
            (TOOLS_DIR / "active_blocklist_source.json").read_text(encoding="utf-8")
        )
        production = json.loads(
            (TOOLS_DIR / "active_blocklist_production.json").read_text(encoding="utf-8")
        )

        validate_source_manifest(source)
        validate_production_manifest(production, source)
        self.assertEqual(2, len(source["sources"]))
        self.assertTrue(source["sources"][0]["source_url"].endswith(
            "/7a4588e87bcf7e86e0b8169d391b8422bd3c5d36/Lite/domains.wildcards"
        ))
        self.assertTrue(source["sources"][1]["source_url"].endswith(
            "/9cd909f373d186e19ad40ee0928a7cf4044c16e3/Filters/filter.txt"
        ))

    def test_schema2_rejects_a_raw_url_not_derived_from_its_revision(self) -> None:
        source = json.loads(
            (TOOLS_DIR / "active_blocklist_source.json").read_text(encoding="utf-8")
        )
        source["sources"][1]["source_url"] = (
            "https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/"
            "master/Filters/filter.txt"
        )

        with self.assertRaisesRegex(ValueError, "immutable revision and path"):
            validate_source_manifest(source)

    def test_schema2_cross_checks_production_source_metadata(self) -> None:
        source = json.loads(
            (TOOLS_DIR / "active_blocklist_source.json").read_text(encoding="utf-8")
        )
        production = json.loads(
            (TOOLS_DIR / "active_blocklist_production.json").read_text(encoding="utf-8")
        )
        production["source_revision"] = "0" * 40

        with self.assertRaisesRegex(ValueError, "Production/source manifest mismatch"):
            validate_production_manifest(production, source)


if __name__ == "__main__":
    unittest.main()
