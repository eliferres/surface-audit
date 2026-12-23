"""The README's tables and its shown output match the code and the recorded demo."""

from __future__ import annotations

import json
import re
import unittest

from helpers import ROOT
from test_demo_transcript import same_run

from surface_audit import RULES
from surface_audit.config import FIELDS, LIST_FIELDS, TEXT_FIELDS

README = (ROOT / "README.md").read_text(encoding="utf-8")


class TestReadme(unittest.TestCase):
    def test_the_rule_table_lists_the_rules_in_the_code_in_order(self) -> None:
        self.assertEqual(re.findall(r"^\| `([A-Z]\d)` \|", README, re.MULTILINE), list(RULES))

    def test_the_config_table_documents_every_field_in_the_code(self) -> None:
        documented = re.findall(r"^\| `([a-z_]+)` \| ", README, re.MULTILINE)
        self.assertEqual(sorted(documented), sorted(FIELDS))

    def test_every_field_is_checked_as_a_list_or_as_text(self) -> None:
        self.assertEqual(sorted(("name", *LIST_FIELDS, *TEXT_FIELDS)), sorted(FIELDS))

    def test_the_first_run_output_is_the_recorded_demo_output(self) -> None:
        shown = README.split("run demo/surfaces.json\n```\n\n```text\n")[1].split("\n```")[0]
        transcript = (ROOT / "demo" / "transcript.json").read_text(encoding="utf-8")
        recorded = json.loads(transcript)[0]["out"]
        self.assertEqual(same_run(shown), same_run(recorded.rsplit("\nexit ", 1)[0]))

    def test_the_one_rule_comes_before_everything_else(self) -> None:
        permission = "**Run it only against surfaces you own or have written permission to test.**"
        self.assertLess(README.index(permission), README.index("[![ci]"))


if __name__ == "__main__":
    unittest.main()
