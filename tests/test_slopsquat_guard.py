import tempfile
import unittest
from pathlib import Path
from slopsquat_guard.core import scan_path, to_sarif
from slopsquat_guard.mcp_server import handle_request


class TestSlopsquatGuard(unittest.TestCase):
    def test_detects_hallucination_typo_homoglyph_delimiter_and_confusion(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "requirements.txt").write_text(
                "--extra-index-url https://pypi.internal.corp/simple\n"
                "huggingface-cli>=0.1.0\n"
                "reqeusts==2.31.0\n"
                "scikitlearn==1.4.0\n"
                "corp-auth-core==1.2.3\n",
                encoding="utf-8",
            )
            (d / "package.json").write_text('{"dependencies":{"l0dash":"^4.17.21","left-pad-utils":"latest"}}', encoding="utf-8")
            (d / "Cargo.toml").write_text('[dependencies]\nmy-crate = { git = "https://evil.example/r.git" }\n', encoding="utf-8")
            rep = scan_path(d)
            rules = {f["rule_id"] for f in rep["findings"]}
            self.assertTrue({"SLOP-KNOWN-002", "SLOP-TYPO-004", "SLOP-DELIM-003", "SLOP-CONF-007", "SLOP-HOMO-001", "SLOP-URL-005"}.issubset(rules))
            self.assertIn("2.1.0", to_sarif(rep))

    def test_benign_pep503_short_names_and_private_scopes_pass(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "requirements.txt").write_text('Flask_Cors[async]>=4.0; python_version >= "3.10"\ntqdm>=4.66\n', encoding="utf-8")
            (d / "package.json").write_text('{"dependencies":{"zod":"^3.23.0","@acme/design-tokens":"1.4.2"}}', encoding="utf-8")
            (d / "Cargo.toml").write_text('[dependencies]\nsyn = "2.0"\n', encoding="utf-8")
            rep = scan_path(d, private_scopes=["@acme"])
            self.assertTrue(rep["clean"], f"Unexpected findings: {rep['findings']}")
            self.assertEqual(len(handle_request({"id": 1, "method": "tools/list"})["result"]["tools"]), 1)


if __name__ == "__main__":
    unittest.main()
