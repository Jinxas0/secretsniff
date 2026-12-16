"""Tests for filesystem and staged-index scanning."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from secretsniff.ignore import IgnoreRules
from secretsniff.scanner import ScannerError, scan_paths, scan_staged
from tests.helpers import (
    assign,
    init_git_repo,
    make_aws_key,
    make_github_token,
    run_git,
    working_directory,
)

HAS_GIT = shutil.which("git") is not None


class IgnoreRulesTests(unittest.TestCase):
    def test_parses_comments_and_blank_lines(self):
        rules = IgnoreRules.from_lines(["# comment", "", "  *.env  ", "fixtures/*"])
        self.assertEqual(rules.patterns, ["*.env", "fixtures/*"])

    def test_matches_basename_pattern_anywhere(self):
        rules = IgnoreRules(["*.env"])
        self.assertTrue(rules.matches("prod.env"))
        self.assertTrue(rules.matches("config/prod.env"))
        self.assertFalse(rules.matches("config/settings.py"))

    def test_matches_directory_pattern(self):
        rules = IgnoreRules(["fixtures/"])
        self.assertTrue(rules.matches("fixtures/leak.txt"))
        self.assertTrue(rules.matches("fixtures"))
        self.assertTrue(rules.matches("src/fixtures/leak.txt"))

    def test_directory_pattern_with_slash_is_anchored(self):
        rules = IgnoreRules(["config/fixtures/"])
        self.assertTrue(rules.matches("config/fixtures/leak.txt"))
        self.assertFalse(rules.matches("src/config/fixtures/leak.txt"))

    def test_matches_component_directory_name(self):
        rules = IgnoreRules(["docs"])
        self.assertTrue(rules.matches("a/b/docs/page.md"))
        self.assertFalse(rules.matches("a/b/docsx/page.md"))

    def test_negation_restores_a_file(self):
        rules = IgnoreRules(["*.env", "!keep.env"])
        self.assertTrue(rules.matches("prod.env"))
        self.assertFalse(rules.matches("keep.env"))
        self.assertFalse(rules.matches("config/keep.env"))

    def test_windows_separators_are_normalized(self):
        rules = IgnoreRules(["config/prod.env"])
        self.assertTrue(rules.matches("config\\prod.env"))

    def test_loads_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ignore_file = Path(tmp) / ".secretsniffignore"
            ignore_file.write_text("# skip\n*.env\nfixtures/\n", encoding="utf-8")
            rules = IgnoreRules.from_file(str(ignore_file))
            self.assertEqual(rules.patterns, ["*.env", "fixtures/"])
            self.assertTrue(rules.matches("app/.env"))


class ScanPathsTests(unittest.TestCase):
    def _write(self, root: Path, rel: str, text: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_finds_secret_in_nested_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = make_aws_key()
            self._write(root, "app/config.py", f'AWS_KEY = "{key}"\n')
            self._write(root, "app/main.py", "print('hello')\n")
            result = scan_paths([str(root)])
            self.assertEqual(result.files_scanned, 2)
            self.assertEqual(len(result.findings), 1)
            finding = result.findings[0]
            self.assertEqual(finding.rule_id, "aws-access-key-id")
            self.assertEqual(finding.path, "app/config.py")
            self.assertEqual(finding.line, 1)
            self.assertEqual(finding.severity, "high")
            self.assertNotIn(key, finding.preview)

    def test_relative_target_keeps_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "app/config.py", f'AWS_KEY = "{make_aws_key()}"\n')
            with working_directory(root):
                result = scan_paths(["app"])
            self.assertEqual(result.findings[0].path, "app/config.py")

    def test_dot_target_uses_paths_relative_to_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "app/config.py", f'AWS_KEY = "{make_aws_key()}"\n')
            with working_directory(root):
                result = scan_paths(["."])
            self.assertEqual(result.findings[0].path, "app/config.py")

    def test_explicit_file_is_scanned_even_if_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "prod.env", assign("TOKEN", make_github_token()) + "\n")
            ignores = IgnoreRules(["*.env"])
            result = scan_paths([str(root / "prod.env")], ignore_rules=ignores)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual([f.rule_id for f in result.findings], ["github-token"])

    def test_ignore_rules_skip_directory_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "prod.env", assign("TOKEN", make_github_token()) + "\n")
            self._write(root, "app.py", "print('ok')\n")
            result = scan_paths([str(root)], ignore_rules=IgnoreRules(["*.env"]))
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_ignore_file_negation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "prod.env", assign("TOKEN", make_github_token()) + "\n")
            self._write(root, "keep.env", assign("TOKEN", make_github_token()) + "\n")
            ignores = IgnoreRules(["*.env", "!keep.env"])
            result = scan_paths([str(root)], ignore_rules=ignores)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual([f.path for f in result.findings], ["keep.env"])

    def test_default_excluded_directories_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "node_modules/pkg/index.js",
                "const " + assign("token", make_github_token()) + ";\n",
            )
            self._write(root, "app.py", "print('ok')\n")
            result = scan_paths([str(root)])
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_extra_exclude_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "bundle.lock", assign("TOKEN", make_github_token()) + "\n")
            self._write(root, "fixtures/leak.txt", make_aws_key() + "\n")
            self._write(root, "app.py", "print('ok')\n")
            result = scan_paths([str(root)], excludes=["*.lock", "fixtures"])
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_binary_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = make_github_token().encode("utf-8")
            (root / "blob.bin").write_bytes(b"\x00\x01\x02" + secret + b"\x00")
            result = scan_paths([str(root)])
            self.assertEqual(result.files_scanned, 0)
            self.assertEqual(result.findings, [])

    def test_max_size_skips_large_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = assign("TOKEN", make_github_token()) + "\n" + "#" * 200
            self._write(root, "big.txt", content)
            self._write(root, "small.txt", assign("TOKEN", make_github_token()) + "\n")
            result = scan_paths([str(root)], max_size=64)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual([f.path for f in result.findings], ["small.txt"])

    def test_missing_path_raises_scanner_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScannerError):
                scan_paths([str(Path(tmp) / "missing")])

    def test_empty_directory_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = scan_paths([tmp])
            self.assertEqual(result.files_scanned, 0)
            self.assertEqual(result.findings, [])


@unittest.skipUnless(HAS_GIT, "git is required for staged scanning tests")
class ScanStagedTests(unittest.TestCase):
    def test_scan_staged_before_and_after_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            (root / ".env").write_text(
                f"GITHUB_TOKEN={make_github_token()}\n", encoding="utf-8"
            )
            run_git(root, "add", ".env")
            result = scan_staged(str(root))
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual([f.rule_id for f in result.findings], ["github-token"])
            self.assertEqual(result.findings[0].path, ".env")

            run_git(root, "commit", "-q", "-m", "add env")
            after = scan_staged(str(root))
            self.assertEqual(after.files_scanned, 0)
            self.assertEqual(after.findings, [])

    def test_scan_staged_uses_index_content_not_working_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            target = root / "config.py"
            target.write_text(f'AWS_KEY = "{make_aws_key()}"\n', encoding="utf-8")
            run_git(root, "add", "config.py")
            target.write_text("AWS_KEY = 'redacted'\n", encoding="utf-8")
            result = scan_staged(str(root))
            self.assertEqual([f.rule_id for f in result.findings], ["aws-access-key-id"])

    def test_scan_staged_respects_ignore_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            (root / ".env").write_text(
                f"GITHUB_TOKEN={make_github_token()}\n", encoding="utf-8"
            )
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(root, "add", ".env", "app.py")
            result = scan_staged(str(root), ignore_rules=IgnoreRules(["*.env"]))
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_scan_staged_outside_repository_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScannerError):
                scan_staged(tmp)


if __name__ == "__main__":
    unittest.main()
