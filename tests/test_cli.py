"""Tests for the command line interface."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from secretsniff import __version__
from secretsniff.cli import main
from secretsniff.rules import mask_secret
from tests.helpers import (
    assign,
    init_git_repo,
    make_aws_key,
    make_generic_password,
    make_github_token,
    run_cli,
    run_git,
    working_directory,
)

HAS_GIT = shutil.which("git") is not None
ANSI_ESCAPE = "\x1b["


class CliTests(unittest.TestCase):
    def _write(self, root: Path, rel: str, text: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_clean_directory_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp), "app.py", "print('ok')\n")
            code, out, err = run_cli([tmp])
            self.assertEqual(code, 0)
            self.assertIn("No secrets found (scanned 1 file).", out)
            self.assertEqual(err, "")

    def test_finding_exits_one_and_redacts_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = make_aws_key()
            self._write(Path(tmp), "config.py", f'AWS_KEY = "{key}"\n')
            code, out, err = run_cli([tmp])
            self.assertEqual(code, 1)
            self.assertEqual(err, "")
            self.assertIn("HIGH", out)
            self.assertIn("aws-access-key-id", out)
            expected_column = len('AWS_KEY = "') + 1
            self.assertIn(f"config.py:1:{expected_column}", out)
            self.assertIn(mask_secret(key), out)
            self.assertNotIn(key, out)
            self.assertIn("Found 1 potential secret in 1 file (scanned 1 file): 1 high.", out)
            self.assertNotIn(ANSI_ESCAPE, out)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = make_aws_key()
            self._write(Path(tmp), "config.py", f'AWS_KEY = "{key}"\n')
            code, out, err = run_cli([tmp, "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(err, "")
            self.assertNotIn(key, out)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["findings"], 1)
            self.assertEqual(payload["summary"]["files_scanned"], 1)
            self.assertEqual(payload["summary"]["by_severity"], {"high": 1})
            finding = payload["findings"][0]
            self.assertEqual(finding["rule"], "aws-access-key-id")
            self.assertEqual(finding["severity"], "high")
            self.assertEqual(finding["path"], "config.py")
            self.assertEqual(finding["line"], 1)
            self.assertEqual(finding["preview"], mask_secret(key))

    def test_json_output_lists_each_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(
                Path(tmp),
                "config.py",
                assign("AWS_KEY", make_aws_key())
                + "\n"
                + assign("password", make_generic_password())
                + "\n",
            )
            code, out, _ = run_cli([tmp, "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(
                [f["rule"] for f in payload["findings"]],
                ["aws-access-key-id", "generic-secret"],
            )
            self.assertEqual(payload["summary"]["by_severity"], {"high": 1, "medium": 1})

    def test_no_entropy_disables_generic_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(
                Path(tmp),
                "config.py",
                assign("password", make_generic_password()) + "\n",
            )
            code, out, _ = run_cli([tmp])
            self.assertEqual(code, 1)
            self.assertIn("generic-secret", out)

            code, out, _ = run_cli([tmp, "--no-entropy"])
            self.assertEqual(code, 0)
            self.assertIn("No secrets found", out)

    def test_no_entropy_keeps_provider_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp), "config.py", f'AWS_KEY = "{make_aws_key()}"\n')
            code, out, _ = run_cli([tmp, "--no-entropy"])
            self.assertEqual(code, 1)
            self.assertIn("aws-access-key-id", out)

    def test_ignore_file_in_working_directory_is_used_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "prod.env", f'T={make_github_token()}\n')
            self._write(root, ".secretsniffignore", "# local configs\n*.env\n")
            with working_directory(root):
                code, out, _ = run_cli([])
            self.assertEqual(code, 0)
            self.assertIn("No secrets found", out)

    def test_explicit_ignore_file_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "prod.env", f'T={make_github_token()}\n')
            ignore_file = root / "custom.ignore"
            ignore_file.write_text("prod.env\n", encoding="utf-8")
            code, out, _ = run_cli(
                [str(root), "--ignore-file", str(ignore_file)]
            )
            self.assertEqual(code, 0)
            self.assertIn("No secrets found", out)

    def test_missing_ignore_file_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(
                [tmp, "--ignore-file", str(Path(tmp) / "nope.ignore")]
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("secretsniff: error:", err)
            self.assertIn("cannot read ignore file", err)

    def test_exclude_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "fixtures/leak.py", f'AWS_KEY = "{make_aws_key()}"\n')
            self._write(root, "app.py", "print('ok')\n")
            code, out, _ = run_cli([tmp, "--exclude", "fixtures/*"])
            self.assertEqual(code, 0)
            self.assertIn("No secrets found", out)

    def test_missing_path_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli([str(Path(tmp) / "missing")])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("secretsniff: error:", err)
            self.assertIn("does not exist", err)

    def test_short_forms_and_multiple_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "a.py", f'AWS_KEY = "{make_aws_key()}"\n')
            self._write(root, "b.py", f'T = "{make_github_token()}"\n')
            code, out, _ = run_cli([str(root / "a.py"), str(root / "b.py"), "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["findings"], 2)
            self.assertEqual(payload["summary"]["files_scanned"], 2)
            self.assertEqual(
                sorted(f["path"] for f in payload["findings"]),
                sorted(
                    [str(root / "a.py").replace("\\", "/"), str(root / "b.py").replace("\\", "/")]
                ),
            )

    def test_invalid_max_size_is_usage_error(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                main(["--max-size", "0"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--max-size", stderr.getvalue())

    def test_staged_with_multiple_paths_is_usage_error(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                main(["--staged", "a", "b"])
        self.assertEqual(caught.exception.code, 2)

    def test_version(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn(__version__, stdout.getvalue())

    @unittest.skipUnless(HAS_GIT, "git is required for --staged tests")
    def test_staged_flag_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            self._write(root, ".env", f"GITHUB_TOKEN={make_github_token()}\n")
            run_git(root, "add", ".env")
            with working_directory(root):
                code, out, err = run_cli(["--staged"])
                self.assertEqual(code, 1)
                self.assertEqual(err, "")
                self.assertIn("github-token", out)
                self.assertIn(".env:1:", out)

                run_git(root, "commit", "-q", "-m", "add env")
                code, out, err = run_cli(["--staged"])
                self.assertEqual(code, 0)
                self.assertIn("No secrets found", out)


if __name__ == "__main__":
    unittest.main()
